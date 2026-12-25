#pragma once

// Original one-shot fresh-owner streaming admission. Existing whole-buffer
// replacement and readback are unchanged. This template's privately owned
// digest provider is a trusted compile-time engineering boundary, not a
// callback from the input or an authentication mechanism. The native
// production candidate binds the separate stock CNG SHA-256 provider.
// Caller byte views/scratch/objects must be valid, immutable during use and
// serialized. No raw stream retention, system memory replacement or format.
#include "owned_adaptive_arena.hpp"

#include <array>
#include <concepts>
#include <cstddef>
#include <functional>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <type_traits>

namespace flitzram::experimental::adaptive_page {
using ArenaIngestDigest = std::array<Octet, 32U>;

template<class DigestProvider>
class BasicFreshArenaIngest final {
public:
    using Arena = AnchoredAdaptiveArena;
    using Chunk = Arena::Chunk;
    using WriteScratch = Arena::WriteScratch;
    static constexpr std::size_t chunk_bytes = Arena::chunk_bytes;
    static constexpr std::size_t max_chunks = Arena::max_chunks;
    static constexpr std::size_t max_bytes = Arena::max_bytes;

    // The provider owns its state and declares the maximum named extra
    // bytes over the full transaction, not an allocation peak observation.
    // begin/update/finish/retire are finite
    // nonthrowing operations; finish never implies successful retirement.
    // The portable contract tests intentionally use no cryptographic
    // implementation. The fixed CNG native binding is separate.
    static_assert(std::is_nothrow_default_constructible_v<DigestProvider> &&
                  std::is_nothrow_destructible_v<DigestProvider>);
    static_assert(requires(DigestProvider& p, View input, ArenaIngestDigest& digest,
                           std::size_t bytes) {
        { p.begin(bytes) } noexcept -> std::same_as<bool>;
        { p.update(input) } noexcept -> std::same_as<bool>;
        { p.finish(digest) } noexcept -> std::same_as<bool>;
        { p.retire() } noexcept -> std::same_as<bool>;
        { p.named_extra_bytes() } noexcept -> std::same_as<std::size_t>;
    });
    static constexpr std::size_t provider_named_cap = DigestProvider::maximum_named_extra_bytes;
    static_assert(provider_named_cap <= chunk_bytes);
    static_assert(max_chunks <= (std::numeric_limits<std::size_t>::max)()/sizeof(Chunk));
    static_assert(std::is_nothrow_destructible_v<Chunk>);

    enum class State { empty, open, failed, published };
    enum class Status { none, opened, accepted, published, aborted, state,
                        extent, sequence, overlap, scratch_quota, staging_quota,
                        quota, allocation, profile, record, exhausted,
                        digest_provider, digest_mismatch, digest_retirement,
                        target_not_empty };
    struct Observation {
        State state;
        Status first_failure;
        bool provider_retirement_known;
        std::size_t expected_chunks, accepted_chunks, accepted_record_capacity;
        std::size_t provider_declared_bytes, named_stage_base;
    };

    BasicFreshArenaIngest() = default;
    BasicFreshArenaIngest(const BasicFreshArenaIngest&) = delete;
    BasicFreshArenaIngest& operator=(const BasicFreshArenaIngest&) = delete;
    BasicFreshArenaIngest(BasicFreshArenaIngest&&) = delete;
    BasicFreshArenaIngest& operator=(BasicFreshArenaIngest&&) = delete;
    ~BasicFreshArenaIngest() noexcept {
        if (state_ == State::open) (void)fail(Status::aborted);
    }

    [[nodiscard]] static constexpr std::size_t named_write_scratch_bytes() noexcept {
        return Arena::named_write_scratch_bytes();
    }
    // Inclusive named stage: empty destination object, complete live builder
    // (including private Arena and provider state), all reserved Chunk
    // objects, one current supplied 64 KiB byte view, final digest temporary,
    // declared provider-object cap and the existing full-chunk nested stage.
    // No claim about unrelated caller buffers, hidden provider/allocator
    // overhead, scalar stack storage, RSS or OS working sets.
    [[nodiscard]] static constexpr std::optional<std::size_t>
    minimum_named_stage_bytes(std::size_t logical) noexcept {
        if (!valid_extent(logical)) return std::nullopt;
        const auto stage = stage_base(logical/chunk_bytes);
        const auto nested = Chunk::named_stage_request_bytes(0U,chunk_bytes);
        if (!stage || !nested) return std::nullopt;
        return Arena::add(*stage,*nested);
    }

    [[nodiscard]] Observation observe() const noexcept {
        return {state_, first_failure_, provider_retirement_known_, expected_chunks_,
                formed_, capacities_, provider_declared_bytes_, stage_base_};
    }

    // One fresh transaction, with independently supplied expected full byte
    // length and SHA-256 digest. The destination is not passed, written or
    // retained during construction. Admission precedes allocating either
    // the provider's opaque object or the private chunk array.
    [[nodiscard]] Status begin(std::size_t logical, ArenaIngestDigest expected,
                               std::size_t retained_exclusive,
                               std::size_t named_scratch_limit,
                               std::size_t named_stage_limit) noexcept {
        if (state_ == State::open) return fail(Status::state);
        if (state_ != State::empty) return Status::state;
        if (!valid_extent(logical)) return fail(Status::extent);
        if (named_scratch_limit < named_write_scratch_bytes())
            return fail(Status::scratch_quota);
        const auto n = logical/chunk_bytes;
        const auto base = Arena::add(sizeof(Arena),n*sizeof(Chunk));
        if (!base || *base >= retained_exclusive) return fail(Status::quota);
        const auto minimum = minimum_named_stage_bytes(logical);
        const auto stage = stage_base(n);
        if (!minimum || !stage || *minimum > named_stage_limit)
            return fail(Status::staging_quota);

        expected_chunks_ = n;
        expected_digest_ = expected;
        retained_base_ = *base;
        stage_base_ = *stage;
        retained_exclusive_ = retained_exclusive;
        named_stage_limit_ = named_stage_limit;
        named_scratch_limit_ = named_scratch_limit;
        // A failed begin may still leave a provider-owned object; exactly
        // one ordinary retirement attempt is made before discarding.
        provider_touched_ = true;
        provider_retirement_known_ = false;
        if (!provider_.begin(logical)) return fail(Status::digest_provider);
        provider_declared_bytes_ = provider_.named_extra_bytes();
        if (provider_declared_bytes_ > provider_named_cap)
            return fail(Status::digest_provider);
        try {
            candidate_.chunks_ = std::make_unique<Chunk[]>(n);
        } catch (const std::bad_alloc&) {
            return fail(Status::allocation);
        } catch (...) {
            return fail(Status::record);
        }
        candidate_.count_ = n; // private; no charge/admission is exposed yet
        state_ = State::open;
        return Status::opened;
    }

    // The caller supplies exactly one immutable 64 KiB range per ordinal.
    // No source pointer is saved. Any refusal destroys the entire unpublished
    // candidate, not an earlier live destination. Scratch may be dirtied.
    [[nodiscard]] Status append(std::size_t ordinal, View input,
                                WriteScratch& work) noexcept {
        if (state_ != State::open) return Status::state;
        if (ordinal != formed_ || formed_ >= expected_chunks_)
            return fail(Status::sequence);
        if (input.size() != chunk_bytes) return fail(Status::extent);
        if (named_scratch_limit_ < sizeof(work)) return fail(Status::scratch_quota);
        if (overlaps_builder(input,work) || candidate_.external_overlap(input,work))
            return fail(Status::overlap);

        const auto retained_so_far = Arena::add(retained_base_,capacities_);
        if (!retained_so_far || *retained_so_far >= retained_exclusive_)
            return fail(Status::quota);
        const auto stage_so_far = Arena::add(stage_base_,capacities_);
        const auto nested = Chunk::named_stage_request_bytes(0U,chunk_bytes);
        if (!stage_so_far || !nested || *stage_so_far > named_stage_limit_ ||
            *nested > named_stage_limit_ - *stage_so_far)
            return fail(Status::staging_quota);
        const auto room = retained_exclusive_ - *retained_so_far;
        const auto local_exclusive = Arena::add(sizeof(Chunk),room);
        if (!local_exclusive) return fail(Status::quota);
        // Input is read by the trusted digest provider and the original
        // consumer under the same immutable caller lifetime convention.
        if (!provider_.update(input)) return fail(Status::digest_provider);
        const auto code = candidate_.chunks_[formed_].put_below(
            input,work,*local_exclusive,Chunk::named_write_scratch_bytes(),
            named_stage_limit_ - *stage_so_far);
        if (code != Chunk::Status::stored) return fail(from_chunk(code));
        const auto charge = candidate_.chunks_[formed_].charge();
        if (!Arena::valid_chunk(charge)) return fail(Status::record);
        if (charge.record_capacity_bytes >= room) return fail(Status::quota);
        if (charge.record_capacity_bytes > named_stage_limit_ - *stage_so_far)
            return fail(Status::staging_quota);
        const auto next = Arena::add(capacities_,charge.record_capacity_bytes);
        if (!next) return fail(Status::record);
        capacities_ = *next;
        ++formed_;
        return Status::accepted;
    }

    // Exact complete extent, SHA-256 consistency and known provider
    // retirement, then re-sum every actual capacity. Only a genuinely empty
    // live destination may receive the private arena. No candidate can
    // replace an existing ready owner through this entry point.
    [[nodiscard]] Status finish(Arena& target) noexcept {
        if (state_ != State::open) return Status::state;
        if (formed_ != expected_chunks_) return fail(Status::sequence);
        if (intersects(this,this+1,&target,&target+1)) return fail(Status::overlap);
        if (target.count_ != 0U || target.chunks_) return fail(Status::target_not_empty);
        const auto destination = target.charge();
        if (!destination.valid || destination.ready ||
            destination.retained_bytes != sizeof(Arena)) return fail(Status::record);

        ArenaIngestDigest observed{};
        if (!provider_.finish(observed)) return fail(Status::digest_provider);
        const bool same = observed == expected_digest_;
        const bool retired = retire_provider();
        if (!same) return fail(Status::digest_mismatch);
        if (!retired) return fail(Status::digest_retirement);

        const auto complete = candidate_.charge();
        const auto retained = Arena::add(retained_base_,capacities_);
        const auto stage = Arena::add(stage_base_,capacities_);
        if (!complete.valid || !complete.ready || complete.chunks != expected_chunks_ ||
            complete.logical_size != expected_chunks_*chunk_bytes ||
            complete.object_bytes != retained_base_ ||
            complete.record_capacity_bytes != capacities_ ||
            !retained || !stage || complete.retained_bytes != *retained)
            return fail(Status::record);
        if (*retained >= retained_exclusive_) return fail(Status::quota);
        if (*stage > named_stage_limit_) return fail(Status::staging_quota);
        // Final nonthrowing publication. The target was empty; no old owner
        // is loaned or hidden behind this operation. No fallible step follows.
        target.chunks_.swap(candidate_.chunks_);
        target.count_ = expected_chunks_;
        candidate_.count_ = 0U;
        state_ = State::published;
        return Status::published;
    }

    [[nodiscard]] Status abort() noexcept {
        if (state_ != State::open) return Status::state;
        return fail(Status::aborted);
    }

private:
    Arena candidate_{};
    DigestProvider provider_{};
    ArenaIngestDigest expected_digest_{};
    State state_{State::empty};
    Status first_failure_{Status::none};
    bool provider_touched_{};
    bool provider_retirement_known_{true};
    std::size_t expected_chunks_{}, formed_{}, capacities_{};
    std::size_t retained_base_{}, stage_base_{}, retained_exclusive_{};
    std::size_t named_stage_limit_{}, named_scratch_limit_{}, provider_declared_bytes_{};

    [[nodiscard]] static constexpr bool valid_extent(std::size_t n) noexcept {
        return n != 0U && n <= max_bytes && n%chunk_bytes == 0U;
    }
    [[nodiscard]] static constexpr std::optional<std::size_t>
    stage_base(std::size_t n) noexcept {
        if (n == 0U || n > max_chunks) return std::nullopt;
        const auto owner = Arena::add(sizeof(Arena),sizeof(BasicFreshArenaIngest));
        const auto objects = owner ? Arena::add(*owner,n*sizeof(Chunk)) : std::nullopt;
        const auto input = objects ? Arena::add(*objects,chunk_bytes) : std::nullopt;
        const auto digest = input ? Arena::add(*input,sizeof(ArenaIngestDigest)) : std::nullopt;
        return digest ? Arena::add(*digest,provider_named_cap) : std::nullopt;
    }
    [[nodiscard]] static bool intersects(const void* a,const void* az,
                                         const void* b,const void* bz) noexcept {
        const std::less<const void*> less{};
        return less(a,bz) && less(b,az);
    }
    [[nodiscard]] bool overlaps_builder(View source,const WriteScratch& work) const noexcept {
        return intersects(this,this+1,&work,&work+1) ||
            (!source.empty() &&
             (intersects(source.data(),source.data()+source.size(),this,this+1) ||
              intersects(source.data(),source.data()+source.size(),&work,&work+1)));
    }
    [[nodiscard]] bool retire_provider() noexcept {
        if (!provider_touched_) return provider_retirement_known_;
        provider_touched_ = false; // no retry on an uncertain original result
        provider_retirement_known_ = provider_.retire();
        return provider_retirement_known_;
    }
    [[nodiscard]] Status fail(Status why) noexcept {
        if (state_ != State::empty && state_ != State::open) return why;
        first_failure_ = why;
        (void)retire_provider();
        candidate_.chunks_.reset();
        candidate_.count_ = 0U;
        formed_ = capacities_ = 0U;
        state_ = State::failed;
        return why;
    }
    [[nodiscard]] static Status from_chunk(Chunk::Status code) noexcept {
        switch (Arena::from_chunk(code)) {
        case Arena::Status::extent: return Status::extent;
        case Arena::Status::overlap: return Status::overlap;
        case Arena::Status::scratch_quota: return Status::scratch_quota;
        case Arena::Status::staging_quota: return Status::staging_quota;
        case Arena::Status::quota: return Status::quota;
        case Arena::Status::allocation: return Status::allocation;
        case Arena::Status::profile: return Status::profile;
        case Arena::Status::exhausted: return Status::exhausted;
        default: return Status::record;
        }
    }
};
} // namespace flitzram::experimental::adaptive_page
