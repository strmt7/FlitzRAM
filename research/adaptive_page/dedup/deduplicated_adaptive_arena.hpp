#pragma once

// Original process-owned immutable duplicate-chunk arena. The existing
// adaptive format, public owner types, streaming ingestion, and defaults
// remain unchanged. Caller spans are valid live ranges, immutable during
// admission, and all access is serialized. No shared mutable records.
#include "owned_adaptive_buffer.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <type_traits>
#include <utility>

namespace flitzram::experimental::adaptive_page {
namespace dedup_detail {
inline constexpr std::size_t map_extent = 256U;
inline constexpr std::size_t probe_limit = 4U;
inline constexpr std::array<std::size_t, 8U> sampled_offsets{0U, 1U, 4095U, 4096U, 32767U, 32768U, 65534U, 65535U};

[[nodiscard]] inline bool canonical_map(std::span<const Octet> map, std::size_t logical, std::size_t unique,
                                        bool has_records) noexcept {
    if (map.size() != map_extent || logical > map_extent || unique > logical || has_records != (unique != 0U) ||
        (logical == 0U) != (unique == 0U))
        return false;
    std::size_t next = 0U;
    for (std::size_t i = 0U; i < logical; ++i) {
        const auto value = static_cast<std::size_t>(map[i]);
        if (value >= unique || value > next)
            return false;
        if (value == next)
            ++next;
    }
    if (next != unique)
        return false;
    return std::all_of(map.begin() + static_cast<std::ptrdiff_t>(logical), map.end(),
                       [](Octet value) noexcept { return value == 0U; });
}

// Caller has already admitted exactly one complete 64 KiB chunk.
// This is only an inexpensive rejection key, never an equality proof.
[[nodiscard]] inline std::optional<std::uint64_t> sample_key(View chunk) noexcept {
    if (chunk.size() != 65536U)
        return std::nullopt;
    std::uint64_t key = 0U;
    for (std::size_t i = 0U; i < sampled_offsets.size(); ++i)
        key |= static_cast<std::uint64_t>(chunk[sampled_offsets[i]]) << (8U * i);
    return key;
}
}  // namespace dedup_detail

class DeduplicatedAdaptiveArena final {
  public:
    using Chunk = AnchoredAdaptiveBuffer;
    static constexpr std::size_t chunk_bytes = Chunk::logical_bytes;
    static constexpr std::size_t max_chunks = dedup_detail::map_extent;
    static constexpr std::size_t max_bytes = max_chunks * chunk_bytes;
    static constexpr std::size_t max_read_bytes = chunk_bytes;
    static_assert(chunk_bytes == 65536U && max_bytes == 16U * 1024U * 1024U);
    static_assert(max_chunks - 1U <= (std::numeric_limits<Octet>::max)());
    static_assert(max_chunks <= (std::numeric_limits<std::size_t>::max)() / sizeof(Chunk));
    static_assert(std::is_nothrow_destructible_v<Chunk>);

    enum class Status {
        stored,
        restored,
        extent,
        overlap,
        scratch_quota,
        staging_quota,
        quota,
        allocation,
        profile,
        record,
        uninitialized,
        exhausted
    };
    struct Charge {
        bool valid, ready;
        std::size_t logical_chunks, unique_chunks, logical_size, object_bytes, record_capacity_bytes, retained_bytes;
    };
    struct PutResult {
        Status status;
        std::size_t logical_chunks{}, unique_chunks{}, key_checks{}, full_comparisons{}, formed_unique{};
    };
    struct WriteScratch {
        Chunk::WriteScratch chunk{};
        std::array<std::uint64_t, max_chunks> keys{};
        std::array<Octet, max_chunks> representatives{};
    };
    struct ReadScratch {
        Chunk::ReadScratch chunk{};
        std::array<Octet, max_read_bytes> staged{};
    };

    DeduplicatedAdaptiveArena() = default;
    DeduplicatedAdaptiveArena(const DeduplicatedAdaptiveArena&) = delete;
    DeduplicatedAdaptiveArena& operator=(const DeduplicatedAdaptiveArena&) = delete;
    DeduplicatedAdaptiveArena(DeduplicatedAdaptiveArena&&) = delete;
    DeduplicatedAdaptiveArena& operator=(DeduplicatedAdaptiveArena&&) = delete;

    [[nodiscard]] static constexpr std::size_t named_write_scratch_bytes() noexcept {
        return sizeof(WriteScratch);
    }
    [[nodiscard]] static constexpr std::size_t named_read_scratch_bytes() noexcept {
        return sizeof(ReadScratch);
    }
    // Inclusive named lower bound, excluding the separately admitted scratch
    // and entire immutable caller source. Existing owner and complete private
    // Storage metadata (including its map) are charged exactly once.
    [[nodiscard]] static constexpr std::optional<std::size_t>
    minimum_named_stage_bytes(std::size_t old_retained, std::size_t unique_count) noexcept {
        if (old_retained < sizeof(DeduplicatedAdaptiveArena) || unique_count == 0U || unique_count > max_chunks)
            return std::nullopt;
        const auto base = stage_base(old_retained, unique_count);
        const auto nested = Chunk::named_stage_request_bytes(0U, chunk_bytes);
        if (!base || !nested)
            return std::nullopt;
        return add(*base, *nested);
    }

    [[nodiscard]] Charge charge() const noexcept {
        return charge_storage(storage_);
    }
    // Read-only research observation, not a record pointer or persistent ID.
    [[nodiscard]] std::optional<std::size_t> representative_index(std::size_t logical_index) const noexcept {
        const auto current = charge();
        if (!current.valid || logical_index >= current.logical_chunks)
            return std::nullopt;
        return static_cast<std::size_t>(storage_.map[logical_index]);
    }

    // One whole immutable replacement transaction. The first, allocation-free
    // census scans prior representatives in introduction order, testing only
    // matching sample keys and at most four complete comparisons per chunk.
    // A cap miss retains another distinct object, never a false alias.
    [[nodiscard]] PutResult put_all_below(View source, WriteScratch& work, std::size_t retained_exclusive,
                                          std::size_t named_scratch_limit, std::size_t named_stage_limit) noexcept {
        PutResult outcome{Status::extent};
        const auto failure = [&](Status status) noexcept {
            outcome.status = status;
            return outcome;
        };
        if (source.empty() || source.size() > max_bytes || source.size() % chunk_bytes != 0U)
            return failure(Status::extent);
        if (named_scratch_limit < sizeof(work))
            return failure(Status::scratch_quota);
        const auto old = charge();
        if (!old.valid)
            return failure(Status::record);
        if (external_overlap(source, work))
            return failure(Status::overlap);

        const auto unavoidable = add(sizeof(*this), sizeof(Chunk));
        if (!unavoidable || *unavoidable >= retained_exclusive)
            return failure(Status::quota);
        const auto first_minimum = minimum_named_stage_bytes(old.retained_bytes, 1U);
        if (!first_minimum || *first_minimum > named_stage_limit)
            return failure(Status::staging_quota);

        Storage candidate;
        const auto logical = source.size() / chunk_bytes;
        candidate.logical_count = logical;
        outcome.logical_chunks = logical;
        for (std::size_t i = 0U; i < logical; ++i) {
            const auto body = source.subspan(i * chunk_bytes, chunk_bytes);
            const auto sampled = dedup_detail::sample_key(body);
            if (!sampled)
                return failure(Status::record);
            const auto key = *sampled;
            std::size_t probes = 0U;
            std::size_t chosen = candidate.unique_count;
            for (std::size_t u = 0U; u < candidate.unique_count; ++u) {
                ++outcome.key_checks;
                if (work.keys[u] != key)
                    continue;
                ++probes;
                ++outcome.full_comparisons;
                const auto representative = static_cast<std::size_t>(work.representatives[u]);
                const auto prior = source.subspan(representative * chunk_bytes, chunk_bytes);
                if (std::memcmp(body.data(), prior.data(), chunk_bytes) == 0) {
                    chosen = u;
                    break;
                }
                if (probes == dedup_detail::probe_limit)
                    break;
            }
            if (chosen == candidate.unique_count) {
                if (candidate.unique_count >= max_chunks)
                    return failure(Status::record);
                work.keys[chosen] = key;
                work.representatives[chosen] = static_cast<Octet>(i);
                ++candidate.unique_count;
            }
            candidate.map[i] = static_cast<Octet>(chosen);
        }
        outcome.unique_chunks = candidate.unique_count;
        // Census map is already canonical; actual record pointer is not
        // allocated yet. Check geometry using the intended nonempty state.
        if (!dedup_detail::canonical_map(candidate.map, logical, candidate.unique_count, true))
            return failure(Status::record);

        const auto objects = candidate.unique_count * sizeof(Chunk);
        const auto retained_base = add(sizeof(*this), objects);
        const auto current_stage = stage_base(old.retained_bytes, candidate.unique_count);
        const auto nested = Chunk::named_stage_request_bytes(0U, chunk_bytes);
        const auto exact_minimum = minimum_named_stage_bytes(old.retained_bytes, candidate.unique_count);
        if (!retained_base || *retained_base >= retained_exclusive)
            return failure(Status::quota);
        if (!current_stage || !nested || !exact_minimum || *exact_minimum > named_stage_limit)
            return failure(Status::staging_quota);

        try {
            candidate.records = std::make_unique<Chunk[]>(candidate.unique_count);
        } catch (const std::bad_alloc&) {
            return failure(Status::allocation);
        } catch (...) {
            return failure(Status::record);
        }
        std::size_t formed_capacity = 0U;
        for (std::size_t u = 0U; u < candidate.unique_count; ++u) {
            const auto retained_so_far = add(*retained_base, formed_capacity);
            if (!retained_so_far || *retained_so_far >= retained_exclusive)
                return failure(Status::quota);
            const auto stage_so_far = add(*current_stage, formed_capacity);
            if (!stage_so_far || *stage_so_far > named_stage_limit || *nested > named_stage_limit - *stage_so_far)
                return failure(Status::staging_quota);
            const auto room = retained_exclusive - *retained_so_far;
            // Unique candidate Chunk object already charged in retained_base.
            const auto local_exclusive = add(sizeof(Chunk), room);
            if (!local_exclusive)
                return failure(Status::quota);
            const auto representative = static_cast<std::size_t>(work.representatives[u]);
            if (representative >= logical || static_cast<std::size_t>(candidate.map[representative]) != u)
                return failure(Status::record);
            const auto code = candidate.records[u].put_below(
                source.subspan(representative * chunk_bytes, chunk_bytes), work.chunk, *local_exclusive,
                Chunk::named_write_scratch_bytes(), named_stage_limit - *stage_so_far);
            if (code != Chunk::Status::stored)
                return failure(from_chunk(code));
            const auto current = candidate.records[u].charge();
            if (!valid_chunk(current))
                return failure(Status::record);
            if (current.record_capacity_bytes >= room)
                return failure(Status::quota);
            if (current.record_capacity_bytes > named_stage_limit - *stage_so_far)
                return failure(Status::staging_quota);
            const auto next = add(formed_capacity, current.record_capacity_bytes);
            if (!next)
                return failure(Status::record);
            formed_capacity = *next;
            ++outcome.formed_unique;
        }

        // Reobserve the exact complete candidate as a single immutable owner.
        // No lower wire extent or assumed allocator size substitutes for its
        // actual retained record capacities.
        const auto checked = charge_storage(candidate);
        const auto final_stage = add(*current_stage, formed_capacity);
        if (!checked.valid || !checked.ready || checked.object_bytes != *retained_base ||
            checked.record_capacity_bytes != formed_capacity || !final_stage)
            return failure(Status::record);
        if (checked.retained_bytes >= retained_exclusive)
            return failure(Status::quota);
        if (*final_stage > named_stage_limit)
            return failure(Status::staging_quota);
        // Serialized nonthrowing swap; the former owner remains live through
        // every fallible step, and candidate now exclusively retires it.
        storage_.swap(candidate);
        outcome.status = Status::stored;
        return outcome;
    }

    // Restore one or two logical chunks via one direct map index each.
    // Keep every restored byte private until all requested restores succeed.
    [[nodiscard]] Status read_into(std::size_t offset, Output out, ReadScratch& work,
                                   std::size_t named_scratch_limit) const noexcept {
        if (out.empty() || out.size() > max_read_bytes)
            return Status::extent;
        const auto before = charge();
        if (!before.valid)
            return Status::record;
        if (!before.ready)
            return Status::uninitialized;
        if (offset >= before.logical_size || out.size() > before.logical_size - offset)
            return Status::extent;
        if (named_scratch_limit < sizeof(work))
            return Status::scratch_quota;
        if (external_overlap(View{out}, work))
            return Status::overlap;
        std::size_t done = 0U;
        while (done < out.size()) {
            const auto at = offset + done;
            const auto logical_index = at / chunk_bytes;
            const auto inside = at % chunk_bytes;
            const auto take = (std::min)(out.size() - done, chunk_bytes - inside);
            const auto unique_index = static_cast<std::size_t>(storage_.map[logical_index]);
            const auto code = storage_.records[unique_index].read_into(inside, Output{work.staged}.subspan(done, take),
                                                                       work.chunk, Chunk::named_read_scratch_bytes());
            if (code != Chunk::Status::restored)
                return from_chunk(code);
            done += take;
        }
        std::memcpy(out.data(), work.staged.data(), out.size());
        return Status::restored;
    }

  private:
    struct Storage {
        std::unique_ptr<Chunk[]> records{};
        std::size_t logical_count{}, unique_count{};
        std::array<Octet, max_chunks> map{};

        void swap(Storage& other) noexcept {
            records.swap(other.records);
            std::swap(logical_count, other.logical_count);
            std::swap(unique_count, other.unique_count);
            map.swap(other.map);
        }
    };
    Storage storage_{};

    [[nodiscard]] static constexpr std::optional<std::size_t> add(std::size_t a, std::size_t b) noexcept {
        if (b > (std::numeric_limits<std::size_t>::max)() - a)
            return std::nullopt;
        return a + b;
    }
    [[nodiscard]] static constexpr std::optional<std::size_t> stage_base(std::size_t old, std::size_t unique) noexcept {
        const auto objects = add(old, unique * sizeof(Chunk));
        if (!objects)
            return std::nullopt;
        return add(*objects, sizeof(Storage));
    }
    [[nodiscard]] static bool valid_chunk(const Chunk::Charge& c) noexcept {
        const auto total = add(sizeof(Chunk), c.record_capacity_bytes);
        return c.valid && c.ready && c.object_bytes == sizeof(Chunk) && c.logical_size == chunk_bytes && total &&
               *total == c.retained_bytes;
    }
    [[nodiscard]] Charge invalid_charge() const noexcept {
        return {false, false, 0U, 0U, 0U, sizeof(*this), 0U, 0U};
    }
    [[nodiscard]] Charge charge_storage(const Storage& state) const noexcept {
        if (!dedup_detail::canonical_map(state.map, state.logical_count, state.unique_count,
                                         static_cast<bool>(state.records)))
            return invalid_charge();
        const auto objects = add(sizeof(*this), state.unique_count * sizeof(Chunk));
        if (!objects)
            return invalid_charge();
        std::size_t records = 0U;
        for (std::size_t u = 0U; u < state.unique_count; ++u) {
            const auto current = state.records[u].charge();
            if (!valid_chunk(current))
                return invalid_charge();
            const auto next = add(records, current.record_capacity_bytes);
            if (!next)
                return invalid_charge();
            records = *next;
        }
        const auto total = add(*objects, records);
        if (!total)
            return invalid_charge();
        return {true,
                state.logical_count != 0U,
                state.logical_count,
                state.unique_count,
                state.logical_count * chunk_bytes,
                *objects,
                records,
                *total};
    }
    template <class Scratch> [[nodiscard]] bool external_overlap(View span, const Scratch& work) const noexcept {
        const std::less<const void*> less{};
        const auto intersects = [&](const void* a, const void* az, const void* b, const void* bz) noexcept {
            return less(a, bz) && less(b, az);
        };
        if (intersects(this, this + 1, &work, &work + 1) ||
            (!span.empty() && (intersects(span.data(), span.data() + span.size(), this, this + 1) ||
                               intersects(span.data(), span.data() + span.size(), &work, &work + 1))))
            return true;
        // Guard actual live Chunk objects and existing live record spans;
        // spare record capacity is separately charged, not exposed memory.
        for (std::size_t u = 0U; u < storage_.unique_count; ++u)
            if (storage_.records[u].overlaps_external(span, work))
                return true;
        return false;
    }
    [[nodiscard]] static Status from_chunk(Chunk::Status status) noexcept {
        switch (status) {
        case Chunk::Status::stored:
            return Status::stored;
        case Chunk::Status::restored:
            return Status::restored;
        case Chunk::Status::extent:
            return Status::extent;
        case Chunk::Status::overlap:
            return Status::overlap;
        case Chunk::Status::scratch_quota:
            return Status::scratch_quota;
        case Chunk::Status::staging_quota:
            return Status::staging_quota;
        case Chunk::Status::quota:
            return Status::quota;
        case Chunk::Status::allocation:
            return Status::allocation;
        case Chunk::Status::profile:
            return Status::profile;
        case Chunk::Status::record:
            return Status::record;
        case Chunk::Status::uninitialized:
            return Status::uninitialized;
        case Chunk::Status::exhausted:
            return Status::exhausted;
        }
        return Status::record;
    }
};
}  // namespace flitzram::experimental::adaptive_page
