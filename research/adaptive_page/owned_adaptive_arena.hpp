#pragma once

// Original process-owned bounded adaptive arena. No external serialized
// format, persistence, system memory replacement or concurrent access.
// Caller spans must describe valid live byte ranges and access is serialized.
#include "owned_adaptive_buffer.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <new>
#include <optional>

namespace flitzram::experimental::adaptive_page {
class AnchoredAdaptiveArena final {
public:
    using Chunk = AnchoredAdaptiveBuffer;
    using WriteScratch = Chunk::WriteScratch;
    static constexpr std::size_t chunk_bytes = Chunk::logical_bytes;
    static constexpr std::size_t max_chunks = 256U;
    static constexpr std::size_t max_bytes = max_chunks * chunk_bytes;
    static constexpr std::size_t max_read_bytes = chunk_bytes;
    static_assert(chunk_bytes == 65536U && max_bytes == 16U*1024U*1024U);
    static_assert(max_chunks <= (std::numeric_limits<std::size_t>::max)() / sizeof(Chunk));

    enum class Status { stored, restored, extent, overlap, scratch_quota,
                        staging_quota, quota, allocation, profile, record,
                        uninitialized, exhausted };
    struct Charge {
        bool valid, ready;
        std::size_t chunks, logical_size, object_bytes, record_capacity_bytes, retained_bytes;
    };
    struct ReadScratch {
        Chunk::ReadScratch chunk{};
        std::array<Octet, max_read_bytes> staged{};
    };

    AnchoredAdaptiveArena() = default;
    AnchoredAdaptiveArena(const AnchoredAdaptiveArena&) = delete;
    AnchoredAdaptiveArena& operator=(const AnchoredAdaptiveArena&) = delete;
    AnchoredAdaptiveArena(AnchoredAdaptiveArena&&) = delete;
    AnchoredAdaptiveArena& operator=(AnchoredAdaptiveArena&&) = delete;

    [[nodiscard]] static constexpr std::size_t named_write_scratch_bytes() noexcept {
        return sizeof(WriteScratch);
    }
    [[nodiscard]] static constexpr std::size_t named_read_scratch_bytes() noexcept {
        return sizeof(ReadScratch);
    }
    // Inclusive named stage admission before the first candidate chunk:
    // exact current retained charge, all new chunk objects, one temporary
    // array owner and the existing full-chunk nested staging request.
    // Later chunks must also charge all earlier candidate actual capacities.
    // Separate named scratch and allocator/OS overhead are not included here.
    [[nodiscard]] static constexpr std::optional<std::size_t>
    minimum_named_stage_bytes(std::size_t current_retained, std::size_t new_count) noexcept {
        if (new_count == 0U || new_count > max_chunks || current_retained < sizeof(AnchoredAdaptiveArena))
            return std::nullopt;
        const auto units = add(current_retained, new_count * sizeof(Chunk));
        if (!units) return std::nullopt;
        const auto owner = add(*units, sizeof(Storage));
        const auto nested = Chunk::named_stage_request_bytes(0U, chunk_bytes);
        if (!owner || !nested) return std::nullopt;
        return add(*owner, *nested);
    }

    [[nodiscard]] Charge charge() const noexcept {
        if (count_ > max_chunks || static_cast<bool>(chunks_) != (count_ != 0U))
            return invalid_charge();
        const auto base = add(sizeof(*this), count_ * sizeof(Chunk));
        if (!base) return invalid_charge();
        std::size_t records = 0U;
        for (std::size_t i = 0U; i < count_; ++i) {
            const auto c = chunks_[i].charge();
            if (!valid_chunk(c)) return invalid_charge();
            const auto next = add(records, c.record_capacity_bytes);
            if (!next) return invalid_charge();
            records = *next;
        }
        const auto total = add(*base, records);
        if (!total) return invalid_charge();
        return {true, count_ != 0U, count_, count_ * chunk_bytes, *base, records, *total};
    }

    // Replace the entire arena as one transaction. Allocate a distinct
    // array only after the fixed object and first nested stage admission.
    // The existing arena remains immutable/live until all candidate chunks
    // have independently succeeded under the translated strict retained
    // quota and remaining inclusive named stage budget. No partial commit.
    [[nodiscard]] Status put_all_below(View source, WriteScratch& work,
                                       std::size_t retained_exclusive,
                                       std::size_t named_scratch_limit,
                                       std::size_t named_stage_limit) noexcept {
        if (source.empty() || source.size() > max_bytes || source.size() % chunk_bytes != 0U)
            return Status::extent;
        if (named_scratch_limit < sizeof(work)) return Status::scratch_quota;
        if (external_overlap(source, work)) return Status::overlap;
        const auto before = charge();
        if (!before.valid) return Status::record;

        const auto n = source.size() / chunk_bytes;
        const auto objects = n * sizeof(Chunk);
        const auto base = add(sizeof(*this), objects);
        if (!base) return Status::record;
        if (*base >= retained_exclusive) return Status::quota;
        const auto minimum = minimum_named_stage_bytes(before.retained_bytes, n);
        if (!minimum || *minimum > named_stage_limit) return Status::staging_quota;
        const auto old_plus_objects = add(before.retained_bytes, objects);
        if (!old_plus_objects) return Status::staging_quota;
        const auto stage_base = add(*old_plus_objects, sizeof(Storage));
        const auto nested = Chunk::named_stage_request_bytes(0U, chunk_bytes);
        if (!stage_base || !nested) return Status::staging_quota;

        Storage candidate;
        try {
            candidate = std::make_unique<Chunk[]>(n);
        } catch (const std::bad_alloc&) {
            return Status::allocation;
        } catch (...) {
            return Status::record;
        }
        std::size_t formed = 0U;
        for (std::size_t i = 0U; i < n; ++i) {
            const auto retained_so_far = add(*base, formed);
            if (!retained_so_far || *retained_so_far >= retained_exclusive)
                return Status::quota;
            const auto stage_so_far = add(*stage_base, formed);
            if (!stage_so_far || *stage_so_far > named_stage_limit ||
                *nested > named_stage_limit - *stage_so_far)
                return Status::staging_quota;
            const auto room = retained_exclusive - *retained_so_far;
            // Each candidate chunk object is already charged in base.
            // Translate the caller's remaining capacity into this chunk's
            // own exclusive object+records quota without double charging.
            const auto local_exclusive = add(sizeof(Chunk), room);
            if (!local_exclusive) return Status::quota;
            const auto code = candidate[i].put_below(source.subspan(i*chunk_bytes, chunk_bytes),
                work, *local_exclusive, Chunk::named_write_scratch_bytes(),
                named_stage_limit - *stage_so_far);
            if (code != Chunk::Status::stored) return from_chunk(code);
            const auto current = candidate[i].charge();
            if (!valid_chunk(current)) return Status::record;
            if (current.record_capacity_bytes >= room) return Status::quota;
            if (current.record_capacity_bytes > named_stage_limit - *stage_so_far)
                return Status::staging_quota;
            const auto next = add(formed, current.record_capacity_bytes);
            if (!next) return Status::record;
            formed = *next;
        }
        // Check the final exact summed capacities before any publication.
        std::size_t checked = 0U;
        for (std::size_t i = 0U; i < n; ++i) {
            const auto c = candidate[i].charge();
            if (!valid_chunk(c)) return Status::record;
            const auto next = add(checked, c.record_capacity_bytes);
            if (!next) return Status::record;
            checked = *next;
        }
        const auto retained = add(*base, checked);
        const auto stage = add(*stage_base, checked);
        if (checked != formed || !retained || !stage) return Status::record;
        if (*retained >= retained_exclusive) return Status::quota;
        if (*stage > named_stage_limit) return Status::staging_quota;
        // Publication is two nonthrowing serialized assignments. No
        // fallible step follows; candidate now owns the old array to retire.
        chunks_.swap(candidate);
        count_ = n;
        return Status::stored;
    }

    // Read up to 64 KiB, including two adjacent chunks. Restore into one
    // private arena-wide staged destination before touching caller output.
    [[nodiscard]] Status read_into(std::size_t offset, Output out, ReadScratch& work,
                                   std::size_t named_scratch_limit) const noexcept {
        if (out.empty() || out.size() > max_read_bytes) return Status::extent;
        if (count_ == 0U) return Status::uninitialized;
        const auto c = charge();
        if (!c.valid) return Status::record;
        if (offset >= c.logical_size || out.size() > c.logical_size - offset)
            return Status::extent;
        if (named_scratch_limit < sizeof(work)) return Status::scratch_quota;
        if (external_overlap(View{out}, work)) return Status::overlap;
        std::size_t done = 0U;
        while (done < out.size()) {
            const auto at = offset + done;
            const auto index = at / chunk_bytes;
            const auto inside = at % chunk_bytes;
            const auto take = (std::min)(out.size() - done, chunk_bytes - inside);
            const auto code = chunks_[index].read_into(inside,
                Output{work.staged}.subspan(done, take), work.chunk,
                Chunk::named_read_scratch_bytes());
            if (code != Chunk::Status::restored) return from_chunk(code);
            done += take;
        }
        std::memcpy(out.data(), work.staged.data(), out.size());
        return Status::restored;
    }

private:
    template<class> friend class BasicFreshArenaIngest; // Closed fresh-owner staging only.
    using Storage = std::unique_ptr<Chunk[]>;
    Storage chunks_{};
    std::size_t count_{};

    [[nodiscard]] static constexpr std::optional<std::size_t> add(std::size_t a,
                                                                   std::size_t b) noexcept {
        if (b > (std::numeric_limits<std::size_t>::max)() - a) return std::nullopt;
        return a+b;
    }
    [[nodiscard]] static bool valid_chunk(const Chunk::Charge& c) noexcept {
        const auto total = add(sizeof(Chunk), c.record_capacity_bytes);
        return c.valid && c.ready && c.object_bytes == sizeof(Chunk) &&
               c.logical_size == chunk_bytes && total && *total == c.retained_bytes;
    }
    [[nodiscard]] Charge invalid_charge() const noexcept {
        return {false, false, 0U, 0U, sizeof(*this), 0U, 0U};
    }
    template<class Scratch>
    [[nodiscard]] bool external_overlap(View span, const Scratch& work) const noexcept {
        const std::less<const void*> less{};
        const auto intersects = [&](const void* a, const void* az,
                                    const void* b, const void* bz) noexcept {
            return less(a,bz) && less(b,az);
        };
        if (intersects(this,this+1,&work,&work+1) ||
            (!span.empty() &&
             (intersects(span.data(),span.data()+span.size(),this,this+1) ||
              intersects(span.data(),span.data()+span.size(),&work,&work+1))))
            return true;
        // Every existing chunk checks its own enclosing metadata and actual
        // live records using the established private A4 alias guard.
        if (count_ > max_chunks || static_cast<bool>(chunks_) != (count_ != 0U))
            return true;
        for (std::size_t i = 0U; i < count_; ++i)
            if (chunks_[i].overlaps_external(span,work)) return true;
        return false;
    }
    [[nodiscard]] static Status from_chunk(Chunk::Status value) noexcept {
        switch (value) {
        case Chunk::Status::stored: return Status::stored;
        case Chunk::Status::restored: return Status::restored;
        case Chunk::Status::extent: return Status::extent;
        case Chunk::Status::overlap: return Status::overlap;
        case Chunk::Status::scratch_quota: return Status::scratch_quota;
        case Chunk::Status::staging_quota: return Status::staging_quota;
        case Chunk::Status::quota: return Status::quota;
        case Chunk::Status::allocation: return Status::allocation;
        case Chunk::Status::profile: return Status::profile;
        case Chunk::Status::record: return Status::record;
        case Chunk::Status::uninitialized: return Status::uninitialized;
        case Chunk::Status::exhausted: return Status::exhausted;
        }
        return Status::record;
    }
};
} // namespace flitzram::experimental::adaptive_page
