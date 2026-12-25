#pragma once

// Original bounded app-owned 64 KiB buffer over the independent anchored
// pair pool. No process-wide or OS memory replacement, persistence or new
// serialized format. Callers serialize all access and supply live spans.
#include "owned_adaptive_page.hpp"

#include <array>
#include <cstddef>
#include <cstring>
#include <functional>
#include <limits>
#include <optional>
#include <span>
#include <type_traits>

namespace flitzram::experimental::adaptive_page {
class AnchoredAdaptiveBuffer final {
public:
    using Pool = AnchoredAdaptivePagePool;
    static constexpr std::size_t logical_bytes = Pool::logical_page_count * page_bytes;
    static constexpr std::size_t pair_bytes = 2U * page_bytes;
    static_assert(logical_bytes == 65536U && Pool::pair_count == 8U);
    static_assert(std::is_nothrow_copy_assignable_v<Pool::Ticket> &&
                  std::is_nothrow_copy_assignable_v<Pool::BatchEntry>);
    enum class Status { stored, restored, extent, overlap, scratch_quota,
                        staging_quota, quota, allocation, profile, record,
                        uninitialized, exhausted };
    struct Charge {
        bool valid, ready;
        std::size_t object_bytes, record_capacity_bytes, retained_bytes, logical_size;
    };
    struct ReadScratch {
        Pool::RestoreScratch decode{};
        std::array<Octet, logical_bytes> staged{};
    };
    struct WriteScratch {
        Pool::WriterScratch encode{};
        Pool::RestoreScratch decode{};
        std::array<Octet, logical_bytes> staged{};
        std::array<Pool::BatchEntry, Pool::pair_count> descriptors{};
    };

    AnchoredAdaptiveBuffer() = default;
    AnchoredAdaptiveBuffer(const AnchoredAdaptiveBuffer&) = delete;
    AnchoredAdaptiveBuffer& operator=(const AnchoredAdaptiveBuffer&) = delete;
    AnchoredAdaptiveBuffer(AnchoredAdaptiveBuffer&&) = delete;
    AnchoredAdaptiveBuffer& operator=(AnchoredAdaptiveBuffer&&) = delete;

    [[nodiscard]] static constexpr std::size_t named_read_scratch_bytes() noexcept {
        return sizeof(ReadScratch);
    }
    [[nodiscard]] static constexpr std::size_t named_write_scratch_bytes() noexcept {
        return sizeof(WriteScratch);
    }
    [[nodiscard]] static constexpr std::optional<std::size_t>
    named_stage_request_bytes(std::size_t offset, std::size_t length) noexcept {
        if (!valid_range(offset, length)) return std::nullopt;
        return Pool::named_batch_stage_request_bytes(last_pair(offset, length) -
                                                     offset / pair_bytes + 1U);
    }

    [[nodiscard]] Charge charge() const noexcept {
        const auto c = pool_.charge();
        if (!c.valid || c.object_bytes != sizeof(Pool) ||
            c.live_pairs != (ready_ ? Pool::pair_count : 0U) ||
            c.record_capacity_bytes > (std::numeric_limits<std::size_t>::max)() - sizeof(*this))
            return {false, ready_, sizeof(*this), 0U, 0U, 0U};
        // The entire pool, private tickets and padding are already in the
        // wrapper's object. Charge actual retained record capacity once.
        return {true, ready_, sizeof(*this), c.record_capacity_bytes,
                sizeof(*this) + c.record_capacity_bytes, ready_ ? logical_bytes : 0U};
    }

    // Initialize or replace the entire buffer as one pool transaction.
    // The strictly exclusive retained bound covers this whole wrapper,
    // including private tickets and other metadata. Old storage is live
    // until the successful underlying nonthrowing commit.
    [[nodiscard]] Status put_below(View source, WriteScratch& work,
                                   std::size_t retained_exclusive,
                                   std::size_t named_scratch_limit,
                                   std::size_t named_stage_limit) noexcept {
        if (source.size() != logical_bytes) return Status::extent;
        const auto admitted = write_admission(source, work, Pool::pair_count,
            retained_exclusive, named_scratch_limit, named_stage_limit);
        if (admitted != Status::stored) return admitted;
        if (!prepare_requests(0U, Pool::pair_count, source, work)) return Status::exhausted;
        return publish(0U, Pool::pair_count, work, retained_exclusive, named_stage_limit);
    }

    // Stage every requested complete page before the first outward byte.
    // A failed restore can dirty scratch but must not modify caller output.
    [[nodiscard]] Status read_into(std::size_t offset, Output out, ReadScratch& work,
                                   std::size_t named_scratch_limit) const noexcept {
        if (!valid_range(offset, out.size())) return Status::extent;
        if (!ready_) return Status::uninitialized;
        if (named_scratch_limit < sizeof(work)) return Status::scratch_quota;
        if (overlaps_external(View{out}, work)) return Status::overlap;
        if (!charge().valid) return Status::record;
        const auto first = offset / page_bytes;
        const auto last = (offset + out.size() - 1U) / page_bytes;
        for (auto page = first; page <= last; ++page) {
            auto dst = Output{work.staged}.subspan(page * page_bytes, page_bytes);
            const auto code = (page & 1U) != 0U ?
                pool_.copy_target_into(tickets_[page / 2U], work.decode, dst,
                                       Pool::named_restore_scratch_bytes()) :
                pool_.copy_anchor_into(tickets_[page / 2U], work.decode, dst,
                                       Pool::named_restore_scratch_bytes());
            if (code != Pool::Status::restored) return from_pool(code);
        }
        std::memcpy(out.data(), work.staged.data() + offset, out.size());
        return Status::restored;
    }

    // Restore both full pages of each touched pair, overlay only the
    // requested bytes in private scratch, then publish one real batch.
    // No earlier pair is replaced if any later candidate is refused.
    [[nodiscard]] Status write_below(std::size_t offset, View source, WriteScratch& work,
                                     std::size_t retained_exclusive,
                                     std::size_t named_scratch_limit,
                                     std::size_t named_stage_limit) noexcept {
        if (!valid_range(offset, source.size())) return Status::extent;
        if (!ready_) return Status::uninitialized;
        const auto first = offset / pair_bytes;
        const auto count = last_pair(offset, source.size()) - first + 1U;
        const auto admitted = write_admission(source, work, count,
            retained_exclusive, named_scratch_limit, named_stage_limit);
        if (admitted != Status::stored) return admitted;
        for (std::size_t j = 0U; j < count; ++j) {
            const auto index = first + j;
            auto pair = Output{work.staged}.subspan(index * pair_bytes, pair_bytes);
            auto code = pool_.copy_anchor_into(tickets_[index], work.decode,
                pair.first(page_bytes), Pool::named_restore_scratch_bytes());
            if (code != Pool::Status::restored) return from_pool(code);
            code = pool_.copy_target_into(tickets_[index], work.decode,
                pair.last(page_bytes), Pool::named_restore_scratch_bytes());
            if (code != Pool::Status::restored) return from_pool(code);
        }
        std::memcpy(work.staged.data() + offset, source.data(), source.size());
        // The descriptors refer only to freshly restored complete pairs;
        // the descriptor array and pool codec scratch are disjoint fields.
        if (!prepare_requests(first, count, View{work.staged}, work))
            return Status::exhausted;
        return publish(first, count, work, retained_exclusive, named_stage_limit);
    }

private:
    friend class AnchoredAdaptiveArena; // Closed arena alias admission only.
    Pool pool_{};
    std::array<Pool::Ticket, Pool::pair_count> tickets_{};
    bool ready_{};

    [[nodiscard]] static constexpr bool valid_range(std::size_t offset,
                                                    std::size_t length) noexcept {
        return length != 0U && offset < logical_bytes && length <= logical_bytes - offset;
    }
    // Only called after valid_range; no unchecked addition of caller values.
    [[nodiscard]] static constexpr std::size_t last_pair(std::size_t offset,
                                                        std::size_t length) noexcept {
        return (offset + length - 1U) / pair_bytes;
    }
    template<class Scratch>
    [[nodiscard]] bool overlaps_external(View span, const Scratch& work) const noexcept {
        const std::less<const void*> less{};
        const auto intersects = [&](const void* a, const void* az,
                                    const void* b, const void* bz) noexcept {
            return less(a, bz) && less(b, az);
        };
        // Include enclosing metadata and all named scratch, not just the
        // nested codec scratch. Reuse the pool's exact live-record guard.
        return intersects(this, this+1, &work, &work+1) ||
            (!span.empty() &&
             (intersects(span.data(), span.data()+span.size(), this, this+1) ||
              intersects(span.data(), span.data()+span.size(), &work, &work+1))) ||
            pool_.pool_overlap(span, {}, work);
    }
    [[nodiscard]] Status write_admission(View source, const WriteScratch& work,
                                         std::size_t count,
                                         std::size_t retained_exclusive,
                                         std::size_t named_scratch_limit,
                                         std::size_t named_stage_limit) const noexcept {
        if (named_scratch_limit < sizeof(work)) return Status::scratch_quota;
        const auto stage = Pool::named_batch_stage_request_bytes(count);
        if (!stage || named_stage_limit < *stage) return Status::staging_quota;
        if (overlaps_external(source, work)) return Status::overlap;
        if (!charge().valid) return Status::record;
        if (retained_exclusive <= sizeof(*this)) return Status::quota;
        return Status::stored;
    }
    [[nodiscard]] bool prepare_requests(std::size_t first, std::size_t count, View all,
                                        WriteScratch& work) const noexcept {
        work.descriptors.fill({});
        for (std::size_t j = 0U; j < count; ++j) {
            const auto index = first + j;
            const auto expected = pool_.expect_slot(index);
            if (!expected) {
                work.descriptors.fill({});
                return false;
            }
            const auto pair = all.subspan(index * pair_bytes, pair_bytes);
            work.descriptors[j] = {*expected, pair.first(page_bytes), pair.last(page_bytes)};
        }
        return true;
    }
    [[nodiscard]] Status publish(std::size_t first, std::size_t count, WriteScratch& work,
                                 std::size_t retained_exclusive,
                                 std::size_t named_stage_limit) noexcept {
        // write_admission checked retained_exclusive > sizeof(*this).
        // The nested pool counts its own object; the enclosing object's
        // additional metadata must be charged exactly once.
        const auto local_exclusive = retained_exclusive - (sizeof(*this) - sizeof(Pool));
        const auto result = pool_.put_pair_batch_below(
            std::span<const Pool::BatchEntry>{work.descriptors}.first(count), work.encode,
            local_exclusive, Pool::named_writer_scratch_bytes(), named_stage_limit);
        work.descriptors.fill({});
        if (result.status != Pool::Status::stored) return from_pool(result.status);
        // The pool guarantees count tickets in request order on success.
        // No fallible step follows its successful serialized publication.
        for (std::size_t j = 0U; j < count; ++j)
            tickets_[first+j] = result.tickets[j];
        ready_ = true;
        return Status::stored;
    }
    [[nodiscard]] static Status from_pool(Pool::Status value) noexcept {
        switch (value) {
        case Pool::Status::stored: return Status::stored;
        case Pool::Status::restored: return Status::restored;
        case Pool::Status::extent: return Status::extent;
        case Pool::Status::overlap: return Status::overlap;
        case Pool::Status::scratch_quota: return Status::scratch_quota;
        case Pool::Status::staging_quota: return Status::staging_quota;
        case Pool::Status::quota: return Status::quota;
        case Pool::Status::allocation: return Status::allocation;
        case Pool::Status::profile: return Status::profile;
        case Pool::Status::exhausted: return Status::exhausted;
        case Pool::Status::index:
        case Pool::Status::ticket:
        case Pool::Status::duplicate:
        case Pool::Status::erased:
        case Pool::Status::record: return Status::record;
        }
        return Status::record;
    }
};
} // namespace flitzram::experimental::adaptive_page
