#pragma once

// Original explicit app-owned hybrid block: exact old adaptive Arena first,
// optional previously qualified TH direct complete body only on a strict
// actual retained-capacity improvement. No OS, file, device or default.
#include "../adaptive_page/owned_adaptive_arena.hpp"
#include "../decimal_lane/tagged_context/tagged_direct_frame.hpp"
#include "../decimal_lane/tagged_context/tagged_direct_frame_oracle.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace flitzram::experimental::private_cpu {
class HybridOwnedBlock final {
  public:
    using Arena = adaptive_page::AnchoredAdaptiveArena;
    using Octet = adaptive_page::Octet;
    using View = adaptive_page::View;
    using Output = adaptive_page::Output;
    using Bytes = flitz::research::tagged_direct_frame::Bytes;
    using Primary = flitz::research::tagged_direct_frame::Candidate;
    using Oracle = flitz::research::tagged_direct_oracle::Packet;
    enum class Policy : std::uint8_t { incumbent_only, tagged_optional };
    enum class Mode : std::uint8_t { empty, arena, tagged };
    enum class Status : std::uint8_t {
        stored,
        restored,
        closed,
        state,
        stale,
        exhausted,
        extent,
        overlap,
        limits,
        scratch_quota,
        staging_quota,
        quota,
        allocation,
        record,
        cancelled
    };
    static constexpr std::size_t chunk_bytes = Arena::chunk_bytes;
    static constexpr std::size_t retained_cap = 262144U;
    static constexpr std::size_t stage_cap = 8U * 1024U * 1024U;
    static constexpr std::size_t scratch_cap = 512U * 1024U;
    // Both local candidate owners are included even in the old-only path.
    static constexpr std::size_t candidate_owners = sizeof(std::unique_ptr<Arena>) + sizeof(Bytes);
    static constexpr std::size_t tagged_named = 1967096U;
    static constexpr std::size_t tagged_extra = tagged_named + 3U * chunk_bytes + 4096U;
    static_assert(chunk_bytes == 65536U && tagged_extra == 2167800U);
    static_assert(tagged_named == flitz::research::tagged_direct_frame::kNamed &&
                  tagged_named == flitz::research::tagged_direct_oracle::named);
    static_assert(sizeof(std::optional<Primary>) + sizeof(std::optional<Oracle>) +
                      sizeof(flitz::research::tagged_direct_frame::Restored) +
                      sizeof(flitz::research::tagged_direct_oracle::Plain) <=
                  4096U);
    struct Limits {
        std::size_t retained_exclusive{}, named_stage{}, named_scratch{};
    };
    struct Info {
        bool valid{}, ready{}, closed{};
        Mode mode{Mode::empty};
        std::uint64_t generation{};
        std::size_t logical{}, object_bytes{}, dynamic{}, retained{};
        bool operator==(const Info&) const noexcept = default;
    };
    struct Result {
        Status status{Status::record};
        bool attempted{}, skipped_stage{};
        std::size_t incumbent_retained{}, selected_retained{};
    };
    class WriteWork final {
      public:
        WriteWork() = default;
        WriteWork(const WriteWork&) = delete;
        WriteWork& operator=(const WriteWork&) = delete;
        WriteWork(WriteWork&&) = delete;
        WriteWork& operator=(WriteWork&&) = delete;

      private:
        friend class HybridOwnedBlock;
        Arena::WriteScratch write_{};
        Arena::ReadScratch read_{};
        std::array<Octet, chunk_bytes> padded_{};
        std::array<Octet, chunk_bytes> cold_{};
    };
    class ReadWork final {
      public:
        ReadWork() = default;
        ReadWork(const ReadWork&) = delete;
        ReadWork& operator=(const ReadWork&) = delete;
        ReadWork(ReadWork&&) = delete;
        ReadWork& operator=(ReadWork&&) = delete;

      private:
        friend class HybridOwnedBlock;
        Arena::ReadScratch read_{};
        std::array<Octet, chunk_bytes> staged_{};
    };
    static_assert(sizeof(WriteWork) <= scratch_cap && sizeof(ReadWork) <= scratch_cap);
    HybridOwnedBlock() = default;
    HybridOwnedBlock(const HybridOwnedBlock&) = delete;
    HybridOwnedBlock& operator=(const HybridOwnedBlock&) = delete;
    HybridOwnedBlock(HybridOwnedBlock&&) = delete;
    HybridOwnedBlock& operator=(HybridOwnedBlock&&) = delete;

    [[nodiscard]] static constexpr std::size_t named_write_scratch_bytes() noexcept {
        return sizeof(WriteWork);
    }
    [[nodiscard]] static constexpr std::size_t named_read_scratch_bytes() noexcept {
        return sizeof(ReadWork);
    }
    // Inclusive stage: existing owner and actual retained storage, one
    // prospective arena pointer and empty frame vector, plus exact old Arena nested admission.
    [[nodiscard]] static constexpr std::optional<std::size_t> minimum_old_stage(std::size_t current_retained) noexcept {
        if (current_retained < sizeof(HybridOwnedBlock))
            return std::nullopt;
        const auto top = add(current_retained, candidate_owners);
        const auto nested = Arena::minimum_named_stage_bytes(sizeof(Arena), 1U);
        return top && nested ? add(*top, *nested) : std::nullopt;
    }
    [[nodiscard]] static constexpr std::optional<std::size_t>
    minimum_tagged_stage(std::size_t current_retained, std::size_t incumbent_dynamic) noexcept {
        if (current_retained < sizeof(HybridOwnedBlock) || incumbent_dynamic < sizeof(Arena))
            return std::nullopt;
        const auto top = add(current_retained, candidate_owners);
        const auto stage = top ? add(*top, incumbent_dynamic) : std::nullopt;
        return stage ? add(*stage, tagged_extra) : std::nullopt;
    }
    [[nodiscard]] Info observe() const noexcept {
        std::size_t dynamic = 0U;
        switch (mode_) {
        case Mode::empty:
            if (arena_ || frame_.capacity() != 0U || logical_ != 0U)
                return {};
            break;
        case Mode::arena: {
            if (closed_ || !arena_ || frame_.capacity() != 0U || !extent(logical_) || generation_ == 0U)
                return {};
            const auto charge = arena_->charge();
            if (!valid_arena(charge))
                return {};
            dynamic = charge.retained_bytes;
            break;
        }
        case Mode::tagged:
            if (closed_ || arena_ || !extent(logical_) || generation_ == 0U ||
                frame_.size() <= flitz::research::tagged_direct_frame::kFixed || frame_.size() >= logical_ ||
                frame_.size() != frame_.capacity())
                return {};
            dynamic = frame_.capacity();
            break;
        default:
            return {};
        }
        const auto total = add(sizeof(*this), dynamic);
        if (!total || (mode_ != Mode::empty && *total >= retained_cap))
            return {};
        return {true, mode_ != Mode::empty, closed_, mode_, generation_, logical_, sizeof(*this), dynamic, *total};
    }

    [[nodiscard]] Result replace(std::uint64_t expected_generation, View source, Policy policy, Limits limits,
                                 WriteWork& work, const std::atomic<bool>& cancel) noexcept {
        namespace tf = flitz::research::tagged_direct_frame;
        namespace to = flitz::research::tagged_direct_oracle;
        const auto before = observe();
        if (!before.valid)
            return {Status::record};
        if (closed_)
            return {Status::state};
        if (generation_ != expected_generation)
            return {Status::stale};
        if (generation_ == (std::numeric_limits<std::uint64_t>::max)())
            return {Status::exhausted};
        if (!extent(source.size()))
            return {Status::extent};
        if (!valid_limits(limits) || (policy != Policy::incumbent_only && policy != Policy::tagged_optional))
            return {Status::limits};
        if (limits.named_scratch < sizeof(work))
            return {Status::scratch_quota};
        if (call_overlap(source, work, cancel))
            return {Status::overlap};
        if (cancel.load(std::memory_order_acquire))
            return {Status::cancelled};
        if (limits.retained_exclusive <= sizeof(*this) || limits.retained_exclusive - sizeof(*this) <= sizeof(Arena))
            return {Status::quota};
        const auto minimum = minimum_old_stage(before.retained);
        const auto occupied = add(before.retained, candidate_owners);
        if (!minimum || !occupied || *minimum > limits.named_stage || *occupied > limits.named_stage)
            return {Status::staging_quota};

        try {
            auto formed = std::make_unique<Arena>();
            if (cancel.load(std::memory_order_acquire))
                return {Status::cancelled};
            // Existing incumbent sees the same padded bytes as OwnedDatasetSession.
            std::fill(work.padded_.begin(), work.padded_.end(), Octet{0U});
            std::memcpy(work.padded_.data(), source.data(), source.size());
            const auto status =
                formed->put_all_below(View{work.padded_}, work.write_, limits.retained_exclusive - sizeof(*this),
                                      Arena::named_write_scratch_bytes(), limits.named_stage - *occupied);
            if (status != Arena::Status::stored)
                return {from_arena(status)};
            const auto old_charge = formed->charge();
            const auto old_price = add(sizeof(*this), old_charge.retained_bytes);
            const auto old_stage = add(*occupied, old_charge.retained_bytes);
            if (!valid_arena(old_charge) || !old_price || !old_stage || *old_price >= limits.retained_exclusive ||
                *old_stage > limits.named_stage)
                return {Status::record};
            if (cancel.load(std::memory_order_acquire))
                return {Status::cancelled};
            if (formed->read_into(0U, Output{work.cold_}, work.read_, Arena::named_read_scratch_bytes()) !=
                    Arena::Status::restored ||
                !std::equal(work.cold_.begin(), work.cold_.end(), work.padded_.begin()) ||
                !std::equal(source.begin(), source.end(), work.cold_.begin()))
                return {Status::record};
            if (cancel.load(std::memory_order_acquire))
                return {Status::cancelled};

            bool attempted = false, skipped = false;
            Bytes selected_frame;
            std::size_t price = *old_price;
            Mode selected = Mode::arena;
            if (policy == Policy::tagged_optional) {
                const auto threshold = minimum_tagged_stage(before.retained, old_charge.retained_bytes);
                if (!threshold)
                    return {Status::record};
                if (*threshold > limits.named_stage)
                    skipped = true;
                else {
                    attempted = true;
                    const auto input = std::as_bytes(source);
                    const auto incumbent = (std::min)(source.size(), old_charge.retained_bytes);
                    // Both independent encoders see exactly the same full incumbent.
                    auto candidate = tf::encode(input, incumbent, {tagged_named, incumbent});
                    if (cancel.load(std::memory_order_acquire))
                        return {Status::cancelled};
                    auto independent = to::encode(input, incumbent, tagged_named, incumbent);
                    if (cancel.load(std::memory_order_acquire))
                        return {Status::cancelled};
                    if (static_cast<bool>(candidate) != static_cast<bool>(independent))
                        return {Status::record};
                    if (candidate) {
                        if (candidate->body != independent->body ||
                            candidate->body.capacity() != candidate->body.size() ||
                            independent->body.capacity() != independent->body.size() ||
                            candidate->body.size() >= incumbent || !same_work(candidate->work, independent->work))
                            return {Status::record};
                        // Both encoders already cold-verify; separate scoped reads
                        // further bind the exact selected complete body, with no
                        // concurrent predictor state alive.
                        {
                            const auto cold = tf::decode(candidate->body, tagged_named);
                            if (cold.bytes.size() != source.size() || cold.bytes.capacity() > source.size() ||
                                cold.work != candidate->work || !std::ranges::equal(cold.bytes, input))
                                return {Status::record};
                        }
                        if (cancel.load(std::memory_order_acquire))
                            return {Status::cancelled};
                        {
                            const auto cold = to::decode(candidate->body, tagged_named);
                            if (cold.bytes.size() != source.size() || cold.bytes.capacity() > source.size() ||
                                cold.work != independent->work || !std::ranges::equal(cold.bytes, input))
                                return {Status::record};
                        }
                        auto alternate_price = add(sizeof(*this), candidate->body.capacity());
                        if (!alternate_price || *alternate_price >= *old_price ||
                            *alternate_price >= limits.retained_exclusive)
                            return {Status::record};
                        selected_frame.swap(candidate->body);
                        price = *alternate_price;
                        selected = Mode::tagged;
                    }
                }
            }
            if (cancel.load(std::memory_order_acquire))
                return {Status::cancelled};
            if (selected == Mode::tagged)
                formed.reset();
            // The final cancellation checkpoint precedes the nonthrowing
            // serialized publication. Later cancellation cannot revoke it.
            if (cancel.load(std::memory_order_acquire))
                return {Status::cancelled};
            arena_.swap(formed);
            frame_.swap(selected_frame);
            logical_ = source.size();
            mode_ = selected;
            ++generation_;
            return {Status::stored, attempted, skipped, *old_price, price};
        } catch (const std::bad_alloc&) {
            return {Status::allocation};
        } catch (...) {
            return {Status::record};
        }
    }

    [[nodiscard]] Status read_into(std::uint64_t expected_generation, std::size_t offset, Output output, ReadWork& work,
                                   std::size_t named_scratch, std::size_t named_stage,
                                   const std::atomic<bool>& cancel) const noexcept {
        const auto before = observe();
        if (!before.valid)
            return Status::record;
        if (closed_ || !before.ready)
            return Status::state;
        if (generation_ != expected_generation)
            return Status::stale;
        if (output.empty() || output.size() > chunk_bytes || offset >= logical_ || output.size() > logical_ - offset)
            return Status::extent;
        if (named_scratch == 0U || named_scratch > scratch_cap || named_stage == 0U || named_stage > stage_cap)
            return Status::limits;
        if (named_scratch < sizeof(work))
            return Status::scratch_quota;
        if (call_overlap(View{output}, work, cancel))
            return Status::overlap;
        if (cancel.load(std::memory_order_acquire))
            return Status::cancelled;
        if (before.retained > named_stage)
            return Status::staging_quota;
        try {
            auto staged = Output{work.staged_}.first(output.size());
            if (mode_ == Mode::arena) {
                const auto status = arena_->read_into(offset, staged, work.read_, Arena::named_read_scratch_bytes());
                if (status != Arena::Status::restored)
                    return from_arena(status);
            } else {
                if (tagged_extra > named_stage - before.retained)
                    return Status::staging_quota;
                const auto cold = flitz::research::tagged_direct_frame::decode(frame_, tagged_named);
                if (cold.bytes.size() != logical_ || cold.bytes.capacity() > logical_)
                    return Status::record;
                std::memcpy(staged.data(), cold.bytes.data() + offset, output.size());
            }
            if (cancel.load(std::memory_order_acquire))
                return Status::cancelled;
            std::memcpy(output.data(), staged.data(), output.size());
            return Status::restored;
        } catch (const std::bad_alloc&) {
            return Status::allocation;
        } catch (...) {
            return Status::record;
        }
    }
    [[nodiscard]] Status export_into(std::uint64_t expected_generation, Output output, ReadWork& work,
                                     std::size_t named_scratch, std::size_t named_stage,
                                     const std::atomic<bool>& cancel) const noexcept {
        if (output.size() != logical_)
            return Status::extent;
        return read_into(expected_generation, 0U, output, work, named_scratch, named_stage, cancel);
    }
    [[nodiscard]] Status close(std::uint64_t expected_generation) noexcept {
        const auto before = observe();
        if (!before.valid)
            return Status::record;
        if (closed_)
            return Status::state;
        if (generation_ != expected_generation)
            return Status::stale;
        arena_.reset();
        Bytes{}.swap(frame_);
        mode_ = Mode::empty;
        logical_ = 0U;
        closed_ = true;
        return Status::closed;
    }

  private:
    std::unique_ptr<Arena> arena_{};
    Bytes frame_{};
    std::uint64_t generation_{};
    std::size_t logical_{};
    Mode mode_{Mode::empty};
    bool closed_{};

    [[nodiscard]] static constexpr std::optional<std::size_t> add(std::size_t a, std::size_t b) noexcept {
        if (b > (std::numeric_limits<std::size_t>::max)() - a)
            return std::nullopt;
        return a + b;
    }
    [[nodiscard]] static constexpr bool extent(std::size_t n) noexcept {
        return n != 0U && n <= chunk_bytes;
    }
    [[nodiscard]] static constexpr bool valid_limits(Limits x) noexcept {
        return x.retained_exclusive != 0U && x.retained_exclusive <= retained_cap && x.named_stage != 0U &&
               x.named_stage <= stage_cap && x.named_scratch != 0U && x.named_scratch <= scratch_cap;
    }
    [[nodiscard]] static bool valid_arena(Arena::Charge value) noexcept {
        const auto total = add(value.object_bytes, value.record_capacity_bytes);
        return value.valid && value.ready && value.chunks == 1U && value.logical_size == chunk_bytes &&
               value.object_bytes >= sizeof(Arena) && total && *total == value.retained_bytes;
    }
    [[nodiscard]] static bool same_work(const flitz::research::tagged_direct_frame::Work& a,
                                        const flitz::research::tagged_direct_oracle::Observation& b) noexcept {
        return a.rows == b.rows && a.arithmetic == b.arithmetic && a.logical == b.logical && a.stored == b.stored &&
               a.bits == b.bits && a.predictor == b.predictor;
    }
    [[nodiscard]] static bool intersects(const void* a, const void* az, const void* b, const void* bz) noexcept {
        const std::less<const void*> less{};
        return less(a, bz) && less(b, az);
    }
    [[nodiscard]] bool internal_overlap(const void* b, const void* bz) const noexcept {
        return intersects(this, this + 1U, b, bz) || (arena_ && intersects(arena_.get(), arena_.get() + 1U, b, bz)) ||
               (!frame_.empty() && intersects(frame_.data(), frame_.data() + frame_.size(), b, bz));
    }
    template <class Work>
    [[nodiscard]] bool call_overlap(View source, const Work& work, const std::atomic<bool>& cancel) const noexcept {
        if (internal_overlap(&work, &work + 1U) || internal_overlap(&cancel, &cancel + 1U) ||
            intersects(&work, &work + 1U, &cancel, &cancel + 1U))
            return true;
        if (source.empty())
            return false;
        const auto end = source.data() + source.size();
        return internal_overlap(source.data(), end) || intersects(source.data(), end, &work, &work + 1U) ||
               intersects(source.data(), end, &cancel, &cancel + 1U);
    }
    [[nodiscard]] static Status from_arena(Arena::Status code) noexcept {
        switch (code) {
        case Arena::Status::extent:
            return Status::extent;
        case Arena::Status::overlap:
            return Status::overlap;
        case Arena::Status::scratch_quota:
            return Status::scratch_quota;
        case Arena::Status::staging_quota:
            return Status::staging_quota;
        case Arena::Status::quota:
            return Status::quota;
        case Arena::Status::allocation:
            return Status::allocation;
        case Arena::Status::exhausted:
            return Status::exhausted;
        case Arena::Status::uninitialized:
            return Status::state;
        default:
            return Status::record;
        }
    }
};
}  // namespace flitzram::experimental::private_cpu
