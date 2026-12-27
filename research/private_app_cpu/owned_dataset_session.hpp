#pragma once

// Original bounded volatile app-owned dataset, no OS memory replacement,
// file path, driver, native API, shared storage, external provider or format.
// Calls are serialized by one owner. Live caller byte spans must be valid;
// inputs immutable during use and output/scratch/cancellation disjoint.
#include "../adaptive_page/owned_adaptive_arena.hpp"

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

namespace flitzram::experimental::private_cpu {
class OwnedDatasetSession final {
  public:
    using Arena = adaptive_page::AnchoredAdaptiveArena;
    using Octet = adaptive_page::Octet;
    using View = adaptive_page::View;
    using Output = adaptive_page::Output;
    static constexpr std::size_t chunk_bytes = Arena::chunk_bytes;
    static constexpr std::size_t max_chunks = Arena::max_chunks;
    static constexpr std::size_t max_bytes = Arena::max_bytes;
    static constexpr std::size_t retained_cap = 32U * 1024U * 1024U;
    static constexpr std::size_t stage_cap = 64U * 1024U * 1024U;
    static constexpr std::size_t scratch_cap = 512U * 1024U;
    static_assert(chunk_bytes == 65536U && max_chunks == 256U && max_bytes == 16U * 1024U * 1024U);
    static_assert(max_chunks <= (std::numeric_limits<std::size_t>::max)() / sizeof(Arena));

    enum class Status {
        opened,
        accepted,
        published,
        restored,
        exported,
        aborted,
        closed,
        state,
        busy,
        stale,
        exhausted,
        extent,
        sequence,
        overlap,
        limits,
        scratch_quota,
        staging_quota,
        quota,
        allocation,
        profile,
        record,
        cancelled
    };
    struct Limits {
        std::size_t retained_exclusive{}, named_stage{}, named_scratch{};
    };
    struct Info {
        bool valid{}, ready{}, active{}, closed{};
        std::uint64_t generation{};
        std::size_t logical{}, chunks{}, rounded{}, object_bytes{}, record_capacity_bytes{}, retained_bytes{},
            accepted{};
    };
    class Ticket final {
      public:
        Ticket(const Ticket&) = default;
        Ticket& operator=(const Ticket&) = default;

      private:
        friend class OwnedDatasetSession;
        Ticket(const OwnedDatasetSession* owner, std::uint64_t birth, std::uint64_t attempt,
               std::uint64_t generation) noexcept
            : owner_(owner), birth_(birth), attempt_(attempt), generation_(generation) {}
        const OwnedDatasetSession* owner_;
        std::uint64_t birth_, attempt_, generation_;
    };
    struct BeginResult {
        Status status;
        std::optional<Ticket> ticket{};
    };
    class WriteWork final {
      public:
        WriteWork() = default;
        WriteWork(const WriteWork&) = delete;
        WriteWork& operator=(const WriteWork&) = delete;
        WriteWork(WriteWork&&) = delete;
        WriteWork& operator=(WriteWork&&) = delete;

      private:
        friend class OwnedDatasetSession;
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
        friend class OwnedDatasetSession;
        Arena::ReadScratch read_{};
        std::array<Octet, chunk_bytes> staged_{};
    };
    static_assert(sizeof(WriteWork) <= scratch_cap && sizeof(ReadWork) <= scratch_cap);

    OwnedDatasetSession() noexcept : birth_(issue_birth()) {}
    OwnedDatasetSession(const OwnedDatasetSession&) = delete;
    OwnedDatasetSession& operator=(const OwnedDatasetSession&) = delete;
    OwnedDatasetSession(OwnedDatasetSession&&) = delete;
    OwnedDatasetSession& operator=(OwnedDatasetSession&&) = delete;

    [[nodiscard]] static constexpr std::size_t named_write_scratch_bytes() noexcept {
        return sizeof(WriteWork);
    }
    [[nodiscard]] static constexpr std::size_t named_read_scratch_bytes() noexcept {
        return sizeof(ReadWork);
    }
    // Inclusive minimum before candidate array allocation. The one live
    // Session already contains both pointer owners. Count each Arena once.
    [[nodiscard]] static constexpr std::optional<std::size_t> minimum_named_stage_bytes(std::size_t selected_retained,
                                                                                        std::size_t logical) noexcept {
        if (!valid_extent(logical) || selected_retained < sizeof(OwnedDatasetSession))
            return std::nullopt;
        const auto occupied = add(selected_retained, chunks_for(logical) * sizeof(Arena));
        const auto minimum = Arena::minimum_named_stage_bytes(sizeof(Arena), 1U);
        if (!occupied || !minimum || *minimum < sizeof(Arena))
            return std::nullopt;
        return add(*occupied, *minimum - sizeof(Arena));
    }

    [[nodiscard]] Info observe() const noexcept {
        if (!shape())
            return {};
        const auto objects = selected_count_ * sizeof(Arena);
        auto object_sum = add(sizeof(*this), objects);
        std::size_t records = 0U;
        if (!object_sum)
            return {};
        for (std::size_t i = 0U; i < selected_count_; ++i) {
            const auto c = selected_[i].charge();
            if (!valid_charge(c))
                return {};
            object_sum = add(*object_sum, c.object_bytes - sizeof(Arena));
            const auto next = add(records, c.record_capacity_bytes);
            if (!object_sum || !next)
                return {};
            records = *next;
        }
        const auto retained = add(*object_sum, records);
        if (!retained || (selected_count_ != 0U && *retained >= retained_cap))
            return {};
        return {true,
                selected_count_ != 0U,
                pending_count_ != 0U,
                closed_,
                generation_,
                selected_logical_,
                selected_count_,
                selected_count_ * chunk_bytes,
                *object_sum,
                records,
                *retained,
                formed_};
    }

    [[nodiscard]] BeginResult begin(std::uint64_t expected_generation, std::size_t logical, Limits limits,
                                    const std::atomic<bool>& cancel) noexcept {
        const auto old = observe();
        if (!old.valid)
            return {Status::record};
        if (closed_)
            return {Status::state};
        if (old.active)
            return {Status::busy};
        if (expected_generation != generation_)
            return {Status::stale};
        if (birth_ == 0U || attempt_ == max_serial || generation_ == max_serial)
            return {Status::exhausted};
        if (!valid_extent(logical))
            return {Status::extent};
        if (!valid_limits(limits))
            return {Status::limits};
        if (limits.named_scratch < sizeof(WriteWork))
            return {Status::scratch_quota};
        if (internal_overlap(&cancel, &cancel + 1))
            return {Status::overlap};
        if (cancel.load(std::memory_order_acquire))
            return {Status::cancelled};
        const auto count = chunks_for(logical);
        const auto base = add(sizeof(*this), count * sizeof(Arena));
        const auto minimum = minimum_named_stage_bytes(old.retained_bytes, logical);
        if (!base || *base >= limits.retained_exclusive)
            return {Status::quota};
        if (!minimum || *minimum > limits.named_stage)
            return {Status::staging_quota};
        // The candidate owner is already charged inside this Session.
        try {
            candidate_ = std::make_unique<Arena[]>(count);
        } catch (const std::bad_alloc&) {
            return {Status::allocation};
        } catch (...) {
            return {Status::record};
        }
        if (cancel.load(std::memory_order_acquire)) {
            candidate_.reset();
            return {Status::cancelled};
        }
        // Fresh default-constructed array owns no record capacities yet.
        pending_logical_ = logical;
        pending_count_ = count;
        pending_limits_ = limits;
        ++attempt_;
        return {Status::opened, Ticket(this, birth_, attempt_, generation_)};
    }

    [[nodiscard]] Status append(Ticket ticket, std::size_t ordinal, View source, WriteWork& work,
                                const std::atomic<bool>& cancel) noexcept {
        const auto old = observe();
        if (!old.valid)
            return matches(ticket) ? reject(Status::record) : Status::record;
        if (!matches(ticket))
            return Status::stale;
        if (ordinal != formed_ || formed_ >= pending_count_)
            return reject(Status::sequence);
        const auto expected = (std::min)(chunk_bytes, pending_logical_ - ordinal * chunk_bytes);
        if (source.size() != expected)
            return reject(Status::extent);
        if (call_overlap(source, work, cancel))
            return reject(Status::overlap);
        if (cancel.load(std::memory_order_acquire))
            return reject(Status::cancelled);
        const auto base = add(sizeof(*this), pending_count_ * sizeof(Arena));
        const auto retained = base ? add(*base, formed_dynamic_) : std::nullopt;
        const auto staged_base = add(old.retained_bytes, pending_count_ * sizeof(Arena));
        const auto occupied = staged_base ? add(*staged_base, formed_dynamic_) : std::nullopt;
        if (!retained || *retained >= pending_limits_.retained_exclusive)
            return reject(Status::quota);
        const auto minimum = Arena::minimum_named_stage_bytes(sizeof(Arena), 1U);
        if (!occupied || *occupied > pending_limits_.named_stage || !minimum || *minimum < sizeof(Arena) ||
            *minimum - sizeof(Arena) > pending_limits_.named_stage - *occupied)
            return reject(Status::staging_quota);
        const auto room = pending_limits_.retained_exclusive - *retained;
        const auto remaining_stage = pending_limits_.named_stage - *occupied;
        const auto local_retained = add(sizeof(Arena), room);
        const auto local_stage = add(sizeof(Arena), remaining_stage);
        if (!local_retained || !local_stage)
            return reject(Status::record);
        const auto empty = candidate_[formed_].charge();
        if (!empty.valid || empty.ready || empty.chunks != 0U || empty.logical_size != 0U ||
            empty.object_bytes != sizeof(Arena) || empty.record_capacity_bytes != 0U ||
            empty.retained_bytes != sizeof(Arena))
            return reject(Status::record);

        std::fill(work.padded_.begin(), work.padded_.end(), Octet{0});
        std::memcpy(work.padded_.data(), source.data(), source.size());
        if (cancel.load(std::memory_order_acquire))
            return reject(Status::cancelled);
        const auto code = candidate_[formed_].put_all_below(View{work.padded_}, work.write_, *local_retained,
                                                            Arena::named_write_scratch_bytes(), *local_stage);
        if (code != Arena::Status::stored)
            return reject(from_arena(code));
        const auto cold =
            candidate_[formed_].read_into(0U, Output{work.cold_}, work.read_, Arena::named_read_scratch_bytes());
        if (cold != Arena::Status::restored)
            return reject(from_arena(cold));
        if (!std::equal(work.cold_.begin(), work.cold_.end(), work.padded_.begin()) ||
            !std::equal(work.cold_.begin(), work.cold_.begin() + static_cast<std::ptrdiff_t>(expected), source.begin()))
            return reject(Status::record);
        const auto c = candidate_[formed_].charge();
        if (!valid_charge(c))
            return reject(Status::record);
        const auto dynamic = c.retained_bytes - sizeof(Arena);
        if (dynamic >= room)
            return reject(Status::quota);
        if (dynamic > remaining_stage)
            return reject(Status::staging_quota);
        const auto next = add(formed_dynamic_, dynamic);
        if (!next)
            return reject(Status::record);
        if (cancel.load(std::memory_order_acquire))
            return reject(Status::cancelled);
        formed_dynamic_ = *next;
        ++formed_;
        return Status::accepted;
    }

    [[nodiscard]] Status commit(Ticket ticket, const std::atomic<bool>& cancel) noexcept {
        const auto old = observe();
        if (!old.valid)
            return matches(ticket) ? reject(Status::record) : Status::record;
        if (!matches(ticket))
            return Status::stale;
        if (formed_ != pending_count_)
            return reject(Status::sequence);
        if (internal_overlap(&cancel, &cancel + 1))
            return reject(Status::overlap);
        if (cancel.load(std::memory_order_acquire))
            return reject(Status::cancelled);
        std::size_t checked = 0U;
        for (std::size_t i = 0U; i < pending_count_; ++i) {
            const auto c = candidate_[i].charge();
            if (!valid_charge(c))
                return reject(Status::record);
            const auto next = add(checked, c.retained_bytes - sizeof(Arena));
            if (!next)
                return reject(Status::record);
            checked = *next;
        }
        const auto base = add(sizeof(*this), pending_count_ * sizeof(Arena));
        const auto retained = base ? add(*base, checked) : std::nullopt;
        const auto staged_base = add(old.retained_bytes, pending_count_ * sizeof(Arena));
        const auto stage = staged_base ? add(*staged_base, checked) : std::nullopt;
        if (checked != formed_dynamic_ || !retained || !stage || generation_ == max_serial)
            return reject(Status::record);
        if (*retained >= pending_limits_.retained_exclusive)
            return reject(Status::quota);
        if (*stage > pending_limits_.named_stage)
            return reject(Status::staging_quota);
        if (cancel.load(std::memory_order_acquire))
            return reject(Status::cancelled);
        // Serialized nonthrowing publication. Later cancellation cannot
        // revoke a generation already published. Retire only old own array.
        selected_.swap(candidate_);
        selected_count_ = pending_count_;
        selected_logical_ = pending_logical_;
        ++generation_;
        discard_candidate();
        return Status::published;
    }

    [[nodiscard]] Status abort(Ticket ticket) noexcept {
        if (!shape())
            return Status::record;
        if (!matches(ticket))
            return Status::stale;
        discard_candidate();
        return Status::aborted;
    }

    [[nodiscard]] Status replace(std::uint64_t expected_generation, View source, Limits limits, WriteWork& work,
                                 const std::atomic<bool>& cancel) noexcept {
        const auto old = observe();
        if (!old.valid)
            return Status::record;
        if (closed_)
            return Status::state;
        if (old.active)
            return Status::busy;
        if (expected_generation != generation_)
            return Status::stale;
        if (!valid_extent(source.size()))
            return Status::extent;
        if (call_overlap(source, work, cancel))
            return Status::overlap;
        const auto begun = begin(expected_generation, source.size(), limits, cancel);
        if (begun.status != Status::opened)
            return begun.status;
        if (!begun.ticket)
            return reject(Status::record);
        const auto ticket = *begun.ticket;
        for (std::size_t i = 0U; i < chunks_for(source.size()); ++i) {
            const auto offset = i * chunk_bytes;
            const auto n = (std::min)(chunk_bytes, source.size() - offset);
            const auto status = append(ticket, i, source.subspan(offset, n), work, cancel);
            if (status != Status::accepted)
                return status;
        }
        return commit(ticket, cancel);
    }

    [[nodiscard]] Status read_into(std::uint64_t expected_generation, std::size_t offset, Output out, ReadWork& work,
                                   std::size_t named_scratch, const std::atomic<bool>& cancel) const noexcept {
        const auto old = observe();
        const auto valid = read_admission(old, expected_generation, View{out}, work, named_scratch, cancel);
        if (valid != Status::restored)
            return valid;
        if (out.empty() || out.size() > chunk_bytes || offset >= old.logical || out.size() > old.logical - offset)
            return Status::extent;
        std::size_t done = 0U;
        while (done < out.size()) {
            const auto at = offset + done;
            const auto index = at / chunk_bytes;
            const auto inside = at % chunk_bytes;
            const auto take = (std::min)(out.size() - done, chunk_bytes - inside);
            const auto code = selected_[index].read_into(inside, Output{work.staged_}.subspan(done, take), work.read_,
                                                         Arena::named_read_scratch_bytes());
            if (code != Arena::Status::restored)
                return from_arena(code);
            done += take;
            if (cancel.load(std::memory_order_acquire))
                return Status::cancelled;
        }
        std::memcpy(out.data(), work.staged_.data(), out.size());
        return Status::restored;
    }

    [[nodiscard]] Status export_into(std::uint64_t expected_generation, Output out, ReadWork& work,
                                     std::size_t named_stage, std::size_t named_scratch,
                                     const std::atomic<bool>& cancel) const noexcept {
        const auto old = observe();
        const auto valid = read_admission(old, expected_generation, View{out}, work, named_scratch, cancel);
        if (valid != Status::restored)
            return valid;
        if (out.size() != old.logical)
            return Status::extent;
        if (named_stage == 0U || named_stage > stage_cap)
            return Status::limits;
        const auto owner = add(old.retained_bytes, sizeof(std::unique_ptr<Octet[]>));
        const auto total = owner ? add(*owner, old.logical) : std::nullopt;
        if (!total || *total > named_stage)
            return Status::staging_quota;
        std::unique_ptr<Octet[]> temporary;
        try {
            temporary = std::make_unique<Octet[]>(old.logical);
        } catch (const std::bad_alloc&) {
            return Status::allocation;
        } catch (...) {
            return Status::record;
        }
        if (cancel.load(std::memory_order_acquire))
            return Status::cancelled;
        for (std::size_t i = 0U; i < old.chunks; ++i) {
            const auto offset = i * chunk_bytes;
            const auto take = (std::min)(chunk_bytes, old.logical - offset);
            const auto code = selected_[i].read_into(0U, Output{temporary.get() + offset, take}, work.read_,
                                                     Arena::named_read_scratch_bytes());
            if (code != Arena::Status::restored)
                return from_arena(code);
            if (cancel.load(std::memory_order_acquire))
                return Status::cancelled;
        }
        std::memcpy(out.data(), temporary.get(), out.size());
        return Status::exported;
    }

    [[nodiscard]] Status close(std::uint64_t expected_generation) noexcept {
        const auto old = observe();
        if (!old.valid)
            return Status::record;
        if (closed_)
            return Status::state;
        if (old.active)
            return Status::busy;
        if (expected_generation != generation_)
            return Status::stale;
        selected_.reset();
        selected_count_ = selected_logical_ = 0U;
        closed_ = true;
        return Status::closed;
    }

  private:
    using Storage = std::unique_ptr<Arena[]>;
    static constexpr auto max_serial = (std::numeric_limits<std::uint64_t>::max)();
    inline static std::atomic<std::uint64_t> next_birth_{1U};  // process-local, never wraps
    const std::uint64_t birth_;
    std::uint64_t attempt_{}, generation_{};
    Storage selected_{}, candidate_{};
    std::size_t selected_count_{}, selected_logical_{}, pending_count_{}, pending_logical_{}, formed_{},
        formed_dynamic_{};
    Limits pending_limits_{};
    bool closed_{};

    [[nodiscard]] static std::uint64_t issue_birth() noexcept {
        // Bounded CAS; contention can refuse this owner but cannot duplicate
        // a lifetime at a reused address. No native identity is asserted.
        auto current = next_birth_.load(std::memory_order_relaxed);
        for (unsigned tries = 0U; tries < 16U; ++tries) {
            if (current == 0U || current == max_serial)
                return 0U;
            if (next_birth_.compare_exchange_weak(current, current + 1U, std::memory_order_relaxed,
                                                  std::memory_order_relaxed))
                return current;
        }
        return 0U;
    }
    [[nodiscard]] static constexpr std::optional<std::size_t> add(std::size_t a, std::size_t b) noexcept {
        if (b > (std::numeric_limits<std::size_t>::max)() - a)
            return std::nullopt;
        return a + b;
    }
    [[nodiscard]] static constexpr bool valid_extent(std::size_t n) noexcept {
        return n != 0U && n <= max_bytes;
    }
    [[nodiscard]] static constexpr std::size_t chunks_for(std::size_t n) noexcept {
        return 1U + (n - 1U) / chunk_bytes;  // only after valid_extent
    }
    [[nodiscard]] static constexpr bool valid_limits(Limits limits) noexcept {
        return limits.retained_exclusive != 0U && limits.retained_exclusive <= retained_cap &&
               limits.named_stage != 0U && limits.named_stage <= stage_cap && limits.named_scratch != 0U &&
               limits.named_scratch <= scratch_cap;
    }
    [[nodiscard]] static bool valid_charge(Arena::Charge c) noexcept {
        const auto total = add(c.object_bytes, c.record_capacity_bytes);
        return c.valid && c.ready && c.chunks == 1U && c.logical_size == chunk_bytes &&
               c.object_bytes >= sizeof(Arena) && total && *total == c.retained_bytes;
    }
    [[nodiscard]] bool shape() const noexcept {
        const auto selected = selected_count_ <= max_chunks &&
                              (selected_count_ == 0U ? !selected_ && selected_logical_ == 0U
                                                     : selected_ && valid_extent(selected_logical_) &&
                                                           chunks_for(selected_logical_) == selected_count_);
        const auto pending =
            pending_count_ <= max_chunks &&
            (pending_count_ == 0U
                 ? !candidate_ && pending_logical_ == 0U && formed_ == 0U && formed_dynamic_ == 0U &&
                       pending_limits_.retained_exclusive == 0U && pending_limits_.named_stage == 0U &&
                       pending_limits_.named_scratch == 0U
                 : candidate_ && valid_extent(pending_logical_) && chunks_for(pending_logical_) == pending_count_ &&
                       formed_ <= pending_count_ && valid_limits(pending_limits_) &&
                       pending_limits_.named_scratch >= sizeof(WriteWork) && attempt_ != 0U && birth_ != 0U);
        return selected && pending && (!closed_ || (selected_count_ == 0U && pending_count_ == 0U));
    }
    [[nodiscard]] bool matches(Ticket ticket) const noexcept {
        return pending_count_ != 0U && !closed_ && ticket.owner_ == this && ticket.birth_ == birth_ &&
               ticket.attempt_ == attempt_ && ticket.generation_ == generation_;
    }
    void discard_candidate() noexcept {
        candidate_.reset();
        pending_count_ = pending_logical_ = formed_ = formed_dynamic_ = 0U;
        pending_limits_ = {};
    }
    [[nodiscard]] Status reject(Status why) noexcept {
        discard_candidate();
        return why;
    }
    [[nodiscard]] static bool intersects(const void* a, const void* az, const void* b, const void* bz) noexcept {
        const std::less<const void*> less{};
        return less(a, bz) && less(b, az);
    }
    [[nodiscard]] bool internal_overlap(const void* b, const void* bz) const noexcept {
        return intersects(this, this + 1, b, bz) ||
               (selected_ && intersects(selected_.get(), selected_.get() + selected_count_, b, bz)) ||
               (candidate_ && intersects(candidate_.get(), candidate_.get() + pending_count_, b, bz));
    }
    template <class Work>
    [[nodiscard]] bool call_overlap(View span, const Work& work, const std::atomic<bool>& cancel) const noexcept {
        if (internal_overlap(&work, &work + 1) || internal_overlap(&cancel, &cancel + 1) ||
            intersects(&work, &work + 1, &cancel, &cancel + 1))
            return true;
        if (span.empty())
            return false;
        const auto end = span.data() + span.size();
        return internal_overlap(span.data(), end) || intersects(span.data(), end, &work, &work + 1) ||
               intersects(span.data(), end, &cancel, &cancel + 1);
    }
    [[nodiscard]] Status read_admission(Info old, std::uint64_t expected_generation, View out, const ReadWork& work,
                                        std::size_t named_scratch, const std::atomic<bool>& cancel) const noexcept {
        if (!old.valid)
            return Status::record;
        if (closed_)
            return Status::state;
        if (old.active)
            return Status::busy;
        if (!old.ready)
            return Status::state;
        if (generation_ != expected_generation)
            return Status::stale;
        if (named_scratch > scratch_cap)
            return Status::limits;
        if (named_scratch < sizeof(ReadWork))
            return Status::scratch_quota;
        if (call_overlap(out, work, cancel))
            return Status::overlap;
        if (cancel.load(std::memory_order_acquire))
            return Status::cancelled;
        return Status::restored;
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
        case Arena::Status::profile:
            return Status::profile;
        case Arena::Status::exhausted:
            return Status::exhausted;
        default:
            return Status::record;
        }
    }
};
}  // namespace flitzram::experimental::private_cpu
