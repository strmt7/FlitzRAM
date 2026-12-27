#pragma once

// Original portable queue/fence/readback lifecycle seam for private D3D12
// qualification. Reuses the exact prior compact WARP classifier semantics:
// UINT64_MAX sentinel first, WAIT_OBJECT_0, exact expected value, S_OK.
// No Windows API calls, COM ownership, shader/view schema, device or product
// activation. A future native caller must bind actual returned observations
// and separately own/retire every resource. No arbitrary pointer probing.
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <span>

namespace flitz::research::native_queue_readback {

inline constexpr std::uint64_t fence_sentinel = (std::numeric_limits<std::uint64_t>::max)();
inline constexpr std::uint32_t max_submissions = 5U;
inline constexpr std::size_t max_readback_bytes = 64U * 1024U * 1024U;
inline constexpr std::uint64_t max_compared_bytes = static_cast<std::uint64_t>(max_submissions) * max_readback_bytes;

enum class Completion : std::uint8_t {
    complete,
    sentinel,
    unobserved,
    invalid_expected,
    wait_unknown,
    fence_unknown,
    device_unknown
};

struct FenceFacts {
    std::uint32_t wait_code{};
    std::uint64_t completed_value{};
    std::int32_t device_reason{};
    bool wait_known{};
    bool value_known{};
    bool reason_known{};
};

[[nodiscard]] constexpr Completion classify(FenceFacts facts, std::uint64_t expected) noexcept {
    // Match the exact established compact classifier for expected=1 and
    // all three known observations. A removed-device sentinel is never a
    // successful >= fence, even if other observations are absent.
    if (facts.value_known && facts.completed_value == fence_sentinel)
        return Completion::sentinel;
    if (!facts.wait_known || !facts.value_known || !facts.reason_known)
        return Completion::unobserved;
    if (expected == 0U || expected == fence_sentinel)
        return Completion::invalid_expected;
    if (facts.wait_code != 0U)
        return Completion::wait_unknown;
    if (facts.completed_value != expected)
        return Completion::fence_unknown;
    return facts.device_reason == 0 ? Completion::complete : Completion::device_unknown;
}

enum class State : std::uint8_t {
    invalid,
    ready,
    possibly_outstanding,
    execute_returned,
    signal_accepted,
    event_accepted,
    known_retired,
    map_possibly_open,
    mapped,
    compared,
    compare_failed,
    complete,
    retired_failure,
    outstanding_unknown,
    map_unknown,
    sealed
};

enum class Status : std::uint8_t {
    ok,
    invalid_state,
    foreign_ticket,
    invalid_extent,
    outstanding_unknown,
    map_unknown,
    readback_failure,
    compare_failure
};

enum class CompareResult : std::uint8_t { none, exact, extent, overlap, mismatch, abandoned };

struct Range {
    std::size_t resource_bytes{};
    std::size_t offset{};
    std::size_t bytes{};
};

[[nodiscard]] constexpr bool valid_range(Range r) noexcept {
    return r.resource_bytes > 0U && r.resource_bytes <= max_readback_bytes && r.offset <= r.resource_bytes &&
           r.bytes > 0U && r.bytes <= r.resource_bytes - r.offset;
}

class QueueLedger;

class Ticket {
  public:
    constexpr Ticket() noexcept = default;
    [[nodiscard]] constexpr bool valid() const noexcept {
        return owner_ != 0U && ordinal_ != 0U && ordinal_ <= max_submissions;
    }
    [[nodiscard]] constexpr std::uint32_t ordinal() const noexcept {
        return ordinal_;
    }
    [[nodiscard]] constexpr std::uint64_t expected_fence() const noexcept {
        return static_cast<std::uint64_t>(ordinal_);
    }

  private:
    friend class QueueLedger;
    constexpr Ticket(std::uint64_t owner, std::uint32_t ordinal) noexcept : owner_(owner), ordinal_(ordinal) {}
    std::uint64_t owner_{};
    std::uint32_t ordinal_{};
};

namespace detail {
inline std::atomic<std::uint64_t> next_birth{1U};

// Process-local identity only, not a security capability or cross-process
// authority. No wrapping, and bounded admission even under contention.
[[nodiscard]] inline std::uint64_t birth() noexcept {
    auto candidate = next_birth.load(std::memory_order_relaxed);
    for (unsigned attempt = 0U; attempt < 64U; ++attempt) {
        if (candidate == 0U || candidate == fence_sentinel)
            return 0U;
        if (next_birth.compare_exchange_strong(candidate, candidate + 1U, std::memory_order_relaxed,
                                               std::memory_order_relaxed))
            return candidate;
    }
    return 0U;
}

struct Compared {
    CompareResult result{CompareResult::none};
    std::size_t bytes{};
};

[[nodiscard]] inline Compared compare_all(std::span<const std::byte> observed, std::span<const std::byte> expected,
                                          std::size_t exact_bytes) noexcept {
    // Spans must already denote valid readable ranges of independent
    // caller-held source/expected objects. We check geometry and reject
    // visible pointer overlap without accessing or probing invalid pointers.
    if (exact_bytes == 0U || exact_bytes > max_readback_bytes || observed.size() != exact_bytes ||
        expected.size() != exact_bytes || observed.data() == nullptr || expected.data() == nullptr)
        return {CompareResult::extent, 0U};
    const std::less<const std::byte*> less{};
    if (less(observed.data(), expected.data() + expected.size()) &&
        less(expected.data(), observed.data() + observed.size()))
        return {CompareResult::overlap, 0U};
    unsigned difference = 0U;
    for (std::size_t i = 0U; i < exact_bytes; ++i)
        difference |= std::to_integer<unsigned>(observed[i] ^ expected[i]);
    return {difference == 0U ? CompareResult::exact : CompareResult::mismatch, exact_bytes};
}
}  // namespace detail

struct MapFacts {
    bool returned_known{};
    std::int32_t status{};
    bool pointer_nonnull{};
};

struct UnmapFacts {
    bool returned_known{};
    std::size_t written_begin{};
    std::size_t written_end{};
};

class QueueLedger {
  public:
    explicit QueueLedger(std::uint32_t count) noexcept {
        if (count == 0U || count > max_submissions)
            return;
        owner_ = detail::birth();
        if (owner_ == 0U)
            return;
        limit_ = count;
        state_ = State::ready;
    }

    QueueLedger(const QueueLedger&) = delete;
    QueueLedger& operator=(const QueueLedger&) = delete;
    QueueLedger(QueueLedger&&) = delete;
    QueueLedger& operator=(QueueLedger&&) = delete;

    [[nodiscard]] State state() const noexcept {
        return state_;
    }
    [[nodiscard]] std::uint32_t completed() const noexcept {
        return completed_;
    }
    [[nodiscard]] std::uint64_t compared_bytes() const noexcept {
        return compared_;
    }
    [[nodiscard]] Completion last_completion() const noexcept {
        return completion_;
    }
    [[nodiscard]] CompareResult last_compare() const noexcept {
        return compare_;
    }

    [[nodiscard]] bool success() const noexcept {
        return limit_ != 0U && completed_ == limit_ && (state_ == State::complete || state_ == State::sealed);
    }

    // Only the cooperative caller invokes ExecuteCommandLists. This
    // transition happens before that void call, therefore even a missing
    // return/Signal observation conservatively keeps possible outstanding
    // work. Wrong/stale tickets do not grant any later authority.
    [[nodiscard]] std::optional<Ticket> begin_submission(std::uint32_t ordinal) noexcept {
        if (state_ != State::ready || ordinal != completed_ + 1U || ordinal > limit_)
            return std::nullopt;
        active_ = ordinal;
        range_ = {};
        completion_ = Completion::unobserved;
        compare_ = CompareResult::none;
        state_ = State::possibly_outstanding;
        return Ticket{owner_, active_};
    }

    // Exact void ExecuteCommandLists returned observation, not an
    // inference from a later successful Signal or shader status.
    [[nodiscard]] Status observe_execute_return(Ticket t, bool returned_known) noexcept {
        if (!matches(t))
            return Status::foreign_ticket;
        if (state_ != State::possibly_outstanding)
            return Status::invalid_state;
        if (!returned_known)
            return outstanding_failure();
        state_ = State::execute_returned;
        return Status::ok;
    }

    [[nodiscard]] Status observe_signal(Ticket t, bool returned_known, std::int32_t result) noexcept {
        if (!matches(t))
            return Status::foreign_ticket;
        if (state_ != State::execute_returned)
            return Status::invalid_state;
        if (!returned_known || result != 0)
            return outstanding_failure();
        state_ = State::signal_accepted;
        return Status::ok;
    }

    [[nodiscard]] Status observe_event(Ticket t, bool returned_known, std::int32_t result) noexcept {
        if (!matches(t))
            return Status::foreign_ticket;
        if (state_ != State::signal_accepted)
            return Status::invalid_state;
        if (!returned_known || result != 0)
            return outstanding_failure();
        state_ = State::event_accepted;
        return Status::ok;
    }

    [[nodiscard]] Status observe_completion(Ticket t, FenceFacts facts) noexcept {
        if (!matches(t))
            return Status::foreign_ticket;
        if (state_ != State::event_accepted)
            return Status::invalid_state;
        completion_ = classify(facts, t.expected_fence());
        if (completion_ != Completion::complete)
            return outstanding_failure();
        state_ = State::known_retired;
        return Status::ok;
    }

    // The independent native descriptor/range ledger must already have
    // checked its exact intended resource role. This portable helper
    // accepts only a bounded subrange and makes Map possibly open *before*
    // the external API is invoked. It does not infer a mapped extent from
    // a returned pointer.
    [[nodiscard]] Status admit_readback(Ticket t, Range range) noexcept {
        if (!matches(t))
            return Status::foreign_ticket;
        if (state_ != State::known_retired)
            return Status::invalid_state;
        if (!valid_range(range)) {
            state_ = State::retired_failure;
            return Status::invalid_extent;
        }
        range_ = range;
        state_ = State::map_possibly_open;
        return Status::ok;
    }

    [[nodiscard]] Status observe_map(Ticket t, MapFacts facts) noexcept {
        if (!matches(t))
            return Status::foreign_ticket;
        if (state_ != State::map_possibly_open)
            return Status::invalid_state;
        if (facts.returned_known && facts.status == 0 && facts.pointer_nonnull) {
            state_ = State::mapped;
            return Status::ok;
        }
        // No independent no-mapping lifetime proof for a nonexact
        // Map observation, even a failed HRESULT and null pointer. Be
        // conservative: no explicit owner release or successor.
        state_ = State::map_unknown;
        return Status::map_unknown;
    }

    // Native caller binds the actual mapped pointer+range offset and
    // independently owned expected reference to these valid spans. Even
    // a full mismatch compares every byte; a compare refusal still requires
    // a known returned Unmap of this same outstanding map.
    [[nodiscard]] Status observe_bytes(Ticket t, std::span<const std::byte> observed,
                                       std::span<const std::byte> expected) noexcept {
        if (!matches(t))
            return Status::foreign_ticket;
        if (state_ != State::mapped)
            return Status::invalid_state;
        const auto result = detail::compare_all(observed, expected, range_.bytes);
        compare_ = result.result;
        if (static_cast<std::uint64_t>(result.bytes) > max_compared_bytes - compared_) {
            compare_ = CompareResult::extent;
            state_ = State::compare_failed;
            return Status::compare_failure;
        }
        compared_ += static_cast<std::uint64_t>(result.bytes);
        state_ = compare_ == CompareResult::exact ? State::compared : State::compare_failed;
        return compare_ == CompareResult::exact ? Status::ok : Status::compare_failure;
    }

    [[nodiscard]] Status abandon_mapped(Ticket t) noexcept {
        if (!matches(t))
            return Status::foreign_ticket;
        if (state_ != State::mapped)
            return Status::invalid_state;
        compare_ = CompareResult::abandoned;
        state_ = State::compare_failed;
        return Status::compare_failure;
    }

    // Unmap has no result HRESULT. The actual native caller must invoke
    // it once with an empty written range and observe the return. Unknown
    // mapping lifetime forbids a successor or explicit resource release.
    [[nodiscard]] Status observe_unmap(Ticket t, UnmapFacts facts) noexcept {
        if (!matches(t))
            return Status::foreign_ticket;
        if (state_ != State::compared && state_ != State::compare_failed)
            return Status::invalid_state;
        if (!facts.returned_known || facts.written_begin != 0U || facts.written_end != 0U) {
            state_ = State::map_unknown;
            return Status::map_unknown;
        }
        if (state_ == State::compare_failed) {
            state_ = State::retired_failure;
            return Status::readback_failure;
        }
        ++completed_;
        active_ = 0U;
        state_ = completed_ == limit_ ? State::complete : State::ready;
        return Status::ok;
    }

    [[nodiscard]] Status report_unknown(Ticket t) noexcept {
        if (!matches(t))
            return Status::foreign_ticket;
        switch (state_) {
        case State::possibly_outstanding:
        case State::execute_returned:
        case State::signal_accepted:
        case State::event_accepted:
            return outstanding_failure();
        case State::known_retired:
            state_ = State::retired_failure;
            return Status::readback_failure;
        case State::map_possibly_open:
        case State::mapped:
        case State::compared:
        case State::compare_failed:
            state_ = State::map_unknown;
            return Status::map_unknown;
        default:
            return Status::invalid_state;
        }
    }

    // Safe permit for release of independently owned native objects only,
    // not a claim that any COM reference, device, process or driver is
    // retired. No permit when an execute or Map may remain outstanding.
    [[nodiscard]] bool release_allowed() const noexcept {
        return state_ == State::invalid || state_ == State::ready || state_ == State::known_retired ||
               state_ == State::complete || state_ == State::retired_failure;
    }

    [[nodiscard]] bool seal_for_release() noexcept {
        if (!release_allowed())
            return false;
        active_ = 0U;
        state_ = State::sealed;
        return true;
    }

  private:
    [[nodiscard]] bool matches(Ticket t) const noexcept {
        return t.valid() && owner_ != 0U && t.owner_ == owner_ && t.ordinal_ == active_;
    }

    [[nodiscard]] Status outstanding_failure() noexcept {
        state_ = State::outstanding_unknown;
        return Status::outstanding_unknown;
    }

    State state_{State::invalid};
    std::uint64_t owner_{};
    std::uint32_t limit_{};
    std::uint32_t active_{};
    std::uint32_t completed_{};
    std::uint64_t compared_{};
    Range range_{};
    Completion completion_{Completion::unobserved};
    CompareResult compare_{CompareResult::none};
};

}  // namespace flitz::research::native_queue_readback
