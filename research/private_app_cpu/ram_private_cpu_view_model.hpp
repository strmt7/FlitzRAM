#pragma once

// Original private synthetic CPU owner view-model. No thread, window, Store,
// file, process, package or device calls. Native lifetime proof is external.
#include "ram_private_cpu_harness.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>

namespace flitzram::experimental::private_cpu::ui {

enum class View : std::uint8_t {
    idle, starting, running, cancel_pending, complete, cancelled,
    refused, closing, unknown, closed
};
enum class Reason : std::uint8_t {
    none, exhausted, launch_absent, launch_unknown, poll_unknown,
    malformed_result, worker_hold, worker_cancelled, cancel_requested, closed
};
enum class Launch : std::uint8_t { absent, acquired, unknown };
enum class Poll : std::uint8_t { pending, retired, unknown };
enum class Close : std::uint8_t { waiting, allowed, denied };

struct Token {
    std::uint64_t generation{};
    constexpr bool operator==(const Token&) const noexcept = default;
};
struct Observation {
    Token token{};
    Poll poll{Poll::unknown};
    bool ready{};  // A ready/live hint alone does not establish retirement.
    bool close_known{};
    std::optional<Result> result;
};

[[nodiscard]] inline bool zero_metrics(const Metrics& row) noexcept {
    return row.pattern == Pattern::solid && row.chunks == 0U && row.logical == 0U &&
        row.object_bytes == 0U && row.record_capacity == 0U && row.retained == 0U &&
        row.saved == 0U && row.overhead == 0U && row.fixture_check == 0U;
}
[[nodiscard]] inline bool zero_outward(const Result& value) noexcept {
    return value.published_rows == 0U && value.read_calls == 0U && value.read_bytes == 0U &&
        value.refusals == 0U && value.checkpoints == 0U &&
        std::all_of(value.rows.begin(), value.rows.end(), zero_metrics);
}
[[nodiscard]] inline bool hold_cause(Cause cause) noexcept {
    switch (cause) {
    case Cause::abi: case Cause::allocation: case Cause::source: case Cause::status:
    case Cause::charge: case Cause::output: case Cause::count: case Cause::unexpected:
        return true;
    case Cause::none: case Cause::cancelled:
        return false;
    }
    return false;
}
[[nodiscard]] inline bool passed_result(const Result& value) noexcept {
    if (value.state != State::passed || value.cause != Cause::none ||
        value.published_rows != 4U || value.read_calls != 42U ||
        value.read_bytes != 2228232U || value.refusals != 8U ||
        value.checkpoints == 0U || value.checkpoints > 512U)
        return false;
    constexpr std::array<std::size_t, 4U> chunks{1U, 2U, 3U, 3U};
    constexpr std::array<Pattern, 4U> patterns{
        Pattern::solid, Pattern::pair, Pattern::mixed, Pattern::replacement};
    constexpr std::array<std::uint64_t, 4U> fingerprints{
        UINT64_C(0x7f59e7ab325f2325), UINT64_C(0x46756a7d7f771785),
        UINT64_C(0x135f15c00355b82d), UINT64_C(0xd85d38ee1b54d5b1)};
    std::size_t total = 0U;
    for (std::size_t i = 0U; i < chunks.size(); ++i) {
        const auto& row = value.rows[i];
        const auto logical = chunks[i] * 65536U;
        const auto objects = sizeof(Arena) + chunks[i] * sizeof(Arena::Chunk);
        if (row.pattern != patterns[i] || row.chunks != chunks[i] ||
            row.logical != logical || row.fixture_check != fingerprints[i] ||
            row.object_bytes != objects || row.object_bytes >= retained_exclusive ||
            row.record_capacity == 0U || row.record_capacity >= retained_exclusive - row.object_bytes ||
            row.retained != row.object_bytes + row.record_capacity ||
            row.saved != (logical > row.retained ? logical - row.retained : 0U) ||
            row.overhead != (row.retained > logical ? row.retained - logical : 0U))
            return false;
        total += logical;
    }
    return total == 589824U;
}

struct ViewModelTestAccess; // Explicit pure fixture access, never a native entry point.

class ViewModel final {
public:
    ViewModel() = default;
    ViewModel(const ViewModel&) = delete;
    ViewModel& operator=(const ViewModel&) = delete;
    ViewModel(ViewModel&&) = delete;
    ViewModel& operator=(ViewModel&&) = delete;

    [[nodiscard]] View view() const noexcept { return view_; }
    [[nodiscard]] Reason reason() const noexcept { return reason_; }
    [[nodiscard]] Token token() const noexcept { return {generation_}; }
    [[nodiscard]] bool launch_pending() const noexcept { return launch_pending_; }
    [[nodiscard]] bool acquired() const noexcept { return acquired_; }
    [[nodiscard]] bool cancellation_requested() const noexcept { return cancel_; }
    [[nodiscard]] bool safe_to_destroy() const noexcept {
        return view_ == View::closed && !launch_pending_ && !acquired_;
    }
    [[nodiscard]] std::optional<Result> displayed() const noexcept {
        // Copy only; caller cannot retain an alias to mutable model storage.
        return view_ == View::complete ? display_ : std::nullopt;
    }

    [[nodiscard]] std::optional<Token> begin() noexcept {
        if (!known_idle()) return std::nullopt;
        display_.reset();
        if (generation_ == std::numeric_limits<std::uint64_t>::max()) {
            view_ = View::refused;
            reason_ = Reason::exhausted;
            return std::nullopt;
        }
        ++generation_;
        launch_pending_ = true;
        cancel_ = false;
        closing_ = false;
        hint_seen_ = false;
        view_ = View::starting;
        reason_ = Reason::none;
        return token();
    }

    // True records only the same active cancel intent. It is not a claim
    // that a worker saw it, has already stopped, or is safe to destroy.
    [[nodiscard]] bool request_cancel() noexcept {
        if (!active()) return false;
        cancel_ = true;
        if (!closing_) view_ = View::cancel_pending;
        return true;
    }

    [[nodiscard]] Close request_close() noexcept {
        if (view_ == View::unknown) return Close::denied;
        if (active()) {
            closing_ = true;
            cancel_ = true;
            view_ = View::closing;
            return Close::waiting;
        }
        if (view_ == View::closed) return Close::allowed;
        if (!known_idle()) return Close::denied;
        close_known();
        return Close::allowed;
    }

    // Called only by one owner after its separate native launch observation.
    // Unknown or unexpected acquisition may own a worker; never discard it.
    [[nodiscard]] bool observe_launch(Token observed, Launch launch) noexcept {
        if (view_ == View::unknown) return false;
        if (observed != token() || observed.generation == 0U || !launch_pending_ || acquired_) {
            if (launch != Launch::absent) unknown(Reason::launch_unknown);
            return false;
        }
        if (launch == Launch::unknown) {
            unknown(Reason::launch_unknown);
            return false;
        }
        if (launch == Launch::acquired) {
            launch_pending_ = false;
            acquired_ = true;
            view_ = closing_ ? View::closing : cancel_ ? View::cancel_pending : View::running;
            return true;
        }
        if (launch != Launch::absent) {
            unknown(Reason::launch_unknown);
            return false;
        }
        // Known no worker. No native handle closure is implied or required.
        launch_pending_ = false;
        if (closing_) close_known();
        else {
            view_ = cancel_ ? View::cancelled : View::refused;
            reason_ = cancel_ ? Reason::cancel_requested : Reason::launch_absent;
        }
        return true;
    }

    // A numeric message is a wake hint only; never reads a result or proves
    // launch/retirement. The owner has an independent bounded poll.
    [[nodiscard]] bool hint(Token observed) noexcept {
        if (!active() || observed.generation == 0U || observed != token() || hint_seen_)
            return false;
        hint_seen_ = true;
        return true;
    }

    // A genuine native observer must independently establish this exact
    // context, natural signaled worker, ready handshake and known own Close.
    // The pure model cannot establish any of those external facts.
    [[nodiscard]] bool observe_poll(const Observation& observed) noexcept {
        if (view_ == View::unknown) return false;
        if (!acquired_ || launch_pending_ || observed.token.generation == 0U ||
            observed.token != token()) {
            unknown(Reason::poll_unknown);
            return false;
        }
        if (observed.poll == Poll::pending) {
            if (observed.result || observed.close_known) {
                unknown(Reason::poll_unknown);
                return false;
            }
            return true; // ready may already be true, but no retirement.
        }
        if (observed.poll != Poll::retired || !observed.ready ||
            !observed.close_known || !observed.result) {
            unknown(Reason::poll_unknown);
            return false;
        }

        // All lifetime observations now known; malformed result after this
        // point refuses metrics but does not claim uncertainty about a worker.
        acquired_ = false;
        display_.reset();
        if (closing_) {
            close_known();
            return true;
        }
        const auto& value = *observed.result;
        if (passed_result(value)) {
            if (cancel_) {
                view_ = View::cancelled;
                reason_ = Reason::cancel_requested;
            } else {
                display_ = value;
                view_ = View::complete;
                reason_ = Reason::none;
            }
            return true;
        }
        if (value.state == State::cancelled && value.cause == Cause::cancelled &&
            zero_outward(value)) {
            view_ = View::cancelled;
            reason_ = Reason::worker_cancelled;
            return true;
        }
        if (value.state == State::hold && hold_cause(value.cause) && zero_outward(value)) {
            view_ = View::refused;
            reason_ = Reason::worker_hold;
            return true;
        }
        view_ = View::refused;
        reason_ = Reason::malformed_result;
        return false;
    }

private:
    friend struct ViewModelTestAccess;
    [[nodiscard]] bool active() const noexcept {
        return view_ != View::unknown && view_ != View::closed &&
            (launch_pending_ || acquired_);
    }
    [[nodiscard]] bool known_idle() const noexcept {
        return !launch_pending_ && !acquired_ && !closing_ &&
            (view_ == View::idle || view_ == View::complete || view_ == View::cancelled ||
             view_ == View::refused);
    }
    void unknown(Reason cause) noexcept {
        if (view_ == View::unknown) return;
        display_.reset();
        view_ = View::unknown;
        reason_ = cause;
        // Do not guess or clear the outstanding resource state.
    }
    void close_known() noexcept {
        display_.reset();
        closing_ = true;
        view_ = View::closed;
        reason_ = Reason::closed;
    }

    View view_{View::idle};
    Reason reason_{Reason::none};
    std::uint64_t generation_{};
    bool launch_pending_{}, acquired_{}, cancel_{}, closing_{}, hint_seen_{};
    std::optional<Result> display_;
};
} // namespace flitzram::experimental::private_cpu::ui
