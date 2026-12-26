// Original pure owner-view-model synthetic receipts, no native/UI/worker calls.
#include "ram_private_cpu_view_model.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <limits>
#include <optional>

namespace p = flitzram::experimental::private_cpu;
namespace u = flitzram::experimental::private_cpu::ui;

namespace flitzram::experimental::private_cpu::ui {
struct ViewModelTestAccess {
    static void exhausted(ViewModel& model) noexcept {
        model.generation_ = std::numeric_limits<std::uint64_t>::max();
    }
};
}

namespace {

[[nodiscard]] p::Result good() noexcept {
    p::Result result{};
    result.state = p::State::passed;
    result.cause = p::Cause::none;
    result.published_rows = 4U;
    result.read_calls = 42U;
    result.read_bytes = 2228232U;
    result.refusals = 8U;
    result.checkpoints = 32U;
    constexpr std::array<std::size_t, 4U> chunks{1U, 2U, 3U, 3U};
    constexpr std::array<p::Pattern, 4U> patterns{
        p::Pattern::solid, p::Pattern::pair, p::Pattern::mixed, p::Pattern::replacement};
    constexpr std::array<std::uint64_t, 4U> checks{
        UINT64_C(0x7f59e7ab325f2325), UINT64_C(0x46756a7d7f771785),
        UINT64_C(0x135f15c00355b82d), UINT64_C(0xd85d38ee1b54d5b1)};
    // Synthetic capacities, not the previously measured console ABI values.
    for (std::size_t i = 0U; i < chunks.size(); ++i) {
        const auto logical = chunks[i] * 65536U;
        const auto objects = sizeof(p::Arena) + chunks[i] * sizeof(p::Arena::Chunk);
        const auto capacity = 128U + 64U * i;
        const auto retained = objects + capacity;
        result.rows[i] = {patterns[i], chunks[i], logical, objects, capacity, retained,
            logical > retained ? logical - retained : 0U,
            retained > logical ? retained - logical : 0U, checks[i]};
    }
    return result;
}
[[nodiscard]] p::Result terminal(p::State state, p::Cause cause) noexcept {
    p::Result result{};
    result.state = state;
    result.cause = cause;
    return result;
}
[[nodiscard]] bool launch(u::ViewModel& model) noexcept {
    const auto token = model.begin();
    return token && model.launch_pending() && model.observe_launch(*token, u::Launch::acquired) &&
        model.acquired() && !model.launch_pending() && model.view() == u::View::running;
}
[[nodiscard]] u::Observation retired(const u::ViewModel& model, p::Result result) noexcept {
    return {model.token(), u::Poll::retired, true, true, result};
}
[[nodiscard]] bool sticky_unknown(u::ViewModel& model) noexcept {
    const auto token = model.token();
    const auto reason = model.reason();
    return model.view() == u::View::unknown && !model.displayed() &&
        !model.safe_to_destroy() && !model.begin() && !model.request_cancel() &&
        model.request_close() == u::Close::denied &&
        !model.observe_launch(token, u::Launch::absent) &&
        !model.observe_poll(retired(model, good())) &&
        model.view() == u::View::unknown && model.reason() == reason && model.token() == token;
}
[[nodiscard]] bool done_without_rows(const u::ViewModel& model, u::View view,
                                     u::Reason reason) noexcept {
    return model.view() == view && model.reason() == reason && !model.displayed() &&
        !model.acquired() && !model.launch_pending();
}

[[nodiscard]] bool positives(std::size_t& count) noexcept {
    {
        u::ViewModel model;
        if (!launch(model) || !model.hint(model.token()) ||
            !model.observe_poll({model.token(), u::Poll::pending, true, false, {}}) ||
            model.view() != u::View::running || model.displayed() ||
            !model.observe_poll(retired(model, good())) || model.view() != u::View::complete)
            return false;
        const auto displayed = model.displayed();
        if (!displayed || !u::passed_result(*displayed) || model.acquired() || model.launch_pending())
            return false;
        const auto previous = model.token();
        const auto next = model.begin();
        if (!next || next->generation != previous.generation + 1U || model.displayed() ||
            !model.observe_launch(*next, u::Launch::absent))
            return false;
        ++count;
    }
    {
        u::ViewModel model;
        const auto initial = model.begin();
        if (!initial || !model.observe_launch(*initial, u::Launch::absent) ||
            !done_without_rows(model, u::View::refused, u::Reason::launch_absent))
            return false;
        const auto later = model.begin();
        if (!later || later->generation != initial->generation + 1U ||
            !model.observe_launch(*later, u::Launch::absent))
            return false;
        ++count;
    }
    {
        u::ViewModel model;
        if (!launch(model) || !model.request_cancel() || !model.request_cancel() ||
            model.view() != u::View::cancel_pending || !model.cancellation_requested() ||
            !model.observe_poll(retired(model, terminal(p::State::cancelled, p::Cause::cancelled))) ||
            !done_without_rows(model, u::View::cancelled, u::Reason::worker_cancelled))
            return false;
        ++count;
    }
    {
        u::ViewModel model;
        if (!launch(model) || !model.request_cancel() ||
            !model.observe_poll(retired(model, good())) ||
            !done_without_rows(model, u::View::cancelled, u::Reason::cancel_requested))
            return false;
        ++count;
    }
    {
        u::ViewModel model;
        const auto token = model.begin();
        if (!token || model.request_close() != u::Close::waiting ||
            !model.cancellation_requested() || model.safe_to_destroy() ||
            !model.observe_launch(*token, u::Launch::acquired) ||
            model.view() != u::View::closing || model.request_close() != u::Close::waiting ||
            !model.observe_poll(retired(model, good())) || !model.safe_to_destroy() ||
            model.displayed() || model.begin())
            return false;
        // Exact no-worker proof while closing a different proposal also
        // allows retirement of that proposal, not a fictional worker.
        u::ViewModel absent;
        const auto not_launched = absent.begin();
        if (!not_launched || absent.request_close() != u::Close::waiting ||
            !absent.observe_launch(*not_launched, u::Launch::absent) || !absent.safe_to_destroy())
            return false;
        ++count;
    }
    {
        u::ViewModel idle;
        u::ViewModel complete;
        if (idle.request_close() != u::Close::allowed || !idle.safe_to_destroy() ||
            idle.request_close() != u::Close::allowed || !launch(complete) ||
            !complete.observe_poll(retired(complete, good())) ||
            complete.request_close() != u::Close::allowed || !complete.safe_to_destroy() ||
            complete.displayed())
            return false;
        ++count;
    }
    return count == 6U;
}

enum class StartingView : std::uint8_t { starting, running, cancel_pending, closing, unknown, closed };
[[nodiscard]] bool starts_refused(std::size_t& count) noexcept {
    for (const auto state : {StartingView::starting, StartingView::running,
             StartingView::cancel_pending, StartingView::closing, StartingView::unknown,
             StartingView::closed}) {
        u::ViewModel model;
        if (state == StartingView::closed) {
            if (model.request_close() != u::Close::allowed) return false;
        } else {
            const auto token = model.begin();
            if (!token) return false;
            if (state != StartingView::starting && state != StartingView::unknown &&
                !model.observe_launch(*token, u::Launch::acquired))
                return false;
            if (state == StartingView::cancel_pending && !model.request_cancel()) return false;
            if (state == StartingView::closing && model.request_close() != u::Close::waiting) return false;
            if (state == StartingView::unknown &&
                (model.observe_launch(*token, u::Launch::unknown) || !sticky_unknown(model)))
                return false;
        }
        const auto old = model.view();
        const auto token = model.token();
        if (model.begin() || model.view() != old || model.token() != token || model.displayed())
            return false;
        ++count;
    }
    return count == 6U;
}
[[nodiscard]] bool launch_refused(std::size_t& count) noexcept {
    for (std::size_t i = 0U; i < 4U; ++i) {
        u::ViewModel model;
        const auto token = model.begin();
        if (!token) return false;
        auto event_token = *token;
        auto outcome = u::Launch::acquired;
        if (i == 0U && !model.observe_launch(*token, u::Launch::acquired)) return false;
        if (i == 1U) {
            if (!model.observe_launch(*token, u::Launch::absent) || !model.begin()) return false;
            // Old generation acquiring after known absence is a sticky
            // unexpected ownership report, not a stale wake hint.
        }
        if (i == 2U) ++event_token.generation;
        if (i == 3U) outcome = u::Launch::unknown;
        if (model.observe_launch(event_token, outcome) || !sticky_unknown(model)) return false;
        ++count;
    }
    return count == 4U;
}
[[nodiscard]] bool poll_refused(std::size_t& count) noexcept {
    for (std::size_t i = 0U; i < 7U; ++i) {
        u::ViewModel model;
        if (!launch(model)) return false;
        auto event = retired(model, good());
        switch (i) {
        case 0U: event.poll = u::Poll::pending; event.close_known = false; break;
        case 1U: event.poll = u::Poll::pending; event.result.reset(); break;
        case 2U: event.result.reset(); break;
        case 3U: event.close_known = false; break;
        case 4U: ++event.token.generation; break;
        case 5U: event.poll = u::Poll::unknown; break;
        case 6U: event.ready = false; break;
        default: return false;
        }
        if (model.observe_poll(event) || !sticky_unknown(model)) return false;
        ++count;
    }
    return count == 7U;
}

[[nodiscard]] bool terminal_refused(std::size_t& count) noexcept {
    for (std::size_t i = 0U; i < 8U; ++i) {
        u::ViewModel model;
        if (!launch(model)) return false;
        auto value = terminal(p::State::hold, p::Cause::source);
        switch (i) {
        case 0U: break; // Valid held failure, not malformed.
        case 1U: value.state = p::State::cancelled; break;
        case 2U: value.cause = p::Cause::none; break;
        case 3U: value.state = static_cast<p::State>(255U); break;
        case 4U: value.cause = static_cast<p::Cause>(255U); break;
        case 5U: value.rows[0].logical = 1U; break;
        case 6U: value.state = p::State::cancelled; value.cause = p::Cause::cancelled;
            value.read_calls = 1U; break;
        case 7U: value.cause = p::Cause::cancelled; break;
        default: return false;
        }
        const bool observed = model.observe_poll(retired(model, value));
        if (observed != (i == 0U) || !done_without_rows(model, u::View::refused,
                i == 0U ? u::Reason::worker_hold : u::Reason::malformed_result))
            return false;
        ++count;
    }
    return count == 8U;
}
[[nodiscard]] bool metrics_refused(std::size_t& count) noexcept {
    for (std::size_t i = 0U; i < 15U; ++i) {
        u::ViewModel model;
        if (!launch(model)) return false;
        auto value = good();
        auto& row = value.rows[0];
        switch (i) {
        case 0U: row.pattern = p::Pattern::pair; break;
        case 1U: ++row.chunks; break;
        case 2U: ++row.logical; break;
        case 3U: ++row.fixture_check; break;
        case 4U: ++row.object_bytes; break;
        case 5U: row.record_capacity = 0U; break;
        case 6U: ++row.retained; break;
        case 7U: ++row.saved; break;
        case 8U: ++row.overhead; break;
        case 9U: ++value.published_rows; break;
        case 10U: ++value.read_calls; break;
        case 11U: ++value.read_bytes; break;
        case 12U: ++value.refusals; break;
        case 13U: value.checkpoints = 513U; break;
        case 14U: value.cause = p::Cause::source; break;
        default: return false;
        }
        if (model.observe_poll(retired(model, value)) ||
            !done_without_rows(model, u::View::refused, u::Reason::malformed_result))
            return false;
        ++count;
    }
    return count == 15U;
}
[[nodiscard]] bool late_controls(std::size_t& count) noexcept {
    {
        u::ViewModel model;
        if (!launch(model) || !model.observe_poll(retired(model, good())) || !launch(model)) return false;
        auto stale = model.token();
        --stale.generation;
        if (model.hint(stale) || model.view() != u::View::running || model.displayed()) return false;
        ++count;
        auto future = model.token();
        ++future.generation;
        if (model.hint(future) || model.view() != u::View::running || model.displayed()) return false;
        ++count;
        if (!model.hint(model.token()) || model.hint(model.token()) ||
            model.view() != u::View::running || model.displayed()) return false;
        ++count;
        if (!model.observe_poll(retired(model, good()))) return false;
    }
    {
        u::ViewModel model;
        u::ViewModelTestAccess::exhausted(model);
        const auto token = model.token();
        if (model.begin() || model.begin() || model.token() != token ||
            model.view() != u::View::refused || model.reason() != u::Reason::exhausted ||
            model.request_close() != u::Close::allowed || !model.safe_to_destroy()) return false;
        ++count;
    }
    {
        u::ViewModel model;
        if (!launch(model) || model.request_close() != u::Close::waiting ||
            model.observe_poll({model.token(), u::Poll::unknown, false, false, {}}) ||
            !sticky_unknown(model) || model.request_close() != u::Close::denied)
            return false;
        ++count;
    }
    return count == 5U;
}

} // namespace

int main() {
    std::size_t positive = 0U, starts = 0U, launches = 0U, polls = 0U;
    std::size_t terminals = 0U, metrics = 0U, late = 0U;
    if (!positives(positive)) return 1;
    if (!starts_refused(starts) || !launch_refused(launches) || !poll_refused(polls)) return 2;
    if (!terminal_refused(terminals) || !metrics_refused(metrics) || !late_controls(late)) return 3;
    if (starts + launches + polls + terminals + metrics + late != 45U) return 4;
    if (std::printf("FLITZ_RAM_PRIVATE_CPU_VIEW_MODEL_R1 PASS positive=%zu start=%zu launch=%zu "
                    "poll=%zu terminal=%zu metrics=%zu late=%zu directed=45 "
                    "native=NO thread=NO gui=NO store=NO device=NO package=NO\n",
                    positive, starts, launches, polls, terminals, metrics, late) < 0 ||
        std::fflush(stdout) != 0)
        return 5;
    return 0;
}
