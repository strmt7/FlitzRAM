// Original synthetic observer controls for the owner bridge. Handles and
// IDs below are inert integer fixtures, never native resources. The fixed
// worker is also called synchronously on the existing authored CPU harness.
#include "ram_private_cpu_worker_bridge.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <type_traits>

namespace p = flitzram::experimental::private_cpu;
namespace u = flitzram::experimental::private_cpu::ui;
namespace w = flitzram::experimental::private_cpu::worker;

namespace {
struct FakeOps final {
    std::uint32_t owner{11U}, own_process{22U}, observed_thread{33U}, observed_process{22U};
    w::Started receipt{101U, 33U};
    w::Wait waiting{w::Wait::pending};
    std::optional<std::uint32_t> exit{0U};
    bool close_ok{true}, bad_handle{};
    w::Cell* cell{};
    void (*nested)(void*) noexcept{};
    void* argument{};
    std::size_t starts{}, waits{}, exits{}, closes{}, identity_threads{}, identity_processes{};

    [[nodiscard]] std::uint32_t thread() noexcept { return owner; }
    [[nodiscard]] std::uint32_t process() noexcept { return own_process; }
    [[nodiscard]] w::Started start(w::Cell& supplied) noexcept {
        ++starts;
        cell = &supplied;
        if (nested != nullptr) nested(argument);
        return receipt;
    }
    void check(std::uintptr_t value) noexcept {
        if (value == 0U || value != receipt.handle) bad_handle = true;
    }
    [[nodiscard]] std::uint32_t held_thread(std::uintptr_t value) noexcept {
        ++identity_threads;
        check(value);
        return observed_thread;
    }
    [[nodiscard]] std::uint32_t held_process(std::uintptr_t value) noexcept {
        ++identity_processes;
        check(value);
        return observed_process;
    }
    [[nodiscard]] w::Wait wait(std::uintptr_t value) noexcept {
        ++waits;
        check(value);
        return waiting;
    }
    [[nodiscard]] std::optional<std::uint32_t> exit_code(std::uintptr_t value) noexcept {
        ++exits;
        check(value);
        return exit;
    }
    [[nodiscard]] bool close(std::uintptr_t value) noexcept {
        ++closes;
        check(value);
        if (nested != nullptr) nested(argument);
        return close_ok;
    }
    [[nodiscard]] std::array<std::size_t, 6U> actions() const noexcept {
        return {starts, waits, exits, closes, identity_threads, identity_processes};
    }
    [[nodiscard]] bool complete(const p::Result& result, bool ready = true,
                                bool wrong_token = false) noexcept {
        if (cell == nullptr) return false;
        const auto token = cell->armed.load(std::memory_order_acquire);
        if (token == 0U) return false;
        cell->result = result;
        cell->completed = wrong_token ? token + 1U : token;
        cell->ready.store(ready, std::memory_order_release);
        return true;
    }
};
using Bridge = w::Bridge<FakeOps>;
static_assert(!std::is_copy_constructible_v<Bridge> && !std::is_move_constructible_v<Bridge>);

// Same sealed synthetic result geometry already used by the independent G1
// model controls, not measured ABI charges or physical memory.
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
struct Reentry {
    Bridge& bridge;
    std::size_t calls{};
    bool good{true};
    static void attempt(void* value) noexcept {
        auto& self = *static_cast<Reentry*>(value);
        ++self.calls;
        // Exact reentrant start/close/poll/read/cancel/hint refused before
        // any additional resource operation, including during close.
        self.good = self.good && !self.bridge.snapshot() && !self.bridge.safe_to_exit() &&
            !self.bridge.begin() && !self.bridge.request_cancel() &&
            self.bridge.request_close() == u::Close::denied && !self.bridge.hint({1U}) &&
            !self.bridge.poll();
    }
};

[[nodiscard]] bool done(Bridge& b, u::View view, w::Status native, std::uint64_t gen,
                        bool displayed = false) noexcept {
    const auto state = b.snapshot();
    return state && state->view == view && state->native == native &&
        state->token.generation == gen && !state->held && state->close_attempted &&
        state->close_known && state->displayed.has_value() == displayed;
}
[[nodiscard]] bool finish(Bridge& b, FakeOps& ops) noexcept {
    if (!ops.complete(good())) return false;
    ops.waiting = w::Wait::signaled;
    return b.poll();
}
[[nodiscard]] bool positive(std::size_t& count) noexcept {
    {
        FakeOps ops;
        Bridge b(ops);
        Reentry reentry{b};
        ops.nested = &Reentry::attempt;
        ops.argument = &reentry;
        if (!b.begin() || reentry.calls != 1U || !reentry.good ||
            !b.hint({1U}) || b.hint({1U}) || b.hint({7U}) || b.begin() ||
            !ops.complete(good()) || !b.poll()) return false;
        const auto pending = b.snapshot();
        if (!pending || pending->view != u::View::running || pending->native != w::Status::pending ||
            pending->displayed || ops.exits != 0U || ops.closes != 0U || b.safe_to_exit())
            return false;
        ops.waiting = w::Wait::signaled;
        if (!b.poll() || !done(b, u::View::complete, w::Status::retired, 1U, true) ||
            reentry.calls != 2U || !reentry.good || ops.actions() !=
                std::array<std::size_t, 6U>{1U, 2U, 1U, 1U, 2U, 2U} || ops.bad_handle)
            return false;
        const auto detached = b.snapshot();
        if (!detached || !detached->displayed || !u::passed_result(*detached->displayed) ||
            b.poll() || b.request_close() != u::Close::allowed || !b.safe_to_exit() ||
            b.begin() || ops.closes != 1U) return false;
        ++count;
    }
    {
        FakeOps ops;
        Bridge b(ops);
        ops.receipt = {};
        if (b.begin()) return false;
        const auto absent = b.snapshot();
        if (!absent || absent->view != u::View::refused || absent->native != w::Status::launch_absent ||
            absent->held || absent->close_attempted || absent->token.generation != 1U ||
            ops.closes != 0U || ops.cell == nullptr || ops.cell->armed.load() != 0U) return false;
        ops.receipt = {101U, 33U};
        if (!b.begin() || !finish(b, ops) || !done(b, u::View::complete, w::Status::retired, 2U, true) ||
            b.request_close() != u::Close::allowed || !b.safe_to_exit() ||
            ops.starts != 2U || ops.closes != 1U || ops.bad_handle) return false;
        ++count;
    }
    {
        FakeOps ops;
        Bridge b(ops);
        if (!b.begin() || !ops.complete(good()) || !b.request_cancel() || !b.request_cancel() ||
            ops.cell == nullptr || !ops.cell->cancelled.load()) return false;
        ops.waiting = w::Wait::signaled;
        if (!b.poll() || !done(b, u::View::cancelled, w::Status::retired, 1U) || !b.begin())
            return false;
        p::Result terminal{};
        terminal.state = p::State::cancelled;
        terminal.cause = p::Cause::cancelled;
        if (!ops.complete(terminal) || !b.poll() ||
            !done(b, u::View::cancelled, w::Status::retired, 2U) ||
            b.request_close() != u::Close::allowed || !b.safe_to_exit() ||
            ops.starts != 2U || ops.closes != 2U) return false;
        ++count;
    }
    {
        FakeOps ops;
        Bridge b(ops);
        if (!b.begin() || b.request_close() != u::Close::waiting ||
            ops.cell == nullptr || !ops.cell->cancelled.load() || b.safe_to_exit() ||
            b.begin() || !b.poll() || !finish(b, ops) ||
            !done(b, u::View::closed, w::Status::retired, 1U) || !b.safe_to_exit() ||
            b.begin() || b.request_close() != u::Close::allowed || ops.closes != 1U)
            return false;
        ++count;
    }
    {
        FakeOps ops;
        Bridge b(ops);
        if (!b.begin()) return false;
        auto corrupt = good();
        corrupt.read_calls = 41U;
        if (!ops.complete(corrupt)) return false;
        ops.waiting = w::Wait::signaled;
        if (b.poll() || !done(b, u::View::refused, w::Status::refused, 1U) ||
            !b.begin() || !finish(b, ops) || !done(b, u::View::complete, w::Status::retired, 2U, true) ||
            b.request_close() != u::Close::allowed || !b.safe_to_exit() || ops.closes != 2U)
            return false;
        ++count;
    }
    {
        // Synchronous worker entry on fixed authored process-owned sources,
        // never a worker thread or native resource. Zero arm refuses.
        w::Cell invalid;
        if (w::fixed_worker(nullptr) != 1U || w::fixed_worker(&invalid) != 1U ||
            invalid.ready.load()) return false;
        w::Cell cancelled;
        cancelled.armed.store(7U, std::memory_order_release);
        cancelled.cancelled.store(true, std::memory_order_release);
        if (w::fixed_worker(&cancelled) != 0U || !cancelled.ready.load(std::memory_order_acquire) ||
            cancelled.completed != 7U || cancelled.result.state != p::State::cancelled ||
            cancelled.result.cause != p::Cause::cancelled || !u::zero_outward(cancelled.result))
            return false;
        w::Cell valid;
        valid.armed.store(8U, std::memory_order_release);
        if (w::fixed_worker(&valid) != 0U || !valid.ready.load(std::memory_order_acquire) ||
            valid.completed != 8U || !u::passed_result(valid.result))
            return false;
        ++count;
    }
    return true;
}

enum class Fault : std::uint8_t {
    contradictory_absence, missing_id, initial_thread, initial_process,
    wait, wait_enum, final_thread, final_process, exit_missing, exit_nonzero, exit_active,
    ready, generation, close
};
[[nodiscard]] bool unknown(Fault fault) noexcept {
    FakeOps ops;
    Bridge b(ops);
    w::Status reason = w::Status::state_unknown;
    bool initial = true;
    bool expected_held = true;
    switch (fault) {
    case Fault::contradictory_absence:
        ops.receipt = {0U, 33U}; reason = w::Status::launch_unknown; expected_held = false; break;
    case Fault::missing_id:
        ops.receipt = {101U, 0U}; reason = w::Status::identity_unknown; break;
    case Fault::initial_thread:
        ops.observed_thread = 34U; reason = w::Status::identity_unknown; break;
    case Fault::initial_process:
        ops.observed_process = 23U; reason = w::Status::identity_unknown; break;
    default:
        initial = false; break;
    }
    if (initial) {
        if (b.begin()) return false;
    } else {
        if (!b.begin()) return false;
        ops.waiting = w::Wait::signaled;
        if (!ops.complete(good(), fault != Fault::ready, fault == Fault::generation))
            return false;
        switch (fault) {
        case Fault::wait: ops.waiting = w::Wait::unknown; reason = w::Status::wait_unknown; break;
        case Fault::wait_enum: ops.waiting = static_cast<w::Wait>(255U); reason = w::Status::wait_unknown; break;
        case Fault::final_thread: ops.observed_thread = 34U; reason = w::Status::identity_unknown; break;
        case Fault::final_process: ops.observed_process = 23U; reason = w::Status::identity_unknown; break;
        case Fault::exit_missing: ops.exit.reset(); reason = w::Status::exit_unknown; break;
        case Fault::exit_nonzero: ops.exit = 1U; reason = w::Status::exit_unknown; break;
        case Fault::exit_active: ops.exit = 259U; reason = w::Status::exit_unknown; break;
        case Fault::ready: case Fault::generation: reason = w::Status::readiness_unknown; break;
        case Fault::close: ops.close_ok = false; reason = w::Status::close_unknown; break;
        default: return false;
        }
        if (b.poll()) return false;
    }
    const auto state = b.snapshot();
    if (!state || state->view != u::View::unknown || state->native != reason ||
        state->held != expected_held || state->displayed || state->close_known ||
        state->close_attempted != (fault == Fault::close) ||
        state->token.generation != 1U || ops.closes != (fault == Fault::close ? 1U : 0U) ||
        ops.bad_handle || ops.cell == nullptr || ops.cell->armed.load() != 1U)
        return false;
    const auto before = ops.actions();
    if (b.begin() || b.poll() || b.request_cancel() || b.request_close() != u::Close::denied ||
        b.hint({1U}) || b.safe_to_exit() || ops.actions() != before) return false;
    const auto after = b.snapshot();
    return after && after->view == state->view && after->native == state->native &&
        after->token == state->token && after->held == state->held &&
        after->close_attempted == state->close_attempted && !after->displayed;
}
[[nodiscard]] bool wrong_owner(std::size_t& count) noexcept {
    for (unsigned kind = 0U; kind < 2U; ++kind) {
        FakeOps ops;
        Bridge b(ops);
        if (!b.begin()) return false;
        const auto before = ops.actions();
        if (kind == 0U) ops.owner = 99U;
        else ops.own_process = 99U;
        if (b.snapshot() || b.begin() || b.poll() || b.request_cancel() ||
            b.request_close() != u::Close::denied || b.hint({1U}) || b.safe_to_exit() ||
            ops.actions() != before) return false;
        ops.owner = 11U;
        ops.own_process = 22U;
        if (!finish(b, ops) || b.safe_to_exit() || b.request_close() != u::Close::allowed ||
            !b.safe_to_exit() || ops.closes != 1U) return false;
        ++count;
    }
    return true;
}
} // namespace

int main() {
    std::size_t positives = 0U, unknowns = 0U, wrong = 0U;
    constexpr std::array faults{
        Fault::contradictory_absence, Fault::missing_id, Fault::initial_thread, Fault::initial_process,
        Fault::wait, Fault::wait_enum, Fault::final_thread, Fault::final_process,
        Fault::exit_missing, Fault::exit_nonzero, Fault::exit_active, Fault::ready, Fault::generation,
        Fault::close};
    if (!positive(positives)) return 1;
    for (auto fault : faults) {
        if (!unknown(fault)) return 1;
        ++unknowns;
    }
    if (!wrong_owner(wrong) || positives != 6U || unknowns != 14U || wrong != 2U) return 1;
    std::printf("FLITZ_RAM_PRIVATE_CPU_G2A_BRIDGE_PURE positive=%zu unknown=%zu sticky=%zu wrong_owner=%zu reentry=2 worker_sync=3 native=NO gui=NO device=NO\n",
                positives, unknowns, unknowns, wrong);
    return 0;
}
