#pragma once

// Original private single-owner worker bridge. The portable template has no
// OS dependency; an exact native adapter or a separate synthetic test-only
// observer supplies operations. Neither a template receipt nor a fake handle
// constitutes native authority. No file, product, device or package route.
#include "ram_private_cpu_view_model.hpp"

#include <atomic>
#include <cstdint>
#include <optional>
#include <type_traits>
#include <utility>

namespace flitzram::experimental::private_cpu::worker {
using ui::Token;
enum class Wait : std::uint8_t { pending, signaled, unknown };
enum class Status : std::uint8_t {
    idle, launch_absent, launched, pending, retired, refused,
    launch_unknown, identity_unknown, wait_unknown, exit_unknown,
    readiness_unknown, close_unknown, state_unknown
};
struct Started {
    std::uintptr_t handle{};
    std::uint32_t thread{};
};
struct Cell final {
    // Owner initializes while no worker is held; worker takes armed with
    // acquire. Worker writes result and completed only before ready release.
    std::atomic<std::uint64_t> armed{};
    std::atomic_bool cancelled{}, ready{};
    std::uint64_t completed{};
    Result result{};
    Cell() = default;
    Cell(const Cell&) = delete;
    Cell& operator=(const Cell&) = delete;
};

[[nodiscard]] inline unsigned fixed_worker(Cell* cell) noexcept {
    if (cell == nullptr) return 1U;
    const auto generation = cell->armed.load(std::memory_order_acquire);
    if (generation == 0U) return 1U;
    cell->result = self_test(Cancel{&cell->cancelled, 0U});
    cell->completed = generation;
    cell->ready.store(true, std::memory_order_release);
    return 0U;
}

struct Snapshot {
    ui::View view{ui::View::unknown};
    ui::Reason reason{ui::Reason::none};
    Status native{Status::idle};
    Token token{};
    bool held{}, close_attempted{}, close_known{};
    std::optional<Result> displayed;
};

// Sole-owner protocol. Ops has a closed noexcept interface; the only native
// instantiation is a separately qualified process-lifetime Win32 session.
// A synthetic Ops may supply arbitrary test observations but never native
// authority. No destructor closes, waits or terminates a worker.
template <class Ops> class Bridge final {
    static_assert(noexcept(std::declval<Ops&>().thread()));
    static_assert(noexcept(std::declval<Ops&>().process()));
    static_assert(noexcept(std::declval<Ops&>().start(std::declval<Cell&>())));
    static_assert(noexcept(std::declval<Ops&>().held_thread(std::uintptr_t{})));
    static_assert(noexcept(std::declval<Ops&>().held_process(std::uintptr_t{})));
    static_assert(noexcept(std::declval<Ops&>().wait(std::uintptr_t{})));
    static_assert(noexcept(std::declval<Ops&>().exit_code(std::uintptr_t{})));
    static_assert(noexcept(std::declval<Ops&>().close(std::uintptr_t{})));
    static_assert(std::is_same_v<decltype(std::declval<Ops&>().thread()), std::uint32_t>);
    static_assert(std::is_same_v<decltype(std::declval<Ops&>().process()), std::uint32_t>);
    static_assert(std::is_same_v<decltype(std::declval<Ops&>().start(std::declval<Cell&>())), Started>);
    static_assert(std::is_same_v<decltype(std::declval<Ops&>().held_thread(std::uintptr_t{})), std::uint32_t>);
    static_assert(std::is_same_v<decltype(std::declval<Ops&>().held_process(std::uintptr_t{})), std::uint32_t>);
    static_assert(std::is_same_v<decltype(std::declval<Ops&>().wait(std::uintptr_t{})), Wait>);
    static_assert(std::is_same_v<decltype(std::declval<Ops&>().exit_code(std::uintptr_t{})),
                                std::optional<std::uint32_t>>);
    static_assert(std::is_same_v<decltype(std::declval<Ops&>().close(std::uintptr_t{})), bool>);

  public:
    explicit Bridge(Ops& ops) noexcept
        : ops_(ops), owner_thread_(ops.thread()), owner_process_(ops.process()) {}
    Bridge(const Bridge&) = delete;
    Bridge& operator=(const Bridge&) = delete;
    Bridge(Bridge&&) = delete;
    Bridge& operator=(Bridge&&) = delete;

    [[nodiscard]] std::optional<Snapshot> snapshot() noexcept {
        if (!owner() || entered_) return {};
        return Snapshot{model_.view(), model_.reason(), status_, model_.token(),
                        handle_ != 0U, close_attempted_, close_known_, model_.displayed()};
    }
    [[nodiscard]] bool safe_to_exit() noexcept {
        // Process exit is never inferred solely from a UI close request.
        if (!owner() || entered_) return false;
        return model_.safe_to_destroy() && handle_ == 0U && thread_ == 0U &&
               cell_.armed.load(std::memory_order_acquire) == 0U &&
               !model_.acquired() && !model_.launch_pending();
    }

    [[nodiscard]] bool begin() noexcept {
        if (!owner() || entered_) return false;
        Enter guard(entered_);
        if (model_.view() == ui::View::unknown) return false;
        if (model_.acquired() || model_.launch_pending()) return false;
        if (handle_ != 0U || thread_ != 0U ||
            cell_.armed.load(std::memory_order_acquire) != 0U) {
            hold(Status::state_unknown);
            return false;
        }
        const auto token = model_.begin();
        if (!token) return false;

        // No worker has been acquired for this new generation. Publish only
        // after complete owner initialization; native worker can start before
        // the owner receives Started. No owner-side reads of its result here.
        cell_.cancelled.store(false, std::memory_order_relaxed);
        cell_.ready.store(false, std::memory_order_relaxed);
        cell_.completed = 0U;
        cell_.result = Result{};
        close_attempted_ = false;
        close_known_ = false;
        cell_.armed.store(token->generation, std::memory_order_release);
        const auto started = ops_.start(cell_);
        handle_ = started.handle;
        thread_ = started.thread;
        if (handle_ == 0U) {
            if (thread_ != 0U) {
                hold(Status::launch_unknown);
                return false;
            }
            cell_.armed.store(0U, std::memory_order_release);
            if (!model_.observe_launch(*token, ui::Launch::absent)) {
                hold(Status::state_unknown);
                return false;
            }
            status_ = Status::launch_absent;
            return false;
        }
        if (!identity()) {
            hold(Status::identity_unknown);
            return false;
        }
        if (!model_.observe_launch(*token, ui::Launch::acquired)) {
            hold(Status::state_unknown);
            return false;
        }
        status_ = Status::launched;
        return true;
    }

    [[nodiscard]] bool request_cancel() noexcept {
        if (!owner() || entered_) return false;
        Enter guard(entered_);
        if (!model_.request_cancel()) return false;
        cell_.cancelled.store(true, std::memory_order_release);
        return true;
    }

    [[nodiscard]] ui::Close request_close() noexcept {
        if (!owner() || entered_) return ui::Close::denied;
        Enter guard(entered_);
        if (model_.view() == ui::View::unknown) return ui::Close::denied;
        const auto outcome = model_.request_close();
        if (outcome == ui::Close::waiting) {
            cell_.cancelled.store(true, std::memory_order_release);
        } else if (outcome == ui::Close::allowed &&
                   (handle_ != 0U || thread_ != 0U ||
                    cell_.armed.load(std::memory_order_acquire) != 0U)) {
            hold(Status::state_unknown);
            return ui::Close::denied;
        }
        return outcome;
    }

    [[nodiscard]] bool hint(Token token) noexcept {
        if (!owner() || entered_) return false;
        Enter guard(entered_);
        return model_.hint(token);
    }

    [[nodiscard]] bool poll() noexcept {
        if (!owner() || entered_) return false;
        Enter guard(entered_);
        if (model_.view() == ui::View::unknown) return false;
        if (!model_.acquired()) {
            if (handle_ != 0U || thread_ != 0U || model_.launch_pending())
                hold(Status::state_unknown);
            return false;
        }
        if (handle_ == 0U || thread_ == 0U || close_attempted_ ||
            cell_.armed.load(std::memory_order_acquire) != model_.token().generation) {
            hold(Status::state_unknown);
            return false;
        }
        const auto token = model_.token();
        const auto bridge_wait_observation = ops_.wait(handle_);
        if (bridge_wait_observation == Wait::pending) {
            // Ready can precede natural signal. Never read result/completed
            // or close the handle in this branch.
            if (!model_.observe_poll({token, ui::Poll::pending,
                                      cell_.ready.load(std::memory_order_acquire), false, {}})) {
                hold(Status::state_unknown);
                return false;
            }
            status_ = Status::pending;
            return true;
        }
        if (bridge_wait_observation != Wait::signaled) {
            hold(Status::wait_unknown);
            return false;
        }
        if (!identity()) {
            hold(Status::identity_unknown);
            return false;
        }
        const auto code = ops_.exit_code(handle_);
        if (!code || *code != 0U) {
            hold(Status::exit_unknown);
            return false;
        }
        if (!cell_.ready.load(std::memory_order_acquire) ||
            cell_.completed != token.generation || token.generation == 0U) {
            hold(Status::readiness_unknown);
            return false;
        }
        // Signaled exact handle, fixed return, release/acquire completion and
        // same generation establish only this local observed normal route.
        // Result is copied privately; close must succeed before G1 sees it.
        const auto result = cell_.result;
        close_attempted_ = true;
        if (!ops_.close(handle_)) {
            hold(Status::close_unknown);
            return false;
        }
        close_known_ = true;
        handle_ = 0U;
        thread_ = 0U;
        cell_.armed.store(0U, std::memory_order_release);
        const auto accepted = model_.observe_poll({token, ui::Poll::retired, true, true, result});
        if (model_.view() == ui::View::unknown) {
            hold(Status::state_unknown);
            return false;
        }
        status_ = accepted ? Status::retired : Status::refused;
        return accepted;
    }

  private:
    // Reentrant owner callbacks cannot enter a transition or obtain an
    // intermediate snapshot. The owner check uses a fixed non-dispatching
    // identity query; the guard precedes all resource/provider operations.
    struct Enter {
        bool& flag;
        explicit Enter(bool& value) noexcept : flag(value) { flag = true; }
        ~Enter() { flag = false; }
        Enter(const Enter&) = delete;
        Enter& operator=(const Enter&) = delete;
    };
    [[nodiscard]] bool owner() noexcept {
        return owner_thread_ != 0U && owner_process_ != 0U &&
               ops_.thread() == owner_thread_ && ops_.process() == owner_process_;
    }
    [[nodiscard]] bool identity() noexcept {
        return handle_ != 0U && thread_ != 0U &&
               ops_.held_thread(handle_) == thread_ && ops_.held_process(handle_) == owner_process_;
    }
    void hold(Status status) noexcept {
        if (native_unknown_) return;
        native_unknown_ = true;
        status_ = status;
        if (model_.view() == ui::View::unknown) return;
        if (model_.launch_pending())
            (void)model_.observe_launch(model_.token(), ui::Launch::unknown);
        else
            (void)model_.observe_poll({model_.token(), ui::Poll::unknown, false, false, {}});
        // Preserve handle, attempt latch, cell and generation under unknown.
    }

    Ops& ops_;
    const std::uint32_t owner_thread_, owner_process_;
    ui::ViewModel model_;
    Cell cell_;
    std::uintptr_t handle_{};
    std::uint32_t thread_{};
    Status status_{Status::idle};
    bool entered_{}, close_attempted_{}, close_known_{}, native_unknown_{};
};
} // namespace flitzram::experimental::private_cpu::worker
