#pragma once

// Original private native adapter. This file is a source candidate only;
// exact stock header/CRT/import rights and native execution are separate.
// Windows x64/ARM64, not x86 or ARM64EC. No GUI, file, process or device path.
#if !defined(_WIN32) || !defined(_WIN64) || \
    (!defined(_M_X64) && !defined(_M_ARM64)) || \
    (defined(_M_X64) && defined(_M_ARM64)) || defined(_M_ARM64EC)
#error "Private CPU worker requires the separately admitted Windows x64/ARM64 ABI"
#endif

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "ram_private_cpu_worker_bridge.hpp"
#include <windows.h>
#include <process.h>

#include <cstdint>
#include <optional>

namespace flitzram::experimental::private_cpu::worker {
static_assert(sizeof(DWORD) == 4U && sizeof(unsigned) == 4U);
static_assert(sizeof(HANDLE) == sizeof(std::uintptr_t) && sizeof(std::uintptr_t) == 8U);

// No native handle, pointer, Ops object, mutable Cell, or borrowed Result
// escapes this process-lifetime instance. First call belongs to the single
// UI/fixture owner before any window or worker creation. The owner must not
// exit until safe_to_exit() is true; external forced termination is outside
// this contract. The destructor neither closes an uncertain handle nor forces.
class Win32Session final {
  public:
    Win32Session() = delete;
    [[nodiscard]] static std::optional<Snapshot> snapshot() noexcept { return bridge().snapshot(); }
    [[nodiscard]] static bool begin() noexcept { return bridge().begin(); }
    [[nodiscard]] static bool request_cancel() noexcept { return bridge().request_cancel(); }
    [[nodiscard]] static ui::Close request_close() noexcept { return bridge().request_close(); }
    [[nodiscard]] static bool hint(Token token) noexcept { return bridge().hint(token); }
    [[nodiscard]] static bool poll() noexcept { return bridge().poll(); }
    [[nodiscard]] static bool safe_to_exit() noexcept { return bridge().safe_to_exit(); }

  private:
    struct Ops final {
        [[nodiscard]] static std::uint32_t thread() noexcept {
            return static_cast<std::uint32_t>(::GetCurrentThreadId());
        }
        [[nodiscard]] static std::uint32_t process() noexcept {
            return static_cast<std::uint32_t>(::GetCurrentProcessId());
        }
        // CRT performs normal thread retirement when this routine returns.
        // No post/message/window pointer or owner callback; one fixed source.
        static unsigned __stdcall entry(void* context) noexcept {
            return fixed_worker(static_cast<Cell*>(context));
        }
        [[nodiscard]] static Started start(Cell& cell) noexcept {
            unsigned id = 0U;
            const auto handle = ::_beginthreadex(nullptr, 0U, &entry, &cell, 0U, &id);
            return {handle, static_cast<std::uint32_t>(id)};
        }
        [[nodiscard]] static HANDLE held(std::uintptr_t value) noexcept {
            return reinterpret_cast<HANDLE>(value);
        }
        [[nodiscard]] static std::uint32_t held_thread(std::uintptr_t value) noexcept {
            return static_cast<std::uint32_t>(::GetThreadId(held(value)));
        }
        [[nodiscard]] static std::uint32_t held_process(std::uintptr_t value) noexcept {
            return static_cast<std::uint32_t>(::GetProcessIdOfThread(held(value)));
        }
        [[nodiscard]] static Wait wait(std::uintptr_t value) noexcept {
            const DWORD result = ::WaitForSingleObject(held(value), 0U);
            if (result == WAIT_TIMEOUT) return Wait::pending;
            if (result == WAIT_OBJECT_0) return Wait::signaled;
            return Wait::unknown;
        }
        [[nodiscard]] static std::optional<std::uint32_t> exit_code(std::uintptr_t value) noexcept {
            DWORD result = 0U;
            if (::GetExitCodeThread(held(value), &result) == FALSE) return {};
            return static_cast<std::uint32_t>(result);
        }
        [[nodiscard]] static bool close(std::uintptr_t value) noexcept {
            return ::CloseHandle(held(value)) != FALSE;
        }
    };
    [[nodiscard]] static Bridge<Ops>& bridge() noexcept {
        static Ops ops;
        static Bridge<Ops> owner(ops);
        return owner;
    }
};
} // namespace flitzram::experimental::private_cpu::worker
