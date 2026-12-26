// Original private synthetic CPU owner UI candidate. Native syntax, runtime,
// manifest, install and device rights/actual are all separately UNASSESSED.
// No input paths, system-memory management, file/device/provider/Store route.
#include "ram_private_cpu_worker_win32.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cwchar>
#include <optional>

namespace p = flitzram::experimental::private_cpu;
namespace u = flitzram::experimental::private_cpu::ui;
namespace w = flitzram::experimental::private_cpu::worker;

namespace {
constexpr wchar_t window_class[] = L"FlitzRAM.PrivateSyntheticCpu.G2";
constexpr wchar_t title[] = L"FlitzRAM private synthetic CPU self-test";
constexpr int run_id = 101, cancel_id = 102, close_id = 103, status_id = 104;
constexpr DWORD message_slice_ms = 50U;
constexpr unsigned max_messages_per_slice = 64U;

struct DisplayKey {
    u::View view{};
    u::Reason reason{};
    w::Status native{};
    std::uint64_t generation{};
    bool held{}, attempted{}, known{}, fault{}, close{};
    constexpr bool operator==(const DisplayKey&) const noexcept = default;
};
struct WindowState final {
    HINSTANCE instance{};
    DWORD owner_thread{};
    HWND top{}, run{}, cancel{}, close{}, status{};
    bool creating{}, create_seen{}, user_data{}, window_known{}, controls{};
    bool operating{}, dispatching{}, run_intent{}, cancel_intent{}, close_intent{};
    bool fault{}, wait_fault{}, destroying{}, destroy_attempted{}, destroy_seen{},
         nc_destroy_seen{}, destroy_known{}, lost_unknown{};
    bool class_registered{}, class_close_attempted{}, class_closed{};
    std::optional<DisplayKey> last;
};
WindowState state; // Process lifetime; never free while owner/worker is unknown.

struct Operation {
    bool& busy;
    explicit Operation(bool& value) noexcept : busy(value) { busy = true; }
    ~Operation() { busy = false; }
    Operation(const Operation&) = delete;
    Operation& operator=(const Operation&) = delete;
};
[[nodiscard]] bool on_owner() noexcept {
    return state.owner_thread != 0U && ::GetCurrentThreadId() == state.owner_thread;
}
[[nodiscard]] LONG_PTR state_value() noexcept {
    return reinterpret_cast<LONG_PTR>(&state);
}
void fault() noexcept {
    state.fault = true;
    state.close_intent = true;
    state.run_intent = false;
}
[[nodiscard]] bool exact_user_data(HWND hwnd) noexcept {
    // Only compare the raw slot value to our exact process-owned address.
    // Never dereference a pointer supplied by an arbitrary window message.
    return state.user_data && state.top == hwnd &&
        ::GetWindowLongPtrW(hwnd, GWLP_USERDATA) == state_value();
}

LRESULT CALLBACK WindowProcedure(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam) noexcept {
    if (!on_owner()) {
        if (message == WM_CLOSE || message == WM_COMMAND) return 0;
        return ::DefWindowProcW(hwnd, message, wparam, lparam);
    }
    if (message == WM_NCCREATE) {
        // Only the OS create callback within the one exact CreateWindowEx
        // call may supply its CREATESTRUCTW. No later pointer adoption.
        if (!state.creating || state.create_seen || state.top != nullptr || lparam == 0)
            return FALSE;
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lparam);
        if (create->lpCreateParams != &state || create->hInstance != state.instance)
            return FALSE;
        ::SetLastError(0U);
        const auto previous = ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_value());
        const auto error = ::GetLastError();
        if (previous != 0 || error != 0U) {
            fault();
            return FALSE;
        }
        state.top = hwnd;
        state.user_data = true;
        state.create_seen = true;
        return TRUE;
    }
    if (hwnd != state.top) return ::DefWindowProcW(hwnd, message, wparam, lparam);
    if (!exact_user_data(hwnd)) {
        fault();
        state.lost_unknown = true;
        // Never allow DefWindowProc's implicit destruction from a close
        // message when private window custody itself is uncertain.
        if (message == WM_CLOSE || message == WM_COMMAND) return 0;
        return ::DefWindowProcW(hwnd, message, wparam, lparam);
    }
    switch (message) {
    case WM_COMMAND: {
        // This handler only records finite intent, never starts, polls,
        // closes or destroys a worker/window. Reentrant resource callbacks
        // cannot start a second operation. No message carries Result data.
        if (!state.controls || (static_cast<std::uintptr_t>(wparam) >> 32U) != 0U ||
            HIWORD(wparam) != BN_CLICKED) return 0;
        const auto control = reinterpret_cast<HWND>(lparam);
        switch (LOWORD(wparam)) {
        case run_id:
            if (control == state.run && !state.operating && !state.fault && !state.close_intent)
                state.run_intent = true;
            break;
        case cancel_id:
            if (control == state.cancel && !state.close_intent) state.cancel_intent = true;
            break;
        case close_id:
            if (control == state.close) state.close_intent = true;
            break;
        default: break;
        }
        return 0;
    }
    case WM_CLOSE:
        state.close_intent = true;
        state.run_intent = false;
        return 0; // No implicit DestroyWindow.
    case WM_QUERYENDSESSION:
        // Do not veto OS shutdown. It is an external lifecycle event,
        // not an application-proven normal retirement or power command.
        state.close_intent = true;
        state.run_intent = false;
        return TRUE;
    case WM_ENDSESSION:
        if (wparam != 0U) {
            state.close_intent = true;
            state.run_intent = false;
        }
        return 0;
    case WM_DESTROY:
        state.destroy_seen = true;
        if (!state.destroying) {
            fault();
            state.lost_unknown = true;
        }
        return 0; // No PostQuitMessage before the owner confirms retirement.
    case WM_NCDESTROY: {
        state.nc_destroy_seen = true;
        if (!state.destroying || !state.destroy_seen) {
            fault();
            state.lost_unknown = true;
        }
        ::SetLastError(0U);
        const auto previous = ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        const auto error = ::GetLastError();
        if (previous != state_value() || error != 0U) {
            fault();
            state.lost_unknown = true;
        } else {
            state.user_data = false;
        }
        state.top = nullptr;
        state.controls = false;
        state.run = nullptr;
        state.cancel = nullptr;
        state.close = nullptr;
        state.status = nullptr;
        return ::DefWindowProcW(hwnd, message, wparam, lparam);
    }
    default:
        return ::DefWindowProcW(hwnd, message, wparam, lparam);
    }
}

[[nodiscard]] bool register_window() noexcept {
    WNDCLASSEXW wc{};
    wc.cbSize = static_cast<UINT>(sizeof(wc));
    wc.lpfnWndProc = &WindowProcedure;
    wc.hInstance = state.instance;
    wc.hCursor = ::LoadCursorW(nullptr, MAKEINTRESOURCEW(32512U)); // IDC_ARROW
    wc.hbrBackground = reinterpret_cast<HBRUSH>(static_cast<INT_PTR>(COLOR_WINDOW + 1));
    wc.lpszClassName = window_class;
    if (wc.hCursor == nullptr) return false;
    state.class_registered = ::RegisterClassExW(&wc) != 0U;
    return state.class_registered;
}
[[nodiscard]] HWND child(const wchar_t* kind, const wchar_t* label, DWORD style,
                         int x, int y, int width, int height, int id) noexcept {
    return ::CreateWindowExW(0U, kind, label, static_cast<DWORD>(WS_CHILD | WS_VISIBLE) | style, x, y, width, height,
                             state.top, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                             state.instance, nullptr);
}
[[nodiscard]] bool control(HWND hwnd, int id) noexcept {
    return hwnd != nullptr && ::IsWindow(hwnd) != FALSE && ::GetParent(hwnd) == state.top &&
           ::GetDlgCtrlID(hwnd) == id;
}
[[nodiscard]] bool make_controls() noexcept {
    state.run = child(L"BUTTON", L"Run synthetic self-test", BS_PUSHBUTTON, 20, 20, 220, 36, run_id);
    if (!control(state.run, run_id) || state.fault || state.close_intent) return false;
    state.cancel = child(L"BUTTON", L"Cancel", BS_PUSHBUTTON, 250, 20, 120, 36, cancel_id);
    if (!control(state.cancel, cancel_id) || state.fault || state.close_intent) return false;
    state.close = child(L"BUTTON", L"Close", BS_PUSHBUTTON, 380, 20, 120, 36, close_id);
    if (!control(state.close, close_id) || state.fault || state.close_intent) return false;
    state.status = child(L"STATIC", L"Private test only", SS_LEFT, 20, 78, 690, 350, status_id);
    if (!control(state.status, status_id) || state.fault || state.close_intent) return false;
    const std::array<HWND, 4U> controls{state.run, state.cancel, state.close, state.status};
    for (std::size_t i = 0U; i < controls.size(); ++i)
        for (std::size_t j = i + 1U; j < controls.size(); ++j)
            if (controls[i] == controls[j]) return false;
    state.controls = control(state.run, run_id) && control(state.cancel, cancel_id) &&
                     control(state.close, close_id) && control(state.status, status_id);
    return state.controls;
}
[[nodiscard]] const wchar_t* label(u::View view) noexcept {
    switch (view) {
    case u::View::idle: return L"Ready for a bounded, process-owned synthetic CPU test.";
    case u::View::starting: return L"Starting the private worker.";
    case u::View::running: return L"Running synthetic CPU fixtures; no system RAM is modified.";
    case u::View::cancel_pending: return L"Cancellation requested; waiting for a safe checkpoint and retirement.";
    case u::View::complete: return L"Owned result complete.";
    case u::View::cancelled: return L"Cancelled; no partial metrics published.";
    case u::View::refused: return L"Test refused; no metrics published.";
    case u::View::closing: return L"Closing requested; waiting for known worker retirement.";
    case u::View::unknown: return L"Unable to verify worker lifetime. No automatic retry or forced close.";
    case u::View::closed: return L"Private owner closed.";
    }
    return L"Unknown private state.";
}
[[nodiscard]] bool enable(HWND hwnd, bool wanted) noexcept {
    (void)::EnableWindow(hwnd, wanted ? TRUE : FALSE); // Return is previous enabled state.
    return (::IsWindowEnabled(hwnd) != FALSE) == wanted;
}
[[nodiscard]] bool refresh(const w::Snapshot& snapshot) noexcept {
    if (!state.controls || !state.window_known || state.top == nullptr || state.lost_unknown)
        return true;
    const auto key = DisplayKey{snapshot.view, snapshot.reason, snapshot.native,
        snapshot.token.generation, snapshot.held, snapshot.close_attempted,
        snapshot.close_known, state.fault, state.close_intent};
    if (state.last && *state.last == key) return true;
    if (!control(state.run, run_id) || !control(state.cancel, cancel_id) ||
        !control(state.close, close_id) || !control(state.status, status_id))
        return false;
    std::array<wchar_t, 2048U> text{};
    int written = 0;
    if (snapshot.displayed && !state.fault && !state.close_intent) {
        const auto& r = *snapshot.displayed;
        if (!u::passed_result(r)) return false;
        const auto& a = r.rows[0];
        const auto& b = r.rows[1];
        const auto& c = r.rows[2];
        const auto& d = r.rows[3];
        written = ::swprintf_s(text.data(), text.size(),
            L"Fixed synthetic CPU fixtures only. Not system RAM or a speed benchmark.\r\n\r\n"
            L"Fixture             Logical bytes       Retained bytes       Saved bytes\r\n"
            L"Solid               %zu              %zu              %zu\r\n"
            L"Pair                %zu              %zu              %zu\r\n"
            L"Mixed               %zu              %zu              %zu\r\n"
            L"Replacement         %zu              %zu              %zu\r\n\r\n"
            L"Exact cold-read calls: %zu; cumulative bytes: %zu.\r\n"
            L"Retained bytes are named owned object/capacity charges, not RSS.\r\n"
            L"No device, package, Store entitlement or owner data is used.",
            a.logical, a.retained, a.saved, b.logical, b.retained, b.saved,
            c.logical, c.retained, c.saved, d.logical, d.retained, d.saved,
            r.read_calls, r.read_bytes);
    } else {
        const wchar_t* message = state.fault ?
            L"Private UI observation held. No new work or automatic recovery." : label(snapshot.view);
        written = ::swprintf_s(text.data(), text.size(), L"%ls\r\n\r\nPrivate synthetic CPU scope only.", message);
    }
    if (written < 0 || static_cast<std::size_t>(written) >= text.size() ||
        text[static_cast<std::size_t>(written)] != L'\0')
        return false;
    const bool run = !state.fault && !state.close_intent && !snapshot.held &&
        (snapshot.view == u::View::idle || snapshot.view == u::View::complete ||
         snapshot.view == u::View::cancelled || snapshot.view == u::View::refused);
    const bool cancel = !state.fault && !state.close_intent && snapshot.held &&
        (snapshot.view == u::View::running || snapshot.view == u::View::cancel_pending);
    Operation guard(state.operating);
    if (::SetWindowTextW(state.status, text.data()) == FALSE ||
        !enable(state.run, run) || !enable(state.cancel, cancel) || !enable(state.close, true))
        return false;
    state.last = key;
    return true;
}
void destroy_if_known() noexcept {
    if (state.destroy_attempted || !state.window_known || state.top == nullptr ||
        !w::Win32Session::safe_to_exit() || state.lost_unknown)
        return;
    if (!exact_user_data(state.top)) {
        fault();
        state.lost_unknown = true;
        return;
    }
    const HWND own = state.top;
    state.destroy_attempted = true;
    state.destroying = true;
    const BOOL retired = ::DestroyWindow(own); // One owner-only known attempt.
    state.destroying = false;
    if (retired == FALSE || !state.destroy_seen || !state.nc_destroy_seen ||
        state.top != nullptr || state.user_data || state.lost_unknown) {
        fault();
        state.lost_unknown = true;
        return;
    }
    state.destroy_known = true;
    state.window_known = false;
}
[[nodiscard]] std::optional<int> exit_if_known() noexcept {
    if (!w::Win32Session::safe_to_exit() || state.lost_unknown || state.top != nullptr ||
        state.user_data || (state.create_seen && !state.destroy_known))
        return {};
    if (state.class_registered && !state.class_closed) {
        if (state.class_close_attempted) return {};
        state.class_close_attempted = true;
        Operation guard(state.operating);
        if (::UnregisterClassW(window_class, state.instance) == FALSE) {
            fault(); // no retry or normal exit under unresolved class custody
            state.lost_unknown = true;
            return {};
        }
        state.class_closed = true;
    }
    return state.fault ? 78 : 0;
}
void consume_intent() noexcept {
    if (state.operating) return;
    Operation guard(state.operating);
    const auto before = w::Win32Session::snapshot();
    if (!before) { fault(); return; }
    if (before->view == u::View::unknown) {
        state.run_intent = false;
        state.cancel_intent = false;
        return; // No automatic re-observation/cancel/close successor from unknown.
    }
    if (state.close_intent || state.fault) {
        state.run_intent = false;
        state.cancel_intent = false;
        (void)w::Win32Session::request_close();
    } else if (state.cancel_intent) {
        state.cancel_intent = false;
        state.run_intent = false;
        (void)w::Win32Session::request_cancel();
    } else if (state.run_intent) {
        state.run_intent = false;
        if (state.controls && state.window_known)
            (void)w::Win32Session::begin();
    }
    const auto snapshot = w::Win32Session::snapshot();
    if (!snapshot) { fault(); return; }
    if (snapshot->held && snapshot->view != u::View::unknown)
        (void)w::Win32Session::poll();
    // A close request may have become terminal across the poll. Only the
    // bridge's known safe-to-exit predicate permits the one window action.
    if (state.close_intent || state.fault) destroy_if_known();
}
void bounded_messages() noexcept {
    // PeekMessage may synchronously dispatch nonqueued messages; WndProc
    // queues only finite intent, and this outer loop is the only worker owner.
    if (state.dispatching || state.operating) return;
    Operation dispatch_guard(state.dispatching);
    for (unsigned i = 0U; i < max_messages_per_slice; ++i) {
        MSG message{};
        if (::PeekMessageW(&message, nullptr, 0U, 0U, PM_REMOVE) == FALSE) break;
        if (message.message == WM_QUIT) {
            state.close_intent = true;
            state.run_intent = false;
            continue;
        }
        (void)::TranslateMessage(&message);
        (void)::DispatchMessageW(&message);
    }
}
} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR command, int) {
    if (instance == nullptr || command == nullptr || command[0] != L'\0') return 64;
    state.instance = instance;
    state.owner_thread = ::GetCurrentThreadId();
    // This is the first call to the process-lifetime session. No worker,
    // window or provider has been created by any prior path.
    const auto initial = w::Win32Session::snapshot();
    if (state.owner_thread == 0U || !initial || initial->view != u::View::idle ||
        initial->held || initial->token.generation != 0U) {
        // Invalid startup ownership is not a qualified normal exit.
        fault();
        state.lost_unknown = true;
    } else {
        {
            Operation guard(state.operating);
            if (!register_window()) fault();
            else {
                state.creating = true;
                const HWND created = ::CreateWindowExW(0U, window_class, title,
                    WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                    CW_USEDEFAULT, CW_USEDEFAULT, 760, 510, nullptr, nullptr, instance, &state);
                state.creating = false;
                if (created == nullptr) {
                    // API failure with no accepted window is known absence.
                    // An accepted create plus unexpected loss is not normal.
                    if (state.create_seen || state.top != nullptr || state.user_data)
                        state.lost_unknown = true;
                    fault();
                } else if (created != state.top || !exact_user_data(created)) {
                    fault();
                    state.lost_unknown = true;
                } else {
                    state.window_known = true;
                    if (!make_controls()) fault();
                    else {
                        (void)::ShowWindow(created, SW_SHOWNORMAL);
                        if (::IsWindowVisible(created) == FALSE) fault();
                    }
                }
            }
        }
    }

    for (;;) {
        bounded_messages();
        consume_intent();
        if (const auto code = exit_if_known()) return *code;
        const auto snapshot = w::Win32Session::snapshot();
        if (snapshot && !refresh(*snapshot)) fault();
        if (state.wait_fault) {
            // Terminal fault on the message-wait route: no retry, no new
            // worker. Passive fixed pacing remains only for existing owner
            // polling/intent and visible refusal; not a success fallback.
            ::Sleep(message_slice_ms);
            continue;
        }
        const DWORD observed = ::MsgWaitForMultipleObjectsEx(
            0U, nullptr, message_slice_ms, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (observed != WAIT_OBJECT_0 && observed != WAIT_TIMEOUT) {
            state.wait_fault = true;
            fault();
        }
    }
}
