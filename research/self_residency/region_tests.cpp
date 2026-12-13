// One synthetic page. Exercise Region's real state transitions, not OS pressure.
#include "probe.hpp"

#include <cstddef>
#include <cstdio>
#include <cstring>

namespace {
alignas(4096) frm::Octet page[4096]{};

struct Replies {
    bool allocate, query, release;
};

// A, Q, F mean allocate, query, free. Lowercase means that call failed.
struct Trace {
    Replies replies{};
    char calls[5]{};
    std::size_t count{};
    bool exact = true;

    void record(char event, bool arguments_ok) noexcept {
        if (!arguments_ok || count >= sizeof(calls) - 1) {
            exact = false;
            return;
        }
        calls[count++] = event;
    }
};
Trace trace;

struct FakePages {
    static void* allocate(void* address, std::size_t n, DWORD flags, DWORD protection) noexcept {
        const bool ok = trace.replies.allocate;
        trace.record(ok ? 'A' : 'a', address == nullptr && n == sizeof(page) &&
                     flags == (MEM_RESERVE | MEM_COMMIT) && protection == PAGE_READWRITE);
        return ok ? page : nullptr;
    }

    static std::size_t query(const void* address, MEMORY_BASIC_INFORMATION* info,
                             std::size_t n) noexcept {
        const bool valid = address == page && info != nullptr && n == sizeof(*info);
        const bool ok = trace.replies.query;
        trace.record(ok ? 'Q' : 'q', valid);
        if (!ok || !valid) return 0;
        *info = {};
        info->BaseAddress = page;
        info->AllocationBase = page;
        info->RegionSize = sizeof(page);
        info->State = MEM_COMMIT;
        info->Type = MEM_PRIVATE;
        info->Protect = PAGE_READWRITE;
        info->AllocationProtect = PAGE_READWRITE;
        return sizeof(*info);
    }

    static BOOL release(void* address, std::size_t n, DWORD flags) noexcept {
        const bool ok = trace.replies.release;
        trace.record(ok ? 'F' : 'f', address == page && n == 0 && flags == MEM_RELEASE);
        return ok ? TRUE : FALSE;
    }
};

using Subject = frm::region_detail::Region<FakePages>;
static_assert(sizeof(Subject) == sizeof(frm::Region) && sizeof(frm::Region) == 16);

struct Expected {
    const char* label;
    Replies replies;
    int fault;
    bool active;
    std::size_t size, before_destruction;
    const char* calls;
};
constexpr Expected cases[] = {
    {"null",          {false, true,  true},  10, false,    0, 1, "a"},
    {"query",         {true,  false, true},  10, true,  4096, 2, "AqF"},
    {"query_cleanup", {true,  false, false}, 10, true,  4096, 2, "Aqf"},
    {"release",       {true,  true,  false}, 11, false,    0, 4, "AQQf"},
    {"success",       {true,  true,  true},   0, false,    0, 4, "AQQF"}
};

bool exercise(const Expected& expected) {
    trace = {};
    trace.replies = expected.replies;
    int fault = 0;
    bool active = false;
    std::size_t size = 0, before = 0;
    {
        Subject region;
        try {
            region.acquire(sizeof(page));
            region.release();
        } catch (frm::Fault reason) {
            fault = static_cast<int>(reason);
        }
        // Inspect while still alive. An inactive owner does not prove a free.
        active = region.active();
        size = region.size();
        before = trace.count;
    }
    if (std::printf("REGION %s fault=%d active=%d size=%zu before=%zu calls=%s exact=%d\n",
                    expected.label, fault, static_cast<int>(active), size, before,
                    trace.calls, static_cast<int>(trace.exact)) < 0) return false;
    return trace.exact && fault == expected.fault && active == expected.active &&
           size == expected.size && before == expected.before_destruction &&
           std::strcmp(trace.calls, expected.calls) == 0;
}
} // namespace

int main(int argc, char*[]) {
    if (argc != 1) return 2;
    try {
        bool passed = true;
        for (const auto& test : cases) {
            if (!exercise(test)) passed = false;
        }
        if (passed && std::puts("REGION_CONTROLS_OK") < 0) return 3;
        if (std::fflush(stdout) != 0) return 3;
        return passed ? 0 : 1;
    } catch (...) {
        return 4;
    }
}
