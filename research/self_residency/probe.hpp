#pragma once
// Developer-only observation of the current process. No foreign addresses,
// process handles, working-set adjustment, locks, services or file inputs.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x0A00000D
#endif
#ifndef PSAPI_VERSION
#define PSAPI_VERSION 2
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <psapi.h>
#include <bcrypt.h>

#include "arena.hpp"
#include <cstdio>
#include <cstdint>

#if !defined(NTDDI_WIN10_CU) || NTDDI_VERSION < NTDDI_WIN10_CU || PSAPI_VERSION != 2
#error FRM1 requires the published EX2 declarations and PSAPI v2.
#endif

namespace frm {
inline constexpr std::size_t measured_page = 4096;
inline constexpr std::size_t largest = source_bytes + directory;

namespace region_detail {
// Compile-time seam for the tests. No extra state or runtime dispatch in Region.
struct NativePages {
    static void* allocate(void* address, std::size_t n, DWORD flags, DWORD protection) noexcept {
        return ::VirtualAlloc(address, n, flags, protection);
    }

    static std::size_t query(const void* address, MEMORY_BASIC_INFORMATION* info,
                             std::size_t n) noexcept {
        return ::VirtualQuery(address, info, n);
    }

    static BOOL release(void* address, std::size_t n, DWORD flags) noexcept {
        return ::VirtualFree(address, n, flags);
    }
};

// Only page-exact requests in this study. No native-heap arena, reserve
// overhang, growing vector, allocator hint or implicit direct slack.
template<class Pages>
class Region {
    Octet* data_ = nullptr;
    std::size_t size_ = 0;

    void validate(std::size_t extent) const {
        MEMORY_BASIC_INFORMATION info{};
        ensure(data_ != nullptr && extent > 0 &&
               reinterpret_cast<std::uintptr_t>(data_) % measured_page == 0 &&
               Pages::query(data_, &info, sizeof(info)) == sizeof(info) &&
               info.BaseAddress == data_ && info.AllocationBase == data_ &&
               info.RegionSize == extent && info.State == MEM_COMMIT &&
               info.Type == MEM_PRIVATE && info.Protect == PAGE_READWRITE &&
               info.AllocationProtect == PAGE_READWRITE, Fault::allocation);
    }

    void revalidate() {
        const auto extent = size_;
        size_ = 0;
        validate(extent);
        size_ = extent;
    }
public:
    Region() = default;
    Region(const Region&) = delete;
    Region& operator=(const Region&) = delete;
    Region(Region&&) = delete;
    Region& operator=(Region&&) = delete;
    ~Region() {
        // Failure unwinding only. No success can be reported on this path.
        if (data_) (void)Pages::release(data_, 0, MEM_RELEASE);
    }

    // Nonzero size means usable; data_ alone may be held only for cleanup.
    bool active() const { return size_ != 0; }
    std::size_t size() const { return size_; }

    void acquire(std::size_t n) {
        ensure(data_ == nullptr && n && n <= largest && n % measured_page == 0,
               Fault::geometry);
        data_ = static_cast<Octet*>(Pages::allocate(
            nullptr, n, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        // A refused allocation owns nothing. A failed query still needs cleanup.
        validate(n);
        size_ = n;
    }

    Bytes bytes() {
        ensure(active(), Fault::allocation);
        return {data_, size_};
    }

    void touch() {
        revalidate();
        volatile Octet* p = data_;
        for (std::size_t j = 0; j < size_; j += measured_page) {
            const Octet value = p[j];
            p[j] = value;
        }
    }

    void release() {
        revalidate();
        auto* p = data_;
        data_ = nullptr;
        size_ = 0;
        ensure(Pages::release(p, 0, MEM_RELEASE) != 0, Fault::release);
    }
};
} // namespace region_detail

using Region = region_detail::Region<region_detail::NativePages>;

inline void verify_sha(Bytes bytes, const char* wanted) {
    ensure(!bytes.empty() && bytes.size() <= largest && std::strlen(wanted) == 64,
           Fault::hash);
    Octet digest[32]{};
    const auto result = ::BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0,
        bytes.data(), static_cast<ULONG>(bytes.size()), digest,
        static_cast<ULONG>(sizeof(digest)));
    ensure(result >= 0, Fault::hash);
    constexpr char hex[] = "0123456789abcdef";
    for (std::size_t j = 0; j < sizeof(digest); ++j) {
        ensure(hex[digest[j] >> 4] == wanted[2 * j] &&
               hex[digest[j] & 15] == wanted[2 * j + 1], Fault::identity);
    }
}

using Count = unsigned long long;
static_assert(sizeof(Count) == 8);
static_assert(sizeof(PROCESS_MEMORY_COUNTERS_EX2) == 96);

inline Count ticks() {
    LARGE_INTEGER stamp{};
    ensure(::QueryPerformanceCounter(&stamp) && stamp.QuadPart >= 0, Fault::clock);
    return static_cast<Count>(stamp.QuadPart);
}

inline Count intervals(FILETIME t) {
    return (static_cast<Count>(t.dwHighDateTime) << 32) | t.dwLowDateTime;
}

struct Snapshot {
    Count begin, end, kernel, user, private_commit, private_ws, working;
    Count peak_commit, peak_working, shared_commit;

    void read() {
        begin = ticks();
        const auto process = ::GetCurrentProcess();
        PROCESS_MEMORY_COUNTERS_EX2 m{};
        constexpr auto size = static_cast<DWORD>(sizeof(m));
        constexpr Count unset = ~Count{0};
        m.PrivateUsage = unset;
        m.PrivateWorkingSetSize = unset;
        m.SharedCommitUsage = unset;
        ensure(::GetProcessMemoryInfo(process, reinterpret_cast<PPROCESS_MEMORY_COUNTERS>(&m),
                                      size) != 0, Fault::counters);
        ensure(m.cb == size && m.PrivateUsage != unset && m.PrivateUsage != 0 &&
               m.PrivateWorkingSetSize != unset && m.PrivateWorkingSetSize != 0 &&
               m.SharedCommitUsage != unset && m.PrivateUsage == m.PagefileUsage &&
               m.WorkingSetSize >= m.PrivateWorkingSetSize &&
               m.PeakPagefileUsage >= m.PrivateUsage &&
               m.PeakWorkingSetSize >= m.WorkingSetSize, Fault::counters);
        FILETIME created{}, exited{}, os{}, app{};
        ensure(::GetProcessTimes(process, &created, &exited, &os, &app) != 0, Fault::clock);
        kernel = intervals(os);
        user = intervals(app);
        private_commit = m.PrivateUsage;
        private_ws = m.PrivateWorkingSetSize;
        working = m.WorkingSetSize;
        peak_commit = m.PeakPagefileUsage;
        peak_working = m.PeakWorkingSetSize;
        shared_commit = m.SharedCommitUsage;
        end = ticks();
        ensure(end >= begin, Fault::clock);
    }
};

class Timeline {
    Count frequency_ = 0;
    DWORD granularity_ = 0;
    std::size_t next_ = 0;
    Snapshot rows_[5]{};
    static constexpr char order[] = "BXSRT";
public:
    void prepare() {
        SYSTEM_INFO sys{};
        ::GetSystemInfo(&sys);
        ensure(sys.dwPageSize == measured_page &&
               sys.dwAllocationGranularity >= measured_page &&
               sys.dwAllocationGranularity % measured_page == 0, Fault::platform);
        granularity_ = sys.dwAllocationGranularity;
        LARGE_INTEGER freq{};
        ensure(::QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, Fault::clock);
        frequency_ = static_cast<Count>(freq.QuadPart);
        // Same warmup in both arms. Exercise every published API before B.
        Region warm;
        warm.acquire(measured_page);
        warm.touch();
        verify_sha(warm.bytes(), "ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7");
        warm.release();
        Snapshot trial{};
        trial.read();
    }

    void sample(char label) {
        ensure(next_ < 5 && label == order[next_], Fault::counters);
        auto& now = rows_[next_];
        now.read();
        if (next_) {
            const auto& old = rows_[next_ - 1];
            ensure(now.begin >= old.end && now.kernel >= old.kernel && now.user >= old.user,
                   Fault::clock);
            ensure(now.peak_commit >= old.peak_commit && now.peak_working >= old.peak_working,
                   Fault::counters);
        }
        ++next_;
    }

    void print() const {
        ensure(next_ == 5, Fault::counters);
        ensure(std::printf("page=%zu granularity=%lu frequency=%llu\n",
                           measured_page, granularity_, frequency_) > 0, Fault::output);
        for (std::size_t i = 0; i < 5; ++i) {
            const auto& x = rows_[i];
            ensure(std::printf("%c begin=%llu end=%llu kernel100ns=%llu user100ns=%llu "
                               "private_commit=%llu private_ws=%llu working=%llu "
                               "peak_commit=%llu peak_working=%llu shared_commit=%llu\n",
                               order[i], x.begin, x.end, x.kernel, x.user, x.private_commit,
                               x.private_ws, x.working, x.peak_commit, x.peak_working,
                               x.shared_commit) > 0, Fault::output);
        }
    }
};
} // namespace frm
