// Original fixed-argument private CPU console ingredient. No package or GUI.
#include "ram_private_cpu_harness.hpp"

#if defined(FLITZ_PRIVATE_V1_INTERNAL_WORKSPACE)
#if FLITZ_PRIVATE_V1_INTERNAL_WORKSPACE != 1
#error "Internal private workspace requires the exact explicit source profile."
#endif
#include "private_workspace_v1.hpp"
#endif

#include <array>
#include <cstddef>
#include <cstdio>
#include <string_view>

namespace p = flitzram::experimental::private_cpu;

namespace {
bool emit(const p::Result& result) noexcept {
    // All metrics arrive already sealed. Any formatting/stream failure means
    // no accepted terminal receipt; no claim that OS writes are atomic.
    std::array<char, 4096U> report{};
    std::size_t at = 0U;
    for (const auto& row : result.rows) {
        const auto n = std::snprintf(report.data() + at, report.size() - at,
            "FLITZ_RAM_PRIVATE_CPU_ROW pattern=%u chunks=%zu logical=%zu object=%zu capacity=%zu "
            "retained=%zu saved=%zu overhead=%zu fixture=%016llx\n",
            static_cast<unsigned>(row.pattern), row.chunks, row.logical, row.object_bytes,
            row.record_capacity, row.retained, row.saved, row.overhead,
            static_cast<unsigned long long>(row.fixture_check));
        if (n <= 0 || static_cast<std::size_t>(n) >= report.size() - at) return false;
        at += static_cast<std::size_t>(n);
    }
    const auto n = std::snprintf(report.data() + at, report.size() - at,
        "FLITZ_RAM_PRIVATE_CPU_COMPLETE rows=%zu cold_reads=%zu cold_bytes=%zu refusals=%zu "
        "write_scratch=%zu read_scratch=%zu stage_limit=%zu named_cap=%zu "
        "timing=UNASSESSED system_ram=NO device=NO package=NO\n",
        result.published_rows, result.read_calls, result.read_bytes, result.refusals,
        p::Arena::named_write_scratch_bytes(), p::Arena::named_read_scratch_bytes(),
        p::stage_limit, p::named_budget);
    if (n <= 0 || static_cast<std::size_t>(n) >= report.size() - at) return false;
    at += static_cast<std::size_t>(n);
    return std::fwrite(report.data(), 1U, at, stdout) == at && std::fflush(stdout) == 0;
}
} // namespace

int main(int argc, char** argv) {
#if defined(FLITZ_PRIVATE_V1_INTERNAL_WORKSPACE)
    if (argc == 2 && argv != nullptr && argv[1] != nullptr &&
        std::string_view(argv[1]) == "--workspace") {
        return flitz::research::private_v1_workspace::run_stdio();
    }
#endif
    if (argc != 2 || argv == nullptr || argv[1] == nullptr ||
        std::string_view(argv[1]) != "--self-test") {
        (void)std::fputs("FLITZ_RAM_PRIVATE_CPU_REFUSED reason=arguments\n", stdout);
        return 64;
    }
    const auto result = p::self_test();
    if (result.state != p::State::passed) {
        (void)std::printf("FLITZ_RAM_PRIVATE_CPU_HOLD cause=%u rows=0\n",
                          static_cast<unsigned>(result.cause));
        return 78;
    }
    return emit(result) ? 0 : 79;
}
