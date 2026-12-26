// Original direct portable private CPU harness controls.
#include "ram_private_cpu_harness.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdio>

namespace p = flitzram::experimental::private_cpu;

namespace {

bool empty(const p::Result& result) noexcept {
    return result.published_rows == 0U && result.read_calls == 0U &&
        result.read_bytes == 0U && result.refusals == 0U && result.checkpoints == 0U &&
        std::all_of(result.rows.begin(), result.rows.end(), [](const p::Metrics& row) {
            return row.chunks == 0U && row.logical == 0U && row.object_bytes == 0U &&
                row.record_capacity == 0U && row.retained == 0U && row.saved == 0U &&
                row.overhead == 0U && row.fixture_check == 0U;
        });
}

bool metrics(const p::Result& result) noexcept {
    if (result.state != p::State::passed || result.cause != p::Cause::none ||
        result.published_rows != 4U || result.read_calls != 42U ||
        result.read_bytes != 2228232U || result.refusals != 8U || result.checkpoints < 12U)
        return false;
    for (std::size_t n = 0U; n < p::specs.size(); ++n) {
        const auto& row = result.rows[n];
        const auto spec = p::specs[n];
        if (row.pattern != spec.pattern || row.chunks != spec.chunks ||
            row.logical != spec.chunks * p::chunk || row.fixture_check != spec.check ||
            row.object_bytes != sizeof(p::Arena) + spec.chunks * sizeof(p::Arena::Chunk) ||
            row.record_capacity == 0U || row.record_capacity >= p::retained_exclusive ||
            row.object_bytes > p::retained_exclusive - row.record_capacity ||
            row.retained != row.object_bytes + row.record_capacity ||
            row.retained >= p::retained_exclusive ||
            (row.retained <= row.logical ? row.overhead != 0U ||
                row.saved != row.logical - row.retained
                : row.saved != 0U || row.overhead != row.retained - row.logical))
            return false;
    }
    return true;
}

bool fixtures() {
    constexpr std::array<std::size_t, 4U> expected_sizes{65536U, 131072U, 196608U, 196608U};
    constexpr std::array<std::uint64_t, 4U> expected_checks{
        UINT64_C(0x7f59e7ab325f2325), UINT64_C(0x46756a7d7f771785),
        UINT64_C(0x135f15c00355b82d), UINT64_C(0xd85d38ee1b54d5b1)};
    for (std::size_t i = 0U; i < p::specs.size(); ++i) {
        const auto source = p::make_source(p::specs[i]);
        if (source.size() != expected_sizes[i] ||
            p::receipt_check(source) != expected_checks[i] ||
            !p::source_exact(source, p::specs[i]))
            return false;
    }
    auto invalid = p::specs[0];
    invalid.chunks = 4U;
    return p::make_source(invalid).empty() && !p::source_exact({}, invalid);
}

} // namespace

int main() {
    if (!fixtures()) return 1;
    const auto good = p::self_test();
    if (!metrics(good)) return 2;
    // Fixed checkpoints: before scratch, after first private put, after first
    // cold full chunk, and just before sealed success publication.
    const std::array<std::size_t, 4U> stops{1U, 8U, 10U, good.checkpoints};
    for (const auto checkpoint : stops) {
        const auto cancelled = p::self_test({nullptr, checkpoint});
        if (cancelled.state != p::State::cancelled || cancelled.cause != p::Cause::cancelled ||
            !empty(cancelled))
            return 3;
    }
    const std::atomic_bool already_requested{true};
    const auto cancelled = p::self_test({&already_requested, 0U});
    if (cancelled.state != p::State::cancelled || cancelled.cause != p::Cause::cancelled ||
        !empty(cancelled))
        return 4;
    if (std::printf("FLITZ_RAM_PRIVATE_CPU_HARNESS_R1 fixtures=4 logical=589824 rows=4 "
                    "cold_reads=42 cold_bytes=2228232 refusals=8 cancelled=5 named_cap=12910594 "
                    "device=NO system_ram=NO\n") < 0 || std::fflush(stdout) != 0)
        return 5;
    return 0;
}
