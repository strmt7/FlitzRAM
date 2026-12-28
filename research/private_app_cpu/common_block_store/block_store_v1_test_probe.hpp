// Original fixture-only controls. Never include in a production consumer.
// Compile the store/test variant with the same explicit macro and no product linkage.
#pragma once
#if !defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE) || FLITZ_PRIVATE_V1_STORE_TEST_PROBE != 1
#error "Private V1 store fixture controls require the exact test profile."
#endif
#include <atomic>
#include <cstddef>
namespace flitz::research::private_v1_store::fixture {
struct Observation {
    std::size_t allocations{};
    bool stop_injected{}, busy_seen{};
};
void arm(std::size_t fail_ordinal, std::atomic_bool* final_stop, bool probe_busy) noexcept;
[[nodiscard]] Observation observe() noexcept;
void clear() noexcept;
} // namespace flitz::research::private_v1_store::fixture
