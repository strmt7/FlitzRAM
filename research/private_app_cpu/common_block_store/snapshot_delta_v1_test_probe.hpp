// Original fixture-only controls. No production/default use.
#pragma once
#if !defined(FLITZ_PRIVATE_V1_DELTA_TEST_PROBE) || FLITZ_PRIVATE_V1_DELTA_TEST_PROBE != 1
#error "Private V1 delta fixture controls require exact explicit test profile."
#endif
#include <atomic>
#include <cstddef>
namespace flitz::research::private_v1_delta::fixture {
struct Observation {std::size_t allocations{};bool stop_injected{};};
void arm(std::size_t fail_ordinal,std::atomic_bool* final_stop) noexcept;
[[nodiscard]] Observation observe() noexcept;
void clear() noexcept;
} // namespace flitz::research::private_v1_delta::fixture
