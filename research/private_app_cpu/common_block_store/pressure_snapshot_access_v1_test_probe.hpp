// Independent fixture-only hooks for pressure snapshot access; not production.
#pragma once
#if !defined(FLITZ_PRIVATE_V1_PRESSURE_SNAPSHOT_TEST_PROBE) || FLITZ_PRIVATE_V1_PRESSURE_SNAPSHOT_TEST_PROBE != 1
#error "Private V1 pressure snapshot fixture controls require exact explicit test profile."
#endif
#include <atomic>
#include <cstddef>
namespace flitz::research::private_v1_pressure::snapshot_fixture {
struct Observation {
    std::size_t allocations{},corruptions{},final_checks{};
};
void arm(std::size_t fail_allocation,std::atomic_bool* final_stop,bool corrupt_child) noexcept;
[[nodiscard]] Observation observe() noexcept;
void clear() noexcept;
} // namespace flitz::research::private_v1_pressure::snapshot_fixture
