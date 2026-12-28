// Original fixture-only controls. No production consumer or product/default path.
#pragma once
#if !defined(FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE) || FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE != 1
#error "Private V1 snapshot fixture controls require exact explicit test profile."
#endif
#include <atomic>
#include <cstddef>
namespace flitz::research::private_v1_snapshot::fixture {
using BeforeFinalObservation = void (*)(void*) noexcept;
struct Observation { std::size_t allocations{}; bool stop_injected{}, before_observe_called{}; };
void arm(std::size_t fail_ordinal, std::atomic_bool* final_stop,
         BeforeFinalObservation before_observe, void* context) noexcept;
[[nodiscard]] Observation observe() noexcept;
void clear() noexcept;
} // namespace flitz::research::private_v1_snapshot::fixture
