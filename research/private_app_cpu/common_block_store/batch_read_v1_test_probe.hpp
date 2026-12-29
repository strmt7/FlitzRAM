// Fixture-only batch read controls. No production linkage or owner exposure.
#pragma once
#if !defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE) || FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE != 1
#error "Batch read fixture controls require the exact test profile."
#endif
#if !defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE) || FLITZ_PRIVATE_V1_STORE_TEST_PROBE != 1
#error "Batch read fixture controls require the exact store test profile."
#endif
#include <atomic>
#include <cstddef>
namespace flitz::research::private_v1_store::batch_fixture {
struct Observation { std::size_t attempts{},completed{}; };
void arm_decode_failure(std::size_t ordinal) noexcept;
[[nodiscard]] Observation observe() noexcept;
void clear_decode() noexcept;
} // namespace flitz::research::private_v1_store::batch_fixture
namespace flitz::research::private_v1_pressure::batch_fixture {
void arm_after_admission(std::atomic_bool* stop) noexcept;
void clear_admission() noexcept;
} // namespace flitz::research::private_v1_pressure::batch_fixture
