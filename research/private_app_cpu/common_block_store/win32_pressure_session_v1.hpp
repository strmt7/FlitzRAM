// Original Windows-only own-app advisory pressure observation. No driver or
// memory reservation. This declaration exposes no native handle or provider.
#pragma once
#include "pressure_store_v1.hpp"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

namespace flitz::research::private_v1_win32_pressure {
namespace pressure=flitz::research::private_v1_pressure;

enum class Status : std::uint8_t {
    state, busy, alias, config, cancelled, start_failed, start_cancelled,
    ready, retired, exhausted, clock, age, query_failure, query_shape,
    ownership_unknown, memory_failure, memory_shape, observed, tick,
    // Stop observed before the first native call in sample/read_tick only.
    // Appended so every earlier typed status retains its numeric identity.
    cancelled_before_contact
};
static_assert(static_cast<std::uint8_t>(Status::cancelled)==4U&&
              static_cast<std::uint8_t>(Status::tick)==18U&&
              static_cast<std::uint8_t>(Status::cancelled_before_contact)==19U);
enum class Uncertain : std::uint8_t { none=0, low=1, high=2, both=3 };
struct Lifecycle {
    Status status{Status::state};
    Uncertain uncertain{Uncertain::none};
};
struct Observation {
    Status status{Status::state};
    Uncertain uncertain{Uncertain::none};
    pressure::Sample sample{};
    std::uint64_t now_ms{};
};
struct Tick {
    Status status{Status::state};
    Uncertain uncertain{Uncertain::none};
    std::uint64_t now_ms{};
};

// A caller-owned, one-start, nonmoving graph. The lifetime must be externally
// synchronized. An unknown owner forbids every further native operation.
// Explicit retire is mandatory before disposal of known owners; preserve this
// graph when uncertain. The destructor deliberately makes no native call and
// cannot establish retirement. No recovery of native structured exceptions or
// process-exit resource reclamation is asserted. Only the closed typed status
// describes an operation that returned.
class Win32PressureSessionV1 final {
  public:
    Win32PressureSessionV1() noexcept=default;
    Win32PressureSessionV1(const Win32PressureSessionV1&)=delete;
    Win32PressureSessionV1& operator=(const Win32PressureSessionV1&)=delete;
    Win32PressureSessionV1(Win32PressureSessionV1&&)=delete;
    Win32PressureSessionV1& operator=(Win32PressureSessionV1&&)=delete;
    ~Win32PressureSessionV1() noexcept=default;
    // A configured maximum bracket of 1..1000 elapsed milliseconds. Stop is a
    // stable, separate, monotonically requested atomic; a late request after
    // the final sequentially consistent load may race with success.
    [[nodiscard]] Lifecycle start(std::uint64_t maximum_bracket_ms,const std::atomic_bool& stop) noexcept;
    // Only cancelled_before_contact retains the ready graph on cancellation.
    // Started-sample cancellation retains the failed/retire-only distinction.
    [[nodiscard]] Observation sample(const std::atomic_bool& stop) noexcept;
    // At actual use of a sample, obtain a fresh tick (not a stale end value).
    // No sample sequence is consumed; the pressure store still evaluates its
    // own cursor and age. This is a coarse advisory clock, not a reservation.
    [[nodiscard]] Tick read_tick(const std::atomic_bool& stop) noexcept;
    // Retirement is explicit, synchronous, reverse acquisition order and
    // never repeated after an uncertain native result. No automatic retry.
    [[nodiscard]] Lifecycle retire() noexcept;
  private:
    enum class Phase : std::uint8_t { cold, opening, ready, failed, retired, unknown };
    enum class Owner : std::uint8_t { empty, reserved, owned, closed, uncertain };
    struct Slot {
        void* value{};
        Owner owner{Owner::empty};
    };
    [[nodiscard]] bool aliases(const std::atomic_bool& stop) const noexcept;
    [[nodiscard]] bool ready_exact() noexcept;
    [[nodiscard]] Uncertain unknown_slots() const noexcept;
    [[nodiscard]] Lifecycle retire_locked(Status terminal) noexcept;
    [[nodiscard]] Status query(std::size_t index,int& condition) noexcept;
    [[nodiscard]] Observation fail_sample(Status status) noexcept;
    std::array<Slot,2> slots_{};
    std::uint64_t maximum_bracket_ms_{},sequence_{},last_end_{};
    std::atomic_flag busy_{};
    Phase phase_{Phase::cold};
};
} // namespace flitz::research::private_v1_win32_pressure
