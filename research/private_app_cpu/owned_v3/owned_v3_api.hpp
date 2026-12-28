// Original separate explicit app-owned V3 development facade.
// No legacy ABI/default, OS memory interception, driver or Store entitlement.
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace flitz::research::app_owned_v3 {
using Byte = std::uint8_t;
using View = std::span<const Byte>;
using Output = std::span<Byte>;
enum class Policy : std::uint8_t { incumbent_only, tagged_optional, deep_trial };
enum class Mode : std::uint8_t { empty, arena, tagged, jl, jt, js };
enum class Status : std::uint8_t {
    created,
    observed,
    stored,
    restored,
    closed,
    busy,
    state,
    stale,
    exhausted,
    extent,
    overlap,
    limits,
    scratch_quota,
    staging_quota,
    quota,
    allocation,
    record,
    cancelled
};
struct Limits {
    std::size_t retained_exclusive{}, named_stage{}, named_scratch{};
};
struct ReadLimits {
    std::size_t named_stage{}, named_scratch{};
};
struct Capacities {
    std::size_t chunk{}, empty_retained{}, max_retained_exclusive{}, max_named_stage{}, old_write_scratch{},
        old_read_scratch{}, deep_scratch{}, max_scratch{}, deep_trial_additional{};
};
struct Observation {
    Status status{Status::record};
    bool ready{}, closed{};
    Mode mode{Mode::empty};
    std::uint64_t generation{};
    std::size_t logical{}, dynamic{}, named_retained{};
    bool operator==(const Observation&) const noexcept = default;
};
struct Replacement {
    Status status{Status::record};
    bool deep_attempted{}, deep_skipped{}, deep_offered{};
    std::size_t incumbent_named{}, selected_named{}, complete_record{}, predecessor_complete{}, direct{}, linked{};
    std::size_t offered_complete{};  // Actual verified private offer, even when incumbent wins.
};
struct Creation;
class SessionV3 final {
  public:
    SessionV3(const SessionV3&) = delete;
    SessionV3& operator=(const SessionV3&) = delete;
    SessionV3(SessionV3&&) = delete;
    SessionV3& operator=(SessionV3&&) = delete;
    ~SessionV3() noexcept;
    [[nodiscard]] static Capacities capacities() noexcept;
    // Creation quota admits only the empty owner. Every replace explicitly
    // supplies its own retained/stage/scratch admission; no implicit persistence.
    // Named limits are source-owned accounting, not an allocator or RSS cap.
    [[nodiscard]] static Creation create(std::size_t retained_exclusive) noexcept;
    // Caller owns valid stable, nonoverlapping spans and cancellation for the
    // synchronous call. Handle destruction is externally synchronized.
    [[nodiscard]] Observation observe() const noexcept;
    [[nodiscard]] Replacement replace(std::uint64_t generation, View source, Limits limits,
                                      const std::atomic_bool& stop, Policy policy) noexcept;
    [[nodiscard]] Status read_into(std::uint64_t generation, std::size_t offset, Output output, ReadLimits limits,
                                   const std::atomic_bool& stop) const noexcept;
    [[nodiscard]] Status export_into(std::uint64_t generation, Output output, ReadLimits limits,
                                     const std::atomic_bool& stop) const noexcept;
    [[nodiscard]] Status close(std::uint64_t generation) noexcept;

  private:
    struct Impl;
    explicit SessionV3(std::unique_ptr<Impl> owner) noexcept;
    [[nodiscard]] Status read_impl(std::uint64_t generation, std::size_t offset, Output output, ReadLimits limits,
                                   const std::atomic_bool& stop, bool entire) const noexcept;
    std::unique_ptr<Impl> impl_;
};
struct Creation {
    Status status{Status::record};
    std::unique_ptr<SessionV3> owner{};
};
}  // namespace flitz::research::app_owned_v3
