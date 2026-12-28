// Original private app-owned static development facade. No retail ABI,
// native provider, system-wide memory or default codec change.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace flitz::research::app_owned_static {
using Byte = std::uint8_t;
using View = std::span<const Byte>;
using Output = std::span<Byte>;
enum class Policy : std::uint8_t { incumbent_only, tagged_optional };
enum class Mode : std::uint8_t { empty, arena, tagged };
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
    std::size_t chunk{}, minimum_empty_retained{}, persistent_overhead{};
    std::size_t maximum_retained_exclusive{}, maximum_stage{};
    std::size_t write_scratch{}, read_scratch{}, maximum_write_scratch{}, maximum_read_scratch{};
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
    bool attempted{}, skipped_stage{};
    std::size_t incumbent_named{}, selected_named{};
};
struct Creation;
class Session final {
  public:
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    Session(Session&&) = delete;
    Session& operator=(Session&&) = delete;
    ~Session() noexcept;
    // Explicit named object/scratch bounds, not allocator/RSS/system quotas.
    [[nodiscard]] static Capacities capacities() noexcept;
    [[nodiscard]] static Creation create(std::size_t retained_exclusive) noexcept;
    // Caller owns valid, stable spans and cancel for the synchronous call.
    // The Session handle's lifetime is externally synchronized; destroy only
    // after all calls have returned. Overlapping calls refuse BUSY, no spin.
    [[nodiscard]] Observation observe() const noexcept;
    [[nodiscard]] Replacement replace(std::uint64_t expected_generation, View input, Limits limits,
                                      const std::atomic_bool& cancel, Policy policy = Policy::incumbent_only) noexcept;
    [[nodiscard]] Status read_into(std::uint64_t expected_generation, std::size_t offset, Output output,
                                   ReadLimits limits, const std::atomic_bool& cancel) const noexcept;
    [[nodiscard]] Status export_into(std::uint64_t expected_generation, Output output, ReadLimits limits,
                                     const std::atomic_bool& cancel) const noexcept;
    [[nodiscard]] Status close(std::uint64_t expected_generation) noexcept;

  private:
    struct Impl;
    explicit Session(std::unique_ptr<Impl> owner) noexcept;
    [[nodiscard]] Status read_impl(std::uint64_t generation, std::size_t offset, Output output, ReadLimits limits,
                                   const std::atomic_bool& cancel, bool entire) const noexcept;
    std::unique_ptr<Impl> impl_;
};
struct Creation {
    Status status{Status::record};
    std::unique_ptr<Session> owner{};
};
}  // namespace flitz::research::app_owned_static
