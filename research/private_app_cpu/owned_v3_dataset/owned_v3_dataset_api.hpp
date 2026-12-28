// Original separate bounded clean app-owned V3 dataset development API.
// No old dataset/default, system-wide RAM interception, driver or Store route.
#pragma once
#include "../owned_v3/owned_v3_api.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>

namespace flitz::research::app_owned_v3 {
enum class DatasetStatus : std::uint8_t {
    created,
    observed,
    opened,
    accepted,
    published,
    restored,
    exported,
    aborted,
    closed,
    busy,
    state,
    stale,
    exhausted,
    extent,
    sequence,
    overlap,
    limits,
    scratch_quota,
    staging_quota,
    quota,
    allocation,
    record,
    cancelled
};
struct DatasetLimits {
    std::size_t retained_exclusive{}, named_stage{}, named_scratch{};
    bool operator==(const DatasetLimits&) const noexcept = default;
};
struct DatasetReadLimits {
    std::size_t named_stage{}, named_scratch{};
};
struct DatasetCapacities {
    std::size_t chunk{}, max_chunks{}, max_logical{}, empty_retained{}, max_retained_exclusive{}, max_named_stage{},
        max_named_scratch{}, outer_scratch{}, fixed_allowance{};
};
struct DatasetInfo {
    DatasetStatus status{DatasetStatus::record};
    bool ready{}, active{}, closed{};
    std::uint64_t generation{};
    std::size_t logical{}, chunks{}, selected_named{}, pending_logical{}, pending_chunks{}, accepted{}, pending_named{},
        occupied_named{};
    bool operator==(const DatasetInfo&) const noexcept = default;
};
class DatasetV3;
class DatasetTicket final {
  public:
    DatasetTicket(const DatasetTicket&) noexcept = default;
    DatasetTicket& operator=(const DatasetTicket&) noexcept = default;

  private:
    friend class DatasetV3;
    DatasetTicket(std::uint64_t birth, std::uint64_t attempt, std::uint64_t generation) noexcept
        : birth_(birth), attempt_(attempt), generation_(generation) {}
    std::uint64_t birth_, attempt_, generation_;
};
struct DatasetBegin {
    DatasetStatus status{DatasetStatus::record};
    std::optional<DatasetTicket> ticket{};
};
struct DatasetAppend {
    DatasetStatus status{DatasetStatus::record};
    std::size_t ordinal{}, logical{};
    Mode mode{Mode::empty};
    Replacement child{};
};
struct DatasetCreation;
class DatasetV3 final {
  public:
    DatasetV3(const DatasetV3&) = delete;
    DatasetV3& operator=(const DatasetV3&) = delete;
    DatasetV3(DatasetV3&&) = delete;
    DatasetV3& operator=(DatasetV3&&) = delete;
    ~DatasetV3() noexcept;
    [[nodiscard]] static DatasetCapacities capacities() noexcept;
    // Creation admits only the empty owner; each begin has explicit limits.
    // Named resource accounting is not a universal allocator/RSS bound.
    [[nodiscard]] static DatasetCreation create(std::size_t retained_exclusive) noexcept;
    [[nodiscard]] DatasetInfo observe() const noexcept;
    [[nodiscard]] DatasetBegin begin(std::uint64_t generation, std::size_t logical, DatasetLimits limits,
                                     const std::atomic_bool& stop, Policy policy) noexcept;
    // Source is borrowed and stable only during this synchronous call.
    // Matching-ticket failure aborts pending candidate, not committed owner.
    [[nodiscard]] DatasetAppend append(DatasetTicket ticket, std::size_t ordinal, View source,
                                       const std::atomic_bool& stop) noexcept;
    [[nodiscard]] DatasetStatus commit(DatasetTicket ticket, const std::atomic_bool& stop) noexcept;
    [[nodiscard]] DatasetStatus abort(DatasetTicket ticket) noexcept;
    // Caller owns valid stable nonoverlapping spans and cancellation. Destruction
    // is externally synchronized; no child owner or internal pointer is exposed.
    [[nodiscard]] DatasetStatus read_into(std::uint64_t generation, std::size_t offset, Output output,
                                          DatasetReadLimits limits, const std::atomic_bool& stop) const noexcept;
    [[nodiscard]] DatasetStatus export_into(std::uint64_t generation, Output output, DatasetReadLimits limits,
                                            const std::atomic_bool& stop) const noexcept;
    [[nodiscard]] DatasetStatus close(std::uint64_t generation) noexcept;

  private:
    struct Impl;
    explicit DatasetV3(std::unique_ptr<Impl> owner) noexcept;
    [[nodiscard]] DatasetStatus read_impl(std::uint64_t generation, std::size_t offset, Output output,
                                          DatasetReadLimits limits, const std::atomic_bool& stop,
                                          bool entire) const noexcept;
    std::unique_ptr<Impl> impl_;
};
struct DatasetCreation {
    DatasetStatus status{DatasetStatus::record};
    std::unique_ptr<DatasetV3> owner{};
};
}  // namespace flitz::research::app_owned_v3
