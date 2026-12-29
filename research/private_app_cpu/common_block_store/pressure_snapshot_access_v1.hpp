// Original private-app pressure-admitted complete V1 snapshots. No new wire,
// persistence, native API, OS reservation or owner address exposure.
#pragma once
#include "pressure_store_v1.hpp"
#include "snapshot_manifest_v1.hpp"
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>

namespace flitz::research::private_v1_pressure {
namespace snapshot=flitz::research::private_v1_snapshot;
enum class SnapshotPlanState : std::uint8_t { geometry, global_charge, stage, planned };
struct SnapshotPlan {
    SnapshotPlanState state{SnapshotPlanState::geometry};
    std::size_t child_stage{},stage{},charge{},extent{};
    bool operator==(const SnapshotPlan&) const noexcept=default;
};
// Pure declared dimensions for independent geometry controls; not admission,
// actual owner observation or proof of a snapshot body.
struct SnapshotDeclaredShape {
    std::size_t slots{},occupied{},payload{},directory{},extent{},retained_limit{};
    std::uint64_t logical{},origin_generation{},named_retained{};
};
struct SnapshotReceipt {
    Status status{Status::request};
    SnapshotPlanState plan{SnapshotPlanState::geometry};
    snapshot::Status child{snapshot::Status::extent};
    std::size_t child_bound{},stage{},charge{},extent{},actual_child_stage{};
    std::uint64_t sequence{};
    bool consumed{},child_invoked{};
};
struct SnapshotExport {
    SnapshotReceipt receipt{};
    snapshot::Meta meta{};
    std::size_t written{},rows{};
};
struct SnapshotRestoration {
    SnapshotReceipt receipt{};
    std::unique_ptr<PressureStoreV1> owner{};
    std::size_t rows{},batches{};
};

// Fixed private friend only. No raw owner, generic callback or reusable permit.
// Borrowed ranges must remain valid, stable and disjoint, lifetime externally
// synchronized, cancellation monotonic seq_cst. Every successful export
// publishes exactly once after the complete private check.
class PressureSnapshotAccessV1 final {
  public:
    [[nodiscard]] static SnapshotPlan plan_declared(SnapshotDeclaredShape shape,std::size_t caller_extent,
                                                    std::size_t ceiling,bool exporting) noexcept;
    [[nodiscard]] static SnapshotPlan plan_export(store::Info observed,std::uint64_t generation,
                                                  std::size_t caller_extent,std::size_t ceiling) noexcept;
    [[nodiscard]] static SnapshotPlan plan_restore(snapshot::Meta declared,std::size_t caller_extent,
                                                   std::size_t retained_limit,std::size_t ceiling) noexcept;
    [[nodiscard]] static SnapshotExport export_into(PressureStoreV1& owner,std::uint64_t generation,
                                                   Mutable output,std::size_t ceiling,Sample sample,
                                                   std::uint64_t now,const std::atomic_bool& stop) noexcept;
    [[nodiscard]] static SnapshotRestoration restore(View wire,snapshot::Meta expected,
                                                      std::size_t retained_limit,std::size_t ceiling,
                                                      Policy policy,Sample sample,std::uint64_t now,
                                                      const std::atomic_bool& stop) noexcept;
#if defined(FLITZ_PRIVATE_V1_PRESSURE_SNAPSHOT_TEST_PROBE)
    // Fixture-only re-entry while holding the same private guard. No owner
    // address or generic callback escapes, and the normal operation must refuse.
    struct BusyControl {
        bool outer_acquired{};
        SnapshotExport result{};
    };
    [[nodiscard]] static BusyControl busy_export_for_test(PressureStoreV1& owner,std::uint64_t generation,
                                                          Mutable output,std::size_t ceiling,Sample sample,
                                                          std::uint64_t now,const std::atomic_bool& stop) noexcept;
#endif
};
} // namespace flitz::research::private_v1_pressure
