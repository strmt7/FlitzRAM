// Original private-app pressure-admitted V1 owner. No OS, driver or new wire.
#pragma once
#include "block_store_v1.hpp"
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace flitz::research::private_v1_pressure {
namespace store=flitz::research::private_v1_store;
namespace codec=flitz::codec::v1;
using View=codec::View;
using Mutable=codec::Mutable;
inline constexpr std::size_t wrapper_named=65536U;
inline constexpr std::uint64_t minimum_reserve=1048576ULL;
inline constexpr std::uint64_t maximum_reserve=17179869184ULL;
inline constexpr std::size_t minimum_charge=store::fixed_named+wrapper_named;
inline constexpr std::size_t maximum_charge=49377464U;
enum class Level : std::uint8_t { clear, pressure, unavailable };
enum class Status : std::uint8_t {
    planned, admitted, child_result, busy, alias, configuration, state, stale_generation,
    request, stage, cancelled, sample_invalid, sample_stale, pressure, charge_cap,
    physical, commit, allocation, quarantined
};
struct Policy {
    std::uint64_t reserve{},max_charge{},max_age_ms{};
    bool operator==(const Policy&) const noexcept=default;
};
struct Sample {
    Level level{Level::unavailable};
    std::uint64_t sequence{},measured_ms{},physical_available{},commit_available{};
};
struct Cursor {
    std::uint64_t sequence{},measured_ms{},now_ms{};
    bool operator==(const Cursor&) const noexcept=default;
};
struct Decision {
    Status status{Status::sample_invalid};
    Cursor cursor{};
    bool consumed{};
};
struct Plan {
    Status status{Status::request};
    std::size_t stage{},charge{},caller{};
    bool retiring{};
    bool operator==(const Plan&) const noexcept=default;
};
enum class BatchGeometryState : std::uint8_t { geometry, global_charge, stage, planned };
struct BatchGeometry {
    BatchGeometryState state{BatchGeometryState::geometry};
    std::size_t stage{},charge{},output{},logical{},maximum_logical{},count{},caller{};
    bool operator==(const BatchGeometry&) const noexcept=default;
};
// Declared shape only, never actual owner or pressure authorization.
[[nodiscard]] BatchGeometry plan_batch_read_declared(std::size_t old_named,std::size_t slots,
    std::span<const store::ReadShape> ranges,std::size_t output,std::size_t ceiling) noexcept;
struct ShapeEdit {
    std::size_t index{};
    store::Change change{};
    std::size_t logical{},body{},wire{};
    std::uint32_t codec{};
};
// Pure advisory calculations, not a reservation/owner authorization. Shape helpers
// accept scalar declared dimensions only; the owning wrapper obtains actual dimensions.
[[nodiscard]] bool valid_policy(Policy policy) noexcept;
[[nodiscard]] Decision evaluate(Policy policy,Cursor prior,Sample sample,std::uint64_t now_ms,
                                std::size_t charge) noexcept;
[[nodiscard]] Plan plan_create(std::size_t slots,std::size_t retained) noexcept;
[[nodiscard]] Plan plan_mutate(std::size_t old_named,std::size_t slots,std::span<const ShapeEdit> edits,
                               bool importing) noexcept;
[[nodiscard]] Plan plan_read(std::size_t old_named,std::size_t logical,std::size_t offset,
                             std::size_t output) noexcept;
[[nodiscard]] Plan plan_export(std::size_t old_named,std::size_t wire,std::size_t output) noexcept;
[[nodiscard]] Plan plan_erase(std::size_t old_named,std::size_t slots,
                              std::span<const std::size_t> indices) noexcept;
[[nodiscard]] Plan plan_close() noexcept;
[[nodiscard]] Status check_ceiling(Plan plan,std::size_t ceiling) noexcept;
struct Receipt {
    Status status{Status::request};
    store::Status child{store::Status::record};
    std::size_t stage{},charge{};
    std::uint64_t sequence{};
    bool consumed{},child_invoked{},retiring{};
};
struct Observation {
    Status status{Status::state};
    store::Info info{};
    Cursor cursor{};
};
struct SlotObservation {
    Status status{Status::state};
    store::SlotInfo slot{};
};
struct Mutation {
    Receipt receipt{};
    store::Mutation result{};
};
struct BatchRead {
    Receipt receipt{};
    store::BatchRead result{};
};
struct Creation;
class PressureStoreV1 final {
  public:
    PressureStoreV1(const PressureStoreV1&)=delete;
    PressureStoreV1& operator=(const PressureStoreV1&)=delete;
    PressureStoreV1(PressureStoreV1&&)=delete;
    PressureStoreV1& operator=(PressureStoreV1&&)=delete;
    ~PressureStoreV1() noexcept=default;
    // A caller-normalized fresh pressure sample is advisory, never system resource
    // reservation. No background thread, automatic erasure, eviction or fallback.
    [[nodiscard]] static Creation create(std::size_t slots,std::size_t retained,Policy policy,
                                         Sample sample,std::uint64_t now_ms,
                                         const std::atomic_bool& stop) noexcept;
    [[nodiscard]] Observation observe() noexcept;
    [[nodiscard]] SlotObservation slot_info(std::uint64_t generation,std::size_t index) noexcept;
    // Valid stable borrowed ranges, externally synchronized lifetime. Contending
    // operations refuse busy. A consumed sample cannot be replayed, including after
    // a valid resource refusal. An arbitrarily late monotonic SC stop may succeed.
    [[nodiscard]] Mutation apply(std::uint64_t generation,std::span<const store::Edit> edits,
                                 std::size_t stage_ceiling,Sample sample,std::uint64_t now_ms,
                                 const std::atomic_bool& stop) noexcept;
    [[nodiscard]] Mutation recover(std::uint64_t generation,std::span<const store::RecoveryEdit> edits,
                                   std::size_t stage_ceiling,Sample sample,std::uint64_t now_ms,
                                   const std::atomic_bool& stop) noexcept;
    [[nodiscard]] Receipt read_into(std::uint64_t generation,std::size_t index,std::size_t offset,
                                    Mutable output,std::size_t stage_ceiling,Sample sample,
                                    std::uint64_t now_ms,const std::atomic_bool& stop) noexcept;
    // One advisory sample, same wrapper lock, exact child generation/plan.
    // The child alone stages and publishes the entire caller output.
    [[nodiscard]] BatchRead read_batch_into(std::uint64_t generation,
        std::span<const store::ReadRange> ranges,Mutable output,std::size_t stage_ceiling,
        Sample sample,std::uint64_t now_ms,const std::atomic_bool& stop) noexcept;
#if defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE)
    struct BusyBatchControl { bool outer_acquired{}; BatchRead result{}; };
    [[nodiscard]] BusyBatchControl busy_read_batch_for_test(std::uint64_t generation,
        std::span<const store::ReadRange> ranges,Mutable output,std::size_t stage_ceiling,
        Sample sample,std::uint64_t now_ms,const std::atomic_bool& stop) noexcept;
#endif
    [[nodiscard]] Receipt export_wire(std::uint64_t generation,std::size_t index,Mutable output,
                                      std::size_t stage_ceiling,Sample sample,std::uint64_t now_ms,
                                      const std::atomic_bool& stop) noexcept;
    // Explicit caller-requested retirement only; not a pressure-triggered erase.
    // These paths do not consume a pressure sample or admit an allocating PUT.
    [[nodiscard]] Mutation erase(std::uint64_t generation,std::span<const std::size_t> indices,
                                 std::size_t stage_ceiling,const std::atomic_bool& stop) noexcept;
    [[nodiscard]] Receipt close(std::uint64_t generation,const std::atomic_bool& stop) noexcept;
  private:
    friend class PressureSnapshotAccessV1;
    PressureStoreV1(std::unique_ptr<store::StoreV1> owner,Policy policy,Cursor cursor) noexcept;
    [[nodiscard]] Status ready(std::uint64_t generation,store::Info& info) noexcept;
    [[nodiscard]] Receipt admit(Plan plan,std::size_t ceiling,Sample sample,std::uint64_t now,
                                const std::atomic_bool& stop) noexcept;
    void finish(Receipt& receipt,store::Status result,store::Status positive) noexcept;
    [[nodiscard]] Mutation mutate(std::uint64_t generation,std::span<const store::Edit> edits,
                                   std::span<const store::RecoveryEdit> recovery,bool importing,
                                   std::size_t ceiling,Sample sample,std::uint64_t now,
                                   const std::atomic_bool& stop) noexcept;
    [[nodiscard]] Receipt read_or_export(std::uint64_t generation,std::size_t index,std::size_t offset,
                                        Mutable output,bool exporting,std::size_t ceiling,Sample sample,
                                        std::uint64_t now,const std::atomic_bool& stop) noexcept;
    std::unique_ptr<store::StoreV1> owner_;
    Policy policy_{};
    Cursor cursor_{};
    std::atomic_flag busy_{};
    bool quarantined_{};
};
struct Creation {
    Receipt receipt{};
    std::unique_ptr<PressureStoreV1> owner{};
};
} // namespace flitz::research::private_v1_pressure
