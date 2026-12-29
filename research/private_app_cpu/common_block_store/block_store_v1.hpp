// Original private-app indexed volatile owner over the unchanged common V1 block codec.
// No persistence, OS interception, driver, native provider or product dispatch.
#pragma once
#include "../../common_cpu_block/block_codec_v1.hpp"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace flitz::research::private_v1_store {
namespace codec = flitz::codec::v1;
using View = codec::View;
using Mutable = codec::Mutable;
using Meta = codec::Meta;
inline constexpr std::size_t maximum_slots = 256U;
inline constexpr std::size_t maximum_edits = 8U;
inline constexpr std::size_t maximum_batch_ranges = 8U;
inline constexpr std::size_t maximum_batch_output = maximum_batch_ranges * codec::maximum;
inline constexpr std::size_t batch_range_named = 32U;
inline constexpr std::size_t fixed_named = 65536U;
inline constexpr std::size_t maximum_retained = fixed_named + maximum_slots * codec::maximum_wire;
inline constexpr std::size_t maximum_stage = 64U * 1024U * 1024U;
enum class Status : std::uint8_t {
    created, observed, committed, restored, exported, closed, busy, state, stale, exhausted,
    extent, sequence, overlap, limits, staging_quota, retained_quota, allocation,
    codec_failed, cancelled, record, empty
};
enum class Change : std::uint8_t { put, erase };
struct Edit {
    std::size_t index{};
    Change change{};
    View source{};
};
struct RecoveryEdit {
    std::size_t index{};
    Change change{};
    View wire{};
    Meta expected{};
};
struct Info {
    Status status{Status::record};
    bool ready{}, closed{};
    std::uint64_t generation{};
    std::size_t slots{}, occupied{}, logical{}, named_retained{}, retained_limit{};
    bool operator==(const Info&) const noexcept = default;
};
struct SlotInfo {
    Status status{Status::record};
    std::size_t index{};
    std::uint64_t revision{};
    Meta meta{};
    std::size_t wire_bytes{};
    bool operator==(const SlotInfo&) const noexcept = default;
};
// Strictly increasing distinct slots; output is their exact concatenation.
struct ReadRange {
    std::size_t index{}, offset{}, size{};
    bool operator==(const ReadRange&) const noexcept = default;
};
struct ReadShape {
    std::size_t index{}, logical{}, offset{}, size{};
};
struct BatchShapePlan {
    bool valid{};
    std::size_t count{}, output{}, logical{}, maximum_logical{}, required_stage{};
    bool operator==(const BatchShapePlan&) const noexcept = default;
};
[[nodiscard]] BatchShapePlan plan_read_batch_shape(std::size_t old_named,std::size_t slots,
    std::span<const ReadShape> ranges,std::size_t output) noexcept;
// Exact same-generation scalar metadata and complete canonical request.
// No internal address, mutable owner or authority is returned.
struct BatchReadPlan {
    Status status{Status::record};
    Info owner{};
    std::size_t count{}, output{}, logical{}, maximum_logical{}, required_stage{};
    std::array<ReadRange, maximum_batch_ranges> request{};
    std::array<SlotInfo, maximum_batch_ranges> metadata{};
    bool operator==(const BatchReadPlan&) const noexcept = default;
};
struct BatchRead {
    Status status{Status::record};
    BatchReadPlan plan{};
    std::size_t verified{}, written{};
    bool operator==(const BatchRead&) const noexcept = default;
};
struct Mutation {
    Status status{Status::record};
    std::uint64_t generation{};
    std::size_t occupied{}, logical{}, named_retained{}, required_stage{}, changed{}, formed{}, cold{};
    bool operator==(const Mutation&) const noexcept = default;
};
struct Creation;
class StoreV1 final {
  public:
    StoreV1(const StoreV1&) = delete;
    StoreV1& operator=(const StoreV1&) = delete;
    StoreV1(StoreV1&&) = delete;
    StoreV1& operator=(StoreV1&&) = delete;
    ~StoreV1() noexcept;
    // Named requested-storage quotas, not allocator or RSS bounds. No OS effects.
    [[nodiscard]] static Creation create(std::size_t slots, std::size_t retained_limit) noexcept;
    [[nodiscard]] Info observe() const noexcept;
    [[nodiscard]] SlotInfo slot_info(std::uint64_t generation, std::size_t index) const noexcept;
    // Borrowed ranges must be valid, stable and nonoverlapping for each synchronous call.
    // The owner lifetime is externally synchronized. Contending calls refuse busy.
    // Stop is a monotonic SC request; an arbitrarily late stop need not veto success.
    [[nodiscard]] Mutation apply(std::uint64_t generation, std::span<const Edit> edits,
                                 std::size_t stage_limit, const std::atomic_bool& stop) noexcept;
    // Import only exact existing V1 bytes with separate expected Meta. Consistency,
    // not authenticity or a guarantee of the best encoder selection.
    [[nodiscard]] Mutation recover(std::uint64_t generation, std::span<const RecoveryEdit> edits,
                                   std::size_t stage_limit, const std::atomic_bool& stop) noexcept;
    // Read performs a full verified private cold decode before publishing a slice.
    // Refusal changes no caller output; no internal address is returned.
    [[nodiscard]] Status read_into(std::uint64_t generation, std::size_t index, std::size_t offset,
                                   Mutable output, std::size_t stage_limit,
                                   const std::atomic_bool& stop) const noexcept;
    // Metadata-only exact plan and full borrowed-range alias gate, no allocation.
    // The complete typed expected plan is rechecked under the child lock.
    [[nodiscard]] BatchReadPlan measure_read_batch(std::uint64_t generation,
        std::span<const ReadRange> ranges,Mutable output,const std::atomic_bool& stop) const noexcept;
    // One private complete result, one full cold decode per distinct slot.
    // All refusal paths leave caller output unchanged; no raw owner/address escapes.
    [[nodiscard]] BatchRead read_batch_into(std::uint64_t generation,
        std::span<const ReadRange> ranges,Mutable output,BatchReadPlan expected,
        std::size_t stage_limit,const std::atomic_bool& stop) const noexcept;
    [[nodiscard]] Status export_wire(std::uint64_t generation, std::size_t index, Mutable output,
                                     std::size_t stage_limit, const std::atomic_bool& stop) const noexcept;
    [[nodiscard]] Status close(std::uint64_t generation) noexcept;
  private:
    struct Impl;
    explicit StoreV1(std::unique_ptr<Impl> owner) noexcept;
    [[nodiscard]] Mutation mutate(std::uint64_t generation, std::span<const Edit> edits,
                                  std::span<const RecoveryEdit> recovery, bool importing,
                                  std::size_t stage_limit, const std::atomic_bool& stop) noexcept;
    [[nodiscard]] BatchReadPlan batch_plan_locked(std::uint64_t generation,
        std::span<const ReadRange> ranges,Mutable output,const std::atomic_bool& stop) const noexcept;
    std::unique_ptr<Impl> impl_;
};
struct Creation {
    Status status{Status::record};
    std::unique_ptr<StoreV1> owner{};
};
} // namespace flitz::research::private_v1_store
