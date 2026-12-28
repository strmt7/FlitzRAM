// Original private-app indexed volatile owner over the unchanged common V1 block codec.
// No persistence, OS interception, driver, native provider or product dispatch.
#pragma once
#include "../../common_cpu_block/block_codec_v1.hpp"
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
    [[nodiscard]] Status export_wire(std::uint64_t generation, std::size_t index, Mutable output,
                                     std::size_t stage_limit, const std::atomic_bool& stop) const noexcept;
    [[nodiscard]] Status close(std::uint64_t generation) noexcept;
  private:
    struct Impl;
    explicit StoreV1(std::unique_ptr<Impl> owner) noexcept;
    [[nodiscard]] Mutation mutate(std::uint64_t generation, std::span<const Edit> edits,
                                  std::span<const RecoveryEdit> recovery, bool importing,
                                  std::size_t stage_limit, const std::atomic_bool& stop) noexcept;
    std::unique_ptr<Impl> impl_;
};
struct Creation {
    Status status{Status::record};
    std::unique_ptr<StoreV1> owner{};
};
} // namespace flitz::research::private_v1_store
