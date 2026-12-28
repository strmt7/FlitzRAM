// Original portable private-app sparse snapshot delta controller. No OS/device/provider.
#pragma once
#include "snapshot_manifest_v1.hpp"
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>

namespace flitz::research::private_v1_delta {
namespace snapshot = flitz::research::private_v1_snapshot;
namespace store = flitz::research::private_v1_store;
namespace codec = flitz::codec::v1;
using View=codec::View;
using Mutable=codec::Mutable;
using Meta=snapshot::Meta;
inline constexpr std::size_t header_bytes=384U;
inline constexpr std::size_t row_bytes=144U;
inline constexpr std::size_t fixed_named=262144U;
inline constexpr std::size_t maximum_delta=header_bytes+store::maximum_slots*(row_bytes+codec::maximum_wire);
inline constexpr std::size_t maximum_offer=snapshot::maximum_manifest-1U;
inline constexpr std::size_t maximum_encode_apply=fixed_named+2U*snapshot::maximum_manifest+maximum_offer;
inline constexpr std::size_t child_restore_bound=27121468U;
inline constexpr std::size_t maximum_restore=maximum_encode_apply+child_restore_bound;
static_assert(maximum_delta==16830848U && maximum_encode_apply==50741631U &&
              maximum_restore==77863099U && maximum_encode_apply<64U*1024U*1024U &&
              maximum_restore<80U*1024U*1024U);
enum class Status : std::uint8_t {
    ok, no_offer, base, result, expected_base, expected_result, slots, epoch, revision,
    row_relation, extent, magic, version, reserved, geometry, header_digest, directory_digest,
    result_header, price, row_reserved, row_order, row_kind, row_offset, row_extent,
    erase_row, result_row, erase_missing, revise_missing, revise_relation, put_redundant,
    result_geometry, result_snapshot, canonical, alias, staging_quota, retained_quota,
    limits, allocation, cancelled, owner_decode, owner_failure
};
struct Measurement {
    Status status{Status::extent};
    std::size_t extent{}, required_stage{}, changes{};
    bool operator==(const Measurement&) const noexcept=default;
};
struct Publication {
    Status status{Status::extent};
    Meta meta{};
    std::size_t written{}, required_stage{}, changes{};
    bool operator==(const Publication&) const noexcept=default;
};
struct Restoration {
    Status status{Status::extent};
    std::unique_ptr<store::StoreV1> owner{};
    std::size_t required_stage{}, child_stage{}, changes{}, rows{}, batches{};
};
// Borrowed ranges must be stable, valid and pairwise disjoint for the call.
// The expected metadata is consistency, not authenticity or common-owner identity.
// No-offer and all refusal fields other than status are zero; no output change.
[[nodiscard]] Measurement measure(View base,Meta expected_base,View result,Meta expected_result,
                                  const std::atomic_bool& stop) noexcept;
[[nodiscard]] Publication encode_into(View base,Meta expected_base,View result,Meta expected_result,
                                      Mutable output,std::size_t named_budget,
                                      const std::atomic_bool& stop) noexcept;
// Apply reconstructs the complete canonical prior snapshot envelope privately.
// This is structural consistency, not a cold decode or persistent operation.
[[nodiscard]] Publication apply_into(View base,Meta expected_base,View delta,Meta expected_result,
                                     Mutable output,std::size_t named_budget,
                                     const std::atomic_bool& stop) noexcept;
// Separate fresh owner, existing complete cold restore after private full replay.
// Caller never observes a partially reconstructed snapshot or an incomplete owner.
[[nodiscard]] Restoration restore_from_delta(View base,Meta expected_base,View delta,Meta expected_result,
                                              std::size_t retained_limit,std::size_t named_budget,
                                              const std::atomic_bool& stop) noexcept;
} // namespace flitz::research::private_v1_delta
