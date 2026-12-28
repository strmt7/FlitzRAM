// Original separate portable sparse snapshot manifest over the existing common V1 indexed owner.
// Self-consistency, not authentication. No file, OS, driver, product or persistence route.
#pragma once
#include "block_store_v1.hpp"
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>

namespace flitz::research::private_v1_snapshot {
namespace store = flitz::research::private_v1_store;
namespace codec = flitz::codec::v1;
using View = codec::View;
using Mutable = codec::Mutable;
using Digest = codec::Digest;
inline constexpr std::size_t header_bytes = 128U;
inline constexpr std::size_t row_bytes = 128U;
inline constexpr std::size_t fixed_named = 65536U;
inline constexpr std::size_t maximum_manifest = header_bytes+store::maximum_slots*(row_bytes+codec::maximum_wire);
inline constexpr std::size_t maximum_stage = store::maximum_stage;
enum class Status : std::uint8_t {
    ok, extent, magic, version, reserved, geometry, header_digest, directory_digest,
    row_reserved, row_order, row_revision, row_extent, row_offset, chunk_digest, wire_meta,
    expected, alias, limits, retained_quota, staging_quota, owner_busy, owner_stale,
    owner_state, owner_record, owner_decode, allocation, cancelled
};
struct Meta {
    std::uint32_t slots{}, occupied{}, directory{}, payload{}, total{};
    std::uint64_t origin_generation{}, logical{}, named_retained{};
    Digest directory_digest{}, header_digest{};
    bool operator==(const Meta&) const noexcept = default;
};
struct Inspection {
    Status status{Status::extent};
    Meta meta{};
    bool operator==(const Inspection&) const noexcept = default;
};
struct Measurement {
    Status status{Status::extent};
    std::size_t extent{}, required_stage{};
    bool operator==(const Measurement&) const noexcept = default;
};
struct ExportResult {
    Status status{Status::extent};
    Meta meta{};
    std::size_t written{}, required_stage{}, rows{};
    bool operator==(const ExportResult&) const noexcept = default;
};
struct RestoreResult {
    Status status{Status::extent};
    std::unique_ptr<store::StoreV1> owner{};
    std::size_t required_stage{}, rows{}, batches{};
};
// Inspect checks exact closed geometry and hashes, including each existing V1
// wire declaration. It does not cold-decode or authenticate the snapshot.
[[nodiscard]] Inspection inspect(View wire) noexcept;
// Measure a separately observed ready owner. No owner call or allocation.
[[nodiscard]] Measurement measure(store::Info observed, std::uint64_t expected_generation) noexcept;
// Owner lifetime is externally synchronized; borrowed ranges must be valid,
// stable, and nonoverlapping for one call. A concurrent generation change
// refuses before output publication. A late change after last stable complete
// observation may succeed as a snapshot of that historical generation.
[[nodiscard]] ExportResult export_into(const store::StoreV1& owner, std::uint64_t expected_generation,
                                       Mutable output, std::size_t named_budget,
                                       const std::atomic_bool& stop) noexcept;
// Fresh owner only. Supply separately admitted expected metadata. The
// original origin generation/revision is descriptive; new owner authority is
// independent, with new revisions assigned by its own recovery batches.
// All refusal fields zero, no returned owner and no caller output change.
[[nodiscard]] RestoreResult restore(View wire, Meta expected, std::size_t retained_limit,
                                    std::size_t named_budget,
                                    const std::atomic_bool& stop) noexcept;
} // namespace flitz::research::private_v1_snapshot
