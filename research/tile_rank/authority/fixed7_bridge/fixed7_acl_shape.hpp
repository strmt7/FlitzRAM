// Original fixed-seven native-shaped bridge research: bounded private record
// shapes only. No Windows declarations, pointers, file, trust or device call.
#pragma once
#include "file_owner.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace flitz::research::fixed7_bridge {
namespace fo = flitz::research::fixed2_file_owner;
using View = fo::View;
inline constexpr std::size_t sd_cap = 65536U;
inline constexpr std::uint32_t acl_count_cap = 256U;
inline constexpr std::size_t read_chunk = 65536U;

enum class AclShape : std::uint8_t {
    metadata, sd_extent, sd_header, sd_control, sd_offset, sd_overlap,
    sd_cover, sid_shape, acl_header, acl_extent, acl_count, ace_type,
    ace_flags, ace_extent, ace_mask
};
[[nodiscard]] constexpr std::string_view label(AclShape value) noexcept {
    switch (value) {
    case AclShape::metadata: return "METADATA";
    case AclShape::sd_extent: return "SD_EXTENT";
    case AclShape::sd_header: return "SD_HEADER";
    case AclShape::sd_control: return "SD_CONTROL";
    case AclShape::sd_offset: return "SD_OFFSET";
    case AclShape::sd_overlap: return "SD_OVERLAP";
    case AclShape::sd_cover: return "SD_COVER";
    case AclShape::sid_shape: return "SID_SHAPE";
    case AclShape::acl_header: return "ACL_HEADER";
    case AclShape::acl_extent: return "ACL_EXTENT";
    case AclShape::acl_count: return "ACL_COUNT";
    case AclShape::ace_type: return "ACE_TYPE";
    case AclShape::ace_flags: return "ACE_FLAGS";
    case AclShape::ace_extent: return "ACE_EXTENT";
    case AclShape::ace_mask: return "ACE_MASK";
    }
    return "UNKNOWN";
}
enum class Principal : std::uint8_t { system, administrators, trusted_installer, other };
[[nodiscard]] constexpr std::string_view label(Principal value) noexcept {
    switch (value) {
    case Principal::system: return "SYSTEM";
    case Principal::administrators: return "ADMINISTRATORS";
    case Principal::trusted_installer: return "TRUSTED_INSTALLER";
    case Principal::other: return "OTHER";
    }
    return "UNKNOWN";
}
struct AclProjection {
    Principal owner{Principal::other}, group{Principal::other};
    std::uint32_t aces{}, unused_acl_bytes{}, other_direct_mutation{},
        other_inheritable_mutation{}, other_direct_create_child{},
        other_direct_replace_or_owner{}, other_direct_file_data{};
    [[nodiscard]] constexpr bool operator==(const AclProjection&) const noexcept = default;
};
struct AclRecord {
    AclShape shape{AclShape::sd_extent};
    AclProjection value{};
    [[nodiscard]] constexpr bool valid() const noexcept { return shape == AclShape::metadata; }
};
namespace acl_detail {
[[nodiscard]] constexpr AclRecord refuse(AclShape shape) noexcept { return {shape, {}}; }
// Caller proves complete extent before any four-byte or smaller read.
[[nodiscard]] constexpr std::uint32_t little(View data, std::size_t offset,
                                             std::size_t width) noexcept {
    std::uint32_t result = 0U;
    for (std::size_t i = 0U; i < width; ++i)
        result |= static_cast<std::uint32_t>(data[offset+i]) << (8U*i);
    return result;
}
struct Sid {
    bool valid{};
    std::size_t end{};
    Principal principal{Principal::other};
};
[[nodiscard]] constexpr Sid sid(View data, std::size_t at,
                                std::size_t fence) noexcept {
    if (at > fence || fence > data.size() || fence-at < 8U || data[at] != 1U)
        return {};
    const auto count = static_cast<std::size_t>(data[at+1U]);
    if (count == 0U || count > 15U || 8U+4U*count > fence-at) return {};
    std::uint64_t authority = 0U;
    for (std::size_t i = 0U; i < 6U; ++i)
        authority = authority*256U + data[at+2U+i];
    std::array<std::uint32_t, 15U> subs{};
    for (std::size_t i = 0U; i < count; ++i)
        subs[i] = little(data, at+8U+4U*i, 4U);
    Principal principal = Principal::other;
    if (authority == 5U) {
        if (count == 1U && subs[0] == 18U) principal = Principal::system;
        if (count == 2U && subs[0] == 32U && subs[1] == 544U)
            principal = Principal::administrators;
        constexpr std::array<std::uint32_t, 6U> installer{
            80U, 956008885U, 3418522649U, 1831038044U, 1853292631U, 2271478464U};
        if (count == installer.size()) {
            bool equal = true;
            for (std::size_t i = 0U; i < count; ++i)
                equal = equal && subs[i] == installer[i];
            if (equal) principal = Principal::trusted_installer;
        }
    }
    return {true, at+8U+4U*count, principal};
}
[[nodiscard]] constexpr std::size_t next_fence(
    const std::array<std::size_t, 3U>& starts, std::size_t at,
    std::size_t limit) noexcept {
    auto result = limit;
    for (const auto other : starts)
        if (other > at && other < result) result = other;
    return result;
}
} // namespace acl_detail

// Closed conservative self-relative shape. Arbitrary component order and unused
// ACL bytes are classified, never read as ACEs. Exact shared SID offsets are
// outside this selected profile. Static projection is not effective rights.
[[nodiscard]] constexpr AclRecord classify_acl(View data, bool root) noexcept {
    using namespace acl_detail;
    if (data.size() < 20U || data.size() > sd_cap) return refuse(AclShape::sd_extent);
    if (data[0] != 1U || data[1] != 0U) return refuse(AclShape::sd_header);
    const auto control = little(data, 2U, 2U);
    if ((control & 0x8004U) != 0x8004U || (control & ~0x950fU) != 0U)
        return refuse(AclShape::sd_control);
    const auto owner_start = static_cast<std::size_t>(little(data, 4U, 4U));
    const auto group_start = static_cast<std::size_t>(little(data, 8U, 4U));
    const auto acl_start = static_cast<std::size_t>(little(data, 16U, 4U));
    const std::array<std::size_t, 3U> starts{owner_start, group_start, acl_start};
    if (little(data, 12U, 4U) != 0U) return refuse(AclShape::sd_offset);
    std::size_t first = data.size();
    for (const auto at : starts) {
        if (at < 20U || at >= data.size() || at % 4U != 0U)
            return refuse(AclShape::sd_offset);
        if (at < first) first = at;
    }
    if (owner_start == group_start || owner_start == acl_start ||
        group_start == acl_start) return refuse(AclShape::sd_overlap);
    if (first != 20U) return refuse(AclShape::sd_cover);
    const auto owner_fence = next_fence(starts, owner_start, data.size());
    const auto group_fence = next_fence(starts, group_start, data.size());
    const auto acl_fence = next_fence(starts, acl_start, data.size());
    const auto owner_sid = sid(data, owner_start, owner_fence);
    const auto group_sid = sid(data, group_start, group_fence);
    if (!owner_sid.valid || !group_sid.valid) return refuse(AclShape::sid_shape);
    if (owner_sid.end != owner_fence || group_sid.end != group_fence)
        return refuse(AclShape::sd_cover);
    if (acl_fence-acl_start < 8U) return refuse(AclShape::acl_extent);
    if ((data[acl_start] != 2U && data[acl_start] != 4U) ||
        data[acl_start+1U] != 0U || little(data, acl_start+6U, 2U) != 0U)
        return refuse(AclShape::acl_header);
    const auto extent = static_cast<std::size_t>(little(data, acl_start+2U, 2U));
    const auto count = little(data, acl_start+4U, 2U);
    if (extent < 8U || extent % 4U != 0U || extent > acl_fence-acl_start)
        return refuse(AclShape::acl_extent);
    if (count > acl_count_cap) return refuse(AclShape::acl_count);
    AclProjection result{};
    result.owner = owner_sid.principal; result.group = group_sid.principal;
    result.aces = count;
    const auto acl_end = acl_start+extent;
    auto cursor = acl_start+8U;
    for (std::uint32_t i = 0U; i < count; ++i) {
        if (acl_end-cursor < 8U) return refuse(AclShape::ace_extent);
        const auto kind = data[cursor], flags = data[cursor+1U];
        const auto ace_extent = static_cast<std::size_t>(little(data, cursor+2U, 2U));
        const auto mask = little(data, cursor+4U, 4U);
        if (kind > 1U) return refuse(AclShape::ace_type);
        if ((flags & 0xe0U) != 0U ||
            ((flags & 12U) != 0U && (flags & 3U) == 0U))
            return refuse(AclShape::ace_flags);
        if (ace_extent < 16U || ace_extent % 4U != 0U || ace_extent > acl_end-cursor)
            return refuse(AclShape::ace_extent);
        if ((mask & 0x0fe0fe00U) != 0U) return refuse(AclShape::ace_mask);
        const auto member = sid(data, cursor+8U, cursor+ace_extent);
        if (!member.valid) return refuse(AclShape::sid_shape);
        if (member.end != cursor+ace_extent) return refuse(AclShape::ace_extent);
        if (kind == 0U && member.principal == Principal::other &&
            (mask & 0x500d0156U) != 0U) {
            if ((flags & 8U) == 0U) {
                ++result.other_direct_mutation;
                if (root && (mask & 0x50000006U) != 0U)
                    ++result.other_direct_create_child;
                if ((mask & (root ? 0x100d0040U : 0x100d0000U)) != 0U)
                    ++result.other_direct_replace_or_owner;
                if (!root && (mask & 0x50000116U) != 0U)
                    ++result.other_direct_file_data;
            }
            if ((flags & 3U) != 0U) ++result.other_inheritable_mutation;
        }
        cursor += ace_extent;
    }
    if (acl_end != acl_fence) return refuse(AclShape::sd_cover);
    result.unused_acl_bytes = static_cast<std::uint32_t>(acl_end-cursor);
    return {AclShape::metadata, result};
}
} // namespace flitz::research::fixed7_bridge
