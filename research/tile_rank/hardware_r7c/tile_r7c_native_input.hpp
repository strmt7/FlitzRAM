// Original bounded R7c generated shader identity interface; this is not a shader validator.
#pragma once
#include "../../private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>

namespace flitz::research::tile_r7c::native_input {
namespace digest = flitz::research::app_owned_v2::digest;
inline constexpr std::size_t shader_count = 8U;
inline constexpr std::size_t max_shader_bytes = digest::maximum;
inline constexpr std::size_t max_shader_total = shader_count * max_shader_bytes;
struct Shader {
    std::uint32_t width = 0;
    std::uint32_t stage = 0;
    std::uint32_t bytes = 0;
    digest::Digest sha{};
    digest::View body{};
};
struct Approved {
    std::uint32_t vendor = 0;
    std::uint32_t device = 0;
    std::array<Shader, shader_count> rows{};
};
// Sole future generated original translation unit, absent before qualified FXC actual.
// It owns eight immutable private compiled first-party arrays and exact manifest.
// The outer stock/device authority is separate; these fields are not self-authenticating.
[[nodiscard]] const Approved& approved_inputs() noexcept;
enum class Status : std::uint8_t {
    ok,
    device_identity,
    role_order,
    extent,
    overlap,
    digest_mismatch,
    magic,
    directory,
    chunk,
    shader_kind,
    shader_model
};
[[nodiscard]] inline std::uint32_t le32(digest::View b, std::size_t at) noexcept {
    // All callers prove the four-byte range before reading.
    std::uint32_t v = 0;
    for (unsigned i = 0; i < 4U; ++i)
        v |= std::to_integer<std::uint32_t>(b[at + i]) << (8U * i);
    return v;
}
inline constexpr std::uint32_t dxbc = 0x43425844U;
inline constexpr std::uint32_t shdr = 0x52444853U;
inline constexpr std::uint32_t shex = 0x58454853U;
inline constexpr std::uint32_t dxil = 0x4c495844U;
inline constexpr std::uint32_t compute_5_1 = 0x00050051U;
struct Extent {
    std::size_t start = 0, end = 0;
};
[[nodiscard]] inline bool intersects(Extent a, Extent b) noexcept {
    return a.start < b.end && b.start < a.end;
}
[[nodiscard]] inline Status shape(digest::View body) noexcept {
    // Targeted declaration geometry only. Whole identity is independently fixed.
    // Unknown non-code chunk semantics and actual shader validity remain unassessed.
    if (body.size() < 44U || body.size() > max_shader_bytes)
        return Status::extent;
    if (le32(body, 0) != dxbc || le32(body, 20) != 1U || le32(body, 24) != body.size())
        return Status::magic;
    const auto parts = le32(body, 28);
    if (parts == 0 || parts > 32U || 32U + 4U * parts > body.size())
        return Status::directory;
    const auto table_end = 32U + 4U * parts;
    std::array<Extent, 32> ranges{};
    std::uint32_t program = 0;
    for (std::uint32_t i = 0; i < parts; ++i) {
        const auto at = static_cast<std::size_t>(le32(body, 32U + 4U * i));
        if (at < table_end || at % 4U != 0U || at > body.size() || body.size() - at < 8U)
            return Status::chunk;
        const auto tag = le32(body, at);
        const auto size = static_cast<std::size_t>(le32(body, at + 4U));
        if (size > body.size() - at - 8U)
            return Status::chunk;
        const Extent r{at, at + 8U + size};
        for (std::uint32_t j = 0; j < i; ++j)
            if (intersects(r, ranges[j]))
                return Status::chunk;
        ranges[i] = r;
        if (tag == dxil)
            return Status::shader_kind;
        if (tag == shdr || tag == shex) {
            if (++program != 1U || size < 8U || size % 4U != 0U)
                return Status::shader_kind;
            if (le32(body, at + 8U) != compute_5_1 || le32(body, at + 12U) != size / 4U)
                return Status::shader_model;
        }
    }
    return program == 1U ? Status::ok : Status::shader_kind;
}
[[nodiscard]] inline bool overlap(digest::View a, digest::View b) noexcept {
    if (a.empty() || b.empty())
        return false;
    const std::less<const std::byte*> less{};
    return less(a.data(), b.data() + b.size()) && less(b.data(), a.data() + a.size());
}
[[nodiscard]] inline Status admit(const Approved& in) noexcept {
    if (in.vendor != 0x1002U || in.device == 0 || in.device > 65535U)
        return Status::device_identity;
    std::size_t total = 0;
    for (std::size_t i = 0; i < shader_count; ++i) {
        const auto& row = in.rows[i];
        if (row.width != (i < 4U ? 128U : 256U) || row.stage != 1U + i % 4U)
            return Status::role_order;
        if (row.body.empty() || row.bytes != row.body.size() || row.body.size() > max_shader_bytes ||
            row.body.size() > max_shader_total - total)
            return Status::extent;
        total += row.body.size();
        for (std::size_t j = 0; j < i; ++j)
            if (overlap(row.body, in.rows[j].body))
                return Status::overlap;
        const auto d = digest::sha256(row.body);
        if (!d || *d != row.sha)
            return Status::digest_mismatch;
        const auto s = shape(row.body);
        if (s != Status::ok)
            return s;
    }
    return Status::ok;
}
[[nodiscard]] inline const Shader* row(const Approved& in, std::uint32_t width, std::uint32_t stage) noexcept {
    if ((width != 128U && width != 256U) || stage < 1U || stage > 4U)
        return nullptr;
    return &in.rows[(width == 128U ? 0U : 4U) + (stage - 1U)];
}
}  // namespace flitz::research::tile_r7c::native_input
