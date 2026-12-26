// Original FLITZ research code. Restrictive inert structure observer only.
// This does not validate LLVM bitcode, signatures, hashes, reflection semantics,
// resource identity or device safety, and must never authorize execution alone.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace flitz::research::tile_dxil {

using Byte = std::uint8_t;
using Bytes = std::span<const Byte>;
using U32 = std::uint32_t;

inline constexpr std::size_t container_cap = 1024u * 1024u;
inline constexpr std::size_t part_count = 7;

enum class Status : U32 {
    observed_shape,
    profile,
    container_extent,
    container_magic,
    container_hash_marker,
    container_header,
    part_offset,
    part_role,
    part_extent,
    part_closure,
    feature_flags,
    signature_shape,
    psv_extent,
    psv_runtime,
    psv_group,
    psv_bindings,
    psv_string_table,
    reflection_frame,
    shader_hash_shape,
    shader_frame
};

struct Part {
    U32 offset{};
    U32 body_bytes{};
    constexpr bool operator==(const Part&) const = default;
};

struct Shape {
    U32 lanes{}, stage{}, srv_count{}, uav_count{}, binding_count{};
    U32 psv_bytes{}, stat_bitcode_bytes{}, shader_bitcode_bytes{};
    std::array<Part, part_count> parts{};
    constexpr bool operator==(const Shape&) const = default;
};

struct Receipt {
    Status status{Status::profile};
    Shape shape{};
    constexpr bool operator==(const Receipt&) const = default;
};

namespace detail {

struct Slots {
    U32 srv{}, uav{};
};

constexpr Slots slots(U32 stage) noexcept {
    switch (stage) {
    case 1: return {2, 4};
    case 2: return {2, 3};
    case 3: return {2, 2};
    case 4: return {11, 3};
    default: return {};
    }
}

// Callers first establish a complete fixed-size local span for every read.
constexpr U32 u32(Bytes b, std::size_t off) noexcept {
    return U32{b[off]} | (U32{b[off + 1]} << 8u) |
           (U32{b[off + 2]} << 16u) | (U32{b[off + 3]} << 24u);
}

constexpr bool zeros(Bytes b) noexcept {
    for (Byte v : b) {
        if (v != 0u) {
            return false;
        }
    }
    return true;
}

constexpr bool plain_hash_marker(Bytes b) noexcept {
    // Refuse conspicuous absent/preview markers. No hash is recomputed.
    if (b.size() != 16u || zeros(b)) {
        return false;
    }
    for (Byte v : b) {
        if (v != 2u) {
            return true;
        }
    }
    return false;
}

constexpr U32 tag(char a, char b, char c, char d) noexcept {
    return U32{static_cast<Byte>(a)} | (U32{static_cast<Byte>(b)} << 8u) |
           (U32{static_cast<Byte>(c)} << 16u) |
           (U32{static_cast<Byte>(d)} << 24u);
}

// Exact ordered seven-part shape of the earlier held stock producer's separate
// shader, used as an intentionally narrow prospective grammar for this slate.
inline constexpr std::array<U32, part_count> roles{
    tag('S', 'F', 'I', '0'), tag('I', 'S', 'G', '1'),
    tag('O', 'S', 'G', '1'), tag('P', 'S', 'V', '0'),
    tag('S', 'T', 'A', 'T'), tag('H', 'A', 'S', 'H'),
    tag('D', 'X', 'I', 'L')
};

constexpr bool empty_signature(Bytes b) noexcept {
    return b.size() == 8u && u32(b, 0) == 0u && u32(b, 4) == 8u;
}

constexpr bool program_frame(Bytes b, U32& bitcode_bytes) noexcept {
    // A cast-free framing check, never an LLVM reader/validator. STAT follows
    // the same program-header framing as DXIL but contains reflection bitcode.
    if (b.size() < 28u || b.size() % 4u != 0u ||
        u32(b, 0) != 0x00050060u || u32(b, 4) != b.size() / 4u ||
        u32(b, 8) != tag('D', 'X', 'I', 'L') ||
        u32(b, 12) != 0x00000100u || u32(b, 16) != 16u) {
        return false;
    }
    const U32 n = u32(b, 20);
    const auto tail = b.size() - 24u;  // b already known >= 28.
    if (n < 4u || n > tail || tail - n > 3u ||
        u32(b, 24) != 0xdec04342u ||
        !zeros(b.subspan(24u + n))) {
        return false;
    }
    bitcode_bytes = n;
    return true;
}

constexpr bool binding(Bytes b, U32 type, U32 kind, U32 slot) noexcept {
    return b.size() == 24u && u32(b, 0) == type && u32(b, 4) == 0u &&
           u32(b, 8) == slot && u32(b, 12) == slot && u32(b, 16) == kind &&
           u32(b, 20) == 0u;
}

constexpr Status psv_shape(Bytes b, U32 lanes, Slots counts) noexcept {
    // Stock measured runtime version 3 shape: 52 bytes; 24-byte bindings.
    // 24*resources + 80 includes the exact 8-byte main string table and zero
    // semantic-index entries of a compute shader with no packed signatures.
    const std::size_t bindings = 1u + counts.srv + counts.uav;
    if (b.size() != 80u + 24u * bindings) {
        return Status::psv_extent;
    }
    if (u32(b, 0) != 52u || !zeros(b.subspan(4, 16)) ||
        u32(b, 20) != 0u || u32(b, 24) != 0xffffffffu ||
        u32(b, 28) != 5u || !zeros(b.subspan(32, 8))) {
        return Status::psv_runtime;
    }
    if (u32(b, 40) != lanes || u32(b, 44) != 1u || u32(b, 48) != 1u ||
        u32(b, 52) != 1u) {
        return Status::psv_group;
    }
    if (u32(b, 56) != bindings || u32(b, 60) != 24u) {
        return Status::psv_bindings;
    }
    std::size_t at = 64u;
    if (!binding(b.subspan(at, 24), 2u, 13u, 0u)) {
        return Status::psv_bindings;
    }
    at += 24u;
    for (U32 slot = 0; slot < counts.srv; ++slot, at += 24u) {
        if (!binding(b.subspan(at, 24), 5u, 12u, slot)) {
            return Status::psv_bindings;
        }
    }
    for (U32 slot = 0; slot < counts.uav; ++slot, at += 24u) {
        if (!binding(b.subspan(at, 24), 8u, 12u, slot)) {
            return Status::psv_bindings;
        }
    }
    constexpr std::array<Byte, 8> entry_name{
        0u, 'm', 'a', 'i', 'n', 0u, 0u, 0u
    };
    if (u32(b, at) != entry_name.size() || u32(b, at + 12u) != 0u) {
        return Status::psv_string_table;
    }
    for (std::size_t i = 0; i < entry_name.size(); ++i) {
        if (b[at + 4u + i] != entry_name[i]) {
            return Status::psv_string_table;
        }
    }
    return Status::observed_shape;
}

}  // namespace detail

// On any refusal, no partial shape is published. Only the finite first
// predicate is returned; raw input bytes, names, pointers and paths are absent.
constexpr Receipt observe(Bytes container, U32 lanes, U32 stage) noexcept {
    using namespace detail;
    const auto fail = [](Status value) constexpr noexcept {
        return Receipt{value, {}};
    };
    const auto counts = slots(stage);
    if ((lanes != 128u && lanes != 256u) || counts.srv == 0u) {
        return fail(Status::profile);
    }
    constexpr std::size_t table_end = 32u + 4u * part_count;
    if (container.size() < table_end || container.size() > container_cap) {
        return fail(Status::container_extent);
    }
    if (u32(container, 0) != tag('D', 'X', 'B', 'C')) {
        return fail(Status::container_magic);
    }
    if (!plain_hash_marker(container.subspan(4, 16))) {
        return fail(Status::container_hash_marker);
    }
    if (u32(container, 20) != 1u ||
        u32(container, 24) != container.size() ||
        u32(container, 28) != part_count) {
        return fail(Status::container_header);
    }

    Shape shape{};
    shape.lanes = lanes;
    shape.stage = stage;
    shape.srv_count = counts.srv;
    shape.uav_count = counts.uav;
    shape.binding_count = 1u + counts.srv + counts.uav;
    std::array<Bytes, part_count> parts{};
    std::size_t next = table_end;
    // Require canonical order plus contiguous full occupancy, excluding
    // duplicate/extra roles, gaps, aliasing, unknown tags and trailing bytes.
    for (std::size_t i = 0; i < part_count; ++i) {
        const U32 off = u32(container, 32u + 4u * i);
        if (off != next || off % 4u != 0u ||
            next > container.size() || container.size() - next < 8u) {
            return fail(Status::part_offset);
        }
        if (u32(container, next) != roles[i]) {
            return fail(Status::part_role);
        }
        const U32 n = u32(container, next + 4u);
        if (n == 0u || n % 4u != 0u || n > container.size() - next - 8u) {
            return fail(Status::part_extent);
        }
        shape.parts[i] = {off, n};
        parts[i] = container.subspan(next + 8u, n);
        next += 8u + n;  // bounded above by the admitted container.
    }
    if (next != container.size()) {
        return fail(Status::part_closure);
    }
    // This prospective shape intentionally admits no extra feature flags,
    // including optional flags and wave/64-bit/other extension flags. A
    // different actual stock shape is a HOLD, never an automatic expansion.
    if (parts[0].size() != 8u || !zeros(parts[0])) {
        return fail(Status::feature_flags);
    }
    if (!empty_signature(parts[1]) || !empty_signature(parts[2])) {
        return fail(Status::signature_shape);
    }
    const Status psv = psv_shape(parts[3], lanes, counts);
    if (psv != Status::observed_shape) {
        return fail(psv);
    }
    shape.psv_bytes = static_cast<U32>(parts[3].size());
    if (!program_frame(parts[4], shape.stat_bitcode_bytes)) {
        return fail(Status::reflection_frame);
    }
    // Only the structural HASH record shape; not authenticated/recomputed.
    if (parts[5].size() != 20u || u32(parts[5], 0) != 0u ||
        !plain_hash_marker(parts[5].subspan(4))) {
        return fail(Status::shader_hash_shape);
    }
    if (!program_frame(parts[6], shape.shader_bitcode_bytes)) {
        return fail(Status::shader_frame);
    }
    return {Status::observed_shape, shape};
}

}  // namespace flitz::research::tile_dxil
