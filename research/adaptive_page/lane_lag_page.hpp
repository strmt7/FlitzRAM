#pragma once

// Original private page representation study. Existing L16P v1 and FRM1,
// owning APIs, defaults, allocator and wire are not changed. This is a fixed
// packet/transform witness, not a new retained owner or an authenticated format.
#include "adaptive_page.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <span>

namespace flitzram::experimental::lane_lag_page {

namespace ap = flitzram::experimental::adaptive_page;
using Octet = ap::Octet;
using View = ap::View;
using Output = ap::Output;

inline constexpr std::size_t page_bytes = 4096;
inline constexpr std::size_t inner_header = 16;
inline constexpr std::size_t wrapper_header = 16;
inline constexpr std::size_t inner_max = inner_header + page_bytes;
inline constexpr std::size_t packet_max = wrapper_header + inner_max;
inline constexpr std::size_t choice_count = 24;
static_assert(page_bytes == ap::page_bytes && page_bytes == ap::scratch_bytes);

using Page = std::array<Octet, page_bytes>;

enum class Status { okay, extent, overlap, profile, record, quota };

struct Spec {
    unsigned width{};
    unsigned lag{};
    unsigned operation{};  // 0: modulo-256 difference; 1: octet XOR.
    bool operator==(const Spec&) const = default;
};

inline constexpr std::array<Spec, choice_count> choices = [] {
    std::array<Spec, choice_count> list{};
    std::size_t at = 0;
    for (unsigned width : {2U, 4U, 8U}) {
        for (unsigned lag : {1U, 2U, 4U, 8U}) {
            for (unsigned operation : {0U, 1U}) {
                list[at++] = {width, lag, operation};
            }
        }
    }
    return list;
}();

[[nodiscard]] constexpr bool valid(Spec s) noexcept {
    return (s.width == 2U || s.width == 4U || s.width == 8U) &&
           (s.lag == 1U || s.lag == 2U || s.lag == 4U || s.lag == 8U) && s.operation < 2U;
}

struct Packet {
    std::array<Octet, packet_max> bytes{};
    std::size_t used{};

    [[nodiscard]] View view() const noexcept {
        if (used > bytes.size())
            return {};
        return View{bytes}.first(used);
    }
    bool operator==(const Packet&) const = default;
};

// Three private, caller-owned, disjoint rows. None is retained in a packet.
struct DecodeScratch {
    Page transformed{};
    Page plain{};
    Page codec{};
};

namespace detail {

[[nodiscard]] inline bool intersects(View a, View b) noexcept {
    if (a.empty() || b.empty())
        return false;
    const auto before = std::less<const Octet*>{};
    return before(a.data(), b.data() + b.size()) && before(b.data(), a.data() + a.size());
}

template <class T> [[nodiscard]] inline View object_bytes(const T& value) noexcept {
    return View{reinterpret_cast<const Octet*>(&value), sizeof(T)};
}

inline constexpr std::array<Octet, 4> inner_magic{0x4c, 0x31, 0x36, 0x50};    // L16P
inline constexpr std::array<Octet, 4> wrapper_magic{0x4c, 0x47, 0x50, 0x31};  // LGP1

[[nodiscard]] inline bool begins(View raw, const std::array<Octet, 4>& magic) noexcept {
    return raw.size() >= magic.size() && std::equal(magic.begin(), magic.end(), raw.begin());
}

[[nodiscard]] constexpr std::size_t read16(View data, std::size_t at) noexcept {
    return static_cast<std::size_t>(data[at]) + 256U * static_cast<std::size_t>(data[at + 1U]);
}

inline void put16(Output data, std::size_t at, std::size_t v) noexcept {
    data[at] = static_cast<Octet>(v & 255U);
    data[at + 1U] = static_cast<Octet>((v >> 8U) & 255U);
}

[[nodiscard]] constexpr std::size_t stripe(std::size_t used) noexcept {
    // All callers have already admitted used <= page_bytes.
    return (used + 15U) & ~std::size_t{15U};
}

}  // namespace detail

// Both transforms admit only one exact page and distinct live source/destination
// arrays. Once admitted, there is no fallible operation. No in-place promise,
// external history, allocation or data-dependent bound.
[[nodiscard]] inline Status forward(View raw, Spec spec, Output lane) noexcept {
    if (raw.size() != page_bytes || lane.size() != page_bytes)
        return Status::extent;
    if (!valid(spec))
        return Status::profile;
    if (detail::intersects(raw, lane))
        return Status::overlap;
    const auto width = static_cast<std::size_t>(spec.width);
    const auto lag = static_cast<std::size_t>(spec.lag);
    const auto rows = page_bytes / width;
    for (std::size_t channel = 0; channel < width; ++channel) {
        for (std::size_t row = 0; row < rows; ++row) {
            const auto at = row * width + channel;
            unsigned v = raw[at];
            if (row >= lag) {
                const unsigned prior = raw[(row - lag) * width + channel];
                v = spec.operation == 0U ? (v + 256U - prior) & 255U : v ^ prior;
            }
            lane[channel * rows + row] = static_cast<Octet>(v);
        }
    }
    return Status::okay;
}

[[nodiscard]] inline Status inverse(View lane, Spec spec, Output raw) noexcept {
    if (lane.size() != page_bytes || raw.size() != page_bytes)
        return Status::extent;
    if (!valid(spec))
        return Status::profile;
    if (detail::intersects(lane, raw))
        return Status::overlap;
    const auto width = static_cast<std::size_t>(spec.width);
    const auto lag = static_cast<std::size_t>(spec.lag);
    const auto rows = page_bytes / width;
    for (std::size_t channel = 0; channel < width; ++channel) {
        for (std::size_t row = 0; row < rows; ++row) {
            const auto at = row * width + channel;
            unsigned v = lane[channel * rows + row];
            if (row >= lag) {
                // Earlier row of the same lane has already been reconstructed.
                const unsigned prior = raw[(row - lag) * width + channel];
                v = spec.operation == 0U ? (v + prior) & 255U : v ^ prior;
            }
            raw[at] = static_cast<Octet>(v);
        }
    }
    return Status::okay;
}

namespace detail {

// Independent neutral interpretation of the existing private L16P envelope.
// The maintained bounded adaptive-body decoder is reused. Base/raw runs are
// checked completely before copying. Only disposable private rows are supplied.
[[nodiscard]] inline Status decode_inner(View packet, Output codec, Output plain) noexcept {
    if (plain.size() != page_bytes || codec.size() != ap::scratch_bytes)
        return Status::extent;
    if (intersects(packet, plain) || intersects(packet, codec) || intersects(codec, plain))
        return Status::overlap;
    if (packet.size() < inner_header || packet.size() > inner_max || !begins(packet, inner_magic) || packet[4] != 1U ||
        read16(packet, 10) != page_bytes || read16(packet, 14) != 0U) {
        return Status::record;
    }
    const auto used = read16(packet, 8);
    const auto stored = read16(packet, 12);
    if (used == 0U || used > page_bytes || stored != stripe(used) || stored != packet.size() - inner_header) {
        return Status::record;
    }
    const auto body = packet.subspan(inner_header, used);
    for (Octet value : packet.subspan(inner_header + used)) {
        if (value != 0U)
            return Status::record;
    }
    const auto kind = packet[5];
    if (kind == static_cast<Octet>(ap::Mode::pooled) || kind == static_cast<Octet>(ap::Mode::causal)) {
        if (packet[7] != 1U || stored >= page_bytes)
            return Status::record;
        const auto result =
            ap::restore(body, static_cast<ap::Mode>(kind), static_cast<ap::Transform>(packet[6]), codec, plain);
        return result == ap::Result::restored ? Status::okay : Status::record;
    }
    if (packet[6] != 0U || packet[7] != 0U)
        return Status::record;
    if (kind == 0U) {
        if (used != page_bytes)
            return Status::record;
        std::copy(body.begin(), body.end(), plain.begin());
        return Status::okay;
    }
    if (kind != 1U || (used & 1U) != 0U || stored >= page_bytes)
        return Status::record;
    std::size_t extent = 0;
    unsigned former_count = 255U;
    unsigned former_value = 256U;
    for (std::size_t i = 0; i < used; i += 2U) {
        const unsigned count = body[i];
        const unsigned value = body[i + 1U];
        if (count == 0U || count > page_bytes - extent || (value == former_value && former_count != 255U)) {
            return Status::record;
        }
        extent += count;
        former_count = count;
        former_value = value;
    }
    if (extent != page_bytes)
        return Status::record;
    extent = 0;
    for (std::size_t i = 0; i < used; i += 2U) {
        const auto count = static_cast<std::size_t>(body[i]);
        std::memset(plain.data() + extent, static_cast<int>(body[i + 1U]), count);
        extent += count;
    }
    return Status::okay;
}

[[nodiscard]] inline Status decode_packet(View packet, DecodeScratch& work) noexcept {
    if (packet.size() < inner_header || packet.size() > packet_max)
        return Status::record;
    if (begins(packet, inner_magic)) {
        return decode_inner(packet, work.codec, work.plain);
    }
    if (!begins(packet, wrapper_magic) || packet[4] != 1U || read16(packet, 10) != page_bytes || packet[12] != 0U ||
        packet[13] != 0U || packet[14] != 0U || packet[15] != 0U) {
        return Status::record;
    }
    const Spec spec{packet[5], packet[6], packet[7]};
    if (!valid(spec))
        return Status::profile;
    const auto extent = read16(packet, 8);
    if (extent < inner_header + 16U || extent > inner_max || extent != packet.size() - wrapper_header) {
        return Status::record;
    }
    const auto decoded = decode_inner(packet.subspan(wrapper_header), work.codec, work.transformed);
    if (decoded != Status::okay)
        return decoded;
    return inverse(work.transformed, spec, work.plain);
}

inline void copy_packet(View wire, Packet& out) noexcept {
    // Callers have completely validated immutable wire, extent and disjointness.
    out.bytes.fill(0U);
    std::copy(wire.begin(), wire.end(), out.bytes.begin());
    out.used = wire.size();
}

}  // namespace detail

// Fixed private complete-packet cold reader. Rejected/unknown record leaves
// caller output unchanged; disposable scratch may change. The source span,
// scratch object and output must be separate live storage. This checks only
// structural validity, not integrity/authentication of arbitrary user data.
[[nodiscard]] inline Status restore(View packet, DecodeScratch& work, Output out) noexcept {
    if (out.size() != page_bytes)
        return Status::extent;
    const auto scratch = detail::object_bytes(work);
    if (detail::intersects(packet, scratch) || detail::intersects(packet, out) || detail::intersects(scratch, out)) {
        return Status::overlap;
    }
    const auto code = detail::decode_packet(packet, work);
    if (code != Status::okay)
        return code;
    std::copy(work.plain.begin(), work.plain.end(), out.begin());
    return Status::okay;
}

[[nodiscard]] constexpr bool strictly_below(std::size_t wire, std::size_t incumbent, std::size_t exclusive) noexcept {
    return wire < incumbent && wire < exclusive;
}

// Translate an EXCLUSIVE complete wire cutoff for the restricted word evaluator
// only. Subtract the fixed wrapper exactly once, no overflow or capacity claim.
[[nodiscard]] constexpr std::size_t word_room(std::size_t incumbent, std::size_t exclusive) noexcept {
    const auto cutoff = incumbent < exclusive ? incumbent : exclusive;
    return cutoff <= wrapper_header ? 0U : cutoff - wrapper_header;
}

// Accept an unchanged inner baseline only after full private cold validation.
// This is a disposable capture, not a new packet owner or dynamic allocation.
[[nodiscard]] inline Status baseline(View inner, DecodeScratch& work, Packet& out, std::size_t exclusive) noexcept {
    const auto scratch = detail::object_bytes(work);
    const auto destination = detail::object_bytes(out);
    if (detail::intersects(inner, scratch) || detail::intersects(inner, destination) ||
        detail::intersects(scratch, destination))
        return Status::overlap;
    if (inner.size() < inner_header + 16U || inner.size() > inner_max)
        return Status::record;
    if (inner.size() >= exclusive)
        return Status::quota;
    const auto code = detail::decode_inner(inner, work.codec, work.plain);
    if (code != Status::okay)
        return code;
    detail::copy_packet(inner, out);
    return Status::okay;
}

// Construct a wrapper around a complete existing inner frame. The inner is
// fully decoded and its inverse is staged before the destination is touched.
// The caller's independent original-page oracle is separate.
[[nodiscard]] inline Status wrap(Spec spec, View inner, DecodeScratch& work, Packet& out,
                                 std::size_t exclusive) noexcept {
    if (!valid(spec))
        return Status::profile;
    const auto scratch = detail::object_bytes(work);
    const auto destination = detail::object_bytes(out);
    if (detail::intersects(inner, scratch) || detail::intersects(inner, destination) ||
        detail::intersects(scratch, destination))
        return Status::overlap;
    if (inner.size() < inner_header + 16U || inner.size() > inner_max)
        return Status::record;
    const auto extent = wrapper_header + inner.size();
    if (extent >= exclusive)
        return Status::quota;
    const auto code = detail::decode_inner(inner, work.codec, work.transformed);
    if (code != Status::okay)
        return code;
    const auto reversed = inverse(work.transformed, spec, work.plain);
    if (reversed != Status::okay)
        return reversed;
    out.bytes.fill(0U);
    std::copy(detail::wrapper_magic.begin(), detail::wrapper_magic.end(), out.bytes.begin());
    out.bytes[4] = 1U;
    out.bytes[5] = static_cast<Octet>(spec.width);
    out.bytes[6] = static_cast<Octet>(spec.lag);
    out.bytes[7] = static_cast<Octet>(spec.operation);
    detail::put16(out.bytes, 8U, inner.size());
    detail::put16(out.bytes, 10U, page_bytes);
    std::copy(inner.begin(), inner.end(), out.bytes.begin() + wrapper_header);
    out.used = extent;
    return Status::okay;
}

// Re-admit an already captured complete baseline or wrapper under an exact
// exclusive complete-wire bound. This never narrows an owning allocator's
// capacity quota and never modifies a destination on refusal.
[[nodiscard]] inline Status admit_capture(View packet, DecodeScratch& work, Packet& out,
                                          std::size_t exclusive) noexcept {
    const auto scratch = detail::object_bytes(work);
    const auto destination = detail::object_bytes(out);
    if (detail::intersects(packet, scratch) || detail::intersects(packet, destination) ||
        detail::intersects(scratch, destination))
        return Status::overlap;
    if (packet.size() < inner_header + 16U || packet.size() > packet_max)
        return Status::record;
    if (packet.size() >= exclusive)
        return Status::quota;
    const auto code = detail::decode_packet(packet, work);
    if (code != Status::okay)
        return code;
    detail::copy_packet(packet, out);
    return Status::okay;
}

}  // namespace flitzram::experimental::lane_lag_page
