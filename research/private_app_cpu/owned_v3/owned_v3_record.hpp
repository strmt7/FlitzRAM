// Original separate app-owned V3 outer record. This module owns no codec or OS.
// Borrowed valid immutable spans and reviewed synchronous private decoders only.
// Decoder writes the entire requested extent and returns exactly that extent.
// SHA/CRC are consistency, not authenticity. Legacy FLTRSR01/02 are not reinterpreted.
#pragma once
#include "owned_v2_sha256.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>

namespace flitz::research::app_owned_v3::record {
namespace digest = flitz::research::app_owned_v2::digest;
using Byte = std::byte;
using View = std::span<const Byte>;
using Mutable = std::span<Byte>;
using Digest = digest::Digest;
inline constexpr std::size_t maximum = 65536U;
inline constexpr std::size_t fixed = 64U;
inline constexpr std::size_t maximum_record = fixed + maximum - 1U;
static_assert(maximum_record == digest::maximum);
inline constexpr std::array<Byte, 8U> record_magic{Byte{'F'}, Byte{'L'}, Byte{'T'}, Byte{'R'},
                                                   Byte{'S'}, Byte{'R'}, Byte{'0'}, Byte{'3'}};
inline constexpr std::array<Byte, 8U> jl_magic{Byte{'F'}, Byte{'Z'}, Byte{'C'}, Byte{'R'},
                                               Byte{'J'}, Byte{'L'}, Byte{'0'}, Byte{'1'}};
inline constexpr std::array<Byte, 8U> jt_magic{Byte{'F'}, Byte{'Z'}, Byte{'C'}, Byte{'R'},
                                               Byte{'J'}, Byte{'T'}, Byte{'0'}, Byte{'1'}};
inline constexpr std::array<Byte, 8U> js_magic{Byte{'F'}, Byte{'Z'}, Byte{'C'}, Byte{'R'},
                                               Byte{'J'}, Byte{'S'}, Byte{'0'}, Byte{'1'}};
enum class Codec : std::uint32_t { jl = 1U, jt = 2U, js = 3U };
enum class Status : std::uint8_t {
    ok,
    alias,
    extent,
    magic,
    header_crc,
    identity,
    codec,
    body_extent,
    body_magic,
    body_crc,
    source_digest,
    decoder_missing,
    decoder_failed,
    decoded_bytes,
    cancelled
};
struct Meta {
    std::size_t logical{}, body{};
    Codec codec{};
    Digest digest{};
    bool operator==(const Meta&) const noexcept = default;
};
struct Inspection {
    Status status{Status::extent};
    Meta meta{};
};
using Decoder = std::size_t (*)(View, Mutable, const std::atomic_bool&);
struct Pair {
    Decoder primary{}, independent{};
};
struct Decoders {
    Pair jl{}, jt{}, js{};
};
struct Workspace {
    std::array<Byte, maximum> primary{};
    std::array<Byte, maximum> independent{};
};
static_assert(sizeof(Workspace) == 2U * maximum);
namespace detail {
template <class A, std::size_t N, class B, std::size_t M>
[[nodiscard]] inline bool overlap(std::span<A, N> a, std::span<B, M> b) noexcept {
    if (a.empty() || b.empty())
        return false;
    const auto less = std::less<const void*>{};
    return less(a.data(), b.data() + b.size()) && less(b.data(), a.data() + a.size());
}
template <class T> [[nodiscard]] inline View object(const T& t) noexcept {
    return std::as_bytes(std::span<const T, 1U>{std::addressof(t), 1U});
}
[[nodiscard]] inline bool cancelled(const std::atomic_bool& stop) noexcept {
    return stop.load(std::memory_order_acquire);
}
[[nodiscard]] inline bool codec_ok(Codec codec) noexcept {
    return codec == Codec::jl || codec == Codec::jt || codec == Codec::js;
}
[[nodiscard]] inline std::size_t minimum_body(Codec codec) noexcept {
    return codec == Codec::jt ? 76U : 92U;
}
// Call only after exact span extent checks.
[[nodiscard]] inline std::uint32_t get(View b, std::size_t p) noexcept {
    std::uint32_t v = 0U;
    for (unsigned j = 0U; j < 4U; ++j)
        v |= std::to_integer<std::uint32_t>(b[p + j]) << (8U * j);
    return v;
}
inline void put(Mutable b, std::size_t p, std::uint32_t v) noexcept {
    for (unsigned j = 0U; j < 4U; ++j)
        b[p + j] = static_cast<Byte>((v >> (8U * j)) & 255U);
}
inline std::uint32_t crc(View b) noexcept {
    std::uint32_t c = 0xffffffffU;
    for (auto v : b) {
        c ^= std::to_integer<std::uint32_t>(v);
        for (unsigned bit = 0U; bit < 8U; ++bit)
            c = (c >> 1U) ^ ((c & 1U) ? 0x82f63b78U : 0U);
    }
    return c ^ 0xffffffffU;
}
[[nodiscard]] inline Status body_shape(Codec codec, std::size_t n, View body) noexcept {
    if (!codec_ok(codec))
        return Status::codec;
    if (n == 0U || n > maximum || body.size() < minimum_body(codec) || body.size() >= n)
        return Status::body_extent;
    const auto& wanted = codec == Codec::jl ? jl_magic : (codec == Codec::jt ? jt_magic : js_magic);
    return std::ranges::equal(body.first(wanted.size()), wanted) ? Status::ok : Status::body_magic;
}
[[nodiscard]] inline Status decode_pair(Codec codec, std::size_t n, View body, const Digest& expected,
                                        Decoders decoders, Workspace& work, const std::atomic_bool& stop) noexcept {
    const auto status = body_shape(codec, n, body);
    if (status != Status::ok)
        return status;
    const auto pair = codec == Codec::jl ? decoders.jl : (codec == Codec::jt ? decoders.jt : decoders.js);
    if (pair.primary == nullptr || pair.independent == nullptr || pair.primary == pair.independent)
        return Status::decoder_missing;
    auto first = Mutable{work.primary}.first(n);
    auto second = Mutable{work.independent}.first(n);
    if (cancelled(stop))
        return Status::cancelled;
    std::ranges::fill(first, Byte{0xa5U});
    std::ranges::fill(second, Byte{0x5aU});
    try {
        const auto written = pair.primary(body, first, stop);
        if (cancelled(stop))
            return Status::cancelled;
        if (written != n)
            return Status::decoder_failed;
        const auto repeated = pair.independent(body, second, stop);
        if (cancelled(stop))
            return Status::cancelled;
        if (repeated != n)
            return Status::decoder_failed;
    } catch (...) {
        return cancelled(stop) ? Status::cancelled : Status::decoder_failed;
    }
    if (!std::ranges::equal(first, second))
        return Status::decoded_bytes;
    const auto actual = digest::sha256(first);
    if (!actual || *actual != expected)
        return Status::source_digest;
    return cancelled(stop) ? Status::cancelled : Status::ok;
}
[[nodiscard]] inline bool alias(View record, View other, const Workspace& work, const std::atomic_bool& stop) noexcept {
    const auto scratch = object(work), cancellation = object(stop);
    return overlap(record, other) || overlap(record, scratch) || overlap(record, cancellation) ||
           overlap(other, scratch) || overlap(other, cancellation) || overlap(scratch, cancellation);
}
}  // namespace detail
[[nodiscard]] inline Inspection inspect(View wire) noexcept {
    using namespace detail;
    if (wire.size() < fixed + 1U || wire.size() > maximum_record)
        return {Status::extent};
    if (!std::ranges::equal(wire.first(record_magic.size()), record_magic))
        return {Status::magic};
    if (get(wire, 60U) != crc(wire.first(60U)))
        return {Status::header_crc};
    const std::size_t n = get(wire, 8U), b = get(wire, 12U);
    if (n == 0U || n > maximum || get(wire, 20U) != 0U)
        return {Status::identity};
    const auto codec = static_cast<Codec>(get(wire, 16U));
    if (!codec_ok(codec))
        return {Status::codec};
    if (b != wire.size() - fixed)
        return {Status::body_extent};
    const auto body = wire.subspan(fixed);
    const auto shape = body_shape(codec, n, body);
    if (shape != Status::ok)
        return {shape};
    if (get(wire, 56U) != crc(body))
        return {Status::body_crc};
    Meta found{n, b, codec, {}};
    std::ranges::copy(wire.subspan(24U, found.digest.size()), found.digest.begin());
    return {Status::ok, found};
}
// No output mutation until exact independent private cold decode and final cancellation.
[[nodiscard]] inline Status form(View source, Codec codec, View body, Mutable wire, Decoders decoders, Workspace& work,
                                 const std::atomic_bool& stop) noexcept {
    using namespace detail;
    const auto shape = body_shape(codec, source.size(), body);
    if (shape != Status::ok)
        return shape;
    if (wire.size() != fixed + body.size())
        return Status::extent;
    if (alias(wire, source, work, stop) || alias(wire, body, work, stop) || overlap(source, body))
        return Status::alias;
    if (cancelled(stop))
        return Status::cancelled;
    const auto expected = digest::sha256(source);
    if (!expected)
        return Status::source_digest;
    const auto verified = decode_pair(codec, source.size(), body, *expected, decoders, work, stop);
    if (verified != Status::ok)
        return verified;
    if (!std::ranges::equal(source, View{work.primary}.first(source.size())) || digest::sha256(source) != expected)
        return Status::source_digest;
    std::array<Byte, fixed> header{};
    std::ranges::copy(record_magic, header.begin());
    put(header, 8U, static_cast<std::uint32_t>(source.size()));
    put(header, 12U, static_cast<std::uint32_t>(body.size()));
    put(header, 16U, static_cast<std::uint32_t>(codec));
    put(header, 20U, 0U);
    std::ranges::copy(*expected, header.begin() + 24);
    put(header, 56U, crc(body));
    put(header, 60U, crc(View{header}.first(60U)));
    if (cancelled(stop))
        return Status::cancelled;
    std::ranges::copy(header, wire.begin());
    std::ranges::copy(body, wire.begin() + static_cast<std::ptrdiff_t>(fixed));
    return Status::ok;
}
// The caller's separately retained admitted Meta is required, not inferred trust
// from self-consistent header/CRC. No partial or changed caller output on refusal.
[[nodiscard]] inline Status read_into(View wire, Meta expected, std::size_t offset, Mutable output, Decoders decoders,
                                      Workspace& work, const std::atomic_bool& stop) noexcept {
    using namespace detail;
    if (alias(wire, output, work, stop))
        return Status::alias;
    const auto parsed = inspect(wire);
    if (parsed.status != Status::ok)
        return parsed.status;
    if (parsed.meta != expected)
        return parsed.meta.digest != expected.digest ? Status::source_digest : Status::identity;
    if (output.empty() || offset >= expected.logical || output.size() > expected.logical - offset)
        return Status::extent;
    const auto restored =
        decode_pair(expected.codec, expected.logical, wire.subspan(fixed), expected.digest, decoders, work, stop);
    if (restored != Status::ok)
        return restored;
    if (cancelled(stop))
        return Status::cancelled;
    std::ranges::copy(View{work.primary}.subspan(offset, output.size()), output.begin());
    return Status::ok;
}
}  // namespace flitz::research::app_owned_v3::record
