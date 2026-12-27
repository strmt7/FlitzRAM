#pragma once

// Independent TH direct carrier serialization, envelope and cold decoder.
// No calls to the primary frame or primary tagged-context row functions.
#include "tagged_context_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::tagged_direct_oracle {
namespace to = tagged_oracle;
namespace ao = adaptive_oracle;
using ao::ensure;
using to::Bytes;
using to::View;
constexpr std::array<unsigned char, 8U> identity{70U, 90U, 84U, 50U, 49U, 84U, 72U, 49U};
constexpr std::size_t fixed = 44U, named = 1967096U;
static_assert(named == 1704952U + 4U * 65536U);
struct Observation {
    std::size_t rows{}, arithmetic{}, logical{}, stored{};
    std::uint32_t bits{};
    tagged_context::Work predictor{};
    bool operator==(const Observation&) const = default;
};
struct Packet {
    Bytes body;
    Observation work;
};
struct Plain {
    Bytes bytes;
    Observation work;
};
namespace detail {
[[nodiscard]] inline std::uint32_t crc(View view) {
    std::uint32_t x = 0xffffffffU;
    for (const auto b : view) {
        x ^= std::to_integer<unsigned>(b);
        for (unsigned j = 0U; j != 8U; ++j) {
            const bool low = (x % 2U) != 0U;
            x /= 2U;
            if (low)
                x ^= 0x82f63b78U;
        }
    }
    return x ^ 0xffffffffU;
}
struct Cursor {
    View all;
    std::size_t pos{};
    [[nodiscard]] std::uint32_t number() {
        ensure(pos <= all.size() && all.size() - pos >= 4U);
        std::uint32_t factor = 1U, result = 0U;
        for (unsigned j = 0U; j != 4U; ++j) {
            result += factor * std::to_integer<std::uint32_t>(all[pos++]);
            if (j != 3U)
                factor *= 256U;
        }
        return result;
    }
    [[nodiscard]] View take(std::size_t length) {
        ensure(pos <= all.size() && length <= all.size() - pos);
        const auto out = all.subspan(pos, length);
        pos += length;
        return out;
    }
};
inline void append(Bytes& result, std::uint32_t value) {
    for (unsigned i = 0U; i < 4U; ++i) {
        result.push_back(static_cast<std::byte>(value % 256U));
        value /= 256U;
    }
    ensure(value == 0U);
}
[[nodiscard]] inline bool sizes(std::size_t n, std::size_t payload, std::uint32_t bits, std::size_t full) {
    if (n == 0U || n > 65536U || payload == 0U || full >= n || payload >= n || full < fixed ||
        full - fixed != payload || bits < 34U)
        return false;
    const auto limit = static_cast<std::uint64_t>(n) * 112U + 34U;
    return bits <= limit && (bits / 8U + static_cast<unsigned>(bits % 8U != 0U)) == payload;
}
}  // namespace detail
[[nodiscard]] inline Plain decode(View raw, std::size_t budget) {
    ensure(budget >= named && raw.size() > fixed && raw.size() < 65536U);
    detail::Cursor cursor{raw};
    const auto magic = cursor.take(identity.size());
    for (std::size_t i = 0U; i < identity.size(); ++i)
        ensure(std::to_integer<unsigned>(magic[i]) == identity[i]);
    const auto n = cursor.number(), count = cursor.number(), mode = cursor.number(), zero = cursor.number();
    const auto logical = cursor.number(), stored = cursor.number(), bits = cursor.number(), type = cursor.number();
    ensure(count == 0U && mode == 1U && zero == 0U && logical == n && type == 1U &&
           detail::sizes(n, stored, bits, raw.size()));
    const auto row = cursor.take(stored);
    const auto covered = cursor.pos;
    const auto claimed = cursor.number();
    ensure(cursor.pos == raw.size() && detail::crc(raw.first(covered)) == claimed);
    auto plain = to::decode(row, bits, n);
    ensure(plain.bytes.size() == n);
    return {std::move(plain.bytes), {1U, 1U, n, stored, bits, plain.work}};
}
[[nodiscard]] inline std::optional<Packet> encode(View plain, std::size_t old, std::size_t budget, std::size_t cap) {
    ensure(!plain.empty() && plain.size() <= 65536U && old >= 1U && old <= plain.size() && budget >= named &&
           cap >= old && cap <= 65536U);
    if (old <= fixed)
        return std::nullopt;
    const auto encoded = to::encode(plain, old - fixed - 1U);
    if (!encoded)
        return std::nullopt;
    const auto final_size = fixed + encoded->bytes.size();
    ensure(final_size < old && detail::sizes(plain.size(), encoded->bytes.size(), encoded->bits, final_size));
    Bytes out;
    out.reserve(final_size);
    ensure(out.capacity() <= final_size);
    for (const auto x : identity)
        out.push_back(static_cast<std::byte>(x));
    const auto n = static_cast<std::uint32_t>(plain.size());
    for (const auto field : {n, 0U, 1U, 0U, n, static_cast<std::uint32_t>(encoded->bytes.size()), encoded->bits, 1U})
        detail::append(out, field);
    out.insert(out.end(), encoded->bytes.begin(), encoded->bytes.end());
    const auto crc = detail::crc(out);
    detail::append(out, crc);
    ensure(out.size() == final_size);
    const Observation work{1U, 1U, plain.size(), encoded->bytes.size(), encoded->bits, encoded->work};
    const auto restored = decode(out, budget);
    ensure(restored.work == work && std::ranges::equal(restored.bytes, plain));
    return Packet{std::move(out), work};
}
}  // namespace flitz::research::tagged_direct_oracle
