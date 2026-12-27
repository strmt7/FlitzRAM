#pragma once

// Independently expressed tagged-context reference, packed flat counts and
// 64-bit half-open original A oracle arithmetic. Never calls TH primary.
#include "tagged_context_reference.hpp"
#include "../adaptive_context/adaptive_context_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::tagged_oracle {
namespace ao = adaptive_oracle;
namespace tc = tagged_context;
using ao::ensure;
using tc::Bytes;
using tc::View;
using tc::Work;
struct Stream {
    Bytes bytes;
    std::uint32_t bits{};
    Work work{};
};
struct Plain {
    Bytes bytes;
    Work work{};
};
namespace detail {
constexpr std::size_t base_count = 131326U, three_count = 65536U, five_count = 32768U,
                      high_count = three_count + five_count;
constexpr std::uint32_t initial = 65537U;
struct Table {
    std::array<std::uint32_t, base_count> low{};
    std::array<std::uint32_t, high_count> keys_lo{}, keys_hi{}, high{};
    Table() {
        low.fill(initial);
        high.fill(initial);
    }
};
static_assert(sizeof(Table) == 1704952U);
struct Key {
    std::uint32_t lo{}, hi{};
    std::size_t offset{};
};
[[nodiscard]] inline std::uint32_t mix(std::uint32_t lo, std::uint32_t hi, std::uint32_t seed) {
    constexpr std::uint64_t mask = 0xffffffffULL;
    auto x =
        (static_cast<std::uint64_t>(lo) * 2654435761ULL + static_cast<std::uint64_t>(hi) * 1597334677ULL + seed) & mask;
    x ^= x / 65536U;
    x = (x * 3812015801ULL) & mask;
    x ^= x / 8192U;
    return static_cast<std::uint32_t>(x);
}
struct Location {
    std::array<std::size_t, 3U> base{};
    std::array<Key, 2U> keys{};
};
struct Context {
    std::array<std::uint32_t, 5U> completed{};
    std::size_t valid = 0U;
    [[nodiscard]] Location locate(unsigned node) const {
        ensure(node >= 1U && node <= 255U && valid <= 5U);
        const auto b = valid == 0U ? 256U : completed[4];
        const auto a = valid < 2U ? 256U : completed[3];
        const auto key = (a * 257U + b) * 255U + node - 1U;
        const auto two = (static_cast<std::uint64_t>(key) * 2654435761ULL & 0xffffffffULL) / 65536U;
        const auto short_lo = (completed[2] * 256U + completed[3]) * 256U + completed[4];
        const auto long_lo = ((completed[1] * 256U + completed[2]) * 256U + completed[3]) * 256U + completed[4];
        const auto short_hi = static_cast<std::uint32_t>((std::min)(valid, std::size_t{3U})) * 256U + node;
        const auto long_hi = static_cast<std::uint32_t>(valid) * 65536U + node * 256U + completed[0];
        Location out{{node - 1U, 255U + b * 255U + node - 1U, 65790U + static_cast<std::size_t>(two)},
                     {{{short_lo, short_hi, mix(short_lo, short_hi, 0x54483331U) / 65536U},
                       {long_lo, long_hi, three_count + mix(long_lo, long_hi, 0x54483531U) / 131072U}}}};
        ensure(out.base[0] < 255U && out.base[1] >= 255U && out.base[1] < 65790U && out.base[2] >= 65790U &&
               out.base[2] < base_count && out.keys[0].offset < three_count && out.keys[1].offset >= three_count &&
               out.keys[1].offset < high_count);
        return out;
    }
    void advance(unsigned value) {
        ensure(value <= 255U && valid <= 5U);
        for (std::size_t i = 0U; i + 1U < completed.size(); ++i)
            completed[i] = completed[i + 1U];
        completed.back() = value;
        valid = (std::min)(valid + 1U, std::size_t{5U});
    }
};
[[nodiscard]] inline bool equal(const Table& t, Key k) {
    ensure(k.offset < high_count && k.hi != 0U);
    return t.keys_lo[k.offset] == k.lo && t.keys_hi[k.offset] == k.hi;
}
[[nodiscard]] inline std::uint32_t virtual_pair(const Table& t, Key k) {
    return equal(t, k) ? t.high[k.offset] : initial;
}
[[nodiscard]] inline unsigned probability(const Table& t, const Location& at) {
    const std::array<std::uint32_t, 5U> counts{t.low[at.base[0]], t.low[at.base[1]], t.low[at.base[2]],
                                               virtual_pair(t, at.keys[0]), virtual_pair(t, at.keys[1])};
    std::uint32_t numerator = 0U, denominator = 0U;
    for (std::size_t i = 0U; i < counts.size(); ++i) {
        const auto z = counts[i] % 65536U, o = counts[i] / 65536U, s = z + o;
        ensure(z > 0U && o > 0U && s <= 1023U);
        auto weight = std::uint32_t{8U};
        if (i > 0U)
            weight = (std::min)(std::uint32_t{16U} << i, s - 2U);
        numerator += weight * std::clamp(4096U * z / s, 1U, 4095U);
        denominator += weight;
    }
    ensure(denominator >= 8U && denominator <= 488U && numerator >= denominator && numerator <= 1998360U);
    return std::clamp(numerator / denominator, 1U, 4095U);
}
inline std::uint32_t next_pair(std::uint32_t packed, unsigned bit, Work& w, std::size_t lane) {
    ensure(bit <= 1U && lane < 5U);
    auto z = packed % 65536U + (1U - bit), o = packed / 65536U + bit;
    ensure(z > 0U && o > 0U && z + o <= 1024U);
    if (z + o == 1024U) {
        z = (z + 1U) / 2U;
        o = (o + 1U) / 2U;
        ++w.rescales[lane];
        ++w.coder.rescales;
    }
    ensure(z > 0U && o > 0U && z + o <= 1023U && w.rescales[lane] <= 1026U);
    return o * 65536U + z;
}
inline void update_key(Table& t, Key k, unsigned bit, Work& w, std::size_t bank) {
    ensure(bank < 2U && k.offset < high_count && k.hi != 0U);
    auto pair = initial;
    if (equal(t, k)) {
        pair = t.high[k.offset];
        ++w.hits[bank];
    } else {
        if (t.keys_hi[k.offset] == 0U)
            ++w.cold[bank];
        else
            ++w.evictions[bank];
        t.keys_hi[k.offset] = k.hi;
        t.keys_lo[k.offset] = k.lo;
    }
    t.high[k.offset] = next_pair(pair, bit, w, bank + 3U);
}
inline void update(Table& t, const Location& at, unsigned bit, Work& w) {
    ensure(w.coder.decisions < 8U * ao::max_source);
    for (std::size_t i = 0U; i < at.base.size(); ++i) {
        ensure(at.base[i] < base_count);
        t.low[at.base[i]] = next_pair(t.low[at.base[i]], bit, w, i);
    }
    update_key(t, at.keys[0], bit, w, 0U);
    update_key(t, at.keys[1], bit, w, 1U);
    ++w.coder.decisions;
}
inline void validate(const Work& w, std::size_t n) {
    ensure(w.coder.decisions == n * 8U && w.coder.renorm <= w.coder.decisions * 14U &&
           w.coder.max_pending <= w.coder.deferred && w.coder.deferred <= w.coder.renorm);
    std::uint32_t count = 0U;
    for (auto v : w.rescales) {
        ensure(v <= 1026U);
        count += v;
    }
    ensure(count <= 5130U && count == w.coder.rescales);
    for (std::size_t i = 0U; i < 2U; ++i)
        ensure(w.cold[i] + w.evictions[i] + w.hits[i] == w.coder.decisions);
}
}  // namespace detail
[[nodiscard]] inline std::optional<Stream> encode(View plain, std::size_t cap) {
    ensure(plain.size() <= ao::max_source && cap <= ao::max_wire);
    try {
        auto t = std::make_unique<detail::Table>();
        detail::Context context{};
        ao::detail::Range range{};
        ao::detail::Output out(cap);
        Work w{};
        std::uint32_t pending = 0U;
        for (const auto item : plain) {
            const auto x = std::to_integer<unsigned>(item);
            unsigned node = 1U;
            for (unsigned mask = 128U; mask != 0U; mask /= 2U) {
                const auto bit = (x & mask) != 0U ? 1U : 0U;
                const auto where = context.locate(node);
                range.retain(range.boundary(detail::probability(*t, where)), bit);
                unsigned local = 0U;
                while (range.shape() != 3U) {
                    const auto kind = range.shape();
                    ao::detail::trace(kind, pending, w.coder, local);
                    if (kind < 2U)
                        out.emit(kind, pending);
                    range.scale(kind);
                }
                ensure(range.end - range.begin >= ao::quarter);
                detail::update(*t, where, bit, w);
                node = 2U * node + bit;
            }
            context.advance(x);
        }
        ensure(pending <= w.coder.renorm && out.position == w.coder.renorm - pending);
        ++pending;
        out.emit(range.begin < ao::quarter ? 0U : 1U, pending);
        for (unsigned n = 0U; n < 32U; ++n)
            out.bit(0U);
        ensure(out.position == w.coder.renorm + 34U);
        detail::validate(w, plain.size());
        return Stream{std::move(out.data), out.position, w};
    } catch (const ao::detail::Full&) {
        return std::nullopt;
    }
}
[[nodiscard]] inline std::optional<Stream> strict_row(View input) {
    ensure(input.size() <= ao::max_source);
    if (input.empty())
        return std::nullopt;
    return encode(input, input.size() - 1U);
}
[[nodiscard]] inline Plain decode(View wire, std::uint32_t bits, std::size_t n) {
    ao::detail::Input in(wire, bits, n);
    Bytes result(n);
    ensure(result.capacity() <= n);
    Work w{};
    {
        auto t = std::make_unique<detail::Table>();
        detail::Context context{};
        ao::detail::Range range{};
        std::uint64_t code = 0U;
        for (unsigned i = 0U; i < 32U; ++i)
            code = 2U * code + in.next();
        std::uint32_t pending = 0U;
        for (auto& x : result) {
            unsigned value = 0U, node = 1U;
            for (unsigned bitpos = 0U; bitpos < 8U; ++bitpos) {
                ensure(range.begin <= code && code < range.end);
                const auto where = context.locate(node);
                const auto middle = range.boundary(detail::probability(*t, where));
                const auto bit = code < middle ? 0U : 1U;
                range.retain(middle, bit);
                unsigned local = 0U;
                while (range.shape() != 3U) {
                    const auto kind = range.shape();
                    ao::detail::trace(kind, pending, w.coder, local);
                    if (kind < 2U)
                        pending = 0U;
                    const auto bias = ao::detail::Range::adjustment(kind);
                    ensure(code >= bias && code - bias < ao::half);
                    code = 2U * (code - bias) + in.next();
                    range.scale(kind);
                    ensure(range.begin <= code && code < range.end);
                }
                ensure(range.end - range.begin >= ao::quarter);
                detail::update(*t, where, bit, w);
                value = 2U * value + bit;
                node = (1U << (bitpos + 1U)) + value;
            }
            ensure(value <= 255U);
            x = static_cast<std::byte>(value);
            context.advance(value);
        }
        ensure(in.limit == w.coder.renorm + 34U && in.pos == w.coder.renorm + 32U && in.limit - in.pos == 2U);
        ensure(in.next() == 0U && in.next() == 0U && in.pos == in.limit);
        detail::validate(w, n);
    }
    const auto canonical = encode(result, wire.size());
    ensure(canonical.has_value() && canonical->bits == bits && canonical->work == w &&
           std::ranges::equal(canonical->bytes, wire));
    return {std::move(result), w};
}
}  // namespace flitz::research::tagged_oracle
