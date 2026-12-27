#pragma once

// Independent private significance-conditioned oracle: half-open integer
// interval, packed cells and plane-major predecessor positions. No call
// to the new reference encoder, schedule, probability or inverse.
#include "tail_significance_reference.hpp"
#include "../adaptive_context/adaptive_context_oracle.hpp"
#include "../distance_tail_stripe/distance_tail_stripe_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <utility>

namespace flitz::research::tail_significance_oracle {
namespace prior = adaptive_oracle;
namespace ps = distance_tail_stripe_oracle;
using prior::ensure;
using prior::Refused;
using tail_significance::Bytes;
using tail_significance::Joins;
using tail_significance::Plain;
using tail_significance::Row;
using tail_significance::RowMode;
using tail_significance::Stream;
using tail_significance::View;
using tail_significance::Work;
namespace detail {
inline constexpr std::size_t planes = 15U, cells = 2565U, sentinel = 245760U;
struct Geometry {
    std::array<std::size_t, planes> count{};
    std::array<std::size_t, planes + 1U> begin{};
    [[nodiscard]] std::size_t sites() const noexcept {
        return begin.back();
    }
};
static_assert(sizeof(Geometry) <= 248U);
[[nodiscard]] inline std::size_t extra(std::byte b) {
    const auto tag = std::to_integer<std::size_t>(b);
    ensure(tag <= 20U);
    return tag > 5U ? tag - 5U : 0U;
}
[[nodiscard]] inline Geometry geometry(View tags, std::size_t n) {
    ensure(n <= 16384U && tags.size() == n);
    for (std::size_t i = 0U; i < tags.size(); ++i) {
        const auto tag = std::to_integer<std::size_t>(tags[i]);
        ensure(tag <= 20U && (tag >= 4U || tag + 1U <= i));
    }
    Geometry g{};
    // Count each plane by an independent complete scan, rather than the
    // reference's per-fresh prefix updates.
    for (std::size_t p = 0U; p < planes; ++p) {
        for (const auto tag : tags) {
            if (extra(tag) > p) {
                ++g.count[p];
            }
        }
        ensure(g.count[p] <= n && g.count[p] <= 245760U - g.begin[p]);
        g.begin[p + 1U] = g.begin[p] + g.count[p];
    }
    ensure(g.sites() <= n * 15U);
    {
        const auto old = ps::detail::info(tags, n);
        ensure(old.count == g.count && old.work.tail_bits == g.sites());
    }
    return g;
}
[[nodiscard]] inline std::size_t bytes(std::size_t sites) {
    ensure(sites <= 245760U);
    return (sites + 7U) / 8U;
}
[[nodiscard]] inline unsigned digit(View tail, std::size_t pos) {
    ensure(pos < tail.size() * 8U);
    auto v = std::to_integer<unsigned>(tail[pos / 8U]);
    for (std::size_t k = pos % 8U; k < 7U; ++k) {
        v /= 2U;
    }
    return v % 2U;
}
inline void put(Bytes& tail, std::size_t pos, unsigned bit) {
    ensure(pos < tail.size() * 8U && bit <= 1U && digit(tail, pos) == 0U);
    unsigned weight = 1U;
    for (std::size_t k = pos % 8U; k < 7U; ++k) {
        weight *= 2U;
    }
    const auto value = std::to_integer<unsigned>(tail[pos / 8U]) + weight * bit;
    ensure(value < 256U);
    tail[pos / 8U] = static_cast<std::byte>(value);
}
inline void pad(View tail, std::size_t sites) {
    ensure(tail.size() == bytes(sites) && tail.size() <= 30720U);
    for (auto k = sites; k < tail.size() * 8U; ++k) {
        ensure(digit(tail, k) == 0U);
    }
}
template <class F> [[nodiscard]] inline Joins visit(View tags, const Geometry& g, F&& f) {
    Joins j{};
    std::size_t seen = 0U;
    for (std::size_t p = 0U; p < planes; ++p) {
        auto at = g.begin[p];
        auto predecessor = p == 0U ? 0U : g.begin[p - 1U];
        for (const auto b : tags) {
            const auto low = extra(b);
            if (low > p) {
                ensure(at == seen && at < g.begin[p + 1U] && at < g.sites());
                const auto previous_pos = at == g.begin[p] ? sentinel : at - 1U;
                const auto lower_pos = p == 0U ? sentinel : predecessor;
                if (p != 0U) {
                    ensure(predecessor < g.begin[p] && predecessor < at);
                    ++j.lower;
                }
                f(p, std::to_integer<std::size_t>(b) - 4U, previous_pos, lower_pos, at);
                ++at;
                ++seen;
            } else if (p != 0U && low >= p) {
                ++j.previous_only;
            }
            if (p != 0U && low >= p) {
                ++predecessor;
            }
        }
        ensure(at == g.begin[p + 1U] && (p == 0U ? predecessor == 0U : predecessor == g.begin[p]));
    }
    ensure(seen == g.sites() && j.lower + g.count[0U] == seen && j.previous_only + g.count.back() == g.count[0U]);
    return j;
}
struct Table {
    std::array<std::uint32_t, cells> v{};
    Table() {
        v.fill(0x00010001U);
    }
};
static_assert(sizeof(Table) == 10260U);
[[nodiscard]] inline std::array<std::size_t, 3U> locations(std::size_t p, std::size_t w, unsigned previous,
                                                           unsigned lower) {
    ensure(p < planes && w > p + 1U && w <= 16U && previous <= 2U && lower <= 2U &&
           (p == 0U ? lower == 2U : lower <= 1U));
    const auto pw = 17U * p + w;
    return {p, 15U + pw, 270U + 9U * pw + 3U * previous + lower};
}
[[nodiscard]] inline std::uint32_t probability(const Table& t, const std::array<std::size_t, 3U>& where) {
    std::uint32_t num = 0U, den = 0U;
    for (std::size_t i = 0U; i < where.size(); ++i) {
        ensure(where[i] < cells);
        const auto value = t.v[where[i]];
        const auto z = value % 65536U;
        const auto o = value / 65536U;
        const auto n = z + o;
        ensure(z > 0U && o > 0U && n <= 1023U);
        const auto q = std::clamp(4096U * z / n, 1U, 4095U);
        const auto w = i == 0U ? 8U : (std::min)(i == 1U ? 32U : 64U, n - 2U);
        num += q * w;
        den += w;
    }
    ensure(den >= 8U && den <= 104U && num <= 425880U);
    return std::clamp(num / den, 1U, 4095U);
}
inline void observe(Table& t, const std::array<std::size_t, 3U>& where, unsigned bit, Work& work, std::size_t sites) {
    ensure(bit <= 1U && work.decisions < sites);
    for (const auto i : where) {
        ensure(i < cells);
        const auto old = t.v[i];
        auto z = old % 65536U;
        auto o = old / 65536U;
        ensure(z > 0U && o > 0U && z + o <= 1023U);
        z += 1U - bit;
        o += bit;
        if (z + o == 1024U) {
            z = (z + 1U) / 2U;
            o = (o + 1U) / 2U;
            ++work.rescales;
            ensure(z + o <= 513U);
        }
        ensure(z > 0U && o > 0U && z + o <= 1023U);
        t.v[i] = 65536U * o + z;
    }
    ++work.decisions;
    ensure(work.rescales <= 1442U);
}
inline void checked_work(const Work& work, std::size_t sites) {
    ensure(work.decisions == sites && work.renorm <= 14U * sites && work.rescales <= 1442U);
}
[[nodiscard]] inline unsigned prior_bit(View tail, std::size_t pos, std::size_t current) {
    if (pos == sentinel) {
        return 2U;
    }
    ensure(pos < current);
    return digit(tail, pos);
}
}  // namespace detail

[[nodiscard]] inline std::optional<Stream> encode(View tags, View tail, std::size_t n, std::size_t cap) {
    const auto g = detail::geometry(tags, n);
    detail::pad(tail, g.sites());
    ensure(cap <= 430085U);
    try {
        auto table = std::make_unique<detail::Table>();
        prior::detail::Range interval{};
        prior::detail::Output out(cap);
        Work work{};
        std::uint32_t pending = 0U;
        const auto joins = detail::visit(
            tags, g, [&](std::size_t p, std::size_t w, std::size_t previous, std::size_t lower, std::size_t at) {
                const auto where =
                    detail::locations(p, w, detail::prior_bit(tail, previous, at), detail::prior_bit(tail, lower, at));
                const auto bit = detail::digit(tail, at);
                interval.retain(interval.boundary(detail::probability(*table, where)), bit);
                unsigned local = 0U;
                while (interval.shape() != 3U) {
                    const auto kind = interval.shape();
                    ensure(work.renorm < 14U * g.sites());
                    prior::detail::trace(kind, pending, work, local);
                    if (kind < 2U) {
                        out.emit(kind, pending);
                    }
                    interval.scale(kind);
                }
                ensure(interval.end - interval.begin >= prior::quarter);
                detail::observe(*table, where, bit, work, g.sites());
            });
        detail::checked_work(work, g.sites());
        ensure(pending <= work.renorm && out.position == work.renorm - pending);
        ++pending;
        out.emit(interval.begin < prior::quarter ? 0U : 1U, pending);
        for (unsigned j = 0U; j < 32U; ++j) {
            out.bit(0U);
        }
        ensure(out.position == work.renorm + 34U && out.position <= 3440674U);
        return Stream{std::move(out.data), out.position, work, joins};
    } catch (const prior::detail::Full&) {
        return std::nullopt;
    }
}
[[nodiscard]] inline Plain decode(View tags, View wire, std::uint32_t bits, std::size_t n) {
    Plain result{};
    {
        const auto g = detail::geometry(tags, n);
        const auto size = detail::bytes(g.sites());
        ensure(bits >= 34U && bits <= 14U * g.sites() + 34U && wire.size() == (bits + 7U) / 8U &&
               wire.size() <= 430085U);
        prior::detail::Input in(wire, bits, size);
        result.bytes = Bytes(size);
        ensure(result.bytes.capacity() <= size);
        auto table = std::make_unique<detail::Table>();
        prior::detail::Range interval{};
        std::uint64_t code = 0U;
        for (unsigned j = 0U; j < 32U; ++j) {
            code = 2U * code + in.next();
        }
        std::uint32_t pending = 0U;
        result.joins = detail::visit(
            tags, g, [&](std::size_t p, std::size_t w, std::size_t previous, std::size_t lower, std::size_t at) {
                ensure(interval.begin <= code && code < interval.end);
                const auto where = detail::locations(p, w, detail::prior_bit(result.bytes, previous, at),
                                                     detail::prior_bit(result.bytes, lower, at));
                const auto middle = interval.boundary(detail::probability(*table, where));
                const auto bit = code < middle ? 0U : 1U;
                interval.retain(middle, bit);
                unsigned local = 0U;
                while (interval.shape() != 3U) {
                    const auto kind = interval.shape();
                    ensure(result.work.renorm < 14U * g.sites());
                    prior::detail::trace(kind, pending, result.work, local);
                    if (kind < 2U) {
                        pending = 0U;
                    }
                    const auto bias = prior::detail::Range::adjustment(kind);
                    ensure(code >= bias && code - bias < prior::half);
                    code = 2U * (code - bias) + in.next();
                    interval.scale(kind);
                    ensure(interval.begin <= code && code < interval.end);
                }
                ensure(interval.end - interval.begin >= prior::quarter);
                detail::observe(*table, where, bit, result.work, g.sites());
                detail::put(result.bytes, at, bit);
            });
        detail::checked_work(result.work, g.sites());
        ensure(in.limit == result.work.renorm + 34U && in.pos == result.work.renorm + 32U && in.limit - in.pos == 2U);
        ensure(in.next() == 0U && in.next() == 0U && in.pos == in.limit);
        detail::pad(result.bytes, g.sites());
    }
    const auto again = encode(tags, result.bytes, n, wire.size());
    ensure(again.has_value() && again->bits == bits && again->work == result.work && again->joins == result.joins &&
           std::ranges::equal(again->bytes, wire));
    return result;
}
[[nodiscard]] inline Row choose_row(View tags, View tail, std::size_t n) {
    const auto sites = detail::geometry(tags, n).sites();
    detail::pad(tail, sites);
    if (!tail.empty()) {
        auto candidate = encode(tags, tail, n, tail.size() - 1U);
        if (candidate.has_value()) {
            ensure(candidate->bytes.size() < tail.size());
            return {RowMode::conditioned, std::move(candidate->bytes), candidate->bits, candidate->work,
                    candidate->joins};
        }
    }
    Bytes raw(tail.begin(), tail.end());
    ensure(raw.capacity() <= raw.size());
    return {RowMode::raw, std::move(raw), static_cast<std::uint32_t>(sites), {}, {}};
}
[[nodiscard]] inline Plain restore_row(View tags, View stored, std::size_t n, RowMode mode, std::uint32_t bits) {
    const auto sites = detail::geometry(tags, n).sites();
    if (mode == RowMode::raw) {
        ensure(bits == sites);
        detail::pad(stored, sites);
        if (!stored.empty()) {
            ensure(!encode(tags, stored, n, stored.size() - 1U).has_value());
        }
        Bytes raw(stored.begin(), stored.end());
        ensure(raw.capacity() <= raw.size());
        return {std::move(raw), {}, {}};
    }
    ensure(mode == RowMode::conditioned && stored.size() < detail::bytes(sites));
    return decode(tags, stored, bits, n);
}
}  // namespace flitz::research::tail_significance_oracle
