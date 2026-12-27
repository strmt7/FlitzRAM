#pragma once

// Original independent semantic literal research oracle. Shared carrier
// vocabulary only; separate schedule parser, packed predictor and half-open
// arithmetic. No invocation of the semantic literal candidate.
#include "semantic_literal_reference.hpp"
#include "../adaptive_context/adaptive_context_oracle.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::semantic_literal_oracle {
namespace sl = semantic_literal;
namespace ao = adaptive_oracle;
using ao::ensure;
using sl::Bytes;
using sl::Encoded;
using sl::Mode;
using sl::Row;
using sl::Schedule;
using sl::View;
using sl::Work;
namespace detail {
template <class Run, class Copy> inline void traverse(const Schedule& s, Run run, Copy copy) {
    ensure(s.logical >= 1U && s.logical <= 65536U && s.matches <= s.logical / 4U);
    ensure(s.literals >= 1U && s.literals <= s.logical - 4U * s.matches);
    ensure(s.control.size() >= s.matches + 1U && s.control.size() <= 3U * (s.matches + 1U));
    ensure(s.distance.size() == 2U * s.matches && s.length.size() == 2U * s.matches);
    std::size_t sum = 0U, limit = s.logical + 3U * s.matches + 3U;
    for (auto n : {s.control.size(), s.distance.size(), s.length.size(), s.literals}) {
        ensure(n <= 65536U && n <= limit - sum);
        sum += n;
    }
    std::size_t at = 0U, pos = 0U, lit = 0U;
    for (std::size_t m = 0U;; ++m) {
        std::size_t n = 0U, multiplier = 1U;
        for (;;) {
            ensure(at < s.control.size() && multiplier <= 16384U);
            const auto x = std::to_integer<unsigned>(s.control[at++]);
            n += static_cast<std::size_t>(x % 128U) * multiplier;
            if (x < 128U) {
                ensure(n <= 65536U && (multiplier == 1U || x != 0U));
                break;
            }
            multiplier *= 128U;
        }
        ensure(n <= s.logical - pos && n <= s.literals - lit);
        run(pos, lit, n);
        pos += n;
        lit += n;
        if (m == s.matches)
            break;
        const auto distance = 1U + std::to_integer<std::size_t>(s.distance[m]) +
                              256U * std::to_integer<std::size_t>(s.distance[s.matches + m]);
        const auto count = 4U + std::to_integer<std::size_t>(s.length[m]) +
                           256U * std::to_integer<std::size_t>(s.length[s.matches + m]);
        ensure(distance <= 65535U && distance <= pos && count <= 65535U && count <= s.logical - pos);
        copy(pos, distance, count);
        pos += count;
    }
    ensure(pos == s.logical && lit == s.literals && at == s.control.size());
}
inline void check(const Schedule& s) {
    traverse(s, [](std::size_t, std::size_t, std::size_t) {}, [](std::size_t, std::size_t, std::size_t) {});
}
inline void source_check(const Schedule& s, View plain) {
    ensure(plain.size() == s.logical);
    traverse(
        s, [](std::size_t, std::size_t, std::size_t) {},
        [&](std::size_t p, std::size_t d, std::size_t n) {
            for (std::size_t i = 0U; i < n; ++i)
                ensure(plain[p + i] == plain[p + i - d]);
        });
}
inline void counts(const Schedule& s, const Work& w) {
    ensure(w.model.decisions == 8U * s.logical && w.literal_decisions == 8U * s.literals &&
           w.matched_decisions == 8U * (s.logical - s.literals) && w.model.renorm <= 112U * s.literals &&
           w.model.deferred <= w.model.renorm && w.model.rescales <= 3U * w.model.decisions);
}
[[nodiscard]] inline std::optional<Encoded> full_encode(const Schedule& s, View plain, std::size_t cap) {
    source_check(s, plain);
    ensure(cap <= (112U * s.literals + 41U) / 8U);
    try {
        auto table = std::make_unique<ao::detail::Table>();
        ao::detail::Context context{};
        ao::detail::Range range{};
        ao::detail::Output out(cap);
        Work work{};
        std::uint32_t pending = 0U;
        auto byte = [&](unsigned x, bool literal) {
            unsigned node = 1U;
            for (unsigned mask = 128U; mask != 0U; mask /= 2U) {
                const auto bit = (x & mask) != 0U ? 1U : 0U;
                const auto where = context.locations(node);
                if (literal) {
                    range.retain(range.boundary(ao::detail::probability(*table, where)), bit);
                    unsigned local = 0U;
                    while (range.shape() != 3U) {
                        const auto k = range.shape();
                        ao::detail::trace(k, pending, work.model, local);
                        if (k < 2U)
                            out.emit(k, pending);
                        range.scale(k);
                    }
                    ensure(range.end - range.begin >= ao::quarter);
                    ++work.literal_decisions;
                } else
                    ++work.matched_decisions;
                ao::detail::update(*table, where, bit, work.model);
                node = 2U * node + bit;
            }
            context.byte(x);
        };
        traverse(
            s,
            [&](std::size_t p, std::size_t, std::size_t n) {
                for (std::size_t i = 0U; i < n; ++i)
                    byte(std::to_integer<unsigned>(plain[p + i]), true);
            },
            [&](std::size_t p, std::size_t d, std::size_t n) {
                for (std::size_t i = 0U; i < n; ++i) {
                    ensure(plain[p + i] == plain[p + i - d]);
                    byte(std::to_integer<unsigned>(plain[p + i]), false);
                }
            });
        counts(s, work);
        ensure(pending <= work.model.renorm && out.position == work.model.renorm - pending);
        ++pending;
        out.emit(range.begin < ao::quarter ? 0U : 1U, pending);
        for (unsigned i = 0U; i < 32U; ++i)
            out.bit(0U);
        ensure(out.position == work.model.renorm + 34U && out.position <= 112U * s.literals + 34U);
        return Encoded{std::move(out.data), out.position, work};
    } catch (const ao::detail::Full&) {
        return std::nullopt;
    }
}
struct Decoded {
    Bytes bytes;
    Work work;
};
[[nodiscard]] inline Decoded full_decode(const Schedule& s, View wire, std::uint32_t bits) {
    check(s);
    ao::detail::Input in(wire, bits, s.literals);
    Bytes result(s.logical);
    ensure(result.capacity() <= s.logical);
    Work work{};
    {
        auto table = std::make_unique<ao::detail::Table>();
        ao::detail::Context context{};
        ao::detail::Range range{};
        std::uint64_t code = 0U;
        std::uint32_t pending = 0U;
        for (unsigned i = 0U; i < 32U; ++i)
            code = 2U * code + in.next();
        auto byte = [&](bool literal, unsigned copied) {
            unsigned value = 0U, node = 1U;
            for (unsigned k = 0U; k < 8U; ++k) {
                const auto where = context.locations(node);
                unsigned bit = 0U;
                if (literal) {
                    ensure(range.begin <= code && code < range.end);
                    const auto middle = range.boundary(ao::detail::probability(*table, where));
                    bit = code < middle ? 0U : 1U;
                    range.retain(middle, bit);
                    unsigned local = 0U;
                    while (range.shape() != 3U) {
                        const auto kind = range.shape();
                        ao::detail::trace(kind, pending, work.model, local);
                        if (kind < 2U)
                            pending = 0U;
                        const auto bias = ao::detail::Range::adjustment(kind);
                        ensure(code >= bias && code - bias < ao::half);
                        code = 2U * (code - bias) + in.next();
                        range.scale(kind);
                        ensure(range.begin <= code && code < range.end);
                    }
                    ensure(range.end - range.begin >= ao::quarter);
                    ++work.literal_decisions;
                } else {
                    bit = (copied >> (7U - k)) % 2U;
                    ++work.matched_decisions;
                }
                ao::detail::update(*table, where, bit, work.model);
                value = 2U * value + bit;
                node = (1U << (k + 1U)) + value;
            }
            ensure(value <= 255U);
            context.byte(value);
            return static_cast<std::byte>(value);
        };
        traverse(
            s,
            [&](std::size_t p, std::size_t, std::size_t n) {
                for (std::size_t i = 0U; i < n; ++i)
                    result[p + i] = byte(true, 0U);
            },
            [&](std::size_t p, std::size_t d, std::size_t n) {
                for (std::size_t i = 0U; i < n; ++i)
                    result[p + i] = byte(false, std::to_integer<unsigned>(result[p + i - d]));
            });
        counts(s, work);
        ensure(in.limit == work.model.renorm + 34U && in.pos == work.model.renorm + 32U && in.limit - in.pos == 2U);
        ensure(in.next() == 0U && in.next() == 0U && in.pos == in.limit);
    }
    const auto canonical = full_encode(s, result, wire.size());
    ensure(canonical.has_value() && canonical->bits == bits && canonical->work == work &&
           std::ranges::equal(canonical->bytes, wire));
    return {std::move(result), work};
}
[[nodiscard]] inline Bytes raw_literals(const Schedule& s, View plain) {
    source_check(s, plain);
    Bytes raw(s.literals);
    ensure(raw.capacity() <= s.literals);
    traverse(
        s,
        [&](std::size_t p, std::size_t l, std::size_t n) {
            for (std::size_t i = 0U; i < n; ++i)
                raw[l + i] = plain[p + i];
        },
        [](std::size_t, std::size_t, std::size_t) {});
    return raw;
}
[[nodiscard]] inline Bytes raw_decode(const Schedule& s, View raw) {
    check(s);
    ensure(raw.size() == s.literals);
    Bytes result(s.logical);
    ensure(result.capacity() <= s.logical);
    traverse(
        s,
        [&](std::size_t p, std::size_t l, std::size_t n) {
            for (std::size_t i = 0U; i < n; ++i)
                result[p + i] = raw[l + i];
        },
        [&](std::size_t p, std::size_t d, std::size_t n) {
            for (std::size_t i = 0U; i < n; ++i)
                result[p + i] = result[p + i - d];
        });
    return result;
}
}  // namespace detail
[[nodiscard]] inline Row encode(const Schedule& s, View source, std::size_t budget) {
    detail::source_check(s, source);
    ensure(budget >= sl::kNamedBytes);
    auto selected = detail::full_encode(s, source, s.literals - 1U);
    if (selected) {
        ensure(selected->bytes.size() < s.literals);
        return {std::move(selected->bytes), selected->bits, Mode::semantic};
    }
    return {detail::raw_literals(s, source), 0U, Mode::raw};
}
[[nodiscard]] inline Bytes decode(const Schedule& s, Mode mode, View body, std::uint32_t bits, std::size_t budget,
                                  std::size_t output_budget) {
    detail::check(s);
    ensure(budget >= sl::kNamedBytes && output_budget >= s.logical);
    if (mode == Mode::raw) {
        ensure(bits == 0U && body.size() == s.literals);
        auto result = detail::raw_decode(s, body);
        ensure(!detail::full_encode(s, result, s.literals - 1U));
        return result;
    }
    ensure(mode == Mode::semantic && body.size() < s.literals);
    return detail::full_decode(s, body, bits).bytes;
}
}  // namespace flitz::research::semantic_literal_oracle
