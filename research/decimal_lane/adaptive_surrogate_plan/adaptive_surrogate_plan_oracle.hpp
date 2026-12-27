#pragma once

// Independent tiny-window brute surrogate reference and full bounded prior
// packed-model price prepass. The brute path never serves corpus scale.
#include "adaptive_surrogate_plan.hpp"
#include "../adaptive_context/adaptive_context_oracle.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::adaptive_surrogate_plan_oracle {
namespace ref = adaptive_surrogate_plan;
namespace a = adaptive_oracle;
namespace sp = flitzzip::research::self_phrase;
using a::ensure;
using ref::Prefix;
using ac = flitz::research::adaptive_context::Work;
inline constexpr std::size_t brute_max = 256U;
[[nodiscard]] inline std::uint32_t unit(std::uint32_t f) {
    ensure(f >= 1U && f <= 4095U);
    std::uint32_t base = 1U, width = 0U;
    while (base <= f / 2U) {
        base *= 2U;
        ++width;
    }
    const auto units = 192U - 16U * width - (16U * (f - base) / base);
    ensure(units >= 1U && units <= 192U);
    return units;
}
struct Price {
    Prefix prefix;
    ac work;
};
[[nodiscard]] inline Price price(ref::View s) {
    ensure(s.size() > 0U && s.size() <= 65536U);
    Price out{Prefix(s.size() + 1U), ac{}};
    ensure(out.prefix.capacity() <= out.prefix.size());
    auto table = std::make_unique<a::detail::Table>();
    a::detail::Context context{};
    std::size_t at = 0U;
    for (const auto item : s) {
        const auto x = std::to_integer<unsigned>(item);
        unsigned node = 1U;
        std::uint32_t subtotal = 0U;
        for (unsigned mask = 128U; mask != 0U; mask /= 2U) {
            const auto bit = (x & mask) ? 1U : 0U;
            const auto where = context.locations(node);
            const auto q = a::detail::probability(*table, where);
            subtotal += unit(bit ? 4096U - q : q);
            a::detail::update(*table, where, bit, out.work);
            node = node * 2U + bit;
        }
        ensure(subtotal >= 8U && subtotal <= 1536U);
        out.prefix[at + 1U] = out.prefix[at] + subtotal;
        ensure(out.prefix[at + 1U] <= 100663296U);
        ++at;
        context.byte(x);
    }
    ensure(out.work.decisions == 8U * s.size());
    return out;
}
[[nodiscard]] inline std::uint32_t width(std::uint32_t x) {
    std::uint32_t n = 0U;
    while (x) {
        x /= 2U;
        ++n;
    }
    return n;
}
[[nodiscard]] inline std::uint32_t match_price(std::uint32_t d, std::uint32_t l) {
    ensure(d > 0U && d <= 65535U && l >= 4U && l <= 65535U);
    const auto w = width(d - 1U);
    return 256U + 16U * ((w == 0U ? 0U : w - 1U) + width(l - 4U));
}
[[nodiscard]] inline std::uint32_t control(std::size_t n) {
    return n < 128U ? 128U : n < 16384U ? 256U : 384U;
}
struct Result {
    std::uint32_t score{};
    std::size_t raw{};
    std::vector<sp::Phrase> phrases;
};
[[nodiscard]] inline Result brute(ref::View source, std::span<const sp::Match> rows, const Prefix& prices) {
    const auto n = source.size();
    ensure(n > 0U && n <= brute_max && rows.size() == n && prices.size() == n + 1U && prices.front() == 0U);
    for (std::size_t j = 0U; j < n; ++j) {
        const auto& r = rows[j];
        ensure(prices[j + 1U] >= prices[j] && prices[j + 1U] - prices[j] <= 1536U);
        if (r.length == 0U) {
            ensure(r.distance == 0U);
            continue;
        }
        ensure(r.distance > 0U && r.distance <= j && r.length >= 4U && r.length <= n - j);
        for (std::size_t k = 0U; k < r.length; ++k)
            ensure(source[j + k] == source[j - r.distance + k]);
    }
    Prefix values(n + 1U), chosen(n, static_cast<std::uint32_t>(n)), lens(n);
    values[n] = 128U;
    for (std::size_t i = n; i-- != 0U;) {
        auto cost = prices[n] - prices[i] + control(n - i);
        for (std::size_t j = i; j < n; ++j) {
            const auto& r = rows[j];
            if (r.length == 0U)
                continue;
            for (auto l = static_cast<std::uint32_t>(r.length); l >= 4U; --l) {
                const auto candidate =
                    prices[j] - prices[i] + control(j - i) + match_price(r.distance, l) + values[j + l];
                if (candidate < cost) {
                    cost = candidate;
                    chosen[i] = static_cast<std::uint32_t>(j);
                    lens[i] = l;
                }
            }
        }
        values[i] = cost;
    }
    Result out{};
    out.score = values[0U];
    std::size_t pos = 0U;
    while (pos < n && chosen[pos] != n) {
        const auto at = static_cast<std::size_t>(chosen[pos]);
        ensure(at >= pos && at < n && lens[pos] >= 4U && lens[pos] <= rows[at].length);
        out.raw += at - pos + control(at - pos) / 128U + 4U;
        out.phrases.push_back({chosen[pos], rows[at].distance, lens[pos]});
        pos = at + lens[pos];
    }
    out.raw += n - pos + control(n - pos) / 128U;
    ensure(out.phrases.size() <= n / 4U);
    return out;
}
}  // namespace flitz::research::adaptive_surrogate_plan_oracle
