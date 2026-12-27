#pragma once

// Original independent bounded packed-key range planner. This consumes
// a verified fixed graph and the prior independent predictor price prepass;
// neither production format nor graph discovery is introduced.
#include "adaptive_surrogate_plan_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::adaptive_surrogate_plan_large_oracle {
namespace prior = adaptive_surrogate_plan_oracle;
namespace ref = adaptive_surrogate_plan;
namespace sp = flitzzip::research::self_phrase;
using prior::ensure;
using ref::Admission;
using ref::Prefix;
using ref::View;
using PredictorWork = flitz::research::adaptive_context::Work;

inline constexpr std::size_t max_ordinal = 65536U;
inline constexpr std::size_t max_arrays = 5177348U;
inline constexpr std::size_t max_named = 6291456U;
inline constexpr std::uint32_t max_price = 201327728U;
inline constexpr std::uint32_t max_prefix = 100663296U;
inline constexpr std::uint64_t max_verify = 2147450880ULL;
inline constexpr std::uint64_t radix = 131072U;
inline constexpr std::uint64_t absent = std::numeric_limits<std::uint64_t>::max();

struct Work {
    std::size_t queries{}, query_nodes{}, updates{}, update_nodes{};
    bool operator==(const Work&) const = default;
};
struct Result {
    std::uint32_t score{};
    std::size_t raw{}, named{};
    std::uint64_t verified{};
    PredictorWork predictor{};
    Work tree{};
    std::vector<sp::Phrase> phrases;
};

namespace detail {
struct Geometry {
    std::size_t n{}, base{}, height{}, named{};
    std::size_t queries{}, query_nodes{}, updates{}, update_nodes{};
};
struct Value {
    std::uint32_t price{};
    std::size_t ordinal{};
};

[[nodiscard]] inline std::uint32_t checked(std::uint64_t v) {
    ensure(v <= max_price);
    return static_cast<std::uint32_t>(v);
}
[[nodiscard]] inline std::uint32_t add(std::uint32_t a, std::uint32_t b) {
    return checked(static_cast<std::uint64_t>(a) + b);
}
[[nodiscard]] inline std::uint64_t key(std::uint32_t price, std::size_t ordinal, std::size_t n, bool latest) {
    ensure(price <= max_price && n <= max_ordinal && ordinal <= n);
    const auto rank = latest ? n - ordinal : ordinal;
    return static_cast<std::uint64_t>(price) * radix + rank;
}
[[nodiscard]] inline Value unpack(std::uint64_t v, std::size_t n, bool latest) {
    ensure(v != absent && n <= max_ordinal && v / radix <= max_price && v % radix <= n);
    const auto rank = static_cast<std::size_t>(v % radix);
    return {static_cast<std::uint32_t>(v / radix), latest ? n - rank : rank};
}
static_assert(max_price * radix + max_ordinal < (std::uint64_t{1U} << 45U));

class PackedTree {
  public:
    PackedTree(const Geometry& g, bool latest, Work& w)
        : shape_(g), latest_(latest), work_(w), cells_(g.base * 2U, absent) {
        ensure(cells_.capacity() <= cells_.size());
    }

    void put(std::size_t ordinal, std::uint32_t price) {
        ensure(ordinal <= shape_.n && price <= max_price && work_.updates < shape_.updates);
        ++work_.updates;
        auto at = shape_.base + ordinal;
        write(at, key(price, ordinal, shape_.n, latest_));
        while (at > 1U) {
            at /= 2U;
            write(at, (std::min)(cells_[2U * at], cells_[2U * at + 1U]));
        }
    }

    [[nodiscard]] std::uint64_t query(std::size_t first, std::size_t last) const {
        ensure(first <= last && last <= shape_.n && work_.queries < shape_.queries);
        ++work_.queries;
        auto a = shape_.base + first;
        auto b = shape_.base + last;
        auto answer = absent;
        // The interval is closed, unlike the prior half-open tree.
        while (a <= b) {
            if (a % 2U != 0U) {
                answer = (std::min)(answer, read(a));
                ++a;
            }
            if (b % 2U == 0U) {
                ensure(b != 0U);
                answer = (std::min)(answer, read(b));
                --b;
            }
            a /= 2U;
            b /= 2U;
        }
        return answer;
    }

  private:
    void write(std::size_t at, std::uint64_t value) {
        ensure(at < cells_.size() && work_.update_nodes < shape_.update_nodes);
        ++work_.update_nodes;
        cells_[at] = value;
    }
    [[nodiscard]] std::uint64_t read(std::size_t at) const {
        ensure(at < cells_.size() && work_.query_nodes < shape_.query_nodes);
        ++work_.query_nodes;
        return cells_[at];
    }
    const Geometry& shape_;
    bool latest_;
    Work& work_;
    std::vector<std::uint64_t> cells_;
};

[[nodiscard]] inline Geometry geometry(std::size_t n, Admission ad) {
    ensure(n != 0U && n <= max_ordinal && ad.verify_bytes <= max_verify);
    std::size_t base = 1U, height = 1U;
    while (base <= n) {
        base += base;
        ++height;
    }
    ensure(base <= radix && height <= 18U);
    static_assert(sizeof(sp::Phrase) == 12U && sizeof(std::uint64_t) == 8U);
    const auto pre = (n + 1U) * sizeof(std::uint32_t);
    const auto arrays =
        4U * base * sizeof(std::uint64_t) + pre + 2U * n * sizeof(std::uint32_t) + (n / 4U) * sizeof(sp::Phrase);
    ensure(arrays <= max_arrays);
    const auto solve_named = arrays + 2U * sizeof(PackedTree) + 2U * sizeof(Prefix) + sizeof(Result) +
                             sizeof(Geometry) + sizeof(prior::Price);
    const auto pre_named = pre + 525304U + sizeof(prior::Price) + sizeof(prior::a::detail::Context);
    const auto named = (std::max)(pre_named, solve_named);
    ensure(named <= max_named && ad.named_bytes >= named);
    const auto queries = 20U * n + 1U;
    const auto updates = 2U * n + 1U;
    return {n, base, height, named, queries, queries * 2U * height, updates, updates * height};
}

[[nodiscard]] inline std::uint64_t verify(View body, std::span<const sp::Match> rows, Admission ad) {
    ensure(body.size() != 0U && body.size() <= max_ordinal && rows.size() == body.size() &&
           ad.verify_bytes <= max_verify);
    std::uint64_t total = 0U;
    for (std::size_t pos = 0U; pos < rows.size(); ++pos) {
        const auto row = rows[pos];
        if (row.length == 0U) {
            ensure(row.distance == 0U);
        } else {
            ensure(row.distance != 0U && row.distance <= pos && row.length >= 4U && row.length <= body.size() - pos &&
                   total <= ad.verify_bytes && row.length <= ad.verify_bytes - total);
            total += row.length;
        }
    }
    for (std::size_t pos = 0U; pos < rows.size(); ++pos) {
        const auto row = rows[pos];
        for (std::size_t delta = 0U; delta < row.length; ++delta)
            ensure(body[pos + delta] == body[pos - row.distance + delta]);
    }
    return total;
}

// Private fixture seam: explicit synthetic prefix overrides on the same
// independently verified graph, solely to preserve the prior tie controls.
// Public minimum() always computes the real prior independent price prepass.
[[nodiscard]] inline Result solve(std::span<const sp::Match> rows, const Prefix& price, Geometry g,
                                  std::uint64_t verified, PredictorWork predictor) {
    const auto n = g.n;
    ensure(rows.size() == n && price.size() == n + 1U && price.front() == 0U && price.back() <= max_prefix &&
           verified <= max_verify);
    for (std::size_t i = 0U; i < n; ++i)
        ensure(price[i] <= price[i + 1U] && price[i + 1U] - price[i] <= 1536U);
    Result result{};
    result.named = g.named;
    result.verified = verified;
    result.predictor = predictor;
    PackedTree endings(g, true, result.tree), starts(g, false, result.tree);
    Prefix next(n, static_cast<std::uint32_t>(n)), lens(n);
    ensure(next.capacity() <= n && lens.capacity() <= n);
    endings.put(n, 128U);
    for (std::size_t i = n; i != 0U;) {
        --i;
        const auto row = rows[i];
        if (row.length != 0U) {
            auto best_match = absent;
            std::size_t first = 4U, width = 0U;
            while (first <= row.length) {
                ensure(width <= 16U);
                const auto next_group = 4U + (std::size_t{1U} << width);
                const auto last = (std::min)(static_cast<std::size_t>(row.length), next_group - 1U);
                const auto found = unpack(endings.query(i + first, i + last), n, true);
                ensure(found.ordinal >= i + first && found.ordinal <= i + last);
                const auto cost = add(found.price, prior::match_price(row.distance, static_cast<std::uint32_t>(first)));
                best_match = (std::min)(best_match, key(cost, found.ordinal, n, true));
                first = next_group;
                ++width;
            }
            const auto match = unpack(best_match, n, true);
            ensure(match.ordinal > i && match.ordinal - i <= row.length);
            lens[i] = static_cast<std::uint32_t>(match.ordinal - i);
            starts.put(i, add(match.price, price[i]));
        }

        auto best = add(price[n] - price[i], prior::control(n - i));
        constexpr std::array<std::size_t, 4U> breaks{0U, 128U, 16384U, 65537U};
        for (std::size_t k = 0U; k < 3U; ++k) {
            if (breaks[k] >= n - i)
                continue;
            const auto low = i + breaks[k];
            const auto high = (std::min)(n - 1U, i + breaks[k + 1U] - 1U);
            const auto found = starts.query(low, high);
            if (found == absent)
                continue;
            const auto start = unpack(found, n, false);
            ensure(start.ordinal >= low && start.ordinal <= high && start.price >= price[i]);
            const auto candidate = add(start.price - price[i], prior::control(breaks[k]));
            if (candidate < best) {
                best = candidate;
                next[i] = static_cast<std::uint32_t>(start.ordinal);
            }
        }
        endings.put(i, best);
    }
    // Count the exact final singleton query independently, as in the
    // frozen max-case work model.
    result.score = unpack(endings.query(0U, 0U), n, true).price;
    result.phrases.reserve(n / 4U);
    ensure(result.phrases.capacity() <= n / 4U);

    std::size_t position = 0U;
    std::uint32_t check_price = 0U;
    while (position < n && next[position] != n) {
        const auto j = static_cast<std::size_t>(next[position]);
        ensure(j >= position && j < n && lens[j] >= 4U && lens[j] <= rows[j].length && result.phrases.size() < n / 4U);
        const auto run = j - position;
        result.raw += run + prior::control(run) / 128U + 4U;
        check_price = add(check_price, add(price[j] - price[position],
                                           add(prior::control(run), prior::match_price(rows[j].distance, lens[j]))));
        result.phrases.push_back({static_cast<std::uint32_t>(j), rows[j].distance, lens[j]});
        position = j + lens[j];
    }
    result.raw += n - position + prior::control(n - position) / 128U;
    check_price = add(check_price, add(price[n] - price[position], prior::control(n - position)));
    ensure(check_price == result.score && result.raw <= n + 3U * (n / 4U) + 3U);
    return result;
}
}  // namespace detail

[[nodiscard]] inline Result minimum(View body, std::span<const sp::Match> rows, Admission ad) {
    const auto g = detail::geometry(body.size(), ad);
    const auto verified = detail::verify(body, rows, ad);
    const auto priced = prior::price(body);
    ensure(priced.prefix.size() == body.size() + 1U && priced.work.decisions == 8U * body.size());
    for (std::size_t i = 0U; i < body.size(); ++i)
        ensure(priced.prefix[i + 1U] >= priced.prefix[i] && priced.prefix[i + 1U] - priced.prefix[i] >= 8U &&
               priced.prefix[i + 1U] - priced.prefix[i] <= 1536U);
    return detail::solve(rows, priced.prefix, g, verified, priced.work);
}
}  // namespace flitz::research::adaptive_surrogate_plan_large_oracle
