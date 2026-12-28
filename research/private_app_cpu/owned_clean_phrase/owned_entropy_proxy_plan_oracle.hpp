// Independent deterministic entropy-proxy test oracle; no product dispatch.
#pragma once
#include "owned_entropy_proxy_plan.hpp"
#include <limits>
#include <tuple>

namespace flitz::research::owned_entropy_proxy::oracle {
struct Model {
    std::vector<std::uint32_t> prefix;
    std::uint32_t lookups{}, updates{}, max_count{}, max_total{};
};
struct Trial {
    std::vector<sp::Phrase> phrases;
    std::uint32_t score{};
    std::size_t raw{};
    std::uint64_t terminal_ties{}, match_ties{};
};
inline unsigned log_floor(std::uint32_t x) {
    need(x != 0U, Fault::geometry);
    unsigned k = 0U;
    while (x >= 2U) {
        x /= 2U;
        ++k;
    }
    return k;
}
inline std::uint32_t q4(std::uint32_t x) {
    need(x >= 1U && x <= 65791U, Fault::geometry);
    std::uint32_t p = 1U, k = 0U;
    while (p <= x / 2U) {
        p *= 2U;
        ++k;
    }
    return k * 16U + (x - p) * 16U / p;
}
inline std::uint32_t gamma(std::size_t x) {
    need(x <= 65534U, Fault::geometry);
    std::uint32_t bits = 1U;
    for (auto y = x + 1U; y >= 2U; y /= 2U) {
        bits += 2U;
    }
    return bits;
}
inline std::uint32_t run(std::size_t r) {
    need(r <= 65536U, Fault::geometry);
    return r < 128U ? 128U : r < 16384U ? 256U : 384U;
}
inline std::uint32_t match(std::size_t d, std::size_t n) {
    need(d >= 1U && d <= 65535U && n >= 4U && n <= 65535U, Fault::geometry);
    return 16U * (1U + gamma(d - 1U) + gamma(n - 4U));
}
inline Model model(View input) {
    need(!input.empty() && input.size() <= 65536U, Fault::geometry);
    Model m{std::vector<std::uint32_t>(input.size() + 1U)};
    // Independent transposed count table; no shared estimator/predictor code.
    std::vector<std::uint32_t> pairs(256U * 256U), total(256U);
    need(pairs.capacity() == pairs.size() && total.capacity() == total.size() && m.prefix.capacity() == m.prefix.size(),
         Fault::capacity);
    for (std::size_t i = 0U; i < input.size(); ++i) {
        auto q = 128U;
        if (i > 0U) {
            const auto before = std::to_integer<std::size_t>(input[i - 1U]),
                       now = std::to_integer<std::size_t>(input[i]);
            const auto index = now * 256U + before;
            const auto n = pairs[index], t = total[before];
            need(n <= t && t < i, Fault::price);
            q = (std::max)(std::uint32_t{1U}, q4(t + 256U) - q4(n + 1U));
            need(q <= 256U, Fault::price);
            pairs[index] = n + 1U;
            total[before] = t + 1U;
            ++m.lookups;
            ++m.updates;
            m.max_count = (std::max)(m.max_count, n + 1U);
            m.max_total = (std::max)(m.max_total, t + 1U);
        }
        m.prefix[i + 1U] = m.prefix[i] + q;
    }
    return m;
}
inline std::uint64_t verify(View b, std::span<const sp::Match> g, std::uint64_t cap) {
    sp::require(!b.empty() && b.size() <= 65536U && g.size() == b.size(), sp::Fault::graph_extent);
    sp::require(cap <= 2147450880ULL, sp::Fault::graph_budget);
    std::uint64_t sum = 0U;
    for (std::size_t i = 0U; i < g.size(); ++i) {
        const auto d = g[i].distance, l = g[i].length;
        if (l == 0U)
            sp::require(d == 0U, sp::Fault::graph_unmatched);
        else {
            sp::require(d >= 1U && d <= i && l >= 4U && l <= b.size() - i, sp::Fault::graph_shape);
            sum += l;
        }
    }
    sp::require(sum <= cap, sp::Fault::graph_budget);
    for (std::size_t i = 0U; i < g.size(); ++i)
        for (std::size_t k = 0U; k < g[i].length; ++k)
            sp::require(b[i + k] == b[i - g[i].distance + k], sp::Fault::graph_source);
    return sum;
}
inline constexpr std::uint64_t empty_key = (std::numeric_limits<std::uint64_t>::max)();
struct Hit {
    std::uint32_t cost{unavailable}, at{};
};
class Binary final {
  public:
    Binary(std::size_t n, bool later) : later_(later), n_(n) {
        need(n >= 1U && n <= 65537U, Fault::geometry);
        while (base_ < n) {
            base_ *= 2U;
        }
        tree_.resize(2U * base_, empty_key);
        need(tree_.capacity() == tree_.size(), Fault::capacity);
    }
    void write(std::size_t i, std::uint32_t cost) {
        need(i < n_ && cost < unavailable, Fault::price);
        auto x = base_ + i;
        const auto v = static_cast<std::uint32_t>(i);
        tree_[x] = (static_cast<std::uint64_t>(cost) << 32U) | (later_ ? unavailable - v : v);
        while (x > 1U) {
            x /= 2U;
            tree_[x] = (std::min)(tree_[2U * x], tree_[2U * x + 1U]);
        }
    }
    [[nodiscard]] Hit read(std::size_t lo, std::size_t hi) const {
        need(lo < hi && hi <= n_, Fault::geometry);
        auto a = base_ + lo, b = base_ + hi;
        auto best = empty_key;
        while (a < b) {
            if (a % 2U) {
                best = (std::min)(best, tree_[a++]);
            }
            if (b % 2U) {
                best = (std::min)(best, tree_[--b]);
            }
            a /= 2U;
            b /= 2U;
        }
        if (best == empty_key)
            return {};
        const auto i = static_cast<std::uint32_t>(best & 0xffffffffULL);
        return {static_cast<std::uint32_t>(best >> 32U), later_ ? unavailable - i : i};
    }

  private:
    bool later_{};
    std::size_t n_{}, base_{1U};
    std::vector<std::uint64_t> tree_;
};
inline std::uint32_t checked(std::uint64_t v) {
    need(v < unavailable, Fault::price);
    return static_cast<std::uint32_t>(v);
}
inline void valid_prefix(std::span<const std::uint32_t> c, std::size_t n) {
    need(n >= 1U && n <= 65536U && c.size() == n + 1U && c.front() == 0U && c.back() <= 16777216U, Fault::geometry);
    for (std::size_t i = 0U; i < n; ++i)
        need(c[i + 1U] > c[i] && c[i + 1U] - c[i] <= 256U, Fault::geometry);
}
inline Trial gather(std::span<const std::uint32_t> c, std::span<const sp::Match> g,
                    std::span<const std::uint32_t> starts, std::span<const std::uint32_t> lengths,
                    std::uint32_t score) {
    const auto n = g.size();
    need(starts.size() == n && lengths.size() == n, Fault::geometry);
    Trial out{};
    out.score = score;
    out.phrases.reserve(n / 4U);
    need(out.phrases.capacity() <= n / 4U, Fault::capacity);
    std::size_t i = 0U;
    std::uint64_t check_score = 0U;
    auto width = [](std::size_t r) { return r < 128U ? 1U : r < 16384U ? 2U : 3U; };
    while (i < n && starts[i] != n) {
        const auto j = static_cast<std::size_t>(starts[i]);
        need(j >= i && j < n, Fault::price);
        const auto l = static_cast<std::size_t>(lengths[j]), d = static_cast<std::size_t>(g[j].distance);
        need(l >= 4U && l <= g[j].length && l <= n - j && d >= 1U && d <= j &&
                 out.phrases.size() < out.phrases.capacity(),
             Fault::price);
        out.phrases.push_back(
            {static_cast<std::uint32_t>(j), static_cast<std::uint32_t>(d), static_cast<std::uint32_t>(l)});
        check_score += c[j] - c[i] + run(j - i) + match(d, l);
        out.raw += j - i + width(j - i) + 4U;
        i = j + l;
    }
    check_score += c[n] - c[i] + run(n - i);
    out.raw += n - i + width(n - i);
    need(check_score == score, Fault::price);
    return out;
}
// Separate packed binary minimum tree, not the primary 16-way tree.
// Its test-only own-array peak is 4,988,932 B (2 trees, prefix, choices, fixed);
// no production/RSS cap claim. Tree owners retired before result reserve.
inline Trial optimize(std::span<const std::uint32_t> c, std::span<const sp::Match> g) {
    const auto n = g.size();
    valid_prefix(c, n);
    std::vector<std::uint32_t> starts(n, static_cast<std::uint32_t>(n)), lengths(n);
    need(starts.capacity() == n && lengths.capacity() == n, Fault::capacity);
    std::uint32_t score = 0U;
    {
        Binary end(n + 1U, true), begin(n + 1U, false);
        end.write(n, 128U);
        for (std::size_t p = n; p != 0U;) {
            --p;
            const auto d = g[p].distance, max = g[p].length;
            if (max != 0U) {
                Hit best{};
                std::size_t first = 4U;
                while (first <= max) {
                    const auto k = log_floor(static_cast<std::uint32_t>(first - 3U));
                    const auto next =
                        (std::min)(static_cast<std::size_t>(max) + 1U, 3U + (std::size_t{1U} << (k + 1U)));
                    const auto q = end.read(p + first, p + next);
                    need(q.cost != unavailable, Fault::price);
                    const auto offer = checked(static_cast<std::uint64_t>(q.cost) + match(d, first));
                    if (offer < best.cost || (offer == best.cost && q.at > best.at))
                        best = {offer, q.at};
                    first = next;
                }
                need(best.cost != unavailable && best.at > p, Fault::price);
                lengths[p] = best.at - static_cast<std::uint32_t>(p);
                begin.write(p, checked(static_cast<std::uint64_t>(c[p]) + best.cost));
            }
            auto cheapest = checked(static_cast<std::uint64_t>(c[n] - c[p]) + run(n - p));
            constexpr std::array<std::pair<std::size_t, std::size_t>, 3U> ranges{
                {{0U, 127U}, {128U, 16383U}, {16384U, 65536U}}};
            for (const auto& [lo0, hi0] : ranges) {
                const auto lo = p + lo0, hi = (std::min)(n, p + hi0 + 1U);
                if (lo >= hi)
                    continue;
                const auto q = begin.read(lo, hi);
                if (q.cost == unavailable)
                    continue;
                need(q.cost >= c[p] && q.at >= lo && q.at < hi, Fault::price);
                const auto v = checked(static_cast<std::uint64_t>(q.cost - c[p]) + run(lo0));
                if (v < cheapest) {
                    cheapest = v;
                    starts[p] = q.at;
                }
            }
            end.write(p, cheapest);
        }
        score = end.read(0U, 1U).cost;
    }
    return gather(c, g, starts, lengths, score);
}
// Direct exhaustive start/length recurrence for only bounded small graphs.
// Enumerates j ascending, then lengths descending: terminal/earliest/longest tie.
inline Trial brute(std::span<const std::uint32_t> c, std::span<const sp::Match> g) {
    const auto n = g.size();
    need(n <= 256U, Fault::geometry);
    valid_prefix(c, n);
    std::vector<std::uint32_t> F(n + 1U), starts(n, static_cast<std::uint32_t>(n)), lengths(n);
    F[n] = 128U;
    std::uint64_t terminal_ties = 0U, match_ties = 0U;
    for (std::size_t p = n; p != 0U;) {
        --p;
        auto best = checked(static_cast<std::uint64_t>(c[n] - c[p]) + run(n - p));
        bool terminal = true;
        for (std::size_t j = p; j < n; ++j)
            for (std::size_t l = g[j].length; l >= 4U; --l) {
                const auto v =
                    checked(static_cast<std::uint64_t>(c[j] - c[p]) + run(j - p) + match(g[j].distance, l) + F[j + l]);
                if (v == best) {
                    if (terminal)
                        ++terminal_ties;
                    else
                        ++match_ties;
                }
                if (v < best) {
                    best = v;
                    starts[p] = static_cast<std::uint32_t>(j);
                    lengths[p] = static_cast<std::uint32_t>(l);
                    terminal = false;
                }
            }
        F[p] = best;
    }
    // Here chosen length is per boundary, independent of start-tree representation.
    Trial out{};
    out.score = F[0U];
    out.terminal_ties = terminal_ties;
    out.match_ties = match_ties;
    out.phrases.reserve(n / 4U);
    std::size_t p = 0U;
    while (p < n && starts[p] != n) {
        const auto j = static_cast<std::size_t>(starts[p]), l = static_cast<std::size_t>(lengths[p]);
        need(j >= p && j < n && l >= 4U && l <= g[j].length, Fault::price);
        out.phrases.push_back({static_cast<std::uint32_t>(j), g[j].distance, static_cast<std::uint32_t>(l)});
        out.raw += j - p + (run(j - p) / 128U) + 4U;
        p = j + l;
    }
    out.raw += n - p + run(n - p) / 128U;
    return out;
}
inline std::uint32_t reprice(std::span<const std::uint32_t> c, std::span<const sp::Phrase> p) {
    std::uint64_t score = 0U;
    std::size_t at = 0U, n = c.size() - 1U;
    for (const auto& f : p) {
        need(f.start >= at && f.start < n && f.length <= n - f.start && f.length >= 4U, Fault::price);
        score += c[f.start] - c[at] + run(f.start - at) + match(f.distance, f.length);
        at = static_cast<std::size_t>(f.start) + f.length;
    }
    return checked(score + c[n] - c[at] + run(n - at));
}
}  // namespace flitz::research::owned_entropy_proxy::oracle
