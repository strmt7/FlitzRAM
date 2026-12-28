// Original encoder-only high-effort entropy-proxy alternate Plan.
// No decoder format, product/default policy, external model or device path.
#pragma once

#include "owned_phrase_primitives.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <new>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace flitz::research::owned_entropy_proxy {
namespace sp = flitz::research::owned_phrase;
using sp::View;
inline constexpr std::size_t maximum = sp::kMaxWindow;
inline constexpr std::size_t model_bytes = (65536U + 256U) * sizeof(std::uint32_t);
inline constexpr std::size_t fixed_allowance = 8192U;
inline constexpr std::uint32_t unavailable = sp::detail::unavailable;
static_assert(maximum == 65536U && model_bytes == 263168U && sizeof(sp::detail::Cell) == 8U &&
              sizeof(sp::Phrase) == 12U);
enum class Fault : std::uint8_t { budget, geometry, price, capacity, cancelled };
class Hold final : public std::runtime_error {
  public:
    explicit Hold(Fault why) : std::runtime_error("private entropy proxy Plan refusal"), why_(why) {}
    [[nodiscard]] Fault why() const noexcept {
        return why_;
    }

  private:
    Fault why_;
};
inline void need(bool ok, Fault why) {
    if (!ok)
        throw Hold(why);
}
inline void stop(const std::atomic_bool* cancel) {
    need(cancel == nullptr || !cancel->load(std::memory_order_relaxed), Fault::cancelled);
}
struct Admission {
    std::size_t named_bytes{};
    std::uint64_t max_verified_bytes{};
};
struct Work {
    std::uint32_t lookups{}, updates{}, max_count{}, max_total{}, prefix_total{};
    std::uint64_t verified{}, sets{}, children{}, queries{}, nodes{}, length_queries{}, start_queries{};
    bool operator==(const Work&) const = default;
};
struct Result {
    sp::Plan plan;
    std::uint32_t proxy_q4{};
    Work work{};
};

[[nodiscard]] inline constexpr std::size_t prepass_named(std::size_t n) noexcept {
    return model_bytes + 4U * (n + 1U) + fixed_allowance;
}
[[nodiscard]] inline constexpr std::size_t optimize_named(std::size_t n) noexcept {
    return 16U * sp::detail::cell_count(n + 1U) + 8U * n + 4U * (n + 1U) + fixed_allowance;
}
[[nodiscard]] inline constexpr std::size_t reconstruct_named(std::size_t n) noexcept {
    return 8U * n + 4U * (n + 1U) + 12U * (n / 4U) + fixed_allowance;
}
[[nodiscard]] inline constexpr std::size_t named(std::size_t n) noexcept {
    return (std::max)({prepass_named(n), optimize_named(n), reconstruct_named(n)});
}
inline constexpr std::size_t maximum_named = named(maximum);
static_assert(prepass_named(maximum) == 533508U && optimize_named(maximum) == 1913204U &&
              reconstruct_named(maximum) == 991236U && maximum_named == 1913204U);
// Logical named array envelope excludes caller source/Graph, allocator internals/RSS.
namespace detail {
template <class T> inline void exact(const std::vector<T>& v) {
    need(v.capacity() == v.size(), Fault::capacity);
}
inline std::uint32_t q4(std::uint32_t x) {
    need(x >= 1U && x <= 65791U, Fault::geometry);
    const auto k = static_cast<unsigned>(std::bit_width(x)) - 1U;
    const std::uint32_t base = std::uint32_t{1U} << k;
    return 16U * k + 16U * (x - base) / base;
}
inline std::uint32_t gamma(std::uint32_t x) {
    need(x <= 65534U, Fault::geometry);
    return 1U + 2U * (static_cast<unsigned>(std::bit_width(x + 1U)) - 1U);
}
inline std::uint32_t run_cost(std::size_t r) {
    return static_cast<std::uint32_t>(128U * sp::detail::run_width(r));
}
inline std::uint32_t match_cost(std::size_t d, std::size_t l) {
    need(d >= 1U && d <= 65535U && l >= 4U && l <= 65535U, Fault::geometry);
    return 16U * (1U + gamma(static_cast<std::uint32_t>(d - 1U)) + gamma(static_cast<std::uint32_t>(l - 4U)));
}
inline std::uint32_t price(std::uint64_t x) {
    need(x < unavailable, Fault::price);
    return static_cast<std::uint32_t>(x);
}
inline std::vector<std::uint32_t> prefix(View source, Work& w, const std::atomic_bool* cancel) {
    need(sp::detail::extent(source.size()), Fault::geometry);
    std::vector<std::uint32_t> out(source.size() + 1U);
    exact(out);
    // The sole model owner retires on return, before any DP tree is allocated.
    std::vector<std::uint32_t> pairs(65536U), totals(256U);
    exact(pairs);
    exact(totals);
    for (std::size_t p = 0U; p < source.size(); ++p) {
        stop(cancel);
        auto cost = 128U;
        if (p != 0U) {
            const auto a = std::to_integer<unsigned>(source[p - 1U]), b = std::to_integer<unsigned>(source[p]);
            auto& c = pairs[256U * a + b];
            auto& t = totals[a];
            need(c <= t && t <= p - 1U, Fault::price);
            cost = (std::max)(1U, q4(t + 256U) - q4(c + 1U));
            need(cost <= 256U, Fault::price);
            ++w.lookups;
            ++w.updates;
            ++c;
            ++t;
            w.max_count = (std::max)(w.max_count, c);
            w.max_total = (std::max)(w.max_total, t);
        }
        out[p + 1U] = price(static_cast<std::uint64_t>(out[p]) + cost);
    }
    w.prefix_total = out.back();
    need(w.lookups == source.size() - 1U && w.updates == w.lookups && w.prefix_total <= 16777216U, Fault::price);
    stop(cancel);
    return out;
}
// Exact first-party Minima implementation kept unchanged. These counters
// charge its deterministic logical covered cells/parent children; they are
// not measured machine instructions or elapsed timing.
class ChargedMinima final {
  public:
    ChargedMinima(std::size_t n, bool later, Work& work) : tree_(n, later), work_(work), extent_(n) {
        for (;;) {
            need(levels_ < sizes_.size(), Fault::geometry);
            sizes_[levels_++] = n;
            if (n == 1U) {
                break;
            }
            n = (n + 15U) / 16U;
        }
    }
    void set(std::size_t p, std::uint32_t v) {
        need(p < extent_ && v < unavailable, Fault::price);
        ++work_.sets;
        auto at = p;
        for (std::size_t level = 1U; level < levels_; ++level) {
            at /= 16U;
            work_.children += (std::min)(sizes_[level - 1U], 16U * (at + 1U)) - 16U * at;
        }
        tree_.set(p, v);
    }
    [[nodiscard]] sp::detail::Cell query(std::size_t lo, std::size_t hi) {
        need(lo < hi && hi <= extent_, Fault::geometry);
        ++work_.queries;
        std::size_t first = lo, count = 0U;
        while (first < hi) {
            std::size_t step = 1U, level = 0U;
            while (level + 1U < levels_ && step <= (hi - first) / 16U && first % (step * 16U) == 0U) {
                step *= 16U;
                ++level;
            }
            first += step;
            ++count;
        }
        need(count <= 181U, Fault::price);
        work_.nodes += count;
        return tree_.query(lo, hi);
    }

  private:
    sp::detail::Minima tree_;
    Work& work_;
    std::size_t extent_{}, levels_{};
    std::array<std::size_t, 6U> sizes_{};
};
struct Choices {
    std::vector<std::uint32_t> start, length;
    std::uint32_t score{};
};
static_assert(2U * sizeof(ChargedMinima) + sizeof(Choices) + sizeof(Result) + sizeof(std::vector<std::uint32_t>) <=
              fixed_allowance);
inline void validate_prefix(std::span<const std::uint32_t> c, std::size_t n) {
    need(c.size() == n + 1U && c.front() == 0U && c.back() <= 16777216U, Fault::geometry);
    for (std::size_t i = 0U; i < n; ++i)
        need(c[i + 1U] > c[i] && c[i + 1U] - c[i] <= 256U, Fault::geometry);
}
inline sp::detail::Cell best_match(std::size_t i, const sp::Match& row, ChargedMinima& suffix, Work& w,
                                   const std::atomic_bool* cancel) {
    sp::detail::Cell best{};
    for (unsigned k = 0U; k <= 15U; ++k) {
        stop(cancel);
        const auto lo = 4U + ((std::size_t{1U} << k) - 1U),
                   hi = (std::min)(static_cast<std::size_t>(row.length), 4U + ((std::size_t{1U} << (k + 1U)) - 2U));
        if (lo > hi)
            continue;
        const auto hit = suffix.query(i + lo, i + hi + 1U);
        ++w.length_queries;
        need(hit.price != unavailable, Fault::price);
        const sp::detail::Cell offer{price(static_cast<std::uint64_t>(hit.price) + match_cost(row.distance, lo)),
                                     hit.ordinal};
        best = sp::detail::minimum(best, offer, true);
    }
    need(best.price != unavailable && best.ordinal > i, Fault::price);
    return best;
}
// Internal helper: borrowed Graph already passed complete original proof.
// Explicit prefix injection is only for the separate directed recurrence KAT.
inline Choices optimize(std::span<const std::uint32_t> c, std::span<const sp::Match> rows, Work& w,
                        const std::atomic_bool* cancel) {
    const auto n = rows.size();
    need(sp::detail::extent(n), Fault::geometry);
    validate_prefix(c, n);
    ChargedMinima suffix(n + 1U, true, w), starts(n + 1U, false, w);
    Choices result{std::vector<std::uint32_t>(n, static_cast<std::uint32_t>(n)), std::vector<std::uint32_t>(n), 0U};
    exact(result.start);
    exact(result.length);
    suffix.set(n, run_cost(0U));
    constexpr std::array<std::size_t, 4U> breaks{0U, 128U, 16384U, 65537U};
    for (std::size_t i = n; i != 0U;) {
        --i;
        stop(cancel);
        const auto& m = rows[i];
        if (m.length != 0U) {
            const auto best = best_match(i, m, suffix, w, cancel);
            result.length[i] = best.ordinal - static_cast<std::uint32_t>(i);
            starts.set(i, price(static_cast<std::uint64_t>(c[i]) + best.price));
        }
        auto best = price(static_cast<std::uint64_t>(c[n] - c[i]) + run_cost(n - i));
        for (std::size_t k = 0U; k + 1U < breaks.size(); ++k) {
            stop(cancel);
            const auto lo = i + breaks[k], hi = (std::min)(n, i + breaks[k + 1U]);
            if (lo >= hi)
                continue;
            const auto hit = starts.query(lo, hi);
            ++w.start_queries;
            if (hit.price == unavailable)
                continue;
            need(hit.ordinal >= lo && hit.ordinal < hi && hit.price >= c[i], Fault::price);
            const auto value = price(static_cast<std::uint64_t>(hit.price - c[i]) + run_cost(breaks[k]));
            if (value < best) {
                best = value;
                result.start[i] = hit.ordinal;
            }
        }
        suffix.set(i, best);
    }
    result.score = suffix.query(0U, 1U).price;
    need(w.length_queries <= 16U * n && w.start_queries <= 3U * n && w.sets <= 2U * n + 1U &&
             w.queries == w.length_queries + w.start_queries + 1U && w.nodes <= 181U * w.queries &&
             w.children <= 80U * w.sets,
         Fault::price);
    stop(cancel);
    return result;
}
inline sp::Plan reconstruct(std::span<const std::uint32_t> c, std::span<const sp::Match> rows, const Choices& choices,
                            std::size_t admitted_named, std::uint64_t verified, const std::atomic_bool* cancel) {
    const auto n = rows.size();
    need(choices.start.size() == n && choices.length.size() == n, Fault::geometry);
    sp::Plan out{{}, 0U, admitted_named, verified};
    out.phrases.reserve(n / 4U);
    need(out.phrases.capacity() <= n / 4U, Fault::capacity);
    std::size_t p = 0U, raw = 0U;
    std::uint64_t estimated = 0U;
    while (p < n && choices.start[p] != n) {
        stop(cancel);
        const auto j = static_cast<std::size_t>(choices.start[p]);
        need(j >= p && j < n, Fault::price);
        const auto l = static_cast<std::size_t>(choices.length[j]);
        need(rows[j].distance >= 1U && l >= 4U && l <= rows[j].length && l <= n - j, Fault::price);
        estimated += c[j] - c[p] + run_cost(j - p) + match_cost(rows[j].distance, l);
        raw += j - p + sp::detail::run_width(j - p) + 4U;
        need(out.phrases.size() < out.phrases.capacity(), Fault::capacity);
        out.phrases.push_back({static_cast<std::uint32_t>(j), rows[j].distance, static_cast<std::uint32_t>(l)});
        p = j + l;
    }
    estimated += c[n] - c[p] + run_cost(n - p);
    raw += n - p + sp::detail::run_width(n - p);
    need(estimated == choices.score && out.phrases.size() <= n / 4U && raw <= n + 3U * out.phrases.size() + 3U,
         Fault::price);
    out.raw_lane_price = raw;
    stop(cancel);
    return out;
}
}  // namespace detail
[[nodiscard]] inline Result plan(View source, std::span<const sp::Match> rows, Admission admitted,
                                 const std::atomic_bool* cancel = nullptr) {
    const auto n = source.size();
    sp::require(sp::detail::extent(n) && rows.size() == n, sp::Fault::graph_extent);
    const auto charge = named(n);
    need(charge <= maximum_named && admitted.named_bytes >= charge, Fault::budget);
    stop(cancel);
    // Existing exact shape -> logical cap -> byte equality order; no fallback.
    const auto verified = sp::detail::verify(source, rows, admitted.max_verified_bytes);
    stop(cancel);
    try {
        Work work{};
        work.verified = verified;
        const auto c = detail::prefix(source, work, cancel);
        const auto choices = detail::optimize(c, rows, work, cancel);  // trees retired before result reserve
        auto selected = detail::reconstruct(c, rows, choices, charge, verified, cancel);
        stop(cancel);
        return {std::move(selected), choices.score, work};
    } catch (const std::bad_alloc&) {
        throw Hold(Fault::budget);
    }
}
}  // namespace flitz::research::owned_entropy_proxy
