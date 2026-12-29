// Original separate descending single-write radix16 minima experiment.
// Preserve the exact old proxy objective, Graph verifier, Work model, ties,
// Plan, lane wire and default; counters count executed joins/cover cells only.
#pragma once
#include "owned_entropy_proxy_plan.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::owned_entropy_proxy_monotone {
namespace ep = flitz::research::owned_entropy_proxy;
namespace sp = flitz::research::owned_phrase;
using ep::View;
using ep::Admission;
using ep::Fault;
using ep::Hold;
using ep::Work;
using ep::need;
using ep::stop;
inline constexpr auto unavailable = ep::unavailable;
struct Actual {
    std::uint64_t parent_joins{}, cover_visits{};
    bool operator==(const Actual&) const = default;
};
struct Result {
    sp::Plan plan;
    std::uint32_t proxy_q4{};
    Work work{};
    Actual actual{};
};
namespace detail {
class MonotoneMinima final {
  public:
    MonotoneMinima(std::size_t n, bool later, Work& work, Actual& actual) :
        work_(work), actual_(actual), extent_(n), last_(n), later_(later) {
        need(n > 0U && n <= ep::maximum + 1U, Fault::geometry);
        for (;;) {
            need(levels_ < table_.size(), Fault::geometry);
            table_[levels_] = std::vector<sp::detail::Cell>(n);
            ep::detail::exact(table_[levels_]);
            ++levels_;
            if (n == 1U)
                break;
            n = (n + 15U) / 16U;
        }
    }
    MonotoneMinima(const MonotoneMinima&) = delete;
    MonotoneMinima& operator=(const MonotoneMinima&) = delete;
    MonotoneMinima(MonotoneMinima&&) = delete;
    MonotoneMinima& operator=(MonotoneMinima&&) = delete;
    void set(std::size_t p, std::uint32_t v) {
        // This experiment is *not* an arbitrary update tree. Each leaf
        // changes exactly once, unavailable -> finite, in descending order.
        // The entire update path then joins the new same leaf with its old
        // subtree minimum. Unavailable default ordinal remains zero.
        need(p < extent_ && p < last_ && v < unavailable &&
             table_[0U][p].price == unavailable, Fault::price);
        constexpr auto cap = (std::numeric_limits<std::uint64_t>::max)();
        need(work_.sets < cap && work_.children <= cap - 80U &&
             actual_.parent_joins <= cap - 5U, Fault::price);
        ++work_.sets;
        last_ = p;
        const sp::detail::Cell leaf{v, static_cast<std::uint32_t>(p)};
        table_[0U][p] = leaf;
        auto at = p;
        for (std::size_t level = 1U; level < levels_; ++level) {
            at /= 16U;
            // Keep the original modeled logical Work even though the old
            // parent child scan is replaced by one exact minimum join.
            work_.children += (std::min)(table_[level - 1U].size(), 16U * (at + 1U)) - 16U * at;
            table_[level][at] = sp::detail::minimum(table_[level][at], leaf, later_);
            ++actual_.parent_joins;
        }
    }
    [[nodiscard]] sp::detail::Cell query(std::size_t lo, std::size_t hi) {
        need(lo < hi && hi <= extent_, Fault::geometry);
        std::size_t first = lo, count = 0U;
        sp::detail::Cell result{};
        while (first < hi) {
            std::size_t step = 1U, level = 0U;
            while (level + 1U < levels_ && step <= (hi - first) / 16U && first % (step * 16U) == 0U) {
                step *= 16U;
                ++level;
            }
            result = sp::detail::minimum(result, table_[level][first / step], later_);
            first += step;
            ++count;
        }
        constexpr auto cap = (std::numeric_limits<std::uint64_t>::max)();
        need(count <= 181U && work_.queries < cap &&
             work_.nodes <= cap - count && actual_.cover_visits <= cap - count, Fault::price);
        ++work_.queries;
        work_.nodes += count;
        actual_.cover_visits += count;
        return result;
    }

  private:
    std::array<std::vector<sp::detail::Cell>, 6U> table_{};
    Work& work_;
    Actual& actual_;
    std::size_t extent_{}, levels_{}, last_{};
    bool later_{};
};
static_assert(2U * sizeof(MonotoneMinima) + sizeof(ep::detail::Choices) + sizeof(Result) +
    sizeof(Actual) + sizeof(std::vector<std::uint32_t>) <= ep::fixed_allowance);
inline sp::detail::Cell best_match(std::size_t i, const sp::Match& row, MonotoneMinima& suffix, Work& w,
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
        const sp::detail::Cell offer{ep::detail::price(static_cast<std::uint64_t>(hit.price) + ep::detail::match_cost(row.distance, lo)),
                                     hit.ordinal};
        best = sp::detail::minimum(best, offer, true);
    }
    need(best.price != unavailable && best.ordinal > i, Fault::price);
    return best;
}
// Internal helper: borrowed Graph already passed complete original proof.
// Explicit prefix injection is only for the separate directed recurrence KAT.
inline ep::detail::Choices optimize(std::span<const std::uint32_t> c, std::span<const sp::Match> rows, Work& w, Actual& actual,
                        const std::atomic_bool* cancel) {
    const auto n = rows.size();
    need(sp::detail::extent(n), Fault::geometry);
    ep::detail::validate_prefix(c, n);
    MonotoneMinima suffix(n + 1U, true, w, actual), starts(n + 1U, false, w, actual);
    ep::detail::Choices result{std::vector<std::uint32_t>(n, static_cast<std::uint32_t>(n)), std::vector<std::uint32_t>(n), 0U};
    ep::detail::exact(result.start);
    ep::detail::exact(result.length);
    suffix.set(n, ep::detail::run_cost(0U));
    constexpr std::array<std::size_t, 4U> breaks{0U, 128U, 16384U, 65537U};
    for (std::size_t i = n; i != 0U;) {
        --i;
        stop(cancel);
        const auto& m = rows[i];
        if (m.length != 0U) {
            const auto best = best_match(i, m, suffix, w, cancel);
            result.length[i] = best.ordinal - static_cast<std::uint32_t>(i);
            starts.set(i, ep::detail::price(static_cast<std::uint64_t>(c[i]) + best.price));
        }
        auto best = ep::detail::price(static_cast<std::uint64_t>(c[n] - c[i]) + ep::detail::run_cost(n - i));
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
            const auto value = ep::detail::price(static_cast<std::uint64_t>(hit.price - c[i]) + ep::detail::run_cost(breaks[k]));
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
             w.children <= 80U * w.sets && actual.parent_joins <= 5U * w.sets && actual.cover_visits == w.nodes,
         Fault::price);
    stop(cancel);
    return result;
}
}  // namespace detail
[[nodiscard]] inline Result plan(View source, std::span<const sp::Match> rows, Admission admitted,
                                const std::atomic_bool* cancel = nullptr) {
    const auto n = source.size();
    sp::require(sp::detail::extent(n) && rows.size() == n, sp::Fault::graph_extent);
    const auto charge = ep::named(n);
    need(charge <= ep::maximum_named && admitted.named_bytes >= charge, Fault::budget);
    stop(cancel);
    const auto verified = sp::detail::verify(source, rows, admitted.max_verified_bytes);
    stop(cancel);
    try {
        Work work{};
        Actual actual{};
        work.verified = verified;
        const auto prefix = ep::detail::prefix(source, work, cancel);
        const auto choices = detail::optimize(prefix, rows, work, actual, cancel);
        auto selected = ep::detail::reconstruct(prefix, rows, choices, charge, verified, cancel);
        stop(cancel);
        return {std::move(selected), choices.score, work, actual};
    } catch (const std::bad_alloc&) {
        throw Hold(Fault::budget);
    }
}
}  // namespace flitz::research::owned_entropy_proxy_monotone
