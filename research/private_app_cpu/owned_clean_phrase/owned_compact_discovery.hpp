// Original separate compact exact discovery development profile.
// No changed default, logical effort, candidate order, Plan or wire format.
#pragma once
#include "owned_phrase_primitives.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::owned_phrase::compact_discovery {
using Position = std::uint16_t;
using Count = std::uint32_t;
using Positions = std::vector<Position>;
using Counts = std::vector<Count>;
inline constexpr std::size_t threshold = 2048U, fixed_allowance = 4096U;
inline constexpr std::size_t maximum_peak = 1183744U;
struct Work {
    std::size_t named_peak{};
    std::uint64_t passes{}, scatter{}, rank_pairs{}, count_work{}, lcp_compared{}, lcp_equal{}, lcp_unequal{},
        tree_build_reads{}, queries{}, query_reads{}, query_iterations{}, max_query_reads{}, prefilter{};
};
struct Discovery {
    Graph graph;
    Work physical;
};
[[nodiscard]] inline constexpr std::size_t compact_named(std::size_t n) noexcept {
    if (n < threshold || n > kMaxWindow)
        return 0U;
    const auto sorting = 8U * n + 4U * (n + 1U) + fixed_allowance;
    const auto adjacent = 6U * n + fixed_allowance;
    const auto tree_build = 8U * n + fixed_allowance;
    const auto retained_and_graph = 18U * n + fixed_allowance;
    return (std::max)({sorting, adjacent, tree_build, retained_and_graph});
}
static_assert(sizeof(Position) == 2U && sizeof(Count) == 4U && compact_named(kMaxWindow) == maximum_peak);
namespace internals {
template <class T> [[nodiscard]] inline std::vector<T> array_of(std::size_t n) {
    std::vector<T> result(n);
    detail::exact_vector(result);
    return result;
}
struct Order {
    Positions suffix, rank;
};
struct Adjacent {
    Positions rank, lcp;
};
template <class Key>
void stable_pass(std::span<const Position> input, std::span<Position> output, std::span<Count> count, std::size_t slots,
                 Key key, Work& work) {
    const auto n = input.size();
    require(output.size() == n && slots < count.size(), Fault::graph_work);
    auto active = count.first(slots + 1U);
    std::ranges::fill(active, 0U);
    work.count_work += active.size();
    for (const auto i : input) {
        require(i < n, Fault::graph_work);
        const auto k = key(i);
        require(k <= slots && active[k] < n, Fault::graph_work);
        ++active[k];
        ++work.count_work;
    }
    Count sum = 0U;
    for (auto& c : active) {
        const auto prior = c;
        c = sum;
        require(prior <= n - sum, Fault::graph_work);
        sum += prior;
        ++work.count_work;
    }
    require(sum == n, Fault::graph_work);
    for (const auto i : input) {
        const auto k = key(i);
        require(k <= slots && active[k] < n, Fault::graph_work);
        output[active[k]++] = i;
        ++work.scatter;
    }
}
[[nodiscard]] inline Order order(View source, Work& work) {
    const auto n = source.size();
    require(detail::extent(n) && n >= threshold, Fault::graph_extent);
    Order result{array_of<Position>(n), array_of<Position>(n)};
    for (std::size_t i = 0U; i < n; ++i) {
        result.suffix[i] = static_cast<Position>(i);
        result.rank[i] = static_cast<Position>(detail::octet(source[i]));
    }
    auto scratch = array_of<Position>(n), next = array_of<Position>(n);
    auto count = array_of<Count>(n + 1U);
    std::size_t slots = 256U;
    for (std::size_t width = 1U; width < n; width *= 2U) {
        const auto second = [&](Position pos) {
            const auto i = static_cast<std::size_t>(pos);
            return width < n - i ? static_cast<Count>(result.rank[i + width]) + 1U : 0U;
        };
        stable_pass(result.suffix, scratch, count, slots, second, work);
        stable_pass(
            scratch, result.suffix, count, slots, [&](Position i) { return static_cast<Count>(result.rank[i]) + 1U; },
            work);
        Count classes = 1U;
        next[result.suffix[0]] = 0U;
        for (std::size_t j = 1U; j < n; ++j) {
            const auto a = result.suffix[j - 1U], b = result.suffix[j];
            if (result.rank[a] != result.rank[b] || second(a) != second(b))
                ++classes;
            require(classes <= n, Fault::graph_work);
            next[b] = static_cast<Position>(classes - 1U);
            ++work.rank_pairs;
        }
        result.rank.swap(next);
        slots = classes;
        ++work.passes;
        if (slots == n)
            break;
    }
    require(slots == n && work.passes <= 16U && work.scatter <= 32U * n && work.rank_pairs <= 16U * (n - 1U) &&
                work.count_work <= 16U * (2U * n + 4U * count.size()),
            Fault::graph_work);
    for (std::size_t i = 0U; i < n; ++i)
        require(result.suffix[i] < n && result.rank[result.suffix[i]] == i, Fault::graph_work);
    return result;
}
[[nodiscard]] inline Adjacent adjacent(View source, Work& work) {
    auto sorted = order(source, work);
    const auto n = source.size();
    auto lcp = array_of<Position>(n);
    std::size_t k = 0U, resets = 0U;
    for (std::size_t i = 0U; i < n; ++i) {
        const auto r = static_cast<std::size_t>(sorted.rank[i]);
        if (r == 0U) {
            k = 0U;
            ++resets;
            continue;
        }
        const auto j = static_cast<std::size_t>(sorted.suffix[r - 1U]);
        require(j < n && k <= n - i && k <= n - j, Fault::graph_work);
        while (k < n - i && k < n - j) {
            ++work.lcp_compared;
            if (source[i + k] != source[j + k]) {
                ++work.lcp_unequal;
                break;
            }
            ++k;
            ++work.lcp_equal;
        }
        require(k <= kMaxMatch, Fault::graph_work);
        lcp[r] = static_cast<Position>(k);
        if (k != 0U)
            --k;
    }
    require(resets == 1U && work.lcp_compared == work.lcp_equal + work.lcp_unequal && work.lcp_equal <= 3U * n &&
                work.lcp_unequal < n && work.lcp_compared <= 4U * n,
            Fault::graph_work);
    return {std::move(sorted.rank), std::move(lcp)};
}
class Tree final {
  public:
    explicit Tree(std::span<const Position> leaves, Work& work) {
        const auto n = leaves.size();
        require(detail::extent(n), Fault::graph_extent);
        extent_ = n;
        tree_ = array_of<Position>(2U * n);
        std::ranges::copy(leaves, tree_.begin() + static_cast<std::ptrdiff_t>(n));
        for (std::size_t i = n - 1U; i != 0U; --i) {
            tree_[i] = (std::min)(tree_[2U * i], tree_[2U * i + 1U]);
            work.tree_build_reads += 2U;
        }
        require(work.tree_build_reads == 2U * (n - 1U), Fault::graph_work);
    }
    Tree(const Tree&) = delete;
    Tree& operator=(const Tree&) = delete;
    Tree(Tree&&) noexcept = default;
    Tree& operator=(Tree&&) noexcept = default;
    [[nodiscard]] Position range(std::size_t low, std::size_t high, Work& work) const {
        require(low < high && high <= extent_, Fault::graph_shape);
        std::size_t l = extent_ + low, r = extent_ + high;
        Position minimum = static_cast<Position>(kMaxMatch);
        std::uint64_t reads = 0U, iterations = 0U;
        while (l < r) {
            if (l % 2U != 0U) {
                require(l < tree_.size(), Fault::graph_work);
                minimum = (std::min)(minimum, tree_[l++]);
                ++reads;
            }
            if (r % 2U != 0U) {
                --r;
                require(r < tree_.size(), Fault::graph_work);
                minimum = (std::min)(minimum, tree_[r]);
                ++reads;
            }
            l /= 2U;
            r /= 2U;
            ++iterations;
        }
        require(reads <= 34U && iterations <= 17U, Fault::graph_work);
        ++work.queries;
        work.query_reads += reads;
        work.query_iterations += iterations;
        work.max_query_reads = (std::max)(work.max_query_reads, reads);
        return minimum;
    }

  private:
    Positions tree_;
    std::size_t extent_{};
};
struct Index {
    Positions rank;
    Tree tree;
    [[nodiscard]] std::size_t lcp(std::size_t i, std::size_t j, Work& work) const {
        require(i < rank.size() && j < rank.size() && i != j, Fault::graph_work);
        const auto a = static_cast<std::size_t>(rank[i]), b = static_cast<std::size_t>(rank[j]);
        require(a != b && a < rank.size() && b < rank.size(), Fault::graph_work);
        return tree.range((std::min)(a, b) + 1U, (std::max)(a, b) + 1U, work);
    }
};
static_assert(sizeof(Order) + sizeof(Adjacent) + sizeof(Index) + sizeof(Graph) + 3U * sizeof(Positions) +
                  sizeof(Counts) + sizeof(Work) + 512U <=
              fixed_allowance);
[[nodiscard]] inline Index index(View source, Work& work) {
    auto base = adjacent(source, work);
    Tree tree(base.lcp, work);
    // Retire adjacent LCP and all prior sorting arrays before chain/graph.
    return {std::move(base.rank), std::move(tree)};
}
struct Extension {
    std::size_t length{};
    Count charge{};
};
[[nodiscard]] inline Extension extension(std::size_t limit, Count available, std::size_t common) {
    require(limit >= kMinMatch && limit <= kMaxMatch && available <= ordinary_effort.max_byte_comparisons &&
                common >= kMinMatch && common <= kMaxMatch,
            Fault::graph_work);
    const auto budget = static_cast<std::size_t>(available);
    const auto groups = (std::min)((limit - kMinMatch) / 4U, budget / 4U);
    const auto span = 4U * groups, x = common - kMinMatch;
    if (x < span)
        return {common, static_cast<Count>(4U * (x / 4U + 1U))};
    const auto matched = kMinMatch + span;
    const auto tail = (std::min)(limit - matched, budget - span);
    require(tail <= 3U, Fault::graph_work);
    if (x - span < tail)
        return {common, static_cast<Count>(span + (x - span) + 1U)};
    return {matched + tail, static_cast<Count>(span + tail)};
}
[[nodiscard]] inline Match row(View source, std::span<const Count> chain, const Index& lookup, std::size_t at,
                               Work& work) {
    const auto limit = (std::min)(kMaxMatch, source.size() - at);
    std::size_t best = 0U, distance = 0U;
    Count examined = 0U, charged = 0U;
    auto current = chain[at];
    while (limit >= kMinMatch && current != detail::unavailable && best < limit &&
           examined < ordinary_effort.max_candidates && charged < ordinary_effort.max_byte_comparisons) {
        require(current < at, Fault::graph_shape);
        const auto from = static_cast<std::size_t>(current);
        ++examined;
        bool try_match = true;
        if (best >= kMinMatch) {
            // Preserve the exact isolated best-offset comparison. LCP>=best
            // would be a different predicate on an earlier-mismatch candidate.
            ++charged;
            ++work.prefilter;
            try_match = source[at + best] == source[from + best];
        }
        if (try_match) {
            const auto ext =
                extension(limit, ordinary_effort.max_byte_comparisons - charged, lookup.lcp(at, from, work));
            require(ext.charge <= ordinary_effort.max_byte_comparisons - charged && ext.length <= limit,
                    Fault::graph_work);
            charged += ext.charge;
            if (ext.length > best) {
                best = ext.length;
                distance = at - from;
            }
        }
        const auto next = chain[from];
        require(next == detail::unavailable || next < current, Fault::graph_shape);
        current = next;
    }
    require(examined <= ordinary_effort.max_candidates && charged <= ordinary_effort.max_byte_comparisons,
            Fault::graph_work);
    return {static_cast<Position>(distance), static_cast<Position>(best), static_cast<Position>(examined),
            static_cast<Position>(charged)};
}
}  // namespace internals
[[nodiscard]] inline Discovery discover_exact_compact(View source, Effort effort, MatchAdmission admitted) {
    const auto n = source.size();
    // Fixed memory-only size decision, not a fallback after any failure.
    if (n < threshold)
        return {discover(source, effort, admitted), {}};
    require(detail::extent(n), Fault::graph_extent);
    require(effort == ordinary_effort, Fault::graph_effort);
    const auto named = n * (sizeof(detail::Key) + sizeof(Count) + sizeof(Match)) + sizeof(Graph) +
                       sizeof(std::vector<detail::Key>) + sizeof(std::vector<Count>);
    const auto max_candidates = static_cast<std::uint64_t>(n) * effort.max_candidates,
               max_comparisons = static_cast<std::uint64_t>(n) * effort.max_byte_comparisons;
    require(named <= graph_named_max && named <= admitted.named_bytes && max_candidates <= admitted.max_candidates &&
                max_comparisons <= admitted.max_comparisons,
            Fault::graph_budget);
    Work physical{};
    physical.named_peak = compact_named(n);
    require(physical.named_peak <= maximum_peak && physical.named_peak <= n * 20U && physical.named_peak <= named,
            Fault::graph_budget);
    const auto lookup = internals::index(source, physical);
    const auto chain = detail::previous(source);
    Graph result{std::vector<Match>(n), {0U, 0U, named}};
    detail::exact_vector(chain);
    detail::exact_vector(result.rows);
    for (std::size_t i = 0U; i < n; ++i) {
        result.rows[i] = internals::row(source, chain, lookup, i, physical);
        result.work.candidates += result.rows[i].candidates_examined;
        result.work.comparisons += result.rows[i].bytes_compared;
    }
    require(result.work.candidates <= max_candidates && result.work.comparisons <= max_comparisons &&
                physical.queries <= result.work.candidates && physical.prefilter <= result.work.candidates &&
                physical.query_reads <= 34U * max_candidates && physical.query_iterations <= 17U * max_candidates,
            Fault::graph_work);
    // All compact index/chain owners retire on return; original graph fields/charge retained.
    return {std::move(result), physical};
}
}  // namespace flitz::research::owned_phrase::compact_discovery
