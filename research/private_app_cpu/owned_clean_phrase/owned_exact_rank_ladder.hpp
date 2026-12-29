// Original independent bounded exact substring-rank proof for research only.
// No product/default/wire/entropy or external provider. Borrowed source is
// immutable and stable for the call, as in the admitted owned phrase primitive.
#pragma once

#include "owned_phrase_primitives.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::owned_exact_rank_r1 {
namespace sp = flitz::research::owned_phrase;
using sp::Fault;
using sp::Graph;
using sp::Match;
using sp::Plan;
using sp::View;

inline constexpr std::size_t max_levels = 17U, rank_cells_max = 983058U, named_max = 4726856U;
inline constexpr std::uint64_t build_visits_max = 9176240ULL, components_max = 1835044ULL,
                               lce_comparisons_max = 234409728ULL, verify_comparisons_max = 131064ULL,
                               ordinary_candidates_max = 16743552ULL, ordinary_charged_max = 804968400ULL,
                               ordinary_verified_max = 730015728ULL;
static_assert(sizeof(std::uint32_t) == 4U);

struct RankWork {
    std::uint64_t builds{}, cells{}, build_visits{}, pair_components_bound{}, lce_comparisons{},
        verify_comparisons{}, best_probes{};
    std::size_t named_peak{};
};
struct Discovery {
    Graph graph;
    RankWork rank{};
};
struct VerifiedPlan {
    Plan plan;
    RankWork rank{};
};

namespace detail {
struct Geometry {
    std::size_t extent{}, levels{}, cells{}, named{};
};
[[nodiscard]] inline constexpr Geometry geometry_unchecked(std::size_t n) noexcept {
    Geometry g{n};
    for (std::size_t width = 1U; width <= n; width *= 2U) {
        ++g.levels;
        g.cells += n - width + 1U;
        if (width > n / 2U)
            break;
    }
    g.named = sizeof(std::uint32_t) * (g.cells + 2U * n + (std::max)(n, std::size_t{256U})) + 8192U;
    return g;
}
static_assert(geometry_unchecked(sp::kMaxWindow).levels == max_levels &&
              geometry_unchecked(sp::kMaxWindow).cells == rank_cells_max &&
              geometry_unchecked(sp::kMaxWindow).named == named_max);
[[nodiscard]] inline Geometry geometry(std::size_t n, std::size_t admitted) {
    sp::require(sp::detail::extent(n), Fault::graph_extent);
    const auto g = geometry_unchecked(n);
    sp::require(g.levels <= max_levels && g.cells <= rank_cells_max && g.named <= named_max &&
                    admitted <= named_max && g.named <= admitted,
                Fault::graph_budget);
    return g;
}
inline void exact_capacity(const std::vector<std::uint32_t>& v, std::size_t n) {
    sp::require(v.size() == n && v.capacity() == n, Fault::capacity);
}
inline void stable_count(std::span<const std::uint32_t> in, std::span<std::uint32_t> out,
                         std::span<const std::uint32_t> prior, std::size_t delta,
                         std::span<std::uint32_t> counts, std::size_t classes) {
    const auto m = in.size();
    sp::require(m > 0U && out.size() == m && delta <= prior.size() &&
                    m <= prior.size() - delta && classes > 0U && classes <= counts.size(),
                Fault::graph_shape);
    for (std::size_t c = 0U; c < classes; ++c)
        counts[c] = 0U;
    for (const auto raw : in) {
        const auto i = static_cast<std::size_t>(raw);
        sp::require(i < m, Fault::graph_shape);
        const auto key = static_cast<std::size_t>(prior[i + delta]);
        sp::require(key < classes && counts[key] < m, Fault::graph_shape);
        ++counts[key];
    }
    std::size_t next = 0U;
    for (std::size_t c = 0U; c < classes; ++c) {
        const auto count = static_cast<std::size_t>(counts[c]);
        sp::require(count <= m - next, Fault::graph_shape);
        counts[c] = static_cast<std::uint32_t>(next);
        next += count;
    }
    sp::require(next == m, Fault::graph_shape);
    for (const auto raw : in) {
        const auto i = static_cast<std::size_t>(raw);
        const auto key = static_cast<std::size_t>(prior[i + delta]);
        const auto at = static_cast<std::size_t>(counts[key]);
        sp::require(at < m, Fault::graph_shape);
        out[at] = raw;
        ++counts[key];
    }
}

class Index final {
  public:
    Index(View source, std::size_t admitted, RankWork& work) : geometry_(geometry(source.size(), admitted)) {
        sp::require(work.builds == 0U && work.cells == 0U && work.named_peak == 0U &&
                        work.build_visits == 0U && work.pair_components_bound == 0U,
                    Fault::graph_work);
        const auto n = geometry_.extent;
        std::vector<std::uint32_t> order(n), scratch(n), counts((std::max)(n, std::size_t{256U}));
        exact_capacity(order, n);
        exact_capacity(scratch, n);
        exact_capacity(counts, (std::max)(n, std::size_t{256U}));
        ranks_[0U] = std::vector<std::uint32_t>(n);
        exact_capacity(ranks_[0U], n);
        for (std::size_t i = 0U; i < n; ++i)
            ranks_[0U][i] = std::to_integer<std::uint32_t>(source[i]);
        std::size_t classes = 256U;
        std::size_t cells = n;
        for (std::size_t k = 1U; k < geometry_.levels; ++k) {
            const auto width = std::size_t{1U} << k;
            const auto half = width / 2U;
            const auto m = n - width + 1U;
            const auto& prior = ranks_[k - 1U];
            sp::require(prior.size() == m + half && classes <= counts.size() &&
                            cells <= geometry_.cells && m <= geometry_.cells - cells,
                        Fault::graph_shape);
            for (std::size_t i = 0U; i < m; ++i)
                order[i] = static_cast<std::uint32_t>(i);
            stable_count(std::span<const std::uint32_t>{order}.first(m),
                         std::span<std::uint32_t>{scratch}.first(m), prior, half, counts, classes);
            stable_count(std::span<const std::uint32_t>{scratch}.first(m),
                         std::span<std::uint32_t>{order}.first(m), prior, 0U, counts, classes);
            ranks_[k] = std::vector<std::uint32_t>(m);
            exact_capacity(ranks_[k], m);
            std::size_t next_class = 0U;
            std::array<std::uint32_t, 2U> last{};
            bool have_last = false;
            for (std::size_t z = 0U; z < m; ++z) {
                const auto at = static_cast<std::size_t>(order[z]);
                sp::require(at < m, Fault::graph_shape);
                const std::array<std::uint32_t, 2U> pair{prior[at], prior[at + half]};
                if (!have_last || pair != last) {
                    ++next_class;
                    last = pair;
                    have_last = true;
                }
                sp::require(next_class > 0U && next_class <= m, Fault::graph_shape);
                ranks_[k][at] = static_cast<std::uint32_t>(next_class - 1U);
            }
            work.build_visits += 6ULL * static_cast<std::uint64_t>(m) + 4ULL * static_cast<std::uint64_t>(classes);
            work.pair_components_bound += 2ULL * static_cast<std::uint64_t>(m - 1U);
            classes = next_class;
            cells += m;
        }
        sp::require(cells == geometry_.cells && work.build_visits <= build_visits_max &&
                        work.pair_components_bound <= components_max,
                    Fault::graph_work);
        work.builds = 1U;
        work.cells = static_cast<std::uint64_t>(cells);
        work.named_peak = geometry_.named;
    }

    Index(const Index&) = delete;
    Index& operator=(const Index&) = delete;
    Index(Index&&) = delete;
    Index& operator=(Index&&) = delete;

    [[nodiscard]] bool equal_range(std::size_t a, std::size_t b, std::size_t length, RankWork& work) const {
        range(a, b, length);
        sp::require(length > 0U, Fault::graph_shape);
        const auto [q, k] = greatest(length);
        const auto& level = ranks_[k];
        ++work.verify_comparisons;
        if (level[a] != level[b])
            return false;
        ++work.verify_comparisons;
        // The two exact-width blocks cover the entire half-open interval.
        return level[a + length - q] == level[b + length - q];
    }

    [[nodiscard]] std::size_t lce(std::size_t a, std::size_t b, std::size_t limit, RankWork& work) const {
        range(a, b, limit);
        if (limit == 0U)
            return 0U;
        auto [q, k] = greatest(limit);
        std::size_t found = 0U;
        for (;;) {
            if (q <= limit - found) {
                ++work.lce_comparisons;
                const auto& level = ranks_[k];
                if (level[a + found] == level[b + found])
                    found += q;
            }
            if (k == 0U)
                break;
            --k;
            q /= 2U;
        }
        return found;
    }

  private:
    void range(std::size_t a, std::size_t b, std::size_t n) const {
        const auto extent = geometry_.extent;
        sp::require(a <= extent && b <= extent && n <= extent - a && n <= extent - b, Fault::graph_shape);
    }
    [[nodiscard]] std::pair<std::size_t, std::size_t> greatest(std::size_t n) const {
        sp::require(n > 0U && n <= geometry_.extent, Fault::graph_shape);
        std::size_t q = 1U, k = 0U;
        while (q <= n / 2U) {
            q *= 2U;
            ++k;
        }
        sp::require(k < geometry_.levels, Fault::graph_shape);
        return {q, k};
    }
    Geometry geometry_{};
    std::array<std::vector<std::uint32_t>, max_levels> ranks_{};
};
static_assert(sizeof(Index) + sizeof(RankWork) + sizeof(Geometry) +
                  3U * sizeof(std::vector<std::uint32_t>) + 1024U <= 8192U);

[[nodiscard]] inline std::uint32_t extension_charge(std::size_t available, std::size_t mismatch) {
    sp::require(available <= sp::ordinary_effort.max_byte_comparisons && mismatch <= available, Fault::graph_work);
    if (mismatch == available)
        return static_cast<std::uint32_t>(available);
    const auto group = 4U * (mismatch / 4U + 1U);
    return static_cast<std::uint32_t>(group <= available ? group : mismatch + 1U);
}

[[nodiscard]] inline Match row(View source, std::span<const std::uint32_t> chain, std::size_t at,
                               const Index& index, RankWork& work) {
    const auto limit = (std::min)(sp::kMaxMatch, source.size() - at);
    std::size_t best = 0U, distance = 0U;
    std::uint32_t examined = 0U, charged = 0U;
    auto current = chain[at];
    while (limit >= sp::kMinMatch && current != sp::detail::unavailable && best < limit &&
           examined < sp::ordinary_effort.max_candidates && charged < sp::ordinary_effort.max_byte_comparisons) {
        sp::require(current < at, Fault::graph_shape);
        const auto from = static_cast<std::size_t>(current);
        ++examined;
        bool attempt = true;
        if (best >= sp::kMinMatch) {
            ++charged;
            ++work.best_probes;
            attempt = source[at + best] == source[from + best];
        }
        if (attempt) {
            const auto available = (std::min)(limit - sp::kMinMatch,
                static_cast<std::size_t>(sp::ordinary_effort.max_byte_comparisons - charged));
            const auto before = work.lce_comparisons;
            const auto matched = index.lce(at + sp::kMinMatch, from + sp::kMinMatch, available, work);
            sp::require(matched <= available && work.lce_comparisons - before <= 14U, Fault::graph_work);
            charged += extension_charge(available, matched);
            const auto length = sp::kMinMatch + matched;
            if (length > best) {
                best = length;
                distance = at - from;
            }
        }
        const auto next = chain[from];
        sp::require(next == sp::detail::unavailable || next < current, Fault::graph_shape);
        current = next;
    }
    sp::require(examined <= sp::ordinary_effort.max_candidates &&
                    charged <= sp::ordinary_effort.max_byte_comparisons && distance <= sp::kMaxMatch &&
                    best <= sp::kMaxMatch, Fault::graph_work);
    return {static_cast<std::uint16_t>(distance), static_cast<std::uint16_t>(best),
            static_cast<std::uint16_t>(examined), static_cast<std::uint16_t>(charged)};
}

[[nodiscard]] inline std::uint64_t verify(View source, std::span<const Match> rows,
                                          std::uint64_t cap, std::size_t named, RankWork& work) {
    // Exact old full geometry and published arbitrary cap before index.
    const auto bytes = sp::detail::verify_geometry(source, rows, cap);
    if (bytes == 0U)
        return 0U;
    const Index index(source, named, work);
    for (std::size_t i = 0U; i < rows.size(); ++i) {
        const auto& m = rows[i];
        if (m.length != 0U)
            sp::require(index.equal_range(i, i - m.distance, m.length, work), Fault::graph_source);
    }
    sp::require(work.verify_comparisons <= verify_comparisons_max, Fault::graph_work);
    return bytes;
}
} // namespace detail

[[nodiscard]] inline Discovery discover(View source, sp::Effort effort, sp::MatchAdmission admitted,
                                         std::size_t extra_named) {
    const auto n = source.size();
    sp::require(sp::detail::extent(n), Fault::graph_extent);
    sp::require(effort == sp::ordinary_effort, Fault::graph_effort);
    const auto graph_named = n * (sizeof(sp::detail::Key) + sizeof(std::uint32_t) + sizeof(Match)) +
        sizeof(Graph) + sizeof(std::vector<sp::detail::Key>) + sizeof(std::vector<std::uint32_t>);
    const auto max_candidates = static_cast<std::uint64_t>(n) * effort.max_candidates;
    const auto max_comparisons = static_cast<std::uint64_t>(n) * effort.max_byte_comparisons;
    sp::require(graph_named <= sp::graph_named_max && graph_named <= admitted.named_bytes &&
                    max_candidates <= admitted.max_candidates && max_comparisons <= admitted.max_comparisons,
                Fault::graph_budget);
    // Keep exact original previous equality-chain source and tie order.
    const auto chain = sp::detail::previous(source);
    Discovery out{Graph{std::vector<Match>(n), {0U, 0U, graph_named}}, {}};
    sp::detail::exact_vector(out.graph.rows);
    if (std::ranges::all_of(chain, [](std::uint32_t v) { return v == sp::detail::unavailable; }))
        return out; // No index or graph work on absent source prefix match.
    {
        const detail::Index index(source, extra_named, out.rank);
        for (std::size_t i = 0U; i < n; ++i) {
            const auto match = detail::row(source, chain, i, index, out.rank);
            out.graph.rows[i] = match;
            out.graph.work.candidates += match.candidates_examined;
            out.graph.work.comparisons += match.bytes_compared;
        }
    }
    sp::require(out.graph.work.candidates <= max_candidates &&
                    out.graph.work.comparisons <= max_comparisons &&
                    out.graph.work.candidates <= ordinary_candidates_max &&
                    out.graph.work.comparisons <= ordinary_charged_max &&
                    out.rank.lce_comparisons <= 14ULL * out.graph.work.candidates &&
                    out.rank.lce_comparisons <= lce_comparisons_max &&
                    out.rank.best_probes <= out.graph.work.candidates,
                Fault::graph_work);
    return out;
}

[[nodiscard]] inline VerifiedPlan verify_plan(View source, std::span<const Match> rows,
                                               sp::ParseAdmission admitted, std::size_t extra_named) {
    RankWork work{};
    // Index local to proof; destroyed on return before exact old optimizer.
    const auto proof = [&](View input, std::span<const Match> graph, std::uint64_t cap) {
        return detail::verify(input, graph, cap, extra_named, work);
    };
    auto plan = sp::detail::plan_with_proof(source, rows, admitted, proof);
    return {std::move(plan), work};
}
} // namespace flitz::research::owned_exact_rank_r1
