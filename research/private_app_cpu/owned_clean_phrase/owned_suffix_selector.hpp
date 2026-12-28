// Original conservative proof selector. Explicit development call only.
// Source-level named payload bound; not a wall-time or default guarantee.
#pragma once
#include "owned_suffix_proof.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace flitz::research::owned_phrase::suffix_selector {
struct Bound {
    std::uint64_t passes{}, slots{}, levels{}, cells{}, parents{}, query_limit{};
    std::uint64_t sorting{}, adjacent{}, tree{}, queries{}, words{};
    std::uint64_t source_bytes{}, row_bytes{}, payload_touches{}, loop_bodies{};
    bool operator==(const Bound&) const noexcept = default;
};
enum class Route : std::uint8_t { direct, suffix };
struct Decision {
    Route route{Route::direct};
    Bound bound{};
    std::uint64_t direct_operands{};
};
struct Verified {
    std::uint64_t logical{};
    Decision decision{};
    suffix_proof::Work proof{};
};
struct Planned {
    Plan plan;
    Decision decision{};
    suffix_proof::Work proof{};
};
inline constexpr std::uint64_t max_payload_touches = 196464208U;
inline constexpr std::uint64_t max_loop_bodies = 59913129U;
[[nodiscard]] inline Bound bounded_cost(std::size_t extent) {
    require(detail::extent(extent), Fault::graph_extent);
    const auto n = static_cast<std::uint64_t>(extent);
    Bound b{};
    b.slots = (std::max)(std::uint64_t{257U}, n + 1U);
    for (std::uint64_t width = 1U; width < n; width *= 2U)
        ++b.passes;
    for (auto v = n;; v = (v + 15U) / 16U) {
        b.cells += v;
        ++b.levels;
        if (v == 1U)
            break;
    }
    b.parents = b.cells - n;
    b.query_limit = 30U * b.levels + 1U;
    require(b.passes <= 16U && b.levels <= 6U && b.query_limit <= 181U, Fault::graph_work);
    // Duplicate count admission and increment reads are both included.
    b.sorting = 4U * n + b.slots + 2U * n + b.passes * (6U * b.slots + 30U * n) + 4U * n;
    b.adjacent = 4U * n;
    b.tree = 2U * b.parents + b.cells;
    b.queries = n * (2U + b.query_limit);
    b.words = b.sorting + b.adjacent + b.tree + b.queries;
    b.source_bytes = 9U * n;
    b.row_bytes = 8U * n;
    b.payload_touches = 4U * b.words + b.source_bytes + b.row_bytes;
    b.loop_bodies = 4U * n + b.slots + n + b.passes * (4U * b.slots + 5U * n + 1U) + n + 6U * n + 2U * b.parents +
                    b.cells + b.levels + n + n * b.query_limit * b.levels + 32U;
    require(b.payload_touches <= max_payload_touches && b.loop_bodies <= max_loop_bodies, Fault::graph_work);
    return b;
}
[[nodiscard]] inline Decision decide(std::size_t n, std::uint64_t logical) {
    require(logical <= verify_max, Fault::graph_budget);
    const auto b = bounded_cost(n);
    const auto operands = 2U * logical;
    return {logical != 0U && operands > b.payload_touches ? Route::suffix : Route::direct, b, operands};
}
[[nodiscard]] inline Verified verify_conditional(View source, std::span<const Match> rows, std::uint64_t cap) {
    // All geometry and logical budget precede selection, source comparisons,
    // or variable proof allocation. The route is not external input.
    Verified result{};
    result.logical = detail::verify_geometry(source, rows, cap);
    result.decision = decide(source.size(), result.logical);
    if (result.decision.route == Route::suffix) {
        const auto verified = suffix_proof::internals::verify_admitted(source, rows, result.logical);
        result.proof = verified.work;
        require(verified.logical == result.logical, Fault::graph_work);
    } else {
        detail::verify_source_bytes(source, rows);
    }
    // Any refusal/exception propagates; no other model or fallback is invoked.
    return result;
}
[[nodiscard]] inline Planned minimum_raw_lane_plan_conditional(View source, std::span<const Match> rows,
                                                               ParseAdmission admitted) {
    Decision decision{};
    suffix_proof::Work work{};
    // Same Plan admission and recurrence as both old explicit paths.
    auto plan = detail::plan_with_proof(source, rows, admitted,
                                        [&](View data, std::span<const Match> graph, std::uint64_t cap) {
                                            const auto checked = verify_conditional(data, graph, cap);
                                            decision = checked.decision;
                                            work = checked.proof;
                                            return checked.logical;
                                        });
    return {std::move(plan), decision, work};
}
// Conservative simultaneous fixed holders stay within the existing proof allowance.
// No extra variable-size payload is added; this is not an allocator or RSS claim.
static_assert(sizeof(suffix_proof::internals::Order) + sizeof(suffix_proof::internals::Base) +
                  sizeof(suffix_proof::internals::Minimum) + 3U * sizeof(suffix_proof::Words) +
                  sizeof(suffix_proof::Verified) + sizeof(suffix_proof::Planned) + 512U + sizeof(Verified) +
                  sizeof(Planned) + 2U * sizeof(Decision) + 2U * sizeof(Bound) <=
              suffix_proof::fixed_allowance);
}  // namespace flitz::research::owned_phrase::suffix_selector
