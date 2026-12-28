#pragma once

// Original explicit exact graph-discovery research. No default codec dispatch,
// complete frame selection, device, timing or natural corpus claim.
#include "owned_stable_radix_predecessor.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <new>
#include <stdexcept>
#include <utility>
#include <vector>

namespace flitz::research::stable_radix_graph {
namespace rp = flitz::research::stable_radix_predecessor;
namespace sp = flitz::research::owned_phrase;
using sp::View;
inline constexpr std::size_t extra = 512U, floor = 1140U;

enum class Fault : std::uint8_t { profile, effort, budget, cancellation, radix, graph, capacity };
class Hold final : public std::runtime_error {
public:
    explicit Hold(Fault why) : std::runtime_error("private radix graph refusal"), why_(why) {}
    [[nodiscard]] Fault why() const noexcept { return why_; }

private:
    Fault why_;
};
inline void need(bool good, Fault why) {
    if (!good)
        throw Hold(why);
}
inline void stop(const std::atomic_bool* cancel) {
    need(cancel == nullptr || !cancel->load(std::memory_order_seq_cst), Fault::cancellation);
}

[[nodiscard]] inline constexpr std::size_t legacy_named(std::size_t n) noexcept {
    if (n == 0U || n > sp::kMaxWindow)
        return 0U;
    // Keep the incumbent graph charge exactly, including its conservative
    // key/prior/row accounting, even after substituting the predecessor sorter.
    return n * (sizeof(sp::detail::Key) + sizeof(std::uint32_t) + sizeof(sp::Match)) +
           sizeof(sp::Graph) + sizeof(std::vector<sp::detail::Key>) + sizeof(std::vector<std::uint32_t>);
}
[[nodiscard]] inline constexpr std::size_t peak_named(std::size_t n) noexcept {
    if (n == 0U || n > sp::kMaxWindow)
        return 0U;
    // The radix scratch retires before its returned prior vector; only prior
    // plus rows coexist during the row phase. Price fixed caller state too.
    return (std::max)(rp::named(n) + extra,
                      n * (sizeof(std::uint32_t) + sizeof(sp::Match)) + extra);
}
[[nodiscard]] inline constexpr bool profile(std::size_t n) noexcept {
    // Pure memory-derived threshold. At n=1140: 16*(n-3)+4096+512=20*n.
    // No speed inference and no fallback inside this separately admitted route.
    return n >= floor && n <= sp::kMaxWindow && rp::profile(n) &&
           peak_named(n) <= 20U * n && legacy_named(n) <= sp::graph_named_max;
}
static_assert(sizeof(sp::detail::Key) == 8U && sizeof(std::uint32_t) == 4U &&
              sizeof(sp::Match) == 8U && peak_named(floor) == 20U * floor &&
              profile(floor) && !profile(floor - 1U) && profile(sp::kMaxWindow));

struct Result {
    sp::Graph graph;
    rp::Work predecessor;
    std::size_t peak_named_bound{};
};
static_assert(sizeof(Result) + sizeof(rp::Result) + sizeof(sp::MatchAdmission) +
                  sizeof(rp::Admission) + sizeof(std::vector<std::uint32_t>) + sizeof(sp::Effort) < extra);

[[nodiscard]] inline Result discover(View source, sp::Effort effort, sp::MatchAdmission admitted,
                                     const std::atomic_bool* cancel = nullptr) {
    const auto n = source.size();
    need(profile(n), Fault::profile);
    need(effort == sp::ordinary_effort, Fault::effort);
    const auto named = legacy_named(n), peak = peak_named(n);
    const auto max_candidates = static_cast<std::uint64_t>(n) * effort.max_candidates;
    const auto max_comparisons = static_cast<std::uint64_t>(n) * effort.max_byte_comparisons;
    need(named <= sp::graph_named_max && named <= admitted.named_bytes &&
             peak <= named && max_candidates <= admitted.max_candidates &&
             max_comparisons <= admitted.max_comparisons,
         Fault::budget);
    stop(cancel);
    try {
        const auto count = rp::keys(n);
        auto previous = rp::chain(source, {rp::named(n), 4U * count, 4U * count,
                                           8U * count, rp::prefix_steps}, cancel);
        need(previous.previous.size() == n && previous.previous.capacity() == n &&
                 previous.work.logical == n && previous.work.count == count &&
                 previous.work.named_bytes == rp::named(n),
             Fault::radix);
        sp::Graph result{std::vector<sp::Match>(n), {0U, 0U, named}};
        need(result.rows.capacity() == n, Fault::capacity);
        for (std::size_t i = 0U; i < n; ++i) {
            if ((i & 255U) == 0U)
                stop(cancel);
            // The one incumbent row algorithm, effort, tie and Work counters.
            result.rows[i] = sp::detail::row(source, previous.previous, i);
            result.work.candidates += result.rows[i].candidates_examined;
            result.work.comparisons += result.rows[i].bytes_compared;
        }
        need(result.work.candidates <= max_candidates && result.work.comparisons <= max_comparisons,
             Fault::graph);
        stop(cancel);
        return {std::move(result), previous.work, peak};
    } catch (const rp::Hold& e) {
        throw Hold(e.why() == rp::Fault::cancelled ? Fault::cancellation : Fault::radix);
    } catch (const sp::Refusal&) {
        throw Hold(Fault::graph);
    } catch (const std::bad_alloc&) {
        throw Hold(Fault::budget);
    }
}
} // namespace flitz::research::stable_radix_graph
