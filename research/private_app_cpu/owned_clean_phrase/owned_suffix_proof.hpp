// Original separate exact suffix/LCP proof. Explicit development call only.
// No hash, changed graph/Plan/default, external implementation or device.
#pragma once
#include "owned_phrase_primitives.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::owned_phrase::suffix_proof {
using U32 = std::uint32_t;
using Words = std::vector<U32>;
inline constexpr std::size_t fixed_allowance = 4096U;
inline constexpr std::size_t max_proof_named = 1314820U;
struct Work {
    std::size_t named_bytes{};
    std::uint64_t passes{}, scatter{}, rank_pairs{}, count_work{}, lcp_compared{}, lcp_equal{}, lcp_unequal{},
        hierarchy_reads{}, queries{}, query_reads{};
    bool operator==(const Work&) const noexcept = default;
};
struct Verified {
    std::uint64_t logical{};
    Work work{};
};
struct Planned {
    Plan plan;
    Work work;
};
[[nodiscard]] inline constexpr std::size_t proof_named(std::size_t n) noexcept {
    if (n == 0U || n > kMaxWindow)
        return 0U;
    const auto count = (std::max)(std::size_t{257U}, n + 1U);
    const auto sorting = sizeof(U32) * (4U * n + count) + fixed_allowance;
    const auto lcp = 3U * n * sizeof(U32) + fixed_allowance;
    const auto query = (n + detail::cell_count(n)) * sizeof(U32) + fixed_allowance;
    return (std::max)({sorting, lcp, query});
}
static_assert(sizeof(U32) == 4U && proof_named(kMaxWindow) == max_proof_named);
namespace internals {
struct Order {
    Words suffix, rank;
};
struct Base {
    Words rank, adjacent;
};
[[nodiscard]] inline Words words(std::size_t n) {
    Words result(n);
    detail::exact_vector(result);
    return result;
}
template <class Key>
void stable_pass(std::span<const U32> input, std::span<U32> output, std::span<U32> count, std::size_t slots, Key key,
                 Work& work) {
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
    U32 sum = 0U;
    for (auto& c : active) {
        const auto old = c;
        c = sum;
        require(old <= n - sum, Fault::graph_work);
        sum += old;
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
    require(detail::extent(n), Fault::graph_extent);
    Order result{words(n), words(n)};
    for (std::size_t i = 0U; i < n; ++i) {
        result.suffix[i] = static_cast<U32>(i);
        result.rank[i] = static_cast<U32>(detail::octet(source[i])) + 1U;
    }
    if (n == 1U) {
        result.rank[0] = 1U;
        return result;
    }
    Words scratch = words(n), next = words(n), count = words((std::max)(std::size_t{257U}, n + 1U));
    std::size_t slots = 256U;
    for (std::size_t width = 1U; width < n; width *= 2U) {
        const auto second = [&](U32 pos) {
            const auto i = static_cast<std::size_t>(pos);
            return width < n - i ? result.rank[i + width] : 0U;
        };
        stable_pass(result.suffix, scratch, count, slots, second, work);
        stable_pass(scratch, result.suffix, count, slots, [&](U32 i) { return result.rank[i]; }, work);
        U32 classes = 1U;
        next[result.suffix[0]] = classes;
        for (std::size_t j = 1U; j < n; ++j) {
            const auto a = result.suffix[j - 1U], b = result.suffix[j];
            if (result.rank[a] != result.rank[b] || second(a) != second(b))
                ++classes;
            next[b] = classes;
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
        require(result.suffix[i] < n && result.rank[result.suffix[i]] == i + 1U, Fault::graph_work);
    return result;
}
[[nodiscard]] inline Base adjacent(View source, Work& work) {
    auto sorted = order(source, work);
    const auto n = source.size();
    auto lcp = words(n);
    std::size_t k = 0U, resets = 0U;
    for (std::size_t i = 0U; i < n; ++i) {
        const auto r = static_cast<std::size_t>(sorted.rank[i] - 1U);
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
        lcp[r] = static_cast<U32>(k);
        if (k != 0U)
            --k;
    }
    require(resets == 1U && work.lcp_compared == work.lcp_equal + work.lcp_unequal && work.lcp_equal <= 3U * n &&
                work.lcp_unequal < n && work.lcp_compared <= 4U * n,
            Fault::graph_work);
    // Sorted suffix and every sorting scratch array retire before query parents.
    return {std::move(sorted.rank), std::move(lcp)};
}
class Minimum final {
  public:
    explicit Minimum(Words base, Work& work) : extent_(base.size()) {
        require(detail::extent(extent_), Fault::graph_extent);
        table_[0] = std::move(base);
        detail::exact_vector(table_[0]);
        while (table_[levels_ - 1U].size() > 1U) {
            require(levels_ < table_.size(), Fault::graph_work);
            const auto& below = table_[levels_ - 1U];
            auto& current = table_[levels_];
            current = words((below.size() + detail::arity - 1U) / detail::arity);
            for (std::size_t i = 0U; i < current.size(); ++i) {
                U32 value = static_cast<U32>(kMaxWindow);
                const auto end = (std::min)(below.size(), detail::arity * (i + 1U));
                for (std::size_t j = detail::arity * i; j < end; ++j) {
                    value = (std::min)(value, below[j]);
                    ++work.hierarchy_reads;
                }
                current[i] = value;
            }
            ++levels_;
        }
        require(work.hierarchy_reads <= detail::cell_count(extent_), Fault::graph_work);
    }
    [[nodiscard]] U32 query(std::size_t low, std::size_t high, Work& work) const {
        require(low >= 1U && low < high && high <= extent_, Fault::graph_work);
        U32 value = static_cast<U32>(kMaxWindow);
        std::size_t reads = 0U;
        while (low < high) {
            std::size_t step = 1U, level = 0U;
            while (level + 1U < levels_ && step <= (high - low) / detail::arity && low % (step * detail::arity) == 0U) {
                step *= detail::arity;
                ++level;
            }
            require(low / step < table_[level].size(), Fault::graph_work);
            value = (std::min)(value, table_[level][low / step]);
            low += step;
            ++reads;
        }
        require(reads <= 2U * (detail::arity - 1U) * levels_ + 1U, Fault::graph_work);
        work.query_reads += reads;
        ++work.queries;
        return value;
    }

  private:
    std::array<Words, detail::levels_max> table_{};
    std::size_t extent_{}, levels_{1U};
};
static_assert(sizeof(Order) + sizeof(Base) + sizeof(Minimum) + 3U * sizeof(Words) + sizeof(Verified) + sizeof(Planned) +
                  512U <=
              fixed_allowance);
[[nodiscard]] inline Verified verify_admitted(View source, std::span<const Match> rows, std::uint64_t logical) {
    // Internal body: all geometry and budget checks preceded variable proof storage.
    Verified result{logical, {}};
    if (result.logical == 0U)
        return result;
    const auto n = source.size();
    result.work.named_bytes = proof_named(n);
    const auto old_named = 2U * detail::cell_count(n + 1U) * sizeof(detail::Cell) + 2U * n * sizeof(U32) +
                           (n / kMinMatch) * sizeof(Phrase) + 8192U;
    require(result.work.named_bytes <= max_proof_named && result.work.named_bytes <= old_named, Fault::plan_budget);
    auto base = internals::adjacent(source, result.work);
    internals::Minimum minimum(std::move(base.adjacent), result.work);
    for (std::size_t i = 0U; i < rows.size(); ++i) {
        if (rows[i].length == 0U)
            continue;
        const auto a = static_cast<std::size_t>(base.rank[i]),
                   b = static_cast<std::size_t>(base.rank[i - rows[i].distance]);
        require(minimum.query((std::min)(a, b), (std::max)(a, b), result.work) >= rows[i].length, Fault::graph_source);
    }
    require(result.work.queries <= n && result.work.query_reads <= 181U * n, Fault::graph_work);
    return result;
}
}  // namespace internals
[[nodiscard]] inline Verified verify(View source, std::span<const Match> rows, std::uint64_t cap) {
    const auto logical = detail::verify_geometry(source, rows, cap);
    return internals::verify_admitted(source, rows, logical);
}
[[nodiscard]] inline Planned minimum_raw_lane_plan_suffix(View source, std::span<const Match> rows,
                                                          ParseAdmission admitted) {
    Work work{};
    // No output escapes if proof/allocation/Plan construction refuses.
    auto plan = detail::plan_with_proof(source, rows, admitted,
                                        [&](View data, std::span<const Match> graph, std::uint64_t cap) {
                                            const auto verified = verify(data, graph, cap);
                                            work = verified.work;
                                            return verified.logical;
                                        });
    return {std::move(plan), work};
}
}  // namespace flitz::research::owned_phrase::suffix_proof
