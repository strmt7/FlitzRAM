#pragma once

// Original bounded fixed surrogate phrase planner. The prior graph and
// raw Plan/decoder remain unchanged; this score is not a wire price.
#include "../adaptive_context/adaptive_context_reference.hpp"
#include "self_phrase_match_plan.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::adaptive_surrogate_plan {
namespace ac = adaptive_context;
namespace sp = flitzzip::research::self_phrase;
using ac::Fault;
using ac::Hold;
using ac::need;
using ac::View;
using Prefix = std::vector<std::uint32_t>;
inline constexpr std::size_t kMax = 65536U;
inline constexpr std::uint32_t kInfinity = std::numeric_limits<std::uint32_t>::max();
inline constexpr std::uint32_t kMaxPrefix = 100663296U, kMaxKey = 201327728U;
inline constexpr std::uint64_t kMaxVerified = 2147450880ULL;
inline constexpr std::size_t kMaxArrayBytes = 5177348U;
struct Admission {
    std::size_t named_bytes{};
    std::uint64_t verify_bytes{};
};
struct TreeWork {
    std::size_t queries{}, query_nodes{}, updates{}, update_nodes{};
};
struct Result {
    sp::Plan plan;
    std::uint32_t score{};
    ac::Work predictor{};
    TreeWork tree{};
};
namespace detail {
[[nodiscard]] inline std::uint32_t unit(std::uint32_t f) {
    need(f >= 1U && f <= 4095U, Fault::model);
    const auto w = static_cast<std::uint32_t>(std::bit_width(f)) - 1U;
    const auto b = std::uint32_t{1U} << w;
    const auto v = (12U - w) * 16U - 16U * (f - b) / b;
    need(v >= 1U && v <= 192U, Fault::model);
    return v;
}
[[nodiscard]] inline std::uint32_t cast(std::size_t v) {
    need(v <= kMaxKey, Fault::extent);
    return static_cast<std::uint32_t>(v);
}
[[nodiscard]] inline std::uint32_t plus(std::uint32_t a, std::uint32_t b) {
    need(a <= kMaxKey && b <= kMaxKey - a, Fault::extent);
    return a + b;
}
[[nodiscard]] inline std::uint32_t distance_price(std::uint32_t d) {
    need(d > 0U && d <= 65535U, Fault::extent);
    const auto w = static_cast<std::uint32_t>(std::bit_width(d - 1U));
    return 128U + 16U * (w > 1U ? w - 1U : 0U);
}
[[nodiscard]] inline std::uint32_t length_price(std::uint32_t l) {
    need(l >= 4U && l <= 65535U, Fault::extent);
    return 128U + 16U * static_cast<std::uint32_t>(std::bit_width(l - 4U));
}
[[nodiscard]] inline std::uint32_t control(std::size_t n) {
    return cast(128U * sp::varint_size(n));
}
struct Best {
    std::uint32_t price{kInfinity}, ordinal{};
};
static_assert(sizeof(Best) == 8U && sizeof(sp::Phrase) == 12U);
[[nodiscard]] inline Best better(Best a, Best b, bool later) {
    if (a.price != b.price)
        return a.price < b.price ? a : b;
    if (a.price == kInfinity)
        return a;
    return (later ? a.ordinal >= b.ordinal : a.ordinal <= b.ordinal) ? a : b;
}
struct Geometry {
    std::size_t n{}, base{}, height{}, named{}, queries{}, query_nodes{}, updates{}, update_nodes{};
};
class Tree {
  public:
    Tree(Geometry g, bool later, TreeWork& work) : g_(g), later_(later), work_(work), values_(2U * g.base) {
        need(values_.capacity() <= values_.size(), Fault::extent);
    }
    void set(std::size_t i, Best v) {
        need(i <= g_.n && v.price <= kMaxKey && v.ordinal <= g_.n && work_.updates < g_.updates, Fault::extent);
        ++work_.updates;
        auto at = g_.base + i;
        values_[at] = v;
        charge_update();
        while (at > 1U) {
            at /= 2U;
            values_[at] = better(values_[2U * at], values_[2U * at + 1U], later_);
            charge_update();
        }
    }
    [[nodiscard]] Best query(std::size_t lo, std::size_t hi) const {
        need(lo < hi && hi <= g_.n + 1U && work_.queries < g_.queries, Fault::extent);
        ++work_.queries;
        auto a = lo + g_.base, b = hi + g_.base;
        Best choice{};
        while (a < b) {
            if (a % 2U) {
                choice = better(choice, values_[a++], later_);
                charge_query();
            }
            if (b % 2U) {
                choice = better(choice, values_[--b], later_);
                charge_query();
            }
            a /= 2U;
            b /= 2U;
        }
        return choice;
    }

  private:
    void charge_update() {
        need(work_.update_nodes < g_.update_nodes, Fault::extent);
        ++work_.update_nodes;
    }
    void charge_query() const {
        need(work_.query_nodes < g_.query_nodes, Fault::extent);
        ++work_.query_nodes;
    }
    Geometry g_;
    bool later_;
    TreeWork& work_;
    std::vector<Best> values_;
};
[[nodiscard]] inline Geometry geometry(std::size_t n, Admission admitted) {
    need(n > 0U && n <= kMax && admitted.verify_bytes <= kMaxVerified, Fault::extent);
    std::size_t base = 1U, height = 1U;
    while (base < n + 1U) {
        base *= 2U;
        ++height;
    }
    need(base <= 131072U && height <= 18U, Fault::extent);
    const auto prefix = (n + 1U) * sizeof(std::uint32_t);
    const auto array =
        4U * base * sizeof(Best) + prefix + 2U * n * sizeof(std::uint32_t) + (n / 4U) * sizeof(sp::Phrase);
    need(array <= kMaxArrayBytes, Fault::extent);
    const auto parse_named = array + 2U * sizeof(Tree) + 3U * sizeof(Prefix) + sizeof(Result);
    const auto pre_named = prefix + ac::kModelBytes + sizeof(Prefix) + sizeof(ac::Work) + sizeof(ac::detail::History);
    const auto named = (std::max)(parse_named, pre_named);
    need(admitted.named_bytes >= named, Fault::extent);
    const auto q = 20U * n + 1U, u = 2U * n + 1U;
    return {n, base, height, named, q, q * 2U * height, u, u * height};
}
[[nodiscard]] inline std::uint64_t verify(View s, std::span<const sp::Match> rows, Admission admitted) {
    need(s.size() == rows.size() && s.size() > 0U && s.size() <= kMax, Fault::extent);
    std::uint64_t n = 0U;
    for (std::size_t j = 0U; j < rows.size(); ++j) {
        const auto& r = rows[j];
        if (r.length == 0U) {
            need(r.distance == 0U, Fault::extent);
            continue;
        }
        need(r.distance > 0U && r.distance <= j && r.length >= 4U && r.length <= s.size() - j, Fault::extent);
        need(r.length <= kMaxVerified - n, Fault::extent);
        n += r.length;
    }
    need(n <= admitted.verify_bytes, Fault::extent);
    for (std::size_t j = 0U; j < rows.size(); ++j)
        for (std::size_t k = 0U; k < rows[j].length; ++k)
            need(s[j + k] == s[j - rows[j].distance + k], Fault::canonical);
    return n;
}
[[nodiscard]] inline Prefix predict(View s, ac::Work& work) {
    Prefix out(s.size() + 1U);
    need(out.capacity() <= out.size(), Fault::extent);
    auto model = std::make_unique<ac::detail::Predictor>();
    ac::detail::History history{};
    for (std::size_t i = 0U; i < s.size(); ++i) {
        const auto octet = std::to_integer<std::uint32_t>(s[i]);
        std::uint32_t node = 1U, value = 0U;
        for (unsigned j = 0U; j < 8U; ++j) {
            const auto bit = (octet >> (7U - j)) & 1U;
            const auto where = ac::detail::indices(history, node);
            const auto f = ac::detail::frequency(*model, where);
            value = plus(value, unit(bit ? 4096U - f : f));
            ac::detail::observe(*model, where, bit != 0U, work);
            node = 2U * node + bit;
        }
        need(value >= 8U && value <= 1536U, Fault::model);
        out[i + 1U] = plus(out[i], value);
        need(out[i + 1U] <= kMaxPrefix, Fault::extent);
        history.advance(octet);
    }
    need(work.decisions == 8U * s.size(), Fault::model);
    return out;  // predictor released before any parse tree exists
}
[[nodiscard]] inline Result solve(std::span<const sp::Match> rows, const Prefix& prefix, Geometry g,
                                  std::uint64_t verified, ac::Work predictor) {
    const auto n = g.n;
    need(rows.size() == n && prefix.size() == n + 1U && prefix[0U] == 0U && prefix.back() <= kMaxPrefix, Fault::extent);
    for (std::size_t i = 0U; i < n; ++i)
        need(prefix[i + 1U] >= prefix[i] && prefix[i + 1U] - prefix[i] <= 1536U, Fault::extent);
    Result result{};
    result.predictor = predictor;
    auto& work = result.tree;
    Tree suffix(g, true, work), starts(g, false, work);
    Prefix chosen(n, cast(n)), length(n);
    need(chosen.capacity() <= n && length.capacity() <= n, Fault::extent);
    suffix.set(n, {128U, cast(n)});
    for (std::size_t i = n; i-- != 0U;) {
        const auto& r = rows[i];
        if (r.length != 0U) {
            Best best{};
            for (unsigned w = 0U; w <= 16U; ++w) {
                const auto first = w == 0U ? 4U : 4U + (std::size_t{1U} << (w - 1U));
                const auto last = w == 0U ? 4U : 4U + (std::size_t{1U} << w) - 1U;
                if (first > r.length)
                    continue;
                const auto stop = (std::min)(last, static_cast<std::size_t>(r.length));
                auto q = suffix.query(i + first, i + stop + 1U);
                need(q.price != kInfinity && q.ordinal >= i + first && q.ordinal <= i + stop, Fault::extent);
                q.price = plus(q.price, plus(distance_price(r.distance), 128U + 16U * w));
                best = better(best, q, true);
            }
            need(best.price != kInfinity && best.ordinal > i, Fault::extent);
            length[i] = best.ordinal - cast(i);
            starts.set(i, {plus(best.price, prefix[i]), cast(i)});
        }
        auto best = plus(prefix[n] - prefix[i], control(n - i));
        constexpr std::array<std::size_t, 3U> cuts{0U, 128U, 16384U};
        for (std::size_t k = 0U; k < cuts.size(); ++k) {
            if (cuts[k] >= n - i)
                continue;
            auto lo = i + cuts[k];
            auto hi = k + 1U == cuts.size() ? n : (std::min)(n, i + cuts[k + 1U]);
            auto q = starts.query(lo, hi);
            if (q.price == kInfinity)
                continue;
            need(q.ordinal >= lo && q.ordinal < hi && q.price >= prefix[i], Fault::extent);
            auto price = plus(q.price - prefix[i], cast(128U * (k + 1U)));
            if (price < best) {
                best = price;
                chosen[i] = q.ordinal;
            }
        }
        suffix.set(i, {best, cast(i)});
    }
    result.score = suffix.query(0U, 1U).price;
    result.plan.named_bytes = g.named;
    result.plan.graph_verified_bytes = verified;
    result.plan.phrases.reserve(n / 4U);
    need(result.plan.phrases.capacity() <= n / 4U, Fault::extent);
    auto pos = std::size_t{0U};
    std::uint32_t price = 0U;
    std::size_t raw = 0U;
    while (pos < n && chosen[pos] != n) {
        const auto at = static_cast<std::size_t>(chosen[pos]);
        need(at >= pos && at < n, Fault::extent);
        const auto l = length[at];
        need(l >= 4U && l <= rows[at].length, Fault::extent);
        auto run = at - pos;
        raw += run + sp::varint_size(run) + 4U;
        price = plus(price, plus(prefix[at] - prefix[pos],
                                 plus(control(run), plus(distance_price(rows[at].distance), length_price(l)))));
        need(result.plan.phrases.size() < n / 4U, Fault::extent);
        result.plan.phrases.push_back({cast(at), rows[at].distance, l});
        pos = at + l;
    }
    raw += n - pos + sp::varint_size(n - pos);
    price = plus(price, plus(prefix[n] - prefix[pos], control(n - pos)));
    need(price == result.score && raw <= n + 3U * (n / 4U) + 3U, Fault::canonical);
    result.plan.raw_lane_price = raw;
    return result;
}
}  // namespace detail
[[nodiscard]] inline Result minimum(View source, std::span<const sp::Match> rows, Admission admission) {
    const auto g = detail::geometry(source.size(), admission);
    const auto verified = detail::verify(source, rows, admission);
    ac::Work work{};
    const auto prefix = detail::predict(source, work);
    return detail::solve(rows, prefix, g, verified, work);
}
}  // namespace flitz::research::adaptive_surrogate_plan
