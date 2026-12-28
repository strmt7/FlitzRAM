#include "owned_stable_radix_graph.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <source_location>
#include <vector>

namespace {
namespace rg = flitz::research::stable_radix_graph;
namespace rp = flitz::research::stable_radix_predecessor;
namespace sp = flitz::research::owned_phrase;
using sp::Byte;
using sp::Bytes;
using sp::View;

std::size_t checks = 0U, cases = 0U, graph_rows = 0U, raw_bytes = 0U, lanes_bytes = 0U,
            phrases = 0U, refused = 0U, geometry = 0U, named_max = 0U;
void check(bool good, std::source_location where = std::source_location::current()) {
    ++checks;
    if (!good) {
        std::cerr << "RADIX_GRAPH_CHECK line=" << where.line() << " ordinal=" << checks << '\n';
        std::abort();
    }
}
[[nodiscard]] sp::MatchAdmission admission(std::size_t n) {
    return {rg::legacy_named(n), static_cast<std::uint64_t>(n) * sp::ordinary_effort.max_candidates,
            static_cast<std::uint64_t>(n) * sp::ordinary_effort.max_byte_comparisons};
}
[[nodiscard]] std::size_t small_run(View in, std::size_t& pos) {
    std::size_t value = 0U, scale = 1U;
    for (std::size_t width = 1U; width <= 3U; ++width) {
        check(pos < in.size());
        const auto octet = std::to_integer<unsigned>(in[pos++]);
        value += static_cast<std::size_t>(octet & 127U) * scale;
        if ((octet & 128U) == 0U) {
            check(value <= sp::kMaxWindow &&
                  width == (value < 128U ? 1U : (value < 16384U ? 2U : 3U)));
            return value;
        }
        scale *= 128U;
    }
    check(false);
    return 0U;
}
[[nodiscard]] std::size_t plane(View lane, std::size_t count, std::size_t at) {
    check(at < count && lane.size() == 2U * count);
    return std::to_integer<std::size_t>(lane[at]) +
           256U * std::to_integer<std::size_t>(lane[count + at]);
}
[[nodiscard]] Bytes independent_restore(std::size_t n, std::size_t c, const sp::Lanes& l) {
    // Independent serial cold oracle over exactly the four raw lane bodies.
    check(n > 0U && n <= sp::kMaxWindow && c <= n / 4U &&
          l[1U].size() == 2U * c && l[2U].size() == 2U * c);
    Bytes out;
    out.reserve(n);
    std::size_t controls = 0U, literals = 0U;
    for (std::size_t phrase = 0U; phrase <= c; ++phrase) {
        const auto run = small_run(l[0U], controls);
        check(run <= n - out.size() && run <= l[3U].size() - literals);
        for (std::size_t j = 0U; j < run; ++j)
            out.push_back(l[3U][literals++]);
        if (phrase == c) {
            check(out.size() == n && controls == l[0U].size() && literals == l[3U].size());
            break;
        }
        const auto distance = plane(l[1U], c, phrase) + 1U;
        const auto length = plane(l[2U], c, phrase) + 4U;
        check(distance <= out.size() && length <= n - out.size());
        for (std::size_t j = 0U; j < length; ++j)
            out.push_back(out[out.size() - distance]);
    }
    return out;
}
void compare(View source) {
    const auto n = source.size();
    const auto old = sp::discover(source, sp::ordinary_effort, admission(n));
    const auto next = rg::discover(source, sp::ordinary_effort, admission(n));
    check(next.graph.rows == old.rows && next.graph.rows.capacity() == n);
    check(next.graph.work.named_bytes == old.work.named_bytes &&
          next.graph.work.candidates == old.work.candidates &&
          next.graph.work.comparisons == old.work.comparisons);
    check(next.peak_named_bound == rg::peak_named(n) &&
          next.peak_named_bound <= 20U * n &&
          next.peak_named_bound <= next.graph.work.named_bytes);
    const auto k = n - 3U;
    check(next.predecessor.logical == n && next.predecessor.count == k &&
          next.predecessor.named_bytes == rp::named(n) &&
          next.predecessor.histogram == 4U * k && next.predecessor.scatter == 4U * k &&
          next.predecessor.source_reads == 8U * k && next.predecessor.prefixes == 1024U &&
          next.predecessor.passes == 4U);
    const auto old_plan = sp::minimum_raw_lane_plan(source, old.rows, {sp::plan_named_max, sp::verify_max});
    const auto new_plan = sp::minimum_raw_lane_plan(source, next.graph.rows, {sp::plan_named_max, sp::verify_max});
    check(old_plan.phrases == new_plan.phrases && old_plan.raw_lane_price == new_plan.raw_lane_price &&
          old_plan.named_bytes == new_plan.named_bytes && old_plan.graph_verified_bytes == new_plan.graph_verified_bytes);
    const auto old_lanes = sp::pack_raw_lanes(source, old_plan, {sp::kLaneRawMaximum + sizeof(sp::Lanes), source.size()});
    const auto new_lanes = sp::pack_raw_lanes(source, new_plan, {sp::kLaneRawMaximum + sizeof(sp::Lanes), source.size()});
    check(old_lanes == new_lanes);
    const auto cold = independent_restore(n, new_plan.phrases.size(), new_lanes);
    const auto ordinary_cold = sp::decode_raw_lanes(n, new_plan.phrases.size(), new_lanes, sp::kMaxWindow);
    check(cold == ordinary_cold && std::ranges::equal(cold, source));
    std::size_t price = 0U;
    for (const auto& lane : new_lanes)
        price += lane.size();
    check(price == new_plan.raw_lane_price);
    ++cases;
    graph_rows += n;
    raw_bytes += n;
    lanes_bytes += price;
    phrases += new_plan.phrases.size();
    named_max = (std::max)(named_max, next.peak_named_bound);
}
[[nodiscard]] Bytes random_source(std::size_t n) {
    Bytes out(n);
    std::uint32_t seed = 0xa2e9b371U;
    for (auto& b : out) {
        seed ^= seed << 13U;
        seed ^= seed >> 17U;
        seed ^= seed << 5U;
        b = Byte{static_cast<unsigned char>(seed & 255U)};
    }
    return out;
}
[[nodiscard]] Bytes unique_four() {
    // Original previous-chain correctness fixture: Euler tour of four-digit
    // words on a 16-symbol alphabet. No external bytes.
    std::array<std::uint32_t, 4096U> next{};
    std::vector<std::uint32_t> nodes{0U};
    Bytes digits, result;
    digits.reserve(65536U);
    result.reserve(65536U);
    while (!nodes.empty()) {
        const auto node = nodes.back();
        auto& edge = next[node];
        if (edge < 16U) {
            const auto d = edge;
            ++edge;
            nodes.push_back((16U * node + d) % 4096U);
            digits.push_back(Byte{static_cast<unsigned char>(d)});
        } else {
            nodes.pop_back();
            if (!digits.empty()) {
                result.push_back(digits.back());
                digits.pop_back();
            }
        }
    }
    check(result.size() == 65536U);
    std::reverse(result.begin(), result.end());
    return result;
}
void fixed_cases() {
    auto threshold = random_source(rg::floor);
    for (std::size_t i = 0U; i < 4U; ++i)
        threshold[threshold.size() - 4U + i] = threshold[i];
    compare(threshold);
    compare(random_source(rg::floor + 1U));
    compare(Bytes(2048U, Byte{0x41U}));
    auto motif = random_source(257U);
    Bytes repeat(65521U);
    for (std::size_t i = 0U; i < repeat.size(); ++i)
        repeat[i] = motif[i % motif.size()];
    compare(repeat);
    compare(unique_four());
    auto mixed = random_source(32768U);
    for (std::size_t at = 128U; at + 113U < mixed.size(); at += 257U)
        for (std::size_t j = 0U; j < 113U; ++j)
            mixed[at + j] = mixed[at - 128U + j];
    compare(mixed);
    compare(Bytes(65536U, Byte{0x78U}));
}
void geometry_controls() {
    for (std::size_t n = 1U; n <= sp::kMaxWindow; ++n) {
        const auto k = n >= 4U ? n - 3U : 0U;
        const auto predecessor = (std::max)(16U * k, 8U * k + 4U * n) + 4096U;
        const auto bound = (std::max)(predecessor + 512U, 12U * n + 512U);
        check(rg::peak_named(n) == bound && rg::profile(n) == (n >= 1140U));
        if (rg::profile(n))
            check(bound <= 20U * n && rg::legacy_named(n) <= sp::graph_named_max);
        ++geometry;
    }
    check(!rg::profile(0U) && !rg::profile(sp::kMaxWindow + 1U));
}
template <class F> void refusal(rg::Fault why, F call) {
    try {
        call();
        check(false);
    } catch (const rg::Hold& e) {
        check(e.why() == why);
        ++refused;
    }
}
void negatives() {
    const auto good = random_source(rg::floor);
    const Bytes small(rg::floor - 1U), empty{}, large(sp::kMaxWindow + 1U);
    for (const auto* v : {&small, &empty, &large})
        refusal(rg::Fault::profile, [&] { (void)rg::discover(*v, sp::ordinary_effort, admission(v->size())); });
    refusal(rg::Fault::effort, [&] {
        (void)rg::discover(good, {sp::ordinary_effort.max_candidates - 1U, sp::ordinary_effort.max_byte_comparisons},
                           admission(good.size()));
    });
    auto low = admission(good.size());
    --low.named_bytes;
    refusal(rg::Fault::budget, [&] { (void)rg::discover(good, sp::ordinary_effort, low); });
    low = admission(good.size());
    --low.max_candidates;
    refusal(rg::Fault::budget, [&] { (void)rg::discover(good, sp::ordinary_effort, low); });
    low = admission(good.size());
    --low.max_comparisons;
    refusal(rg::Fault::budget, [&] { (void)rg::discover(good, sp::ordinary_effort, low); });
    const std::atomic_bool cancelled{true};
    refusal(rg::Fault::cancellation,
            [&] { (void)rg::discover(good, sp::ordinary_effort, admission(good.size()), &cancelled); });
}
} // namespace

int main() {
    geometry_controls();
    fixed_cases();
    negatives();
    check(cases == 7U && geometry == 65536U && refused == 8U && named_max == rg::peak_named(65536U));
    std::cout << "FLITZ_STABLE_RADIX_GRAPH_R0_PASS geometry=" << geometry << " fixtures=" << cases
              << " raw=" << raw_bytes << " graphRows=" << graph_rows << " rawLanes=" << lanes_bytes
              << " phrases=" << phrases << " namedMax=" << named_max << " refused=" << refused
              << " checks=" << checks << "\n";
}
