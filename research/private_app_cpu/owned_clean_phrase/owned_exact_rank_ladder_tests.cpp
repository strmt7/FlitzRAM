// Original independent fixed invented exact-rank primitive parity tests.
// No V1 entropy/frame, default, device, filesystem, natural data or timing.
#include "owned_exact_rank_ladder.hpp"
#include "owned_v2_sha256.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace sp = flitz::research::owned_phrase;
namespace rk = flitz::research::owned_exact_rank_r1;
namespace ds = flitz::research::app_owned_v2::digest;
using sp::Byte;
using sp::Bytes;
using sp::Match;
using sp::View;
using sp::Fault;

struct Fixture {
    std::string_view name;
    std::size_t size;
    std::string_view strong;
};
inline constexpr std::array<Fixture, 15U> fixtures{
    Fixture{"short1", 1U, "2dbf9365a0b09d85bbd6176d8b2332aa5ae97bef652712473bc69165e74b22ed"},
    Fixture{"short3", 3U, "2c8d07cd986f58eb210bd800133d6645c7340c59865377c8ea431cebca0b3113"},
    Fixture{"short5", 5U, "dcaee57a8101f9b948dd74b43f69c82b8c4d2382abee8e60b997a362e888c576"},
    Fixture{"cutoff93", 93U, "ec734dcc87fbf2a40d3d8e8e9c0d9a744a43ca165efd241dcb6fec6c0538ee20"},
    Fixture{"period17-near-tail", 4097U, "7169e11d88ee4e58028e1cfeafa777d42131a15ff634b316fcd2887820cf7b8a"},
    Fixture{"constant-max", 65536U, "7205570dd1f05ca99c101e52f0aa4c9f5a13cbe60976ac384e73b20b4b75d423"},
    Fixture{"period17-odd-max", 65535U, "31c55468ff07d854f1b4fe991f2d16b3118edcb22c6bd46ca9ac5db02910c6b4"},
    Fixture{"period257-max", 65536U, "331a2f6cd75e82708b63ff89df4511ddb5255d34b466f2d76d38fa82745faaab"},
    Fixture{"unique-prefix-middle", 32771U, "32e9d24c716a9c21dd7ff740f1cf563c311487d9c69b04a74a0183cb4f200ca3"},
    Fixture{"unique-prefix-max", 65536U, "cf676281ffaec754928c8c130a81cc9e014b4978d37264c0191ce04d045bb9d6"},
    Fixture{"near-long-repeat-max", 65536U, "38cb39d978db4e307fba7f2bc0cb7e7b26195d2a3e96ba003dbf8089892c9765"},
    Fixture{"many-short-prefix-equal", 65536U, "757a306dafdd6d89af2c320df5d739431207c6afa67fe053dd514cda0d5f4880"},
    Fixture{"mixed-runs-odd", 65533U, "dcc39aadb09fb8c5f0e7779147bb2f4de5e294c1d518d49c9e56f6f6d720e69a"},
    Fixture{"charged-boundary-plus1", 12295U, "7325f75e3d78c3eb218a86bc3f2d6a3ee76c2be8adcacc75210ea43f8c5c0d1b"},
    Fixture{"charged-boundary-exact", 12293U, "a9779d38e5073f8a3ae06dfd581aaa2c28969e556b77d138a5197683d19ee469"},};
static_assert(fixtures.size() == 15U);

void check(bool good, const char* reason) {
    if (!good)
        throw std::runtime_error(reason);
}

[[nodiscard]] Byte octet(std::size_t value) noexcept {
    return static_cast<Byte>(value & 255U);
}
[[nodiscard]] Bytes rng(std::size_t n, std::uint32_t seed) {
    Bytes out(n);
    auto state = seed;
    for (auto& b : out) {
        state = state * 1664525U + 1013904223U;
        b = static_cast<Byte>((state >> 24U) & 255U);
    }
    return out;
}
[[nodiscard]] Bytes unique_prefix(std::size_t n) {
    constexpr unsigned alphabet = 64U;
    constexpr std::size_t order = 3U, cycle_size = 262144U;
    std::array<unsigned, static_cast<std::size_t>(alphabet) * order + 1U> a{};
    std::vector<unsigned> cycle;
    cycle.reserve(cycle_size);
    check(cycle.capacity() == cycle_size, "FIXTURE_CAP");
    const auto generate = [&](auto&& self, std::size_t t, std::size_t period) -> void {
        if (t > order) {
            if (order % period == 0U)
                for (std::size_t i = 1U; i <= period; ++i) {
                    check(cycle.size() < cycle_size, "FIXTURE_CAP");
                    cycle.push_back(a[i]);
                }
            return;
        }
        a[t] = a[t - period];
        self(self, t + 1U, period);
        for (auto j = a[t - period] + 1U; j < alphabet; ++j) {
            a[t] = j;
            self(self, t + 1U, t);
        }
    };
    generate(generate, 1U, 1U);
    check(cycle.size() == cycle_size && n <= cycle.size(), "FIXTURE_CYCLE");
    Bytes out(n);
    for (std::size_t i = 0U; i < n; ++i)
        out[i] = static_cast<Byte>(0x40U + cycle[i]);
    return out;
}
[[nodiscard]] Bytes material(std::size_t id) {
    check(id < fixtures.size(), "FIXTURE_ID");
    const auto n = fixtures[id].size;
    if (id == 8U || id == 9U)
        return unique_prefix(n);
    Bytes out(n);
    switch (id) {
    case 0U: out[0U] = Byte{0xA7}; break;
    case 1U: out[0U] = Byte{0}; out[1U] = Byte{0xFF}; out[2U] = Byte{0}; break;
    case 2U: std::ranges::fill(out, Byte{7}); break;
    case 3U:
        for (std::size_t i = 0U; i < n; ++i)
            out[i] = octet((i % 7U) * 37U + 11U);
        break;
    case 4U:
        for (std::size_t i = 0U; i < n; ++i)
            out[i] = octet((i % 17U) * 29U + 101U);
        out[4095U] ^= Byte{0x5A};
        break;
    case 5U: std::ranges::fill(out, Byte{0x63}); break;
    case 6U:
        for (std::size_t i = 0U; i < n; ++i)
            out[i] = octet((i % 17U) * 43U + 19U);
        break;
    case 7U: {
        const auto period = rng(257U, 0x217B5A03U);
        for (std::size_t i = 0U; i < n; ++i)
            out[i] = period[i % period.size()];
        break;
    }
    case 10U: {
        const auto period = rng(8192U, 0x61EBA22DU);
        for (std::size_t i = 0U; i < n; ++i)
            out[i] = period[i % period.size()];
        for (std::size_t i = 1U; i < 8U; ++i)
            out[i * 8192U + 8190U] ^= static_cast<Byte>(i);
        break;
    }
    case 11U: {
        constexpr std::array<Byte, 4U> prefix{Byte{0xF8}, Byte{0x29}, Byte{0x6D}, Byte{0xC3}};
        for (std::size_t ordinal = 0U; ordinal < 8192U; ++ordinal) {
            const auto v = static_cast<std::uint32_t>(ordinal) * 0x45D9F3BU;
            for (unsigned j = 0U; j < 4U; ++j) {
                out[ordinal * 8U + j] = prefix[j];
                out[ordinal * 8U + 4U + j] = static_cast<Byte>((v >> (8U * j)) & 255U);
            }
        }
        break;
    }
    case 12U:
        for (std::size_t i = 0U; i < n; ++i) {
            const auto role = i / 257U % 3U;
            out[i] = role == 0U ? Byte{0x99} :
                     (role == 1U ? octet((i % 11U) * 17U + 8U) : octet(131U * i + i / 31U));
        }
        break;
    case 13U:
    case 14U: std::ranges::fill(out, Byte{0x4D}); break;
    default: throw std::runtime_error("FIXTURE_ID");
    }
    return out;
}
[[nodiscard]] std::string strong(View source) {
    const auto digest = ds::sha256(source);
    check(digest.has_value(), "SOURCE_SHA");
    constexpr std::string_view hex = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (auto b : *digest) {
        const auto value = std::to_integer<unsigned>(b);
        out.push_back(hex[value >> 4U]);
        out.push_back(hex[value & 15U]);
    }
    return out;
}
[[nodiscard]] sp::MatchAdmission graph_admission(std::size_t n) {
    return {sp::graph_named_max, static_cast<std::uint64_t>(n) * sp::ordinary_effort.max_candidates,
            static_cast<std::uint64_t>(n) * sp::ordinary_effort.max_byte_comparisons};
}
[[nodiscard]] bool plan_equal(const sp::Plan& a, const sp::Plan& b) {
    return a.phrases == b.phrases && a.raw_lane_price == b.raw_lane_price &&
           a.named_bytes == b.named_bytes && a.graph_verified_bytes == b.graph_verified_bytes;
}
struct CaseResult {
    std::uint64_t candidates{}, charged{}, verified{};
    std::size_t phrases{}, raw_price{};
    rk::RankWork graph{}, proof{};
};
[[nodiscard]] CaseResult compare_case(View source) {
    const auto n = source.size();
    constexpr auto effort = sp::ordinary_effort;
    const auto admission = graph_admission(n);
    const auto old_graph = sp::discover(source, effort, admission);
    const auto new_graph = rk::discover(source, effort, admission, rk::named_max);
    check(old_graph.rows == new_graph.graph.rows && old_graph.work.candidates == new_graph.graph.work.candidates &&
              old_graph.work.comparisons == new_graph.graph.work.comparisons &&
              old_graph.work.named_bytes == new_graph.graph.work.named_bytes,
          "GRAPH_EXACT");
    check(old_graph.rows.capacity() == n && new_graph.graph.rows.capacity() == n, "GRAPH_CAP");
    const sp::ParseAdmission parse{sp::plan_named_max, sp::verify_max};
    const auto old_plan = sp::minimum_raw_lane_plan(source, old_graph.rows, parse);
    const auto new_plan = rk::verify_plan(source, new_graph.graph.rows, parse, rk::named_max);
    check(plan_equal(old_plan, new_plan.plan), "PLAN_EXACT");
    check(old_plan.graph_verified_bytes <= rk::ordinary_verified_max &&
              old_plan.phrases.capacity() <= n / sp::kMinMatch &&
              new_plan.plan.phrases.capacity() <= n / sp::kMinMatch, "PLAN_CAP");
    const auto has_match = old_graph.work.candidates != 0U;
    const auto has_proof = old_plan.graph_verified_bytes != 0U;
    const auto geometry = rk::detail::geometry_unchecked(n);
    check(new_graph.rank.builds == (has_match ? 1U : 0U) &&
              new_plan.rank.builds == (has_proof ? 1U : 0U) &&
              new_graph.rank.cells == (has_match ? geometry.cells : 0U) &&
              new_plan.rank.cells == (has_proof ? geometry.cells : 0U) &&
              new_graph.rank.named_peak == (has_match ? geometry.named : 0U) &&
              new_plan.rank.named_peak == (has_proof ? geometry.named : 0U) &&
              new_graph.rank.build_visits <= rk::build_visits_max &&
              new_plan.rank.build_visits <= rk::build_visits_max &&
              new_graph.rank.pair_components_bound <= rk::components_max &&
              new_plan.rank.pair_components_bound <= rk::components_max &&
              new_graph.rank.lce_comparisons <= 14ULL * old_graph.work.candidates &&
              new_graph.rank.best_probes <= old_graph.work.candidates &&
              new_graph.rank.verify_comparisons == 0U && new_plan.rank.lce_comparisons == 0U &&
              new_plan.rank.best_probes == 0U, "RANK_WORK");
    std::uint64_t matched_rows = 0U;
    for (const auto& m : old_graph.rows)
        if (m.length != 0U)
            ++matched_rows;
    check(new_plan.rank.verify_comparisons == 2ULL * matched_rows, "VERIFY_EXACT");
    const sp::LaneAdmission lane_budget{sp::kLaneRawMaximum + sizeof(sp::Lanes), n};
    const auto old_lanes = sp::pack_raw_lanes(source, old_plan, lane_budget);
    const auto new_lanes = sp::pack_raw_lanes(source, new_plan.plan, lane_budget);
    check(old_lanes == new_lanes, "RAW_LANES");
    const auto old_cold = sp::decode_raw_lanes(n, old_plan.phrases.size(), old_lanes, n);
    const auto new_cold = sp::decode_raw_lanes(n, new_plan.plan.phrases.size(), new_lanes, n);
    check(std::ranges::equal(old_cold, source) && std::ranges::equal(new_cold, source), "RAW_COLD");
    return {old_graph.work.candidates, old_graph.work.comparisons, old_plan.graph_verified_bytes,
            old_plan.phrases.size(), old_plan.raw_lane_price, new_graph.rank, new_plan.rank};
}

[[nodiscard]] std::size_t literal_lce(View source, std::size_t a, std::size_t b, std::size_t limit) {
    for (std::size_t i = 0U; i < limit; ++i)
        if (source[a + i] != source[b + i])
            return i;
    return limit;
}
[[nodiscard]] std::size_t literal_charge(std::size_t available, std::size_t mismatch) {
    std::size_t matched = 0U;
    while (available - matched >= 4U) {
        bool hit = false;
        for (std::size_t i = 0U; i < 4U; ++i)
            if (matched + i == mismatch)
                hit = true;
        matched += 4U;
        if (hit)
            return matched;
    }
    while (matched < available) {
        ++matched;
        if (matched - 1U == mismatch)
            return matched;
    }
    return matched;
}
[[nodiscard]] Bytes chars(std::string_view s) {
    Bytes out(s.size());
    for (std::size_t i = 0U; i < s.size(); ++i)
        out[i] = static_cast<Byte>(static_cast<unsigned char>(s[i]));
    return out;
}
template <class Call>
[[nodiscard]] std::optional<Fault> fault(Call call) {
    try {
        call();
    } catch (const sp::Refusal& hold) {
        return hold.why();
    }
    return std::nullopt;
}
std::size_t arbitrary_kat() {
    const auto source = chars("abcdefghijabcdefghij");
    std::vector<Match> rows(source.size());
    rows[10U] = {10U, 10U, 17U, 19U};
    const sp::ParseAdmission parse{sp::plan_named_max, sp::verify_max};
    const auto old = sp::minimum_raw_lane_plan(source, rows, parse);
    const auto proof = rk::verify_plan(source, rows, parse, rk::named_max);
    check(plan_equal(old, proof.plan) && old.graph_verified_bytes == 10U &&
              proof.rank.verify_comparisons == 2U, "ARBITRARY_VALID");
    Bytes overlap(20000U, Byte{0x51});
    std::vector<Match> long_rows(overlap.size());
    long_rows[1U] = {1U, 19999U, 0U, 0U};
    const auto long_old = sp::minimum_raw_lane_plan(overlap, long_rows, parse);
    const auto long_new = rk::verify_plan(overlap, long_rows, parse, rk::named_max);
    check(plan_equal(long_old, long_new.plan) && long_old.graph_verified_bytes == 19999U &&
              long_new.rank.verify_comparisons == 2U, "ARBITRARY_LONG");
    std::size_t refused = 0U;
    const auto reject = [&](View body, std::span<const Match> g, std::uint64_t cap, Fault expected) {
        const sp::ParseAdmission limits{sp::plan_named_max, cap};
        const auto a = fault([&] { (void)sp::minimum_raw_lane_plan(body, g, limits); });
        const auto b = fault([&] { (void)rk::verify_plan(body, g, limits, rk::named_max); });
        check(a == expected && b == expected, "ARBITRARY_REFUSAL");
        ++refused;
    };
    reject(View{}, std::span<const Match>{}, sp::verify_max, Fault::graph_extent);
    reject(source, std::span<const Match>{rows}.first(rows.size() - 1U), sp::verify_max, Fault::graph_extent);
    reject(source, rows, sp::verify_max + 1U, Fault::graph_budget);
    reject(source, rows, 9U, Fault::graph_budget);
    const auto bad_row = [&](std::size_t pos, Match bad, Fault expected) {
        auto wrong = rows;
        wrong[pos] = bad;
        reject(source, wrong, sp::verify_max, expected);
    };
    bad_row(10U, {1U, 0U, 0U, 0U}, Fault::graph_unmatched);
    bad_row(10U, {0U, 4U, 0U, 0U}, Fault::graph_shape);
    bad_row(0U, {1U, 4U, 0U, 0U}, Fault::graph_shape);
    bad_row(10U, {10U, 3U, 0U, 0U}, Fault::graph_shape);
    bad_row(10U, {10U, 11U, 0U, 0U}, Fault::graph_shape);
    bad_row(10U, {10U, 65535U, 0U, 0U}, Fault::graph_shape);
    auto changed = source;
    changed[10U] = Byte{0x58};
    reject(changed, rows, sp::verify_max, Fault::graph_source);
    changed = source;
    changed.back() = Byte{0x58};
    reject(changed, rows, sp::verify_max, Fault::graph_source);
    check(refused == 12U, "ARBITRARY_COUNT");
    const auto matched = chars("AAAAA");
    const auto admission = graph_admission(matched.size());
    const auto old_graph = sp::discover(matched, sp::ordinary_effort, admission);
    check(fault([&] { (void)rk::discover(matched, sp::ordinary_effort, admission, 0U); }) == Fault::graph_budget,
          "DISCOVERY_EXTRA_BUDGET");
    check(fault([&] { (void)rk::verify_plan(matched, old_graph.rows, parse, 0U); }) == Fault::graph_budget,
          "PROOF_EXTRA_BUDGET");
    const auto absent = chars("ABCD");
    const auto graph = rk::discover(absent, sp::ordinary_effort, graph_admission(absent.size()), 0U);
    const auto absent_plan = rk::verify_plan(absent, graph.graph.rows, parse, 0U);
    check(graph.rank.builds == 0U && absent_plan.rank.builds == 0U && absent_plan.plan.phrases.empty(),
          "NO_MATCH_BUDGET");
    return refused + 2U;
}
void kat() {
    std::uint64_t strings = 0U, ranges = 0U, lces = 0U, rows = 0U, charges = 0U;
    for (std::size_t n = 1U; n <= 9U; ++n) {
        for (std::size_t mask = 0U; mask < (std::size_t{1U} << n); ++mask) {
            Bytes source(n);
            for (std::size_t i = 0U; i < n; ++i)
                source[i] = static_cast<Byte>((mask >> i) & 1U);
            {
                rk::RankWork work{};
                const rk::detail::Index index(source, rk::named_max, work);
                for (std::size_t a = 0U; a < n; ++a)
                    for (std::size_t b = 0U; b < n; ++b) {
                        const auto limit = (std::min)(n - a, n - b);
                        for (std::size_t length = 1U; length <= limit; ++length) {
                            const bool expected = std::ranges::equal(View{source}.subspan(a, length),
                                                                     View{source}.subspan(b, length));
                            check(index.equal_range(a, b, length, work) == expected, "KAT_RANGE");
                            ++ranges;
                        }
                        for (std::size_t length = 0U; length <= limit; ++length) {
                            check(index.lce(a, b, length, work) == literal_lce(source, a, b, length), "KAT_LCE");
                            ++lces;
                        }
                    }
            } // No simultaneous index during old/new graph and proof.
            (void)compare_case(source);
            ++strings;
            rows += static_cast<std::uint64_t>(n);
        }
    }
    for (std::size_t e = 0U; e <= 128U; ++e)
        for (std::size_t d = 0U; d <= e; ++d) {
            check(rk::detail::extension_charge(e, d) == literal_charge(e, d), "KAT_CHARGE");
            ++charges;
        }
    for (std::size_t e = 12284U; e <= 12288U; ++e) {
        for (std::size_t d = 0U; d <= 8U; ++d) {
            check(rk::detail::extension_charge(e, d) == literal_charge(e, d), "KAT_CHARGE");
            ++charges;
        }
        for (std::size_t d = e - 5U; d <= e; ++d) {
            check(rk::detail::extension_charge(e, d) == literal_charge(e, d), "KAT_CHARGE");
            ++charges;
        }
    }
    const auto refused = arbitrary_kat();
    check(strings == 1022U && ranges == 224262U && lces == 291840U && rows == 8194U &&
              charges == 8460U && refused == 14U, "KAT_COUNTS");
    std::cout << "FLITZ_EXACT_RANK_R1_KAT binary=" << strings << " ranges=" << ranges
              << " lce=" << lces << " graphRows=" << rows << " charges=" << charges
              << " refused=" << refused << " rawLanes=YES codec=NO\n";
}
void run_case(std::size_t id) {
    const auto source = material(id);
    const auto& spec = fixtures[id];
    check(source.size() == spec.size && strong(source) == spec.strong, "FIXTURE_SHA");
    const auto v = compare_case(source);
    check(strong(source) == spec.strong, "FIXTURE_REPEAT");
    std::cout << "FLITZ_EXACT_RANK_R1_CASE id=" << id << " name=" << spec.name << " logical=" << source.size()
              << " candidates=" << v.candidates << " charged=" << v.charged << " verified=" << v.verified
              << " phrases=" << v.phrases << " rawPrice=" << v.raw_price
              << " graphBuild=" << v.graph.builds << " graphCells=" << v.graph.cells
              << " graphVisits=" << v.graph.build_visits << " graphNamed=" << v.graph.named_peak
              << " lce=" << v.graph.lce_comparisons << " probes=" << v.graph.best_probes
              << " proofBuild=" << v.proof.builds << " proofCells=" << v.proof.cells
              << " proofVisits=" << v.proof.build_visits << " proofNamed=" << v.proof.named_peak
              << " proofComparisons=" << v.proof.verify_comparisons
              << " rows=EXACT work=EXACT plan=EXACT rawLanes=EXACT cold=2 codec=NO\n";
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string_view{argv[1]} == "KAT")
            kat();
        else if (argc == 3 && std::string_view{argv[1]} == "CASE") {
            const std::string_view arg{argv[2]};
            std::size_t id = 0U;
            const auto parsed = std::from_chars(arg.data(), arg.data() + arg.size(), id);
            check(!arg.empty() && (arg.size() == 1U || arg[0U] != '0') && parsed.ec == std::errc{} &&
                      parsed.ptr == arg.data() + arg.size() && id < fixtures.size(), "ARGUMENT");
            run_case(id);
        } else
            return 2;
        return 0;
    } catch (const sp::Refusal& hold) {
        std::cerr << "FLITZ_EXACT_RANK_R1_HOLD primitive=" << static_cast<unsigned>(hold.why()) << '\n';
    } catch (const std::exception& e) {
        std::cerr << "FLITZ_EXACT_RANK_R1_HOLD " << e.what() << '\n';
    }
    return 1;
}
