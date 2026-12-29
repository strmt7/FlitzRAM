// Original private exact-rank full V1 parity. Frozen R1a invented fixtures;
// no product, natural data, timing, promotion, or PhaseB CASE22.
#include "block_codec_v1_exact_rank_candidate.hpp"
#include "block_codec_v1_fast_nomatch.hpp"
#include "block_codec_v1_test_fixtures.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace v = flitz::codec::v1;
namespace rk = flitz::research::owned_exact_rank_r1;
namespace td = flitz::codec::v1::test_data;
namespace ds = flitz::research::app_owned_v2::digest;
using v::Byte;
using v::View;
using v::Status;
using Bytes = std::vector<Byte>;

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

// Prior genuine primitive R1a receipts. V1 deliberately skips the <=92 path.
using RankRow = std::array<std::uint64_t, 15U>;
inline constexpr std::array<RankRow, 15U> prior_rows{
    RankRow{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U},
    RankRow{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U},
    RankRow{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U},
    RankRow{83ULL, 3403ULL, 3735ULL, 1ULL, 1ULL, 531ULL, 3792ULL, 12084ULL, 248ULL, 0ULL, 1ULL, 531ULL, 3792ULL, 12084ULL, 166ULL},
    RankRow{490440ULL, 8792234ULL, 8317075ULL, 1ULL, 1ULL, 45083ULL, 247776ULL, 237688ULL, 30479ULL, 486365ULL, 1ULL, 45083ULL, 247776ULL, 237688ULL, 8150ULL},
    RankRow{65532ULL, 729753600ULL, 730015728ULL, 6ULL, 1ULL, 983058ULL, 5506216ULL, 4726856ULL, 188408ULL, 0ULL, 1ULL, 983058ULL, 5506216ULL, 4726856ULL, 131064ULL},
    RankRow{65515ULL, 729544704ULL, 729806764ULL, 6ULL, 1ULL, 983041ULL, 5507012ULL, 4726776ULL, 188374ULL, 0ULL, 1ULL, 983041ULL, 5507012ULL, 4726776ULL, 131030ULL},
    RankRow{65276ULL, 726607872ULL, 726868976ULL, 6ULL, 1ULL, 983058ULL, 5521576ULL, 4726856ULL, 187896ULL, 0ULL, 1ULL, 983058ULL, 5521576ULL, 4726856ULL, 130552ULL},
    RankRow{0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL},
    RankRow{0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL},
    RankRow{229257ULL, 234919855ULL, 234844119ULL, 7ULL, 1ULL, 983058ULL, 6651100ULL, 4726856ULL, 753260ULL, 171942ULL, 1ULL, 983058ULL, 6651100ULL, 4726856ULL, 114630ULL},
    RankRow{2318330ULL, 2422257ULL, 112119ULL, 7972ULL, 1ULL, 983058ULL, 8905836ULL, 4726856ULL, 439783ULL, 2294268ULL, 1ULL, 983058ULL, 8905836ULL, 4726856ULL, 48124ULL},
    RankRow{11377295ULL, 48700820ULL, 7671116ULL, 475ULL, 1ULL, 983009ULL, 7375812ULL, 4726624ULL, 8628719ULL, 11312944ULL, 1ULL, 983009ULL, 7375812ULL, 4726624ULL, 128702ULL},
    RankRow{12291ULL, 75528192ULL, 75577356ULL, 1ULL, 1ULL, 155761ULL, 861868ULL, 778776ULL, 81926ULL, 0ULL, 1ULL, 155761ULL, 861868ULL, 778776ULL, 24582ULL},
    RankRow{12289ULL, 75503616ULL, 75552772ULL, 1ULL, 1ULL, 155733ULL, 861712ULL, 778640ULL, 81922ULL, 0ULL, 1ULL, 155733ULL, 861712ULL, 778640ULL, 24578ULL},
};

struct Counts {
    std::size_t full{}, slices{}, encode_refused{}, decode_refused{}, checks{};
};
void counted(Counts& c, bool good, const char* reason) {
    ++c.checks;
    check(good, reason);
}
[[nodiscard]] bool same(View a, View b) {
    return std::ranges::equal(a, b);
}
[[nodiscard]] bool filled(View b, Byte value) {
    return std::ranges::all_of(b, [&](Byte item) { return item == value; });
}
[[nodiscard]] bool identical(const v::EncodeResult& a, const v::EncodeResult& b) {
    return a.status == b.status && a.meta == b.meta && a.written == b.written && a.work == b.work;
}
[[nodiscard]] bool zero(const rk::RankWork& w) noexcept {
    return w.builds == 0U && w.cells == 0U && w.build_visits == 0U && w.pair_components_bound == 0U &&
           w.lce_comparisons == 0U && w.verify_comparisons == 0U && w.best_probes == 0U && w.named_peak == 0U;
}
[[nodiscard]] RankRow row(const v::ExactRankResult& a) {
    const auto& w = a.selected.work;
    const auto& g = a.graph;
    const auto& p = a.proof;
    return {w.graph_candidates, w.graph_comparisons, w.graph_verified, w.phrases,
            g.builds, g.cells, g.build_visits, g.named_peak, g.lce_comparisons, g.best_probes,
            p.builds, p.cells, p.build_visits, p.named_peak, p.verify_comparisons};
}
void rank_checks(Counts& c, View source, const v::ExactRankResult& a) {
    const auto& w = a.selected.work;
    const auto& g = a.graph;
    const auto& p = a.proof;
    const bool match = w.graph_candidates != 0U, proof = w.graph_verified != 0U;
    const auto n = source.size();
    if (n <= 92U) {
        counted(c, w.plan == v::PlanState::small && zero(g) && zero(p), "SMALL_RANK");
        return;
    }
    const auto geometry = rk::detail::geometry_unchecked(n);
    counted(c, g.builds == (match ? 1U : 0U) && p.builds == (proof ? 1U : 0U) &&
                   g.cells == (match ? geometry.cells : 0U) && p.cells == (proof ? geometry.cells : 0U) &&
                   g.named_peak == (match ? geometry.named : 0U) && p.named_peak == (proof ? geometry.named : 0U),
            "RANK_GEOMETRY");
    counted(c, g.build_visits <= rk::build_visits_max && p.build_visits <= rk::build_visits_max &&
                   g.pair_components_bound <= rk::components_max && p.pair_components_bound <= rk::components_max &&
                   g.lce_comparisons <= 14ULL * w.graph_candidates && g.best_probes <= w.graph_candidates &&
                   g.verify_comparisons == 0U && p.lce_comparisons == 0U && p.best_probes == 0U &&
                   p.verify_comparisons <= rk::verify_comparisons_max && p.verify_comparisons % 2U == 0U &&
                   w.graph_candidates <= rk::ordinary_candidates_max &&
                   w.graph_comparisons <= rk::ordinary_charged_max && w.graph_verified <= rk::ordinary_verified_max,
            "RANK_WORK");
    counted(c, (match || zero(g)) && (proof || zero(p)), "ABSENT_RANK");
}
void cold(Counts& c, View wire, View source, const v::EncodeResult& selected) {
    const std::atomic_bool stop{false};
    const auto expected_digest = td::hash(source);
    const auto expected = v::Meta{static_cast<std::uint32_t>(source.size()),
                                  static_cast<std::uint32_t>(wire.size() - v::fixed),
                                  selected.meta.codec, expected_digest};
    counted(c, selected.meta == expected && selected.status == Status::ok && selected.written == wire.size(),
            "EXTERNAL_META");
    const auto parsed = v::inspect(wire);
    counted(c, parsed.status == Status::ok && parsed.meta == expected, "INSPECT");
    const auto oracle = td::envelope(source, static_cast<std::uint32_t>(expected.codec), wire.subspan(v::fixed));
    counted(c, same(wire, oracle), "ENVELOPE");
    Bytes out(source.size(), Byte{0x13});
    counted(c, v::decode(wire, expected, 0U, out, v::decode_named, stop) == Status::ok && same(out, source),
            "COLD_FULL");
    ++c.full;
    const auto n = source.size();
    const auto middle = n / 2U;
    const auto tail = (std::min)(n, std::size_t{19U});
    const std::array<std::pair<std::size_t, std::size_t>, 3U> cuts{
        std::pair{std::size_t{0U}, (std::min)(n, std::size_t{17U})},
        std::pair{middle, (std::min)(n - middle, std::size_t{31U})},
        std::pair{n - tail, tail}};
    for (const auto& cut : cuts) {
        const auto [offset, length] = cut;
        Bytes slice(length, Byte{0x24});
        counted(c, length > 0U && v::decode(wire, expected, offset, slice, v::decode_named, stop) == Status::ok &&
                       same(slice, source.subspan(offset, length)), "COLD_SLICE");
        ++c.slices;
    }
}
void decode_negative(Counts& c, View wire, v::Meta expected) {
    const std::atomic_bool stop{false}, stopped{true};
    Bytes out(1U, Byte{0x96});
    auto bad = expected;
    bad.digest[0U] ^= Byte{1U};
    const auto refusal = [&](v::Meta meta, std::size_t offset, const std::atomic_bool& flag, Status status) {
        counted(c, v::decode(wire, meta, offset, out, v::decode_named, flag) == status &&
                       filled(out, Byte{0x96}), "DECODE_REFUSAL");
        ++c.decode_refused;
    };
    refusal(bad, 0U, stop, Status::source_digest);
    refusal(expected, expected.logical, stop, Status::extent);
    refusal(expected, 0U, stopped, Status::cancelled);
}
struct Trial {
    v::ExactRankResult result{};
    std::string wire_sha;
    bool no_match{};
};
[[nodiscard]] Trial trial(Counts& c, View source, bool decode_refusal = false) {
    const std::atomic_bool old_stop{false}, fast_stop{false}, rank_stop{false};
    Bytes a(v::fixed + source.size(), Byte{0xa5}),
          b(a.size(), Byte{0x5a}), d(a.size(), Byte{0x3c});
    const auto old = v::encode(source, a, v::encode_named, old_stop);
    const auto fast = v::encode_nomatch_fast(source, b, v::encode_named, fast_stop);
    const auto candidate = v::encode_exact_rank_candidate(source, d, v::encode_named, rank_stop);
    counted(c, old.status == Status::ok && identical(old, fast.selected) && identical(old, candidate.selected),
            "RESULT_EXACT");
    counted(c, old.written > v::fixed && old.written <= a.size() &&
                   filled(View{a}.subspan(old.written), Byte{0xa5}) &&
                   filled(View{b}.subspan(old.written), Byte{0x5a}) &&
                   filled(View{d}.subspan(old.written), Byte{0x3c}), "SUFFIX");
    const auto wa = View{a}.first(old.written), wb = View{b}.first(old.written), wd = View{d}.first(old.written);
    counted(c, same(wa, wb) && same(wa, wd), "WIRE_EXACT");
    const auto sha = td::hash_hex(wa);
    counted(c, sha == td::hash_hex(wb) && sha == td::hash_hex(wd), "FRAME_SHA");
    const auto n = source.size();
    const bool proof = n > 92U && old.work.graph_candidates == 0U;
    counted(c, fast.no_match_proof == proof, "FAST_PROOF");
    if (proof)
        counted(c, old.meta.codec == v::Codec::raw && old.work.plan == v::PlanState::no_phrases &&
                       old.work.graph_comparisons == 0U && old.work.graph_verified == 0U &&
                       old.work.phrases == 0U && old.work.offered_mask == 1U && old.work.attempted_mask == 0U &&
                       old.written == n + v::fixed, "NO_MATCH");
    rank_checks(c, source, candidate);
    cold(c, wa, source, old);
    cold(c, wb, source, fast.selected);
    cold(c, wd, source, candidate.selected);
    if (decode_refusal)
        decode_negative(c, wa, old.meta);
    return {candidate, sha, proof};
}
void negative(Counts& c) {
    const std::atomic_bool stop{false}, stopped{true};
    const Bytes source(93U, Byte{0x41}), too_large(v::maximum + 1U, Byte{0x41});
    Bytes old_out(v::fixed + source.size(), Byte{0x96}), fast_out(old_out), rank_out(old_out);
    const auto after = [&](const v::EncodeResult& old, const v::FastNoMatchResult& fast,
                           const v::ExactRankResult& candidate, Status expected) {
        counted(c, old.status == expected && identical(old, fast.selected) && identical(old, candidate.selected) &&
                       old.meta == v::Meta{} && old.written == 0U && old.work == v::Work{} &&
                       !fast.no_match_proof && zero(candidate.graph) && zero(candidate.proof) &&
                       filled(old_out, Byte{0x96}) && filled(fast_out, Byte{0x96}) &&
                       filled(rank_out, Byte{0x96}), "ENCODE_REFUSAL");
        c.encode_refused += 3U;
    };
    const auto invoke = [&](View input, std::size_t budget, const std::atomic_bool& flag, Status expected) {
        after(v::encode(input, old_out, budget, flag),
              v::encode_nomatch_fast(input, fast_out, budget, flag),
              v::encode_exact_rank_candidate(input, rank_out, budget, flag), expected);
    };
    invoke(source, v::encode_named - 1U, stop, Status::budget);
    invoke(source, v::maximum_named + 1U, stop, Status::budget);
    invoke(source, v::encode_named, stopped, Status::cancelled);
    invoke({}, v::encode_named, stop, Status::extent);
    invoke(too_large, v::encode_named, stop, Status::extent);
    after(v::encode(source, v::Mutable{old_out}.first(old_out.size() - 1U), v::encode_named, stop),
          v::encode_nomatch_fast(source, v::Mutable{fast_out}.first(fast_out.size() - 1U), v::encode_named, stop),
          v::encode_exact_rank_candidate(source, v::Mutable{rank_out}.first(rank_out.size() - 1U), v::encode_named, stop),
          Status::extent);
    after(v::encode(View{old_out}.first(source.size()), old_out, v::encode_named, stop),
          v::encode_nomatch_fast(View{fast_out}.first(source.size()), fast_out, v::encode_named, stop),
          v::encode_exact_rank_candidate(View{rank_out}.first(source.size()), rank_out, v::encode_named, stop),
          Status::alias);
}
void kat() {
    Counts c{};
    const Bytes a(92U, Byte{0x41}), b(93U, Byte{0x41});
    check(strong(a) == "8676909e9578a790f84be31fe94f4d22488f912b754ee816ba0a5c4a392305a5" &&
          strong(b) == "57f65fd8a95ff738b95dba0f1606025535e34591f1b58b00d33958093808360c", "KAT_SOURCE");
    const auto small = trial(c, a, true);
    const auto ordinary = trial(c, b);
    counted(c, zero(small.result.graph) && zero(small.result.proof) &&
                   small.result.selected.work.plan == v::PlanState::small &&
                   ordinary.result.graph.builds == 1U && ordinary.result.proof.builds == 1U &&
                   !small.no_match && !ordinary.no_match, "KAT_BOUNDARY");
    negative(c);
    check(c.full == 6U && c.slices == 18U && c.encode_refused == 21U && c.decode_refused == 3U, "KAT_COUNTS");
    check(strong(a) == "8676909e9578a790f84be31fe94f4d22488f912b754ee816ba0a5c4a392305a5" &&
          strong(b) == "57f65fd8a95ff738b95dba0f1606025535e34591f1b58b00d33958093808360c", "KAT_REPEAT");
    std::cout << "FLITZ_EXACT_RANK_R2_KAT full=" << c.full << " slices=" << c.slices
              << " encodeRefused=" << c.encode_refused << " decodeRefused=" << c.decode_refused
              << " checks=" << c.checks << " small=92 ordinary=93 exact=YES noPartial=YES finalStop=SOURCE_ONLY\n";
}
void run_case(std::size_t id) {
    Counts c{};
    const auto source = material(id);
    const auto& spec = fixtures[id];
    check(source.size() == spec.size && strong(source) == spec.strong, "FIXTURE_SHA");
    const auto output = trial(c, source);
    const auto& a = output.result;
    counted(c, row(a) == prior_rows[id], "R1_PRIOR_EXACT");
    check(c.full == 3U && c.slices == 9U && strong(source) == spec.strong, "CASE_REPEAT");
    const auto& w = a.selected.work;
    std::cout << "FLITZ_EXACT_RANK_R2_CASE id=" << id << " name=" << spec.name << " logical=" << source.size()
              << " wire=" << a.selected.written << " codec=" << static_cast<unsigned>(a.selected.meta.codec)
              << " wireSHA=" << output.wire_sha << " attempted=" << w.attempted_mask << " offered=" << w.offered_mask
              << " plan=" << static_cast<unsigned>(w.plan) << " prices=";
    for (std::size_t i = 0U; i < w.complete_price.size(); ++i)
        std::cout << (i == 0U ? "" : ",") << w.complete_price[i];
    std::cout << " prior=";
    const auto history = row(a);
    for (std::size_t i = 0U; i < history.size(); ++i)
        std::cout << (i == 0U ? "" : ",") << history[i];
    std::cout << " direct=" << w.direct_rank_queries << " linked=" << w.linked_rank_steps
              << " graphComponents=" << a.graph.pair_components_bound << " proofComponents=" << a.proof.pair_components_bound
              << " noMatch=" << (output.no_match ? 1U : 0U) << " full=" << c.full << " slices=" << c.slices
              << " checks=" << c.checks << " wireExact=YES workExact=YES sourceRepeat=YES\n";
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
    } catch (const std::exception& e) {
        std::cerr << "FLITZ_EXACT_RANK_R2_HOLD " << e.what() << '\n';
    } catch (...) {
        std::cerr << "FLITZ_EXACT_RANK_R2_HOLD UNKNOWN\n";
    }
    return 1;
}
