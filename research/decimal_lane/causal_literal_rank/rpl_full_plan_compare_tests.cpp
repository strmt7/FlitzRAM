// Original synthetic-only RPL versus full strongest prior Plan plus RP direct.
// New twelve source recipes fixed before any metric; no natural data or product/default.
#include "byte_rank_oracle.hpp"
#include "causal_literal_rank_oracle.hpp"
#include "lexical_substitution_reference.hpp"
#include "../adaptive_context/adaptive_context_frame_oracle.hpp"
#include "../distance_class/distance_class_frame_oracle.hpp"
#include "../distance_tail_stripe/distance_tail_stripe_frame_oracle.hpp"
#include "../tail_significance/tail_significance_frame_oracle.hpp"
#include "../context_rank/context_rank_frame_oracle.hpp"
#include "../semantic_literal/semantic_literal_frame_oracle.hpp"
#include "../adaptive_surrogate_plan/adaptive_surrogate_plan_large_oracle.hpp"
#include "../tagged_context/tagged_direct_frame.hpp"
#include "../tagged_context/tagged_direct_frame_oracle.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace rp = flitz::research::byte_rank_permutation;
namespace f = flitz::research::byte_rank_frame;
namespace o = flitz::research::byte_rank_oracle;
namespace ac = flitz::research::adaptive_context;
using rp::Bytes;
using rp::View;
constexpr f::Admission full{rp::kNamed, rp::kMax, rp::kMax, rp::kMax};
void check(bool good) {
    if (!good)
        throw std::runtime_error("RPL frozen synthetic fixture mismatch");
}

// Original fixture-only standard SHA-256, independent of all codec code.
// FIPS 180-4 constants/round recurrence; no dynamic padding allocation.
using Hash = std::array<std::uint32_t, 8U>;
constexpr std::array<std::uint32_t, 64U> K{
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};
void sha_block(Hash& h, View b) {
    check(b.size() == 64U);
    std::array<std::uint32_t, 64U> w{};
    for (std::size_t i = 0U; i < 16U; ++i)
        for (std::size_t j = 0U; j < 4U; ++j)
            w[i] = w[i] * 256U + std::to_integer<std::uint32_t>(b[i * 4U + j]);
    for (std::size_t i = 16U; i < w.size(); ++i) {
        const auto x = w[i - 15U], y = w[i - 2U];
        const auto p = std::rotr(x, 7) ^ std::rotr(x, 18) ^ (x >> 3U);
        const auto q = std::rotr(y, 17) ^ std::rotr(y, 19) ^ (y >> 10U);
        w[i] = w[i - 16U] + p + w[i - 7U] + q;
    }
    auto v = h;
    for (std::size_t i = 0U; i < K.size(); ++i) {
        const auto a = v[0], b0 = v[1], c = v[2], d = v[3], e = v[4], ff = v[5], g = v[6];
        const auto s1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
        const auto ch = (e & ff) ^ (~e & g);
        const auto t1 = v[7] + s1 + ch + K[i] + w[i];
        const auto s0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
        const auto maj = (a & b0) ^ (a & c) ^ (b0 & c);
        v = {t1 + s0 + maj, a, b0, c, d + t1, e, ff, g};
    }
    for (std::size_t i = 0U; i < h.size(); ++i)
        h[i] += v[i];
}
std::string sha(View b) {
    check(b.size() <= ac::kMaxWireBytes + 44U);
    Hash h{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU, 0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    std::size_t p = 0U;
    while (b.size() - p >= 64U) {
        sha_block(h, b.subspan(p, 64U));
        p += 64U;
    }
    std::array<std::byte, 128U> last{};
    const auto remain = b.size() - p;
    std::ranges::copy(b.subspan(p), last.begin());
    last[remain] = std::byte{0x80};
    const auto extent = remain <= 55U ? 64U : 128U;
    const auto bits = static_cast<std::uint64_t>(b.size()) * 8U;
    for (std::size_t j = 0U; j < 8U; ++j)
        last[extent - 1U - j] = static_cast<std::byte>((bits >> static_cast<unsigned>(8U * j)) & 255U);
    sha_block(h, View{last}.first(64U));
    if (extent == 128U)
        sha_block(h, View{last}.subspan(64U));
    constexpr std::string_view hex = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (auto v : h)
        for (unsigned j = 8U; j != 0U; --j)
            out.push_back(hex[(v >> (4U * (j - 1U))) & 15U]);
    return out;
}

struct Kat {
    std::size_t recipe, extent;
    std::uint32_t seed;
    std::string_view source;
};
constexpr std::array<Kat, 12U> kats{{
    {0U, 65536U, 0xe74163a9U, "ad4bb33a46d0f62c136ce45779c4b7dd8c49d60920676820f1666892cb5016d9"},
    {1U, 32768U, 0x00000000U, "f5d78b760f08afaa0b622b223fc32ac79f994e40525e7d4f979fed01c16b0eda"},
    {2U, 65536U, 0x00000000U, "c1a3013d022d36743b8fae782b03cfc919465e313edb6fa4e509fcbfff3a12c7"},
    {3U, 65536U, 0x4ab35e17U, "821871d28d5ecb9f3e49ab11c83f6168ab3ca534dd0b50aeb749284189da846e"},
    {4U, 32768U, 0x6fd315b9U, "2b872971320bb0417f97774a0598585f811f23e7135f65db72df27a38352208c"},
    {5U, 49152U, 0xc96a462fU, "ae0dc7ae31e90770d49a358dcf7be09b7a96067ce3574ea684285f99df4e5721"},
    {6U, 65536U, 0x7b2de1a3U, "5af9d57c322f258bc5682547704b9d33fb5b431717d8c01cb51686923e3ccd0f"},
    {7U, 65536U, 0x81d44719U, "96a78d4cbf8515de4b54173fdf3f7f3edbcfbf9efa7fa07aab7f93c71b49f7a4"},
    {8U, 32768U, 0x111f76b9U, "f16c1ff3ba24b301b998ab9d4a6ce0be45d6134e647b0be9ac1d154d4e884e52"},
    {9U, 65536U, 0xf4c26d33U, "fe84b536777237f69d11a8ef32c6f5946ddbbf757f4402685cbed8da29bfbdb3"},
    {10U, 49152U, 0xb7e12a59U, "dfcfb55df34fb2d4d45f02109cd299f8a1547f55e055933884f680ac79f39f9d"},
    {11U, 65536U, 0x583fae21U, "eba434c4c7cb28f94d2c06eddf1e20071b404531e4840ff6c4e0ae975814b476"},
}};
std::uint32_t rng(std::uint32_t& x) {
    x ^= x << 13U;
    x ^= x >> 17U;
    x ^= x << 5U;
    return x;
}
std::uint32_t mix(std::uint32_t x) {
    x = (x ^ (x >> 16U)) * 0x6d2b79f5U;
    x = (x ^ (x >> 15U)) * 0x85ebca77U;
    return x ^ (x >> 13U);
}
Bytes make(const Kat& k) {
    check(k.recipe < kats.size());
    Bytes out(k.extent);
    auto state = k.seed;
    std::size_t p = 0U;
    constexpr std::array<std::uint32_t, 11U> motif{37U, 149U, 8U, 219U, 72U, 93U, 0U, 254U, 62U, 171U, 13U};
    constexpr std::array<std::uint32_t, 8U> marker{0x52U, 0x45U, 0x43U, 0x2dU, 0x31U, 0x3aU, 0x20U, 0x7bU};
    constexpr std::array<std::uint32_t, 12U> prior{0x19U, 0xc6U, 0x02U, 0xaeU, 0x71U, 0x44U,
                                                   0xd1U, 0x8cU, 0x5eU, 0x6aU, 0x12U, 0xb0U};
    auto push = [&](std::uint32_t x) {
        if (p < out.size())
            out[p++] = static_cast<std::byte>(x & 255U);
    };
    auto text = [&](std::string_view s) {
        for (auto c : s)
            push(static_cast<unsigned char>(c));
    };
    auto at = [&](std::size_t i) { return std::to_integer<std::uint32_t>(out[i]); };
    if (k.recipe == 0U) {
        while (p < out.size())
            push(rng(state));
    } else if (k.recipe == 1U) {
        std::ranges::fill(out, std::byte{0x9b});
        p = out.size();
    } else if (k.recipe == 2U) {
        while (p < out.size())
            push(motif[p % motif.size()]);
    } else if (k.recipe == 3U) {
        for (std::uint32_t row = 0U; p < out.size(); ++row) {
            for (auto v : marker)
                push(v);
            auto a = (row + 0x35U) & 255U, b = (row * 7U + 0xabU) & 255U;
            for (unsigned j = 0U; j < 24U; ++j) {
                const auto v = (mix(a * 257U + b + 0x12df5831U) & 63U) ^ ((rng(state) & 7U) == 0U ? 0x17U : 0U);
                push(v);
                a = b;
                b = v;
            }
        }
    } else if (k.recipe == 4U) {
        while (p < out.size()) {
            for (std::size_t i = 0U; i < 24U; ++i)
                push(prior[i % prior.size()]);
            auto a = prior[10U], b = prior[11U];
            for (unsigned j = 0U; j < 40U; ++j) {
                const auto v = (mix((a << 8U) | b) & 127U) ^ ((rng(state) & 3U) == 0U ? 0x21U : 0U);
                push(v);
                a = b;
                b = v;
            }
        }
    } else if (k.recipe == 5U) {
        for (std::uint32_t row = 0U; p < out.size(); ++row) {
            const auto t = rng(state) % 100000U;
            const auto v = rng(state) % 1024U;
            const auto w = row % 19U;
            text(std::string("event {serial=") + std::to_string(t) + ";value=" + std::to_string(v) +
                 ";class=" + std::to_string(w) + ";valid=" + (row % 5U != 0U ? "yes" : "no") + "}\n");
        }
    } else if (k.recipe == 6U) {
        for (std::uint32_t row = 0U; p < out.size(); ++row) {
            const auto v = row * 17U + ((rng(state) & 7U) == 0U ? (rng(state) & 31U) : 0U);
            for (auto x :
                 std::array<std::uint32_t, 16U>{0xc1U, 0x51U, 0x10U, 0x08U, row, row >> 8U, v, v >> 8U, v >> 16U,
                                                v >> 24U, row % 3U, 0x5aU, 0x5aU, 0U, 0U, mix(v ^ 0x913b1dadU) & 7U})
                push(x);
        }
    } else if (k.recipe == 7U) {
        std::array<std::uint32_t, 128U> base{};
        for (std::uint32_t i = 0U; i < base.size(); ++i)
            base[i] = mix(i + 0x9ef12711U) & 255U;
        for (std::uint32_t row = 0U; p < out.size(); ++row)
            for (std::uint32_t i = 0U; i < base.size(); ++i) {
                auto x = base[i];
                if (i == 17U || i == 41U || i == 83U || i == 111U)
                    x ^= (mix(row * 257U + i) & 31U) ^ ((rng(state) & 15U) == 0U ? 0x80U : 0U);
                push(x);
            }
    } else if (k.recipe == 8U) {
        for (std::uint32_t row = 0U; p < out.size(); ++row) {
            for (std::size_t i = 0U; i < 48U; ++i)
                push(prior[i % prior.size()]);
            auto a = prior[10U], b = prior[11U];
            for (unsigned j = 0U; j < 16U; ++j) {
                const auto x = (mix((a << 8U) | b | ((row & 7U) << 16U)) & 31U) ^ ((rng(state) & 7U) == 0U ? 1U : 0U);
                push(x);
                a = b;
                b = x;
            }
        }
    } else if (k.recipe == 9U) {
        for (std::size_t row = 0U; p < out.size(); ++row) {
            const auto start = (row * 3U) % motif.size();
            for (std::size_t i = 0U; i < 55U; ++i)
                push(motif[(start + i) % motif.size()]);
            auto a = motif[(start + 53U) % motif.size()], b = motif[(start + 54U) % motif.size()];
            for (unsigned j = 0U; j < 9U; ++j) {
                const auto x = (mix(a * 257U + b + 0x358a91c7U) & 31U) ^ ((rng(state) & 15U) == 0U ? 3U : 0U);
                push(x);
                a = b;
                b = x;
            }
        }
    } else if (k.recipe == 10U) {
        while (p < out.size()) {
            const auto regime = (p / 4096U) % 4U;
            std::uint32_t x = 0U;
            if (regime == 0U)
                x = marker[p % marker.size()];
            else if (regime == 1U)
                x = (mix((p != 0U ? at(p - 1U) : 0U) + 0x2c71d8afU) & 63U) ^ ((rng(state) & 7U) == 0U ? 7U : 0U);
            else if (regime == 2U)
                x = p % 64U < 48U ? prior[p % prior.size()] : rng(state);
            else
                x = (mix((p != 0U ? at(p - 1U) : 0U) ^ (p >= 2U ? at(p - 2U) << 8U : 0U)) & 15U) ^
                    ((rng(state) & 3U) == 0U ? 1U : 0U);
            push(x);
        }
    } else if (k.recipe == 11U) {
        while (p < out.size()) {
            for (unsigned i = 0U; i < 32U; ++i)
                push(0U);
            text("status/changed:");
            std::uint32_t a = 0x65U, b = 0x64U;
            for (unsigned j = 0U; j < 17U; ++j) {
                const auto x = (mix(a * 257U + b + 0x7ba61123U) & 63U) ^ ((rng(state) & 7U) == 0U ? 0x11U : 0U);
                push(x);
                a = b;
                b = x;
            }
        }
    } else
        throw std::runtime_error("RPL source recipe");
    check(p == out.size());
    return out;
}

namespace sp = flitzzip::research::self_phrase;
namespace lex = flitzzip::research::lexical;
namespace af = flitz::research::adaptive_frame;
namespace ax = flitz::research::adaptive_frame_oracle;
namespace df = flitz::research::distance_class_frame;
namespace dx = flitz::research::distance_class_frame_oracle;
namespace pf = flitz::research::distance_tail_stripe_frame;
namespace px = flitz::research::distance_tail_stripe_frame_oracle;
namespace qf = flitz::research::tail_significance_frame;
namespace qx = flitz::research::tail_significance_frame_oracle;
namespace cf = flitz::research::context_rank_frame;
namespace cx = flitz::research::context_rank_frame_oracle;
namespace sf = flitz::research::semantic_literal_frame;
namespace sx = flitz::research::semantic_literal_frame_oracle;
namespace ap = flitz::research::adaptive_surrogate_plan;
namespace apx = flitz::research::adaptive_surrogate_plan_large_oracle;
namespace th = flitz::research::tagged_direct_frame;
namespace thx = flitz::research::tagged_direct_oracle;
constexpr std::size_t outer = 64U, cap = 65536U, graph_named = 2U * 1024U * 1024U, plan_named = 8U * 1024U * 1024U,
                      row_named = 32U * 1024U * 1024U, cold_named = 2U * 1024U * 1024U;
constexpr std::uint64_t graph_verify = 2147450880ULL;
constexpr sp::FrameAdmission phrase_cap{{sp::kLaneRawMaximum + sizeof(sp::Lanes), cap}, row_named, cap, cold_named};
constexpr af::Admission adaptive_cap{af::kNamedLogicalBound, cap, cap};
constexpr df::Admission distance_cap{df::kNamed, cap, cap};
constexpr pf::Admission stripe_cap{pf::kNamed, cap, cap};
constexpr qf::Admission significance_cap{qf::kNamed, cap, cap};
constexpr cf::Admission rank_cap{cf::kNamed, cap, cap, cap};
constexpr sf::Admission semantic_cap{sf::kNamed, cap, cap, cap};
constexpr th::Admission tagged_cap{th::kNamed, cap};
struct Best {
    Bytes bytes;
    std::size_t index{};
    void keep(View candidate, std::size_t arm) {
        if (candidate.size() < bytes.size()) {
            bytes.assign(candidate.begin(), candidate.end());
            index = arm;
        }
    }
};
template <class Opt, class Decode, class DecodeOracle>
std::size_t evaluate(Best& best, View plain, std::size_t old, std::size_t arm, const Opt& primary, const Opt& oracle,
                     Decode cold, DecodeOracle independent) {
    check(primary.has_value() == oracle.has_value());
    if (!primary)
        return 0U;
    check(primary->body == oracle->body && primary->work == oracle->work && primary->body.size() < old);
    const auto a = cold(primary->body), b = independent(primary->body);
    check(std::ranges::equal(a.bytes, plain) && std::ranges::equal(b.bytes, plain) && a.work == b.work &&
          a.work == primary->work);
    best.keep(primary->body, arm);
    return primary->body.size() + outer;
}
std::size_t adaptive_phrase(Best& b, View plain, const sp::Plan& plan, std::size_t old, std::size_t arm) {
    return evaluate(
        b, plain, old, arm, af::encode_phrase(plain, plan, old, adaptive_cap),
        ax::phrase(plain, plan, old, adaptive_cap), [](View v) { return af::decode(v, af::kNamedLogicalBound); },
        [](View v) { return ax::decode(v, af::kNamedLogicalBound); });
}
std::size_t ranked_phrase(Best& b, View plain, const sp::Plan& plan, std::size_t old, std::size_t arm) {
    const auto a = cf::encode_phrase(plain, plan, old, rank_cap), o0 = cx::phrase(plain, plan, old, rank_cap);
    check(a.has_value() == o0.has_value());
    if (!a)
        return 0U;
    const auto p = cf::decode(a->body, cf::kNamed, cap), q = cx::decode(a->body, cf::kNamed, cap);
    const auto lanes = sp::pack_raw_lanes(plain, plan, phrase_cap.packing);
    check(a->body == o0->body && a->work == o0->work && p.work == q.work && p.work == a->work &&
          p.distance_plane == lanes[1U] && q.distance_plane == lanes[1U] && std::ranges::equal(p.bytes, plain) &&
          std::ranges::equal(q.bytes, plain) && a->body.size() < old);
    b.keep(a->body, arm);
    return a->body.size() + outer;
}
std::size_t semantic_phrase(Best& b, View plain, const sp::Plan& plan, std::size_t old, std::size_t arm) {
    return evaluate(
        b, plain, old, arm, sf::encode_phrase(plain, plan, old, semantic_cap),
        sx::phrase(plain, plan, old, semantic_cap), [](View v) { return sf::decode(v, sf::kNamed, cap); },
        [](View v) { return sx::decode(v, sf::kNamed, cap); });
}
bool tagged_work(const th::Work& a, const thx::Observation& b) {
    return a.rows == b.rows && a.arithmetic == b.arithmetic && a.logical == b.logical && a.stored == b.stored &&
           a.bits == b.bits && a.predictor == b.predictor;
}
std::size_t tagged_direct(Best& b, View plain, std::size_t old, std::size_t arm) {
    const auto a = th::encode(plain, old, tagged_cap);
    const auto o0 = thx::encode(plain, old, th::kNamed, cap);
    check(a.has_value() == o0.has_value());
    if (!a)
        return 0U;
    const auto p = th::decode(a->body, th::kNamed);
    const auto q = thx::decode(a->body, th::kNamed);
    check(a->body == o0->body && tagged_work(a->work, o0->work) && tagged_work(p.work, q.work) && p.work == a->work &&
          std::ranges::equal(p.bytes, plain) && std::ranges::equal(q.bytes, plain) && a->body.size() < old);
    b.keep(a->body, arm);
    return a->body.size() + outer;
}
struct Row {
    std::array<std::size_t, 14U>
        prices{};  // raw, lexical baseline/chosen, SP, A direct/phrase, D/P/Q, CR/SL, three R arms
    std::size_t th_price{}, plan_size{}, plan_arm{}, rp_price{}, rp_model{}, old_size{}, selected{}, old_arm{},
        ordinary_count{}, alternate_count{}, rpl_price{}, literal{}, mode{};
    std::string plan_sha, incumbent_sha, selected_sha;
};
Row compare(const Bytes& source) {
    const auto n = source.size();
    check(n > 0U && n <= cap);
    Row row{};
    Best retained{source, 0U};
    row.prices[0U] = n + outer;
    {
        const auto choice = lex::encode(source, 9U), repeat = lex::encode(source, 9U);
        check(choice.baseline == repeat.baseline && choice.chosen == repeat.chosen && choice.tried == repeat.tried &&
              lex::decode(choice.baseline) == source && lex::decode(choice.chosen) == source);
        row.prices[1U] = choice.baseline.size() + outer;
        row.prices[2U] = choice.chosen.size() + outer;
        retained.keep(choice.baseline, 1U);
        retained.keep(choice.chosen, 2U);
    }
    const auto effort = sp::kEfforts[8U];
    const auto graph = sp::discover(source, effort,
                                    {graph_named, static_cast<std::uint64_t>(n) * effort.max_candidates,
                                     static_cast<std::uint64_t>(n) * effort.max_byte_comparisons});
    const auto plan = sp::minimum_raw_lane_plan(source, graph.rows, {plan_named, graph_verify});
    row.ordinary_count = plan.phrases.size();
    {
        sp::FrameWork a{}, b{};
        const auto scalar = sp::encode_scalar_candidate(source, plan, 30U, n, phrase_cap, &a);
        const auto cpu = sp::encode_cpu_candidate(source, plan, 30U, n, phrase_cap, &b);
        check(scalar == cpu && a.raw_lane_bytes == b.raw_lane_bytes && a.selected_body_bytes == b.selected_body_bytes &&
              a.row_trials == b.row_trials && a.row_wins == b.row_wins);
        if (scalar) {
            check(scalar->size() < n && sp::decode_frame(*scalar, cold_named) == source);
            row.prices[3U] = scalar->size() + outer;
            retained.keep(*scalar, 3U);
        }
    }
    const auto original_cap = retained.bytes.size();
    row.prices[4U] = evaluate(
        retained, source, original_cap, 4U, af::encode_direct(source, original_cap, adaptive_cap),
        ax::direct(source, original_cap, adaptive_cap), [](View v) { return af::decode(v, af::kNamedLogicalBound); },
        [](View v) { return ax::decode(v, af::kNamedLogicalBound); });
    row.prices[5U] = adaptive_phrase(retained, source, plan, original_cap, 5U);
    const auto adaptive_old = retained.bytes.size();
    row.prices[6U] = evaluate(
        retained, source, adaptive_old, 6U, df::encode_phrase(source, plan, adaptive_old, distance_cap),
        dx::phrase(source, plan, adaptive_old, distance_cap), [](View v) { return df::decode(v, df::kNamed); },
        [](View v) { return dx::decode(v, df::kNamed); });
    const auto distance_old = retained.bytes.size();
    row.prices[7U] = evaluate(
        retained, source, distance_old, 7U, pf::encode_phrase(source, plan, distance_old, stripe_cap),
        px::phrase(source, plan, distance_old, stripe_cap), [](View v) { return pf::decode(v, pf::kNamed); },
        [](View v) { return px::decode(v, pf::kNamed); });
    row.prices[8U] = evaluate(
        retained, source, distance_old, 8U, qf::encode_phrase(source, plan, distance_old, significance_cap),
        qx::phrase(source, plan, distance_old, significance_cap), [](View v) { return qf::decode(v, qf::kNamed); },
        [](View v) { return qx::decode(v, qf::kNamed); });
    const auto stripe_old = retained.bytes.size();
    row.prices[9U] = ranked_phrase(retained, source, plan, stripe_old, 9U);
    row.prices[10U] = semantic_phrase(retained, source, plan, stripe_old, 10U);
    // R uses the original immutable graph and a distinct alternate Plan.
    // The three R arms all receive exactly the same retained old incumbent.
    const auto r_old = retained.bytes.size();
    {
        constexpr ap::Admission a{apx::max_named, graph_verify};
        const auto p = ap::minimum(source, graph.rows, a);
        const auto q = apx::minimum(source, graph.rows, a);
        check(p.score == q.score && p.plan.phrases == q.phrases && p.plan.raw_lane_price == q.raw &&
              p.plan.named_bytes <= a.named_bytes && q.named <= a.named_bytes &&
              p.plan.graph_verified_bytes == q.verified && p.predictor == q.predictor &&
              p.tree.queries == q.tree.queries && p.tree.query_nodes == q.tree.query_nodes &&
              p.tree.updates == q.tree.updates && p.tree.update_nodes == q.tree.update_nodes);
        row.alternate_count = p.plan.phrases.size();
        row.prices[11U] = adaptive_phrase(retained, source, p.plan, r_old, 11U);
        row.prices[12U] = ranked_phrase(retained, source, p.plan, r_old, 12U);
        row.prices[13U] = semantic_phrase(retained, source, p.plan, r_old, 13U);
    }
    const auto before_th = retained.bytes.size();
    row.th_price = tagged_direct(retained, source, before_th, 14U);
    row.plan_arm = retained.index;
    row.plan_size = retained.bytes.size() + outer;
    row.plan_sha = sha(retained.bytes);
    const auto old = retained.bytes.size();
    const auto p = f::encode(source, old, full), q = o::encode(source, old, full);
    check(p.has_value() == q.has_value());
    if (p) {
        check(p->body == q->body && p->work.same_state(q->work) && p->body.size() < old &&
              f::decode(p->body, rp::kNamed, cap).bytes == source &&
              o::decode(p->body, rp::kNamed, cap).bytes == source && !f::encode(source, p->body.size(), full) &&
              !o::encode(source, p->body.size(), full));
        row.rp_model = p->work.model;
        row.rp_price = p->body.size() + outer;
        retained.keep(p->body, 15U);
    }
    row.old_arm = retained.index;
    row.old_size = retained.bytes.size() + outer;
    row.incumbent_sha = sha(retained.bytes);
    check(row.old_size <= row.plan_size && (row.old_size < row.plan_size) == (row.rp_model != 0U));
    if (row.rp_model == 0U)
        check(row.old_arm == row.plan_arm && row.incumbent_sha == row.plan_sha);
    // New RPL only the same ordinary Plan and exact retained strongest prior
    // incumbent including RP. Never substitute the alternative R Plan.
    namespace rl = flitz::research::causal_literal_rank;
    namespace rx = flitz::research::causal_literal_rank_oracle;
    constexpr rl::Admission rpl_cap{rl::kNamed, cap, cap, cap};
    const auto ceiling = retained.bytes.size();
    const auto rank0 = rl::encode_phrase(source, plan, ceiling, rpl_cap);
    const auto rank1 = rx::encode_phrase(source, plan, ceiling, rpl_cap);
    check(rank0.has_value() == rank1.has_value());
    if (rank0) {
        const auto restore = rl::decode(rank0->body, rl::kNamed, cap);
        const auto independently = rx::decode(rank1->body, rl::kNamed, cap);
        const auto lanes = sp::pack_raw_lanes(source, plan, phrase_cap.packing);
        check(rank0->body == rank1->body && rank0->work.same_state(rank1->work) &&
              rank0->work.same_state(restore.work) && rank1->work.same_state(independently.work) &&
              restore.bytes == source && independently.bytes == source && restore.distance_plane == lanes[1U] &&
              independently.distance_plane == lanes[1U] && rank0->body.size() < ceiling && plan.phrases.size() > 0U &&
              (rank0->work.mode == 2U || rank0->work.mode == 3U) && rank0->work.literal == lanes[3U].size() &&
              rank0->work.literal + rank0->work.match == n &&
              !rl::encode_phrase(source, plan, rank0->body.size(), rpl_cap) &&
              !rx::encode_phrase(source, plan, rank0->body.size(), rpl_cap));
        row.mode = rank0->work.mode;
        row.literal = rank0->work.literal;
        row.rpl_price = rank0->body.size() + outer;
        retained.keep(rank0->body, 16U);
    }
    row.selected = retained.bytes.size() + outer;
    row.selected_sha = sha(retained.bytes);
    check(row.selected <= row.old_size && (row.selected < row.old_size) == (row.mode != 0U));
    if (row.mode == 0U)
        check(retained.index == row.old_arm && row.selected_sha == row.incumbent_sha);
    return row;
}
}  // namespace
int main() {
    try {
        std::size_t logical = 0U, plan_total = 0U, old_total = 0U, new_total = 0U, wins = 0U, eligible = 0U;
        check(sha({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        // Verify all frozen bodies before any metric, not just row-local.
        for (const auto& k : kats) {
            const auto body = make(k);
            check(body.size() == k.extent && sha(body) == k.source);
            logical += body.size();
        }
        check(logical == 655360U);
        for (const auto& k : kats) {
            const auto body = make(k);
            check(sha(body) == k.source);
            const auto row = compare(body);
            plan_total += row.plan_size;
            old_total += row.old_size;
            new_total += row.selected;
            wins += static_cast<std::size_t>(row.selected < row.old_size);
            eligible += static_cast<std::size_t>((row.old_size - row.selected) * 100U >= 2U * row.old_size);
            std::printf("RPL_FULL_ROW ordinal=%zu logical=%zu source=%s prices=", k.recipe + 1U, body.size(),
                        sha(body).c_str());
            for (const auto price : row.prices)
                std::printf("%zu,", price);
            std::printf(" th=%zu plan_arm=%zu plan=%zu rp=%zu rp_model=%zu old_arm=%zu old=%zu rpl=%zu new=%zu "
                        "mode=%zu literal=%zu ordinary=%zu alternate=%zu plan_sha=%s old_sha=%s new_sha=%s\n",
                        row.th_price, row.plan_arm, row.plan_size, row.rp_price, row.rp_model, row.old_arm,
                        row.old_size, row.rpl_price, row.selected, row.mode, row.literal, row.ordinary_count,
                        row.alternate_count, row.plan_sha.c_str(), row.incumbent_sha.c_str(), row.selected_sha.c_str());
        }
        check(plan_total >= old_total && old_total >= new_total && old_total != 0U);
        const bool passed = eligible >= 3U && (old_total - new_total) * 100U >= 2U * old_total;
        std::printf("RAM_RPL_FULL_PLAN_COMPARE_R1 PASS synthetic=12 logical=%zu prior_plan=%zu old_with_rp=%zu "
                    "selected=%zu wins=%zu eligible2pct=%zu gate=%s cold=YES independent=YES natural=NO device=NO\n",
                    logical, plan_total, old_total, new_total, wins, eligible, passed ? "PASS" : "HOLD");
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "RAM_RPL_FULL_PLAN_COMPARE_R1 HOLD %s\n", e.what());
        return 2;
    }
}
