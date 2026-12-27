// Original complete prior Plan/RP/RPL/LC research reference factored from the
// exact fixed synthetic comparison; no product, decoder default or external
// body distribution. The optional sink observes already verified private bytes.
#pragma once

#include "../byte_rank_permutation/byte_rank_oracle.hpp"
#include "../causal_literal_rank/causal_literal_rank_oracle.hpp"
#include "lag_context_oracle.hpp"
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
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace flitz::research::lc_full_plan_reference {
namespace rp = flitz::research::byte_rank_permutation;
namespace f = flitz::research::byte_rank_frame;
namespace o = flitz::research::byte_rank_oracle;
namespace ac = flitz::research::adaptive_context;
using rp::Bytes;
using rp::View;
inline constexpr f::Admission full{rp::kNamed, rp::kMax, rp::kMax, rp::kMax};
inline void check(bool good) {
    if (!good)
        throw std::runtime_error("LC frozen synthetic fixture mismatch");
}

// Original fixture-only standard SHA-256, independent of all codec code.
// FIPS 180-4 constants/round recurrence; no dynamic padding allocation.
using Hash = std::array<std::uint32_t, 8U>;
inline constexpr std::array<std::uint32_t, 64U> K{
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};
inline void sha_block(Hash& h, View b) {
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
inline std::string sha(View b) {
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
inline constexpr std::size_t outer = 64U, cap = 65536U, graph_named = 2U * 1024U * 1024U,
                             plan_named = 8U * 1024U * 1024U, row_named = 32U * 1024U * 1024U,
                             cold_named = 2U * 1024U * 1024U;
inline constexpr std::uint64_t graph_verify = 2147450880ULL;
inline constexpr sp::FrameAdmission phrase_cap{
    {sp::kLaneRawMaximum + sizeof(sp::Lanes), cap}, row_named, cap, cold_named};
inline constexpr af::Admission adaptive_cap{af::kNamedLogicalBound, cap, cap};
inline constexpr df::Admission distance_cap{df::kNamed, cap, cap};
inline constexpr pf::Admission stripe_cap{pf::kNamed, cap, cap};
inline constexpr qf::Admission significance_cap{qf::kNamed, cap, cap};
inline constexpr cf::Admission rank_cap{cf::kNamed, cap, cap, cap};
inline constexpr sf::Admission semantic_cap{sf::kNamed, cap, cap, cap};
inline constexpr th::Admission tagged_cap{th::kNamed, cap};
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
inline std::size_t adaptive_phrase(Best& b, View plain, const sp::Plan& plan, std::size_t old, std::size_t arm) {
    return evaluate(
        b, plain, old, arm, af::encode_phrase(plain, plan, old, adaptive_cap),
        ax::phrase(plain, plan, old, adaptive_cap), [](View v) { return af::decode(v, af::kNamedLogicalBound); },
        [](View v) { return ax::decode(v, af::kNamedLogicalBound); });
}
inline std::size_t ranked_phrase(Best& b, View plain, const sp::Plan& plan, std::size_t old, std::size_t arm) {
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
inline std::size_t semantic_phrase(Best& b, View plain, const sp::Plan& plan, std::size_t old, std::size_t arm) {
    return evaluate(
        b, plain, old, arm, sf::encode_phrase(plain, plan, old, semantic_cap),
        sx::phrase(plain, plan, old, semantic_cap), [](View v) { return sf::decode(v, sf::kNamed, cap); },
        [](View v) { return sx::decode(v, sf::kNamed, cap); });
}
inline bool tagged_work(const th::Work& a, const thx::Observation& b) {
    return a.rows == b.rows && a.arithmetic == b.arithmetic && a.logical == b.logical && a.stored == b.stored &&
           a.bits == b.bits && a.predictor == b.predictor;
}
inline std::size_t tagged_direct(Best& b, View plain, std::size_t old, std::size_t arm) {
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
struct OldResult {
    Row row;
    Best incumbent;
};
inline OldResult compare_old(const Bytes& source) {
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
    return {std::move(row), std::move(retained)};
}  // all old graph, plan and temporary models destroyed before LC

namespace lc = flitz::research::lag_context;
namespace lcx = flitz::research::lag_context::oracle;
struct LCMode {
    lc::PriceRow price{};
    std::string payload_sha, wire_sha;
};
struct FullRow {
    Row prior{};
    std::size_t incumbent_arm{}, selected_arm{}, old{}, selected{};
    std::string old_sha, new_sha;
    lc::Scan screen{};
    std::array<LCMode, 2> modes{};
    std::size_t count{};
};
// Old graph/plan named limits are separately enforced by the existing
// comparator and are retired before any LC model. Conservative additional
// named allowance for the caller source, independently copied LC source,
// retained prior body and primary/oracle result vectors, plus up to two
// complete manually observed frames and small per-row receipt metadata.
inline constexpr std::size_t joint_lc_named = lc::operation_budget + 8U * lc::max_n + 4096U;
static_assert(joint_lc_named == 1776126U);
static_assert(sizeof(FullRow) + sizeof(OldResult) + 2U * sizeof(lc::Offer) <= 4096U);

inline View byte_view(const lc::Bytes& x) noexcept {
    return std::as_bytes(std::span<const std::uint8_t>{x});
}
// Optional private verified-body observation. No body is copied, emitted or
// retained by the existing fixed synthetic comparator. The caller must keep
// the source immutable, serialize this synchronous callback and discard any
// private staging if it fails. Views are valid only during the callback.
struct BodySink {
    using Emit = void (*)(void*, const FullRow&, View, View);
    void* context{};
    Emit emit{};
};
inline FullRow compare(const Bytes& source, BodySink sink = {}) {
    check((sink.context == nullptr) == (sink.emit == nullptr));
    const auto source_sha = sha(source);
    auto old = compare_old(source);
    check(sha(source) == source_sha && old.row.selected == old.incumbent.bytes.size() + outer &&
          old.row.selected_sha == sha(old.incumbent.bytes) && old.row.selected <= source.size() + outer);
    check(source.capacity() == source.size() && old.incumbent.bytes.capacity() <= lc::max_n);
    FullRow row{};
    row.prior = std::move(old.row);
    row.old = row.prior.selected;
    row.incumbent_arm = old.incumbent.index;
    row.selected_arm = row.incumbent_arm;
    row.old_sha = row.prior.selected_sha;
    row.new_sha = row.old_sha;
    row.selected = row.old;
    lc::Bytes x(source.size(), 0U);
    check(x.capacity() == source.size());
    for (std::size_t i = 0U; i < source.size(); ++i)
        x[i] = std::to_integer<std::uint8_t>(source[i]);
    check(sha(byte_view(x)) == source_sha && row.old > 64U && row.old <= 65600U);
    const auto incumbent = static_cast<std::uint32_t>(row.old);
    const auto a = lc::compare(x, incumbent, lc::operation_budget);
    const auto b = lcx::compare(x, incumbent, lc::operation_budget);
    check(a.screen == b.screen && a.rows == b.rows && a.count == b.count && a.selectedComplete == b.selectedComplete &&
          a.wire == b.wire);
    check(a.count <= 2U && a.wire.capacity() <= lc::max_n && b.wire.capacity() <= lc::max_n);
    row.screen = a.screen;
    row.count = a.count;
    auto earliest = incumbent;
    std::size_t winner = 2U;
    for (std::size_t i = 0U; i < a.count; ++i) {
        auto& m = row.modes[i];
        m.price = a.rows[i];
        check(m.price.lag == a.screen.selected.lag[i] && m.price.body == m.price.payloadBytes + 44U &&
              m.price.complete == m.price.body + 64U &&
              m.price.offered == (m.price.complete < incumbent && m.price.body < x.size()));
        if (!m.price.offered)
            continue;
        // Exact full-frame observation for every strict offer, not just
        // the selected result; no fabricated hash for a count-only row.
        const auto p = lc::encode_raw(x, m.price.lag, m.price.payloadBytes);
        const auto q = lcx::encode_raw(x, m.price.lag, m.price.payloadBytes);
        check(p.retained && q.retained && p.bits == m.price.bits && p.bytes == m.price.payloadBytes &&
              p.work == m.price.work && p.work == q.work && p.payload == q.payload &&
              p.payload.capacity() <= lc::max_n && q.payload.capacity() <= lc::max_n);
        const auto frame = lc::pack(x, p), independent = lcx::pack(x, q);
        check(frame == independent && frame.size() == m.price.body && frame.capacity() <= lc::max_n &&
              independent.capacity() <= lc::max_n);
        m.payload_sha = sha(byte_view(p.payload));
        m.wire_sha = sha(byte_view(frame));
        {
            const auto restored = lc::cold_frame(independent, lc::operation_budget);
            check(restored.source == x && restored.work == m.price.work);
        }
        {
            const auto restored = lcx::cold_frame(frame, lc::operation_budget);
            check(restored.source == x && restored.work == m.price.work);
        }
        if (m.price.complete < earliest) {
            earliest = m.price.complete;
            winner = i;
        }
    }
    check(a.selectedComplete == earliest && earliest <= incumbent);
    if (winner == 2U) {
        check(a.wire.empty() && earliest == incumbent && row.selected_arm == row.incumbent_arm);
    } else {
        check(!a.wire.empty() && a.wire.size() + 64U == earliest &&
              sha(byte_view(a.wire)) == row.modes[winner].wire_sha);
        row.selected = earliest;
        row.selected_arm = 17U;
        row.new_sha = row.modes[winner].wire_sha;
        // Equal complete new price is never a successor offer. Both
        // independent arms repeat the count-only strict decision.
        const auto tie = lc::compare(x, earliest, lc::operation_budget);
        const auto tie_o = lcx::compare(x, earliest, lc::operation_budget);
        check(tie.wire.empty() && tie_o.wire.empty() && tie.selectedComplete == earliest &&
              tie_o.selectedComplete == earliest && tie.rows == tie_o.rows && tie.screen == row.screen &&
              tie_o.screen == row.screen);
    }
    check(sha(source) == source_sha && sha(byte_view(x)) == source_sha && sha(old.incumbent.bytes) == row.old_sha &&
          row.selected <= row.old && (row.selected < row.old) == (row.selected_arm == 17U));
    if (row.selected == row.old)
        check(row.new_sha == row.old_sha && row.selected_arm == row.incumbent_arm);
    if (sink.emit != nullptr) {
        const View old_body{old.incumbent.bytes};
        const auto new_body = winner == 2U ? old_body : byte_view(a.wire);
        check(old_body.size() + outer == row.old && new_body.size() + outer == row.selected &&
              sha(old_body) == row.old_sha && sha(new_body) == row.new_sha);
        if (winner == 2U)
            check(std::ranges::equal(old_body, new_body));
        sink.emit(sink.context, row, old_body, new_body);
        check(sha(source) == source_sha && sha(old_body) == row.old_sha && sha(new_body) == row.new_sha);
    }
    return row;
}
}  // namespace flitz::research::lc_full_plan_reference
