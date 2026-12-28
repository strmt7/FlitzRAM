// Original explicit app-owned V3 clean bridge to exact JS/JL/JT carriers.
// Exact independent original phrase Plan; no external donor closure,
// new dictionary, default, device or external supplier.
#pragma once
#include "owned_v3_record.hpp"
#include "../../decimal_lane/context_rank/cr_joint_schedule_frame.hpp"
#include "../../decimal_lane/context_rank/cr_joint_schedule_frame_oracle.hpp"
#include "../../decimal_lane/context_rank/cr_joint_literal_frame.hpp"
#include "../../decimal_lane/context_rank/cr_joint_literal_frame_oracle.hpp"
#include "../../decimal_lane/context_rank/cr_joint_tail_frame.hpp"
#include "../../decimal_lane/context_rank/cr_joint_tail_frame_oracle.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

namespace flitz::research::app_owned_v3::codec {
namespace j = flitz::research::cr_joint_schedule_frame;
namespace jo = flitz::research::cr_joint_schedule_frame_oracle;
namespace l = flitz::research::cr_joint_literal_frame;
namespace lo = flitz::research::cr_joint_literal_frame_oracle;
namespace t = flitz::research::cr_joint_tail_frame;
namespace to = flitz::research::cr_joint_tail_frame::oracle;
namespace selected = flitz::research::selected_phrase_dependencies;
namespace sp = selected::phrase;
static_assert(selected::clean, "V3 requires the explicit clean primitive compile profile.");
namespace cr = flitz::research::context_rank;
namespace co = flitz::research::context_rank_oracle;
using record::Byte;
using record::Mutable;
using record::View;
using Bytes = std::vector<Byte>;
inline constexpr std::size_t graph_named = 2U * 1024U * 1024U;
inline constexpr std::size_t plan_named = sp::plan_named_max;
inline constexpr std::size_t plan_allowance = 8U * 1024U * 1024U;
// Prospective logical named envelope: graph + conservative old Plan allowance +
// one maximum codec phase + nine max-block byte buffers + fixed 65536 owner allowance.
// The separately admitted generic offer adds at most one block during specialized proof.
// Original internal temporary vectors have logical pre-admission;
// returned vector capacity checks corroborate the qualified implementation,
// not a portable maximum on every possible allocator preallocation or RSS.
inline constexpr std::size_t temporary_named = graph_named + plan_allowance + t::named + 10U * record::maximum;
inline constexpr std::uint64_t graph_verify = 2147450880ULL;
static_assert(t::named == 6701922U && l::named == 5528056U && j::named == 3220999U && plan_named == 1847664U &&
              temporary_named == 17843042U);
inline void require(bool good) {
    if (!good)
        throw std::runtime_error("V3 codec boundary refusal");
}
inline void stop(const std::atomic_bool& cancel) {
    require(!cancel.load(std::memory_order_acquire));
}
struct Deep {
    Bytes body;
    record::Codec mode{record::Codec::jl};
    std::size_t predecessor{}, direct{}, linked{};
};
struct Ranks {
    Bytes distance;
    std::size_t direct{}, linked{};
};
[[nodiscard]] inline sp::Plan ordinary_plan(View source, const std::atomic_bool& cancel) {
    stop(cancel);
    const auto n = source.size();
    require(n > 0U && n <= record::maximum);
    const auto effort = selected::ordinary;
    const auto graph = sp::discover(source, effort,
                                    {graph_named, static_cast<std::uint64_t>(n) * effort.max_candidates,
                                     static_cast<std::uint64_t>(n) * effort.max_byte_comparisons});
    require(graph.rows.size() == n && graph.rows.capacity() == n && graph.work.named_bytes <= graph_named);
    stop(cancel);
    auto plan = sp::minimum_raw_lane_plan(source, graph.rows, {plan_named, graph_verify});
    require(plan.phrases.capacity() <= n / sp::kMinMatch && plan.phrases.size() < 16384U &&
            plan.named_bytes <= plan_named && plan.graph_verified_bytes <= graph_verify);
    stop(cancel);
    return plan;
}
// These independent rank counts have different physical meanings. Compare
// direct tag queries and linked predecessor steps against their own counts.
[[nodiscard]] inline Ranks ranks(View source, const sp::Plan& plan, const std::atomic_bool& cancel) {
    auto raw = sp::pack_raw_lanes(source, plan, {sp::kLaneRawMaximum + sizeof(sp::Lanes), source.size()});
    for (const auto& row : raw)
        require(row.capacity() <= row.size());
    const auto primary =
        cr::encode(source, {raw[0], raw[1], raw[2], raw[3]}, plan.phrases.size(), {cr::kNamed, source.size()});
    stop(cancel);
    const auto independent =
        co::encode(source, {raw[0], raw[1], raw[2], raw[3]}, plan.phrases.size(), {cr::kNamed, source.size()});
    require(primary.tags == independent.tags && primary.tail == independent.tail && primary.work == independent.work);
    Ranks result{std::move(raw[1])};
    for (auto v : primary.tags) {
        const auto rank = std::to_integer<unsigned>(v);
        if (rank >= 4U && rank < 12U) {
            ++result.direct;
            result.linked += rank - 3U;
        }
    }
    stop(cancel);
    return result;
}
template <class Restored, class Work>
inline void verify_cold(const Restored& actual, View source, const Ranks& expected, const Work& work,
                        std::size_t resolution) {
    require(actual.bytes.size() == source.size() && actual.bytes.capacity() <= source.size() &&
            std::ranges::equal(actual.bytes, source) && actual.distance_plane == expected.distance &&
            actual.distance_plane.capacity() <= expected.distance.size() && actual.work == work &&
            actual.rank_resolution_probes == resolution);
}
[[nodiscard]] inline const Ranks& ensure_ranks(View source, const sp::Plan& plan, std::optional<Ranks>& expected,
                                               const std::atomic_bool& cancel) {
    if (!expected)
        expected.emplace(ranks(source, plan, cancel));
    return *expected;
}
[[nodiscard]] inline std::optional<Deep> generic_trial(View source, const sp::Plan& plan,
                                                       std::optional<Ranks>& expected, const std::atomic_bool& cancel) {
    const auto n = source.size();
    const j::Admission limits{j::named, n, n, n};
    auto first = j::encode_phrase(source, plan, n, limits, &cancel);
    stop(cancel);
    auto second = jo::phrase(source, plan, n, limits, &cancel);
    stop(cancel);
    require(first.has_value() == second.has_value());
    if (!first)
        return std::nullopt;
    require(second && first->body == second->body && first->work == second->work &&
            first->body.capacity() == first->body.size() && second->body.capacity() == second->body.size() &&
            first->body.size() < n);
    const auto& proof = ensure_ranks(source, plan, expected, cancel);
    require(first->rank_resolution_probes == proof.direct && second->rank_resolution_probes == proof.linked);
    second.reset();
    {
        const auto cold = j::decode(first->body, j::named, n, &cancel);
        verify_cold(cold, source, proof, first->work, proof.direct);
    }
    stop(cancel);
    {
        const auto cold = jo::decode(first->body, jo::named, n, &cancel);
        verify_cold(cold, source, proof, first->work, proof.linked);
    }
    stop(cancel);
    const auto complete = first->body.size() + record::fixed;
    return Deep{std::move(first->body), record::Codec::js, complete, proof.direct, proof.linked};
}
[[nodiscard]] inline std::optional<Deep>
specialized_trial(View source, const sp::Plan& plan, std::optional<Ranks>& shared, const std::atomic_bool& cancel) {
    const auto n = source.size();
    const l::Admission jl_limits{l::named, n, n, n};
    auto first = l::encode_phrase(source, plan, n, jl_limits, &cancel);
    stop(cancel);
    auto second = lo::phrase(source, plan, n, jl_limits, &cancel);
    stop(cancel);
    require(first.has_value() == second.has_value());
    if (!first)
        return std::nullopt;
    require(second && first->body == second->body && first->work == second->work &&
            first->body.capacity() == first->body.size() && second->body.capacity() == second->body.size() &&
            first->body.size() < n);
    const auto& expected = ensure_ranks(source, plan, shared, cancel);
    require(first->rank_resolution_probes == expected.direct && second->rank_resolution_probes == expected.linked);
    second.reset();
    {
        const auto cold = l::decode(first->body, l::named, n, &cancel);
        verify_cold(cold, source, expected, first->work, expected.direct);
    }
    stop(cancel);
    {
        const auto cold = lo::decode(first->body, lo::named, n, &cancel);
        verify_cold(cold, source, expected, first->work, expected.linked);
    }
    stop(cancel);
    const auto old_complete = first->body.size() + record::fixed;
    const auto G = first->work.prior_rows.byte_stored;
    const t::Admission jt_limits{t::named, n, n, n};
    auto next = t::transcode(source, plan, first->body, old_complete, jt_limits, &cancel);
    stop(cancel);
    auto independent = to::transcode(source, plan, first->body, old_complete, jt_limits, &cancel);
    stop(cancel);
    require(next.has_value() == independent.has_value());
    if (!next)
        return Deep{std::move(first->body), record::Codec::jl, old_complete, expected.direct, expected.linked};
    require(independent && next->body == independent->body && next->work == independent->work &&
            next->body.capacity() == next->body.size() && independent->body.capacity() == independent->body.size() &&
            next->prior_complete == old_complete && independent->prior_complete == old_complete &&
            next->body.size() < first->body.size() && next->work.old_tag + next->work.old_tail == G &&
            next->work.joint_stored < G &&
            first->body.size() - next->body.size() == 16U + G - next->work.joint_stored &&
            next->rank_resolution_probes == expected.direct && independent->rank_resolution_probes == expected.linked);
    independent.reset();
    first.reset();
    {
        const auto cold = t::decode(next->body, t::named, n, &cancel);
        verify_cold(cold, source, expected, next->work, expected.direct);
    }
    stop(cancel);
    {
        const auto cold = to::decode(next->body, to::named, n, &cancel);
        verify_cold(cold, source, expected, next->work, expected.linked);
    }
    stop(cancel);
    return Deep{std::move(next->body), record::Codec::jt, old_complete, expected.direct, expected.linked};
}
[[nodiscard]] inline std::optional<Deep> trial(View source, const std::atomic_bool& cancel) {
    const auto n = source.size();
    require(n > 0U && n <= record::maximum);
    stop(cancel);
    if (n <= j::fixed)
        return std::nullopt;
    const auto plan = ordinary_plan(source, cancel);
    std::optional<Ranks> expected;
    // The generic predecessor gets its own full raw ceiling even if JL has no offer.
    auto best = generic_trial(source, plan, expected, cancel);
    stop(cancel);
    // Do not tighten JL's independent full raw ceiling using JS: its exact
    // JT successor may be smaller than either independently admitted carrier.
    auto next = specialized_trial(source, plan, expected, cancel);
    stop(cancel);
    if (next && (!best || next->body.size() < best->body.size()))
        best = std::move(next);
    next.reset();
    stop(cancel);
    return best;  // JS wins carrier ties. Outer owner independently retains old on ties.
}
template <class Decode>
inline std::size_t decode_to(View body, Mutable out, const std::atomic_bool& cancel, Decode decode, std::size_t named) {
    const auto cold = decode(body, named, out.size(), &cancel);
    require(cold.bytes.size() == out.size() && cold.bytes.capacity() <= out.size());
    stop(cancel);
    std::ranges::copy(cold.bytes, out.begin());
    return out.size();
}
inline std::size_t jl_primary(View body, Mutable out, const std::atomic_bool& cancel) {
    return decode_to(body, out, cancel, l::decode, l::named);
}
inline std::size_t jl_independent(View body, Mutable out, const std::atomic_bool& cancel) {
    return decode_to(body, out, cancel, lo::decode, lo::named);
}
inline std::size_t jt_primary(View body, Mutable out, const std::atomic_bool& cancel) {
    return decode_to(body, out, cancel, t::decode, t::named);
}
inline std::size_t jt_independent(View body, Mutable out, const std::atomic_bool& cancel) {
    return decode_to(body, out, cancel, to::decode, to::named);
}
inline std::size_t js_primary(View body, Mutable out, const std::atomic_bool& cancel) {
    return decode_to(body, out, cancel, j::decode, j::named);
}
inline std::size_t js_independent(View body, Mutable out, const std::atomic_bool& cancel) {
    return decode_to(body, out, cancel, jo::decode, jo::named);
}
inline constexpr record::Decoders decoders{
    {jl_primary, jl_independent}, {jt_primary, jt_independent}, {js_primary, js_independent}};
}  // namespace flitz::research::app_owned_v3::codec
