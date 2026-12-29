// Original private exact-rank research translation unit.
// Intentionally includes the exact old V1 implementation once, to reuse its
// otherwise private composition helpers without altering any maintained API.
// This TU must never be linked beside the maintained V1 implementation.
#include "block_codec_v1.cpp"
#include "block_codec_v1_exact_rank_candidate.hpp"

namespace flitz::codec::v1 {
namespace {
// Private research-only exact-rank alternative. Old encoders and decoder
// above/below are unchanged; no default dispatch, format or codec addition.
namespace ranked = flitz::research::owned_exact_rank_r1;
static_assert(graph_named + ranked::named_max + sp::plan_named_max <= graph_named + plan_allowance);
static_assert(sizeof(ExactRankResult) + sizeof(ranked::Discovery) + sizeof(ranked::VerifiedPlan) < 8192U);
[[nodiscard]] sp::Plan make_plan_exact_rank(View input, Work& work, ExactRankResult& evidence, Cancel cancel) {
    stop(cancel);
    const auto n = input.size();
    constexpr auto effort = profile::ordinary;
    const auto max_candidates = static_cast<std::uint64_t>(n) * effort.max_candidates;
    const auto max_comparisons = static_cast<std::uint64_t>(n) * effort.max_byte_comparisons;
    const auto discovery = ranked::discover(input, effort, {graph_named, max_candidates, max_comparisons},
                                            ranked::named_max);
    // The rank index has retired before discovery returns.
    const auto& graph = discovery.graph;
    need(graph.rows.size() == n && graph.rows.capacity() == n && graph.work.named_bytes <= graph_named &&
         graph.work.candidates <= max_candidates && graph.work.comparisons <= max_comparisons);
    evidence.graph = discovery.rank;
    work.graph_candidates = graph.work.candidates;
    work.graph_comparisons = graph.work.comparisons;
    stop(cancel);
    auto verified = ranked::verify_plan(input, graph.rows, {sp::plan_named_max, sp::verify_max}, ranked::named_max);
    // Verification's independent fresh index retires before the old optimizer.
    const auto& plan = verified.plan;
    need(plan.phrases.size() <= plan.phrases.capacity() && plan.phrases.capacity() <= n / sp::kMinMatch &&
         plan.phrases.size() < 16384U && plan.named_bytes <= sp::plan_named_max &&
         plan.graph_verified_bytes <= sp::verify_max);
    evidence.proof = verified.rank;
    work.graph_verified = plan.graph_verified_bytes;
    work.phrases = static_cast<std::uint32_t>(plan.phrases.size());
    work.plan = plan.phrases.empty() ? PlanState::no_phrases : PlanState::ready;
    stop(cancel);
    return std::move(verified.plan);
}
[[nodiscard]] Chosen choose_exact_rank(View input, Work& work, ExactRankResult& evidence, Cancel cancel) {
    const auto n = static_cast<std::uint32_t>(input.size());
    work.offered_mask = 1U;
    work.complete_price[0] = n + static_cast<std::uint32_t>(fixed);
    if (n <= 92U) {
        work.plan = PlanState::small;
        need(detail::select(n, work).status == detail::PriceStatus::ok);
        return {};
    }
    const auto plan = make_plan_exact_rank(input, work, evidence, cancel);
    if (plan.phrases.empty()) {
        need(detail::select(n, work).status == detail::PriceStatus::ok);
        return {};
    }
    const auto ranks = rank_proof(input, plan, work, cancel);
    auto offers = all_offers(input, plan, ranks, work, cancel);
    const auto selected = detail::select(n, work);
    need(selected.status == detail::PriceStatus::ok);
    auto body = take_selected(offers, selected.codec);
    // All loser and predecessor owners retire at return; no body copy.
    return {std::move(body), selected.codec};
}
[[nodiscard]] ExactRankResult encode_exact_rank_impl(View input, Mutable capacity, std::size_t named_budget,
                                                     Cancel cancel) {
    if (detail::alias(input, capacity, cancel))
        return {{Status::alias}, {}, {}};
    if (input.empty() || input.size() > maximum || capacity.size() != fixed + input.size())
        return {{Status::extent}, {}, {}};
    if (!detail::budget(named_budget, encode_named))
        return {{Status::budget}, {}, {}};
    stop(cancel);
    const auto digest = detail::sha::sha256(input);
    need(digest.has_value(), Status::source_digest);
    Work work{};
    ExactRankResult result{};
    const auto selected = choose_exact_rank(input, work, result, cancel);
    const auto body = selected.codec == Codec::raw ? input : View{selected.body};
    const auto n = static_cast<std::uint32_t>(input.size()), b = static_cast<std::uint32_t>(body.size());
    const Meta meta{n, b, selected.codec, *digest};
    need(detail::body_shape(meta, body) == Status::ok &&
         work.complete_price[detail::ordinal(selected.codec)] == fixed + body.size() &&
         (selected.codec == Codec::raw ? selected.body.empty() : selected.body.capacity() == body.size()));
    need(detail::sha::sha256(input) == digest, Status::source_digest);
    const auto h = detail::header(meta, body);
    result.selected = EncodeResult{Status::ok, meta, fixed + body.size(), work};
    const auto status = detail::publish(h, body, capacity, [&]() noexcept { return detail::cancelled(cancel); });
    return status == Status::ok ? result : ExactRankResult{{status}, {}, {}};
}
} // namespace

ExactRankResult encode_exact_rank_candidate(View input, Mutable capacity, std::size_t named_budget,
                                            Cancel cancel) noexcept {
    try {
        return encode_exact_rank_impl(input, capacity, named_budget, cancel);
    } catch (const Refusal& e) {
        return {{e.status}, {}, {}};
    } catch (const std::bad_alloc&) {
        return {{Status::budget}, {}, {}};
    } catch (...) {
        // Same old donor refusal semantics, never speculative raw fallback.
        return {{detail::cancelled(cancel) ? Status::cancelled : Status::codec_failed}, {}, {}};
    }
}
} // namespace flitz::codec::v1
