// Original private exact default-vs-explicit proof parity; no runtime fallback.
#pragma once
#include "owned_suffix_proof.hpp"
#include <optional>
#include <stdexcept>
#include <utility>
namespace flitz::research::owned_phrase::suffix_proof::test_support {
[[nodiscard]] inline Plan parity_plan(View source, std::span<const Match> rows, ParseAdmission limits) {
    std::optional<Plan> prior;
    std::optional<Planned> selected;
    std::optional<Fault> old_fault, new_fault;
    try {
        prior.emplace(minimum_raw_lane_plan(source, rows, limits));
    } catch (const Refusal& failure) {
        old_fault = failure.why();
    }
    try {
        selected.emplace(minimum_raw_lane_plan_suffix(source, rows, limits));
    } catch (const Refusal& failure) {
        new_fault = failure.why();
    }
    if (old_fault != new_fault || prior.has_value() != selected.has_value())
        throw std::runtime_error("suffix proof typed parity mismatch");
    if (old_fault)
        throw Refusal(*old_fault);
    if (!prior || !selected || prior->phrases != selected->plan.phrases ||
        prior->raw_lane_price != selected->plan.raw_lane_price || prior->named_bytes != selected->plan.named_bytes ||
        prior->graph_verified_bytes != selected->plan.graph_verified_bytes ||
        selected->work.named_bytes > selected->plan.named_bytes || selected->work.named_bytes > max_proof_named ||
        (selected->plan.graph_verified_bytes == 0U && selected->work != Work{}))
        throw std::runtime_error("suffix proof Plan parity mismatch");
    return std::move(selected->plan);
}
}  // namespace flitz::research::owned_phrase::suffix_proof::test_support
