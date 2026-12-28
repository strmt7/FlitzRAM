// Original private exact default-vs-compact discovery parity helper.
#pragma once
#include "owned_compact_discovery.hpp"
#include <optional>
#include <stdexcept>
#include <utility>
namespace flitz::research::owned_phrase::compact_discovery::test_support {
[[nodiscard]] inline Graph parity_graph(View source, Effort effort, MatchAdmission admitted) {
    std::optional<Graph> prior;
    std::optional<Discovery> selected;
    std::optional<Fault> old_fault, new_fault;
    try {
        prior.emplace(discover(source, effort, admitted));
    } catch (const Refusal& failure) {
        old_fault = failure.why();
    }
    try {
        selected.emplace(discover_exact_compact(source, effort, admitted));
    } catch (const Refusal& failure) {
        new_fault = failure.why();
    }
    if (old_fault != new_fault || prior.has_value() != selected.has_value())
        throw std::runtime_error("compact discovery typed parity mismatch");
    if (old_fault)
        throw Refusal(*old_fault);
    if (!prior || !selected || prior->rows != selected->graph.rows ||
        prior->work.candidates != selected->graph.work.candidates ||
        prior->work.comparisons != selected->graph.work.comparisons ||
        prior->work.named_bytes != selected->graph.work.named_bytes ||
        selected->physical.named_peak > selected->graph.work.named_bytes ||
        selected->physical.named_peak > maximum_peak ||
        (source.size() < threshold && selected->physical.named_peak != 0U))
        throw std::runtime_error("compact discovery graph parity mismatch");
    return std::move(selected->graph);
}
}  // namespace flitz::research::owned_phrase::compact_discovery::test_support
