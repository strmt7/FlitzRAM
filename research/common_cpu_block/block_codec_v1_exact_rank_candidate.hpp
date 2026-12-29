// Private original exact-rank V1 candidate for isolated parity research only.
// No new codec ID or default/public product dispatch.
#pragma once
#include "block_codec_v1.hpp"
#include "owned_exact_rank_ladder.hpp"

namespace flitz::codec::v1 {
struct ExactRankResult {
    EncodeResult selected{};
    // Independent named/rank counters, deliberately not public V1 Work.
    flitz::research::owned_exact_rank_r1::RankWork graph{}, proof{};
};
// Identical V1 borrowed-range, capacity, budget, cancellation and wire
// contract. On refusal every field except selected.status remains zero/default.
[[nodiscard]] ExactRankResult encode_exact_rank_candidate(View input, Mutable capacity, std::size_t named_budget,
                                                           const std::atomic_bool& cancel) noexcept;
} // namespace flitz::codec::v1
