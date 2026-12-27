// Original fixed authored hybrid retained-memory fixture, no file/device/corpus.
#include "owned_hybrid_block.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace {
using H = flitzram::experimental::private_cpu::HybridOwnedBlock;
using Arena = H::Arena;
using Octet = H::Octet;
using View = H::View;
using Output = H::Output;
using Status = H::Status;
using Mode = H::Mode;
using Policy = H::Policy;
namespace oracle = flitz::research::tagged_direct_oracle;
constexpr H::Limits limits{H::retained_cap, H::stage_cap, H::scratch_cap};
constexpr std::array<std::size_t, 8U> lengths{1U, 512U, 4096U, 4096U, 65536U, 65536U, 65536U, 65535U};
constexpr std::array<std::uint64_t, 8U> fingerprints{UINT64_C(0xaf641a4c860255e6), UINT64_C(0xb2a3950401b3e279),
                                                     UINT64_C(0xf36d19d44905f325), UINT64_C(0x2ad10f8099dee325),
                                                     UINT64_C(0x1ec0db407f352325), UINT64_C(0x2e15010fb0f53752),
                                                     UINT64_C(0x4851f501be9df2e4), UINT64_C(0x0122ac15c75a67e0)};
std::size_t checks = 0U, refused = 0U, exact_reads = 0U, compared = 0U;
constexpr Octet canary = 0xa5U;

void check(bool value, const char* why) {
    ++checks;
    if (!value) {
        (void)std::fprintf(stderr, "RAM_HYBRID_HOLD check=%zu reason=%s\n", checks, why);
        std::abort();
    }
}
void refusal(Status got, Status expected, const char* why) {
    check(got == expected, why);
    ++refused;
}
std::vector<Octet> source(std::size_t row) {
    constexpr std::string_view grammar = "flitz-owned;phase=decode;lane=literal;generation=0000;\n";
    check(row < lengths.size(), "FIXTURE_ROW");
    std::vector<Octet> result(lengths[row]);
    std::uint32_t x = row == 1U ? UINT32_C(0x9e3779b9) : UINT32_C(0x12345678);
    for (std::size_t i = 0U; i < result.size(); ++i) {
        Octet b{};
        if (row == 0U)
            b = 0xa7U;
        else if (row == 1U || row == 5U) {
            x ^= x << 13U;
            x ^= x >> 17U;
            x ^= x << 5U;
            b = static_cast<Octet>(x & UINT32_C(255));
        } else if (row == 2U)
            b = 55U;
        else if (row == 3U)
            b = i % 2U == 0U ? 0x54U : 0xa9U;
        else if (row == 4U)
            b = static_cast<Octet>(i & 255U);
        else {
            b = static_cast<Octet>(grammar[i % grammar.size()]);
            if (i % 173U == 41U)
                b = static_cast<Octet>(48U + i / 173U % 10U);
            if (i % 997U == 83U)
                b = static_cast<Octet>(b ^ 0x40U);
        }
        result[i] = b;
    }
    auto hash = UINT64_C(0xcbf29ce484222325);
    for (const auto b : result) {
        hash ^= static_cast<std::uint64_t>(b);
        hash *= UINT64_C(0x100000001b3);
    }
    check(result.size() == lengths[row] && hash == fingerprints[row], "INDEPENDENT_SOURCE");
    return result;
}
struct Baseline {
    std::size_t dynamic{}, retained{}, candidate{};
};
Baseline baseline(View bytes) {
    auto aw = std::make_unique<Arena::WriteScratch>();
    auto ar = std::make_unique<Arena::ReadScratch>();
    std::vector<Octet> full(H::chunk_bytes, 0U), cold(H::chunk_bytes, canary);
    std::copy(bytes.begin(), bytes.end(), full.begin());
    Arena a;
    check(a.put_all_below(full, *aw, limits.retained_exclusive - sizeof(H), Arena::named_write_scratch_bytes(),
                          limits.named_stage) == Arena::Status::stored,
          "BASELINE_STORE");
    const auto charge = a.charge();
    check(charge.valid && charge.ready && charge.chunks == 1U && charge.logical_size == H::chunk_bytes &&
              charge.retained_bytes == charge.record_capacity_bytes + charge.object_bytes &&
              charge.retained_bytes > sizeof(Arena),
          "BASELINE_CHARGE");
    check(a.read_into(0U, cold, *ar, Arena::named_read_scratch_bytes()) == Arena::Status::restored && cold == full,
          "BASELINE_COLD");
    const auto cap = (std::min)(bytes.size(), charge.retained_bytes);
    const auto offer = oracle::encode(std::as_bytes(bytes), cap, H::tagged_named, cap);
    const auto proposed = offer ? offer->body.capacity() : 0U;
    if (offer)
        check(proposed == offer->body.size() && proposed < cap, "BASELINE_OFFER");
    return {charge.retained_bytes, sizeof(H) + charge.retained_bytes, proposed};
}
void compare_reads(H& h, View source_bytes, H::ReadWork& work, const std::atomic<bool>& cancel) {
    const auto observed = h.observe();
    std::vector<Octet> out(source_bytes.size() + 2U, canary);
    auto selected = Output{out}.subspan(1U, source_bytes.size());
    check(h.export_into(observed.generation, selected, work, H::named_read_scratch_bytes(), H::stage_cap, cancel) ==
                  Status::restored &&
              out.front() == canary && out.back() == canary &&
              std::equal(selected.begin(), selected.end(), source_bytes.begin()),
          "FULL_EXPORT");
    ++exact_reads;
    compared += selected.size();
    std::array<Octet, 3U> end{canary, canary, canary};
    check(h.read_into(observed.generation, source_bytes.size() - 1U, Output{end}.subspan(1U, 1U), work,
                      H::named_read_scratch_bytes(), H::stage_cap, cancel) == Status::restored &&
              end.front() == canary && end.back() == canary && end[1] == source_bytes.back(),
          "LAST_BYTE");
    ++exact_reads;
    ++compared;
    const auto at = source_bytes.size() / 2U, count = (std::min)(std::size_t{17U}, source_bytes.size() - at);
    std::array<Octet, 19U> middle{};
    middle.fill(canary);
    auto part = Output{middle}.subspan(1U, count);
    check(h.read_into(observed.generation, at, part, work, H::named_read_scratch_bytes(), H::stage_cap, cancel) ==
                  Status::restored &&
              std::equal(part.begin(), part.end(), source_bytes.begin() + static_cast<std::ptrdiff_t>(at)) &&
              middle.front() == canary &&
              std::all_of(middle.begin() + static_cast<std::ptrdiff_t>(count + 1U), middle.end(),
                          [](Octet b) { return b == canary; }),
          "MIDDLE");
    ++exact_reads;
    compared += count;
    check(h.observe() == observed, "READ_IMMUTABLE");
}
void no_output(H& block, View bytes, H::ReadWork& rw, const std::atomic<bool>& cancel, std::uint64_t gen,
               std::size_t offset, std::size_t count, std::size_t scratch, std::size_t staged, Status expected) {
    const auto prior = block.observe();
    std::array<Octet, 20U> out{};
    out.fill(canary);
    check(count <= 18U && bytes.size() > 0U, "REFUSAL_TEST_EXTENT");
    refusal(block.read_into(gen, offset, Output{out}.subspan(1U, count), rw, scratch, staged, cancel), expected,
            "READ_REFUSAL");
    check(std::all_of(out.begin(), out.end(), [](Octet b) { return b == canary; }) && block.observe() == prior,
          "REFUSED_READ_IMMUTABLE");
}
void no_store(H& block, View bytes, Policy policy, H::Limits budget, H::WriteWork& ww, const std::atomic<bool>& cancel,
              std::uint64_t gen, Status expected) {
    const auto prior = block.observe();
    const auto result = block.replace(gen, bytes, policy, budget, ww, cancel);
    refusal(result.status, expected, "REPLACE_REFUSAL");
    check(!result.attempted && !result.skipped_stage && result.incumbent_retained == 0U &&
              result.selected_retained == 0U && block.observe() == prior,
          "REFUSED_REPLACE_IMMUTABLE");
}
}  // namespace

int main() {
    auto ww = std::make_unique<H::WriteWork>();
    auto rw = std::make_unique<H::ReadWork>();
    std::atomic<bool> cancel{false};
    std::size_t logical = 0U, old_total = 0U, chosen_total = 0U, tagged = 0U, arena = 0U;
    std::size_t conditional_read_cap = 0U;
    for (std::size_t row = 0U; row < lengths.size(); ++row) {
        const auto bytes = source(row);
        const auto independent = baseline(bytes);
        H old, hybrid;
        const auto original = old.replace(0U, bytes, Policy::incumbent_only, limits, *ww, cancel);
        const auto selected = hybrid.replace(0U, bytes, Policy::tagged_optional, limits, *ww, cancel);
        const auto chosen = independent.candidate == 0U ? independent.retained : sizeof(H) + independent.candidate;
        const auto expect = independent.candidate == 0U ? Mode::arena : Mode::tagged;
        check(original.status == Status::stored && !original.attempted && !original.skipped_stage &&
                  original.incumbent_retained == independent.retained &&
                  original.selected_retained == independent.retained &&
                  old.observe().retained == independent.retained && old.observe().mode == Mode::arena,
              "OLD_PATH");
        const auto details = hybrid.observe();
        check(selected.status == Status::stored && selected.attempted && !selected.skipped_stage &&
                  selected.incumbent_retained == independent.retained && selected.selected_retained == chosen &&
                  details.valid && details.ready && !details.closed && details.generation == 1U &&
                  details.logical == bytes.size() && details.object_bytes == sizeof(H) &&
                  details.dynamic + details.object_bytes == details.retained && details.retained == chosen &&
                  details.mode == expect && chosen <= independent.retained,
              "HYBRID_PATH");
        compare_reads(old, bytes, *rw, cancel);
        compare_reads(hybrid, bytes, *rw, cancel);
        if (expect == Mode::tagged) {
            ++tagged;
            no_output(hybrid, bytes, *rw, cancel, 1U, 0U, 1U, H::named_read_scratch_bytes(),
                      details.retained + H::tagged_extra - 1U, Status::staging_quota);
            ++conditional_read_cap;
        } else
            ++arena;
        logical += bytes.size();
        old_total += independent.retained;
        chosen_total += chosen;
        (void)std::printf("RAM_HYBRID_ROW row=%zu logical=%zu incumbent=%zu selected=%zu tagged=%u\n", row,
                          bytes.size(), independent.retained, chosen, expect == Mode::tagged ? 1U : 0U);
    }

    // Fixed independent stage and quota tests, no preference inferred from
    // earlier measured corpus and no required positive-count outcome.
    const auto bytes = source(3U);
    const auto oracle_price = baseline(bytes);
    H h;
    const auto empty = h.observe();
    check(empty.valid && !empty.ready && !empty.closed && empty.retained == sizeof(H), "EMPTY");
    no_output(h, bytes, *rw, cancel, 0U, 0U, 1U, H::named_read_scratch_bytes(), H::stage_cap, Status::state);
    no_store(h, bytes, Policy::tagged_optional, limits, *ww, cancel, 1U, Status::stale);
    no_store(h, bytes, static_cast<Policy>(255U), limits, *ww, cancel, 0U, Status::limits);
    no_store(h, View{}, Policy::tagged_optional, limits, *ww, cancel, 0U, Status::extent);
    auto budget = limits;
    budget.named_scratch = H::named_write_scratch_bytes() - 1U;
    no_store(h, bytes, Policy::tagged_optional, budget, *ww, cancel, 0U, Status::scratch_quota);
    const auto minimum = H::minimum_old_stage(empty.retained);
    const auto threshold = H::minimum_tagged_stage(empty.retained, oracle_price.dynamic);
    check(minimum && threshold && *threshold > *minimum && *threshold < limits.named_stage, "STAGE_FORMULA");
    check(*minimum == empty.retained + H::candidate_owners + *Arena::minimum_named_stage_bytes(sizeof(Arena), 1U) &&
              *threshold == empty.retained + H::candidate_owners + oracle_price.dynamic + H::tagged_extra,
          "STAGE_MATH");
    budget = limits;
    budget.named_stage = *minimum - 1U;
    no_store(h, bytes, Policy::tagged_optional, budget, *ww, cancel, 0U, Status::staging_quota);
    budget = limits;
    budget.retained_exclusive = oracle_price.retained;
    no_store(h, bytes, Policy::tagged_optional, budget, *ww, cancel, 0U, Status::quota);
    cancel.store(true, std::memory_order_release);
    no_store(h, bytes, Policy::tagged_optional, limits, *ww, cancel, 0U, Status::cancelled);
    cancel.store(false, std::memory_order_release);
    no_store(h, View{reinterpret_cast<const Octet*>(ww.get()), 1U}, Policy::tagged_optional, limits, *ww, cancel, 0U,
             Status::overlap);
    budget = limits;
    budget.named_stage = *threshold - 1U;
    const auto skipped = h.replace(0U, bytes, Policy::tagged_optional, budget, *ww, cancel);
    check(skipped.status == Status::stored && !skipped.attempted && skipped.skipped_stage &&
              skipped.selected_retained == oracle_price.retained && h.observe().mode == Mode::arena,
          "OPTIONAL_STAGE_FALLBACK");
    const auto before = h.observe();
    compare_reads(h, bytes, *rw, cancel);
    no_output(h, bytes, *rw, cancel, 0U, 0U, 1U, H::named_read_scratch_bytes(), H::stage_cap, Status::stale);
    no_output(h, bytes, *rw, cancel, 1U, bytes.size(), 1U, H::named_read_scratch_bytes(), H::stage_cap, Status::extent);
    no_output(h, bytes, *rw, cancel, 1U, 0U, 0U, H::named_read_scratch_bytes(), H::stage_cap, Status::extent);
    no_output(h, bytes, *rw, cancel, 1U, 0U, 1U, H::named_read_scratch_bytes() - 1U, H::stage_cap,
              Status::scratch_quota);
    no_output(h, bytes, *rw, cancel, 1U, 0U, 1U, H::named_read_scratch_bytes(), before.retained - 1U,
              Status::staging_quota);
    cancel.store(true, std::memory_order_release);
    no_output(h, bytes, *rw, cancel, 1U, 0U, 1U, H::named_read_scratch_bytes(), H::stage_cap, Status::cancelled);
    cancel.store(false, std::memory_order_release);
    auto* internal = reinterpret_cast<Octet*>(rw.get());
    const auto saved = *internal;
    refusal(h.read_into(1U, 0U, Output{internal, 1U}, *rw, H::named_read_scratch_bytes(), H::stage_cap, cancel),
            Status::overlap, "READ_WORK_ALIAS");
    check(*internal == saved && h.observe() == before, "ALIAS_IMMUTABLE");
    std::array<Octet, 1U> wrong{canary};
    refusal(h.export_into(1U, wrong, *rw, H::named_read_scratch_bytes(), H::stage_cap, cancel), Status::extent,
            "EXPORT_EXTENT");
    check(wrong[0] == canary && h.observe() == before, "EXPORT_IMMUTABLE");
    no_store(h, bytes, Policy::tagged_optional, limits, *ww, cancel, 0U, Status::stale);
    budget = limits;
    budget.retained_exclusive = oracle_price.retained;
    no_store(h, bytes, Policy::tagged_optional, budget, *ww, cancel, 1U, Status::quota);
    budget = limits;
    budget.named_stage = *H::minimum_old_stage(before.retained) - 1U;
    no_store(h, bytes, Policy::tagged_optional, budget, *ww, cancel, 1U, Status::staging_quota);
    compare_reads(h, bytes, *rw, cancel);
    const auto replacement = h.replace(1U, bytes, Policy::tagged_optional, limits, *ww, cancel);
    check(replacement.status == Status::stored && replacement.attempted && h.observe().generation == 2U &&
              replacement.selected_retained <= before.retained,
          "REPLACE_SUCCESS");
    compare_reads(h, bytes, *rw, cancel);
    refusal(h.close(1U), Status::stale, "CLOSE_STALE");
    check(h.close(2U) == Status::closed && h.observe().valid && h.observe().closed && !h.observe().ready &&
              h.observe().retained == sizeof(H),
          "CLOSE");
    no_output(h, bytes, *rw, cancel, 2U, 0U, 1U, H::named_read_scratch_bytes(), H::stage_cap, Status::state);
    no_store(h, bytes, Policy::tagged_optional, limits, *ww, cancel, 2U, Status::state);
    refusal(h.close(2U), Status::state, "CLOSE_REPEAT");
    check(logical == 270848U && tagged + arena == 8U && chosen_total <= old_total && conditional_read_cap == tagged &&
              refused == 24U + tagged && exact_reads == 57U,
          "FINAL_COUNTS");
    (void)std::printf("RAM_HYBRID_OK rows=8 logical=%zu incumbent=%zu selected=%zu tagged=%zu arena=%zu "
                      "refused=%zu conditional_read_cap=%zu exact_reads=%zu compared=%zu checks=%zu "
                      "owner=%zu candidate_owners=%zu write_scratch=%zu read_scratch=%zu tagged_extra=%zu "
                      "optional_fallback=1 replacement=1 cold=YES independent=YES corpus=NO device=NO system_ram=NO\n",
                      logical, old_total, chosen_total, tagged, arena, refused, conditional_read_cap, exact_reads,
                      compared, checks, sizeof(H), H::candidate_owners, H::named_write_scratch_bytes(),
                      H::named_read_scratch_bytes(), H::tagged_extra);
}
