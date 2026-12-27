// Original isolated fixture-only allocation fault controls. The exact
// global allocation hook lives in a separate fixture TU, never application
// or ordinary tests. Compile and link these two TUs without LTO.
#include "owned_hybrid_block.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <new>
#include <vector>

namespace {
using H = flitzram::experimental::private_cpu::HybridOwnedBlock;
using Octet = H::Octet;
using Status = H::Status;
using Policy = H::Policy;
constexpr std::size_t exact_model = flitz::research::tagged_context::kModelBytes;
static_assert(exact_model == 1704952U);
}  // namespace

namespace ram_hybrid_fault_fixture {
[[nodiscard]] bool arm_once() noexcept;
[[nodiscard]] bool disarm() noexcept;
[[nodiscard]] bool is_armed() noexcept;
[[nodiscard]] unsigned hit_count() noexcept;
}  // namespace ram_hybrid_fault_fixture

namespace {
constexpr H::Limits limits{H::retained_cap, H::stage_cap, H::scratch_cap};
std::size_t checks = 0U;
void check(bool value, const char* reason) {
    ++checks;
    if (!value) {
        (void)std::fprintf(stderr, "RAM_HYBRID_ALLOC_HOLD check=%zu reason=%s\n", checks, reason);
        std::abort();
    }
}
void arm() {
    check(ram_hybrid_fault_fixture::arm_once(), "ALREADY_ARMED");
}
void no_injection_old(H& owner, H::View source, H::WriteWork& ww, const std::atomic<bool>& cancel) {
    const auto prior = owner.observe();
    const auto count = ram_hybrid_fault_fixture::hit_count();
    arm();
    const auto ordinary = owner.replace(prior.generation, source, Policy::incumbent_only, limits, ww, cancel);
    const auto still = ram_hybrid_fault_fixture::disarm();
    check(still && ram_hybrid_fault_fixture::hit_count() == count && ordinary.status == Status::stored &&
              !ordinary.attempted && owner.observe().mode == H::Mode::arena &&
              owner.observe().dynamic > flitz::research::tagged_direct_frame::kFixed,
          "OLD_ONLY_NOT_MODEL");
}
void injected(H& owner, H::View source, H::WriteWork& ww, const std::atomic<bool>& cancel) {
    const auto prior = owner.observe();
    const auto count = ram_hybrid_fault_fixture::hit_count();
    arm();
    const auto result = owner.replace(prior.generation, source, Policy::tagged_optional, limits, ww, cancel);
    check(!ram_hybrid_fault_fixture::is_armed() && ram_hybrid_fault_fixture::hit_count() == count + 1U,
          "EXACT_MODEL_FAULT");
    check(result.status == Status::allocation && !result.attempted && !result.skipped_stage &&
              result.incumbent_retained == 0U && result.selected_retained == 0U && owner.observe() == prior,
          "NO_PUBLICATION");
}
}  // namespace

int main() {
    auto ww = std::make_unique<H::WriteWork>();
    auto rw = std::make_unique<H::ReadWork>();
    std::atomic<bool> cancel{false};
    std::vector<Octet> initial(4096U), next(4096U), cold(4096U, 0xa5U);
    for (std::size_t i = 0U; i < initial.size(); ++i) {
        initial[i] = i % 2U == 0U ? 0x54U : 0xa9U;
        next[i] = static_cast<Octet>(initial[i] ^ 0x37U);
    }
    H proof, live, empty;
    no_injection_old(proof, next, *ww, cancel);
    const auto first = live.replace(0U, initial, Policy::incumbent_only, limits, *ww, cancel);
    check(first.status == Status::stored && live.observe().generation == 1U && live.observe().ready &&
              live.observe().dynamic > flitz::research::tagged_direct_frame::kFixed,
          "LIVE");
    const auto before = live.observe();
    injected(live, next, *ww, cancel);
    check(live.export_into(1U, cold, *rw, H::named_read_scratch_bytes(), H::stage_cap, cancel) == Status::restored &&
              cold == initial && live.observe() == before,
          "PREVIOUS_EXACT");
    injected(empty, next, *ww, cancel);
    check(empty.observe().valid && !empty.observe().ready && empty.observe().generation == 0U &&
              empty.observe().retained == sizeof(H) && ram_hybrid_fault_fixture::hit_count() == 2U,
          "EMPTY_EXACT");
    // Disarmed replacement on the same live logical owner demonstrates
    // normal behavior remains available; this is a distinct valid operation
    // after a known failure, not an automatic rescue of the failed attempt.
    const auto normal = live.replace(1U, next, Policy::tagged_optional, limits, *ww, cancel);
    check(normal.status == Status::stored && normal.attempted && live.observe().generation == 2U &&
              ram_hybrid_fault_fixture::hit_count() == 2U && !ram_hybrid_fault_fixture::is_armed(),
          "DISARMED");
    check(live.export_into(2U, cold, *rw, H::named_read_scratch_bytes(), H::stage_cap, cancel) == Status::restored &&
              cold == next,
          "NEXT_EXACT");
    (void)std::printf(
        "RAM_HYBRID_ALLOC_OK old_only_no_fault=1 exact_model=%zu faults=2 live_unchanged=1 empty_unchanged=1 "
        "disarmed=1 compared=8192 checks=%zu target=NO corpus=NO device=NO\n",
        exact_model, checks);
}
