// Original directed static library facade controls. Existing authored eight
// synthetic content identities are repeated only as prior regression.
#include "owned_hybrid_static_api.hpp"
#include "owned_hybrid_facade_gate.hpp"
#include "../owned_hybrid_block.hpp"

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
#include <type_traits>
#include <utility>
#include <vector>

namespace {
namespace api = flitz::research::app_owned_static;
using api::Byte;
using api::Output;
using api::Policy;
using api::Status;
using api::View;
using Core = flitzram::experimental::private_cpu::HybridOwnedBlock;
using Bytes = std::vector<Byte>;
static_assert(!std::is_copy_constructible_v<api::Session> && !std::is_move_constructible_v<api::Session>);
constexpr Byte canary = 0xa5U;
std::size_t checks = 0U, refused = 0U, reads = 0U, compared = 0U;
void check(bool good, const char* why) {
    ++checks;
    if (!good) {
        (void)std::fprintf(stderr, "RAM_HYBRID_STATIC_FACADE_HOLD check=%zu reason=%s\n", checks, why);
        std::abort();
    }
}
void refuse(Status got, Status want, const char* why) {
    check(got == want, why);
    ++refused;
}
Bytes fixture(std::size_t row) {
    constexpr std::array<std::size_t, 8U> lengths{1U, 512U, 4096U, 4096U, 65536U, 65536U, 65536U, 65535U};
    constexpr std::array<std::uint64_t, 8U> fingerprints{UINT64_C(0xaf641a4c860255e6), UINT64_C(0xb2a3950401b3e279),
                                                         UINT64_C(0xf36d19d44905f325), UINT64_C(0x2ad10f8099dee325),
                                                         UINT64_C(0x1ec0db407f352325), UINT64_C(0x2e15010fb0f53752),
                                                         UINT64_C(0x4851f501be9df2e4), UINT64_C(0x0122ac15c75a67e0)};
    constexpr std::string_view grammar = "flitz-owned;phase=decode;lane=literal;generation=0000;\n";
    check(row < lengths.size(), "FIXTURE_ORDINAL");
    Bytes output(lengths[row]);
    std::uint32_t state = row == 1U ? UINT32_C(0x9e3779b9) : UINT32_C(0x12345678);
    for (std::size_t i = 0U; i < output.size(); ++i) {
        if (row == 0U)
            output[i] = 0xa7U;
        else if (row == 1U || row == 5U) {
            state ^= state << 13U;
            state ^= state >> 17U;
            state ^= state << 5U;
            output[i] = static_cast<Byte>(state & 255U);
        } else if (row == 2U)
            output[i] = 55U;
        else if (row == 3U)
            output[i] = i % 2U == 0U ? 0x54U : 0xa9U;
        else if (row == 4U)
            output[i] = static_cast<Byte>(i % 256U);
        else {
            auto b = static_cast<Byte>(grammar[i % grammar.size()]);
            if (i % 173U == 41U)
                b = static_cast<Byte>(48U + (i / 173U) % 10U);
            if (i % 997U == 83U)
                b = static_cast<Byte>(b ^ 0x40U);
            output[i] = b;
        }
    }
    std::uint64_t hash = UINT64_C(0xcbf29ce484222325);
    for (auto byte : output) {
        hash ^= byte;
        hash *= UINT64_C(0x100000001b3);
    }
    check(hash == fingerprints[row], "FIXTURE_IDENTITY");
    return output;
}
void gate_test() {
    std::atomic_flag f = ATOMIC_FLAG_INIT;
    {
        api::detail::TryLease first(f);
        check(first.entered(), "GATE_FRESH");
        {
            api::detail::TryLease second(f);
            check(!second.entered(), "GATE_BUSY");
        }
        {
            api::detail::TryLease third(f);
            check(!third.entered(), "GATE_NO_CLEAR_ON_REFUSE");
        }
    }
    {
        api::detail::TryLease later(f);
        check(later.entered(), "GATE_REACQUIRE");
    }
    std::array<std::byte, 8U> bytes{};
    const auto view = std::span<const std::byte>{bytes};
    check(api::detail::intersects(view.first(4U), view.subspan(3U, 2U)) &&
              !api::detail::intersects(view.first(4U), view.subspan(4U)) &&
              !api::detail::intersects(view.first(0U), view) && api::detail::intersects(view, view),
          "RANGE_ENDPOINTS");
}
api::Limits write_limits(api::Capacities c) {
    return {c.maximum_retained_exclusive, c.maximum_stage, c.write_scratch};
}
api::ReadLimits read_limits(api::Capacities c) {
    return {c.maximum_stage, c.read_scratch};
}
std::unique_ptr<api::Session> fresh(api::Capacities c) {
    auto r = api::Session::create(c.maximum_retained_exclusive);
    check(r.status == Status::created && r.owner &&
              r.owner->observe() == api::Observation{Status::observed, false, false, api::Mode::empty, 0U, 0U, 0U,
                                                     c.minimum_empty_retained},
          "FRESH_OWNER");
    return std::move(r.owner);
}
void read_exact(const api::Session& owner, View source, api::ReadLimits limits, const std::atomic_bool& cancel) {
    const auto before = owner.observe();
    check(before.status == Status::observed && before.ready && !before.closed && before.logical == source.size(),
          "READ_OBSERVE");
    Bytes out(source.size() + 2U, canary);
    check(owner.export_into(before.generation, Output(out).subspan(1U, source.size()), limits, cancel) ==
                  Status::restored &&
              out.front() == canary && out.back() == canary &&
              std::ranges::equal(View(out).subspan(1U, source.size()), source),
          "EXPORT_BYTES");
    ++reads;
    compared += source.size();
    std::array<Byte, 3U> last{canary, canary, canary};
    check(owner.read_into(before.generation, source.size() - 1U, Output(last).subspan(1U, 1U), limits, cancel) ==
                  Status::restored &&
              last[0] == canary && last[1] == source.back() && last[2] == canary,
          "LAST_BYTE");
    ++reads;
    ++compared;
    const auto at = source.size() / 2U, count = (std::min)(std::size_t{17U}, source.size() - at);
    std::array<Byte, 19U> middle{};
    middle.fill(canary);
    check(owner.read_into(before.generation, at, Output(middle).subspan(1U, count), limits, cancel) ==
                  Status::restored &&
              std::ranges::equal(View(middle).subspan(1U, count), source.subspan(at, count)) &&
              middle.front() == canary &&
              std::ranges::all_of(View(middle).subspan(1U + count), [](Byte b) { return b == canary; }),
          "MIDDLE_BYTES");
    ++reads;
    compared += count;
    check(owner.observe() == before, "READ_STATE_REPEAT");
}
void no_write(api::Session& owner, std::uint64_t g, View source, api::Limits limits, const std::atomic_bool& cancel,
              Status want, Policy policy = Policy::incumbent_only) {
    const auto before = owner.observe();
    const auto r = owner.replace(g, source, limits, cancel, policy);
    refuse(r.status, want, "WRITE_REFUSAL");
    check(!r.attempted && !r.skipped_stage && r.incumbent_named == 0U && r.selected_named == 0U &&
              owner.observe() == before,
          "WRITE_REFUSAL_STATE");
}
void no_read(const api::Session& owner, std::uint64_t g, std::size_t offset, std::size_t n, api::ReadLimits limits,
             const std::atomic_bool& cancel, Status want, bool entire = false) {
    const auto before = owner.observe();
    Bytes out(n + 2U, canary);
    const auto requested = Output(out).subspan(1U, n);
    const auto status = entire ? owner.export_into(g, requested, limits, cancel)
                               : owner.read_into(g, offset, requested, limits, cancel);
    refuse(status, want, "READ_REFUSAL");
    check(std::ranges::all_of(out, [](Byte b) { return b == canary; }) && owner.observe() == before,
          "READ_REFUSAL_UNCHANGED");
}
}  // namespace
int main() {
    gate_test();
    const auto caps = api::Session::capacities();
    const auto p = caps.persistent_overhead;
    check(caps.chunk == 65536U && p > 0U && caps.minimum_empty_retained == sizeof(Core) + p &&
              caps.maximum_retained_exclusive == Core::retained_cap + p && caps.maximum_stage == Core::stage_cap + p &&
              caps.write_scratch == sizeof(Core::WriteWork) + sizeof(std::unique_ptr<Core::WriteWork>) &&
              caps.read_scratch == sizeof(Core::ReadWork) + sizeof(std::unique_ptr<Core::ReadWork>) &&
              caps.maximum_write_scratch == Core::scratch_cap + sizeof(std::unique_ptr<Core::WriteWork>) &&
              caps.maximum_read_scratch == Core::scratch_cap + sizeof(std::unique_ptr<Core::ReadWork>),
          "NAMED_IDENTITY");
    for (const auto& [budget, want] :
         std::array<std::pair<std::size_t, Status>, 3U>{{{0U, Status::limits},
                                                         {caps.minimum_empty_retained, Status::quota},
                                                         {caps.maximum_retained_exclusive + 1U, Status::limits}}}) {
        auto r = api::Session::create(budget);
        refuse(r.status, want, "CREATE_REFUSAL");
        check(!r.owner, "NO_OWNER");
    }
    {
        auto r = api::Session::create(caps.minimum_empty_retained + 1U);
        check(r.status == Status::created && r.owner &&
                  r.owner->observe().named_retained == caps.minimum_empty_retained,
              "CREATE_MIN_PLUS");
        refuse(r.owner->close(1U), Status::stale, "EMPTY_STALE");
        check(r.owner->close(0U) == Status::closed && r.owner->observe().closed, "EMPTY_CLOSE");
        refuse(r.owner->close(0U), Status::state, "EMPTY_REPEAT_CLOSE");
    }
    std::atomic_bool cancel{false};
    const auto wl = write_limits(caps);
    const auto rl = read_limits(caps);
    constexpr Core::Limits core_limits{Core::retained_cap, Core::stage_cap, Core::scratch_cap};
    auto core_work = std::make_unique<Core::WriteWork>();
    std::size_t tagged = 0U, arena = 0U, logical = 0U;
    for (std::size_t row = 0U; row < 8U; ++row) {
        const auto src = fixture(row);
        logical += src.size();
        auto incumbent = fresh(caps);
        auto opt = fresh(caps);
        const auto empty = opt->observe();
        Core old, chosen;
        const auto a = incumbent->replace(0U, src, wl, cancel);
        const auto core_a = old.replace(0U, src, Core::Policy::incumbent_only, core_limits, *core_work, cancel);
        check(opt->observe() == empty && a.status == Status::stored && core_a.status == Core::Status::stored &&
                  !a.attempted && a.incumbent_named == core_a.incumbent_retained + p &&
                  a.selected_named == core_a.selected_retained + p && a.incumbent_named == a.selected_named &&
                  incumbent->observe().mode == api::Mode::arena &&
                  incumbent->observe().named_retained == old.observe().retained + p,
              "DEFAULT_OLD_EXACT");
        const auto b = opt->replace(0U, src, wl, cancel, Policy::tagged_optional);
        const auto core_b = chosen.replace(0U, src, Core::Policy::tagged_optional, core_limits, *core_work, cancel);
        const auto observed = opt->observe();
        const auto direct = chosen.observe();
        const auto mode = direct.mode == Core::Mode::arena ? api::Mode::arena : api::Mode::tagged;
        check(b.status == Status::stored && core_b.status == Core::Status::stored && b.attempted == core_b.attempted &&
                  b.skipped_stage == core_b.skipped_stage && b.incumbent_named == core_b.incumbent_retained + p &&
                  b.selected_named == core_b.selected_retained + p && b.selected_named <= a.selected_named &&
                  b.selected_named == observed.named_retained && observed.mode == mode && observed.generation == 1U &&
                  observed.logical == src.size() && observed.dynamic == direct.dynamic,
              "OPTIN_CORE_PARITY");
        tagged += static_cast<std::size_t>(mode == api::Mode::tagged);
        arena += static_cast<std::size_t>(mode == api::Mode::arena);
        read_exact(*incumbent, src, rl, cancel);
        read_exact(*opt, src, rl, cancel);
        check(incumbent->close(1U) == Status::closed && opt->close(1U) == Status::closed &&
                  incumbent->observe().named_retained == caps.minimum_empty_retained &&
                  opt->observe().named_retained == caps.minimum_empty_retained,
              "OWNER_CLOSE_RETIRE");
    }
    check(logical == 270848U && tagged == 4U && arena == 4U, "PRIOR_SYNTHETIC_MODE_REGRESSION");
    auto owner = fresh(caps);
    const auto src = fixture(4U);
    const auto short_src = fixture(3U);
    no_write(*owner, 1U, src, wl, cancel, Status::stale);
    no_write(*owner, 0U, {}, wl, cancel, Status::extent);
    Bytes over(caps.chunk + 1U, 0U);
    no_write(*owner, 0U, over, wl, cancel, Status::extent);
    no_write(*owner, 0U, src, wl, cancel, Status::limits, static_cast<Policy>(255U));
    auto budget = wl;
    budget.named_scratch = caps.write_scratch - 1U;
    no_write(*owner, 0U, src, budget, cancel, Status::scratch_quota);
    budget = wl;
    budget.named_stage = p;
    no_write(*owner, 0U, src, budget, cancel, Status::staging_quota);
    budget = wl;
    budget.retained_exclusive = caps.minimum_empty_retained;
    no_write(*owner, 0U, src, budget, cancel, Status::quota);
    budget = wl;
    budget.retained_exclusive = caps.maximum_retained_exclusive + 1U;
    no_write(*owner, 0U, src, budget, cancel, Status::limits);
    cancel.store(true);
    no_write(*owner, 0U, src, wl, cancel, Status::cancelled);
    cancel.store(false);
    const auto* own_rep = reinterpret_cast<const Byte*>(owner.get());
    no_write(*owner, 0U, View(own_rep, 1U), wl, cancel, Status::overlap);
    no_write(*owner, 0U, View(reinterpret_cast<const Byte*>(&cancel), 1U), wl, cancel, Status::overlap);
    no_read(*owner, 0U, 0U, 1U, rl, cancel, Status::state);
    check(owner->replace(0U, src, wl, cancel).status == Status::stored, "DIRECTED_INITIAL_STORE");
    const auto observed = owner->observe();
    check(observed.generation == 1U && observed.ready, "DIRECTED_GENERATION");
    no_write(*owner, 0U, src, wl, cancel, Status::stale);
    no_read(*owner, 0U, 0U, 1U, rl, cancel, Status::stale);
    no_read(*owner, 1U, src.size(), 1U, rl, cancel, Status::extent);
    no_read(*owner, 1U, 0U, 0U, rl, cancel, Status::extent);
    no_read(*owner, 1U, 0U, caps.chunk + 1U, rl, cancel, Status::extent);
    no_read(*owner, 1U, 0U, src.size() - 1U, rl, cancel, Status::extent, true);
    auto rb = rl;
    rb.named_scratch = caps.read_scratch - 1U;
    no_read(*owner, 1U, 0U, 1U, rb, cancel, Status::scratch_quota);
    rb = rl;
    rb.named_stage = observed.named_retained - 1U;
    no_read(*owner, 1U, 0U, 1U, rb, cancel, Status::staging_quota);
    rb = rl;
    rb.named_stage = caps.maximum_stage + 1U;
    no_read(*owner, 1U, 0U, 1U, rb, cancel, Status::limits);
    cancel.store(true);
    no_read(*owner, 1U, 0U, 1U, rl, cancel, Status::cancelled);
    cancel.store(false);
    // Valid representation alias controls. Chosen source byte equals the
    // observed representation byte even if an erroneous copy were attempted.
    auto* alias = reinterpret_cast<Byte*>(owner.get());
    const auto value = *alias;
    refuse(owner->read_into(1U, value, Output(alias, 1U), rl, cancel), Status::overlap, "OWNER_OUTPUT_ALIAS");
    check(*alias == value && owner->observe() == observed, "OWNER_ALIAS_UNCHANGED");
    auto* cancel_rep = reinterpret_cast<Byte*>(&cancel);
    const auto cancel_value = *cancel_rep;
    refuse(owner->read_into(1U, cancel_value, Output(cancel_rep, 1U), rl, cancel), Status::overlap,
           "CANCEL_OUTPUT_ALIAS");
    check(*cancel_rep == cancel_value && owner->observe() == observed, "CANCEL_ALIAS_UNCHANGED");
    read_exact(*owner, src, rl, cancel);
    check(owner->replace(1U, short_src, wl, cancel, Policy::tagged_optional).status == Status::stored &&
              owner->observe().generation == 2U,
          "REPLACE_NEXT");
    read_exact(*owner, short_src, rl, cancel);
    refuse(owner->close(1U), Status::stale, "CLOSE_STALE");
    check(owner->close(2U) == Status::closed, "CLOSE_EXACT");
    const auto closed = owner->observe();
    check(closed.status == Status::observed && closed.closed && !closed.ready &&
              closed.named_retained == caps.minimum_empty_retained && closed.generation == 2U,
          "CLOSED_STATE");
    refuse(owner->close(2U), Status::state, "CLOSE_REPEAT");
    no_write(*owner, 2U, src, wl, cancel, Status::state);
    no_read(*owner, 2U, 0U, 1U, rl, cancel, Status::state);
    check(owner->observe() == closed, "CLOSED_REPEAT");
    (void)std::printf(
        "RAM_HYBRID_STATIC_FACADE_OK rows=8 logical=%zu tagged=%zu arena=%zu named_overhead=%zu empty=%zu "
        "write_scratch=%zu read_scratch=%zu refused=%zu reads=%zu compared=%zu checks=%zu "
        "static_api=YES direct_core_parity=YES default_old=YES own_only=YES system_ram=NO device=NO\n",
        logical, tagged, arena, p, caps.minimum_empty_retained, caps.write_scratch, caps.read_scratch, refused, reads,
        compared, checks);
}
