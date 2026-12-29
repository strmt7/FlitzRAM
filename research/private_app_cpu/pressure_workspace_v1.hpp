// Original separate pressure-admitted private V1 workspace source.
// Explicit advisory inputs only; no OS observation, fake sample, direct fallback,
// persistence, native GUI or product dispatch. Named requested storage only.
#pragma once
#include "private_workspace_command_v1.hpp"
#include "common_block_store/pressure_store_v1.hpp"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>

namespace flitz::research::private_v1_pressure_workspace {
namespace workspace=flitz::research::private_v1_workspace;
namespace pressure=flitz::research::private_v1_pressure;
namespace store=flitz::research::private_v1_store;
namespace codec=flitz::codec::v1;
using Byte=codec::Byte;
using Command=workspace::Command;
using SlotSummary=workspace::SlotSummary;
inline constexpr std::size_t controller_outer=workspace::outer_named;
inline constexpr std::size_t maximum_put_charge=31518968U+workspace::max_each+pressure::wrapper_named;
inline constexpr std::size_t maximum_read_charge=10344764U+workspace::max_each+pressure::wrapper_named;
inline constexpr std::size_t maximum_batch_charge=10475836U+workspace::max_preview+
    workspace::slots*store::batch_range_named+pressure::wrapper_named;
static_assert(controller_outer==524288U&&maximum_put_charge==31600888U&&
    maximum_read_charge==10426684U&&maximum_batch_charge==10672700U&&
    maximum_put_charge<=pressure::maximum_charge&&maximum_read_charge<=maximum_put_charge&&
    maximum_batch_charge<=maximum_put_charge);
struct Config {
    std::uint64_t base_reserve{},max_age_ms{};
};
struct PolicyPlan {
    bool valid{};
    pressure::Policy effective{};
};
[[nodiscard]] PolicyPlan plan_policy(Config config) noexcept;
struct Advisory {
    bool present{};
    pressure::Sample sample{};
    std::uint64_t now_ms{};
};
// operation_called means exactly one allocating/retiring wrapper call and
// receipt describes that call, not the preflight metadata observations.
// Gate may report a pure preflight reason when operation_called is false.
// Consumed cursor persists even on known refusal/no owner. No raw pressure
// memory availability, authority token or native handle escapes.
enum class Status : std::uint8_t {
    syntax, alias, busy, configuration, state, stale, occupied, empty, extent,
    cancelled, sample_required, sample_unexpected, sample_refused, child_refused,
    quarantined, created, observed, committed, restored, closed
};
struct Reply {
    Status status{Status::syntax};
    pressure::Status gate{pressure::Status::request};
    bool operation_called{};
    pressure::Receipt receipt{};
    pressure::Cursor cursor{};
    std::uint64_t generation{};
    std::size_t occupied{},logical{},named_retained{},preview_size{};
    std::array<SlotSummary,workspace::slots> rows{};
    std::array<Byte,workspace::max_preview> preview{};
};
// Caller must provide separately authorized real advisory observations for
// any later product integration; pure fixtures are not real pressure. One
// lifetime-synchronized owner, no exposed underlying store. No implicit
// sample provider or retry, and no direct/unpressured fallback. Commands,
// advisory, reply, stop and this complete object must be valid stable disjoint
// ranges; alias/busy leave reply unchanged. A late stop may race with success
// of one child already admitted. Explicit new operations need their own
// monotonic stop; do not reset a prior requested flag. Uncertain/quarantined
// owner remains held, not a claimed rollback or OS cleanup.
class Session final {
  public:
    explicit Session(Config config) noexcept;
    Session(const Session&)=delete;
    Session& operator=(const Session&)=delete;
    Session(Session&&)=delete;
    Session& operator=(Session&&)=delete;
    ~Session() noexcept=default;
    [[nodiscard]] Status dispatch(const Command& command,const Advisory& advisory,
                                  Reply& reply,const std::atomic_bool& stop) noexcept;
  private:
    enum class Phase : std::uint8_t { fresh, open, closed, quarantined };
    PolicyPlan policy_{};
    // This shadow remains authoritative before owner creation: a valid
    // consumed failed NEW cannot be replayed against a new empty child cursor.
    pressure::Cursor cursor_{};
    std::unique_ptr<pressure::PressureStoreV1> owner_{};
    std::atomic_flag entered_{};
    Phase phase_{Phase::fresh};
};
#if defined(FLITZ_PRIVATE_V1_PRESSURE_WORKSPACE_TEST_PROBE)
namespace fixture {
// Synchronous test-only exact late READ stop injection; no production API.
[[nodiscard]] Status dispatch_late_read_stop(Session& session,const Command& command,const Advisory& advisory,
                                             Reply& reply,std::atomic_bool& stop) noexcept;
}
#endif
} // namespace flitz::research::private_v1_pressure_workspace
