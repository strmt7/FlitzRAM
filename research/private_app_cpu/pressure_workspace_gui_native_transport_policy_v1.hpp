// Original pure per-operation native thread transport custody policy.
// Internal typed facts only, no actual OS API, handle, thread, worker or UI.
// A future retained source adapter must bind exact actual observations.
#pragma once
#include <cstdint>
#include <limits>

namespace flitz::research::private_v1_native_transport {
inline constexpr std::uint64_t max_counter=(std::numeric_limits<std::uint64_t>::max)();
inline constexpr std::uint32_t direct_exit=81U,busy_exit=82U,held_exit=83U,forbidden_still_active=259U;
static_assert(direct_exit!=forbidden_still_active&&busy_exit!=forbidden_still_active&&held_exit!=forbidden_still_active);
struct Owner {
    std::uint32_t thread{},process{};
    constexpr bool operator==(const Owner&) const noexcept=default;
};
struct Facts {
    Owner owner{};
    std::uint64_t ticket{},attempt{};
};
enum class Phase : std::uint8_t {ready,queued,launching,running,wait_ready,signaled,exit_ready,cell_ready,
    close_ready,closing,join_ready,joining,await_ack,acking,start_refused,busy_refused,retired,held};
enum class Code : std::uint8_t {confirm_close,queued,launch_once,running,wait_ready,pending,active_wait,
    signaled,exit_ready,cell_ready,close_ready,close_once,join_ready,join_once,await_ack,ack_once,joined,
    known_retired,start_refused,retry_required,cancel_intent,busy_refused,no_effect,join_busy,busy,ack_busy,
    held,wrong_owner,stale_ui,late_ui,ticket_limit,retired};
enum class Wait : std::uint8_t {timeout,signal,failed,abandoned,unknown};
enum class CellKind : std::uint8_t {direct,busy,held,unknown};
enum class BridgePhase : std::uint8_t {queued,running,held,unknown};
enum class Join : std::uint8_t {busy,completion,held,unknown};
enum class Ack : std::uint8_t {busy,joined,held,unknown};
struct StartFacts {Facts identity{};std::uint64_t handle{};std::uint32_t thread{};};
struct IdentityFacts {Facts identity{};std::uint64_t handle{};std::uint32_t thread{},process{};bool okay{};};
struct WaitFacts {Facts identity{};std::uint64_t handle{};Wait outcome{Wait::unknown};};
struct ExitFacts {Facts identity{};std::uint64_t handle{};bool okay{};std::uint32_t exit_code{};};
struct CellFacts {
    Facts identity{};
    std::uint64_t handle{};
    bool published{};
    std::uint64_t cell_ticket{},cell_attempt{};
    CellKind kind{CellKind::unknown};
    bool live_token{};
    std::uint64_t token_ticket{};
    bool bound{};
    BridgePhase bridge{BridgePhase::unknown};
    bool worker_called{};
};
struct CloseFacts {Facts identity{};std::uint64_t handle{};bool okay{};};
struct JoinFacts {Facts identity{};Join outcome{Join::unknown};bool token_live{};};
struct AckFacts {Facts identity{};Ack outcome{Ack::unknown};bool portable_retired{};};
// Internal custody diagnostic only, never raw-handle UI presentation.
// token_retained denotes an admitted exact cell slot, not a live authority
// claim after HOLD. Complete graph retained on any unknown.
struct View {
    Phase phase{Phase::ready};
    std::uint64_t last{},ticket{},attempt{},handle{};
    std::uint32_t thread{},expected_exit{};
    bool close_attempted{},thread_retired{};
    std::uint64_t launches{},close_attempts{},known_closes{},join_attempts{},known_joins{},ack_attempts{},known_acks{};
    bool token_retained{};
    constexpr bool operator==(const View&) const noexcept=default;
};
class Policy final {
  public:
    explicit Policy(Owner owner) noexcept:owner_(owner) {
        if(owner.thread==0U||owner.process==0U)v_.phase=Phase::held;
    }
    Policy(const Policy&)=delete;Policy& operator=(const Policy&)=delete;
    Policy(Policy&&)=delete;Policy& operator=(Policy&&)=delete;
    ~Policy() noexcept=default;
    [[nodiscard]] View internal_view() const noexcept {return v_;}
    [[nodiscard]] Code window_close(Owner owner) const noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(!same_owner(owner))return Code::wrong_owner;
        if(v_.phase==Phase::ready)return Code::confirm_close;
        if(v_.phase==Phase::retired)return Code::known_retired;
        return Code::active_wait;
    }
    [[nodiscard]] Code queue(Owner owner,std::uint64_t ticket) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(!same_owner(owner))return Code::wrong_owner;
        if(v_.phase==Phase::retired)return Code::retired;
        if(v_.phase!=Phase::ready)return Code::busy;
        if(v_.last==max_counter||ticket!=v_.last+1U)return Code::ticket_limit;
        v_.last=ticket;v_.ticket=ticket;v_.phase=Phase::queued;
        clear_attempt();
        return Code::queued;
    }
    [[nodiscard]] Code launch(Owner owner,std::uint64_t ticket,bool retry) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(!same_owner(owner))return Code::wrong_owner;
        const bool repeat=v_.phase==Phase::start_refused||v_.phase==Phase::busy_refused;
        if(v_.phase!=Phase::queued&&!repeat)return Code::busy;
        if(v_.ticket!=ticket)return Code::stale_ui;
        if(retry!=repeat)return repeat?Code::retry_required:Code::no_effect;
        if(v_.attempt==max_counter||v_.launches==max_counter)return hold();
        if(v_.handle!=0U||v_.token_retained)return hold();
        clear_attempt();++v_.attempt;++v_.launches;v_.phase=Phase::launching;
        return Code::launch_once;
    }
    [[nodiscard]] Code cancel(Owner owner,std::uint64_t ticket) const noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(!same_owner(owner))return Code::wrong_owner;
        if(v_.ticket==0U||ticket!=v_.ticket)return Code::stale_ui;
        switch(v_.phase){
        case Phase::queued:case Phase::launching:case Phase::running:case Phase::wait_ready:
        case Phase::start_refused:case Phase::busy_refused:return Code::cancel_intent;
        default:return Code::late_ui;
        }
    }
    [[nodiscard]] Code start_result(StartFacts f) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(v_.phase!=Phase::launching)return hold();
        // The acquired slot is populated before any possible uncertainty.
        v_.handle=f.handle;v_.thread=f.thread;
        if(!active(f.identity))return hold();
        if(f.handle==0U&&f.thread==0U){v_.phase=Phase::start_refused;return Code::start_refused;}
        if(f.handle==0U||f.thread==0U||f.thread==owner_.thread)return hold();
        v_.phase=Phase::running;return Code::running;
    }
    [[nodiscard]] Code identity(IdentityFacts f,bool after_signal) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(!held_handle(f.identity,f.handle)||
            v_.phase!=(after_signal?Phase::signaled:Phase::running)||!f.okay||
            f.thread!=v_.thread||f.process!=owner_.process)return hold();
        v_.phase=after_signal?Phase::exit_ready:Phase::wait_ready;
        return after_signal?Code::exit_ready:Code::wait_ready;
    }
    [[nodiscard]] Code wait_result(WaitFacts f) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(!held_handle(f.identity,f.handle)||v_.phase!=Phase::wait_ready)return hold();
        if(f.outcome==Wait::timeout){v_.phase=Phase::running;return Code::pending;}
        if(f.outcome==Wait::signal){v_.phase=Phase::signaled;return Code::signaled;}
        return hold();
    }
    [[nodiscard]] Code exit_result(ExitFacts f) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(!held_handle(f.identity,f.handle)||v_.phase!=Phase::exit_ready||!f.okay||
            (f.exit_code!=direct_exit&&f.exit_code!=busy_exit))return hold();
        v_.expected_exit=f.exit_code;v_.phase=Phase::cell_ready;return Code::cell_ready;
    }
    [[nodiscard]] Code cell_result(CellFacts f) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(!held_handle(f.identity,f.handle)||v_.phase!=Phase::cell_ready||!f.published||
            f.cell_ticket!=v_.ticket||f.cell_attempt!=v_.attempt)return hold();
        const bool direct=v_.expected_exit==direct_exit;
        const bool good=direct?
            (f.kind==CellKind::direct&&f.live_token&&f.token_ticket==v_.ticket&&f.bound&&
             f.bridge==BridgePhase::running&&f.worker_called):
            (v_.expected_exit==busy_exit&&f.kind==CellKind::busy&&!f.live_token&&f.token_ticket==0U&&!f.bound&&
             f.bridge==BridgePhase::queued&&!f.worker_called);
        if(!good)return hold();
        v_.token_retained=direct;v_.phase=Phase::close_ready;return Code::close_ready;
    }
    [[nodiscard]] Code authorize_close(Facts f,std::uint64_t handle) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(!held_handle(f,handle)||v_.phase!=Phase::close_ready||v_.close_attempted||
            v_.close_attempts==max_counter)return hold();
        v_.close_attempted=true;++v_.close_attempts;v_.phase=Phase::closing;return Code::close_once;
    }
    [[nodiscard]] Code close_result(CloseFacts f) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(!held_handle(f.identity,f.handle)||v_.phase!=Phase::closing||!v_.close_attempted||!f.okay||
            v_.known_closes==max_counter)return hold();
        // Known natural thread transport retirement, not the opaque worker.
        v_.handle=0U;v_.thread_retired=true;++v_.known_closes;
        if(v_.expected_exit==busy_exit){v_.phase=Phase::busy_refused;return Code::busy_refused;}
        v_.phase=Phase::join_ready;return Code::join_ready;
    }
    [[nodiscard]] Code authorize_join(Facts f,std::uint64_t token_ticket) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(v_.phase==Phase::busy_refused&&active(f))return Code::no_effect;
        if(!active(f)||v_.phase!=Phase::join_ready||!v_.thread_retired||v_.handle!=0U||
            !v_.token_retained||token_ticket!=v_.ticket||v_.join_attempts==max_counter)return hold();
        ++v_.join_attempts;v_.phase=Phase::joining;return Code::join_once;
    }
    [[nodiscard]] Code join_result(JoinFacts f) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(!active(f.identity)||v_.phase!=Phase::joining||!v_.thread_retired||v_.handle!=0U||!v_.token_retained)return hold();
        if(f.outcome==Join::busy&&f.token_live){v_.phase=Phase::join_ready;return Code::join_busy;}
        if(f.outcome==Join::completion&&!f.token_live&&v_.known_joins!=max_counter){
            v_.token_retained=false;++v_.known_joins;v_.phase=Phase::await_ack;return Code::await_ack;
        }
        // The independently known retired thread does not retire the opaque
        // worker. A later portable HOLD retains all remaining graph custody.
        return hold();
    }
    [[nodiscard]] Code authorize_ack(Facts f) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(!same_owner(f.owner))return Code::wrong_owner;
        if(v_.ticket==0U||f.ticket!=v_.ticket)return Code::stale_ui;
        if(!active(f)||v_.phase!=Phase::await_ack||v_.token_retained||!v_.thread_retired||v_.ack_attempts==max_counter)return hold();
        ++v_.ack_attempts;v_.phase=Phase::acking;return Code::ack_once;
    }
    [[nodiscard]] Code ack_result(AckFacts f) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(!active(f.identity)||v_.phase!=Phase::acking||v_.token_retained||!v_.thread_retired)return hold();
        if(f.outcome==Ack::busy&&!f.portable_retired){v_.phase=Phase::await_ack;return Code::ack_busy;}
        if(f.outcome==Ack::joined&&v_.known_acks!=max_counter){
            ++v_.known_acks;v_.phase=f.portable_retired?Phase::retired:Phase::ready;
            v_.ticket=0U;clear_attempt();return Code::joined;
        }
        return hold();
    }
  private:
    [[nodiscard]] bool same_owner(Owner o) const noexcept {return o==owner_;}
    [[nodiscard]] bool active(Facts f) const noexcept {
        return same_owner(f.owner)&&v_.ticket!=0U&&f.ticket==v_.ticket&&f.attempt==v_.attempt;
    }
    [[nodiscard]] bool held_handle(Facts f,std::uint64_t h) const noexcept {
        return active(f)&&v_.handle!=0U&&h==v_.handle&&!v_.thread_retired;
    }
    void clear_attempt() noexcept {
        v_.handle=0U;v_.thread=0U;v_.expected_exit=0U;v_.token_retained=false;
        v_.close_attempted=false;v_.thread_retired=false;
    }
    [[nodiscard]] Code hold() noexcept {v_.phase=Phase::held;return Code::held;}
    Owner owner_{};
    View v_{};
#if defined(FLITZ_PRIVATE_V1_NATIVE_TRANSPORT_POLICY_TEST_PROBE)
    friend struct PolicyFixtureAccess;
#endif
};
} // namespace flitz::research::private_v1_native_transport
