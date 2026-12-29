// Original pure per-operation native thread custody policy controls.
// Exact invented typed facts from frozen neutral prereg; no OS or worker.
#include "pressure_workspace_gui_native_transport_policy_v1.hpp"
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <iterator>

namespace t=flitz::research::private_v1_native_transport;
#if defined(FLITZ_PRIVATE_V1_NATIVE_TRANSPORT_POLICY_TEST_PROBE)
namespace flitz::research::private_v1_native_transport {
struct PolicyFixtureAccess {
    static void seed(Policy& p,View v) noexcept {p.v_=v;}
};
}
#endif
namespace {
using P=t::Phase;using K=t::Code;using F=t::Facts;using V=t::View;using Owner=t::Owner;
using Wait=t::Wait;using Kind=t::CellKind;using BP=t::BridgePhase;using J=t::Join;using A=t::Ack;
enum class E {window_close,queue,launch,cancel,start_result,identity,identity_after_signal,wait_result,
    exit_result,cell_result,authorize_close,close_result,authorize_join,join_result,authorize_ack,ack_result};
struct Row {
    E event;F facts;std::uint64_t handle;std::uint32_t thread,process;bool flag;
    std::uint32_t exit_code;Wait wait;Kind kind;std::uint64_t cell_ticket,cell_attempt;
    bool live_token;std::uint64_t token_ticket;bool bound;BP bridge;bool worker_called;
    J join;A ack;bool portable_retired;K code;V expected;
};
struct Scenario {const char* name;V seed;const Row* rows;std::size_t count;V expected_final;bool probe_only;};
constexpr Row rows_0[]{
    {E::window_close,F{Owner{11U,42U},0ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::confirm_close,V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::timeout,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::pending,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::window_close,F{Owner{11U,42U},0ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::active_wait,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,1ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::close_ready,V{P::close_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::close_once,V{P::closing,1ULL,1ULL,1ULL,101ULL,17U,81U,true,false,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::close_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_ready,V{P::join_ready,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_join,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,1ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_once,V{P::joining,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true}},
    {E::join_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::completion,A::unknown,false,K::await_ack,V{P::await_ack,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,false}},
    {E::authorize_ack,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::ack_once,V{P::acking,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,false}},
    {E::ack_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::joined,false,K::joined,V{P::ready,1ULL,0ULL,1ULL,0ULL,0U,0U,false,false,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,false}},
    {E::queue,F{Owner{11U,42U},2ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,2ULL,2ULL,1ULL,0ULL,0U,0U,false,false,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,false}},
    {E::launch,F{Owner{11U,42U},2ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,2ULL,2ULL,2ULL,0ULL,0U,0U,false,false,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,false}},
    {E::start_result,F{Owner{11U,42U},2ULL,2ULL},102ULL,18U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,2ULL,2ULL,2ULL,102ULL,18U,0U,false,false,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,false}},
    {E::identity,F{Owner{11U,42U},2ULL,2ULL},102ULL,18U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,2ULL,2ULL,2ULL,102ULL,18U,0U,false,false,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,false}},
    {E::wait_result,F{Owner{11U,42U},2ULL,2ULL},102ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,2ULL,2ULL,2ULL,102ULL,18U,0U,false,false,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},2ULL,2ULL},102ULL,18U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,2ULL,2ULL,2ULL,102ULL,18U,0U,false,false,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,false}},
    {E::exit_result,F{Owner{11U,42U},2ULL,2ULL},102ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,2ULL,2ULL,2ULL,102ULL,18U,81U,false,false,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,false}},
    {E::cell_result,F{Owner{11U,42U},2ULL,2ULL},102ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,2ULL,2ULL,true,2ULL,true,BP::running,true,J::unknown,A::unknown,false,K::close_ready,V{P::close_ready,2ULL,2ULL,2ULL,102ULL,18U,81U,false,false,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,true}},
    {E::authorize_close,F{Owner{11U,42U},2ULL,2ULL},102ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::close_once,V{P::closing,2ULL,2ULL,2ULL,102ULL,18U,81U,true,false,2ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL,true}},
    {E::close_result,F{Owner{11U,42U},2ULL,2ULL},102ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_ready,V{P::join_ready,2ULL,2ULL,2ULL,0ULL,18U,81U,true,true,2ULL,2ULL,2ULL,1ULL,1ULL,1ULL,1ULL,true}},
    {E::authorize_join,F{Owner{11U,42U},2ULL,2ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,2ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_once,V{P::joining,2ULL,2ULL,2ULL,0ULL,18U,81U,true,true,2ULL,2ULL,2ULL,2ULL,1ULL,1ULL,1ULL,true}},
    {E::join_result,F{Owner{11U,42U},2ULL,2ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::completion,A::unknown,false,K::await_ack,V{P::await_ack,2ULL,2ULL,2ULL,0ULL,18U,81U,true,true,2ULL,2ULL,2ULL,2ULL,2ULL,1ULL,1ULL,false}},
    {E::authorize_ack,F{Owner{11U,42U},2ULL,2ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::ack_once,V{P::acking,2ULL,2ULL,2ULL,0ULL,18U,81U,true,true,2ULL,2ULL,2ULL,2ULL,2ULL,2ULL,1ULL,false}},
    {E::ack_result,F{Owner{11U,42U},2ULL,2ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::joined,true,K::joined,V{P::retired,2ULL,0ULL,2ULL,0ULL,0U,0U,false,false,2ULL,2ULL,2ULL,2ULL,2ULL,2ULL,2ULL,false}},
    {E::window_close,F{Owner{11U,42U},0ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::known_retired,V{P::retired,2ULL,0ULL,2ULL,0ULL,0U,0U,false,false,2ULL,2ULL,2ULL,2ULL,2ULL,2ULL,2ULL,false}},
};

constexpr Row rows_1[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::start_refused,V{P::start_refused,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::retry_required,V{P::start_refused,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cancel,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cancel_intent,V{P::start_refused,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::window_close,F{Owner{11U,42U},0ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::active_wait,V{P::start_refused,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,2ULL,0ULL,0U,0U,false,false,2ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,2ULL},102ULL,18U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,2ULL,102ULL,18U,0U,false,false,2ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,2ULL},102ULL,18U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,2ULL,102ULL,18U,0U,false,false,2ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,2ULL},102ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,2ULL,102ULL,18U,0U,false,false,2ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,2ULL},102ULL,18U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,2ULL,102ULL,18U,0U,false,false,2ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,2ULL},102ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,2ULL,102ULL,18U,81U,false,false,2ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,2ULL},102ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,2ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::close_ready,V{P::close_ready,1ULL,1ULL,2ULL,102ULL,18U,81U,false,false,2ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,2ULL},102ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::close_once,V{P::closing,1ULL,1ULL,2ULL,102ULL,18U,81U,true,false,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::close_result,F{Owner{11U,42U},1ULL,2ULL},102ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_ready,V{P::join_ready,1ULL,1ULL,2ULL,0ULL,18U,81U,true,true,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_join,F{Owner{11U,42U},1ULL,2ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,1ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_once,V{P::joining,1ULL,1ULL,2ULL,0ULL,18U,81U,true,true,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true}},
    {E::join_result,F{Owner{11U,42U},1ULL,2ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::completion,A::unknown,false,K::await_ack,V{P::await_ack,1ULL,1ULL,2ULL,0ULL,18U,81U,true,true,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,false}},
    {E::authorize_ack,F{Owner{11U,42U},1ULL,2ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::ack_once,V{P::acking,1ULL,1ULL,2ULL,0ULL,18U,81U,true,true,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,false}},
    {E::ack_result,F{Owner{11U,42U},1ULL,2ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::joined,false,K::joined,V{P::ready,1ULL,0ULL,2ULL,0ULL,0U,0U,false,false,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,false}},
};

constexpr Row rows_2[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,82U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::busy,1ULL,1ULL,false,0ULL,false,BP::queued,false,J::unknown,A::unknown,false,K::close_ready,V{P::close_ready,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::close_once,V{P::closing,1ULL,1ULL,1ULL,101ULL,17U,82U,true,false,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::close_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::busy_refused,V{P::busy_refused,1ULL,1ULL,1ULL,0ULL,17U,82U,true,true,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_join,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,1ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::no_effect,V{P::busy_refused,1ULL,1ULL,1ULL,0ULL,17U,82U,true,true,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::retry_required,V{P::busy_refused,1ULL,1ULL,1ULL,0ULL,17U,82U,true,true,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,2ULL,0ULL,0U,0U,false,false,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,2ULL},103ULL,19U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,2ULL,103ULL,19U,0U,false,false,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,2ULL},103ULL,19U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,2ULL,103ULL,19U,0U,false,false,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,2ULL},103ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,2ULL,103ULL,19U,0U,false,false,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,2ULL},103ULL,19U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,2ULL,103ULL,19U,0U,false,false,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,2ULL},103ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,2ULL,103ULL,19U,81U,false,false,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,2ULL},103ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,2ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::close_ready,V{P::close_ready,1ULL,1ULL,2ULL,103ULL,19U,81U,false,false,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,2ULL},103ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::close_once,V{P::closing,1ULL,1ULL,2ULL,103ULL,19U,81U,true,false,2ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::close_result,F{Owner{11U,42U},1ULL,2ULL},103ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_ready,V{P::join_ready,1ULL,1ULL,2ULL,0ULL,19U,81U,true,true,2ULL,2ULL,2ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_join,F{Owner{11U,42U},1ULL,2ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,1ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_once,V{P::joining,1ULL,1ULL,2ULL,0ULL,19U,81U,true,true,2ULL,2ULL,2ULL,1ULL,0ULL,0ULL,0ULL,true}},
    {E::join_result,F{Owner{11U,42U},1ULL,2ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::completion,A::unknown,false,K::await_ack,V{P::await_ack,1ULL,1ULL,2ULL,0ULL,19U,81U,true,true,2ULL,2ULL,2ULL,1ULL,1ULL,0ULL,0ULL,false}},
    {E::authorize_ack,F{Owner{11U,42U},1ULL,2ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::ack_once,V{P::acking,1ULL,1ULL,2ULL,0ULL,19U,81U,true,true,2ULL,2ULL,2ULL,1ULL,1ULL,1ULL,0ULL,false}},
    {E::ack_result,F{Owner{11U,42U},1ULL,2ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::joined,false,K::joined,V{P::ready,1ULL,0ULL,2ULL,0ULL,0U,0U,false,false,2ULL,2ULL,2ULL,1ULL,1ULL,1ULL,1ULL,false}},
};

constexpr Row rows_3[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,1ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::close_ready,V{P::close_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::close_once,V{P::closing,1ULL,1ULL,1ULL,101ULL,17U,81U,true,false,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::close_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_ready,V{P::join_ready,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_join,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,1ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_once,V{P::joining,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true}},
    {E::join_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::busy,A::unknown,false,K::join_busy,V{P::join_ready,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::busy,V{P::join_ready,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_join,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,1ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_once,V{P::joining,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,2ULL,0ULL,0ULL,0ULL,true}},
    {E::join_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::completion,A::unknown,false,K::await_ack,V{P::await_ack,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,2ULL,1ULL,0ULL,0ULL,false}},
    {E::authorize_ack,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::ack_once,V{P::acking,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,false}},
    {E::ack_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::busy,false,K::ack_busy,V{P::await_ack,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,false}},
    {E::queue,F{Owner{11U,42U},2ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::busy,V{P::await_ack,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,false}},
    {E::authorize_ack,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::ack_once,V{P::acking,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,2ULL,1ULL,2ULL,0ULL,false}},
    {E::ack_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::joined,false,K::joined,V{P::ready,1ULL,0ULL,1ULL,0ULL,0U,0U,false,false,1ULL,1ULL,1ULL,2ULL,1ULL,2ULL,1ULL,false}},
};

constexpr Row rows_4[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,1ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::close_ready,V{P::close_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::close_once,V{P::closing,1ULL,1ULL,1ULL,101ULL,17U,81U,true,false,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::close_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_ready,V{P::join_ready,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_join,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,1ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_once,V{P::joining,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true}},
    {E::join_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::held,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true}},
    {E::queue,F{Owner{11U,42U},2ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true}},
    {E::window_close,F{Owner{11U,42U},0ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true}},
};

constexpr Row rows_5[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,1ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::close_ready,V{P::close_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::close_once,V{P::closing,1ULL,1ULL,1ULL,101ULL,17U,81U,true,false,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::close_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,true,false,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,true,false,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_join,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,1ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,true,false,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
};

constexpr Row rows_6[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_7[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,0ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_8[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,11U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,11U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_9[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},9ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_10[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_11[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,43U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_12[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,18U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_13[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},102ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_14[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,18U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_15[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::failed,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_16[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::abandoned,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_17[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_18[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::timeout,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::pending,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_19[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_20[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,259U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_21[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,99U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_22[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,83U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_23[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::direct,1ULL,1ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_24[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,2ULL,1ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_25[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,2ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_26[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,1ULL,false,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_27[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,1ULL,true,1ULL,false,BP::running,true,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_28[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,1ULL,true,2ULL,true,BP::running,true,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_29[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,82U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::busy,1ULL,1ULL,true,1ULL,true,BP::queued,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_30[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,82U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::busy,1ULL,1ULL,false,0ULL,false,BP::queued,true,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_31[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,82U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::busy,1ULL,1ULL,false,0ULL,false,BP::running,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_32[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::busy,1ULL,1ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_33[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_34[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,1ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::close_ready,V{P::close_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::close_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
};

constexpr Row rows_35[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,1ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::close_ready,V{P::close_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_join,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,1ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
};

constexpr Row rows_36[]{
    {E::queue,F{Owner{12U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wrong_owner,V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,43U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wrong_owner,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cancel,F{Owner{11U,42U},0ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::stale_ui,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::busy,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cancel,F{Owner{12U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wrong_owner,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cancel,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cancel_intent,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,1ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::close_ready,V{P::close_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::close_once,V{P::closing,1ULL,1ULL,1ULL,101ULL,17U,81U,true,false,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::close_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_ready,V{P::join_ready,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::cancel,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::late_ui,V{P::join_ready,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_join,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,1ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_once,V{P::joining,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true}},
    {E::join_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::completion,A::unknown,false,K::await_ack,V{P::await_ack,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,false}},
    {E::authorize_ack,F{Owner{11U,42U},2ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::stale_ui,V{P::await_ack,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,false}},
    {E::authorize_ack,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::ack_once,V{P::acking,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,false}},
    {E::ack_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::joined,false,K::joined,V{P::ready,1ULL,0ULL,1ULL,0ULL,0U,0U,false,false,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,false}},
};

constexpr Row rows_37[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,18446744073709551615ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,18446744073709551615ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_38[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,18446744073709551614ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,18446744073709551615ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,18446744073709551615ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::start_refused,V{P::start_refused,1ULL,1ULL,18446744073709551615ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::held,V{P::held,1ULL,1ULL,18446744073709551615ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_39[]{
    {E::queue,F{Owner{11U,42U},0ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::ticket_limit,V{P::ready,18446744073709551615ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
};

constexpr Row rows_40[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,1ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::close_ready,V{P::close_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::close_once,V{P::closing,1ULL,1ULL,1ULL,101ULL,17U,81U,true,false,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::close_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_ready,V{P::join_ready,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_join,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,1ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_once,V{P::joining,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true}},
    {E::join_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::busy,A::unknown,false,K::held,V{P::held,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true}},
};

constexpr Row rows_41[]{
    {E::queue,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::queued,V{P::queued,1ULL,1ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::launch,F{Owner{11U,42U},1ULL,0ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::launch_once,V{P::launching,1ULL,1ULL,1ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::start_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::running,V{P::running,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::wait_ready,V{P::wait_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::wait_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::signal,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::signaled,V{P::signaled,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::identity_after_signal,F{Owner{11U,42U},1ULL,1ULL},101ULL,17U,42U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::exit_ready,V{P::exit_ready,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::exit_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,81U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::cell_ready,V{P::cell_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false}},
    {E::cell_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::direct,1ULL,1ULL,true,1ULL,true,BP::running,true,J::unknown,A::unknown,false,K::close_ready,V{P::close_ready,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_close,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::close_once,V{P::closing,1ULL,1ULL,1ULL,101ULL,17U,81U,true,false,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::close_result,F{Owner{11U,42U},1ULL,1ULL},101ULL,0U,0U,true,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_ready,V{P::join_ready,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,true}},
    {E::authorize_join,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,1ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::join_once,V{P::joining,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true}},
    {E::join_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::completion,A::unknown,false,K::await_ack,V{P::await_ack,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,false}},
    {E::authorize_ack,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::unknown,false,K::ack_once,V{P::acking,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,false}},
    {E::ack_result,F{Owner{11U,42U},1ULL,1ULL},0ULL,0U,0U,false,0U,Wait::unknown,Kind::unknown,0ULL,0ULL,false,0ULL,false,BP::unknown,false,J::unknown,A::busy,true,K::held,V{P::held,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,false}},
};

constexpr Scenario scenarios[]{
    {"normal-natural-thread-before-portable",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_0,std::size(rows_0),V{P::retired,2ULL,0ULL,2ULL,0ULL,0U,0U,false,false,2ULL,2ULL,2ULL,2ULL,2ULL,2ULL,2ULL,false},false},
    {"start-refused-explicit-retry",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_1,std::size(rows_1),V{P::ready,1ULL,0ULL,2ULL,0ULL,0U,0U,false,false,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,false},false},
    {"preclaim-busy-no-portable-join",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_2,std::size(rows_2),V{P::ready,1ULL,0ULL,2ULL,0ULL,0U,0U,false,false,2ULL,2ULL,2ULL,1ULL,1ULL,1ULL,1ULL,false},false},
    {"join-and-ack-busy-no-false-retirement",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_3,std::size(rows_3),V{P::ready,1ULL,0ULL,1ULL,0ULL,0U,0U,false,false,1ULL,1ULL,1ULL,2ULL,1ULL,2ULL,1ULL,false},false},
    {"portable-held-after-known-thread-close",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_4,std::size(rows_4),V{P::held,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true},false},
    {"close-failure-retain-handle-token",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_5,std::size(rows_5),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,true,false,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true},false},
    {"nonzero-handle-zero-thread",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_6,std::size(rows_6),V{P::held,1ULL,1ULL,1ULL,101ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"null-handle-nonzero-thread",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_7,std::size(rows_7),V{P::held,1ULL,1ULL,1ULL,0ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"returned-owner-thread-alias",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_8,std::size(rows_8),V{P::held,1ULL,1ULL,1ULL,101ULL,11U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"wrong-active-start-ticket-retains-raw",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_9,std::size(rows_9),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"query-failed",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_10,std::size(rows_10),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"wrong-process",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_11,std::size(rows_11),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"wrong-thread",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_12,std::size(rows_12),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"wrong-held-tag",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_13,std::size(rows_13),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"postsignal-identity-mismatch",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_14,std::size(rows_14),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"wait-failed",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_15,std::size(rows_15),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"wait-abandoned",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_16,std::size(rows_16),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"wait-unknown",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_17,std::size(rows_17),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"exit-before-signal",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_18,std::size(rows_18),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"exit-query-failed",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_19,std::size(rows_19),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"still-active-forbidden",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_20,std::size(rows_20),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"unexpected-exit",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_21,std::size(rows_21),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"known-held-exit",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_22,std::size(rows_22),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"missing-publication",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_23,std::size(rows_23),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"wrong-cell-ticket",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_24,std::size(rows_24),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"wrong-cell-attempt",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_25,std::size(rows_25),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"missing-direct-token",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_26,std::size(rows_26),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"foreign-token",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_27,std::size(rows_27),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"wrong-token-ticket",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_28,std::size(rows_28),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"busy-with-token",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_29,std::size(rows_29),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"busy-claimed-worker",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_30,std::size(rows_30),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"busy-wrong-bridge-phase",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_31,std::size(rows_31),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,82U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"exit-cell-kind-mismatch",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_32,std::size(rows_32),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"close-before-cell-join",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_33,std::size(rows_33),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},false},
    {"unauthorized-close-result",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_34,std::size(rows_34),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true},false},
    {"unjoined-portable-token",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_35,std::size(rows_35),V{P::held,1ULL,1ULL,1ULL,101ULL,17U,81U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,true},false},
    {"owner-and-stale-ui-no-effect",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_36,std::size(rows_36),V{P::ready,1ULL,0ULL,1ULL,0ULL,0U,0U,false,false,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,false},false},
    {"attempt-wrap-no-launch",V{P::ready,0ULL,0ULL,18446744073709551615ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_37,std::size(rows_37),V{P::held,1ULL,1ULL,18446744073709551615ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},true},
    {"attempt-final-no-wrap",V{P::ready,0ULL,0ULL,18446744073709551614ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_38,std::size(rows_38),V{P::held,1ULL,1ULL,18446744073709551615ULL,0ULL,0U,0U,false,false,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},true},
    {"ticket-no-wrap",V{P::ready,18446744073709551615ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_39,std::size(rows_39),V{P::ready,18446744073709551615ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},true},
    {"wrong-portable-join-outcome",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_40,std::size(rows_40),V{P::held,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,true},false},
    {"wrong-ack-retired-on-busy",V{P::ready,0ULL,0ULL,0ULL,0ULL,0U,0U,false,false,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,false},rows_41,std::size(rows_41),V{P::held,1ULL,1ULL,1ULL,0ULL,17U,81U,true,true,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,false},false},
};
std::size_t checks{};
void need(bool good,const char* where,std::size_t ordinal) {
    ++checks;if(!good){std::fprintf(stderr,"NATIVE_TRANSPORT_POLICY_HOLD %s %zu\n",where,ordinal);std::exit(1);}
}
K dispatch(t::Policy& p,const Row& r) noexcept {
    switch(r.event){
    case E::window_close:return p.window_close(r.facts.owner);
    case E::queue:return p.queue(r.facts.owner,r.facts.ticket);
    case E::launch:return p.launch(r.facts.owner,r.facts.ticket,r.flag);
    case E::cancel:return p.cancel(r.facts.owner,r.facts.ticket);
    case E::start_result:return p.start_result({r.facts,r.handle,r.thread});
    case E::identity:return p.identity({r.facts,r.handle,r.thread,r.process,r.flag},false);
    case E::identity_after_signal:return p.identity({r.facts,r.handle,r.thread,r.process,r.flag},true);
    case E::wait_result:return p.wait_result({r.facts,r.handle,r.wait});
    case E::exit_result:return p.exit_result({r.facts,r.handle,r.flag,r.exit_code});
    case E::cell_result:return p.cell_result({r.facts,r.handle,r.flag,r.cell_ticket,r.cell_attempt,
        r.kind,r.live_token,r.token_ticket,r.bound,r.bridge,r.worker_called});
    case E::authorize_close:return p.authorize_close(r.facts,r.handle);
    case E::close_result:return p.close_result({r.facts,r.handle,r.flag});
    case E::authorize_join:return p.authorize_join(r.facts,r.token_ticket);
    case E::join_result:return p.join_result({r.facts,r.join,r.flag});
    case E::authorize_ack:return p.authorize_ack(r.facts);
    case E::ack_result:return p.ack_result({r.facts,r.ack,r.portable_retired});
    }
    return K::held;
}
}
int main(){
    std::size_t cases=0U,events=0U,held=0U,launch=0U,close=0U,join=0U,ack=0U,pending=0U,seeds=0U;
    t::Policy invalid_thread({0U,42U}),invalid_process({11U,0U});
    need(invalid_thread.internal_view().phase==P::held&&invalid_thread.queue({0U,42U},1U)==K::held,"invalid owner",1U);
    need(invalid_process.internal_view().phase==P::held&&invalid_process.queue({11U,0U},1U)==K::held,"invalid owner",2U);
    for(const auto& scenario:scenarios){
        t::Policy policy({11U,42U});
#if defined(FLITZ_PRIVATE_V1_NATIVE_TRANSPORT_POLICY_TEST_PROBE)
        if(scenario.probe_only){t::PolicyFixtureAccess::seed(policy,scenario.seed);++seeds;}
#else
        if(scenario.probe_only)continue;
#endif
        need(policy.internal_view()==scenario.seed,scenario.name,0U);
        ++cases;
        for(std::size_t i=0U;i<scenario.count;++i){
            const auto code=dispatch(policy,scenario.rows[i]);
            need(code==scenario.rows[i].code,scenario.name,i+1U);
            need(policy.internal_view()==scenario.rows[i].expected,scenario.name,i+1U);
            ++events;
            if(code==K::held)++held;
            if(code==K::launch_once)++launch;
            if(code==K::close_once)++close;
            if(code==K::join_once)++join;
            if(code==K::ack_once)++ack;
            if(code==K::pending)++pending;
        }
        need(policy.internal_view()==scenario.expected_final,scenario.name,scenario.count+1U);
    }
#if defined(FLITZ_PRIVATE_V1_NATIVE_TRANSPORT_POLICY_TEST_PROBE)
    constexpr unsigned probe=1U;
#else
    constexpr unsigned probe=0U;
#endif
    std::printf("FLITZ_RAM_PRESSURE_GUI_NATIVE_TRANSPORT_POLICY_V1 probe=%u scenarios=%zu events=%zu held=%zu launch=%zu close=%zu join=%zu ack=%zu pending=%zu seeds=%zu checks=%zu OS=NO HANDLE=INVENTED WORKER=NO\n",
        probe,cases,events,held,launch,close,join,ack,pending,seeds,checks);
}
