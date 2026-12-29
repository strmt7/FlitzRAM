// Original pure pressure GUI intent model controls, mechanically generated
// exact typed rows from independently frozen R0a and additive R0b fixtures.
// No actual worker, parser, native, OS, file or UI.
#include "pressure_workspace_gui_model_v1.hpp"
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <iterator>

namespace g=flitz::research::private_v1_pressure_gui;
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MODEL_TEST_PROBE)
namespace flitz::research::private_v1_pressure_gui {
struct ModelFixtureAccess {
    static void seed(Model& m,View v) noexcept {m.v_=v;}
};
}
#endif
namespace {
using P=g::Phase;using O=g::Op;using K=g::Code;using M=g::Metrics;using R=g::ResultLabel;
using W=g::WorkerStatus;using C=g::ChildStatus;using I=g::Intent;using F=g::CompletionFacts;using V=g::View;
enum class E {submit,take,complete,ack,cancel,window_close};
struct Row {E event;I intent;F facts;std::uint64_t id;K code;V expected;};
struct Scenario {const char* name;V seed;const Row* rows;std::size_t count;V expected_final;bool probe_only;};
constexpr Row rows_0[]{
    {E::window_close,I{},F{},0ULL,K::confirm_close,V{P::ready,false,true,true,0ULL,0ULL,false,0ULL,0ULL,O::none,false,0ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::submit,I{O::create,0ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::create,false,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::take,I{},F{},1ULL,K::running,V{P::running,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::create,false,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::complete,I{},F{1ULL,true,W::controller_result,W::controller_result,C::created,true,true,true,0ULL,1ULL,false,false,0U,true,0U,true,0U,0U,65536U},0ULL,K::completion,V{P::pending,true,true,true,0ULL,1ULL,false,1ULL,1ULL,O::create,false,1ULL,0ULL,0U,0U,M::current,0U,65536U,0U,false,R::created}},
    {E::ack,I{},F{},1ULL,K::joined,V{P::ready,true,true,true,0ULL,1ULL,false,1ULL,0ULL,O::none,false,1ULL,1ULL,0U,0U,M::current,0U,65536U,0U,false,R::created}},
    {E::submit,I{O::put,0ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,0ULL,1ULL,false,2ULL,2ULL,O::put,false,2ULL,1ULL,0U,0U,M::prior,0U,65536U,0U,false,R::none}},
    {E::take,I{},F{},2ULL,K::running,V{P::running,true,true,true,0ULL,1ULL,false,2ULL,2ULL,O::put,false,2ULL,1ULL,0U,0U,M::prior,0U,65536U,0U,false,R::none}},
    {E::complete,I{},F{2ULL,true,W::controller_result,W::controller_result,C::committed,true,true,true,1ULL,2ULL,false,false,0U,true,0U,true,1U,512U,65680U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,2ULL,false,2ULL,2ULL,O::put,false,2ULL,1ULL,0U,0U,M::current,512U,65680U,1U,false,R::committed}},
    {E::ack,I{},F{},2ULL,K::joined,V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::committed}},
    {E::submit,I{O::status,0ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::observed,true,true,true,1ULL,2ULL,false,false,0U,true,8U,true,1U,512U,65680U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,8U,M::current,512U,65680U,1U,false,R::observed}},
    {E::ack,I{},F{},3ULL,K::joined,V{P::ready,true,true,true,1ULL,2ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,8U,M::current,512U,65680U,1U,false,R::observed}},
    {E::submit,I{O::read,1ULL,128U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,4ULL,4ULL,O::read,false,4ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},4ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,4ULL,4ULL,O::read,false,4ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{4ULL,true,W::controller_result,W::controller_result,C::restored,true,true,true,1ULL,3ULL,false,false,128U,true,0U,true,1U,512U,65680U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,3ULL,false,4ULL,4ULL,O::read,false,4ULL,3ULL,128U,0U,M::current,512U,65680U,1U,false,R::restored}},
    {E::ack,I{},F{},4ULL,K::joined,V{P::ready,true,true,true,1ULL,3ULL,false,4ULL,0ULL,O::none,false,4ULL,4ULL,128U,0U,M::current,512U,65680U,1U,false,R::restored}},
    {E::submit,I{O::batch,1ULL,256U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,3ULL,false,5ULL,5ULL,O::batch,false,5ULL,4ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},5ULL,K::running,V{P::running,true,true,true,1ULL,3ULL,false,5ULL,5ULL,O::batch,false,5ULL,4ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{5ULL,true,W::controller_result,W::controller_result,C::restored,true,true,true,1ULL,4ULL,false,false,256U,true,0U,true,1U,512U,65680U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,4ULL,false,5ULL,5ULL,O::batch,false,5ULL,4ULL,256U,0U,M::current,512U,65680U,1U,false,R::restored}},
    {E::ack,I{},F{},5ULL,K::joined,V{P::ready,true,true,true,1ULL,4ULL,false,5ULL,0ULL,O::none,false,5ULL,5ULL,256U,0U,M::current,512U,65680U,1U,false,R::restored}},
    {E::submit,I{O::replace,1ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,4ULL,false,6ULL,6ULL,O::replace,false,6ULL,5ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},6ULL,K::running,V{P::running,true,true,true,1ULL,4ULL,false,6ULL,6ULL,O::replace,false,6ULL,5ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{6ULL,true,W::controller_result,W::controller_result,C::committed,true,true,true,2ULL,5ULL,false,false,0U,true,0U,true,1U,96U,65648U},0ULL,K::completion,V{P::pending,true,true,true,2ULL,5ULL,false,6ULL,6ULL,O::replace,false,6ULL,5ULL,0U,0U,M::current,96U,65648U,1U,false,R::committed}},
    {E::ack,I{},F{},6ULL,K::joined,V{P::ready,true,true,true,2ULL,5ULL,false,6ULL,0ULL,O::none,false,6ULL,6ULL,0U,0U,M::current,96U,65648U,1U,false,R::committed}},
    {E::submit,I{O::erase,2ULL,0U,8U,true,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,2ULL,5ULL,false,7ULL,7ULL,O::erase,false,7ULL,6ULL,0U,0U,M::prior,96U,65648U,1U,false,R::none}},
    {E::take,I{},F{},7ULL,K::running,V{P::running,true,true,true,2ULL,5ULL,false,7ULL,7ULL,O::erase,false,7ULL,6ULL,0U,0U,M::prior,96U,65648U,1U,false,R::none}},
    {E::complete,I{},F{7ULL,true,W::controller_result,W::controller_result,C::committed,true,true,true,3ULL,5ULL,false,false,0U,true,0U,true,0U,0U,65536U},0ULL,K::completion,V{P::pending,true,true,true,3ULL,5ULL,false,7ULL,7ULL,O::erase,false,7ULL,6ULL,0U,0U,M::current,0U,65536U,0U,false,R::committed}},
    {E::ack,I{},F{},7ULL,K::joined,V{P::ready,true,true,true,3ULL,5ULL,false,7ULL,0ULL,O::none,false,7ULL,7ULL,0U,0U,M::current,0U,65536U,0U,false,R::committed}},
    {E::window_close,I{},F{},0ULL,K::confirm_close,V{P::ready,true,true,true,3ULL,5ULL,false,7ULL,0ULL,O::none,false,7ULL,7ULL,0U,0U,M::current,0U,65536U,0U,false,R::committed}},
    {E::submit,I{O::close,3ULL,0U,8U,true,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,3ULL,5ULL,false,8ULL,8ULL,O::close,false,8ULL,7ULL,0U,0U,M::prior,0U,65536U,0U,false,R::none}},
    {E::take,I{},F{},8ULL,K::running,V{P::running,true,true,true,3ULL,5ULL,false,8ULL,8ULL,O::close,false,8ULL,7ULL,0U,0U,M::prior,0U,65536U,0U,false,R::none}},
    {E::complete,I{},F{8ULL,true,W::closed,W::closed,C::closed,true,true,false,3ULL,5ULL,true,true,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,false,true,true,3ULL,5ULL,false,8ULL,8ULL,O::close,false,8ULL,7ULL,0U,0U,M::none,0U,0U,0U,false,R::closed}},
    {E::ack,I{},F{},8ULL,K::joined,V{P::retired,false,true,true,3ULL,5ULL,false,8ULL,0ULL,O::none,false,8ULL,8ULL,0U,0U,M::none,0U,0U,0U,false,R::closed}},
    {E::window_close,I{},F{},0ULL,K::known_retired,V{P::retired,false,true,true,3ULL,5ULL,false,8ULL,0ULL,O::none,false,8ULL,8ULL,0U,0U,M::none,0U,0U,0U,false,R::closed}},
};

constexpr Row rows_1[]{
    {E::submit,I{O::create,0ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::create,false,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::cancel,I{},F{},1ULL,K::cancel_requested,V{P::queued,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::create,true,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::take,I{},F{},1ULL,K::running,V{P::running,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::create,true,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::complete,I{},F{1ULL,true,W::cancelled,W::cancelled,C::syntax,true,true,false,0ULL,0ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::create,true,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,true,R::cancelled}},
    {E::ack,I{},F{},1ULL,K::joined,V{P::ready,false,true,true,0ULL,0ULL,false,1ULL,0ULL,O::none,false,1ULL,1ULL,0U,0U,M::none,0U,0U,0U,true,R::cancelled}},
    {E::cancel,I{},F{},1ULL,K::stale_ui,V{P::ready,false,true,true,0ULL,0ULL,false,1ULL,0ULL,O::none,false,1ULL,1ULL,0U,0U,M::none,0U,0U,0U,true,R::cancelled}},
    {E::submit,I{O::create,0ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,false,true,true,0ULL,0ULL,false,2ULL,2ULL,O::create,false,2ULL,1ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::take,I{},F{},2ULL,K::running,V{P::running,false,true,true,0ULL,0ULL,false,2ULL,2ULL,O::create,false,2ULL,1ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::complete,I{},F{2ULL,true,W::controller_result,W::controller_result,C::created,true,true,true,0ULL,1ULL,false,false,0U,true,0U,true,0U,0U,65536U},0ULL,K::completion,V{P::pending,true,true,true,0ULL,1ULL,false,2ULL,2ULL,O::create,false,2ULL,1ULL,0U,0U,M::current,0U,65536U,0U,false,R::created}},
    {E::ack,I{},F{},2ULL,K::joined,V{P::ready,true,true,true,0ULL,1ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,0U,65536U,0U,false,R::created}},
};

constexpr Row rows_2[]{
    {E::submit,I{O::replace,1ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::replace,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::replace,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::cancel,I{},F{},3ULL,K::cancel_requested,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::replace,true,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::committed,true,true,true,2ULL,3ULL,false,false,0U,true,0U,true,1U,64U,65616U},0ULL,K::completion,V{P::pending,true,true,true,2ULL,3ULL,false,3ULL,3ULL,O::replace,true,3ULL,2ULL,0U,0U,M::current,64U,65616U,1U,true,R::committed}},
    {E::cancel,I{},F{},3ULL,K::late_ui,V{P::pending,true,true,true,2ULL,3ULL,false,3ULL,3ULL,O::replace,true,3ULL,2ULL,0U,0U,M::current,64U,65616U,1U,true,R::committed}},
    {E::ack,I{},F{},3ULL,K::joined,V{P::ready,true,true,true,2ULL,3ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::current,64U,65616U,1U,true,R::committed}},
};

constexpr Row rows_3[]{
    {E::submit,I{O::read,1ULL,32U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::status,0ULL,0U,6U,false,true,true,false},F{},0ULL,K::busy,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::ack,I{},F{},2ULL,K::stale_ui,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::cancel,I{},F{},2ULL,K::stale_ui,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::window_close,I{},F{},0ULL,K::active_wait,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::ack,I{},F{},3ULL,K::early_ui,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::restored,true,true,true,1ULL,3ULL,false,false,32U,true,0U,true,1U,512U,65680U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,3ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,32U,0U,M::current,512U,65680U,1U,false,R::restored}},
    {E::ack,I{},F{},2ULL,K::stale_ui,V{P::pending,true,true,true,1ULL,3ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,32U,0U,M::current,512U,65680U,1U,false,R::restored}},
    {E::ack,I{},F{},3ULL,K::joined,V{P::ready,true,true,true,1ULL,3ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,32U,0U,M::current,512U,65680U,1U,false,R::restored}},
};

constexpr Row rows_4[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},2ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::window_close,I{},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::cancel,I{},F{},3ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_5[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{2ULL,false,W::syntax,W::syntax,C::syntax,false,false,false,0ULL,0ULL,false,false,0U,false,0U,false,0U,0U,0U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::ack,I{},F{},3ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_6[]{
    {E::submit,I{O::status,0ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,false,W::syntax,W::syntax,C::syntax,false,false,false,0ULL,0ULL,false,false,0U,false,0U,false,0U,0U,0U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_7[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,false,W::controller_result,W::controller_result,C::restored,true,true,true,1ULL,3ULL,false,false,1U,true,0U,true,1U,512U,65680U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_8[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::closed,W::controller_result,C::restored,true,true,true,1ULL,3ULL,false,false,1U,true,0U,true,1U,512U,65680U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_9[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::restored,false,true,true,1ULL,3ULL,false,false,1U,true,0U,true,1U,512U,65680U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_10[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::restored,true,false,true,1ULL,3ULL,false,false,1U,true,0U,true,1U,512U,65680U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_11[]{
    {E::submit,I{O::put,1ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::committed,true,true,true,3ULL,3ULL,false,false,0U,true,0U,true,1U,512U,65680U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_12[]{
    {E::submit,I{O::put,1ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::committed,true,true,true,1ULL,3ULL,false,false,0U,true,0U,true,1U,512U,65680U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_13[]{
    {E::submit,I{O::read,1ULL,256U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::restored,true,true,true,1ULL,3ULL,false,false,257U,true,0U,true,1U,512U,65680U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_14[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::restored,true,true,true,1ULL,3ULL,false,false,1U,false,0U,true,1U,512U,65680U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_15[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::restored,true,true,true,1ULL,3ULL,false,false,2U,true,0U,true,1U,512U,65680U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_16[]{
    {E::submit,I{O::status,0ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::observed,true,true,true,1ULL,2ULL,false,false,0U,true,8U,false,1U,512U,65680U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_17[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::sample_refused,true,true,true,1ULL,2ULL,false,false,1U,true,0U,true,0U,0U,0U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_18[]{
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::close,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::close,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::closed,W::closed,C::closed,true,true,false,1ULL,2ULL,false,true,0U,true,0U,true,0U,0U,0U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::close,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::close,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_19[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::restored,true,true,true,1ULL,1ULL,false,false,1U,true,0U,true,1U,512U,65680U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_20[]{
    {E::submit,I{O::create,0ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::create,false,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::take,I{},F{},1ULL,K::running,V{P::running,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::create,false,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::complete,I{},F{1ULL,true,W::sampler_failed,W::sampler_failed,C::syntax,true,true,false,0ULL,0ULL,true,false,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,false,true,true,0ULL,0ULL,true,1ULL,1ULL,O::create,false,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::sampler_failed}},
    {E::ack,I{},F{},1ULL,K::joined,V{P::retired,false,true,true,0ULL,0ULL,true,1ULL,0ULL,O::none,false,1ULL,1ULL,0U,0U,M::none,0U,0U,0U,false,R::sampler_failed}},
    {E::window_close,I{},F{},0ULL,K::known_retired,V{P::retired,false,true,true,0ULL,0ULL,true,1ULL,0ULL,O::none,false,1ULL,1ULL,0U,0U,M::none,0U,0U,0U,false,R::sampler_failed}},
};

constexpr Row rows_21[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::sampler_failed,W::sampler_failed,C::syntax,true,true,true,1ULL,2ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,2ULL,true,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::sampler_failed}},
    {E::ack,I{},F{},3ULL,K::joined,V{P::ready,true,true,true,1ULL,2ULL,true,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::sampler_failed}},
    {E::submit,I{O::put,1ULL,0U,8U,false,true,true,false},F{},0ULL,K::blocked,V{P::ready,true,true,true,1ULL,2ULL,true,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::sampler_failed}},
    {E::submit,I{O::status,0ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,true,4ULL,4ULL,O::status,false,4ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},4ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,true,4ULL,4ULL,O::status,false,4ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{4ULL,true,W::controller_result,W::controller_result,C::observed,true,true,true,1ULL,2ULL,false,false,0U,true,8U,true,1U,512U,65680U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,2ULL,true,4ULL,4ULL,O::status,false,4ULL,3ULL,0U,8U,M::current,512U,65680U,1U,false,R::observed}},
    {E::ack,I{},F{},4ULL,K::joined,V{P::ready,true,true,true,1ULL,2ULL,true,4ULL,0ULL,O::none,false,4ULL,4ULL,0U,8U,M::current,512U,65680U,1U,false,R::observed}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,true,5ULL,5ULL,O::close,false,5ULL,4ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},5ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,true,5ULL,5ULL,O::close,false,5ULL,4ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{5ULL,true,W::closed,W::closed,C::closed,true,true,false,1ULL,2ULL,true,true,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,false,true,true,1ULL,2ULL,true,5ULL,5ULL,O::close,false,5ULL,4ULL,0U,0U,M::none,0U,0U,0U,false,R::closed}},
    {E::ack,I{},F{},5ULL,K::joined,V{P::retired,false,true,true,1ULL,2ULL,true,5ULL,0ULL,O::none,false,5ULL,5ULL,0U,0U,M::none,0U,0U,0U,false,R::closed}},
};

constexpr Row rows_22[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::sample_refused,true,true,true,1ULL,3ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,3ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::sample_refused}},
    {E::ack,I{},F{},3ULL,K::joined,V{P::ready,true,true,true,1ULL,3ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::sample_refused}},
    {E::submit,I{O::status,0ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,3ULL,false,4ULL,4ULL,O::status,false,4ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},4ULL,K::running,V{P::running,true,true,true,1ULL,3ULL,false,4ULL,4ULL,O::status,false,4ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{4ULL,true,W::controller_result,W::controller_result,C::observed,true,true,true,1ULL,3ULL,false,false,0U,true,8U,true,1U,512U,65680U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,3ULL,false,4ULL,4ULL,O::status,false,4ULL,3ULL,0U,8U,M::current,512U,65680U,1U,false,R::observed}},
    {E::ack,I{},F{},4ULL,K::joined,V{P::ready,true,true,true,1ULL,3ULL,false,4ULL,0ULL,O::none,false,4ULL,4ULL,0U,8U,M::current,512U,65680U,1U,false,R::observed}},
};

constexpr Row rows_23[]{
    {E::submit,I{O::read,1ULL,1U,32833U,false,true,true,false},F{},0ULL,K::shape,V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::read,1ULL,1U,0U,false,true,true,false},F{},0ULL,K::shape,V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::read,1ULL,1U,8U,false,false,true,false},F{},0ULL,K::shape,V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::read,1ULL,1U,8U,false,true,false,false},F{},0ULL,K::shape,V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,true},F{},0ULL,K::alias,V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::read,1ULL,257U,8U,false,true,true,false},F{},0ULL,K::preview_limit,V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::read,0ULL,1U,8U,false,true,true,false},F{},0ULL,K::stale_generation,V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::erase,1ULL,0U,8U,false,true,true,false},F{},0ULL,K::confirm_required,V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::close,1ULL,0U,8U,false,true,true,false},F{},0ULL,K::confirm_required,V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::create,0ULL,0U,8U,false,true,true,false},F{},0ULL,K::state,V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::invalid,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::shape,V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::put,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::shape,V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::read,1ULL,255U,32831U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::restored,true,true,true,1ULL,3ULL,false,false,255U,true,0U,true,1U,512U,65680U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,3ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,255U,0U,M::current,512U,65680U,1U,false,R::restored}},
    {E::ack,I{},F{},3ULL,K::joined,V{P::ready,true,true,true,1ULL,3ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,255U,0U,M::current,512U,65680U,1U,false,R::restored}},
    {E::submit,I{O::read,1ULL,256U,32832U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,3ULL,false,4ULL,4ULL,O::read,false,4ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},4ULL,K::running,V{P::running,true,true,true,1ULL,3ULL,false,4ULL,4ULL,O::read,false,4ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{4ULL,true,W::controller_result,W::controller_result,C::restored,true,true,true,1ULL,4ULL,false,false,256U,true,0U,true,1U,512U,65680U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,4ULL,false,4ULL,4ULL,O::read,false,4ULL,3ULL,256U,0U,M::current,512U,65680U,1U,false,R::restored}},
    {E::ack,I{},F{},4ULL,K::joined,V{P::ready,true,true,true,1ULL,4ULL,false,4ULL,0ULL,O::none,false,4ULL,4ULL,256U,0U,M::current,512U,65680U,1U,false,R::restored}},
};

constexpr Row rows_24[]{
    {E::submit,I{O::status,0ULL,0U,6U,false,true,true,false},F{},0ULL,K::ticket_limit,V{P::ready,true,true,true,1ULL,2ULL,false,18446744073709551614ULL,0ULL,O::none,false,0ULL,0ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::ticket_limit,V{P::ready,true,true,true,1ULL,2ULL,false,18446744073709551614ULL,0ULL,O::none,false,0ULL,0ULL,0U,0U,M::current,512U,65680U,1U,false,R::none}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,18446744073709551615ULL,18446744073709551615ULL,O::close,false,1ULL,0ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},18446744073709551615ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,18446744073709551615ULL,18446744073709551615ULL,O::close,false,1ULL,0ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{18446744073709551615ULL,true,W::closed,W::closed,C::closed,true,true,false,1ULL,2ULL,true,true,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,false,true,true,1ULL,2ULL,false,18446744073709551615ULL,18446744073709551615ULL,O::close,false,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::closed}},
    {E::ack,I{},F{},18446744073709551615ULL,K::joined,V{P::retired,false,true,true,1ULL,2ULL,false,18446744073709551615ULL,0ULL,O::none,false,1ULL,1ULL,0U,0U,M::none,0U,0U,0U,false,R::closed}},
    {E::submit,I{O::create,0ULL,0U,7U,false,true,true,false},F{},0ULL,K::retired,V{P::retired,false,true,true,1ULL,2ULL,false,18446744073709551615ULL,0ULL,O::none,false,1ULL,1ULL,0U,0U,M::none,0U,0U,0U,false,R::closed}},
};

constexpr Row rows_25[]{
    {E::submit,I{O::close,0ULL,0U,8U,true,true,true,false},F{},0ULL,K::queued,V{P::queued,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::close,false,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::take,I{},F{},1ULL,K::running,V{P::running,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::close,false,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::complete,I{},F{1ULL,true,W::closed,W::closed,C::syntax,true,true,false,0ULL,0ULL,true,false,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::close,false,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::closed}},
    {E::ack,I{},F{},1ULL,K::joined,V{P::retired,false,true,true,0ULL,0ULL,false,1ULL,0ULL,O::none,false,1ULL,1ULL,0U,0U,M::none,0U,0U,0U,false,R::closed}},
};

constexpr Row rows_26[]{
    {E::submit,I{O::read,0ULL,1U,8U,false,true,true,false},F{},0ULL,K::state,V{P::ready,false,true,true,0ULL,0ULL,false,0ULL,0ULL,O::none,false,0ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::submit,I{O::status,0ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::status,false,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::take,I{},F{},1ULL,K::running,V{P::running,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::status,false,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none}},
    {E::complete,I{},F{1ULL,true,W::controller_result,W::controller_result,C::state,true,true,false,0ULL,0ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,false,true,true,0ULL,0ULL,false,1ULL,1ULL,O::status,false,1ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::state}},
    {E::ack,I{},F{},1ULL,K::joined,V{P::ready,false,true,true,0ULL,0ULL,false,1ULL,0ULL,O::none,false,1ULL,1ULL,0U,0U,M::none,0U,0U,0U,false,R::state}},
};

constexpr Row rows_27[]{
    {E::submit,I{O::erase,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::held,W::held,C::quarantined,false,false,true,1ULL,2ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_28[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::occupied,true,true,true,1ULL,2ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_29[]{
    {E::submit,I{O::put,1ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::empty,true,true,true,1ULL,2ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_30[]{
    {E::submit,I{O::erase,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::extent,true,true,true,1ULL,2ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_31[]{
    {E::submit,I{O::status,0ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::state,true,true,true,1ULL,2ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_32[]{
    {E::submit,I{O::put,1ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::occupied,true,true,true,1ULL,3ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_33[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::empty,true,true,true,1ULL,3ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_34[]{
    {E::submit,I{O::erase,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::child_refused,true,true,true,1ULL,3ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_35[]{
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::close,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::close,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::child_refused,true,true,true,1ULL,3ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::close,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::close,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_36[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::restored,true,true,true,1ULL,3ULL,false,false,1U,true,0U,true,1U,512U,70000U},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
    {E::submit,I{O::close,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::held,V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held}},
};

constexpr Row rows_37[]{
    {E::submit,I{O::put,1ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::occupied,true,true,true,1ULL,2ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::occupied}},
    {E::ack,I{},F{},3ULL,K::joined,V{P::ready,true,true,true,1ULL,2ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::occupied}},
};

constexpr Row rows_38[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::empty,true,true,true,1ULL,2ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::empty}},
    {E::ack,I{},F{},3ULL,K::joined,V{P::ready,true,true,true,1ULL,2ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::empty}},
};

constexpr Row rows_39[]{
    {E::submit,I{O::read,1ULL,1U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::extent,true,true,true,1ULL,2ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::extent}},
    {E::ack,I{},F{},3ULL,K::joined,V{P::ready,true,true,true,1ULL,2ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::extent}},
};

constexpr Row rows_40[]{
    {E::submit,I{O::put,1ULL,0U,8U,false,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::child_refused,true,true,true,1ULL,3ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,3ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::child_refused}},
    {E::ack,I{},F{},3ULL,K::joined,V{P::ready,true,true,true,1ULL,3ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::child_refused}},
};

constexpr Row rows_41[]{
    {E::submit,I{O::erase,1ULL,0U,8U,true,true,true,false},F{},0ULL,K::queued,V{P::queued,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::take,I{},F{},3ULL,K::running,V{P::running,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::none}},
    {E::complete,I{},F{3ULL,true,W::controller_result,W::controller_result,C::child_refused,true,true,true,1ULL,2ULL,false,false,0U,true,0U,true,0U,0U,0U},0ULL,K::completion,V{P::pending,true,true,true,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::child_refused}},
    {E::ack,I{},F{},3ULL,K::joined,V{P::ready,true,true,true,1ULL,2ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::child_refused}},
};

constexpr Scenario scenarios[]{
    {"normal-explicit-workspace",V{P::ready,false,true,true,0ULL,0ULL,false,0ULL,0ULL,O::none,false,0ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none},rows_0,std::size(rows_0),V{P::retired,false,true,true,3ULL,5ULL,false,8ULL,0ULL,O::none,false,8ULL,8ULL,0U,0U,M::none,0U,0U,0U,false,R::closed},false},
    {"queued-cancel-and-fresh-flag",V{P::ready,false,true,true,0ULL,0ULL,false,0ULL,0ULL,O::none,false,0ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none},rows_1,std::size(rows_1),V{P::ready,true,true,true,0ULL,1ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,0U,65536U,0U,false,R::created},false},
    {"late-commit-not-rollback",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_2,std::size(rows_2),V{P::ready,true,true,true,2ULL,3ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::current,64U,65616U,1U,true,R::committed},false},
    {"stale-ui-and-single-flight",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_3,std::size(rows_3),V{P::ready,true,true,true,1ULL,3ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,32U,0U,M::current,512U,65680U,1U,false,R::restored},false},
    {"wrong-active-take",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_4,std::size(rows_4),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"wrong-active-completion",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_5,std::size(rows_5),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"completion-before-take",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_6,std::size(rows_6),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"unknown-transport-join",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_7,std::size(rows_7),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"returned-status-mismatch",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_8,std::size(rows_8),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"unknown-owner",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_9,std::size(rows_9),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"unknown-cursor",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_10,std::size(rows_10),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"generation-jump",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_11,std::size(rows_11),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"generation-unchanged-commit",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_12,std::size(rows_12),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"preview-oversized-result",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_13,std::size(rows_13),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"preview-tail-nonzero",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_14,std::size(rows_14),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"wrong-restored-count",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_15,std::size(rows_15),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"bad-status-rows",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_16,std::size(rows_16),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"bad-refusal-fields",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_17,std::size(rows_17),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"close-not-retired",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_18,std::size(rows_18),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::close,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"cursor-regressed",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_19,std::size(rows_19),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"known-sampler-start-failure",V{P::ready,false,true,true,0ULL,0ULL,false,0ULL,0ULL,O::none,false,0ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none},rows_20,std::size(rows_20),V{P::retired,false,true,true,0ULL,0ULL,true,1ULL,0ULL,O::none,false,1ULL,1ULL,0U,0U,M::none,0U,0U,0U,false,R::sampler_failed},false},
    {"known-sampler-failure-open",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_21,std::size(rows_21),V{P::retired,false,true,true,1ULL,2ULL,true,5ULL,0ULL,O::none,false,5ULL,5ULL,0U,0U,M::none,0U,0U,0U,false,R::closed},false},
    {"known-refusal-cursor-advance",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_22,std::size(rows_22),V{P::ready,true,true,true,1ULL,3ULL,false,4ULL,0ULL,O::none,false,4ULL,4ULL,0U,8U,M::current,512U,65680U,1U,false,R::observed},false},
    {"pure-input-refusals",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_23,std::size(rows_23),V{P::ready,true,true,true,1ULL,4ULL,false,4ULL,0ULL,O::none,false,4ULL,4ULL,256U,0U,M::current,512U,65680U,1U,false,R::restored},true},
    {"final-ticket-reserved",V{P::ready,true,true,true,1ULL,2ULL,false,18446744073709551614ULL,0ULL,O::none,false,0ULL,0ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_24,std::size(rows_24),V{P::retired,false,true,true,1ULL,2ULL,false,18446744073709551615ULL,0ULL,O::none,false,1ULL,1ULL,0U,0U,M::none,0U,0U,0U,false,R::closed},true},
    {"fresh-close-no-owner",V{P::ready,false,true,true,0ULL,0ULL,false,0ULL,0ULL,O::none,false,0ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none},rows_25,std::size(rows_25),V{P::retired,false,true,true,0ULL,0ULL,false,1ULL,0ULL,O::none,false,1ULL,1ULL,0U,0U,M::none,0U,0U,0U,false,R::closed},false},
    {"before-owner-operations",V{P::ready,false,true,true,0ULL,0ULL,false,0ULL,0ULL,O::none,false,0ULL,0ULL,0U,0U,M::none,0U,0U,0U,false,R::none},rows_26,std::size(rows_26),V{P::ready,false,true,true,0ULL,0ULL,false,1ULL,0ULL,O::none,false,1ULL,1ULL,0U,0U,M::none,0U,0U,0U,false,R::state},false},
    {"late-held-actual-worker-field",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_27,std::size(rows_27),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"wrong-occupied-read",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_28,std::size(rows_28),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"wrong-empty-put",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_29,std::size(rows_29),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"wrong-extent-erase",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_30,std::size(rows_30),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"wrong-state-open",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_31,std::size(rows_31),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::status,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"occupied-preflight-cursor-advance",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_32,std::size(rows_32),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::put,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"empty-preflight-cursor-advance",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_33,std::size(rows_33),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"no-sample-erase-refusal-cursor-advance",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_34,std::size(rows_34),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::erase,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"no-sample-close-refusal-cursor-advance",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_35,std::size(rows_35),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::close,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"summary-named-exceeds-logical-frame",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_36,std::size(rows_36),V{P::held,true,false,false,1ULL,2ULL,false,3ULL,3ULL,O::read,false,3ULL,2ULL,0U,0U,M::prior,512U,65680U,1U,false,R::held},false},
    {"known-occupied-put",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_37,std::size(rows_37),V{P::ready,true,true,true,1ULL,2ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::occupied},false},
    {"known-empty-read",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_38,std::size(rows_38),V{P::ready,true,true,true,1ULL,2ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::empty},false},
    {"known-extent-read",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_39,std::size(rows_39),V{P::ready,true,true,true,1ULL,2ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::extent},false},
    {"known-child-refused-sampled",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_40,std::size(rows_40),V{P::ready,true,true,true,1ULL,3ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::child_refused},false},
    {"known-child-refused-erase",V{P::ready,true,true,true,1ULL,2ULL,false,2ULL,0ULL,O::none,false,2ULL,2ULL,0U,0U,M::current,512U,65680U,1U,false,R::none},rows_41,std::size(rows_41),V{P::ready,true,true,true,1ULL,2ULL,false,3ULL,0ULL,O::none,false,3ULL,3ULL,0U,0U,M::prior,512U,65680U,1U,false,R::child_refused},false},
};
struct ConfigCase {g::Config config;g::ConfigPlan expected;};
constexpr ConfigCase configs[]{
    {{1048576ULL,1ULL,1ULL},{true,1572864ULL,2621440ULL}},
    {{17178296320ULL,1000ULL,1000ULL},{true,17178820608ULL,17179869184ULL}},
    {{1048575ULL,1ULL,1ULL},{false,0ULL,0ULL}},
    {{17178296321ULL,1ULL,1ULL},{false,0ULL,0ULL}},
    {{1048576ULL,0ULL,1ULL},{false,0ULL,0ULL}},
    {{1048576ULL,1001ULL,1ULL},{false,0ULL,0ULL}},
    {{1048576ULL,1ULL,0ULL},{false,0ULL,0ULL}},
    {{1048576ULL,1ULL,2ULL},{false,0ULL,0ULL}},
    {{1048576ULL,1000ULL,1ULL},{true,1572864ULL,2621440ULL}},
};
std::size_t checks{};
void need(bool good,const char* where,std::size_t step) {
    ++checks;
    if(!good){std::fprintf(stderr,"GUI_MODEL_CONTROL %s %zu\n",where,step);std::exit(1);}
}
K dispatch(g::Model& model,const Row& row) noexcept {
    switch(row.event){
    case E::submit:return model.submit(row.intent);
    case E::take:return model.take(row.id);
    case E::complete:return model.complete(row.facts);
    case E::ack:return model.acknowledge(row.id);
    case E::cancel:return model.cancel(row.id);
    case E::window_close:return model.window_close();
    }
    return K::held;
}
#if !defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MODEL_TEST_PROBE)
void materialize_seed(g::Model& m,V wanted) {
    if(!wanted.owner){need(m.view()==wanted,"fresh-seed",0U);return;}
    need(m.submit(I{O::create,0U,0U,8U,false,true,true,false})==K::queued,"seed",1U);
    need(m.take(1U)==K::running,"seed",2U);
    need(m.complete(F{1U,true,W::controller_result,W::controller_result,C::created,true,true,true,
        0U,1U,false,false,0U,true,0U,true,0U,0U,65536U})==K::completion,"seed",3U);
    need(m.acknowledge(1U)==K::joined,"seed",4U);
    need(m.submit(I{O::put,0U,0U,8U,false,true,true,false})==K::queued,"seed",5U);
    need(m.take(2U)==K::running,"seed",6U);
    need(m.complete(F{2U,true,W::controller_result,W::controller_result,C::committed,true,true,true,
        1U,2U,false,false,0U,true,0U,true,1U,512U,65680U})==K::completion,"seed",7U);
    need(m.acknowledge(2U)==K::joined,"seed",8U);
    // Initial display differs only in the genuine prior completed PUT label.
    // Every normal seeded case starts an admitted new operation, which clears
    // that prior label. Cases requiring a synthetic seeded prior view use probe.
    auto actual=m.view();
    need(actual.last_result==R::committed,"seed-prior-label",9U);
    actual.last_result=R::none;
    need(actual==wanted,"seed-view",10U);
}
#endif
}
int main() {
    std::size_t valid=0U,events=0U,cases=0U,held=0U,completions=0U,joined=0U,cancels=0U;
    for(const auto& item:configs){
        const auto actual=g::config_plan(item.config);
        need(actual==item.expected,"config",valid);
        if(actual.valid)++valid;
    }
    constexpr auto max=g::max_ticket;
    need(g::next_ticket(0U,O::create)==1U,"ticket",0U);
    need(g::next_ticket(max-2U,O::put)==max-1U,"ticket",1U);
    need(g::next_ticket(max-1U,O::status)==0U,"ticket",2U);
    need(g::next_ticket(max-1U,O::read)==0U,"ticket",3U);
    need(g::next_ticket(max-1U,O::erase)==0U,"ticket",4U);
    need(g::next_ticket(max-1U,O::close)==max,"ticket",5U);
    need(g::next_ticket(max,O::close)==0U,"ticket",6U);
    need(g::next_ticket(0U,O::invalid)==0U,"ticket",7U);
    for(const auto& scenario:scenarios){
        g::Model model;
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MODEL_TEST_PROBE)
        g::ModelFixtureAccess::seed(model,scenario.seed);
        need(model.view()==scenario.seed,scenario.name,0U);
#else
        if(scenario.probe_only)continue;
        materialize_seed(model,scenario.seed);
#endif
        ++cases;
        for(std::size_t i=0U;i<scenario.count;++i){
            const auto code=dispatch(model,scenario.rows[i]);
            need(code==scenario.rows[i].code,scenario.name,i+1U);
            need(model.view()==scenario.rows[i].expected,scenario.name,i+1U);
            ++events;
            if(code==K::held)++held;
            if(code==K::completion)++completions;
            if(code==K::joined)++joined;
            if(code==K::cancel_requested)++cancels;
        }
        need(model.view()==scenario.expected_final,scenario.name,scenario.count+1U);
    }
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MODEL_TEST_PROBE)
    constexpr unsigned probe=1U;
#else
    constexpr unsigned probe=0U;
#endif
    std::printf("FLITZ_RAM_PRESSURE_GUI_MODEL_V1 probe=%u configs=%zu valid=%zu scenarios=%zu events=%zu held=%zu completions=%zu joined=%zu cancel=%zu checks=%zu parser=NO worker=NO native=NO\n",
        probe,std::size(configs),valid,cases,events,held,completions,joined,cancels,checks);
}
