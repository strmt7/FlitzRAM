// Original fake transport with real maintained portable mailbox/WorkerCore.
// All transport and pressure observations are invented; no OS/native thread.
#include "pressure_workspace_gui_fake_transport_v1.hpp"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <span>
#include <string_view>

namespace t=flitz::research::private_v1_fake_transport;
namespace m=t::m;namespace g=t::g;namespace w=t::w;
namespace n=t::n;namespace p=w::pressure;namespace native=w::native;
using Code=t::Code;
namespace {
std::size_t checks=0U;
void need(bool good,const char* where) {
    ++checks;
    if(!good){std::fprintf(stderr,"FAKE_TRANSPORT_HOLD %zu %s\n",checks,where);std::exit(1);}
}
constexpr n::Owner owner{11U,42U},foreign_owner{12U,42U};
struct Attempt {
    std::uint64_t number{};
    std::string_view start{},identity{},wait{},exit{},close{},entry{},ops{};
    std::size_t entries{},mailbox{};
    bool unknown_low{},cell_busy{},join_busy{},ack_busy{},reenter{};
};
struct Step {
    std::string_view command{};
    std::uint64_t ticket{};
    Attempt attempts[2]{};
    std::size_t attempt_count{};
    Code polls[3]{};
    std::size_t poll_count{};
    Code ack_polls[2]{};
    std::size_t ack_count{};
    Code launch{};
    bool known_close{},worker_known{},owner_open{},retired{};
    std::uint64_t generation{},cursor{};
    std::string_view preview{},sampler{};
    bool queued_cancel{},wrong_owner{},stale_cancel{},ack{},refuse{};
};
struct Scenario {std::string_view name;std::span<const Step> steps;bool probe_only{};};
constexpr Step rows0[]{
    {"NEW",1ULL,{{1ULL,"normal","exact","timeout_then_signal","direct","known","once","SIWIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::pending,Code::completion},2U,{Code::joined},1U,Code::running,true,true,true,false,0ULL,1ULL,"","SOTC",false,false,false,true,false},
    {"PUT 0 0 000102ff",2ULL,{{2ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::completion},1U,{Code::joined},1U,Code::running,true,true,true,false,1ULL,2ULL,"","OTC",false,false,false,true,false},
    {"READ 1 0 0 4",3ULL,{{3ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::completion},1U,{Code::joined},1U,Code::running,true,true,true,false,1ULL,3ULL,"000102ff","OTC",false,false,false,true,false},
    {"CLOSE 1 CONFIRM_VOLATILE",4ULL,{{4ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::completion},1U,{Code::retired},1U,Code::running,true,true,false,true,1ULL,3ULL,"","CR",false,false,false,true,false},
};
constexpr Step rows1[]{
    {"STATUS",1ULL,{{1ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::completion},1U,{Code::joined},1U,Code::running,true,true,false,false,0ULL,0ULL,"","C",false,false,false,true,false},
    {"CLOSE 0 CONFIRM_VOLATILE",2ULL,{{2ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::completion},1U,{Code::retired},1U,Code::running,true,true,false,true,0ULL,0ULL,"","",false,false,false,true,false},
};
constexpr Step rows2[]{
    {"NEW",1ULL,{{1ULL,"zero","exact","signal","direct","known","none","S",0U,0U,false,false,false,false,false},{2ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},2U,{Code::completion},1U,{Code::joined},1U,Code::running,true,true,true,false,0ULL,1ULL,"","SOTC",false,false,false,true,false},
    {"CLOSE 0 CONFIRM_VOLATILE",2ULL,{{3ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::completion},1U,{Code::retired},1U,Code::running,true,true,false,true,0ULL,1ULL,"","CR",false,false,false,true,false},
};
constexpr Step rows3[]{
    {"NEW",1ULL,{{1ULL,"zero_with_entry","exact","signal","direct","known","once","S",1U,1U,false,false,false,false,false}},1U,{},0U,{},0U,Code::held,false,false,false,false,0ULL,0ULL,"","SOTC",false,false,false,false,false},
    {"CLOSE 0 CONFIRM_VOLATILE",0U,{},0U,{},0U,{},0U,Code::held,false,false,false,false,0U,0U,"","",false,false,false,false,true},
};
constexpr Step rows4[]{
    {"NEW",1ULL,{{1ULL,"normal","wrong_process","signal","direct","known","once","SI",1U,1U,false,false,false,false,false}},1U,{Code::held},1U,{},0U,Code::running,false,false,false,false,0ULL,0ULL,"","SOTC",false,false,false,false,false},
    {"CLOSE 0 CONFIRM_VOLATILE",0U,{},0U,{},0U,{},0U,Code::held,false,false,false,false,0U,0U,"","",false,false,false,false,true},
};
constexpr Step rows5[]{
    {"NEW",1ULL,{{1ULL,"normal","exact","failed","direct","known","once","SIW",1U,1U,false,false,false,false,false}},1U,{Code::held},1U,{},0U,Code::running,false,false,false,false,0ULL,0ULL,"","SOTC",false,false,false,false,false},
    {"CLOSE 0 CONFIRM_VOLATILE",0U,{},0U,{},0U,{},0U,Code::held,false,false,false,false,0U,0U,"","",false,false,false,false,true},
};
constexpr Step rows6[]{
    {"NEW",1ULL,{{1ULL,"normal","exact","signal","still_active","known","once","SIWIE",1U,1U,false,false,false,false,false}},1U,{Code::held},1U,{},0U,Code::running,false,false,false,false,0ULL,0ULL,"","SOTC",false,false,false,false,false},
    {"CLOSE 0 CONFIRM_VOLATILE",0U,{},0U,{},0U,{},0U,Code::held,false,false,false,false,0U,0U,"","",false,false,false,false,true},
};
constexpr Step rows7[]{
    {"NEW",1ULL,{{1ULL,"normal","exact","signal","direct","unknown","once","SIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::held},1U,{},0U,Code::running,false,false,false,false,0ULL,0ULL,"","SOTC",false,false,false,false,false},
    {"CLOSE 0 CONFIRM_VOLATILE",0U,{},0U,{},0U,{},0U,Code::held,false,false,false,false,0U,0U,"","",false,false,false,false,true},
};
constexpr Step rows8[]{
    {"NEW",1ULL,{{1ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,true,false,false,false,false}},1U,{Code::held},1U,{},0U,Code::running,true,false,false,false,0ULL,0ULL,"","S",false,false,false,false,false},
    {"CLOSE 0 CONFIRM_VOLATILE",0U,{},0U,{},0U,{},0U,Code::held,false,false,false,false,0U,0U,"","",false,false,false,false,true},
};
constexpr Step rows9[]{
    {"NEW",1ULL,{{1ULL,"nonzero_id_zero","exact","signal","direct","known","once","S",1U,1U,false,false,false,false,false}},1U,{},0U,{},0U,Code::held,false,false,false,false,0ULL,0ULL,"","SOTC",false,false,false,false,false},
    {"CLOSE 0 CONFIRM_VOLATILE",0U,{},0U,{},0U,{},0U,Code::held,false,false,false,false,0U,0U,"","",false,false,false,false,true},
};
constexpr Step rows10[]{
    {"NEW",1ULL,{{1ULL,"normal","exact","signal","held","known","twice","SIWIE",2U,1U,false,false,false,false,false}},1U,{Code::held},1U,{},0U,Code::running,false,false,false,false,0ULL,0ULL,"","SOTC",false,false,false,false,false},
    {"CLOSE 0 CONFIRM_VOLATILE",0U,{},0U,{},0U,{},0U,Code::held,false,false,false,false,0U,0U,"","",false,false,false,false,true},
};
constexpr Step rows11[]{
    {"NEW",1ULL,{{1ULL,"normal","exact","signal","busy","known","preclaim_busy","SIWIEC",1U,0U,false,false,false,false,false},{2ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},2U,{Code::busy_refused,Code::completion},2U,{Code::joined},1U,Code::running,true,true,true,false,0ULL,1ULL,"","SOTC",false,false,false,true,false},
    {"CLOSE 0 CONFIRM_VOLATILE",2ULL,{{3ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::completion},1U,{Code::retired},1U,Code::running,true,true,false,true,0ULL,1ULL,"","CR",false,false,false,true,false},
};
constexpr Step rows12[]{
    {"NEW",1ULL,{{1ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,true,true,true,false}},1U,{Code::busy_cell,Code::busy_join,Code::completion},3U,{Code::busy_ack_view,Code::joined},2U,Code::running,true,true,true,false,0ULL,1ULL,"","SOTC",false,false,false,true,false},
    {"CLOSE 0 CONFIRM_VOLATILE",2ULL,{{2ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::completion},1U,{Code::retired},1U,Code::running,true,true,false,true,0ULL,1ULL,"","CR",false,false,false,true,false},
};
constexpr Step rows13[]{
    {"NEW",1ULL,{{1ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::completion},1U,{Code::joined},1U,Code::running,true,true,false,false,0ULL,0ULL,"","",true,true,true,true,false},
    {"NEW",2ULL,{{2ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::completion},1U,{Code::joined},1U,Code::running,true,true,true,false,0ULL,1ULL,"","SOTC",false,false,false,true,false},
    {"CLOSE 0 CONFIRM_VOLATILE",3ULL,{{3ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::completion},1U,{Code::retired},1U,Code::running,true,true,false,true,0ULL,1ULL,"","CR",false,false,false,true,false},
};
constexpr Step rows14[]{
    {"NEW",1ULL,{{1ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,true}},1U,{Code::completion},1U,{Code::joined},1U,Code::running,true,true,true,false,0ULL,1ULL,"","SOTC",false,false,false,true,false},
    {"CLOSE 0 CONFIRM_VOLATILE",2ULL,{{2ULL,"normal","exact","signal","direct","known","once","SIWIEC",1U,1U,false,false,false,false,false}},1U,{Code::completion},1U,{Code::retired},1U,Code::running,true,true,false,true,0ULL,1ULL,"","CR",false,false,false,true,false},
};
constexpr Scenario scenarios[]{
    {"normal-actual-workspace-fake-thread",rows0,false},
    {"status-before-owner-fresh-close",rows1,false},
    {"known-zero-start-explicit-retry",rows2,false},
    {"contradictory-zero-publication-hold",rows3,false},
    {"wrong-identity-before-wait",rows4,false},
    {"wait-failed-no-exit",rows5,false},
    {"still-active-exit-hold",rows6,false},
    {"close-unknown-no-portable-join",rows7,false},
    {"underlying-held-after-known-thread-close",rows8,false},
    {"nonzero-zero-thread-retain",rows9,false},
    {"duplicate-entry-no-second-worker",rows10,false},
    {"preclaim-busy-known-close-explicit-retry",rows11,true},
    {"busy-cell-join-ack-observation-no-replay",rows12,true},
    {"owner-and-queued-cancel-fresh-ticket",rows13,false},
    {"owner-reentrancy-busy",rows14,false},
};

class Sampler final {
  public:
    void bind(const Step& row) noexcept {
        row_=&row;used_=0U;trace_={};
        unknown_low_=false;
        for(std::size_t i=0U;i<row.attempt_count;++i)unknown_low_=unknown_low_||row.attempts[i].unknown_low;
    }
    void end() noexcept {row_=nullptr;}
    [[nodiscard]] std::string_view trace() const noexcept {return {trace_.data(),used_};}
    [[nodiscard]] native::Lifecycle start(std::uint64_t bracket,const std::atomic_bool& stop) noexcept {
        need(row_!=nullptr&&bracket==5U&&!stop.load(std::memory_order_seq_cst),"sampler start");
        add('S');
        if(unknown_low_)return {native::Status::ownership_unknown,native::Uncertain::low};
        return {native::Status::ready};
    }
    [[nodiscard]] native::Observation sample(const std::atomic_bool& stop) noexcept {
        need(row_!=nullptr&&!stop.load(std::memory_order_seq_cst),"sampler fresh stop");
        add('O');++sequence_;const auto begin=sequence_*20U;end_=begin+2U;
        return {native::Status::observed,native::Uncertain::none,
            {p::Level::clear,sequence_,begin,34353400ULL,34353400ULL},end_};
    }
    [[nodiscard]] native::Tick read_tick(const std::atomic_bool& stop) noexcept {
        need(row_!=nullptr&&!stop.load(std::memory_order_seq_cst),"sampler tick");
        add('T');return {native::Status::tick,native::Uncertain::none,end_+1U};
    }
    [[nodiscard]] native::Lifecycle retire() noexcept {
        need(row_!=nullptr,"sampler retire");add('R');return {native::Status::retired};
    }
  private:
    void add(char ch) noexcept {need(used_<trace_.size(),"sampler trace bound");trace_[used_++]=ch;}
    const Step* row_{};bool unknown_low_{};
    std::array<char,8U> trace_{};std::size_t used_{};
    std::uint64_t sequence_{},end_{};
};
struct Hooks {
    void* context{};
    bool(*lock_bridge)(void*) noexcept{};
    void(*unlock_bridge)(void*) noexcept{};
    Code(*reenter)(void*) noexcept{};
};
class Ops final {
  public:
    void bind(const Attempt& a,Hooks hooks) noexcept {
        need(!join_locked_,"prior join lock");a_=&a;hooks_=hooks;trace_={};used_=0U;
        entries_=mailbox_=waits_=0U;known_close_=false;rc_=n::held_exit;
    }
    [[nodiscard]] t::Start start(t::Entry callback,void* context) noexcept {
        need(a_!=nullptr&&callback!=nullptr&&context!=nullptr,"exact start callback");
        add('S');
        if(a_->reenter){
            need(hooks_.reenter!=nullptr&&hooks_.reenter(hooks_.context)==Code::busy,"owner reentry busy");
        }
        if(a_->entry!="none"){
            const bool busy=a_->entry=="preclaim_busy";
            if(busy)need(hooks_.lock_bridge!=nullptr&&hooks_.lock_bridge(hooks_.context),"preclaim lock");
            rc_=callback(context);++entries_;
            if(rc_==n::direct_exit)++mailbox_;
            if(busy){need(rc_==n::busy_exit,"preclaim no worker");hooks_.unlock_bridge(hooks_.context);}
            if(a_->entry=="twice"){
                need(rc_==n::direct_exit,"first entry direct");rc_=callback(context);++entries_;
                need(rc_==n::held_exit,"duplicate refused");
            }
        }
        if(a_->start=="zero"||a_->start=="zero_with_entry")return {};
        if(a_->start=="nonzero_id_zero")return {handle(),0U};
        need(a_->start=="normal","start shape");return {handle(),thread()};
    }
    [[nodiscard]] t::Identity identity(std::uint64_t value) noexcept {
        need(value==handle(),"exact identity handle");add('I');
        return {true,thread(),a_->identity=="wrong_process"?43U:owner.process};
    }
    [[nodiscard]] n::Wait wait_zero(std::uint64_t value) noexcept {
        need(value==handle(),"exact wait handle");add('W');++waits_;
        if(a_->wait=="failed")return n::Wait::failed;
        if(a_->wait=="timeout_then_signal"&&waits_==1U)return n::Wait::timeout;
        return n::Wait::signal;
    }
    [[nodiscard]] t::Exit exit_code(std::uint64_t value) noexcept {
        need(value==handle(),"exact exit handle");add('E');
        if(a_->exit=="still_active")return {true,n::forbidden_still_active};
        return {true,rc_};
    }
    [[nodiscard]] bool close(std::uint64_t value) noexcept {
        need(value==handle(),"exact close handle");add('C');
        if(a_->close!="known")return false;
        known_close_=true;
        if(a_->join_busy){
            need(hooks_.lock_bridge!=nullptr&&hooks_.lock_bridge(hooks_.context),"join lock after known close");
            join_locked_=true;
        }
        return true;
    }
    void release_join() noexcept {
        if(join_locked_){hooks_.unlock_bridge(hooks_.context);join_locked_=false;}
    }
    [[nodiscard]] std::string_view trace() const noexcept {return {trace_.data(),used_};}
    [[nodiscard]] std::size_t entries() const noexcept {return entries_;}
    [[nodiscard]] std::size_t mailbox() const noexcept {return mailbox_;}
    [[nodiscard]] bool known_close() const noexcept {return known_close_;}
    [[nodiscard]] std::uint64_t handle() const noexcept {return 1000U+a_->number;}
    [[nodiscard]] std::uint32_t thread() const noexcept {return static_cast<std::uint32_t>(80U+a_->number);}
  private:
    void add(char ch) noexcept {need(used_<trace_.size(),"Ops trace bound");trace_[used_++]=ch;}
    const Attempt* a_{};Hooks hooks_{};
    std::array<char,16U> trace_{};std::size_t used_{},entries_{},mailbox_{},waits_{};
    std::uint32_t rc_{};bool known_close_{},join_locked_{};
};
using Transport=t::Graph<Sampler,Ops>;
struct Retained {
    Sampler sampler{};Ops ops{};Transport graph;
    Retained() noexcept:graph(sampler,ops,{1048576ULL,10ULL,5ULL},owner){}
};
} // namespace
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_TEST_PROBE)
#if !defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
#error "Fake transport probe requires exact private mailbox controls"
#endif
namespace flitz::research::private_v1_pressure_mailbox {
struct MailboxFixtureAccess {
    template<class S> static bool lock(Bridge<S>& b) noexcept {
        return !b.entered_.test_and_set(std::memory_order_acquire);
    }
    template<class S> static void unlock(Bridge<S>& b) noexcept {b.entered_.clear(std::memory_order_release);}
    template<class S> static bool called(const Bridge<S>& b,std::uint64_t ticket) noexcept {
        return b.ready_id_.load(std::memory_order_acquire)==ticket&&b.reply_.controller_called;
    }
    template<class S> static bool flag_live(const Bridge<S>& b) noexcept {return b.stop_.has_value();}
};
}
namespace flitz::research::private_v1_fake_transport {
struct TransportFixtureAccess {
    template<class S,class O> static bool lock(Graph<S,O>& x) noexcept {
        return m::MailboxFixtureAccess::lock(x.bridge_);
    }
    template<class S,class O> static void unlock(Graph<S,O>& x) noexcept {
        m::MailboxFixtureAccess::unlock(x.bridge_);
    }
    template<class S,class O> static bool called(const Graph<S,O>& x,std::uint64_t ticket) noexcept {
        return m::MailboxFixtureAccess::called(x.bridge_,ticket);
    }
    template<class S,class O> static bool flag_live(const Graph<S,O>& x) noexcept {
        return m::MailboxFixtureAccess::flag_live(x.bridge_);
    }
    template<class S,class O> static n::View policy(const Graph<S,O>& x) noexcept {
        return x.policy_.internal_view();
    }
    template<class S,class O> static Start raw(const Graph<S,O>& x) noexcept {return x.raw_;}
};
}
#endif
namespace {
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_TEST_PROBE)
constexpr bool probe=true;
using Access=t::TransportFixtureAccess;
bool lock_hook(void* ptr) noexcept {return Access::lock(*static_cast<Transport*>(ptr));}
void unlock_hook(void* ptr) noexcept {Access::unlock(*static_cast<Transport*>(ptr));}
#else
constexpr bool probe=false;
bool lock_hook(void*) noexcept {return false;}
void unlock_hook(void*) noexcept {}
#endif
Code reenter_hook(void* ptr) noexcept {return static_cast<Transport*>(ptr)->post(owner,"STATUS");}
std::array<Retained,std::size(scenarios)> retained{};
std::array<std::size_t,5U> ops_totals{},sampler_totals{};
std::size_t scenario_count{},steps{},attempt_count{},entries{},calls{},known_closes{},held{},preview_count{},refused{};
std::size_t op_index(char ch) noexcept {
    switch(ch){case 'S':return 0U;case 'I':return 1U;case 'W':return 2U;case 'E':return 3U;case 'C':return 4U;default:return 5U;}
}
std::size_t sample_index(char ch) noexcept {
    switch(ch){case 'S':return 0U;case 'O':return 1U;case 'T':return 2U;case 'C':return 3U;case 'R':return 4U;default:return 5U;}
}
bool equal_trace(std::string_view actual,std::string_view expected) noexcept {
    std::size_t at=0U;
    for(char ch:expected){if(ch=='C')continue;if(at>=actual.size()||actual[at++]!=ch)return false;}
    return at==actual.size();
}
bool preview_exact(const m::Presentation& v,std::string_view wanted) noexcept {
    constexpr char digits[]="0123456789abcdef";
    if(v.view.preview>v.preview.size()||wanted.size()!=2U*v.view.preview)return false;
    for(std::size_t i=0U;i<v.view.preview;++i){
        const auto value=std::to_integer<unsigned>(v.preview[i]);
        if(wanted[2U*i]!=digits[value>>4U]||wanted[2U*i+1U]!=digits[value&15U])return false;
    }
    for(std::size_t i=v.view.preview;i<v.preview.size();++i)if(v.preview[i]!=m::Byte{})return false;
    return true;
}
void check_view(const t::PublicView& v,const Step& st) {
    need(v.transport_known_closed==st.known_close&&v.worker_known==st.worker_known,"separate custody bits");
    need(v.presentation.view.owner==st.owner_open&&v.presentation.view.generation==st.generation&&
        v.presentation.view.cursor==st.cursor,"last known effect");
    need(preview_exact(v.presentation,st.preview),"preview bytes and remainder");
    need(v.presentation.view.owner_known==st.worker_known&&v.presentation.view.cursor_known==st.worker_known,"known presentation");
}
void run_step(Retained& r,const Step& st) {
    ++steps;auto& graph=r.graph;
    if(st.refuse){
        ++refused;const auto before=graph.view(owner);
        need(graph.post(owner,st.command)==Code::held,"held successor refused");
        const auto after=graph.view(owner);
        need(after.code==Code::held&&before.presentation==after.presentation&&
            before.transport_known_closed==after.transport_known_closed,"held state unchanged");
        return;
    }
    if(st.wrong_owner)need(graph.post(foreign_owner,st.command)==Code::wrong_owner,"wrong owner no effect");
    need(graph.post(owner,st.command)==Code::queued,"post exact");
    if(st.stale_cancel)need(graph.cancel(owner,st.ticket+1U)==Code::stale,"stale cancel no effect");
    if(st.queued_cancel)need(graph.cancel(owner,st.ticket)==Code::cancel_requested,"exact queued cancel");
    r.sampler.bind(st);std::size_t poll_at=0U;bool ctrl=false;
    for(std::size_t i=0U;i<st.attempt_count;++i){
        const auto& a=st.attempts[i];++attempt_count;
        r.ops.bind(a,{&graph,&lock_hook,&unlock_hook,&reenter_hook});
        if(i!=0U){
            need(graph.launch(owner,st.ticket,false)==Code::retry_required&&r.ops.trace().empty(),"no implicit retry");
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_TEST_PROBE)
            need(Access::flag_live(graph),"same portable flag lifetime before retry");
#endif
        }
        const auto launched=graph.launch(owner,st.ticket,i!=0U);
        if(a.start=="zero"){
            need(launched==Code::start_refused&&graph.poll(owner,st.ticket)==Code::start_refused,"known no start");
        }else if(a.start!="normal"){
            need(launched==Code::held,"contradictory start held");
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_TEST_PROBE)
            if(a.start=="nonzero_id_zero")need(Access::raw(graph).handle==r.ops.handle(),"raw invalid start retained");
#endif
        }else{
            need(launched==Code::running,"running");
            if(a.cell_busy)need(lock_hook(&graph),"cell lock");
            bool first=true;
            while(poll_at<st.poll_count){
                auto outcome=graph.poll(owner,st.ticket);
                if(first&&a.cell_busy)unlock_hook(&graph);
                first=false;
                r.ops.release_join();
                need(outcome==st.polls[poll_at++],"poll exact");
                if(outcome==Code::held||outcome==Code::completion||outcome==Code::busy_refused)break;
            }
        }
        need(r.ops.trace()==a.ops&&r.ops.entries()==a.entries&&r.ops.mailbox()==a.mailbox,"Ops exact trace and dispatch");
        entries+=r.ops.entries();calls+=r.ops.mailbox();known_closes+=static_cast<unsigned>(r.ops.known_close());
        for(char ch:r.ops.trace()){const auto ix=op_index(ch);need(ix<ops_totals.size(),"Ops ordinal");++ops_totals[ix];}
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_TEST_PROBE)
        if(a.mailbox!=0U)ctrl=Access::called(graph,st.ticket);
        if(a.close=="unknown")need(Access::raw(graph).handle==r.ops.handle(),"ambiguous close retains exact raw handle");
#endif
    }
    need(poll_at==st.poll_count,"poll count");
    need(equal_trace(r.sampler.trace(),st.sampler),"sampler exact");
    for(char ch:r.sampler.trace()){const auto ix=sample_index(ch);need(ix<sampler_totals.size(),"sampler ordinal");++sampler_totals[ix];}
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_TEST_PROBE)
    need(ctrl==(st.sampler.find('C')!=std::string_view::npos),"actual controller flag");
    if(ctrl)++sampler_totals[3];
#else
    (void)ctrl;
#endif
    const auto joined=graph.view(owner);
    check_view(joined,st);
    if(!st.worker_known){
        ++held;need(joined.code==Code::held&&joined.presentation.view.phase==g::Phase::held,"sticky graph held");
        need(graph.acknowledge(owner,st.ticket)==Code::held,"held no ack");
        r.sampler.end();return;
    }
    need(joined.code==Code::completion&&joined.presentation.view.phase==g::Phase::pending,"exact completion");
    preview_count+=joined.presentation.view.preview;
    need(st.ack&&graph.acknowledge(owner,st.ticket)==Code::ack_pending,"actual ack returned");
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_TEST_PROBE)
    const auto ack_count=Access::policy(graph).ack_attempts;
#endif
    need(graph.acknowledge(owner,st.ticket)==Code::ack_pending,"ack observation not replay");
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_TEST_PROBE)
    need(Access::policy(graph).ack_attempts==ack_count,"ack call count unchanged");
#endif
    if(st.attempts[st.attempt_count-1U].ack_busy)need(lock_hook(&graph),"ack view lock");
    for(std::size_t i=0U;i<st.ack_count;++i){
        const auto result=graph.poll(owner,st.ticket);need(result==st.ack_polls[i],"ack observed");
        if(i==0U&&st.attempts[st.attempt_count-1U].ack_busy)unlock_hook(&graph);
    }
    const auto done=graph.view(owner);
    need(done.code==(st.retired?Code::retired:Code::joined)&&done.ticket==0U&&
        done.transport_known_closed&&done.worker_known&&
        done.presentation.view.phase==(st.retired?g::Phase::retired:g::Phase::ready),"known independent retirement");
    need(done.presentation.view.flags==done.presentation.view.retired_flags,"flag lifetime ended");
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_TEST_PROBE)
    need(!Access::flag_live(graph),"known ack ended flag lifetime");
#endif
    r.sampler.end();
}
} // namespace
int main() {
    constexpr auto good=t::plan({1048576ULL,10ULL,5ULL});
    static_assert(good.valid&&good.gui_base==1179648ULL&&good.worker_base==1703936ULL&&good.effective==2752512ULL);
    static_assert(t::plan({g::reserve_max-t::total_outer,1U,1U}).valid&&
        !t::plan({g::reserve_max-t::total_outer+1U,1U,1U}).valid&&
        !t::plan({g::reserve_min-1U,1U,1U}).valid);
    for(std::size_t i=0U;i<std::size(scenarios);++i){
        const auto& scenario=scenarios[i];if(scenario.probe_only&&!probe)continue;
        ++scenario_count;
        need(!scenario.name.empty(),"name");
        for(const auto& row:scenario.steps)run_step(retained[i],row);
    }
    need(scenario_count==(probe?15U:13U)&&steps==(probe?33U:29U)&&attempt_count==(probe?27U:22U)&&
        entries==(probe?27U:22U)&&calls==(probe?25U:21U),"scenario arithmetic");
    const std::array<std::size_t,5U> expected_ops=probe?std::array<std::size_t,5U>{27U,47U,24U,22U,20U}:
        std::array<std::size_t,5U>{22U,37U,19U,17U,15U};
    const std::array<std::size_t,5U> expected_samples=probe?std::array<std::size_t,5U>{14U,15U,15U,22U,6U}:
        std::array<std::size_t,5U>{12U,13U,13U,0U,4U};
    need(ops_totals==expected_ops&&sampler_totals==expected_samples&&known_closes==(probe?19U:14U)&&
        held==8U&&preview_count==4U&&refused==8U,"exact aggregate");
    std::printf("FLITZ_RAM_PRESSURE_GUI_FAKE_TRANSPORT_V1 probe=%u scenarios=%zu steps=%zu attempts=%zu entries=%zu mailbox=%zu S=%zu I=%zu W=%zu E=%zu C=%zu close_known=%zu held=%zu preview=%zu samplerS=%zu O=%zu T=%zu controller_probe=%zu R=%zu checks=%zu worker=ACTUAL ops=INVENTED sampler=INVENTED OS=NO native_thread=NO\n",
        static_cast<unsigned>(probe),scenario_count,steps,attempt_count,entries,calls,ops_totals[0],ops_totals[1],ops_totals[2],
        ops_totals[3],ops_totals[4],known_closes,held,preview_count,sampler_totals[0],sampler_totals[1],sampler_totals[2],
        sampler_totals[3],sampler_totals[4],checks);
}
