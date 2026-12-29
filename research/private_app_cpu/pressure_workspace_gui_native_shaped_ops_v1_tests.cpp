// Original native-shaped invented API test with exact maintained portable
// Graph/WorkerCore. No real native thread, handle, OS or physical pressure.
#include "pressure_workspace_gui_native_shaped_ops_v1.hpp"
#include "owned_clean_phrase/owned_v2_sha256.hpp"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
namespace s=flitz::research::private_v1_native_shaped;
namespace t=s::t;namespace n=t::n;namespace g=t::g;namespace w=t::w;
namespace p=w::pressure;namespace native=w::native;
namespace dg=flitz::research::app_owned_v2::digest;
using Code=t::Code;
namespace {
std::uint64_t checks{};
void need(bool x,const char* where){
    ++checks;
    if(!x){std::fprintf(stderr,"NATIVE_SHAPED_HOLD check=%llu %s\n",
        static_cast<unsigned long long>(checks),where);std::exit(1);}
}
constexpr n::Owner owner{11U,123U};
class Api final {
  public:
    n::Owner caller{owner},entry_owner{22U,123U};
    s::RawStart next{71U,22U,true,false};
    std::string_view schedule{"publish"},close_outcome{"true"};
    t::Identity before{true,22U,123U},after{true,22U,123U};
    n::Wait wait_value{n::Wait::signal};t::Exit exit_value{true,n::direct_exit};
    std::uint64_t callback_epoch{};
    std::uint32_t fake_worker_rc{n::direct_exit};
    std::uint64_t begins{},entries{},calls{},identities{},waits{},exits{},closes{};
    std::size_t identity_at{};
    s::Callback callback{};void* cell{};std::uint64_t epoch{};
    [[nodiscard]] n::Owner caller_identity() const noexcept{return caller;}
    [[nodiscard]] n::Owner entry_identity() const noexcept{return entry_owner;}
    [[nodiscard]] static std::uint32_t fake_worker(void* context) noexcept{
        auto& api=*static_cast<Api*>(context);++api.calls;return api.fake_worker_rc;
    }
    void exact_poll(std::uint32_t thread,n::Wait wait=n::Wait::signal,std::uint32_t code=n::direct_exit) noexcept{
        before={true,thread,owner.process};after=before;wait_value=wait;exit_value={true,code};identity_at=0U;
    }
    void configure(std::uint64_t handle,std::uint32_t thread,std::string_view when="publish") noexcept{
        next={handle,thread,true,handle==0U&&thread==0U};schedule=when;
        entry_owner={thread==0U?22U:thread,owner.process};callback_epoch=0U;
        close_outcome="true";exact_poll(thread==0U?22U:thread);
    }
    [[nodiscard]] std::uint32_t deliver(std::uint64_t attempt,bool complete) noexcept{
        need(callback!=nullptr&&cell!=nullptr,"retained invented callback");
        ++entries;
        if(complete)return callback(cell,attempt);
#if defined(FLITZ_PRIVATE_V1_NATIVE_SHAPED_TEST_PROBE)
        return s::detail::Probe<Api>::claim(cell,attempt)?fake_worker_rc:n::held_exit;
#else
        need(false,"partial only in separate probe");return n::held_exit;
#endif
    }
    [[nodiscard]] s::RawStart begin(s::Callback entry,void* context,std::uint64_t attempt,
                                   std::uint64_t stack,bool reserve){
        need(entry!=nullptr&&context!=nullptr&&attempt!=0U&&stack==s::stack_reserve&&reserve,
             "prepublished fixed begin boundary");
        callback=entry;cell=context;epoch=attempt;++begins;
        const auto use=callback_epoch==0U?attempt:callback_epoch;
        if(schedule=="publish") (void)deliver(use,true);
        else if(schedule=="claim") (void)deliver(use,false);
        else if(schedule=="duplicate"){(void)deliver(use,true);(void)deliver(use,true);}
        else need(schedule=="none","fixed fake schedule");
        return next;
    }
    [[nodiscard]] t::Identity identity(std::uint64_t handle) noexcept{
        need(handle!=0U&&handle==next.handle&&identity_at<2U,"same retained identity handle");
        ++identities;return identity_at++==0U?before:after;
    }
    [[nodiscard]] n::Wait wait_zero(std::uint64_t handle) noexcept{
        need(handle!=0U&&handle==next.handle&&identity_at==1U,"same retained zero wait");
        ++waits;return wait_value;
    }
    [[nodiscard]] t::Exit exit_code(std::uint64_t handle) noexcept{
        need(handle!=0U&&handle==next.handle&&identity_at==2U,"same retained exit identity");
        ++exits;return exit_value;
    }
    [[nodiscard]] bool close(std::uint64_t handle){
        need(handle!=0U&&handle==next.handle,"same retained one close");++closes;
        if(close_outcome=="exception")throw std::runtime_error("invented close uncertainty");
        return close_outcome=="true";
    }
};
// The earlier fake-Graph fixture used the exact prior maximum charge
// plus prior reserve. Match that named headroom, not actual OS memory.
// The previous sample is separately tested as a known current refusal.
inline constexpr std::uint64_t prior_sample=34353400ULL;
inline constexpr std::uint64_t corrected_sample=prior_sample+s::additional;
inline constexpr auto corrected_plan=s::plan({1048576U,10U,5U});
inline constexpr std::uint64_t four_byte_put_stage=w::store::fixed_named+
    2U*(w::codec::fixed+4U)+4U+w::codec::encode_named+w::codec::decode_named;
inline constexpr std::uint64_t four_byte_put_charge=four_byte_put_stage+4U+p::wrapper_named;
static_assert(corrected_sample==36516088ULL&&corrected_plan.effective==4915200ULL&&
    four_byte_put_stage==31338244ULL&&four_byte_put_charge==31403784ULL&&
    corrected_plan.effective+four_byte_put_charge==36318984ULL&&
    prior_sample-corrected_plan.effective<four_byte_put_charge&&
    corrected_sample-corrected_plan.effective==w::controller::maximum_put_charge);
class Sampler final {
  public:
    bool unknown_low{};
    std::uint64_t available{corrected_sample};
    std::uint64_t starts{},observations{},ticks{},retires{},sequence{},end{};
    [[nodiscard]] native::Lifecycle start(std::uint64_t bracket,const std::atomic_bool& stop) noexcept{
        need(bracket==5U&&!stop.load(std::memory_order_seq_cst),"sampler start");++starts;
        if(unknown_low)return {native::Status::ownership_unknown,native::Uncertain::low};
        return {native::Status::ready};
    }
    [[nodiscard]] native::Observation sample(const std::atomic_bool& stop) noexcept{
        need(!stop.load(std::memory_order_seq_cst),"fresh invented sampler stop");
        ++observations;++sequence;const auto begin=sequence*20U;end=begin+2U;
        return {native::Status::observed,native::Uncertain::none,
            {p::Level::clear,sequence,begin,available,available},end};
    }
    [[nodiscard]] native::Tick read_tick(const std::atomic_bool& stop) noexcept{
        need(!stop.load(std::memory_order_seq_cst),"fresh invented tick");++ticks;
        return {native::Status::tick,native::Uncertain::none,end+1U};
    }
    [[nodiscard]] native::Lifecycle retire() noexcept{++retires;return {native::Status::retired};}
};
using Session=s::Session<Sampler,Api>;
struct Retained {
    Sampler sampler{};Api api{};
    Session session{sampler,api,{1048576U,10U,5U},owner};
};
// Keep every opaque graph (including HOLD) through isolated fake process exit.
std::array<Retained,7U> retained{};
Retained old_cap_retained{};
std::uint64_t real_commands{},held_graphs{},known_graph_closes{},history_returns{},preview_bytes{};
std::uint64_t old_cap_commands{};
void post(Retained& r,std::string_view command){
    need(r.session.post(command)==Code::queued,"exact existing Graph queue");
}
s::View complete(Retained& r,std::uint64_t ticket,bool retired=false,bool pending=false,bool primary=true){
    const auto th=r.api.next.thread;
    if(pending){
        r.api.exact_poll(th,n::Wait::timeout);
        need(r.session.poll(ticket)==Code::pending,"zero wait pending");r.api.exact_poll(th);
    }
    need(r.session.poll(ticket)==Code::completion,"actual portable Graph completion");
    const auto first=r.session.view();
    need(!first.withheld&&first.current.worker_known&&first.current.transport_known_closed&&
         first.historical.known&&first.historical.ticket==ticket,"current/historical result");
    if(primary){++real_commands;preview_bytes+=first.current.presentation.view.preview;}
    else ++old_cap_commands;
    need(r.session.acknowledge(ticket)==Code::ack_pending,"one portable ack");
    need(r.session.poll(ticket)==(retired?Code::retired:Code::joined),"ack observation");
    const auto done=r.session.view();
    need(done.current.worker_known&&done.current.transport_known_closed&&
         done.historical==first.historical&&done.current.ticket==0U,"exact known retirement");
    return first;
}
void begin(Retained& r,std::uint64_t ticket,std::uint64_t handle,std::uint32_t thread,
           std::string_view when="publish"){
    r.api.configure(handle,thread,when);
    need(r.session.launch(ticket,false)==Code::running,"native-shaped start running");
}
void history(Retained& r){
    const auto h=r.session.view().native;known_graph_closes+=h.known_closes;history_returns+=h.returns;
}
void keep_hold(Retained& r,bool close_known=false){
    const auto first=r.session.view();
    need(first.withheld&&first.current.code==Code::held&&
        first.current.transport_known_closed==close_known&&!first.current.worker_known&&
        !first.current.presentation.view.owner_known&&!first.current.presentation.view.cursor_known&&
        first.current.presentation.view.preview==0U&&first.current.presentation.view.rows==0U,
        "outer held no current projection");
    const auto hist=first.native;
    const auto count=std::array<std::uint64_t,5U>{r.api.begins,r.api.identities,r.api.waits,r.api.exits,r.api.closes};
    need(r.session.post("STATUS")==Code::held&&r.session.launch(1U,true)==Code::held&&
         r.session.poll(1U)==Code::held&&r.session.acknowledge(1U)==Code::held&&
         r.session.window_close()==s::Window::held&&r.session.cancel(1U)==Code::held,"sticky graph no successor");
    need(r.session.view().native==hist&&count==std::array<std::uint64_t,5U>{
        r.api.begins,r.api.identities,r.api.waits,r.api.exits,r.api.closes},"no repeat API calls");
    r.api.caller={12U,123U};const auto wrong=r.session.view();
    need(wrong.withheld&&wrong.current.code==Code::wrong_owner&&!wrong.historical.known&&
         !wrong.current.presentation.view.owner_known&&!wrong.current.presentation.view.cursor_known,
         "actual caller gate before held state");
    r.api.caller=owner;
    need(r.session.view().native==hist&&r.session.view().historical==first.historical,"retained history");
    ++held_graphs;history(r);
}
void real_graph(){
    {
        auto& r=retained[0];
        need(r.session.window_close()==s::Window::confirm_close,"empty still explicit confirm");
        r.api.caller={12U,123U};need(r.session.post("NEW")==Code::wrong_owner,"owner preflight");
        r.api.caller=owner;post(r,"NEW");
        need(r.session.window_close()==s::Window::active_wait,"queued close no effect");
        begin(r,1U,71U,22U);const auto created=complete(r,1U,false,true);
        need(created.current.presentation.view.owner&&created.historical.generation==0U&&created.historical.cursor==1U,"created");
        post(r,"PUT 0 0 000102ff");begin(r,2U,72U,23U);const auto put=complete(r,2U);
        need(put.historical.generation==1U&&put.historical.cursor==2U,"committed");
        post(r,"READ 1 0 0 4");begin(r,3U,73U,24U);const auto read=complete(r,3U);
        const auto& preview=read.current.presentation.preview;
        need(read.current.presentation.view.preview==4U&&std::to_integer<unsigned>(preview[0])==0U&&
            std::to_integer<unsigned>(preview[1])==1U&&std::to_integer<unsigned>(preview[2])==2U&&
            std::to_integer<unsigned>(preview[3])==255U,"actual exact read preview");
        post(r,"CLOSE 1 CONFIRM_VOLATILE");begin(r,4U,74U,25U);const auto closed=complete(r,4U,true);
        need(!closed.current.presentation.view.owner&&r.session.window_close()==s::Window::known_retired&&
            r.sampler.retires==1U,"confirmed close");
        need(r.session.view().native==s::NativeHistory{4U,4U,4U,4U,4U},"all four known");history(r);
    }
    {
        auto& r=retained[1];post(r,"NEW");r.api.configure(0U,0U,"none");
        need(r.session.launch(1U,false)==Code::start_refused&&r.api.entries==0U&&
             r.session.launch(1U,false)==Code::retry_required,"no automatic retry");
        r.api.configure(71U,22U,"publish");
        need(r.session.launch(1U,true)==Code::running,"explicit known no-entry retry");(void)complete(r,1U);
        post(r,"CLOSE 0 CONFIRM_VOLATILE");begin(r,2U,72U,23U);(void)complete(r,2U,true);
        need(r.session.view().native==s::NativeHistory{3U,2U,2U,2U,2U},"known no-entry historical separate");history(r);
    }
    {
        auto& r=retained[2];post(r,"NEW");r.api.configure(0U,0U,"publish");
        need(r.session.launch(1U,false)==Code::held&&r.api.begins==1U&&r.api.entries==1U,"contradictory 0/0");
        need(r.session.view().native.returns==1U&&r.sampler.observations==1U,"worker ran, cannot infer absence");keep_hold(r);
    }
    {
        auto& r=retained[3];post(r,"NEW");begin(r,1U,71U,22U);r.api.close_outcome="false";
        need(r.session.poll(1U)==Code::held&&r.api.closes==1U,"unknown close retained");keep_hold(r);
    }
    {
        auto& r=retained[4];post(r,"NEW");begin(r,1U,71U,22U);const auto prior=complete(r,1U);
        post(r,"PUT 0 0 0102ff");begin(r,2U,72U,23U);r.api.exact_poll(23U,n::Wait::failed);
        need(r.session.poll(2U)==Code::held,"late native hold after actual portable call");
        const auto h=r.session.view();
        need(h.historical==prior.historical&&h.native.returns==2U&&r.sampler.observations==2U&&
             h.native.known_closes==1U,"historical confirmed watermark and possible later work retained");keep_hold(r);
    }
    {
        auto& r=retained[5];r.sampler.unknown_low=true;post(r,"NEW");begin(r,1U,71U,22U);
        need(r.session.poll(1U)==Code::held&&r.api.closes==1U,"known thread close before independent worker hold");
        const auto h=r.session.view();
        need(h.current.transport_known_closed&&h.native.known_closes==1U&&h.native.returns==1U&&
             !h.current.worker_known&&!h.historical.known,"distinct worker uncertainty");keep_hold(r,true);
    }
    {
        auto& r=retained[6];post(r,"NEW");begin(r,1U,71U,22U,"none");r.api.exact_poll(22U,n::Wait::timeout);
        need(r.session.poll(1U)==Code::pending,"no entry yet");
        (void)r.api.deliver(r.api.epoch,true);r.api.exact_poll(22U);(void)complete(r,1U);
        post(r,"CLOSE 0 CONFIRM_VOLATILE");begin(r,2U,72U,23U);(void)complete(r,2U,true);
        need(r.session.view().native==s::NativeHistory{2U,2U,2U,2U,2U},"delayed callback exact");history(r);
    }
    need(real_commands==9U&&held_graphs==4U&&preview_bytes==4U&&known_graph_closes==10U&&history_returns==13U,
         "real maintained Graph aggregate");
}
void old_cap_control(){
    auto& r=old_cap_retained;r.sampler.available=prior_sample;
    post(r,"NEW");begin(r,1U,71U,22U);const auto created=complete(r,1U,false,false,false);
    need(created.historical==s::Confirmed{true,1U,0U,1U,g::ResultLabel::created}&&
        created.current.presentation.view.owner,"prior headroom permits initial owner");
    post(r,"PUT 0 0 000102ff");begin(r,2U,72U,23U);const auto refused=complete(r,2U,false,false,false);
    const auto& rv=refused.current.presentation.view;
    need(refused.historical==s::Confirmed{true,2U,0U,2U,g::ResultLabel::sample_refused}&&
        rv.owner&&rv.owner_known&&rv.cursor_known&&rv.preview==0U&&rv.rows==0U&&
        r.sampler.observations==2U,"old headroom consumed and known refusal, not transport hold");
    post(r,"STATUS");begin(r,3U,73U,24U);const auto observed=complete(r,3U,false,false,false);
    const auto& ov=observed.current.presentation.view;
    need(observed.historical==s::Confirmed{true,3U,0U,2U,g::ResultLabel::observed}&&
        ov.metrics==g::Metrics::current&&ov.owner&&ov.occupied==0U&&ov.logical==0U&&
        ov.named==w::store::fixed_named&&ov.rows==w::workspace::slots&&ov.preview==0U&&
        r.sampler.observations==2U,"independent status confirms no slot mutation");
    need(observed.current.presentation.rows==decltype(observed.current.presentation.rows){},
        "every old-cap slot remains empty");
    post(r,"CLOSE 0 CONFIRM_VOLATILE");begin(r,4U,74U,25U);
    const auto closed=complete(r,4U,true,false,false);
    need(closed.historical==s::Confirmed{true,4U,0U,2U,g::ResultLabel::closed}&&
        !closed.current.presentation.view.owner&&r.sampler.retires==1U&&r.sampler.observations==2U&&
        r.session.window_close()==s::Window::known_retired&&
        r.session.view().native==s::NativeHistory{4U,4U,4U,4U,4U}&&r.api.closes==4U&&
        old_cap_commands==4U,"prior headroom explicit known close, distinct counters");
}
#if defined(FLITZ_PRIVATE_V1_NATIVE_SHAPED_TEST_PROBE)
struct Expected {std::string_view result{},phase{};std::array<std::uint64_t,23U> numeric{};};
struct Step {std::string_view op{},label{};std::array<std::uint64_t,10U> in{};Expected expected{};};
constexpr Step frozen_steps[]{
    {"launch", "none", {0ULL,0ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"start_refused", "start_refused", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"retry_required", "start_refused", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,2ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL}, {"running", "running", {2ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {2ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,2ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {2ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,2ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"join", "completion", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"completion", "await_ack", {2ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,2ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"ack", "joined", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"joined", "ready", {2ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,2ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"launch", "none", {0ULL,0ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"start_refused", "start_refused", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"active_wait", "start_refused", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"cancel", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"cancel_requested", "start_refused", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"active_wait", "start_refused", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL}, {"wrong_owner", "ready", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"view", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"wrong_owner", "ready", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,0ULL,0ULL}, {"wrong_owner", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"window", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"wrong_owner", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"join", "completion", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"completion", "await_ack", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"ack", "joined", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"joined", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"launch", "claim", {0ULL,0ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"held", "held", {1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,22ULL,123ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,22ULL,123ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {71ULL,22ULL,2ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,22ULL,123ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {0ULL,0ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"held", "held", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {71ULL,0ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"retire", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {0ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"held", "held", {1ULL,0ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,0ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,0ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"retire", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,0ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {71ULL,11ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,11ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,11ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,11ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {0ULL,0ULL,1ULL,22ULL,123ULL,81ULL,0ULL,0ULL,1ULL,0ULL}, {"held", "held", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"held", "held", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"join", "completion", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"completion", "await_ack", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"ack", "joined", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"joined", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"retire", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"confirm_required", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"launch", "claim", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,0ULL,22ULL,123ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "timeout", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"pending", "running", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,0ULL,22ULL,123ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"publish", "", {1ULL,81ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"entry_returned", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,3ULL,2ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,3ULL,2ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"join", "completion", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"completion", "await_ack", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,3ULL,2ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"ack", "joined", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"joined", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,3ULL,2ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "timeout", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"pending", "running", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"entry", "", {1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"entry_returned", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,3ULL,2ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,3ULL,2ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"join", "completion", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"completion", "await_ack", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,3ULL,2ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"ack", "joined", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"joined", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,3ULL,2ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"launch", "duplicate", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,1ULL,1ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,1ULL,1ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,1ULL,1ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"entry", "", {1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"entry_returned", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"entry", "", {1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"duplicate", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,1ULL,1ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,1ULL,1ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,1ULL,1ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,999ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,11ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,33ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,33ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,33ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,33ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"entry", "", {2ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"entry_refused", "running", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,0ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {33ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,999ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "timeout", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"pending", "running", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "timeout", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"pending", "running", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,2ULL,2ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"entry", "", {1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"entry_returned", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,2ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,4ULL,3ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,4ULL,3ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"join", "completion", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"completion", "await_ack", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,4ULL,3ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"ack", "joined", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"joined", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,4ULL,3ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "failed", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "abandoned", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "unknown", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,0ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,44ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,888ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "claim", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,0ULL,22ULL,123ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,0ULL,22ULL,123ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,0ULL,22ULL,123ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,0ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,82ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,259ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,83ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,83ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,83ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,83ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,83ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,7ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,7ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,7ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,7ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,7ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,82ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,82ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,82ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,82ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"busy_refused", "busy_refused", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,82ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"active_wait", "busy_refused", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,82ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"retry_required", "busy_refused", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,82ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"launch", "publish", {72ULL,23ULL,2ULL,23ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL}, {"running", "running", {2ULL,72ULL,23ULL,1ULL,1ULL,0ULL,0ULL,23ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,2ULL,2ULL,2ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"poll", "signal", {23ULL,123ULL,1ULL,23ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {2ULL,72ULL,23ULL,1ULL,1ULL,0ULL,0ULL,23ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,2ULL,2ULL,2ULL,4ULL,2ULL,2ULL,1ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {2ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,23ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,2ULL,2ULL,2ULL,4ULL,2ULL,2ULL,2ULL,0ULL,0ULL}}},
    {"join", "completion", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"completion", "await_ack", {2ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,23ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,2ULL,2ULL,2ULL,4ULL,2ULL,2ULL,2ULL,1ULL,0ULL}}},
    {"ack", "joined", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"joined", "ready", {2ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,23ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,2ULL,2ULL,2ULL,4ULL,2ULL,2ULL,2ULL,1ULL,1ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "false", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"retire", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "exception", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"join", "held", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"held", "held", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"retire", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"join", "busy", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"busy_join", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"join", "completion", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"completion", "await_ack", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,2ULL,0ULL}}},
    {"ack", "busy", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"busy_ack", "await_ack", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,2ULL,1ULL}}},
    {"ack", "joined", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"joined", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,2ULL,2ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"no_effect", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,2ULL,2ULL}}},
    {"retire", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"confirm_required", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,2ULL,2ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"wrong_owner", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"join", "completion", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"completion", "await_ack", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"ack", "joined", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"joined", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"cancel", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"cancel_requested", "running", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"entry", "", {1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"entry_returned", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"join", "completion", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"completion", "await_ack", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"ack", "joined", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"joined", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"confirm_close", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"active_wait", "running", {1ULL,71ULL,22ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"entry", "", {1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"entry_returned", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"active_wait", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"active_wait", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"join", "completion", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"completion", "await_ack", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"active_wait", "await_ack", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"ack", "joined", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"joined", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"confirm_close", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"seed", "max", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"seeded", "ready", {18446744073709551615ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"held", "held", {18446744073709551615ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {18446744073709551615ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"alias", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"alias", "ready", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"join", "completion", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"completion", "await_ack", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"ack", "joined", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"joined", "ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"launch", "publish", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"exit_ready", "exit_ready", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"join_ready", "join_ready", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,0ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,0ULL,0ULL}}},
    {"join", "completion", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"completion", "await_ack", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,0ULL}}},
    {"ack", "retired", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"retired", "retired", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"retire", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"known_retired", "retired", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"launch", "none", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"retired", "retired", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"known_retired", "retired", {1ULL,0ULL,0ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL,1ULL,1ULL,1ULL,2ULL,1ULL,1ULL,1ULL,1ULL,1ULL}}},
    {"launch", "none", {71ULL,0ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"view", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"wrong_owner", "held", {1ULL,71ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"window", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"wrong_owner", "held", {1ULL,71ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"wrong_owner", "held", {1ULL,71ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"view", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "claim", {71ULL,22ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"running", "running", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,0ULL,22ULL,123ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "failed", {22ULL,123ULL,1ULL,22ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,0ULL,0ULL,0ULL,22ULL,123ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"publish", "", {1ULL,81ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"entry_returned", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"window", "", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"retire", "", {0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {1ULL,71ULL,22ULL,1ULL,1ULL,0ULL,0ULL,22ULL,123ULL,81ULL,0ULL,0ULL,0ULL,0ULL,1ULL,1ULL,1ULL,1ULL,1ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {0ULL,0ULL,1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,1ULL,0ULL}, {"start_refused", "start_refused", {1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"launch", "none", {72ULL,23ULL,2ULL,23ULL,123ULL,81ULL,1ULL,1ULL,1ULL,0ULL}, {"running", "running", {2ULL,72ULL,23ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,2ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"entry", "", {1ULL,22ULL,123ULL,81ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"entry_refused", "running", {2ULL,72ULL,23ULL,1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"poll", "signal", {23ULL,123ULL,1ULL,23ULL,123ULL,1ULL,81ULL,1ULL,1ULL,0ULL}, {"held", "held", {2ULL,72ULL,23ULL,1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
    {"close", "true", {1ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}, {"held", "held", {2ULL,72ULL,23ULL,1ULL,0ULL,0ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,2ULL,1ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL,0ULL}}},
};
struct Scenario {std::string_view name{};std::size_t at{},size{};std::string_view sha{};};
constexpr Scenario frozen_scenarios[]{
    {"known_failure_explicit_retry", 0U, 7U, "e43e55d5aab7b8d959e864ee1ccec30c574c3afec93995007177240a78055dae"},
    {"known_failure_window", 7U, 4U, "1b2487beb03ff5486c626d019d4845ac3e92aa8e435a8ff4799887493da86335"},
    {"wrong_owner_before_mutable", 11U, 9U, "812c598b1fb4c59a716403071b8af6101d41062e19b465757f822ce121ee193a"},
    {"zero_failure_entry_claim", 20U, 3U, "be9f9dd4f141a25e041fc78f0defcab34e048e0d8e4dc281c6c31c7ef0e09e6d"},
    {"zero_failure_entry_published", 23U, 3U, "ded13794160d4e6713ec75541dcb192ee2ba379cb05a5585b0d890c4bb4cad30"},
    {"zero_id_nonzero_handle", 26U, 4U, "8d5c0099e820bd4440c4f113c04695243b6571a901c97d8ea00061e6470fa825"},
    {"nonzero_id_zero_handle", 30U, 4U, "d2af74db0737de0cd0e0151f4f174aba108245218e12b17dc98fb24313a6d921"},
    {"same_ui_thread", 34U, 3U, "ebea5ee2a357a0952f0b1abc39309115e45fa46b912195be5dac230b4f5bf07e"},
    {"untyped_failure", 37U, 3U, "25d3c8218313eace71e8bd54f33da92022149565fda66a625b1538c61f1e2b18"},
    {"before_return_completed", 40U, 6U, "cdde0aaa8cca6a264f89c31e65b7252a95abf0ba1743a8b2fe488f2a67801c27"},
    {"before_return_claim_then_publish", 46U, 7U, "9abc555b6f8b273de8b922aa40c8e4c54ceda897ad58c7d6862a4cbb3ed31771"},
    {"delayed_complete", 53U, 7U, "9abbf06bb2a4d1f26ae371bc7cff1f87525f0d99fe1ee18d2edd63b96096340b"},
    {"duplicate_before_return", 60U, 3U, "77e205769b70ee86bb203e30a73b812113327d4bbf5247be322ef93c1c30fc65"},
    {"duplicate_after_start", 63U, 5U, "c156b377d01e29a6a4f14f9377f61028ad0a39e76459679bb18f4f8e8df1c3cb"},
    {"bad_entry_process", 68U, 3U, "0757c9154fb68ccc90aae5685f4c05747bb94e7324249a82a74892c7ccc16e98"},
    {"bad_entry_same_owner", 71U, 3U, "0757c9154fb68ccc90aae5685f4c05747bb94e7324249a82a74892c7ccc16e98"},
    {"wrong_entry_thread_vs_return", 74U, 3U, "369aeae4ba8b99565281032a3f6bdf042a01b873fe50c6da885db611fd220e93"},
    {"stale_epoch", 77U, 4U, "147826116557c453270a5dc651de43eee5cb2c4e1163db36612a28743c3d4e53"},
    {"before_identity_failed", 81U, 3U, "8e8f2057bb833d362f309792ebad1e6e00e79ff708a278570792b97ab55535e6"},
    {"before_thread_mismatch", 84U, 3U, "8e8f2057bb833d362f309792ebad1e6e00e79ff708a278570792b97ab55535e6"},
    {"before_process_mismatch", 87U, 3U, "8e8f2057bb833d362f309792ebad1e6e00e79ff708a278570792b97ab55535e6"},
    {"two_timeouts_then_success", 90U, 8U, "c42a259bb96ebf006cebe5ae8a59411ad59c7e111a49bdb5f6b56e8ca589e129"},
    {"wait_failed", 98U, 3U, "1be6058138c89626ef32509739c028c8a020d0533f9949b754e35a9ebef9601d"},
    {"wait_abandoned", 101U, 3U, "1be6058138c89626ef32509739c028c8a020d0533f9949b754e35a9ebef9601d"},
    {"wait_unknown", 104U, 3U, "1be6058138c89626ef32509739c028c8a020d0533f9949b754e35a9ebef9601d"},
    {"after_identity_failed", 107U, 3U, "f2b2bdaec8c672c9b3a6a0e694eb4de112c28e2f58af54e873558ed620717d0f"},
    {"after_thread_mismatch", 110U, 3U, "f2b2bdaec8c672c9b3a6a0e694eb4de112c28e2f58af54e873558ed620717d0f"},
    {"after_process_mismatch", 113U, 3U, "f2b2bdaec8c672c9b3a6a0e694eb4de112c28e2f58af54e873558ed620717d0f"},
    {"signal_without_entry", 116U, 3U, "a5c9a447e73ffd0c70fd3285047b40693f8bce4f25f632ea8828964c4a9c52e1"},
    {"signal_claim_no_publish", 119U, 3U, "a16f69a8db44fe3538dcbf2847baa3d32eddc757fad1af9ef27df2766bdcc213"},
    {"exit_failure", 122U, 3U, "f870aba658a634f79a6f9d06dbfc13369ed0ceb86e7f301b2c01d8eed34c7be8"},
    {"exit_mismatch", 125U, 3U, "f870aba658a634f79a6f9d06dbfc13369ed0ceb86e7f301b2c01d8eed34c7be8"},
    {"still_active", 128U, 3U, "f870aba658a634f79a6f9d06dbfc13369ed0ceb86e7f301b2c01d8eed34c7be8"},
    {"held_exit", 131U, 3U, "e99e926122a0cbe87f51de5cdb555a98455a73c29e85b97329ef7e46ecc5fa00"},
    {"unknown_exit", 134U, 3U, "1747ca90ee3555dc90ce476db9cdf84456a605fbfed9e00332d751f5ae2dd400"},
    {"busy_exit_known_close_explicit_retry", 137U, 10U, "eac47a112a5022f9246682c5350b99167bd842f8e7b0c92138fd0e2694ecbd89"},
    {"close_false", 147U, 6U, "75735501aa177d4ccaef7c88d9357f99f8c975abb65c8547b038368410ec33a3"},
    {"close_exception", 153U, 5U, "8718483845fb6f715d7c41c7b883d0686cf25289bca6d225894f67092f0f2b3d"},
    {"close_without_authority", 158U, 4U, "47f8660f4d11baad699286f3d6ac0a56871f8c814b2f0defaa02ed6f9c5e2dcc"},
    {"close_before_terminal", 162U, 4U, "074ebd287337295fc4eb0789d594201596a56586f99211c0e4fdbd5f537f9839"},
    {"known_close_then_worker_hold", 166U, 7U, "d5921a1cce372a390ada58ff38c6132f0e572262edab02317b293511fcd5c0a0"},
    {"known_close_join_busy_and_ack_busy", 173U, 9U, "00653537a1860fdaa5a390fd1fc84e759fba349092640383245329929ce4f448"},
    {"wrong_close_owner", 182U, 6U, "4d06584e48d4604c71e21db4707d1a057ff632d53f6d0bec4719ec8493c852ad"},
    {"cancel_late_success_not_rollback", 188U, 8U, "4354e655a6953108f203d3e8c7682e3035966c6f1fe06427f2d94e2d60d5ca60"},
    {"owner_close_active_refused", 196U, 11U, "6bf21b3e5ee4bbc660cbe6f327bc3162cb41f19ef1eb1a83dfac856e6345f352"},
    {"epoch_exhaustion", 207U, 3U, "34bd2d63fc1bd3f6288b75d9048686f32ae8250ff7135bac75bf3cee7fd15198"},
    {"wrong_alias_before_launch", 210U, 6U, "26e30a4c9e6780027e7e8d89f34c3e9bc41458f2a56fa24b57f0ebf190b59998"},
    {"caller_retired_explicit", 216U, 8U, "4e326ef142d04db6c7617f77fca21aa7bbc6dab6ee8034a24766cac265f1b0c6"},
    {"wrong_owner_after_hold", 224U, 5U, "ef9a8af17a1a3edf816965f6cc33520986dbdf319f71f528501e3b91f8dcf880"},
    {"late_completion_after_held_preserves_graph", 229U, 5U, "7721abe7cf6169e23b770fe18baa6dea49a286b0ee42f01d5eb5ac32dc4cbd98"},
    {"prior_callback_attempt_not_new_authority", 234U, 5U, "9fa8b4703a3adce2be500cf4f07286ad92548b576ae91ebeb7fa47752e927990"},
};
using Ops=s::detail::Ops<Api>;using Probe=s::detail::Probe<Api>;
struct Harness {
    Api api{};Ops ops{api,owner};std::string_view phase{"ready"};
    bool held{},worker{},cancelled{};std::uint64_t joins{},acks{};
    [[nodiscard]] std::string_view hold() noexcept {held=true;phase="held";worker=false;return "held";}
    [[nodiscard]] std::string_view safe(bool own=true) noexcept {
        if(!own)return "wrong_owner";
        if(held||ops.uncertain())return hold();
        return {};
    }
    [[nodiscard]] static std::uint32_t u32(std::uint64_t x){
        need(x<=4294967295ULL,"fixture u32");return static_cast<std::uint32_t>(x);
    }
    [[nodiscard]] std::array<std::uint64_t,9U> counts() const noexcept{
        return {api.begins,api.entries,api.calls,api.identities,api.waits,api.exits,api.closes,joins,acks};
    }
    [[nodiscard]] std::string_view step(const Step& x){
        const auto& a=x.in;
        if(x.op=="seed"){need(x.label=="max","seed");Probe::seed_max(ops);return "seeded";}
        if(x.op=="entry"){
            const auto prior=Probe::snapshot(ops);
            api.entry_owner={u32(a[1]),u32(a[2])};api.fake_worker_rc=u32(a[3]);
            (void)api.deliver(a[0],a[4]!=0U);
            const auto now=Probe::snapshot(ops);
            return prior.claim?"duplicate":now.anomaly?"entry_refused":now.published?"entry_returned":"entry_claimed";
        }
        if(x.op=="publish"){
            const auto result=Probe::publish(api.cell,a[0]);const auto now=Probe::snapshot(ops);
            if(now.published&&!now.anomaly)need(result==u32(a[1]),"exact fake late publication code");
            return now.published&&!now.anomaly?"entry_returned":"publication_refused";
        }
        if(x.op=="alias")return "alias";
        const bool own=x.op=="launch"?a[8]!=0U:x.op=="poll"?a[8]!=0U:
            (x.op=="close"||x.op=="view"||x.op=="window")?a[0]!=0U:true;
        const auto refused=safe(own);if(!refused.empty())return refused;
        if(x.op=="launch"){
            if(phase=="retired")return "retired";
            if(phase=="start_refused"||phase=="busy_refused"){
                if(!a[7])return "retry_required";
            }else if(phase!="ready")return "busy";
            else if(a[7])return "no_effect";
            api.next={a[0],u32(a[1]),true,a[0]==0U&&a[1]==0U&&a[6]!=0U};
            api.schedule=x.label;api.callback_epoch=a[2];api.entry_owner={u32(a[3]),u32(a[4])};
            api.fake_worker_rc=u32(a[5]);
            const auto raw=ops.start(&Api::fake_worker,&api);
            if(ops.uncertain())return hold();
            phase=raw.handle==0U&&raw.thread==0U?"start_refused":"running";return phase;
        }
        if(x.op=="poll"){
            if(phase!="running")return phase=="ready"?"idle":phase;
            api.before={a[2]!=0U,u32(a[0]),u32(a[1])};
            api.after={a[5]!=0U,u32(a[3]),u32(a[4])};api.exit_value={a[7]!=0U,u32(a[6])};api.identity_at=0U;
            api.wait_value=x.label=="signal"?n::Wait::signal:x.label=="timeout"?n::Wait::timeout:
                x.label=="failed"?n::Wait::failed:x.label=="abandoned"?n::Wait::abandoned:n::Wait::unknown;
            const auto raw=Probe::raw(ops);
            if(!ops.identity(raw.handle).okay)return hold();
            const auto waited=ops.wait_zero(raw.handle);
            if(waited==n::Wait::timeout&&!ops.uncertain())return "pending";
            if(waited!=n::Wait::signal||!ops.identity(raw.handle).okay)return hold();
            if(!ops.exit_code(raw.handle).okay)return hold();
            phase="exit_ready";return phase;
        }
        if(x.op=="close"){
            if(phase=="ready"||phase=="retired"||ops.last_known_close())return "no_effect";
            if(a[1]==0U)return hold(); // No portable authority: do not call Ops.
            api.close_outcome=x.label;
            if(!ops.close(Probe::raw(ops).handle))return hold();
            phase=Probe::snapshot(ops).result==n::busy_exit?"busy_refused":"join_ready";return phase;
        }
        if(x.op=="join"){
            if(phase!="join_ready")return "no_effect";
            ++joins;if(x.label=="busy")return "busy_join";
            if(x.label!="completion")return hold();
            phase="await_ack";worker=true;return "completion";
        }
        if(x.op=="ack"){
            if(phase!="await_ack")return "no_effect";
            ++acks;if(x.label=="busy")return "busy_ack";
            if(x.label!="joined"&&x.label!="retired")return hold();
            phase=x.label=="retired"?"retired":"ready";return x.label;
        }
        if(x.op=="window")return phase=="ready"?"confirm_close":phase=="retired"?"known_retired":"active_wait";
        if(x.op=="cancel"){
            if(phase=="running"||phase=="start_refused"||phase=="busy_refused"){
                cancelled=true;return "cancel_requested";
            }
            return "no_effect";
        }
        if(x.op=="retire")return phase=="retired"?"known_retired":"confirm_required";
        need(x.op=="view","fixed fixture action");return "observed";
    }
    [[nodiscard]] std::array<std::uint64_t,23U> snapshot() const noexcept{
        const auto x=Probe::snapshot(ops);const auto c=counts();
        return {x.epoch,x.raw.handle,x.raw.thread,x.claim,x.published,x.duplicate,x.anomaly,
            x.observed.thread,x.observed.process,x.result,x.close_attempted,x.known_close,worker,cancelled,
            c[0],c[1],c[2],c[3],c[4],c[5],c[6],c[7],c[8]};
    }
};
std::array<Harness,std::size(frozen_scenarios)> harnesses{};
std::array<Harness,3U> extra{};
void quote(std::string& out,std::string_view x){out+='"';out+=x;out+='"';}
void number(std::string& out,std::uint64_t x){out+=std::to_string(x);}
std::string hash(std::string_view text){
    const auto d=dg::sha256(std::as_bytes(std::span<const char>{text.data(),text.size()}));
    need(d.has_value(),"bounded SHA");constexpr std::string_view hex="0123456789abcdef";
    std::string result;result.reserve(64U);
    for(const auto b:*d){const auto v=std::to_integer<unsigned>(b);result+=hex[v>>4U];result+=hex[v&15U];}
    return result;
}
void probe_frozen(){
    std::array<std::uint64_t,9U> all{};std::size_t events=0U,held=0U,closed=0U;
    std::string table="[";
    for(std::size_t i=0U;i<std::size(frozen_scenarios);++i){
        const auto& f=frozen_scenarios[i];auto& h=harnesses[i];
        need(f.at==events,"contiguous frozen offsets");std::string lines="[";
        for(std::size_t j=0U;j<f.size;++j){
            const auto& x=frozen_steps[f.at+j];const auto result=h.step(x);const auto numeric=h.snapshot();
            if(result!=x.expected.result||h.phase!=x.expected.phase||numeric!=x.expected.numeric){
                std::fprintf(stderr,"FROZEN_ROW profile=%zu row=%zu\n",i,j);need(false,"exact frozen row");
            }
            need(true,"exact frozen row");
            const auto hist=h.ops.history();
            need(hist.callbacks==h.api.calls&&hist.returns==h.api.calls,"actual callback highwater");
            if(j)lines+=',';
            lines+='[';quote(lines,result);lines+=',';quote(lines,h.phase);lines+=',';
            quote(lines,std::to_string(numeric[0]));
            for(std::size_t k=1U;k<numeric.size();++k){lines+=',';number(lines,numeric[k]);}
            lines+=']';++events;
        }
        lines+=']';const auto digest=hash(lines);need(digest==f.sha,"exact frozen scenario digest");
        if(i)table+=',';
        table+='[';quote(table,f.name);table+=',';quote(table,digest);table+=",[";
        quote(table,h.phase);
        const auto c=h.counts();for(std::size_t j=0U;j<c.size();++j){table+=',';number(table,c[j]);all[j]+=c[j];}
        table+=',';number(table,h.ops.last_known_close());table+=',';number(table,h.worker);table+=',';number(table,h.cancelled);
        table+="]]";held+=h.phase=="held"?1U:0U;closed+=h.ops.last_known_close()?1U:0U;
    }
    table+=']';
    need(events==239U&&held==37U&&closed==14U&&all==std::array<std::uint64_t,9U>{53U,45U,39U,69U,37U,23U,17U,15U,14U}&&
        hash(table)=="42ac540a9f7f89ea99df0e588c4765667027e1587458548b8da4865d22764566","exact neutral aggregate");
    {
        auto& h=extra[0];
        need(Probe::unarmed(h.ops,1U)==n::held_exit&&h.ops.uncertain(),"pre-start unarmed callback refused");
        const auto raw=h.ops.start(&Api::fake_worker,&h.api);
        need(raw.handle==0U&&raw.thread==0U&&h.api.begins==0U&&h.api.calls==0U,"no successor after unarmed");
    }
    {
        auto& h=extra[1];h.api.configure(0U,0U,"none");
        const auto raw=h.ops.start(&Api::fake_worker,&h.api);
        need(raw.handle==0U&&raw.thread==0U&&!h.ops.uncertain(),"known no-entry exact");
        need(h.api.deliver(h.api.epoch,true)==n::held_exit&&h.ops.uncertain()&&h.api.calls==0U,"after known no-entry callback refusal");
        const auto retry=h.ops.start(&Api::fake_worker,&h.api);
        need(retry.handle==0U&&h.api.begins==1U&&h.api.calls==0U,"no successor on contradiction");
    }
    {
        auto& h=extra[2];h.api.configure(71U,22U);
        const auto raw=h.ops.start(&Api::fake_worker,&h.api);
        need(raw.handle==71U&&h.ops.identity(71U).okay&&h.ops.wait_zero(71U)==n::Wait::signal&&
            h.ops.identity(71U).okay&&h.ops.exit_code(71U).okay&&h.ops.close(71U),"known retired native slot");
        need(h.api.deliver(h.api.epoch,true)==n::held_exit&&h.ops.uncertain()&&h.ops.last_known_close(),"after known close callback refused");
        const auto before=h.ops.history();const auto retry=h.ops.start(&Api::fake_worker,&h.api);
        need(retry.handle==0U&&h.ops.history()==before&&before.returns==1U&&before.known_closes==1U&&h.api.closes==1U,
            "known history preserved and no successor");
    }
}
#endif
} // namespace
int main(){
    constexpr auto good=s::plan({1048576U,1U,1U});
    static_assert(good.valid&&good.graph_base==3211264U&&good.effective==4915200U);
    static_assert(s::plan({g::reserve_max-s::total_outer,1000U,1000U}).effective==g::reserve_max&&
        !s::plan({g::reserve_max-s::total_outer+1U,1U,1U}).valid&&
        !s::plan({g::reserve_min-1U,1U,1U}).valid);
    constexpr std::array<std::array<std::uint64_t,6U>,11U> configs{{
        {1048575ULL,1ULL,1ULL,0ULL,0ULL,0ULL},
        {1048576ULL,1ULL,1ULL,1ULL,3211264ULL,4915200ULL},
        {1048577ULL,1ULL,1ULL,1ULL,3211265ULL,4915201ULL},
        {17176002559ULL,1000ULL,1000ULL,1ULL,17178165247ULL,17179869183ULL},
        {17176002560ULL,1000ULL,1000ULL,1ULL,17178165248ULL,17179869184ULL},
        {17176002561ULL,1ULL,1ULL,0ULL,0ULL,0ULL},
        {1048576ULL,0ULL,1ULL,0ULL,0ULL,0ULL},
        {1048576ULL,1001ULL,1ULL,0ULL,0ULL,0ULL},
        {1048576ULL,5ULL,0ULL,0ULL,0ULL,0ULL},
        {1048576ULL,5ULL,6ULL,0ULL,0ULL,0ULL},
        {1048576ULL,5ULL,5ULL,1ULL,3211264ULL,4915200ULL},
    }};
    for(const auto& row:configs){
        const auto evaluated=s::plan({row[0],row[1],row[2]});
        need(evaluated==s::Plan{row[3]!=0U,row[4],row[5]},"exact frozen config");
    }
    real_graph();
    old_cap_control();
#if defined(FLITZ_PRIVATE_V1_NATIVE_SHAPED_TEST_PROBE)
    probe_frozen();constexpr unsigned probe=1U;
#else
    constexpr unsigned probe=0U;
#endif
    std::printf("FLITZ_RAM_PRESSURE_GUI_NATIVE_SHAPED_R1A probe=%u actual_commands=%llu held_graphs=%llu "
        "known_closes=%llu returns=%llu preview=%llu frozen_scenarios=%u frozen_events=%u boundary_controls=%u "
        "old_cap_controls=1 old_cap_commands=%llu checks=%llu worker=ACTUAL api=INVENTED sampler=INVENTED OS=NO native_thread=NO\n",
        probe,static_cast<unsigned long long>(real_commands),static_cast<unsigned long long>(held_graphs),
        static_cast<unsigned long long>(known_graph_closes),static_cast<unsigned long long>(history_returns),
        static_cast<unsigned long long>(preview_bytes),probe?51U:0U,probe?239U:0U,probe?3U:0U,
        static_cast<unsigned long long>(old_cap_commands),static_cast<unsigned long long>(checks));
}
