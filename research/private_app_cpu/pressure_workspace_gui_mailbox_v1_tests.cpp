// Original portable pressure GUI bridge controls. Real maintained parser,
// WorkerCore/controller/store/codec; invented sampler only, no native threads.
#include "pressure_workspace_gui_mailbox_v1.hpp"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <span>
#include <string_view>

namespace m=flitz::research::private_v1_pressure_mailbox;
namespace g=m::g;namespace w=m::w;namespace n=w::native;namespace p=w::pressure;
namespace {
using K=g::Code;
std::size_t checks=0U;
void need(bool good,const char* where) {
    ++checks;
    if(!good){std::fprintf(stderr,"PRESSURE_MAILBOX_HOLD %zu %s\n",checks,where);std::exit(1);}
}
enum class Kind {actual,refuse,wrong,shape};
enum class Start {ready,start_failed,unknown_low};
enum class Sample {clear,create_exact,create_physical_below,reentrant_cancel,memory_failure,unknown_high};
enum class Retire {known,unknown_both};
struct Step {
    Kind kind{};std::string_view command{};std::uint64_t ticket{};std::string_view trace{};
    w::Status status{w::Status::syntax};w::controller::Status child{w::controller::Status::syntax};
    std::uint64_t cursor{},generation{};bool owner{},retired{};std::string_view preview{};K join{K::completion};
    Start start{Start::ready};Sample sample{Sample::clear};Retire retire{Retire::known};
    bool queued_stop{},late_stop{},single_flight{},busy{},replay{};
    std::size_t occupied{},logical{},named{};bool summary{},row0{};
};
constexpr Step s0[]{
    {Kind::actual,"STATUS",1ULL,"C",w::Status::controller_result,w::controller::Status::state,0ULL,0ULL,false,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"NEW",2ULL,"SOTC",w::Status::controller_result,w::controller::Status::created,1ULL,0ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"PUT 0 0 000102ff",3ULL,"OTC",w::Status::controller_result,w::controller::Status::committed,2ULL,1ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,1U,4U,65604U,true,false},
    {Kind::refuse,"PUT 0 1 aa",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::stale_generation},
    {Kind::refuse,"READ 1 0 0 257",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::preview_limit},
    {Kind::refuse,"READ 1 0 0 0",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::shape},
    {Kind::refuse,"ERASE 1 0",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::shape},
    {Kind::refuse,"CLOSE 1",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::shape},
    {Kind::refuse,"BAD",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::shape},
    {Kind::actual,"READ 1 0 0 4",4ULL,"OTC",w::Status::controller_result,w::controller::Status::restored,3ULL,1ULL,true,false,"000102ff",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"BATCH 1 0 1 3",5ULL,"OTC",w::Status::controller_result,w::controller::Status::restored,4ULL,1ULL,true,false,"0102ff",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"STATUS",6ULL,"C",w::Status::controller_result,w::controller::Status::observed,4ULL,1ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,1U,4U,65604U,true,true},
    {Kind::actual,"REPLACE 1 0 112233",7ULL,"OTC",w::Status::controller_result,w::controller::Status::committed,5ULL,2ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,1U,3U,65603U,true,false},
    {Kind::actual,"ERASE 2 0 CONFIRM",8ULL,"C",w::Status::controller_result,w::controller::Status::committed,5ULL,3ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,65536U,true,false},
    {Kind::actual,"CLOSE 3 CONFIRM_VOLATILE",9ULL,"CR",w::Status::closed,w::controller::Status::closed,5ULL,3ULL,false,true,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::refuse,"STATUS",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::retired},
};
constexpr Step s1[]{
    {Kind::actual,"NEW",1ULL,"SOTC",w::Status::controller_result,w::controller::Status::sample_refused,1ULL,0ULL,false,false,"",K::completion,Start::ready,Sample::create_physical_below,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"STATUS",2ULL,"C",w::Status::controller_result,w::controller::Status::state,1ULL,0ULL,false,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"NEW",3ULL,"OTC",w::Status::controller_result,w::controller::Status::created,2ULL,0ULL,true,false,"",K::completion,Start::ready,Sample::create_exact,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"CLOSE 0 CONFIRM_VOLATILE",4ULL,"CR",w::Status::closed,w::controller::Status::closed,2ULL,0ULL,false,true,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
};
constexpr Step s2[]{
    {Kind::actual,"NEW",1ULL,"",w::Status::cancelled,w::controller::Status::syntax,0ULL,0ULL,false,false,"",K::completion,Start::ready,Sample::clear,Retire::known,true,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"NEW",2ULL,"SOTC",w::Status::controller_result,w::controller::Status::created,1ULL,0ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"CLOSE 0 CONFIRM_VOLATILE",3ULL,"CR",w::Status::closed,w::controller::Status::closed,1ULL,0ULL,false,true,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
};
constexpr Step s3[]{
    {Kind::actual,"NEW",1ULL,"SO",w::Status::cancelled,w::controller::Status::syntax,0ULL,0ULL,false,false,"",K::completion,Start::ready,Sample::reentrant_cancel,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"NEW",2ULL,"OTC",w::Status::controller_result,w::controller::Status::created,2ULL,0ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"CLOSE 0 CONFIRM_VOLATILE",3ULL,"CR",w::Status::closed,w::controller::Status::closed,2ULL,0ULL,false,true,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
};
constexpr Step s4[]{
    {Kind::actual,"NEW",1ULL,"SOTC",w::Status::controller_result,w::controller::Status::created,1ULL,0ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,true,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"PUT 0 0 000102ff",2ULL,"OTC",w::Status::controller_result,w::controller::Status::committed,2ULL,1ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,true,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"CLOSE 1 CONFIRM_VOLATILE",3ULL,"CR",w::Status::closed,w::controller::Status::closed,2ULL,1ULL,false,true,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
};
constexpr Step s5[]{
    {Kind::actual,"NEW",1ULL,"SOTC",w::Status::controller_result,w::controller::Status::created,1ULL,0ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"PUT 0 0 000102ff",2ULL,"OTC",w::Status::controller_result,w::controller::Status::committed,2ULL,1ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"READ 1 0 0 4",3ULL,"O",w::Status::sampler_failed,w::controller::Status::syntax,2ULL,1ULL,true,false,"",K::completion,Start::ready,Sample::memory_failure,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::refuse,"READ 1 0 0 4",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::blocked},
    {Kind::refuse,"ERASE 1 0 CONFIRM",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::blocked},
    {Kind::actual,"STATUS",4ULL,"C",w::Status::controller_result,w::controller::Status::observed,2ULL,1ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"CLOSE 1 CONFIRM_VOLATILE",5ULL,"CR",w::Status::closed,w::controller::Status::closed,2ULL,1ULL,false,true,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
};
constexpr Step s6[]{
    {Kind::actual,"NEW",1ULL,"S",w::Status::sampler_failed,w::controller::Status::syntax,0ULL,0ULL,false,true,"",K::completion,Start::start_failed,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::refuse,"STATUS",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::retired},
};
constexpr Step s7[]{
    {Kind::actual,"NEW",1ULL,"S",w::Status::held,w::controller::Status::syntax,0ULL,0ULL,false,false,"",K::held,Start::unknown_low,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::refuse,"CLOSE 0 CONFIRM_VOLATILE",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::held},
    {Kind::refuse,"STATUS",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::held},
};
constexpr Step s8[]{
    {Kind::actual,"NEW",1ULL,"SOTC",w::Status::controller_result,w::controller::Status::created,1ULL,0ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"PUT 0 0 000102ff",2ULL,"OTC",w::Status::controller_result,w::controller::Status::committed,2ULL,1ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"READ 1 0 0 4",3ULL,"O",w::Status::held,w::controller::Status::syntax,2ULL,1ULL,true,false,"",K::held,Start::ready,Sample::unknown_high,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::refuse,"CLOSE 1 CONFIRM_VOLATILE",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::held},
};
constexpr Step s9[]{
    {Kind::actual,"NEW",1ULL,"SOTC",w::Status::controller_result,w::controller::Status::created,1ULL,0ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"PUT 0 0 000102ff",2ULL,"OTC",w::Status::controller_result,w::controller::Status::committed,2ULL,1ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::actual,"CLOSE 1 CONFIRM_VOLATILE",3ULL,"CR",w::Status::held,w::controller::Status::closed,2ULL,1ULL,false,false,"",K::held,Start::ready,Sample::clear,Retire::unknown_both,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::refuse,"CLOSE 1 CONFIRM_VOLATILE",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::held},
};
constexpr Step s10[]{
    {Kind::actual,"CLOSE 0 CONFIRM_VOLATILE",1ULL,"",w::Status::closed,w::controller::Status::syntax,0ULL,0ULL,false,true,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
    {Kind::refuse,"NEW",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::retired},
};
constexpr Step s11[]{
    {Kind::actual,"NEW",1ULL,"SOTC",w::Status::controller_result,w::controller::Status::created,1ULL,0ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,true,false,false,0U,0U,0U,false,false},
    {Kind::actual,"CLOSE 0 CONFIRM_VOLATILE",2ULL,"CR",w::Status::closed,w::controller::Status::closed,1ULL,0ULL,false,true,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
};
constexpr Step s12[]{
    {Kind::actual,"NEW",1ULL,"SOTC",w::Status::controller_result,w::controller::Status::created,1ULL,0ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,true,false,0U,0U,0U,false,false},
    {Kind::actual,"CLOSE 0 CONFIRM_VOLATILE",2ULL,"CR",w::Status::closed,w::controller::Status::closed,1ULL,0ULL,false,true,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
};
constexpr Step s13[]{
    {Kind::actual,"NEW",1ULL,"SOTC",w::Status::controller_result,w::controller::Status::created,1ULL,0ULL,true,false,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,true,0U,0U,0U,false,false},
    {Kind::actual,"CLOSE 0 CONFIRM_VOLATILE",2ULL,"CR",w::Status::closed,w::controller::Status::closed,1ULL,0ULL,false,true,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
};
constexpr Step s14[]{
    {Kind::wrong,"NEW",1ULL,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::held},
    {Kind::refuse,"CLOSE 0 CONFIRM_VOLATILE",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::held},
};
constexpr Step s15[]{
    {Kind::shape,"",0U,"",w::Status::syntax,w::controller::Status::syntax,0U,0U,false,false,"",K::shape},
    {Kind::actual,"CLOSE 0 CONFIRM_VOLATILE",1ULL,"",w::Status::closed,w::controller::Status::syntax,0ULL,0ULL,false,true,"",K::completion,Start::ready,Sample::clear,Retire::known,false,false,false,false,false,0U,0U,0U,false,false},
};
struct Scenario {const char* name;std::span<const Step> steps;};
constexpr Scenario scenarios[]{
    {"normal-actual-workspace",s0},
    {"known-failed-create-consumed-no-replay",s1},
    {"queued-cancel-and-fresh-atomic",s2},
    {"reentrant-sample-cancel-no-lock-held",s3},
    {"direct-return-late-cancel",s4},
    {"known-sampler-failure-open",s5},
    {"known-start-failure-retired",s6},
    {"unknown-start-no-successor",s7},
    {"unknown-sample-no-successor",s8},
    {"unknown-retirement-after-owner-close",s9},
    {"fresh-explicit-close-no-start",s10},
    {"single-flight-stale-UI",s11},
    {"try-lock-no-false-retirement",s12},
    {"token-replay-no-successor",s13},
    {"wrong-active-internal-ticket",s14},
    {"input-boundaries",s15},
};
class Fake final {
  public:
    Fake() noexcept=default;Fake(const Fake&)=delete;Fake& operator=(const Fake&)=delete;
    using Cancel=K(*)(void*,std::uint64_t) noexcept;
    void bind(const Step& row,void* context,Cancel callback) noexcept {
        row_=&row;context_=context;cancel_=callback;used_=0U;trace_.fill('\0');
    }
    void end() noexcept {row_=nullptr;context_=nullptr;cancel_=nullptr;}
    [[nodiscard]] std::string_view trace() const noexcept {return {trace_.data(),used_};}
    [[nodiscard]] n::Lifecycle start(std::uint64_t bracket,const std::atomic_bool& stop) noexcept {
        need(row_!=nullptr&&bracket==5U&&!stop.load(std::memory_order_seq_cst),"start");
        add('S');
        if(row_->start==Start::start_failed)return {n::Status::start_failed};
        if(row_->start==Start::unknown_low)return {n::Status::ownership_unknown,n::Uncertain::low};
        return {n::Status::ready};
    }
    [[nodiscard]] n::Observation sample(const std::atomic_bool& stop) noexcept {
        need(row_!=nullptr&&!stop.load(std::memory_order_seq_cst),"sample fresh stop");
        add('O');
        if(row_->sample==Sample::memory_failure)return {n::Status::memory_failure};
        if(row_->sample==Sample::unknown_high)return {n::Status::ownership_unknown,n::Uncertain::high};
        ++sequence_;begin_=sequence_*20U;end_=begin_+2U;
        p::Sample v{p::Level::clear,sequence_,begin_,34222328ULL,34222328ULL};
        if(row_->sample==Sample::create_exact)v.physical_available=v.commit_available=2752512ULL;
        if(row_->sample==Sample::create_physical_below){v.physical_available=2752511ULL;v.commit_available=2752512ULL;}
        if(row_->sample==Sample::reentrant_cancel){
            need(cancel_!=nullptr&&context_!=nullptr,"cancel hook");
            need(cancel_(context_,row_->ticket)==K::cancel_requested,"reentrant exact cancel");
            need(stop.load(std::memory_order_seq_cst),"reentrant flag");
        }
        return {n::Status::observed,n::Uncertain::none,v,end_};
    }
    [[nodiscard]] n::Tick read_tick(const std::atomic_bool& stop) noexcept {
        need(row_!=nullptr&&!stop.load(std::memory_order_seq_cst),"tick");
        add('T');return {n::Status::tick,n::Uncertain::none,end_+1U};
    }
    [[nodiscard]] n::Lifecycle retire() noexcept {
        need(row_!=nullptr,"retire");add('R');
        if(row_->retire==Retire::unknown_both)return {n::Status::ownership_unknown,n::Uncertain::both};
        return {n::Status::retired};
    }
  private:
    void add(char ch) noexcept {need(used_<trace_.size(),"trace bound");trace_[used_++]=ch;}
    const Step* row_{};void* context_{};Cancel cancel_{};
    std::array<char,5U> trace_{};std::size_t used_{};
    std::uint64_t sequence_{},begin_{},end_{};
};
using Bridge=m::Bridge<Fake>;
struct Graph {
    Fake sampler{};
    Bridge bridge;
    Graph() noexcept:bridge(sampler,{1048576ULL,10ULL,5ULL}){}
};
K callback(void* ptr,std::uint64_t id) noexcept {
    return static_cast<Bridge*>(ptr)->cancel(id);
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
        const auto n=std::to_integer<unsigned>(v.preview[i]);
        if(wanted[2U*i]!=digits[n>>4U]||wanted[2U*i+1U]!=digits[n&15U])return false;
    }
    for(std::size_t i=v.view.preview;i<v.preview.size();++i)if(v.preview[i]!=m::Byte{})return false;
    return true;
}
g::ResultLabel label(const Step& s) noexcept {
    using R=g::ResultLabel;
    if(s.status==w::Status::held)return R::held;
    if(s.status==w::Status::cancelled)return R::cancelled;
    if(s.status==w::Status::sampler_failed)return R::sampler_failed;
    if(s.status==w::Status::closed)return R::closed;
    switch(s.child){
    case w::controller::Status::state:return R::state;
    case w::controller::Status::created:return R::created;
    case w::controller::Status::committed:return R::committed;
    case w::controller::Status::observed:return R::observed;
    case w::controller::Status::restored:return R::restored;
    case w::controller::Status::sample_refused:return R::sample_refused;
    default:return R::none;
    }
}
}
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
namespace flitz::research::private_v1_pressure_mailbox {
struct MailboxFixtureAccess {
    template<class S> static bool lock(Bridge<S>& b) noexcept {
        return !b.entered_.test_and_set(std::memory_order_acquire);
    }
    template<class S> static void unlock(Bridge<S>& b) noexcept {b.entered_.clear(std::memory_order_release);}
    template<class S> static bool flag_live(const Bridge<S>& b) noexcept {return b.stop_.has_value();}
    template<class S> static bool flag_value(const Bridge<S>& b) noexcept {
        return b.stop_.has_value()&&b.stop_->load(std::memory_order_seq_cst);
    }
    template<class S> static bool actual(const Bridge<S>& b,std::uint64_t id,w::Status ret,
        w::controller::Status child,std::uint64_t cursor,std::uint64_t generation,bool owner,bool retired,bool ctrl) noexcept {
        return b.ready_id_.load(std::memory_order_acquire)==id&&b.returned_==ret&&b.reply_.status==ret&&
            b.reply_.controller_status==child&&b.reply_.cursor.sequence==cursor&&b.reply_.generation==generation&&
            b.reply_.owner_open==owner&&b.reply_.all_retired==retired&&b.reply_.controller_called==ctrl;
    }
    template<class S> static Code alias_line_outer(Bridge<S>& b) noexcept {
        return b.post({reinterpret_cast<const char*>(&b.command_),1U});
    }
    template<class S> static Code alias_line_sampler(Bridge<S>& b) noexcept {
        return b.post({reinterpret_cast<const char*>(&b.sampler_),1U});
    }
};
}
#endif
namespace {
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
using A=m::MailboxFixtureAccess;
#endif
std::array<Graph,std::size(scenarios)> graphs{};
std::array<std::size_t,5U> calls{};
std::size_t total_steps{},actual_steps{},held_steps{},refused_posts{},preview_bytes{},probe_controls{};
std::size_t index(char ch) noexcept {
    switch(ch){case 'S':return 0U;case 'O':return 1U;case 'T':return 2U;case 'C':return 3U;case 'R':return 4U;default:return 5U;}
}
void step(Graph& graph,const Step& st) {
    auto& b=graph.bridge;auto& sampler=graph.sampler;++total_steps;
    m::Presentation before{},out{};
    need(b.snapshot(before)==m::ObserveCode::observed,"before snapshot");
    if(st.kind==Kind::shape){
        ++refused_posts;
        std::array<char,g::line_limit+1U> line{};line.fill('A');
        need(b.post({line.data(),0U})==K::shape,"empty");
        need(b.post({line.data(),g::line_limit})==K::shape,"max malformed");
        need(b.post({line.data(),line.size()})==K::shape,"over max");
        constexpr char non_ascii[]{static_cast<char>(0x80)};
        need(b.post({non_ascii,1U})==K::shape,"non ASCII");
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
        need(A::alias_line_outer(b)==K::alias,"alias outer");
        need(A::alias_line_sampler(b)==K::alias,"alias sampler");probe_controls+=2U;
#endif
        need(b.snapshot(out)==m::ObserveCode::observed&&out==before,"no effect shape");
        return;
    }
    if(st.kind==Kind::refuse){
        ++refused_posts;need(b.post(st.command)==st.join,"refused post");
        need(b.snapshot(out)==m::ObserveCode::observed&&out==before,"no effect refuse");return;
    }
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
    if(st.busy){
        need(A::lock(b),"lock before post");need(b.post(st.command)==K::busy,"busy post");
        auto sentinel=out;need(b.snapshot(out)==m::ObserveCode::busy&&out==sentinel,"busy snapshot");
        A::unlock(b);need(!A::flag_live(b),"busy no flag");probe_controls+=3U;
    }
#endif
    need(b.post(st.command)==K::queued,"post");
    need(b.snapshot(out)==m::ObserveCode::observed&&out.view.active==st.ticket&&out.view.phase==g::Phase::queued&&out.view.preview==0U,"queued snapshot");
    if(st.kind==Kind::wrong){
        auto x=b.run_one(st.ticket+1U);need(x.code==K::held&&!x.receipt.live(),"wrong take");
        need(b.snapshot(out)==m::ObserveCode::observed&&out.view.phase==g::Phase::held&&!out.view.owner_known,"held view");
        ++held_steps;return;
    }
    ++actual_steps;
    if(st.single_flight){
        need(b.post("STATUS")==K::busy,"queue busy");need(b.cancel(st.ticket+1U)==K::stale_ui,"stale cancel");
        need(b.acknowledge(st.ticket+1U)==K::stale_ui,"stale ack");need(b.window_close()==K::active_wait,"window wait");
    }
    if(st.queued_stop)need(b.cancel(st.ticket)==K::cancel_requested,"queued cancel");
    sampler.bind(st,&b,callback);
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
    if(st.busy){
        need(A::lock(b),"lock before run");auto busy=b.run_one(st.ticket);
        need(busy.code==K::busy&&!busy.receipt.live(),"busy before take");A::unlock(b);probe_controls+=1U;
    }
#endif
    auto result=b.run_one(st.ticket);need(result.code==K::running&&result.receipt.live()&&result.receipt.id()==st.ticket,"actual return");
    need(equal_trace(sampler.trace(),st.trace),"sampler trace");
    for(char ch:sampler.trace()){const auto ix=index(ch);need(ix<calls.size(),"sampler ordinal");++calls[ix];}
    need(b.snapshot(out)==m::ObserveCode::observed&&out.view.phase==g::Phase::running&&out.view.preview==0U,"before join");
    if(st.late_stop||st.single_flight)need(b.cancel(st.ticket)==K::late_ui,"late cancel");
    if(st.single_flight){
        need(b.post("STATUS")==K::busy,"returned busy");need(b.acknowledge(st.ticket)==K::early_ui,"early ack");
    }
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
    const bool ctrl=st.trace.find('C')!=std::string_view::npos;
    need(A::actual(b,st.ticket,st.status,st.child,st.cursor,st.generation,st.owner,st.retired,ctrl),"exact actual receipt");
    if(ctrl)++calls[3];
    need(A::flag_live(b)&&A::flag_value(b)==(st.queued_stop||st.sample==Sample::reentrant_cancel),"fresh exact flag");
    if(st.busy){
        need(A::lock(b),"lock before join");need(b.join_returned(result.receipt)==K::busy&&result.receipt.live(),"busy token retained");
        A::unlock(b);probe_controls+=1U;
    }
#endif
    need(b.join_returned(result.receipt)==st.join,"join returned");
    need(b.snapshot(out)==m::ObserveCode::observed,"result snapshot");
    if(st.join==K::held){
        ++held_steps;need(out.view.phase==g::Phase::held&&!out.view.owner_known&&!out.view.cursor_known&&out.view.preview==0U&&out.view.rows==0U&&out.view.last_result==g::ResultLabel::held,"unknown hold");
        need(b.acknowledge(st.ticket)==K::held,"held ack");
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
        need(A::flag_live(b),"held flag retained");
#endif
        sampler.end();return;
    }
    need(out.view.phase==g::Phase::pending&&out.view.owner_known&&out.view.cursor_known&&out.view.owner==st.owner&&out.view.generation==st.generation&&out.view.cursor==st.cursor,"known exact facts");
    need(out.view.last_result==label(st)&&out.view.result_cancel_requested==(st.queued_stop||st.sample==Sample::reentrant_cancel),"known result label");
    need(preview_exact(out,st.preview),"preview exact");preview_bytes+=out.view.preview;
    if(st.summary)need(out.view.occupied==st.occupied&&out.view.logical==st.logical&&out.view.named==st.named&&out.view.metrics==g::Metrics::current,"summary");
    if(st.row0){
        const auto row=out.rows[0];need(out.view.rows==8U&&row.occupied&&row.revision==1U&&row.logical==4U&&row.wire==68U&&row.codec_id==w::codec::Codec::raw,"row0");
        for(std::size_t i=1U;i<out.rows.size();++i)need(out.rows[i]==w::SlotSummary{},"other row blank");
    }
    if(st.single_flight){
        need(b.post("STATUS")==K::busy,"pending busy");need(b.acknowledge(st.ticket+1U)==K::stale_ui,"pending stale ack");
        need(b.cancel(st.ticket)==K::late_ui,"pending late cancel");
    }
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
    if(st.busy){
        need(A::lock(b),"lock before ack");need(b.acknowledge(st.ticket)==K::busy&&A::flag_live(b),"busy flag retained");
        A::unlock(b);probe_controls+=1U;
    }
#endif
    need(b.acknowledge(st.ticket)==K::joined,"ack known");
    need(b.snapshot(out)==m::ObserveCode::observed&&out.view.active==0U&&out.view.phase==(st.retired?g::Phase::retired:g::Phase::ready)&&out.view.flags==out.view.retired_flags,"ack exact state");
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
    need(!A::flag_live(b),"known fresh lifetime ended");
#endif
    if(st.replay)need(b.join_returned(result.receipt)==K::stale_internal,"consumed token not replayed");
    sampler.end();
}
}
int main() {
    for(std::size_t i=0U;i<std::size(scenarios);++i)for(const auto& row:scenarios[i].steps)step(graphs[i],row);
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
    constexpr unsigned probe=1U;
#else
    constexpr unsigned probe=0U;
#endif
    std::printf("FLITZ_RAM_PRESSURE_GUI_MAILBOX_V1 probe=%u scenarios=%zu steps=%zu actual=%zu held=%zu refused=%zu S=%zu O=%zu T=%zu C=%zu R=%zu preview=%zu probe_controls=%zu parser=ACTUAL worker=ACTUAL sampler=INVENTED native=NO\n",
        probe,std::size(scenarios),total_steps,actual_steps,held_steps,refused_posts,calls[0],calls[1],calls[2],calls[3],calls[4],preview_bytes,probe_controls);
}
