// Original pressure workspace worker controls. Fake sampler only; actual
// existing PressureWorkspace controller and common codec, no Windows API.
#include "pressure_workspace_worker_v1_detail.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>

namespace w=flitz::research::private_v1_pressure_worker;
namespace n=w::native;
namespace c=w::controller;
namespace p=w::pressure;
namespace {
std::size_t checks=0U;
void need(bool good) {
    ++checks;
    if(!good){(void)std::fprintf(stderr,"RAM_PRESSURE_WORKER_TEST_HOLD ordinal=%zu\n",checks);std::exit(78);}
}
constexpr w::Config configuration{1048576ULL,10ULL,5ULL};
constexpr std::uint64_t reserve=2097152ULL,availability=33698040ULL;
struct ConfigRow {w::Config input;bool valid;std::uint64_t effective;};
constexpr ConfigRow configs[]{
    {{1048575ULL,10ULL,5ULL},false,0ULL},
    {{1048576ULL,10ULL,5ULL},true,reserve},
    {{17178820608ULL,1000ULL,1000ULL},true,17179869184ULL},
    {{17178820609ULL,10ULL,5ULL},false,0ULL},
    {{1048576ULL,0ULL,1ULL},false,0ULL},
    {{1048576ULL,1001ULL,1ULL},false,0ULL},
    {{1048576ULL,10ULL,0ULL},false,0ULL},
    {{1048576ULL,10ULL,11ULL},false,0ULL},
    {{1048576ULL,1ULL,1ULL},true,2097152ULL},
    {{1048576ULL,1000ULL,1001ULL},false,0ULL},
};
struct Step {
    std::string_view command,start,sample,tick,retire;
    bool prestop;
    w::Status status;
    c::Status child;
    p::Status gate;
    std::string_view trace;
    std::uint64_t cursor,generation;
    bool owner,retired;
    std::string_view preview;
};
constexpr Step scenario_0[]{
    {"STATUS","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::state,p::Status::request,"C",0ULL,0ULL,false,false,""},
    {"BAD","ready","clear","normal","known",false,
     w::Status::syntax,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,false,""},
    {"NEW","ready","clear","normal","known",true,
     w::Status::cancelled,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,false,""},
    {"NEW","ready","create_physical_below","normal","known",false,
     w::Status::controller_result,c::Status::sample_refused,p::Status::physical,"SOTC",1ULL,0ULL,false,false,""},
    {"STATUS","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::state,p::Status::request,"C",1ULL,0ULL,false,false,""},
    {"NEW","ready","create_commit_below","normal","known",false,
     w::Status::controller_result,c::Status::sample_refused,p::Status::commit,"OTC",2ULL,0ULL,false,false,""},
    {"NEW","ready","pressure","normal","known",false,
     w::Status::controller_result,c::Status::sample_refused,p::Status::pressure,"OTC",3ULL,0ULL,false,false,""},
    {"NEW","ready","unavailable","normal","known",false,
     w::Status::controller_result,c::Status::sample_refused,p::Status::pressure,"OTC",4ULL,0ULL,false,false,""},
    {"NEW","ready","create_exact","normal","known",false,
     w::Status::controller_result,c::Status::created,p::Status::child_result,"OTC",5ULL,0ULL,true,false,""},
    {"PUT 0 0 000102ff","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::committed,p::Status::child_result,"OTC",6ULL,1ULL,true,false,""},
    {"NEW","ready","clear","normal","known",false,
     w::Status::state,c::Status::syntax,p::Status::request,"",6ULL,1ULL,true,false,""},
    {"PUT 1 0 aa","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::occupied,p::Status::request,"OTC",6ULL,1ULL,true,false,""},
    {"READ 0 0 0 1","ready","clear","normal","known",false,
     w::Status::stale,c::Status::syntax,p::Status::request,"",6ULL,1ULL,true,false,""},
    {"READ 1 0 0 257","ready","clear","normal","known",false,
     w::Status::preview_limit,c::Status::syntax,p::Status::request,"",6ULL,1ULL,true,false,""},
    {"BATCH 1 0 0 200 1 0 57","ready","clear","normal","known",false,
     w::Status::preview_limit,c::Status::syntax,p::Status::request,"",6ULL,1ULL,true,false,""},
    {"READ 1 1 0 1","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::empty,p::Status::request,"OTC",6ULL,1ULL,true,false,""},
    {"READ 1 0 0 4","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::restored,p::Status::child_result,"OTC",9ULL,1ULL,true,false,"000102ff"},
    {"BATCH 1 0 1 3","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::restored,p::Status::child_result,"OTC",10ULL,1ULL,true,false,"0102ff"},
    {"STATUS","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::observed,p::Status::child_result,"C",10ULL,1ULL,true,false,""},
    {"ERASE 1 0 CONFIRM","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::committed,p::Status::child_result,"C",10ULL,2ULL,true,false,""},
    {"CLOSE 2 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::closed,c::Status::closed,p::Status::child_result,"CR",10ULL,2ULL,false,true,""},
    {"STATUS","ready","clear","normal","known",false,
     w::Status::state,c::Status::syntax,p::Status::request,"",10ULL,2ULL,false,true,""},
};
constexpr Step scenario_1[]{
    {"NEW","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::created,p::Status::child_result,"SOTC",1ULL,0ULL,true,false,""},
    {"PUT 0 0 000102ff","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::committed,p::Status::child_result,"OTC",2ULL,1ULL,true,false,""},
    {"READ 1 0 0 4","ready","memory_failure","normal","known",false,
     w::Status::sampler_failed,c::Status::syntax,p::Status::request,"O",2ULL,1ULL,true,false,""},
    {"READ 1 0 0 4","ready","clear","normal","known",false,
     w::Status::state,c::Status::syntax,p::Status::request,"",2ULL,1ULL,true,false,""},
    {"ERASE 1 0 CONFIRM","ready","clear","normal","known",false,
     w::Status::state,c::Status::syntax,p::Status::request,"",2ULL,1ULL,true,false,""},
    {"STATUS","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::observed,p::Status::child_result,"C",2ULL,1ULL,true,false,""},
    {"CLOSE 1 CONFIRM_VOLATILE","ready","clear","normal","known",true,
     w::Status::cancelled,c::Status::syntax,p::Status::request,"",2ULL,1ULL,true,false,""},
    {"CLOSE 1 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::closed,c::Status::closed,p::Status::child_result,"CR",2ULL,1ULL,false,true,""},
};
constexpr Step scenario_2[]{
    {"NEW","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::created,p::Status::child_result,"SOTC",1ULL,0ULL,true,false,""},
    {"PUT 0 0 000102ff","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::committed,p::Status::child_result,"OTC",2ULL,1ULL,true,false,""},
    {"READ 1 0 0 4","ready","late_stop","normal","known",false,
     w::Status::cancelled,c::Status::syntax,p::Status::request,"O",2ULL,1ULL,true,false,""},
    {"READ 1 0 0 4","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::restored,p::Status::child_result,"OTC",4ULL,1ULL,true,false,"000102ff"},
    {"CLOSE 1 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::closed,c::Status::closed,p::Status::child_result,"CR",4ULL,1ULL,false,true,""},
};
constexpr Step scenario_3[]{
    {"NEW","ready","clear","stale","known",false,
     w::Status::controller_result,c::Status::sample_refused,p::Status::sample_stale,"SOTC",0ULL,0ULL,false,false,""},
    {"NEW","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::created,p::Status::child_result,"OTC",2ULL,0ULL,true,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::closed,c::Status::closed,p::Status::child_result,"CR",2ULL,0ULL,false,true,""},
};
constexpr Step scenario_4[]{
    {"NEW","ready","pressure","normal","known",false,
     w::Status::controller_result,c::Status::sample_refused,p::Status::pressure,"SOTC",1ULL,0ULL,false,false,""},
    {"CLOSE 1 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::stale,c::Status::syntax,p::Status::request,"",1ULL,0ULL,false,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::closed,c::Status::syntax,p::Status::request,"R",1ULL,0ULL,false,true,""},
};
constexpr Step scenario_5[]{
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::closed,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,true,""},
    {"NEW","ready","clear","normal","known",false,
     w::Status::state,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,true,""},
};
constexpr Step scenario_6[]{
    {"NEW","start_failed","clear","normal","known",false,
     w::Status::sampler_failed,c::Status::syntax,p::Status::request,"S",0ULL,0ULL,false,true,""},
    {"NEW","ready","clear","normal","known",false,
     w::Status::state,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,true,""},
};
constexpr Step scenario_7[]{
    {"NEW","start_cancelled","clear","normal","known",false,
     w::Status::sampler_failed,c::Status::syntax,p::Status::request,"S",0ULL,0ULL,false,true,""},
    {"NEW","ready","clear","normal","known",false,
     w::Status::state,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,true,""},
};
constexpr Step scenario_8[]{
    {"NEW","unknown_low","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"S",0ULL,0ULL,false,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,false,""},
};
constexpr Step scenario_9[]{
    {"NEW","ready","unknown_high","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"SO",0ULL,0ULL,false,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,false,""},
};
constexpr Step scenario_10[]{
    {"NEW","ready","bad_sequence","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"SO",0ULL,0ULL,false,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,false,""},
};
constexpr Step scenario_11[]{
    {"NEW","ready","bad_bracket","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"SO",0ULL,0ULL,false,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,false,""},
};
constexpr Step scenario_12[]{
    {"NEW","ready","bad_level","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"SO",0ULL,0ULL,false,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,false,""},
};
constexpr Step scenario_13[]{
    {"NEW","ready","bad_failure_payload","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"SO",0ULL,0ULL,false,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,false,""},
};
constexpr Step scenario_14[]{
    {"NEW","ready","clear","unknown_both","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"SOT",0ULL,0ULL,false,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,false,""},
};
constexpr Step scenario_15[]{
    {"NEW","ready","clear","bad_time","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"SOT",0ULL,0ULL,false,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,false,""},
};
constexpr Step scenario_16[]{
    {"NEW","ready","clear","clock","known",false,
     w::Status::sampler_failed,c::Status::syntax,p::Status::request,"SOT",0ULL,0ULL,false,false,""},
    {"NEW","ready","clear","normal","known",false,
     w::Status::state,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::closed,c::Status::syntax,p::Status::request,"R",0ULL,0ULL,false,true,""},
};
constexpr Step scenario_17[]{
    {"NEW","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::created,p::Status::child_result,"SOTC",1ULL,0ULL,true,false,""},
    {"PUT 0 0 000102ff","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::committed,p::Status::child_result,"OTC",2ULL,1ULL,true,false,""},
    {"CLOSE 1 CONFIRM_VOLATILE","ready","clear","normal","unknown_both",false,
     w::Status::held,c::Status::closed,p::Status::child_result,"CR",2ULL,1ULL,false,false,""},
    {"CLOSE 1 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",2ULL,1ULL,false,false,""},
};
constexpr Step scenario_18[]{
    {"NEW","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::created,p::Status::child_result,"SOTC",1ULL,0ULL,true,false,""},
    {"PUT 0 0 000102ff","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::committed,p::Status::child_result,"OTC",2ULL,1ULL,true,false,""},
    {"READ 1 0 0 4","ready","unknown_high","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"O",2ULL,1ULL,true,false,""},
    {"CLOSE 1 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",2ULL,1ULL,true,false,""},
};
constexpr Step scenario_19[]{
    {"NEW","ready","precontact_stop","normal","known",false,
     w::Status::cancelled,c::Status::syntax,p::Status::request,"SO",0ULL,0ULL,false,false,""},
    {"NEW","ready","clear","precontact_stop","known",false,
     w::Status::cancelled,c::Status::syntax,p::Status::request,"OT",0ULL,0ULL,false,false,""},
    {"NEW","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::created,p::Status::child_result,"OTC",2ULL,0ULL,true,false,""},
    {"PUT 0 0 000102ff","ready","precontact_stop","normal","known",false,
     w::Status::cancelled,c::Status::syntax,p::Status::request,"O",2ULL,0ULL,true,false,""},
    {"PUT 0 0 000102ff","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::committed,p::Status::child_result,"OTC",3ULL,1ULL,true,false,""},
    {"READ 1 0 0 4","ready","clear","precontact_stop","known",false,
     w::Status::cancelled,c::Status::syntax,p::Status::request,"OT",3ULL,1ULL,true,false,""},
    {"READ 1 0 0 4","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::restored,p::Status::child_result,"OTC",5ULL,1ULL,true,false,"000102ff"},
    {"STATUS","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::observed,p::Status::child_result,"C",5ULL,1ULL,true,false,""},
    {"CLOSE 1 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::closed,c::Status::closed,p::Status::child_result,"CR",5ULL,1ULL,false,true,""},
};
constexpr Step scenario_20[]{
    {"NEW","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::created,p::Status::child_result,"SOTC",1ULL,0ULL,true,false,""},
    {"PUT 0 0 000102ff","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::committed,p::Status::child_result,"OTC",2ULL,1ULL,true,false,""},
    {"READ 1 0 0 4","ready","started_stop","normal","known",false,
     w::Status::sampler_failed,c::Status::syntax,p::Status::request,"O",2ULL,1ULL,true,false,""},
    {"READ 1 0 0 4","ready","clear","normal","known",false,
     w::Status::state,c::Status::syntax,p::Status::request,"",2ULL,1ULL,true,false,""},
    {"STATUS","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::observed,p::Status::child_result,"C",2ULL,1ULL,true,false,""},
    {"CLOSE 1 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::closed,c::Status::closed,p::Status::child_result,"CR",2ULL,1ULL,false,true,""},
};
constexpr Step scenario_21[]{
    {"NEW","ready","precontact_no_stop","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"SO",0ULL,0ULL,false,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,false,""},
};
constexpr Step scenario_22[]{
    {"NEW","ready","precontact_bad_payload","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"SO",0ULL,0ULL,false,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",0ULL,0ULL,false,false,""},
};
constexpr Step scenario_23[]{
    {"NEW","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::created,p::Status::child_result,"SOTC",1ULL,0ULL,true,false,""},
    {"PUT 0 0 a0","ready","clear","precontact_no_stop","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"OT",1ULL,0ULL,true,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",1ULL,0ULL,true,false,""},
};
constexpr Step scenario_24[]{
    {"NEW","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::created,p::Status::child_result,"SOTC",1ULL,0ULL,true,false,""},
    {"PUT 0 0 a0","ready","clear","precontact_bad_payload","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"OT",1ULL,0ULL,true,false,""},
    {"CLOSE 0 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::held,c::Status::syntax,p::Status::request,"",1ULL,0ULL,true,false,""},
};
constexpr Step scenario_25[]{
    {"NEW","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::created,p::Status::child_result,"SOTC",1ULL,0ULL,true,false,""},
    {"PUT 0 0 000102ff","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::committed,p::Status::child_result,"OTC",2ULL,1ULL,true,false,""},
    {"READ 1 0 0 4","ready","clear","started_stop","known",false,
     w::Status::sampler_failed,c::Status::syntax,p::Status::request,"OT",2ULL,1ULL,true,false,""},
    {"READ 1 0 0 4","ready","clear","normal","known",false,
     w::Status::state,c::Status::syntax,p::Status::request,"",2ULL,1ULL,true,false,""},
    {"STATUS","ready","clear","normal","known",false,
     w::Status::controller_result,c::Status::observed,p::Status::child_result,"C",2ULL,1ULL,true,false,""},
    {"CLOSE 1 CONFIRM_VOLATILE","ready","clear","normal","known",false,
     w::Status::closed,c::Status::closed,p::Status::child_result,"CR",2ULL,1ULL,false,true,""},
};
struct Scenario {std::span<const Step> steps;};
constexpr Scenario scenarios[]{
    {scenario_0},
    {scenario_1},
    {scenario_2},
    {scenario_3},
    {scenario_4},
    {scenario_5},
    {scenario_6},
    {scenario_7},
    {scenario_8},
    {scenario_9},
    {scenario_10},
    {scenario_11},
    {scenario_12},
    {scenario_13},
    {scenario_14},
    {scenario_15},
    {scenario_16},
    {scenario_17},
    {scenario_18},
    {scenario_19},
    {scenario_20},
    {scenario_21},
    {scenario_22},
    {scenario_23},
    {scenario_24},
    {scenario_25},
};
class FakeSampler final {
  public:
    FakeSampler() noexcept=default;
    FakeSampler(const FakeSampler&)=delete;
    FakeSampler& operator=(const FakeSampler&)=delete;
    void bind(const Step& row,w::Reply& reply,std::atomic_bool& stop) noexcept {
        row_=&row;reply_=&reply;stop_=&stop;used_=0U;trace_.fill('\0');
    }
    void end() noexcept {row_=nullptr;reply_=nullptr;stop_=nullptr;}
    [[nodiscard]] std::string_view trace() const noexcept {return {trace_.data(),used_};}
    [[nodiscard]] n::Lifecycle start(std::uint64_t bracket,const std::atomic_bool& stop) noexcept {
        need(row_!=nullptr&&reply_!=nullptr&&stop_==&stop&&!reply_->controller_called&&bracket==5U);
        add('S');
        if(row_->start=="start_failed")return {n::Status::start_failed};
        if(row_->start=="start_cancelled")return {n::Status::start_cancelled};
        if(row_->start=="unknown_low")return {n::Status::ownership_unknown,n::Uncertain::low};
        need(row_->start=="ready");return {n::Status::ready};
    }
    [[nodiscard]] n::Observation sample(const std::atomic_bool& stop) noexcept {
        need(row_!=nullptr&&reply_!=nullptr&&stop_==&stop&&!reply_->controller_called);
        add('O');
        if(row_->sample=="precontact_stop"||row_->sample=="started_stop"||
           row_->sample=="precontact_bad_payload"||row_->sample=="precontact_no_stop"){
            if(row_->sample!="precontact_no_stop")stop_->store(true,std::memory_order_seq_cst);
            if(row_->sample=="started_stop")return {n::Status::cancelled};
            if(row_->sample=="precontact_bad_payload")
                return {n::Status::cancelled_before_contact,n::Uncertain::none,
                        p::Sample{p::Level::clear,1U,0U,0U,0U},0U};
            return {n::Status::cancelled_before_contact};
        }
        if(row_->sample=="memory_failure")return {n::Status::memory_failure};
        if(row_->sample=="unknown_high")return {n::Status::ownership_unknown,n::Uncertain::high};
        ++sequence_;begin_=sequence_*20U;end_=begin_+2U;
        p::Sample value{p::Level::clear,sequence_,begin_,availability,availability};
        if(row_->sample=="bad_sequence")++value.sequence;
        else if(row_->sample=="bad_bracket")end_=begin_+6U;
        else if(row_->sample=="bad_level")value.level=static_cast<p::Level>(255U);
        else if(row_->sample=="bad_failure_payload")
            return {n::Status::memory_failure,n::Uncertain::none,value,0U};
        else if(row_->sample=="pressure")value.level=p::Level::pressure;
        else if(row_->sample=="unavailable")value.level=p::Level::unavailable;
        else if(row_->sample=="create_exact")value.physical_available=value.commit_available=2228224ULL;
        else if(row_->sample=="create_physical_below"){value.physical_available=2228223ULL;value.commit_available=2228224ULL;}
        else if(row_->sample=="create_commit_below"){value.physical_available=2228224ULL;value.commit_available=2228223ULL;}
        else if(row_->sample=="late_stop")stop_->store(true,std::memory_order_seq_cst);
        else need(row_->sample=="clear");
        return {n::Status::observed,n::Uncertain::none,value,end_};
    }
    [[nodiscard]] n::Tick read_tick(const std::atomic_bool& stop) noexcept {
        need(row_!=nullptr&&reply_!=nullptr&&stop_==&stop&&!reply_->controller_called);
        add('T');
        if(row_->tick=="precontact_stop"||row_->tick=="started_stop"||
           row_->tick=="precontact_bad_payload"||row_->tick=="precontact_no_stop"){
            if(row_->tick!="precontact_no_stop")stop_->store(true,std::memory_order_seq_cst);
            if(row_->tick=="started_stop")return {n::Status::cancelled};
            if(row_->tick=="precontact_bad_payload")
                return {n::Status::cancelled_before_contact,n::Uncertain::none,1U};
            return {n::Status::cancelled_before_contact};
        }
        if(row_->tick=="clock")return {n::Status::clock};
        if(row_->tick=="unknown_both")return {n::Status::ownership_unknown,n::Uncertain::both};
        if(row_->tick=="bad_time")return {n::Status::tick,n::Uncertain::none,end_-1U};
        if(row_->tick=="stale")return {n::Status::tick,n::Uncertain::none,begin_+11U};
        need(row_->tick=="normal");return {n::Status::tick,n::Uncertain::none,end_+1U};
    }
    [[nodiscard]] n::Lifecycle retire() noexcept {
        need(row_!=nullptr&&reply_!=nullptr);
        if(reply_->controller_called){
            need(reply_->controller_closed&&reply_->controller_status==c::Status::closed);
            add('C');
        }
        add('R');
        if(row_->retire=="unknown_both")return {n::Status::ownership_unknown,n::Uncertain::both};
        need(row_->retire=="known");return {n::Status::retired};
    }
    void finish_trace() noexcept {
        if(reply_->controller_called&&trace().find('C')==std::string_view::npos)add('C');
    }
  private:
    void add(char v) noexcept {need(used_<trace_.size());trace_[used_++]=v;}
    const Step* row_{};
    w::Reply* reply_{};
    std::atomic_bool* stop_{};
    std::array<char,5U> trace_{};
    std::size_t used_{};
    std::uint64_t sequence_{},begin_{},end_{};
};
static_assert(!std::is_copy_constructible_v<w::detail::WorkerCore<FakeSampler>>);
static_assert(!std::is_move_constructible_v<w::detail::WorkerCore<FakeSampler>>);
// Keep every fixture graph until isolated process terminal, including held
// graphs. Fake native ownership is not a real handle or cleanup receipt.
struct FixtureGraph final {
    FakeSampler sampler{};
    w::detail::WorkerCore<FakeSampler> worker;
    std::array<std::atomic_bool,24U> stops{};
    w::Reply reply{};
    FixtureGraph() noexcept:worker(sampler,configuration){}
};
bool exact_preview(const w::Reply& r,std::string_view hex) noexcept {
    constexpr char digits[]="0123456789abcdef";
    if(r.preview_size>r.preview.size()||hex.size()!=2U*r.preview_size)return false;
    for(std::size_t i=0U;i<r.preview_size;++i){
        const auto v=std::to_integer<unsigned>(r.preview[i]);
        if(hex[2U*i]!=digits[v>>4U]||hex[2U*i+1U]!=digits[v&15U])return false;
    }
    return std::all_of(r.preview.begin()+static_cast<std::ptrdiff_t>(r.preview_size),r.preview.end(),
        [](w::Byte b) noexcept{return b==w::Byte{};});
}
std::size_t ordinal(char ch) noexcept {
    switch(ch){case 'S':return 0U;case 'O':return 1U;case 'T':return 2U;case 'C':return 3U;case 'R':return 4U;default:return 5U;}
}
} // namespace
int main() {
    std::size_t valid=0U;
    for(const auto& row:configs){
        const auto result=w::plan_config(row.input);
        need(result.valid==row.valid&&result.effective_reserve==row.effective);
        if(row.valid){
            ++valid;
            need(result.child.base_reserve==row.input.base_reserve+w::adapter_outer&&
                 result.child.max_age_ms==row.input.max_age_ms&&result.maximum_bracket_ms==row.input.maximum_bracket_ms);
        }else need(result.child.base_reserve==0U&&result.child.max_age_ms==0U&&result.maximum_bracket_ms==0U);
    }
    need(std::size(configs)==10U&&valid==3U);
    std::array<std::size_t,5U> totals{};
    std::size_t steps=0U,previews=0U,late=0U,held=0U,retired=0U,early=0U,precontact_faults=0U,started=0U;
    std::array<std::optional<FixtureGraph>,std::size(scenarios)> retained{};
    std::size_t graph_index=0U;
    for(const auto& scenario:scenarios){
        // Freeze the complete original campaign before the additive scenarios.
        if(graph_index==19U)need(steps==74U&&previews==11U&&late==1U&&held==20U&&retired==13U&&
            totals==std::array<std::size_t,5U>{18U,33U,25U,32U,7U});
        auto& graph=retained[graph_index++].emplace();
        auto& sampler=graph.sampler;
        auto& worker=graph.worker;
        auto& stops=graph.stops;
        auto& reply=graph.reply;
        need(scenario.steps.size()<=stops.size());
        for(std::size_t i=0U;i<scenario.steps.size();++i){
            const auto& row=scenario.steps[i];
            auto& stop=stops[i];
            if(row.prestop)stop.store(true,std::memory_order_seq_cst);
            sampler.bind(row,reply,stop);
            const auto cmd=w::workspace::parse(row.command);
            const auto result=worker.dispatch(cmd,reply,stop);
            sampler.finish_trace();
            need(result==row.status&&reply.status==result&&sampler.trace()==row.trace);
            need(reply.controller_called==(row.trace.find('C')!=std::string_view::npos)&&
                 reply.controller_status==row.child&&reply.gate==row.gate);
            need(reply.start_called==(row.trace.find('S')!=std::string_view::npos)&&
                 reply.sample_called==(row.trace.find('O')!=std::string_view::npos)&&
                 reply.tick_called==(row.trace.find('T')!=std::string_view::npos)&&
                 reply.retire_called==(row.trace.find('R')!=std::string_view::npos));
            need(reply.owner_known&&reply.cursor_known&&reply.owner_open==row.owner&&
                 reply.all_retired==row.retired&&reply.generation==row.generation);
            const p::Cursor wanted=row.cursor==0U?p::Cursor{}:p::Cursor{row.cursor,row.cursor*20U,row.cursor*20U+3U};
            need(reply.cursor==wanted&&exact_preview(reply,row.preview));
            need(reply.controller_closed==(row.child==c::Status::closed));
            if(row.child==c::Status::observed){
                need(reply.occupied==1U&&reply.logical==4U&&reply.named_retained==65604U&&
                     reply.rows[0].occupied&&reply.rows[0].revision==1U&&reply.rows[0].logical==4U);
            }
            if(row.sample=="late_stop"){++late;need(stop.load(std::memory_order_seq_cst));}
            if(row.sample.starts_with("precontact_")||row.tick.starts_with("precontact_")){
                need(reply.sampler_status==n::Status::cancelled_before_contact&&!reply.controller_called&&!reply.retire_called);
                if(row.sample=="precontact_stop"||row.tick=="precontact_stop"){
                    ++early;need(result==w::Status::cancelled&&stop.load(std::memory_order_seq_cst));
                }else{++precontact_faults;need(result==w::Status::held);}
            }
            if(row.sample=="started_stop"||row.tick=="started_stop"){
                ++started;need(reply.sampler_status==n::Status::cancelled&&result==w::Status::sampler_failed&&
                    !reply.controller_called&&stop.load(std::memory_order_seq_cst));
            }
            if(row.status==w::Status::held)++held;
            if(row.retired)++retired;
            for(char ch:sampler.trace()){const auto j=ordinal(ch);need(j<totals.size());++totals[j];}
            previews+=reply.preview_size;++steps;
            sampler.end();
            for(std::size_t j=0U;j<=i;++j){
                const auto& previous=scenario.steps[j];
                if(previous.prestop||previous.sample=="late_stop"||previous.sample=="precontact_stop"||
                   previous.tick=="precontact_stop"||previous.sample=="precontact_bad_payload"||
                   previous.tick=="precontact_bad_payload"||previous.sample=="started_stop"||previous.tick=="started_stop")
                    need(stops[j].load(std::memory_order_seq_cst));
            }
        }
    }
    need(graph_index==retained.size()&&std::all_of(retained.begin(),retained.end(),
         [](const auto& graph) noexcept{return graph.has_value();}));
    need(std::size(scenarios)==26U&&steps==105U&&previews==15U&&late==1U&&held==28U&&retired==16U&&
         early==4U&&precontact_faults==4U&&started==2U&&
         totals==std::array<std::size_t,5U>{25U,52U,39U,47U,10U});
    const int written=std::printf("RAM_PRESSURE_WORKER_TEST config=10 valid=3 scenarios=26 steps=105 "
        "calls=S25,O52,T39,C47,R10 preview=15 late=%zu held=%zu retired=%zu checks=%zu "
        "precontact=%zu precontact_faults=%zu started_cancel=%zu "
        "invented_sampler=YES actual_controller=YES native_sampler=NO OS=NO device=NO\n",
        late,held,retired,checks,early,precontact_faults,started);
    return written>0&&std::fflush(stdout)==0?0:79;
}
