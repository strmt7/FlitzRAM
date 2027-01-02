// Original private-app pressure workspace worker adapter detail.
// No native API in this header; caller-owned sampler graph, no direct fallback.
// Normal native integration must use the separate concrete Win32 wrapper.
#pragma once
#include "pressure_workspace_v1.hpp"
#include "common_block_store/win32_pressure_session_v1.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <span>

namespace flitz::research::private_v1_pressure_worker {
namespace controller=flitz::research::private_v1_pressure_workspace;
namespace native=flitz::research::private_v1_win32_pressure;
namespace workspace=controller::workspace;
namespace pressure=controller::pressure;
namespace store=controller::store;
namespace codec=controller::codec;
using Byte=controller::Byte;
using Command=workspace::Command;
using SlotSummary=workspace::SlotSummary;
inline constexpr std::size_t adapter_outer=512U*1024U, preview_bytes_limit=256U;
inline constexpr std::uint64_t total_outer=adapter_outer+controller::controller_outer;
static_assert(total_outer==1048576U&&preview_bytes_limit<=workspace::max_preview);
struct Config {
    std::uint64_t base_reserve{},max_age_ms{},maximum_bracket_ms{};
};
struct ConfigPlan {
    bool valid{};
    controller::Config child{};
    std::uint64_t effective_reserve{},maximum_bracket_ms{};
};
[[nodiscard]] inline ConfigPlan plan_config(Config c) noexcept {
    if(c.base_reserve<pressure::minimum_reserve||
       c.base_reserve>pressure::maximum_reserve-total_outer||
       c.max_age_ms==0U||c.max_age_ms>1000U||
       c.maximum_bracket_ms==0U||c.maximum_bracket_ms>c.max_age_ms)return {};
    const controller::Config child{c.base_reserve+adapter_outer,c.max_age_ms};
    const auto plan=controller::plan_policy(child);
    if(!plan.valid||plan.effective.reserve!=c.base_reserve+total_outer||
       plan.effective.max_age_ms!=c.max_age_ms)return {};
    return {true,child,plan.effective.reserve,c.maximum_bracket_ms};
}
enum class Status : std::uint8_t {
    syntax,alias,busy,configuration,state,stale,preview_limit,cancelled,
    sampler_failed,controller_result,closed,held
};
struct Reply {
    Status status{Status::syntax};
    native::Status sampler_status{native::Status::state};
    native::Uncertain uncertain{native::Uncertain::none};
    controller::Status controller_status{controller::Status::syntax};
    pressure::Status gate{pressure::Status::request};
    bool start_called{},sample_called{},tick_called{},controller_called{},retire_called{};
    bool owner_known{true},owner_open{},all_retired{},controller_closed{},cursor_known{true};
    pressure::Cursor cursor{};
    std::uint64_t generation{};
    std::size_t occupied{},logical{},named_retained{},preview_size{};
    std::array<SlotSummary,workspace::slots> rows{};
    std::array<Byte,preview_bytes_limit> preview{};
};
namespace detail {
using View=codec::View;
template<class T> View object_bytes(const T& value) noexcept {
    return std::as_bytes(std::span<const T>{&value,1U});
}
inline bool overlaps(View a,View b) noexcept {
    if(a.empty()||b.empty())return false;
    const std::less<const Byte*> less{};
    return less(a.data(),b.data()+b.size())&&less(b.data(),a.data()+a.size());
}
inline bool stopped(const std::atomic_bool& stop) noexcept {return stop.load(std::memory_order_seq_cst);}
struct Lock final {
    std::atomic_flag& flag;bool held;
    explicit Lock(std::atomic_flag& f) noexcept:flag(f),held(!flag.test_and_set(std::memory_order_acquire)){}
    ~Lock() noexcept{if(held)flag.clear(std::memory_order_release);}
    Lock(const Lock&)=delete;Lock& operator=(const Lock&)=delete;
};
inline bool uncertainty(native::Uncertain v) noexcept {
    return v==native::Uncertain::none||v==native::Uncertain::low||
        v==native::Uncertain::high||v==native::Uncertain::both;
}
inline bool level_known(pressure::Level v) noexcept {
    return v==pressure::Level::unavailable||v==pressure::Level::clear||v==pressure::Level::pressure;
}
inline bool default_sample(const native::Observation& v) noexcept {
    return v.sample.level==pressure::Level::unavailable&&v.sample.sequence==0U&&
        v.sample.measured_ms==0U&&v.sample.physical_available==0U&&v.sample.commit_available==0U&&v.now_ms==0U;
}
inline bool known_sample_failure(native::Status v) noexcept {
    switch(v) {
    case native::Status::cancelled:case native::Status::clock:case native::Status::age:
    case native::Status::query_failure:case native::Status::query_shape:
    case native::Status::memory_failure:case native::Status::memory_shape:
    case native::Status::exhausted:return true;
    default:return false;
    }
}
inline bool needs_sample(workspace::Op op) noexcept {
    return op==workspace::Op::create||op==workspace::Op::put||op==workspace::Op::replace||
        op==workspace::Op::read||op==workspace::Op::batch;
}
inline std::size_t requested_preview(const Command& c) noexcept {
    if(c.op==workspace::Op::read)return c.size;
    std::size_t total=0U;
    if(c.op==workspace::Op::batch)for(std::size_t i=0U;i<c.count;++i)total+=c.ranges[i].size;
    return total;
}
inline bool blank_rows(const controller::Reply& r) noexcept {
    return std::all_of(r.rows.begin(),r.rows.end(),[](SlotSummary x) noexcept{return x==SlotSummary{};});
}
inline bool blank_tail(const controller::Reply& r) noexcept {
    if(r.preview_size>r.preview.size())return false;
    return std::all_of(r.preview.begin()+static_cast<std::ptrdiff_t>(r.preview_size),r.preview.end(),
        [](Byte b) noexcept{return b==Byte{};});
}
inline bool blank_receipt(const pressure::Receipt& r) noexcept {
    return r.status==pressure::Status::request&&r.child==store::Status::record&&r.stage==0U&&r.charge==0U&&
        r.sequence==0U&&!r.consumed&&!r.child_invoked&&!r.retiring;
}
inline bool child_success(const controller::Reply& r,store::Status child,bool retiring) noexcept {
    const auto& d=r.receipt;
    return r.operation_called&&d.status==pressure::Status::child_result&&d.child_invoked&&
        d.child==child&&d.retiring==retiring&&d.stage<=workspace::child_stage_cap&&
        d.charge<=controller::maximum_put_charge&&(retiring?d.charge==0U:d.charge!=0U);
}
inline bool positive_info(const controller::Reply& r) noexcept {
    return r.occupied<=workspace::slots&&r.logical>=r.occupied&&r.logical<=r.occupied*workspace::max_each&&
        r.named_retained>=store::fixed_named+r.occupied*(codec::fixed+1U)&&
        r.named_retained<=store::fixed_named+r.occupied*workspace::max_wire_each;
}
inline bool status_rows(const controller::Reply& r) noexcept {
    if(!positive_info(r))return false;
    std::size_t count=0U,logical=0U,named=store::fixed_named;
    for(const auto& row:r.rows){
        if(!row.occupied){if(row!=SlotSummary{})return false;continue;}
        if(row.revision==0U||row.revision>r.generation||row.logical==0U||row.logical>workspace::max_each||
           row.wire<=codec::fixed||row.wire>codec::fixed+row.logical)return false;
        switch(row.codec_id){
        case codec::Codec::raw:if(row.wire!=codec::fixed+row.logical)return false;break;
        case codec::Codec::js:case codec::Codec::jl:case codec::Codec::jt:
        case codec::Codec::jr_literal:case codec::Codec::jr_tail:
            if(row.wire>=codec::fixed+row.logical)return false;
            break;
        default:return false;
        }
        ++count;logical+=row.logical;named+=row.wire;
    }
    return count==r.occupied&&logical==r.logical&&named==r.named_retained;
}
inline bool refusal(controller::Status status,workspace::Op op,bool owner,bool sampled,
                    const std::atomic_bool& stop) noexcept {
    using C=controller::Status;using O=workspace::Op;
    switch(status){
    case C::state:return op==O::status&&!owner;
    case C::occupied:return op==O::put&&owner;
    case C::empty:return owner&&(op==O::replace||op==O::read||op==O::batch||op==O::erase);
    case C::extent:return owner&&(op==O::read||op==O::batch);
    case C::cancelled:return stopped(stop);
    case C::sample_refused:return sampled;
    case C::child_refused:return op!=O::status;
    default:return false;
    }
}
// Internal detail only. The caller retains sampler and this core as complete,
// stable, nonmoving object ranges across all operations, including uncertainty.
// No destructor invokes a sampler function. Only the concrete owning native
// wrapper may later be linked into a separately qualified product worker.
template<class Sampler> class WorkerCore final {
  public:
    explicit WorkerCore(Sampler& sampler,Config config) noexcept
        :sampler_(sampler),plan_(plan_config(config)),controller_(plan_.child) {
        static_assert(sizeof(WorkerCore)+sizeof(Sampler)+sizeof(Command)*2U+
            sizeof(Reply)*2U+sizeof(controller::Reply)+sizeof(native::Observation)*2U+
            sizeof(native::Tick)*2U+sizeof(native::Lifecycle)*2U+65536U<=adapter_outer);
    }
    WorkerCore(const WorkerCore&)=delete;
    WorkerCore& operator=(const WorkerCore&)=delete;
    WorkerCore(WorkerCore&&)=delete;
    WorkerCore& operator=(WorkerCore&&)=delete;
    ~WorkerCore() noexcept=default;
    [[nodiscard]] Status dispatch(const Command& command,Reply& out,
                                  const std::atomic_bool& stop) noexcept {
        const std::array<View,5U> objects{object_bytes(*this),object_bytes(sampler_),
            object_bytes(command),object_bytes(out),object_bytes(stop)};
        for(std::size_t i=0U;i<objects.size();++i)for(std::size_t j=0U;j<i;++j)
            if(overlaps(objects[i],objects[j]))return Status::alias;
        Lock lock(entered_);
        if(!lock.held)return Status::busy;
        out=Reply{};
        const auto finish=[&](Status s) noexcept {
            out.status=s;out.owner_known=owner_known_;out.owner_open=owner_;
            out.cursor_known=cursor_known_;out.cursor=cursor_;out.generation=generation_;
            out.all_retired=phase_==Phase::closed;return s;
        };
        const auto hold=[&](bool child_unknown=false) noexcept {
            if(child_unknown){owner_known_=false;cursor_known_=false;}
            phase_=Phase::held;return finish(Status::held);
        };
        const auto report_native=[&](native::Status s,native::Uncertain u) noexcept {
            out.sampler_status=s;
            if(uncertainty(u))out.uncertain=u;
        };
        const auto failed=[&]() noexcept {
            phase_=owner_?Phase::failed_open:Phase::failed_fresh;
            return finish(Status::sampler_failed);
        };
        if(phase_==Phase::held)return finish(Status::held);
        if(phase_==Phase::closed)return finish(Status::state);
        if(!workspace::canonical_command(command))return finish(Status::syntax);
        if(!plan_.valid)return finish(Status::configuration);
        using O=workspace::Op;
        using C=controller::Status;
        const auto op=command.op;
        const auto ready_fresh=phase_==Phase::ready_fresh;
        if(op==O::create&&phase_!=Phase::cold&&!ready_fresh)return finish(Status::state);
        if(op!=O::create&&op!=O::status&&op!=O::close&&phase_!=Phase::ready_open)
            return finish(Status::state);
        if(op!=O::create&&op!=O::status&&command.generation!=generation_)return finish(Status::stale);
        const auto preview=requested_preview(command);
        if(preview>preview_bytes_limit)return finish(Status::preview_limit);
        if(stopped(stop))return finish(Status::cancelled);
        const auto retire=[&]() noexcept {
            if(phase_!=Phase::cold){
                out.retire_called=true;const auto r=sampler_.retire();
                report_native(r.status,r.uncertain);
                if(r.status!=native::Status::retired||r.uncertain!=native::Uncertain::none)return hold();
            }
            phase_=Phase::closed;return finish(Status::closed);
        };
        if(op==O::close&&!owner_)return retire();
        controller::Advisory advisory{};
        if(needs_sample(op)){
            if(phase_==Phase::cold){
                if(op!=O::create)return hold();
                out.start_called=true;const auto r=sampler_.start(plan_.maximum_bracket_ms,stop);
                report_native(r.status,r.uncertain);
                if(r.uncertain!=native::Uncertain::none)return hold();
                if(r.status==native::Status::start_failed||r.status==native::Status::start_cancelled){
                    phase_=Phase::closed;return finish(Status::sampler_failed);
                }
                if(r.status!=native::Status::ready)return hold();
                phase_=Phase::ready_fresh;
            }
            if(stopped(stop))return finish(Status::cancelled);
            if(last_sequence_==(std::numeric_limits<std::uint64_t>::max)())return failed();
            out.sample_called=true;const auto sample=sampler_.sample(stop);
            report_native(sample.status,sample.uncertain);
            if(sample.uncertain!=native::Uncertain::none)return hold();
            // The native ready graph was never contacted by this sample;
            // no sequence or pressure-controller cursor was consumed.
            if(sample.status==native::Status::cancelled_before_contact){
                if(!default_sample(sample)||!stopped(stop))return hold();
                return finish(Status::cancelled);
            }
            if(sample.status!=native::Status::observed){
                if(!default_sample(sample)||!known_sample_failure(sample.status))return hold();
                return failed();
            }
            if(!level_known(sample.sample.level)||sample.sample.sequence!=last_sequence_+1U||
               sample.sample.measured_ms<last_time_||sample.now_ms<sample.sample.measured_ms||
               sample.now_ms-sample.sample.measured_ms>plan_.maximum_bracket_ms)return hold();
            last_sequence_=sample.sample.sequence;last_time_=sample.now_ms;
            if(stopped(stop))return finish(Status::cancelled);
            out.tick_called=true;const auto tick=sampler_.read_tick(stop);
            report_native(tick.status,tick.uncertain);
            if(tick.uncertain!=native::Uncertain::none)return hold();
            // The preceding observational sample DID complete: preserve
            // last_sequence_/last_time_. No use-tick or controller consumed it.
            if(tick.status==native::Status::cancelled_before_contact){
                if(tick.now_ms!=0U||!stopped(stop))return hold();
                return finish(Status::cancelled);
            }
            if(tick.status!=native::Status::tick){
                if(tick.now_ms!=0U||(tick.status!=native::Status::clock&&tick.status!=native::Status::cancelled))
                    return hold();
                return failed();
            }
            if(tick.now_ms<last_time_)return hold();
            last_time_=tick.now_ms;
            if(stopped(stop))return finish(Status::cancelled);
            advisory={true,sample.sample,tick.now_ms};
        }
        controller::Reply private_reply{};
        out.controller_called=true;
        const auto result=controller_.dispatch(command,advisory,private_reply,stop);
        out.controller_status=result;out.gate=private_reply.gate;
        const auto& receipt=private_reply.receipt;
        if(result!=private_reply.status||
           (!private_reply.operation_called&&!blank_receipt(receipt))||
           (private_reply.operation_called&&receipt.status!=private_reply.gate))return hold(true);
        if(receipt.consumed){
            if(!advisory.present||!private_reply.operation_called||receipt.sequence!=advisory.sample.sequence||
               advisory.sample.sequence<=cursor_.sequence||
               private_reply.cursor!=pressure::Cursor{advisory.sample.sequence,advisory.sample.measured_ms,
                                                     advisory.now_ms})return hold(true);
            cursor_=private_reply.cursor;
        }else if(receipt.sequence!=0U||private_reply.cursor!=cursor_)return hold(true);
        if(!blank_tail(private_reply))return hold(true);
        const auto no_preview=private_reply.preview_size==0U&&blank_rows(private_reply);
        if(result==C::created){
            if(op!=O::create||owner_||!receipt.consumed||!child_success(private_reply,store::Status::created,false)||
               private_reply.generation!=0U||
               private_reply.occupied!=0U||private_reply.logical!=0U||private_reply.named_retained!=store::fixed_named||
               !no_preview)return hold(true);
            owner_=true;phase_=Phase::ready_open;
        }else if(result==C::committed){
            if(!owner_||(op!=O::put&&op!=O::replace&&op!=O::erase)||
               generation_==(std::numeric_limits<std::uint64_t>::max)()||
               private_reply.generation!=generation_+1U||!positive_info(private_reply)||!no_preview||
               !child_success(private_reply,store::Status::committed,op==O::erase)||
               (op==O::erase?receipt.consumed:!receipt.consumed))return hold(true);
            generation_=private_reply.generation;
        }else if(result==C::observed){
            if(!owner_||op!=O::status||private_reply.generation!=generation_||
               private_reply.preview_size!=0U||receipt.consumed||private_reply.operation_called||!status_rows(private_reply))
                return hold(true);
            out.rows=private_reply.rows;
        }else if(result==C::restored){
            if(!owner_||(op!=O::read&&op!=O::batch)||!receipt.consumed||
               private_reply.generation!=generation_||private_reply.preview_size!=preview||!blank_rows(private_reply)||
               !positive_info(private_reply)||!child_success(private_reply,store::Status::restored,false))
                return hold(true);
            std::copy_n(private_reply.preview.begin(),preview,out.preview.begin());
            out.preview_size=preview;
        }else if(result==C::closed){
            if(!owner_||op!=O::close||receipt.consumed||!child_success(private_reply,store::Status::closed,true)||
               private_reply.generation!=generation_||
               private_reply.occupied!=0U||private_reply.logical!=0U||private_reply.named_retained!=0U||!no_preview)
                return hold(true);
            owner_=false;out.controller_closed=true;
            return retire();
        }else{
            if(!refusal(result,op,owner_,advisory.present,stop)||!no_preview||
               private_reply.generation!=0U||private_reply.occupied!=0U||private_reply.logical!=0U||
               private_reply.named_retained!=0U)return hold(true);
            return finish(Status::controller_result);
        }
        out.occupied=private_reply.occupied;out.logical=private_reply.logical;
        out.named_retained=private_reply.named_retained;
        return finish(Status::controller_result);
    }
  private:
    enum class Phase : std::uint8_t { cold,ready_fresh,ready_open,failed_fresh,failed_open,closed,held };
    Sampler& sampler_;
    ConfigPlan plan_{};
    controller::Session controller_;
    std::atomic_flag entered_{};
    Phase phase_{Phase::cold};
    pressure::Cursor cursor_{};
    std::uint64_t generation_{},last_sequence_{},last_time_{};
    bool owner_{},owner_known_{true},cursor_known_{true};
};
} // namespace detail
} // namespace flitz::research::private_v1_pressure_worker
