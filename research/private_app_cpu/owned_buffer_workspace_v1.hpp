// Original app-owned volatile workspace facade. Private portable prototype;
// no native API, unpressured fallback, persistence, Store calls or system RAM
// claim. Keep the nonmoving graph and its external sampler on every HOLD.
#pragma once
#include "pressure_workspace_worker_v1_detail.hpp"
#include "../../include/flitz/commerce/store_product_operation_policy_r0.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>
#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
#if FLITZ_RAM_RAW_SLOT_RECOVERY_DEV != 1
#error "Select exact recovery fixture profile."
#endif
#include "owned_clean_phrase/owned_v2_sha256.hpp"
#endif

namespace flitz::research::private_v1_owned_buffer {
namespace w=flitz::research::private_v1_pressure_worker;
namespace c=w::controller;
namespace p=w::pressure;
namespace ws=w::workspace;
namespace n=w::native;
namespace commerce=flitz::commerce::product_r0;
using Byte=w::Byte;
using Config=w::Config;
using Command=w::Command;
using SlotSummary=w::SlotSummary;
inline constexpr std::size_t product_outer=512U*1024U;
inline constexpr std::size_t export_chunk=w::preview_bytes_limit;
inline constexpr std::size_t max_chunks=(ws::max_each+export_chunk-1U)/export_chunk;
inline constexpr std::size_t max_worker_calls=1U+max_chunks;
inline constexpr std::uint64_t total_outer=product_outer+w::total_outer;
static_assert(total_outer==1572864U&&max_chunks==64U&&max_worker_calls==65U);
struct ConfigPlan {
    bool valid{};
    Config worker{};
    std::uint64_t effective_reserve{};
};
[[nodiscard]] inline ConfigPlan plan_config(Config config) noexcept {
    if(config.base_reserve<p::minimum_reserve||
       config.base_reserve>p::maximum_reserve-total_outer)return {};
    const Config worker{config.base_reserve+product_outer,config.max_age_ms,config.maximum_bracket_ms};
    const auto plan=w::plan_config(worker);
    if(!plan.valid||plan.effective_reserve!=config.base_reserve+total_outer||
       plan.maximum_bracket_ms!=config.maximum_bracket_ms)return {};
    return {true,worker,plan.effective_reserve};
}
enum class Action : std::uint8_t { invalid,create,status,put,replace,read,batch,erase,close,export_slot };
struct Intent {
    Action action{Action::invalid};
    Command command{};
    std::uint64_t generation{};
    std::size_t slot{};
};
namespace detail {
[[nodiscard]] inline bool number(std::string_view token,std::uint64_t& value) noexcept {
    if(token.empty()||(token.size()>1U&&token.front()=='0'))return false;
    std::uint64_t result=0U;
    for(char ch:token){
        if(ch<'0'||ch>'9')return false;
        const auto digit=static_cast<std::uint64_t>(ch-'0');
        if(result>((std::numeric_limits<std::uint64_t>::max)()-digit)/10U)return false;
        result=result*10U+digit;
    }
    value=result;return true;
}
[[nodiscard]] inline Action action(ws::Op op) noexcept {
    switch(op){
    case ws::Op::create:return Action::create;
    case ws::Op::status:return Action::status;
    case ws::Op::put:return Action::put;
    case ws::Op::replace:return Action::replace;
    case ws::Op::read:return Action::read;
    case ws::Op::batch:return Action::batch;
    case ws::Op::erase:return Action::erase;
    case ws::Op::close:return Action::close;
    default:return Action::invalid;
    }
}
} // namespace detail
[[nodiscard]] inline Intent parse(std::string_view line) noexcept {
    if(line.size()>ws::line_limit)return {};
    constexpr std::string_view prefix="EXPORT ";
    if(line.starts_with(prefix)){
        const auto rest=line.substr(prefix.size());
        const auto split=rest.find(' ');
        if(split==std::string_view::npos)return {};
        std::uint64_t generation=0U,index=0U;
        if(!detail::number(rest.substr(0U,split),generation)||
           !detail::number(rest.substr(split+1U),index)||index>=ws::slots)return {};
        return {Action::export_slot,{},generation,static_cast<std::size_t>(index)};
    }
    const auto command=ws::parse(line);
    if(!ws::canonical_command(command))return {};
    return {detail::action(command.op),command,command.generation,command.index};
}
[[nodiscard]] inline commerce::Admission admission(Action action) noexcept {
    using A=commerce::Action;
    A route{};
    switch(action){
    case Action::create:case Action::put:case Action::replace:route=A::ram_create_basic;break;
    case Action::status:route=A::ram_observe;break;
    case Action::read:case Action::batch:case Action::export_slot:route=A::ram_read_existing;break;
    case Action::erase:case Action::close:route=A::retire_owned;break;
    default:return commerce::Admission::invalid;
    }
    return commerce::decide({commerce::Product::ram,route,commerce::Intent::ordinary},nullptr,{});
}
enum class Status : std::uint8_t {
    syntax,alias,busy,configuration,retired,held,stale,cancelled,
    worker_result,exported,export_refused,export_empty,export_state
#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
    ,digest_mismatch,recovery_state
#endif
};
struct Counts {
    std::size_t worker{},start{},sample{},tick{},controller{},retire{};
    bool operator==(const Counts&) const noexcept=default;
};
struct Reply {
    Status status{Status::syntax};
    commerce::Admission admitted{commerce::Admission::invalid};
    bool worker_seen{};
    w::Status worker_status{w::Status::syntax};
    c::Status child{c::Status::syntax};
    p::Status gate{p::Status::request};
    bool owner_known{true},owner_open{},cursor_known{true},retired{},held{},degraded{},stop_seen{};
    p::Cursor cursor{};
    std::uint64_t generation{};
    Counts counts{};
    std::size_t chunk_attempts{},chunk_complete{},preview_size{},export_size{},private_scratch{};
    std::size_t occupied{},logical{},named_retained{};
    std::array<SlotSummary,ws::slots> rows{};
    std::array<Byte,ws::max_each> bytes{};
};
#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
namespace recovery_digest=flitz::research::app_owned_v2::digest;
struct RecoveryRequest {
    std::uint64_t generation{};
    std::size_t slot{};
    recovery_digest::View raw{};
    recovery_digest::Digest expected{};
};
struct RecoveryReply {
    Reply common{};
    bool digest_checked{},digest_match{},command_retained{};
    std::size_t retained_extent{};
};
[[nodiscard]] inline commerce::Admission recovery_admission() noexcept {
    return commerce::decide({commerce::Product::ram,commerce::Action::ram_recover,
        commerce::Intent::ordinary},nullptr,{});
}
#endif
namespace detail {
struct Totals {
    std::size_t occupied{},logical{},named{};
    bool operator==(const Totals&) const noexcept=default;
};
[[nodiscard]] inline Totals totals(const w::Reply& r) noexcept {
    return {r.occupied,r.logical,r.named_retained};
}
[[nodiscard]] inline bool zero_tail(const w::Reply& r) noexcept {
    return r.preview_size<=r.preview.size()&&
        std::all_of(r.preview.begin()+static_cast<std::ptrdiff_t>(r.preview_size),r.preview.end(),
            [](Byte b) noexcept{return b==Byte{};});
}
[[nodiscard]] inline bool blank_rows(const w::Reply& r) noexcept {
    return std::all_of(r.rows.begin(),r.rows.end(),[](const SlotSummary& row) noexcept{return row==SlotSummary{};});
}
[[nodiscard]] inline bool newer(p::Cursor before,p::Cursor after) noexcept {
    return after.sequence>before.sequence&&after.measured_ms>=before.measured_ms&&
        after.now_ms>=before.now_ms&&after.measured_ms<=after.now_ms;
}
[[nodiscard]] inline bool status_rows(const w::Reply& r) noexcept {
    Totals actual{0U,0U,w::store::fixed_named};
    for(const auto& row:r.rows){
        if(!row.occupied){if(row!=SlotSummary{})return false;continue;}
        if(row.revision==0U||row.revision>r.generation||row.logical==0U||row.logical>ws::max_each||
           row.wire<=w::codec::fixed||row.wire>w::codec::fixed+row.logical)return false;
        switch(row.codec_id){
        case w::codec::Codec::raw:if(row.wire!=w::codec::fixed+row.logical)return false;break;
        case w::codec::Codec::js:case w::codec::Codec::jl:case w::codec::Codec::jt:
        case w::codec::Codec::jr_literal:case w::codec::Codec::jr_tail:
            if(row.wire>=w::codec::fixed+row.logical)return false;
            break;
        default:return false;
        }
        ++actual.occupied;actual.logical+=row.logical;actual.named+=row.wire;
    }
    return actual==totals(r);
}
[[nodiscard]] inline bool read_owner(const w::Reply& r,std::uint64_t generation,c::Status child) noexcept {
    return r.status==w::Status::controller_result&&r.controller_status==child&&
        r.gate==p::Status::child_result&&r.owner_known&&r.owner_open&&r.cursor_known&&
        !r.all_retired&&!r.controller_closed&&r.generation==generation&&r.uncertain==n::Uncertain::none;
}
[[nodiscard]] inline bool status_join(const w::Reply& r,std::uint64_t generation,p::Cursor before) noexcept {
    return read_owner(r,generation,c::Status::observed)&&r.cursor==before&&
        !r.start_called&&!r.sample_called&&!r.tick_called&&r.controller_called&&!r.retire_called&&
        r.preview_size==0U&&zero_tail(r)&&status_rows(r);
}
[[nodiscard]] inline bool read_join(const w::Reply& r,std::uint64_t generation,p::Cursor before,
                                    Totals anchor,std::size_t extent) noexcept {
    return read_owner(r,generation,c::Status::restored)&&newer(before,r.cursor)&&
        !r.start_called&&r.sample_called&&r.tick_called&&r.controller_called&&!r.retire_called&&
        totals(r)==anchor&&extent>0U&&extent<=export_chunk&&r.preview_size==extent&&
        zero_tail(r)&&blank_rows(r);
}
} // namespace detail

// The caller retains sampler, this whole object and every synchronous borrow
// for the operation. Caller cannot mutate the sampler or dispose the graph
// concurrently. No destructor is an explicit retirement receipt. Every
// raw WorkerCore receipt is retained in a bounded per-dispatch ledger;
// a held graph preserves the ledger and partial private export indefinitely.
template<class Sampler> class OwnedBufferWorkspaceV1 final {
  public:
    explicit OwnedBufferWorkspaceV1(Sampler& sampler,Config config) noexcept
        :sampler_(sampler),plan_(::flitz::research::private_v1_owned_buffer::plan_config(config)),worker_(sampler,plan_.worker) {
        // Conservative named accounting including inline worker+ledger+scratch,
        // external stable command line, replies, typed parser/temporary commands,
        // one further worker reply and fixed allowance for non-owning call frames.
        static_assert(sizeof(OwnedBufferWorkspaceV1)+sizeof(Sampler)+ws::line_limit+
            sizeof(Reply)*2U+sizeof(Intent)*2U+sizeof(Command)*4U+
            sizeof(w::Reply)+65536U<=product_outer);
#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
        static_assert(sizeof(OwnedBufferWorkspaceV1)+sizeof(Sampler)+ws::line_limit+
            sizeof(Reply)*2U+sizeof(Intent)*2U+sizeof(Command)*4U+sizeof(w::Reply)+65536U+
            sizeof(RecoveryReply)*2U+sizeof(RecoveryRequest)*2U+ws::max_each+3U*sizeof(recovery_digest::Digest)
            <=product_outer);
#endif
    }
    OwnedBufferWorkspaceV1(const OwnedBufferWorkspaceV1&)=delete;
    OwnedBufferWorkspaceV1& operator=(const OwnedBufferWorkspaceV1&)=delete;
    OwnedBufferWorkspaceV1(OwnedBufferWorkspaceV1&&)=delete;
    OwnedBufferWorkspaceV1& operator=(OwnedBufferWorkspaceV1&&)=delete;
    ~OwnedBufferWorkspaceV1() noexcept=default;

#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
    [[nodiscard]] Status dispatch(std::string_view line,Reply& out,const std::atomic_bool& stop) noexcept {
        return dispatch_impl(line,out,stop,nullptr,nullptr);
    }
    [[nodiscard]] Status recover_slot(const RecoveryRequest& request,RecoveryReply& result,
                                      const std::atomic_bool& stop) noexcept {
        return dispatch_impl({},result.common,stop,&request,&result);
    }
  private:
    [[nodiscard]] Status dispatch_impl(std::string_view line,Reply& out,const std::atomic_bool& stop,
                                      const RecoveryRequest* recovery,RecoveryReply* recovery_result) noexcept {
#else
    [[nodiscard]] Status dispatch(std::string_view line,Reply& out,const std::atomic_bool& stop) noexcept {
#endif
        using w::detail::object_bytes;
        using w::detail::overlaps;
        using w::detail::stopped;
#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
        if(recovery!=nullptr){
            const std::array<w::detail::View,6U> ranges{object_bytes(*this),object_bytes(sampler_),
                object_bytes(*recovery),recovery->raw,object_bytes(*recovery_result),object_bytes(stop)};
            for(std::size_t i=0U;i<ranges.size();++i)for(std::size_t j=0U;j<i;++j)
                if(overlaps(ranges[i],ranges[j]))return Status::alias;
        }else{
#endif
        const std::array<w::detail::View,5U> ranges{object_bytes(*this),object_bytes(sampler_),
            std::as_bytes(std::span<const char>{line.data(),line.size()}),object_bytes(out),object_bytes(stop)};
        for(std::size_t i=0U;i<ranges.size();++i)for(std::size_t j=0U;j<i;++j)
            if(overlaps(ranges[i],ranges[j]))return Status::alias;
#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
        }
#endif
        w::detail::Lock lock(entered_);
        if(!lock.held)return Status::busy;
#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
        if(recovery_result!=nullptr)*recovery_result=RecoveryReply{};
#endif
        out=Reply{};
        const auto finish=[&](Status status) noexcept {
            out.status=status;out.owner_known=owner_known_;out.owner_open=owner_;
            out.cursor_known=cursor_known_;out.cursor=cursor_;out.generation=generation_;
            out.retired=retired_;out.held=held_;out.degraded=degraded_;out.stop_seen=stopped(stop);
            out.private_scratch=held_?scratch_used_:0U;
#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
            if(recovery_result!=nullptr){
                recovery_result->command_retained=recovery_active_;
                recovery_result->retained_extent=recovery_active_?recovery_command_.size:0U;
            }
#endif
            return status;
        };
        // Do not erase the raw last dispatch or partial scratch on a held graph.
        if(held_)return finish(Status::held);
        if(retired_)return finish(Status::retired);
        std::fill_n(ledger_.begin(),ledger_used_,w::Reply{});ledger_used_=0U;
        if(!plan_.valid)return finish(Status::configuration);
#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
        Intent intent{};
        if(recovery!=nullptr){
            if(recovery->slot>=ws::slots||recovery->raw.empty()||recovery->raw.size()>ws::max_each)
                return finish(Status::syntax);
            out.admitted=recovery_admission();
            if(out.admitted!=commerce::Admission::ordinary_existing)return finish(Status::syntax);
        }else{intent=parse(line);out.admitted=admission(intent.action);}
#else
        const auto intent=parse(line);
        out.admitted=admission(intent.action);
#endif
        if(out.admitted==commerce::Admission::invalid)return finish(Status::syntax);
        if(stopped(stop))return finish(Status::cancelled);
        const auto hold=[&](bool contradiction=false) noexcept {
            if(contradiction){owner_known_=false;cursor_known_=false;}
            held_=true;return finish(Status::held);
        };
        const auto call=[&](const Command& cmd) noexcept -> bool {
            if(ledger_used_>=ledger_.size()){(void)hold(true);return false;}
            auto& raw=ledger_[ledger_used_++];
            raw=w::Reply{};
            ++out.counts.worker;
            const auto result=worker_.dispatch(cmd,raw,stop);
            out.worker_seen=true;out.worker_status=raw.status;out.child=raw.controller_status;out.gate=raw.gate;
            if(raw.start_called)++out.counts.start;
            if(raw.sample_called)++out.counts.sample;
            if(raw.tick_called)++out.counts.tick;
            if(raw.controller_called)++out.counts.controller;
            if(raw.retire_called)++out.counts.retire;
            if(!join(cmd,result,raw)){(void)hold(true);return false;}
            if(result==w::Status::held){(void)hold();return false;}
            return true;
        };
        const auto latest=[&]() noexcept -> const w::Reply& {return ledger_[ledger_used_-1U];};
        const auto project=[&](const w::Reply& raw) noexcept {
            out.occupied=raw.occupied;out.logical=raw.logical;out.named_retained=raw.named_retained;
        };
#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
        if(recovery!=nullptr){
            if(!owner_||degraded_||!owner_known_||!cursor_known_)return finish(Status::recovery_state);
            if(recovery->generation!=generation_)return finish(Status::stale);
            if(recovery_active_)return hold(true);
            recovery_command_=Command{};recovery_command_.op=ws::Op::put;
            recovery_command_.generation=recovery->generation;recovery_command_.index=recovery->slot;
            recovery_command_.size=recovery->raw.size();recovery_expected_=recovery->expected;recovery_active_=true;
            std::copy(recovery->raw.begin(),recovery->raw.end(),recovery_command_.data.begin());
            const auto discard=[&]() noexcept {
                recovery_command_=Command{};recovery_expected_={};recovery_active_=false;
            };
            if(!ws::canonical_command(recovery_command_))return hold(true);
            const auto calculated=recovery_digest::sha256(recovery_digest::View{recovery_command_.data}
                .first(recovery_command_.size));
            if(!calculated)return hold(true);
            recovery_result->digest_checked=true;recovery_result->digest_match=*calculated==recovery_expected_;
            if(!recovery_result->digest_match){discard();return finish(Status::digest_mismatch);}
            if(stopped(stop)){discard();return finish(Status::cancelled);}
            if(!call(recovery_command_))return finish(Status::held);
            const auto& raw=latest();project(raw);out.rows=raw.rows;
            discard();return finish(Status::worker_result);
        }
#endif
        if(intent.action!=Action::export_slot){
            // A failed sampler does not create an alternate read path. The
            // maintained worker refuses new/sample operations in failed phase;
            // status remains advisory and confirmed close remains independent.
            const auto before=cursor_;
            if(!call(intent.command))return finish(Status::held);
            const auto& raw=latest();
            if(raw.controller_status==c::Status::observed&&!detail::status_join(raw,generation_,before))
                return hold(true);
            if(raw.controller_status==c::Status::restored){
                if(!detail::read_owner(raw,generation_,c::Status::restored)||
                   !detail::newer(before,raw.cursor)||raw.preview_size!=w::detail::requested_preview(intent.command)||
                   raw.preview_size>export_chunk||!detail::zero_tail(raw)||!detail::blank_rows(raw))return hold(true);
                std::copy_n(raw.preview.begin(),raw.preview_size,out.bytes.begin());
                out.preview_size=raw.preview_size;
            }
            project(raw);out.rows=raw.rows;
            return finish(Status::worker_result);
        }
        if(!owner_||degraded_||!owner_known_||!cursor_known_)return finish(Status::export_state);
        if(intent.generation!=generation_)return finish(Status::stale);
        const auto initial=cursor_;
        Command query{};query.op=ws::Op::status;
        if(!call(query))return finish(Status::held);
        const auto& status=latest();
        if(status.status==w::Status::cancelled)return finish(Status::cancelled);
        if(!detail::status_join(status,generation_,initial))return hold(true);
        const auto anchor=detail::totals(status);
        const auto selected=status.rows[intent.slot];
        if(!selected.occupied)return finish(Status::export_empty);
        const auto discard=[&]() noexcept {
            scratch_.fill(Byte{});scratch_used_=0U;
        };
        Command read{};read.op=ws::Op::read;read.generation=generation_;
        read.index=intent.slot;
        for(std::size_t offset=0U;offset<selected.logical;){
            if(stopped(stop)){discard();return finish(Status::cancelled);}
            const auto chunk=(std::min)(export_chunk,selected.logical-offset);
            const auto before=cursor_;
            read.offset=offset;read.size=chunk;
            ++out.chunk_attempts;
            if(!call(read))return finish(Status::held);
            const auto& raw=latest();
            if(raw.status==w::Status::cancelled||raw.controller_status==c::Status::cancelled){
                discard();return finish(Status::cancelled);
            }
            if(raw.status==w::Status::sampler_failed||
               (raw.status==w::Status::controller_result&&(raw.controller_status==c::Status::sample_refused||
                                                          raw.controller_status==c::Status::child_refused))){
                discard();return finish(Status::export_refused);
            }
            if(!detail::read_join(raw,generation_,before,anchor,chunk)||scratch_used_!=offset||
               chunk>scratch_.size()-offset)return hold(true);
            std::copy_n(raw.preview.begin(),chunk,scratch_.begin()+static_cast<std::ptrdiff_t>(offset));
            offset+=chunk;scratch_used_=offset;++out.chunk_complete;
        }
        if(scratch_used_!=selected.logical||out.chunk_complete!=out.chunk_attempts)return hold(true);
        // No partial public bytes: one final monotonic stop load before commit.
        // A later stop may race with this already admitted complete success.
        if(stopped(stop)){discard();return finish(Status::cancelled);}
        std::copy_n(scratch_.begin(),scratch_used_,out.bytes.begin());out.export_size=scratch_used_;
        discard();return finish(Status::exported);
    }
  private:
    // The maintained WorkerCore owns and validates detailed child receipts.
    // This second join only accepts the typed historical owner/gen/cursor
    // transitions and zero preview/rows when no corresponding success exists.
    [[nodiscard]] bool join(const Command& cmd,w::Status result,const w::Reply& raw) noexcept {
        using S=w::Status;using C=c::Status;using O=ws::Op;
        if(result!=raw.status||result==S::alias||result==S::busy||result==S::configuration||
           result==S::syntax||!detail::zero_tail(raw))return false;
        const bool held=result==S::held;
        if(!held&&(!raw.owner_known||!raw.cursor_known||raw.uncertain!=n::Uncertain::none))return false;
        if(held&&raw.owner_known!=raw.cursor_known)return false;
        auto expected_gen=generation_;
        auto expected_owner=owner_;
        if(raw.controller_closed){
            if(cmd.op!=O::close||!owner_||raw.controller_status!=C::closed||
               !raw.controller_called||!raw.retire_called||(result!=S::closed&&!held))return false;
            expected_owner=false;
        }else if(result==S::controller_result&&raw.controller_status==C::created){
            if(cmd.op!=O::create||owner_||generation_!=0U)return false;
            expected_owner=true;
        }else if(result==S::controller_result&&raw.controller_status==C::committed){
            if(!owner_||(cmd.op!=O::put&&cmd.op!=O::replace&&cmd.op!=O::erase)||
               generation_==(std::numeric_limits<std::uint64_t>::max)())return false;
            ++expected_gen;
        }
        if(raw.owner_known&&(raw.generation!=expected_gen||raw.owner_open!=expected_owner))return false;
        if(raw.cursor_known&&raw.cursor!=cursor_&&
           (!detail::newer(cursor_,raw.cursor)||!raw.sample_called||!raw.tick_called||!raw.controller_called))return false;
        if(raw.all_retired&&(held||raw.owner_open||(result!=S::closed&&result!=S::sampler_failed)))return false;
        if(result==S::closed&&!raw.all_retired)return false;
        if(raw.preview_size!=0U&&!(result==S::controller_result&&raw.controller_status==C::restored))return false;
        if(!detail::blank_rows(raw)&&!(result==S::controller_result&&raw.controller_status==C::observed))return false;
        if(raw.owner_known){generation_=raw.generation;owner_=raw.owner_open;}
        else owner_known_=false;
        if(raw.cursor_known)cursor_=raw.cursor;
        else cursor_known_=false;
        if(result==S::sampler_failed&&!raw.all_retired)degraded_=true;
        if(raw.all_retired){retired_=true;degraded_=false;}
        return true;
    }
#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
    Command recovery_command_{};
    recovery_digest::Digest recovery_expected_{};
    bool recovery_active_{};
#endif
    Sampler& sampler_;
    ConfigPlan plan_{};
    w::detail::WorkerCore<Sampler> worker_;
    std::atomic_flag entered_{};
    std::array<w::Reply,max_worker_calls> ledger_{};
    std::size_t ledger_used_{};
    std::array<Byte,ws::max_each> scratch_{};
    std::size_t scratch_used_{};
    p::Cursor cursor_{};
    std::uint64_t generation_{};
    bool owner_{},owner_known_{true},cursor_known_{true},retired_{},held_{},degraded_{};
};
} // namespace flitz::research::private_v1_owned_buffer
