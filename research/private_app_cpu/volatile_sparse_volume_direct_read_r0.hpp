// Original separate opt-in occupied single-page direct-read experiment; maintained sparse owner source unchanged.
// Not an OS volume, driver, mount, persistence, no-paging or reservation contract.
#pragma once
#include "common_block_store/pressure_store_v1.hpp"
#include "common_block_store/win32_pressure_session_v1.hpp"
#include "owned_clean_phrase/owned_v2_sha256.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <span>
#include <utility>

namespace flitz::research::private_v1_sparse_volume_direct {
namespace p=flitz::research::private_v1_pressure;
namespace s=p::store;
namespace c=p::codec;
namespace n=flitz::research::private_v1_win32_pressure;
namespace d=flitz::research::app_owned_v2::digest;
using Byte=c::Byte;
using View=c::View;
using Mutable=c::Mutable;
inline constexpr std::size_t page=65536U,sector=512U,slots=256U,max_pages=8U,max_bytes=page*max_pages;
inline constexpr std::uint64_t capacity=static_cast<std::uint64_t>(page)*slots;
inline constexpr std::size_t retained=s::fixed_named+slots*(c::fixed+page);
inline constexpr std::size_t shell=2U*1024U*1024U;
inline constexpr p::Policy policy{1075838976ULL,p::maximum_charge,100U};
inline constexpr std::uint64_t bracket=10U,serial_max=(std::numeric_limits<std::uint64_t>::max)();
static_assert(page==c::maximum&&slots==s::maximum_slots&&max_pages==s::maximum_edits&&
              max_pages==s::maximum_batch_ranges&&max_bytes==s::maximum_batch_output&&
              retained==s::maximum_retained&&capacity==16777216ULL);
enum class Op : std::uint8_t { open, status, read, write, close };
enum class Status : std::uint8_t {
    opened, observed, restored, committed, zero_noop, closed, alias, busy, state, stale,
    geometry, confirmation, cancelled, pressure, physical, commit, sample_stale,
    child_allocation, child_codec_failed, sampler_failed, sequence_exhausted, held
};
enum class Phase : std::uint8_t { cold, ready_empty, open, failed_known, retired, held };
struct Command {
    Op op{};
    std::uint64_t generation{},offset{};
    std::size_t size{};
    bool confirm{};
};
struct Geometry {
    bool present{};
    std::size_t first{},last{},pages{};
    bool operator==(const Geometry&) const noexcept=default;
};
struct Calls {
    std::size_t start{},sample{},tick{},create{},batch{},apply{},erase{},close{},retire{},
                parent_consumed{},child_consumed{},direct{};
    bool operator==(const Calls&) const noexcept=default;
};
struct EditFact {
    std::size_t index{};
    s::Change change{s::Change::put};
    std::uint64_t revision{};
    c::Digest digest{};
    bool operator==(const EditFact&) const noexcept=default;
};
struct Snapshot {
    Phase phase{Phase::cold};
    bool owner_known{true},cursor_known{true},store_open{};
    std::uint64_t generation{},raw_sequence{},raw_time{};
    p::Cursor parent{},child{};
    std::size_t occupied{},logical{},named{};
    std::array<s::SlotInfo,slots> pages{};
    bool operator==(const Snapshot&) const noexcept=default;
};
struct Reply {
    Status status{Status::state};
    Snapshot snapshot{};
    Calls calls{};
    Geometry geometry{};
    std::size_t prep_count{},range_count{},edit_count{},parent_only{},written{};
    bool published{};
    std::array<std::size_t,max_pages> prep{};
    std::array<s::ReadRange,max_pages> ranges{};
    std::array<EditFact,max_pages> edits{};
    bool operator==(const Reply&) const noexcept=default;
};
namespace detail {
template<class T> View bytes(const T& t) noexcept {return std::as_bytes(std::span<const T>{&t,1U});}
inline bool overlaps(View a,View b) noexcept {
    if(a.empty()||b.empty())return false;
    const std::less<const Byte*> less{};
    return less(a.data(),b.data()+b.size())&&less(b.data(),a.data()+a.size());
}
inline bool stopped(const std::atomic_bool& stop) noexcept {return stop.load(std::memory_order_seq_cst);}
struct Lock {
    std::atomic_flag& flag;bool held;
    explicit Lock(std::atomic_flag& f) noexcept:flag(f),held(!flag.test_and_set(std::memory_order_acquire)){}
    ~Lock() noexcept{if(held)flag.clear(std::memory_order_release);}
    Lock(const Lock&)=delete;Lock& operator=(const Lock&)=delete;
};
inline bool sequence_available(std::uint64_t last) noexcept {return last!=serial_max;}
inline bool sequence_next(std::uint64_t last,std::uint64_t next) noexcept {
    return sequence_available(last)&&next!=0U&&next==last+1U;
}
inline Geometry geometry(std::uint64_t offset,std::size_t size) noexcept {
    if(size==0U||size>max_bytes||size%sector!=0U||offset%sector!=0U||
       offset>=capacity||size>capacity-offset)return {};
    const auto first=static_cast<std::size_t>(offset/page);
    const auto last=static_cast<std::size_t>((offset+size-1U)/page);
    return {true,first,last,last-first+1U};
}
inline std::size_t part_offset(std::uint64_t off,std::size_t index) noexcept {
    const auto base=static_cast<std::uint64_t>(index)*page;
    return off>base?static_cast<std::size_t>(off-base):0U;
}
inline std::size_t part_size(std::uint64_t off,std::size_t count,std::size_t index) noexcept {
    const auto begin=static_cast<std::uint64_t>(index)*page+part_offset(off,index);
    const auto end=(std::min)(off+count,(static_cast<std::uint64_t>(index)+1U)*page);
    return static_cast<std::size_t>(end-begin);
}
inline std::size_t caller_offset(std::uint64_t off,std::size_t index) noexcept {
    return static_cast<std::size_t>(static_cast<std::uint64_t>(index)*page+part_offset(off,index)-off);
}
inline bool slot_valid(const s::SlotInfo& row,std::size_t index,std::uint64_t generation) noexcept {
    if(row.status==s::Status::empty)return row==s::SlotInfo{s::Status::empty};
    if(row.status!=s::Status::observed||row.index!=index||row.revision==0U||row.revision>generation||
       row.meta.logical!=page||row.meta.body==0U||row.meta.body>page||
       row.wire_bytes!=c::fixed+row.meta.body)return false;
    switch(row.meta.codec){
    case c::Codec::raw:return row.meta.body==page;
    case c::Codec::js:case c::Codec::jl:case c::Codec::jt:
    case c::Codec::jr_literal:case c::Codec::jr_tail:return row.meta.body<page;
    }
    return false;
}
inline bool known_level(p::Level v) noexcept {
    return v==p::Level::clear||v==p::Level::pressure||v==p::Level::unavailable;
}
inline bool blank_sample(const n::Observation& v) noexcept {
    return v.sample.level==p::Level::unavailable&&v.sample.sequence==0U&&v.sample.measured_ms==0U&&
        v.sample.physical_available==0U&&v.sample.commit_available==0U&&v.now_ms==0U;
}
inline bool known_sample_failure(n::Status v) noexcept {
    switch(v){
    case n::Status::cancelled:case n::Status::clock:case n::Status::age:
    case n::Status::query_failure:case n::Status::query_shape:
    case n::Status::memory_failure:case n::Status::memory_shape:
    case n::Status::exhausted:return true;
    default:return false;
    }
}
inline Status pressure_status(p::Status v) noexcept {
    switch(v){
    case p::Status::pressure:return Status::pressure;
    case p::Status::physical:return Status::physical;
    case p::Status::commit:return Status::commit;
    case p::Status::sample_stale:return Status::sample_stale;
    case p::Status::cancelled:return Status::cancelled;
    default:return Status::held;
    }
}
inline Status known_child(s::Status v) noexcept {
    switch(v){
    case s::Status::allocation:return Status::child_allocation;
    case s::Status::codec_failed:return Status::child_codec_failed;
    case s::Status::cancelled:return Status::cancelled;
    default:return Status::held;
    }
}
// Pure relation on independently computed direct pressure plan/admission and
// an exact wrapper receipt. A valid consumed sequence is credited even when
// subsequent status or metadata is contradictory; the enclosing owner then
// becomes sticky held. No caller buffer is published by this helper.
struct DirectJoin {
    Status status{Status::held};
    bool consumed{},repeat{};
};
inline bool direct_eligible(Op op,Geometry g,std::size_t ranges) noexcept {
    return op==Op::read&&g.present&&g.pages==1U&&g.first==g.last&&ranges==1U;
}
inline DirectJoin join_direct(const p::Receipt& r,const p::Plan& plan,
                              const p::Decision& decision) noexcept {
    if(plan.status!=p::Status::planned||plan.retiring||
       decision.status!=p::Status::admitted||!decision.consumed||
       decision.cursor.sequence==0U)return {};
    if(r.status==p::Status::cancelled&&r.child==s::Status::record&&
       r.stage==0U&&r.charge==0U&&r.sequence==0U&&!r.consumed&&
       !r.child_invoked&&!r.retiring)return {Status::cancelled,false,true};
    if(r.stage!=plan.stage||r.charge!=plan.charge||r.retiring)return {};
    if(!r.consumed){
        if(r.status==p::Status::cancelled&&r.child==s::Status::record&&
           r.sequence==0U&&!r.child_invoked)return {Status::cancelled,false,true};
        return {};
    }
    if(r.sequence!=decision.cursor.sequence)return {};
    if(r.status==p::Status::cancelled&&r.child==s::Status::record&&!r.child_invoked)
        return {Status::cancelled,true,true};
    if(r.status!=p::Status::child_result||!r.child_invoked)return {Status::held,true,false};
    if(r.child==s::Status::restored)return {Status::observed,true,true};
    const auto status=known_child(r.child);
    return {status,true,status!=Status::held};
}
} // namespace detail

// Only a synchronized, externally retained graph may construct this one-shot
// owner. Unknown forbids every subsequent native or child call and disposal;
// cached_snapshot is a read of last-known typed metadata only, not current
// child/OS evidence. The owner destructor performs no explicit CLOSE.
template<class Sampler> class VolatileSparseVolumeDirectReadR0 final {
  public:
    explicit VolatileSparseVolumeDirectReadR0(Sampler& sampler) noexcept:sampler_(sampler){
        rows_.fill(s::SlotInfo{s::Status::empty});
    }
    VolatileSparseVolumeDirectReadR0(const VolatileSparseVolumeDirectReadR0&)=delete;
    VolatileSparseVolumeDirectReadR0& operator=(const VolatileSparseVolumeDirectReadR0&)=delete;
    VolatileSparseVolumeDirectReadR0(VolatileSparseVolumeDirectReadR0&&)=delete;
    VolatileSparseVolumeDirectReadR0& operator=(VolatileSparseVolumeDirectReadR0&&)=delete;
    ~VolatileSparseVolumeDirectReadR0() noexcept=default;
    [[nodiscard]] Snapshot cached_snapshot() const noexcept {
        return {phase_,phase_!=Phase::held,phase_!=Phase::held,store_open_,generation_,raw_sequence_,raw_time_,
                parent_,child_,occupied_,logical_,named_,rows_};
    }
#if defined(FLITZ_PRIVATE_V1_VOLUME_TEST_PROBE)
    static_assert(FLITZ_PRIVATE_V1_VOLUME_TEST_PROBE==1);
    // Exact private final publication hook only, no production definition.
    [[nodiscard]] bool arm_final_read_stop_for_test(std::atomic_bool& stop) noexcept {
        if(detail::overlaps(detail::bytes(*this),detail::bytes(stop))||
           detail::overlaps(detail::bytes(sampler_),detail::bytes(stop)))return false;
        detail::Lock lock(entered_);
        if(!lock.held||phase_!=Phase::open||final_read_stop_!=nullptr)return false;
        final_read_stop_=&stop;return true;
    }
#endif
    [[nodiscard]] Status dispatch(const Command& command,View input,Mutable output,
                                  Reply& out,const std::atomic_bool& stop) noexcept {
        static_assert(sizeof(VolatileSparseVolumeDirectReadR0)+sizeof(Sampler)+2U*sizeof(Reply)+max_bytes+65536U<=shell);
        using namespace detail;
        const std::array<View,7U> objects{bytes(*this),bytes(sampler_),bytes(command),bytes(out),
                                        bytes(stop),input,View(output)};
        for(std::size_t i=0U;i<objects.size();++i)
            for(std::size_t j=0U;j<i;++j)
                if(overlaps(objects[i],objects[j]))return Status::alias;
        Lock lock(entered_);
        if(!lock.held)return Status::busy;
        out=Reply{};
        const auto finish=[&](Status status) noexcept {
            out.status=status;out.snapshot=cached_snapshot();return status;
        };
        if(phase_==Phase::held)return finish(Status::held);
        if(phase_==Phase::retired)return finish(Status::state);
        if(command.op==Op::open){
            if(phase_!=Phase::cold||command.generation!=0U||command.offset!=0U||command.size!=0U||
               !input.empty()||!output.empty())return finish(Status::state);
            if(!command.confirm)return finish(Status::confirmation);
            if(stopped(stop))return finish(Status::cancelled);
            return finish(open(out,stop));
        }
        if(command.op==Op::close){
            if(phase_==Phase::cold||command.offset!=0U||command.size!=0U||!input.empty()||!output.empty())
                return finish(Status::state);
            if(command.generation!=generation_)return finish(Status::stale);
            if(!command.confirm)return finish(Status::confirmation);
            if(stopped(stop))return finish(Status::cancelled);
            return finish(close(out,stop));
        }
        if(phase_!=Phase::open||!store_open_)return finish(Status::state);
        if(command.generation!=generation_)return finish(Status::stale);
        if(command.op==Op::status){
            if(command.offset!=0U||command.size!=0U||!input.empty()||!output.empty())return finish(Status::state);
            if(stopped(stop))return finish(Status::cancelled);
            return finish(check_info()?Status::observed:hold());
        }
        if(command.op!=Op::read&&command.op!=Op::write)return finish(Status::state);
        if((command.op==Op::read&&(!input.empty()||output.size()!=command.size))||
           (command.op==Op::write&&(!output.empty()||input.size()!=command.size)))return finish(Status::geometry);
        out.geometry=detail::geometry(command.offset,command.size);
        if(!out.geometry.present||out.geometry.pages>max_pages)return finish(Status::geometry);
        if(command.op==Op::write&&generation_==serial_max)return finish(Status::state);
        if(stopped(stop))return finish(Status::cancelled);
        if(!sequence_available(raw_sequence_))return finish(fail_sampler(Status::sequence_exhausted));
        if(!repeat(out.geometry))return finish(hold());
        return finish(command.op==Op::read?read(command,output,out,stop):write(command,input,out,stop));
    }
  private:
    struct Advisory {p::Sample sample{};std::uint64_t now{};};
    Sampler& sampler_;
    std::unique_ptr<p::PressureStoreV1> owner_{};
    std::atomic_flag entered_{};
    Phase phase_{Phase::cold};
    bool store_open_{};
    std::uint64_t generation_{},raw_sequence_{},raw_time_{};
    p::Cursor parent_{},child_{};
    std::size_t occupied_{},logical_{},named_{};
    std::array<s::SlotInfo,slots> rows_{};
    std::array<Byte,max_bytes> stage_{},packed_{};
    // Retained exact returned values. No clearing or successor on unknown.
    n::Lifecycle last_lifecycle_{};
    n::Observation last_sample_{};
    n::Tick last_tick_{};
    p::Receipt last_receipt_{};
    p::Observation last_info_{};
    p::SlotObservation last_slot_{};
    p::Mutation last_mutation_{};
    p::BatchRead last_batch_{};
    std::array<s::SlotInfo,max_pages> pending_rows_{};
#if defined(FLITZ_PRIVATE_V1_VOLUME_TEST_PROBE)
    std::atomic_bool* final_read_stop_{};
#endif
    [[nodiscard]] Status hold() noexcept {phase_=Phase::held;return Status::held;}
    [[nodiscard]] Status fail_sampler(Status status) noexcept {phase_=Phase::failed_known;return status;}
    [[nodiscard]] s::Info expected_info() const noexcept {
        return {s::Status::observed,store_open_,!store_open_,generation_,slots,occupied_,logical_,named_,retained};
    }
    [[nodiscard]] bool check_info() noexcept {
        if(!owner_)return false;
        last_info_=owner_->observe();
        return last_info_.status==p::Status::child_result&&last_info_.info==expected_info()&&last_info_.cursor==child_;
    }
    [[nodiscard]] bool repeat(Geometry g) noexcept {
        if(!check_info())return false;
        for(std::size_t i=g.first;i<=g.last;++i){
            last_slot_=owner_->slot_info(generation_,i);
            if(last_slot_.status!=p::Status::child_result||last_slot_.slot!=rows_[i]||
               !detail::slot_valid(rows_[i],i,generation_))return false;
        }
        return true;
    }
    // A gate returning observed means only this exact local advisory admitted,
    // never that an OS resource has been reserved.
    [[nodiscard]] Status gate(std::size_t charge,Advisory& a,Reply& out,
                              const std::atomic_bool& stop) noexcept {
        using namespace detail;
        if(stopped(stop))return Status::cancelled;
        if(!sequence_available(raw_sequence_))return fail_sampler(Status::sequence_exhausted);
        ++out.calls.sample;last_sample_=sampler_.sample(stop);
        if(last_sample_.uncertain!=n::Uncertain::none)return hold();
        if(last_sample_.status!=n::Status::observed){
            if(!blank_sample(last_sample_)||!known_sample_failure(last_sample_.status))return hold();
            return fail_sampler(Status::sampler_failed);
        }
        const auto sample=last_sample_.sample;
        if(!known_level(sample.level)||!sequence_next(raw_sequence_,sample.sequence)||
           sample.measured_ms<raw_time_||last_sample_.now_ms<sample.measured_ms||
           last_sample_.now_ms-sample.measured_ms>bracket)return hold();
        raw_sequence_=sample.sequence;raw_time_=last_sample_.now_ms;
        if(stopped(stop))return Status::cancelled;
        ++out.calls.tick;last_tick_=sampler_.read_tick(stop);
        if(last_tick_.uncertain!=n::Uncertain::none)return hold();
        if(last_tick_.status!=n::Status::tick){
            if(last_tick_.now_ms!=0U||(last_tick_.status!=n::Status::clock&&last_tick_.status!=n::Status::cancelled))
                return hold();
            return fail_sampler(Status::sampler_failed);
        }
        if(last_tick_.now_ms<raw_time_)return hold();
        raw_time_=last_tick_.now_ms;
        if(stopped(stop))return Status::cancelled;
        a={sample,last_tick_.now_ms};
        const auto decision=p::evaluate(policy,parent_,a.sample,a.now,charge);
        if(decision.consumed){parent_=decision.cursor;++out.calls.parent_consumed;}
        if(decision.status!=p::Status::admitted){
            const auto v=pressure_status(decision.status);
            return v==Status::held?hold():v;
        }
        if(!decision.consumed)return hold();
        return stopped(stop)?Status::cancelled:Status::observed;
    }
    // Join the actual pressure receipt to its independently computed child
    // decision. Exact known before-admission cancellation may be unconsumed.
    [[nodiscard]] bool join(const p::Receipt& r,p::Plan plan,const Advisory& a,Reply& out,
                            bool batch_early_cancel=false) noexcept {
        if(plan.status!=p::Status::planned)return false;
        if(batch_early_cancel&&r.status==p::Status::cancelled&&!r.child_invoked&&!r.consumed&&
           r.sequence==0U&&!r.retiring&&r.stage==0U&&r.charge==0U&&
           (r.child==s::Status::record||r.child==s::Status::cancelled))return true;
        if(r.stage!=plan.stage||r.charge!=plan.charge||r.retiring!=plan.retiring)return false;
        if(plan.retiring)return !r.consumed&&r.sequence==0U&&
            (r.child_invoked||r.child==s::Status::record);
        const auto decision=p::evaluate(policy,child_,a.sample,a.now,plan.charge);
        if(decision.status!=p::Status::admitted||!decision.consumed)return false;
        if(!r.consumed)return r.status==p::Status::cancelled&&!r.child_invoked&&r.child==s::Status::record&&r.sequence==0U;
        if(r.sequence!=decision.cursor.sequence)return false;
        child_=decision.cursor;++out.calls.child_consumed;
        return true;
    }
    [[nodiscard]] Status open(Reply& out,const std::atomic_bool& stop) noexcept {
        ++out.calls.start;last_lifecycle_=sampler_.start(bracket,stop);
        if(last_lifecycle_.uncertain!=n::Uncertain::none)return hold();
        if(last_lifecycle_.status==n::Status::start_failed||last_lifecycle_.status==n::Status::start_cancelled){
            phase_=Phase::retired;return Status::sampler_failed;
        }
        if(last_lifecycle_.status!=n::Status::ready)return hold();
        phase_=Phase::ready_empty;
        Advisory a{};const auto g=gate(p::maximum_charge,a,out,stop);
        if(g!=Status::observed)return g;
        const auto plan=p::plan_create(slots,retained);
        ++out.calls.create;auto created=p::PressureStoreV1::create(slots,retained,policy,a.sample,a.now,stop);
        last_receipt_=created.receipt;owner_=std::move(created.owner);
        if(!join(last_receipt_,plan,a,out))return hold();
        if(last_receipt_.status==p::Status::cancelled&&!owner_&&
           (!last_receipt_.child_invoked||last_receipt_.child==s::Status::created))return Status::cancelled;
        if(last_receipt_.status==p::Status::allocation&&!owner_&&last_receipt_.child_invoked&&
           last_receipt_.child==s::Status::created)return Status::child_allocation;
        if(last_receipt_.status!=p::Status::child_result||!last_receipt_.child_invoked)return hold();
        if(last_receipt_.child==s::Status::allocation&&!owner_)return Status::child_allocation;
        if(last_receipt_.child!=s::Status::created||!owner_)return hold();
        store_open_=true;named_=s::fixed_named;
        if(!check_info())return hold();
        phase_=Phase::open;return Status::opened;
    }
    [[nodiscard]] Status parent_only(std::size_t bytes,Reply& out,const std::atomic_bool& stop) noexcept {
        if(named_>p::maximum_charge-p::wrapper_named||
           bytes>p::maximum_charge-p::wrapper_named-named_)return hold();
        ++out.parent_only;Advisory a{};return gate(named_+p::wrapper_named+bytes,a,out,stop);
    }
    [[nodiscard]] Status batch(Mutable dest,Reply& out,const std::atomic_bool& stop) noexcept {
        if(out.range_count==0U||out.range_count>max_pages||dest.empty())return hold();
        std::array<s::ReadShape,max_pages> shapes{};
        s::BatchReadPlan expected{};
        expected.status=s::Status::observed;expected.owner=expected_info();expected.count=out.range_count;
        for(std::size_t i=0U;i<out.range_count;++i){
            const auto r=out.ranges[i];
            shapes[i]={r.index,page,r.offset,r.size};expected.request[i]=r;expected.metadata[i]=rows_[r.index];
        }
        const auto g=p::plan_batch_read_declared(named_,slots,std::span<const s::ReadShape>(shapes).first(out.range_count),
                                                dest.size(),s::maximum_stage);
        if(g.state!=p::BatchGeometryState::planned||g.count!=out.range_count||g.output!=dest.size()||
           g.logical!=out.range_count*page||g.maximum_logical!=page)return hold();
        expected.output=g.output;expected.logical=g.logical;expected.maximum_logical=g.maximum_logical;
        expected.required_stage=g.stage;
        Advisory a{};const auto status=gate(g.charge,a,out,stop);
        if(status!=Status::observed)return status;
        ++out.calls.batch;
        last_batch_=owner_->read_batch_into(generation_,std::span<const s::ReadRange>(out.ranges).first(out.range_count),
                                           dest,g.stage,a.sample,a.now,stop);
        last_receipt_=last_batch_.receipt;
        const p::Plan plan{p::Status::planned,g.stage,g.charge,g.caller,false};
        if(!join(last_receipt_,plan,a,out,true))return hold();
        if(last_receipt_.status==p::Status::cancelled&&!last_receipt_.child_invoked&&last_batch_.result==s::BatchRead{}){
            return repeat(out.geometry)?Status::cancelled:hold();
        }
        if(last_receipt_.status!=p::Status::child_result||!last_receipt_.child_invoked||
           last_batch_.result.status!=last_receipt_.child)return hold();
        if(last_receipt_.child!=s::Status::restored){
            const auto child_status=detail::known_child(last_receipt_.child);
            if(child_status==Status::held||last_batch_.result!=s::BatchRead{last_receipt_.child})return hold();
            return repeat(out.geometry)?child_status:hold();
        }
        if(last_batch_.result.plan!=expected||last_batch_.result.verified!=out.range_count||
           last_batch_.result.written!=dest.size()||!repeat(out.geometry))return hold();
        return Status::observed;
    }
    // Keep the original one-range batch geometry and pressure gate in the
    // parent. Only the lower existing verified Store slice path is selected;
    // a known refusal or contradictory receipt never falls back to batch.
    [[nodiscard]] Status direct_read(Mutable dest,Reply& out,const std::atomic_bool& stop) noexcept {
        if(!detail::direct_eligible(Op::read,out.geometry,out.range_count)||dest.empty())return hold();
        const auto r=out.ranges[0];
        if(r.index!=out.geometry.first||r.index>=slots||dest.size()!=r.size||
           rows_[r.index].status!=s::Status::observed||rows_[r.index].meta.logical!=page||
           !detail::slot_valid(rows_[r.index],r.index,generation_))return hold();
        const std::array<s::ReadShape,1U> shapes{{{r.index,page,r.offset,r.size}}};
        const auto g=p::plan_batch_read_declared(named_,slots,shapes,dest.size(),s::maximum_stage);
        if(g.state!=p::BatchGeometryState::planned||g.count!=1U||g.output!=dest.size()||
           g.logical!=page||g.maximum_logical!=page)return hold();
        const auto plan=p::plan_read(named_,page,r.offset,dest.size());
        if(plan.status!=p::Status::planned||plan.retiring||plan.caller!=dest.size()||
           plan.stage>g.stage||plan.charge>g.charge)return hold();
        Advisory a{};const auto status=gate(g.charge,a,out,stop);
        if(status!=Status::observed)return status;
        ++out.calls.direct;
        last_receipt_=owner_->read_into(generation_,r.index,r.offset,dest,plan.stage,a.sample,a.now,stop);
        const auto decision=p::evaluate(policy,child_,a.sample,a.now,plan.charge);
        const auto joined=detail::join_direct(last_receipt_,plan,decision);
        if(joined.consumed){child_=decision.cursor;++out.calls.child_consumed;}
        if(!joined.repeat)return hold();
        if(!repeat(out.geometry))return hold();
        return joined.status;
    }
    [[nodiscard]] Status read(const Command& command,Mutable output,Reply& out,
                              const std::atomic_bool& stop) noexcept {
        using namespace detail;
        std::size_t packed_size=0U;
        for(std::size_t i=out.geometry.first;i<=out.geometry.last;++i){
            if(rows_[i].status==s::Status::empty)continue;
            const auto begin=part_offset(command.offset,i),count=part_size(command.offset,command.size,i);
            out.ranges[out.range_count++]={i,begin,count};packed_size+=count;
        }
        auto dest=Mutable(stage_).first(command.size);
        if(out.range_count){
            auto scratch=Mutable(packed_).first(packed_size);
            const auto status=detail::direct_eligible(command.op,out.geometry,out.range_count)?
                direct_read(scratch,out,stop):batch(scratch,out,stop);
            if(status!=Status::observed)return status;
        }else{
            const auto status=parent_only(command.size,out,stop);
            if(status!=Status::observed)return status;
        }
        std::fill(dest.begin(),dest.end(),Byte{});
        std::size_t consumed=0U;
        for(std::size_t i=0U;i<out.range_count;++i){
            const auto r=out.ranges[i];const auto off=caller_offset(command.offset,r.index);
            const auto value=View(packed_).subspan(consumed,r.size);
            std::copy(value.begin(),value.end(),dest.subspan(off,r.size).begin());consumed+=r.size;
        }
        if(consumed!=packed_size)return hold();
#if defined(FLITZ_PRIVATE_V1_VOLUME_TEST_PROBE)
        if(final_read_stop_!=nullptr){
            if(final_read_stop_!=&stop)return hold();
            final_read_stop_->store(true,std::memory_order_seq_cst);final_read_stop_=nullptr;
        }
#endif
        if(stopped(stop))return Status::cancelled;
        std::copy(dest.begin(),dest.end(),output.begin());
        out.published=true;out.written=output.size();return Status::restored;
    }
    [[nodiscard]] Status write(const Command& command,View input,Reply& out,
                               const std::atomic_bool& stop) noexcept {
        using namespace detail;
        const auto full_size=out.geometry.pages*page;
        auto work=Mutable(stage_).first(full_size);
        for(std::size_t i=out.geometry.first;i<=out.geometry.last;++i){
            const auto count=part_size(command.offset,command.size,i);
            if(rows_[i].status!=s::Status::empty&&count!=page){
                out.prep[out.prep_count++]=i;out.ranges[out.range_count++]={i,0U,page};
            }
        }
        if(out.range_count){
            const auto status=batch(Mutable(packed_).first(out.range_count*page),out,stop);
            if(status!=Status::observed)return status;
        }
        std::fill(work.begin(),work.end(),Byte{});
        for(std::size_t i=0U;i<out.prep_count;++i){
            const auto raw=View(packed_).subspan(i*page,page);
            std::copy(raw.begin(),raw.end(),work.subspan((out.prep[i]-out.geometry.first)*page,page).begin());
        }
        std::array<s::Edit,max_pages> edits{};
        std::array<p::ShapeEdit,max_pages> shape{};
        std::array<std::size_t,max_pages> erased{};
        std::size_t put_count=0U;
        for(std::size_t i=out.geometry.first;i<=out.geometry.last;++i){
            auto block=work.subspan((i-out.geometry.first)*page,page);
            const auto begin=part_offset(command.offset,i),count=part_size(command.offset,command.size,i);
            const auto caller=input.subspan(caller_offset(command.offset,i),count);
            std::copy(caller.begin(),caller.end(),block.subspan(begin,count).begin());
            const bool zero=std::all_of(block.begin(),block.end(),[](Byte b) noexcept{return b==Byte{};});
            if(zero&&rows_[i].status==s::Status::empty)continue;
            const auto j=out.edit_count++;
            if(zero){
                edits[j]={i,s::Change::erase,{}};shape[j]={i,s::Change::erase,0U,0U,0U,0U};erased[j]=i;
                out.edits[j]={i,s::Change::erase,0U,{}};
            }else{
                const auto digest=d::sha256(block);if(!digest)return hold();
                edits[j]={i,s::Change::put,View(block)};shape[j]={i,s::Change::put,page,0U,0U,0U};
                out.edits[j]={i,s::Change::put,generation_+1U,*digest};++put_count;
            }
        }
        if(out.edit_count==0U){
            const auto status=parent_only(command.size,out,stop);
            return status==Status::observed?(stopped(stop)?Status::cancelled:Status::zero_noop):status;
        }
        Advisory a{};p::Plan plan{};
        if(put_count==0U){
            const auto status=parent_only(command.size,out,stop);
            if(status!=Status::observed)return status;
            const auto indices=std::span<const std::size_t>(erased).first(out.edit_count);
            plan=p::plan_erase(named_,slots,indices);
            if(plan.status!=p::Status::planned)return hold();
            ++out.calls.erase;last_mutation_=owner_->erase(generation_,indices,plan.stage,stop);
        }else{
            plan=p::plan_mutate(named_,slots,std::span<const p::ShapeEdit>(shape).first(out.edit_count),false);
            if(plan.status!=p::Status::planned)return hold();
            const auto status=gate(plan.charge,a,out,stop);
            if(status!=Status::observed)return status;
            ++out.calls.apply;last_mutation_=owner_->apply(generation_,
                std::span<const s::Edit>(edits).first(out.edit_count),plan.stage,a.sample,a.now,stop);
        }
        last_receipt_=last_mutation_.receipt;
        if(!join(last_receipt_,plan,a,out))return hold();
        if(last_receipt_.status==p::Status::cancelled&&!last_receipt_.child_invoked&&last_mutation_.result==s::Mutation{})
            return repeat(out.geometry)?Status::cancelled:hold();
        if(last_receipt_.status!=p::Status::child_result||!last_receipt_.child_invoked||
           last_mutation_.result.status!=last_receipt_.child)return hold();
        if(last_receipt_.child!=s::Status::committed){
            const auto status=known_child(last_receipt_.child);
            if(status==Status::held||last_mutation_.result!=s::Mutation{last_receipt_.child})return hold();
            return repeat(out.geometry)?status:hold();
        }
        // Store may already have committed. No false rollback or late stop
        // decision: success credit only after complete returned metadata join.
        const auto result=last_mutation_.result;
        const auto generation=generation_+1U;
        if(result.generation!=generation||result.changed!=out.edit_count||result.formed!=put_count||
           result.cold!=put_count||result.required_stage!=plan.stage)return hold();
        pending_rows_.fill(s::SlotInfo{});
        auto occ=occupied_,logical=logical_,named=named_;
        for(std::size_t j=0U;j<out.edit_count;++j){
            const auto fact=out.edits[j];const auto old=rows_[fact.index];
            last_slot_=owner_->slot_info(generation,fact.index);pending_rows_[j]=last_slot_.slot;
            const auto row=last_slot_.slot;
            if(last_slot_.status!=p::Status::child_result||!slot_valid(row,fact.index,generation))return hold();
            if(fact.change==s::Change::erase){
                if(row!=s::SlotInfo{s::Status::empty})return hold();
            }else if(row.status!=s::Status::observed||row.revision!=generation||row.meta.digest!=fact.digest)return hold();
            if(old.status!=s::Status::empty){--occ;logical-=page;named-=old.wire_bytes;}
            if(row.status!=s::Status::empty){++occ;logical+=page;named+=row.wire_bytes;}
        }
        if(occ>slots||logical!=occ*page||named>retained||result.occupied!=occ||
           result.logical!=logical||result.named_retained!=named)return hold();
        last_info_=owner_->observe();
        const s::Info expected{s::Status::observed,true,false,generation,slots,occ,logical,named,retained};
        if(last_info_.status!=p::Status::child_result||last_info_.info!=expected||last_info_.cursor!=child_)return hold();
        for(std::size_t j=0U;j<out.edit_count;++j)rows_[out.edits[j].index]=pending_rows_[j];
        generation_=generation;occupied_=occ;logical_=logical;named_=named;
        return Status::committed;
    }
    [[nodiscard]] Status close(Reply& out,const std::atomic_bool& stop) noexcept {
        if(store_open_){
            if(!check_info())return hold();
            const auto plan=p::plan_close();
            ++out.calls.close;last_receipt_=owner_->close(generation_,stop);
            if(!join(last_receipt_,plan,Advisory{},out))return hold();
            if(last_receipt_.status==p::Status::cancelled&&!last_receipt_.child_invoked)
                return check_info()?Status::cancelled:hold();
            if(last_receipt_.status!=p::Status::child_result||!last_receipt_.child_invoked||
               last_receipt_.child!=s::Status::closed)return hold();
            last_info_=owner_->observe();
            const s::Info expected{s::Status::observed,false,true,generation_,slots,0U,0U,s::fixed_named,retained};
            if(last_info_.status!=p::Status::child_result||last_info_.info!=expected||last_info_.cursor!=child_)return hold();
            store_open_=false;occupied_=0U;logical_=0U;named_=s::fixed_named;
            rows_.fill(s::SlotInfo{s::Status::empty});
        }else if(owner_)return hold();
        ++out.calls.retire;last_lifecycle_=sampler_.retire();
        if(last_lifecycle_.status!=n::Status::retired||last_lifecycle_.uncertain!=n::Uncertain::none)return hold();
        owner_.reset();phase_=Phase::retired;return Status::closed;
    }
};
template<class Sampler>
inline constexpr bool named_shell_fit=sizeof(VolatileSparseVolumeDirectReadR0<Sampler>)+sizeof(Sampler)+2U*sizeof(Reply)+
                                      max_bytes+65536U<=shell;
} // namespace flitz::research::private_v1_sparse_volume_direct
