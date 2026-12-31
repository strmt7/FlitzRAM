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
#if defined(FLITZ_RAM_SPARSE_COMMON_DETAIL_SECTION) || defined(FLITZ_RAM_SPARSE_COMMON_GATE_SECTION) || defined(FLITZ_RAM_SPARSE_COMMON_MUTATE_SECTION)
#error "Sparse common helper selectors are reserved for this local inclusion."
#endif
#define FLITZ_RAM_SPARSE_COMMON_DETAIL_SECTION 1
#include "volatile_sparse_volume_common_helpers_r0.hpp"
#undef FLITZ_RAM_SPARSE_COMMON_DETAIL_SECTION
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
#if defined(FLITZ_RAM_SPARSE_COMMON_DETAIL_SECTION) || defined(FLITZ_RAM_SPARSE_COMMON_GATE_SECTION) || defined(FLITZ_RAM_SPARSE_COMMON_MUTATE_SECTION)
#error "Sparse common helper selectors are reserved for this local inclusion."
#endif
#define FLITZ_RAM_SPARSE_COMMON_GATE_SECTION 1
#include "volatile_sparse_volume_common_helpers_r0.hpp"
#undef FLITZ_RAM_SPARSE_COMMON_GATE_SECTION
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
#if defined(FLITZ_RAM_SPARSE_COMMON_DETAIL_SECTION) || defined(FLITZ_RAM_SPARSE_COMMON_GATE_SECTION) || defined(FLITZ_RAM_SPARSE_COMMON_MUTATE_SECTION)
#error "Sparse common helper selectors are reserved for this local inclusion."
#endif
#define FLITZ_RAM_SPARSE_COMMON_MUTATE_SECTION 1
#include "volatile_sparse_volume_common_helpers_r0.hpp"
#undef FLITZ_RAM_SPARSE_COMMON_MUTATE_SECTION
};
template<class Sampler>
inline constexpr bool named_shell_fit=sizeof(VolatileSparseVolumeDirectReadR0<Sampler>)+sizeof(Sampler)+2U*sizeof(Reply)+
                                      max_bytes+65536U<=shell;
} // namespace flitz::research::private_v1_sparse_volume_direct
