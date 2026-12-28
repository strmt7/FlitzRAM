// Original bounded portable private-app sparse V1 snapshot delta only.
#include "snapshot_delta_v1.hpp"
#include "../owned_clean_phrase/owned_v2_sha256.hpp"
#if defined(FLITZ_PRIVATE_V1_DELTA_TEST_PROBE)
#include "snapshot_delta_v1_test_probe.hpp"
#endif
#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <new>
#include <utility>

namespace flitz::research::private_v1_delta {
namespace {
namespace sha=flitz::research::app_owned_v2::digest;
using Byte=codec::Byte;
using Owner=std::unique_ptr<Byte[]>;
constexpr std::array<Byte,8U> delta_magic{Byte{'F'},Byte{'Z'},Byte{'B'},Byte{'D'},Byte{'E'},Byte{'L'},Byte{'0'},Byte{'1'}};
constexpr std::array<Byte,8U> snap_magic{Byte{'F'},Byte{'Z'},Byte{'B'},Byte{'S'},Byte{'N'},Byte{'P'},Byte{'0'},Byte{'1'}};
enum class Kind : std::uint8_t {put=1U, revise=2U, erase=3U};
struct Slot {
    bool present{};
    View row{},wire{};
    std::uint64_t revision{};
};
struct Snapshot {
    Status status{Status::extent};
    Meta meta{};
    std::array<Slot,store::maximum_slots> slots{};
};
struct Change {
    std::size_t index{},offset{};
    Kind kind{Kind::erase};
    View row{},wire{};
};
struct Plan {
    Status status{Status::extent};
    std::size_t count{},payload{},extent{},stage{};
    std::array<Change,store::maximum_slots> changes{};
};
struct Op {
    bool present{};
    Kind kind{Kind::erase};
    View row{},wire{};
};
struct ResultRow {
    View row{},wire{};
    std::size_t offset{};
};
struct Ready {
    Status status{Status::extent};
    Meta meta{};
    std::size_t count{},stage{};
    std::array<ResultRow,store::maximum_slots> rows{};
};
static_assert(2U*sizeof(Snapshot)+2U*sizeof(Plan)+2U*sizeof(Ready)+
              sizeof(std::array<Op,store::maximum_slots>)+65536U+16384U<=fixed_named);
[[nodiscard]] bool stopped(const std::atomic_bool& stop) noexcept {
    return stop.load(std::memory_order_seq_cst);
}
template<class T>
[[nodiscard]] View object_bytes(const T& value) noexcept {
    return std::as_bytes(std::span<const T>{&value,1U});
}
[[nodiscard]] bool overlaps(View a,View b) noexcept {
    if(a.empty()||b.empty())return false;
    const std::less<const void*> less{};
    return less(a.data(),b.data()+b.size())&&less(b.data(),a.data()+a.size());
}
[[nodiscard]] bool alias(View a,View b,View out,const std::atomic_bool& stop) noexcept {
    const auto cancel=object_bytes(stop);
    return overlaps(a,b)||overlaps(a,out)||overlaps(b,out)||
           overlaps(a,cancel)||overlaps(b,cancel)||overlaps(out,cancel);
}
[[nodiscard]] bool equal(View a,View b) noexcept {
    if(a.size()!=b.size())return false;
    if(a.empty())return true;
    return std::equal(a.begin(),a.end(),b.begin());
}
[[nodiscard]] bool zero(View bytes) noexcept {
    return std::all_of(bytes.begin(),bytes.end(),[](Byte b){return b==Byte{};});
}
[[nodiscard]] std::uint64_t read(View b,std::size_t at,std::size_t width) noexcept {
    std::uint64_t v=0U;
    for(std::size_t i=width;i>0U;--i)v=(v<<8U)|std::to_integer<std::uint64_t>(b[at+i-1U]);
    return v;
}
void write(Mutable b,std::size_t at,std::size_t width,std::uint64_t v) noexcept {
    for(std::size_t i=0U;i<width;++i){b[at+i]=static_cast<Byte>(v&255U);v>>=8U;}
}
void copy(Mutable out,std::size_t at,View from) noexcept {
    if(!from.empty())std::memcpy(out.data()+at,from.data(),from.size());
}
[[nodiscard]] codec::Digest digest_at(View b,std::size_t at) noexcept {
    codec::Digest d{};
    std::copy_n(b.begin()+static_cast<std::ptrdiff_t>(at),d.size(),d.begin());
    return d;
}
[[nodiscard]] bool matches_digest(View b,const codec::Digest& expected) noexcept {
    const auto d=sha::sha256(b);
    return d.has_value()&&*d==expected;
}
[[nodiscard]] bool place_digest(Mutable out,std::size_t at,View b) noexcept {
    const auto d=sha::sha256(b);
    if(!d)return false;
    copy(out,at,*d);
    return true;
}
[[nodiscard]] bool equal_row(View a,View b,bool revision) noexcept {
    return equal(a.first(4U),b.first(4U))&&equal(a.subspan(8U,16U),b.subspan(8U,16U))&&
           (!revision||equal(a.subspan(24U,8U),b.subspan(24U,8U)))&&equal(a.subspan(32U),b.subspan(32U));
}
[[nodiscard]] Snapshot inspect_snapshot(View wire,Meta expected,bool base,
                                        const std::atomic_bool& stop) noexcept {
    if(stopped(stop))return {Status::cancelled};
    const auto observation=snapshot::inspect(wire);
    if(observation.status!=snapshot::Status::ok)return {base?Status::base:Status::result};
    if(observation.meta!=expected)return {base?Status::expected_base:Status::expected_result};
    Snapshot out{};
    out.meta=observation.meta;
    const auto payload_start=snapshot::header_bytes+out.meta.directory;
    for(std::size_t i=0U;i<out.meta.occupied;++i){
        if(stopped(stop))return {Status::cancelled};
        const auto row=wire.subspan(snapshot::header_bytes+i*snapshot::row_bytes,snapshot::row_bytes);
        const auto index=static_cast<std::size_t>(read(row,0U,2U));
        const auto off=static_cast<std::size_t>(read(row,4U,4U));
        const auto extent=static_cast<std::size_t>(read(row,8U,4U));
        out.slots[index]=Slot{true,row,wire.subspan(payload_start+off,extent),read(row,24U,8U)};
    }
    out.status=Status::ok;
    return out;
}
[[nodiscard]] Plan derive(const Snapshot& base,const Snapshot& result,std::size_t base_extent,
                          std::size_t result_extent,const std::atomic_bool& stop) noexcept {
    if(base.meta.slots!=result.meta.slots)return {Status::slots};
    if(result.meta.origin_generation<=base.meta.origin_generation)return {Status::epoch};
    Plan out{};
    for(std::size_t i=0U;i<base.meta.slots;++i){
        if(stopped(stop))return {Status::cancelled};
        const auto& a=base.slots[i];
        const auto& b=result.slots[i];
        if(!a.present&&!b.present)continue;
        if(!b.present){
            out.changes[out.count++]={i,out.payload,Kind::erase,{},{}};
            continue;
        }
        const bool same=a.present&&equal(a.wire,b.wire);
        if(same&&equal_row(a.row,b.row,true))continue;
        if(b.revision<=base.meta.origin_generation)return {Status::revision};
        if(same){
            if(!equal_row(a.row,b.row,false))return {Status::row_relation};
            out.changes[out.count++]={i,out.payload,Kind::revise,b.row,{}};
        }else{
            out.changes[out.count++]={i,out.payload,Kind::put,b.row,b.wire};
            out.payload+=b.wire.size();
        }
    }
    out.extent=header_bytes+out.count*row_bytes+out.payload;
    if(out.extent>maximum_delta)return {Status::geometry};
    if(out.extent>=result_extent)return {Status::no_offer};
    out.stage=fixed_named+base_extent+result_extent+out.extent;
    if(out.stage>maximum_encode_apply)return {Status::geometry};
    if(stopped(stop))return {Status::cancelled};
    out.status=Status::ok;
    return out;
}
void write_change(Mutable row,const Change& c) noexcept {
    std::fill(row.begin(),row.end(),Byte{});
    write(row,0U,2U,c.index);
    write(row,2U,1U,static_cast<std::uint8_t>(c.kind));
    write(row,4U,4U,c.offset);
    write(row,8U,4U,c.wire.size());
    if(c.kind!=Kind::erase)copy(row,12U,c.row);
}
[[nodiscard]] Status write_delta(Mutable out,View base,View result,const Plan& plan,
                                 const std::atomic_bool& stop) noexcept {
    if(out.size()!=plan.extent)return Status::extent;
    std::fill(out.begin(),out.begin()+static_cast<std::ptrdiff_t>(header_bytes),Byte{});
    copy(out,0U,delta_magic);
    write(out,8U,2U,1U);write(out,10U,2U,header_bytes);write(out,12U,2U,row_bytes);
    const auto dir=plan.count*row_bytes;
    write(out,16U,4U,plan.count);write(out,20U,4U,dir);
    write(out,24U,4U,plan.payload);write(out,28U,4U,plan.extent);
    copy(out,32U,base.first(snapshot::header_bytes));
    copy(out,160U,result.first(snapshot::header_bytes));
    for(std::size_t i=0U;i<plan.count;++i){
        if(stopped(stop))return Status::cancelled;
        const auto& change=plan.changes[i];
        write_change(out.subspan(header_bytes+i*row_bytes,row_bytes),change);
        copy(out,header_bytes+dir+change.offset,change.wire);
    }
    if(!place_digest(out,288U,View{out}.subspan(header_bytes,dir))||
       !place_digest(out,352U,View{out}.first(352U)))return Status::geometry;
    return Status::ok;
}
[[nodiscard]] Status canonical(View delta,View base,View result,const Plan& plan,
                               const std::atomic_bool& stop) noexcept {
    if(plan.status!=Status::ok||delta.size()!=plan.extent)return Status::canonical;
    std::array<Byte,header_bytes> expected{};
    auto h=Mutable{expected};
    copy(h,0U,delta_magic);write(h,8U,2U,1U);write(h,10U,2U,header_bytes);write(h,12U,2U,row_bytes);
    const auto dir=plan.count*row_bytes;
    write(h,16U,4U,plan.count);write(h,20U,4U,dir);write(h,24U,4U,plan.payload);write(h,28U,4U,plan.extent);
    copy(h,32U,base.first(snapshot::header_bytes));copy(h,160U,result.first(snapshot::header_bytes));
    if(!place_digest(h,288U,delta.subspan(header_bytes,dir))||!place_digest(h,352U,View{h}.first(352U))||
       !equal(h,delta.first(header_bytes)))return Status::canonical;
    std::array<Byte,row_bytes> row{};
    for(std::size_t i=0U;i<plan.count;++i){
        if(stopped(stop))return Status::cancelled;
        const auto& c=plan.changes[i];write_change(row,c);
        if(!equal(row,delta.subspan(header_bytes+i*row_bytes,row_bytes))||
           !equal(c.wire,delta.subspan(header_bytes+dir+c.offset,c.wire.size())))return Status::canonical;
    }
    return Status::ok;
}
[[nodiscard]] bool result_header(View h,Meta expected) noexcept {
    if(h.size()!=snapshot::header_bytes||!equal(h.first(8U),snap_magic)||
       read(h,8U,4U)!=1U||read(h,12U,4U)!=snapshot::header_bytes||read(h,36U,4U)!=0U)return false;
    Meta m{};
    m.slots=static_cast<std::uint32_t>(read(h,16U,4U));
    m.occupied=static_cast<std::uint32_t>(read(h,20U,4U));
    m.directory=static_cast<std::uint32_t>(read(h,24U,4U));
    m.payload=static_cast<std::uint32_t>(read(h,28U,4U));
    m.total=static_cast<std::uint32_t>(read(h,32U,4U));
    m.origin_generation=read(h,40U,8U);
    m.logical=read(h,48U,8U);m.named_retained=read(h,56U,8U);
    m.directory_digest=digest_at(h,64U);m.header_digest=digest_at(h,96U);
    return m==expected&&m.slots>=1U&&m.slots<=store::maximum_slots&&m.occupied<=m.slots&&
           m.directory==snapshot::row_bytes*m.occupied&&m.payload<=codec::maximum_wire*m.occupied&&
           m.total==snapshot::header_bytes+static_cast<std::size_t>(m.directory)+m.payload&&
           m.total<=snapshot::maximum_manifest&&m.named_retained==store::fixed_named+m.payload&&
           (m.occupied==0U||m.origin_generation!=0U)&&matches_digest(h.first(96U),m.header_digest);
}
[[nodiscard]] Ready preflight(View base_bytes,const Snapshot& base,View delta,Meta expected_result,
                              const std::atomic_bool& stop) noexcept {
    if(stopped(stop))return {Status::cancelled};
    if(delta.size()<header_bytes||delta.size()>maximum_delta)return {Status::extent};
    if(!equal(delta.first(8U),delta_magic))return {Status::magic};
    if(read(delta,8U,2U)!=1U||read(delta,10U,2U)!=header_bytes||read(delta,12U,2U)!=row_bytes)return {Status::version};
    if(read(delta,14U,2U)!=0U||!zero(delta.subspan(320U,32U)))return {Status::reserved};
    const auto count=static_cast<std::size_t>(read(delta,16U,4U));
    const auto dir=static_cast<std::size_t>(read(delta,20U,4U));
    const auto payload=static_cast<std::size_t>(read(delta,24U,4U));
    const auto extent=static_cast<std::size_t>(read(delta,28U,4U));
    if(count>store::maximum_slots||dir!=row_bytes*count||payload>codec::maximum_wire*count||
       extent!=delta.size()||header_bytes+dir+payload!=extent)return {Status::geometry};
    if(!matches_digest(delta.first(352U),digest_at(delta,352U)))return {Status::header_digest};
    if(!matches_digest(delta.subspan(header_bytes,dir),digest_at(delta,288U)))return {Status::directory_digest};
    if(!equal(delta.subspan(32U,snapshot::header_bytes),base_bytes.first(snapshot::header_bytes)))return {Status::expected_base};
    const auto rh=delta.subspan(160U,snapshot::header_bytes);
    // Compare the entire expected result header's semantic identity first. The
    // external Meta is consistency only, not a MAC or common-owner authority.
    if(read(rh,16U,4U)!=expected_result.slots||read(rh,20U,4U)!=expected_result.occupied||
       read(rh,24U,4U)!=expected_result.directory||read(rh,28U,4U)!=expected_result.payload||
       read(rh,32U,4U)!=expected_result.total||read(rh,40U,8U)!=expected_result.origin_generation||
       read(rh,48U,8U)!=expected_result.logical||read(rh,56U,8U)!=expected_result.named_retained||
       digest_at(rh,64U)!=expected_result.directory_digest||digest_at(rh,96U)!=expected_result.header_digest||
       !matches_digest(rh.first(96U),expected_result.header_digest))
        return {Status::expected_result};
    if(!result_header(rh,expected_result))return {Status::result_header};
    if(base.meta.slots!=expected_result.slots)return {Status::slots};
    if(expected_result.origin_generation<=base.meta.origin_generation)return {Status::epoch};
    if(delta.size()>=expected_result.total)return {Status::price};
    std::array<Op,store::maximum_slots> operations{};
    std::size_t previous=0U,offset=0U;
    for(std::size_t i=0U;i<count;++i){
        if(stopped(stop))return {Status::cancelled};
        const auto row=delta.subspan(header_bytes+i*row_bytes,row_bytes);
        const auto index=static_cast<std::size_t>(read(row,0U,2U));
        const auto k=read(row,2U,1U);
        const auto off=static_cast<std::size_t>(read(row,4U,4U));
        const auto wire=static_cast<std::size_t>(read(row,8U,4U));
        if(read(row,3U,1U)!=0U||read(row,140U,4U)!=0U)return {Status::row_reserved};
        if(index>=expected_result.slots||(i!=0U&&index<=previous))return {Status::row_order};
        previous=index;
        if(k<1U||k>3U)return {Status::row_kind};
        const auto kind=static_cast<Kind>(k);
        if(off!=offset)return {Status::row_offset};
        if(kind!=Kind::put&&wire!=0U)return {Status::row_extent};
        if(kind==Kind::put&&(wire<codec::fixed+1U||wire>codec::maximum_wire||
                            offset>payload||wire>payload-offset))return {Status::row_extent};
        const auto result_row=row.subspan(12U,snapshot::row_bytes);
        if(kind==Kind::erase){
            if(!zero(result_row))return {Status::erase_row};
        }else{
            if(read(result_row,0U,2U)!=index||read(result_row,2U,2U)!=0U)return {Status::result_row};
            const auto rev=read(result_row,24U,8U);
            if(rev<=base.meta.origin_generation||rev>expected_result.origin_generation)return {Status::revision};
            if(kind==Kind::put&&read(result_row,8U,4U)!=wire)return {Status::row_extent};
        }
        operations[index]={true,kind,result_row,delta.subspan(header_bytes+dir+offset,wire)};
        offset+=wire;
    }
    if(offset!=payload)return {Status::row_offset};
    Ready ready{};
    ready.meta=expected_result;
    ready.count=count;
    std::size_t occupied=0U,output_offset=0U;
    std::uint64_t logical=0U;
    for(std::size_t i=0U;i<expected_result.slots;++i){
        if(stopped(stop))return {Status::cancelled};
        const auto& a=base.slots[i];
        const auto& op=operations[i];
        View row{},wire{};
        if(!op.present){
            if(!a.present)continue;
            row=a.row;wire=a.wire;
        }else if(op.kind==Kind::erase){
            if(!a.present)return {Status::erase_missing};
            continue;
        }else if(op.kind==Kind::revise){
            if(!a.present)return {Status::revise_missing};
            if(!equal_row(a.row,op.row,false)||a.revision==read(op.row,24U,8U))return {Status::revise_relation};
            row=op.row;wire=a.wire;
        }else{
            if(a.present&&equal(a.wire,op.wire))return {Status::put_redundant};
            row=op.row;wire=op.wire;
        }
        if((op.present&&read(row,4U,4U)!=output_offset)||read(row,8U,4U)!=wire.size()||
           output_offset>expected_result.payload||wire.size()>expected_result.payload-output_offset||
           occupied>=expected_result.occupied)return {Status::result_geometry};
        ready.rows[occupied++]={row,wire,output_offset};
        output_offset+=wire.size();
        logical+=read(row,12U,4U);
    }
    if(occupied!=expected_result.occupied||output_offset!=expected_result.payload||
       logical!=expected_result.logical)return {Status::result_geometry};
    ready.stage=fixed_named+base_bytes.size()+delta.size()+expected_result.total;
    if(ready.stage>maximum_encode_apply)return {Status::geometry};
    if(stopped(stop))return {Status::cancelled};
    ready.status=Status::ok;
    return ready;
}
#if defined(FLITZ_PRIVATE_V1_DELTA_TEST_PROBE)
struct Probe {
    std::size_t fail{};
    std::atomic_bool* final_stop{};
    fixture::Observation observed{};
};
thread_local Probe probe{};
#endif
[[nodiscard]] Owner allocate(std::size_t extent) noexcept {
    if(extent==0U||extent>maximum_delta)return {};
#if defined(FLITZ_PRIVATE_V1_DELTA_TEST_PROBE)
    ++probe.observed.allocations;
    if(probe.fail==probe.observed.allocations)return {};
#endif
    return Owner{new(std::nothrow) Byte[extent]};
}
void final_probe(const std::atomic_bool& stop) noexcept {
#if defined(FLITZ_PRIVATE_V1_DELTA_TEST_PROBE)
    if(probe.final_stop!=nullptr&&probe.final_stop==&stop){
        probe.final_stop->store(true,std::memory_order_seq_cst);
        probe.observed.stop_injected=true;
        probe.final_stop=nullptr;
    }
#else
    (void)stop;
#endif
}
[[nodiscard]] Status rebuild(Mutable out,View base_bytes,const Snapshot& base,View delta,
                             const Ready& ready,const std::atomic_bool& stop) noexcept {
    if(out.size()!=ready.meta.total)return Status::extent;
    copy(out,0U,delta.subspan(160U,snapshot::header_bytes));
    const auto payload_start=snapshot::header_bytes+ready.meta.directory;
    for(std::size_t i=0U;i<ready.meta.occupied;++i){
        if(stopped(stop))return Status::cancelled;
        const auto& row=ready.rows[i];
        auto dest=out.subspan(snapshot::header_bytes+i*snapshot::row_bytes,snapshot::row_bytes);
        copy(dest,0U,row.row);write(dest,4U,4U,row.offset);
        copy(out,payload_start+row.offset,row.wire);
    }
    const auto result=inspect_snapshot(out,ready.meta,false,stop);
    if(result.status==Status::cancelled)return Status::cancelled;
    if(result.status!=Status::ok)return Status::result_snapshot;
    const auto plan=derive(base,result,base_bytes.size(),out.size(),stop);
    if(plan.status==Status::cancelled)return Status::cancelled;
    return canonical(delta,base_bytes,out,plan,stop);
}
[[nodiscard]] Status from_child(snapshot::Status status) noexcept {
    if(status==snapshot::Status::cancelled)return Status::cancelled;
    if(status==snapshot::Status::allocation)return Status::allocation;
    if(status==snapshot::Status::retained_quota)return Status::retained_quota;
    if(status==snapshot::Status::limits)return Status::limits;
    if(status==snapshot::Status::owner_decode)return Status::owner_decode;
    return Status::owner_failure;
}
} // namespace
#if defined(FLITZ_PRIVATE_V1_DELTA_TEST_PROBE)
namespace fixture {
void arm(std::size_t fail_ordinal,std::atomic_bool* final_stop) noexcept {
    probe=Probe{fail_ordinal,final_stop,{}};
}
Observation observe() noexcept {return probe.observed;}
void clear() noexcept {probe=Probe{};}
} // namespace fixture
#endif
Measurement measure(View base,Meta expected_base,View result,Meta expected_result,
                    const std::atomic_bool& stop) noexcept {
    if(alias(base,result,{},stop))return {Status::alias};
    const auto a=inspect_snapshot(base,expected_base,true,stop);
    if(a.status!=Status::ok)return {a.status};
    const auto b=inspect_snapshot(result,expected_result,false,stop);
    if(b.status!=Status::ok)return {b.status};
    const auto plan=derive(a,b,base.size(),result.size(),stop);
    if(plan.status!=Status::ok)return {plan.status};
    return {Status::ok,plan.extent,plan.stage,plan.count};
}
Publication encode_into(View base,Meta expected_base,View result,Meta expected_result,
                        Mutable output,std::size_t budget,const std::atomic_bool& stop) noexcept {
    if(alias(base,result,output,stop))return {Status::alias};
    const auto a=inspect_snapshot(base,expected_base,true,stop);
    if(a.status!=Status::ok)return {a.status};
    const auto b=inspect_snapshot(result,expected_result,false,stop);
    if(b.status!=Status::ok)return {b.status};
    const auto plan=derive(a,b,base.size(),result.size(),stop);
    if(plan.status!=Status::ok)return {plan.status};
    if(output.size()!=plan.extent)return {Status::extent};
    if(budget<plan.stage||budget>maximum_encode_apply)return {Status::staging_quota};
    if(stopped(stop))return {Status::cancelled};
    auto owned=allocate(plan.extent);
    if(!owned)return {Status::allocation};
    const auto staged=Mutable{owned.get(),plan.extent};
    const auto formed=write_delta(staged,base,result,plan,stop);
    if(formed!=Status::ok)return {formed};
    const auto verified=canonical(staged,base,result,plan,stop);
    if(verified!=Status::ok)return {verified};
    final_probe(stop);
    if(stopped(stop))return {Status::cancelled};
    copy(output,0U,staged);
    return {Status::ok,expected_result,plan.extent,plan.stage,plan.count};
}
Publication apply_into(View base,Meta expected_base,View delta,Meta expected_result,
                       Mutable output,std::size_t budget,const std::atomic_bool& stop) noexcept {
    if(alias(base,delta,output,stop))return {Status::alias};
    const auto a=inspect_snapshot(base,expected_base,true,stop);
    if(a.status!=Status::ok)return {a.status};
    const auto ready=preflight(base,a,delta,expected_result,stop);
    if(ready.status!=Status::ok)return {ready.status};
    if(output.size()!=ready.meta.total)return {Status::extent};
    if(budget<ready.stage||budget>maximum_encode_apply)return {Status::staging_quota};
    if(stopped(stop))return {Status::cancelled};
    auto owned=allocate(ready.meta.total);
    if(!owned)return {Status::allocation};
    const auto staged=Mutable{owned.get(),ready.meta.total};
    const auto verified=rebuild(staged,base,a,delta,ready,stop);
    if(verified!=Status::ok)return {verified};
    final_probe(stop);
    if(stopped(stop))return {Status::cancelled};
    copy(output,0U,staged);
    return {Status::ok,ready.meta,ready.meta.total,ready.stage,ready.count};
}
Restoration restore_from_delta(View base,Meta expected_base,View delta,Meta expected_result,
                               std::size_t retained_limit,std::size_t budget,
                               const std::atomic_bool& stop) noexcept {
    if(alias(base,delta,{},stop))return {Status::alias};
    const auto a=inspect_snapshot(base,expected_base,true,stop);
    if(a.status!=Status::ok)return {a.status};
    const auto ready=preflight(base,a,delta,expected_result,stop);
    if(ready.status!=Status::ok)return {ready.status};
    if(retained_limit<store::fixed_named||retained_limit>store::maximum_retained)return {Status::limits};
    if(retained_limit<ready.meta.named_retained)return {Status::retained_quota};
    const auto stage=ready.stage+child_restore_bound;
    if(stage>maximum_restore||budget<stage||budget>maximum_restore)return {Status::staging_quota};
    if(stopped(stop))return {Status::cancelled};
    auto owned=allocate(ready.meta.total);
    if(!owned)return {Status::allocation};
    const auto staged=Mutable{owned.get(),ready.meta.total};
    const auto verified=rebuild(staged,base,a,delta,ready,stop);
    if(verified!=Status::ok)return {verified};
    if(stopped(stop))return {Status::cancelled};
    auto child=snapshot::restore(staged,ready.meta,retained_limit,child_restore_bound,stop);
    if(child.status!=snapshot::Status::ok)return {from_child(child.status)};
    if(!child.owner||child.required_stage>child_restore_bound||child.rows!=ready.meta.occupied)
        return {Status::owner_failure};
    owned.reset();
    final_probe(stop);
    if(stopped(stop))return {Status::cancelled};
    return {Status::ok,std::move(child.owner),stage,child.required_stage,ready.count,child.rows,child.batches};
}
} // namespace flitz::research::private_v1_delta
