// Original portable sparse snapshot manifest and fresh-owner completeness controller only.
#include "snapshot_manifest_v1.hpp"
#include "../owned_clean_phrase/owned_v2_sha256.hpp"
#if defined(FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE)
#include "snapshot_manifest_v1_test_probe.hpp"
#endif
#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <new>
#include <utility>

namespace flitz::research::private_v1_snapshot {
namespace {
namespace sha = flitz::research::app_owned_v2::digest;
using Byte=codec::Byte;
using Owner=std::unique_ptr<Byte[]>;
constexpr std::array<Byte,8U> magic{Byte{'F'},Byte{'Z'},Byte{'B'},Byte{'S'},Byte{'N'},Byte{'P'},Byte{'0'},Byte{'1'}};
constexpr std::size_t chunk=65536U;
struct Entry {
    std::size_t index{}, offset{}, wire{};
    std::uint64_t revision{};
    codec::Meta meta{};
};
struct Plan {
    Status status{Status::extent};
    Meta meta{};
    std::array<Entry,store::maximum_slots> rows{};
};
[[nodiscard]] bool stopped(const std::atomic_bool& stop) noexcept {
    return stop.load(std::memory_order_seq_cst);
}
template<class T>
[[nodiscard]] View object_bytes(const T& value) noexcept {
    return std::as_bytes(std::span<const T>{&value,1U});
}
[[nodiscard]] bool overlaps(View a,View b) noexcept {
    if (a.empty() || b.empty()) return false;
    const std::less<const void*> less{};
    return less(a.data(),b.data()+b.size()) && less(b.data(),a.data()+a.size());
}
[[nodiscard]] std::uint64_t read(View bytes,std::size_t at,std::size_t width) noexcept {
    std::uint64_t value=0U;
    for (std::size_t i=width;i>0U;--i) value=value*256U+std::to_integer<std::uint64_t>(bytes[at+i-1U]);
    return value;
}
void write(Mutable bytes,std::size_t at,std::size_t width,std::uint64_t value) noexcept {
    for (std::size_t i=0U;i<width;++i) {
        bytes[at+i]=static_cast<Byte>(value&255U);value>>=8U;
    }
}
[[nodiscard]] Digest declared_digest(View bytes,std::size_t offset) noexcept {
    Digest out{};
    std::copy_n(bytes.begin()+static_cast<std::ptrdiff_t>(offset),out.size(),out.begin());
    return out;
}
[[nodiscard]] bool digest_matches(View bytes,const Digest& wanted) noexcept {
    const auto value=sha::sha256(bytes);
    return value.has_value() && *value==wanted;
}
[[nodiscard]] bool write_digest(Mutable out,std::size_t offset,View bytes) noexcept {
    const auto value=sha::sha256(bytes);
    if (!value) return false;
    std::copy(value->begin(),value->end(),out.begin()+static_cast<std::ptrdiff_t>(offset));
    return true;
}
[[nodiscard]] bool meta_shape(const codec::Meta& meta,std::size_t wire) noexcept {
    return meta.logical>=1U && meta.logical<=codec::maximum && meta.body>=1U &&
           meta.body<=meta.logical && static_cast<std::uint32_t>(meta.codec)<=
           static_cast<std::uint32_t>(codec::Codec::jr_tail) &&
           wire==codec::fixed+meta.body && wire<=codec::maximum_wire;
}
[[nodiscard]] bool exact_wire(View wire,const codec::Meta& meta) noexcept {
    const auto v=codec::inspect(wire);
    return v.status==codec::Status::ok && v.meta==meta;
}
[[nodiscard]] Plan parse(View frame) noexcept {
    if (frame.size()<header_bytes || frame.size()>maximum_manifest) return {Status::extent};
    if (!std::equal(magic.begin(),magic.end(),frame.begin())) return {Status::magic};
    if (read(frame,8U,4U)!=1U || read(frame,12U,4U)!=header_bytes) return {Status::version};
    if (read(frame,36U,4U)!=0U) return {Status::reserved};
    Meta meta{};
    meta.slots=static_cast<std::uint32_t>(read(frame,16U,4U));
    meta.occupied=static_cast<std::uint32_t>(read(frame,20U,4U));
    meta.directory=static_cast<std::uint32_t>(read(frame,24U,4U));
    meta.payload=static_cast<std::uint32_t>(read(frame,28U,4U));
    meta.total=static_cast<std::uint32_t>(read(frame,32U,4U));
    meta.origin_generation=read(frame,40U,8U);
    meta.logical=read(frame,48U,8U);
    meta.named_retained=read(frame,56U,8U);
    if (meta.slots==0U || meta.slots>store::maximum_slots || meta.occupied>meta.slots ||
        meta.directory!=row_bytes*meta.occupied || meta.payload>codec::maximum_wire*meta.occupied ||
        meta.total!=frame.size() || header_bytes+meta.directory+meta.payload!=frame.size() ||
        meta.named_retained!=store::fixed_named+meta.payload ||
        (meta.occupied!=0U && meta.origin_generation==0U)) return {Status::geometry};
    meta.directory_digest=declared_digest(frame,64U);
    meta.header_digest=declared_digest(frame,96U);
    if (!digest_matches(frame.first(96U),meta.header_digest)) return {Status::header_digest};
    if (!digest_matches(frame.subspan(header_bytes,meta.directory),meta.directory_digest)) return {Status::directory_digest};
    Plan out{};
    std::size_t previous=0U,offset=0U;
    std::uint64_t logical=0U;
    const auto payload_start=header_bytes+meta.directory;
    for (std::size_t i=0U;i<meta.occupied;++i) {
        const auto row=frame.subspan(header_bytes+i*row_bytes,row_bytes);
        if (read(row,2U,2U)!=0U) return {Status::row_reserved};
        Entry item{};
        item.index=static_cast<std::size_t>(read(row,0U,2U));
        if (item.index>=meta.slots || (i!=0U && item.index<=previous)) return {Status::row_order};
        item.revision=read(row,24U,8U);
        if (item.revision==0U || item.revision>meta.origin_generation) return {Status::row_revision};
        item.offset=static_cast<std::size_t>(read(row,4U,4U));
        item.wire=static_cast<std::size_t>(read(row,8U,4U));
        item.meta.logical=static_cast<std::uint32_t>(read(row,12U,4U));
        item.meta.body=static_cast<std::uint32_t>(read(row,16U,4U));
        item.meta.codec=static_cast<codec::Codec>(read(row,20U,4U));
        item.meta.digest=declared_digest(row,32U);
        if (!meta_shape(item.meta,item.wire)) return {Status::row_extent};
        if (item.offset!=offset || offset>meta.payload || item.wire>meta.payload-offset) return {Status::row_offset};
        const auto wire=frame.subspan(payload_start+offset,item.wire);
        const auto split=(std::min)(wire.size(),chunk);
        if (!digest_matches(wire.first(split),declared_digest(row,64U)) ||
            !digest_matches(wire.subspan(split),declared_digest(row,96U))) return {Status::chunk_digest};
        if (!exact_wire(wire,item.meta)) return {Status::wire_meta};
        out.rows[i]=item;
        previous=item.index;offset+=item.wire;logical+=item.meta.logical;
    }
    if (offset!=meta.payload) return {Status::row_offset};
    if (logical!=meta.logical) return {Status::geometry};
    out.status=Status::ok;out.meta=meta;
    return out;
}
[[nodiscard]] Status from_owner(store::Status s) noexcept {
    if (s==store::Status::busy) return Status::owner_busy;
    if (s==store::Status::stale) return Status::owner_stale;
    if (s==store::Status::state || s==store::Status::closed) return Status::owner_state;
    if (s==store::Status::allocation) return Status::allocation;
    if (s==store::Status::cancelled) return Status::cancelled;
    if (s==store::Status::codec_failed) return Status::owner_decode;
    return Status::owner_record;
}
#if defined(FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE)
struct Probe {
    std::size_t failure{};
    std::atomic_bool* final_stop{};
    fixture::BeforeFinalObservation before_observe{};
    void* context{};
    fixture::Observation observed{};
};
thread_local Probe probe{};
#endif
[[nodiscard]] Owner allocate(std::size_t size) noexcept {
    if (size==0U || size>maximum_manifest) return {};
#if defined(FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE)
    ++probe.observed.allocations;
    if (probe.failure==probe.observed.allocations) return {};
#endif
    return Owner{new(std::nothrow) Byte[size]};
}
void before_observe_probe() noexcept {
#if defined(FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE)
    if (probe.before_observe!=nullptr) {
        const auto call=probe.before_observe;probe.before_observe=nullptr;
        probe.observed.before_observe_called=true;call(probe.context);
    }
#endif
}
void final_probe(const std::atomic_bool& stop) noexcept {
#if defined(FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE)
    if (probe.final_stop!=nullptr && probe.final_stop==&stop) {
        probe.final_stop->store(true,std::memory_order_seq_cst);
        probe.observed.stop_injected=true;probe.final_stop=nullptr;
    }
#else
    (void)stop;
#endif
}
[[nodiscard]] bool write_row(Mutable row,store::SlotInfo slot,std::size_t offset,View wire) noexcept {
    write(row,0U,2U,slot.index);write(row,4U,4U,offset);write(row,8U,4U,slot.wire_bytes);
    write(row,12U,4U,slot.meta.logical);write(row,16U,4U,slot.meta.body);
    write(row,20U,4U,static_cast<std::uint32_t>(slot.meta.codec));write(row,24U,8U,slot.revision);
    std::copy(slot.meta.digest.begin(),slot.meta.digest.end(),row.begin()+32);
    const auto split=(std::min)(wire.size(),chunk);
    return write_digest(row,64U,wire.first(split)) && write_digest(row,96U,wire.subspan(split));
}
struct Admission {
    std::size_t stage{}, max_wire{};
};
[[nodiscard]] Admission restore_bound(const Plan& plan) noexcept {
    std::size_t old=store::fixed_named,peak=old,mx=0U;
    for (std::size_t i=0U;i<plan.meta.occupied;) {
        const auto count=(std::min)(store::maximum_edits,static_cast<std::size_t>(plan.meta.occupied)-i);
        std::size_t added=0U,logical=0U;
        for (std::size_t j=0U;j<count;++j) {
            const auto& item=plan.rows[i+j];
            added+=item.wire;logical=(std::max)(logical,static_cast<std::size_t>(item.meta.logical));
            mx=(std::max)(mx,item.wire);
        }
        peak=(std::max)(peak,old+added+logical+codec::decode_named);
        old+=added;i+=count;
    }
    peak=(std::max)(peak,old+mx);
    return {fixed_named+peak,mx};
}
static_assert(maximum_manifest==16826496U && store::maximum_retained+maximum_manifest+fixed_named==33751168U);
static_assert(store::maximum_retained+codec::maximum+codec::decode_named+fixed_named==27121468U);
static_assert(store::maximum_retained+codec::maximum_wire+fixed_named==16990272U);
static_assert(2U*sizeof(Plan)+sizeof(std::array<store::RecoveryEdit,store::maximum_edits>)+4096U<=fixed_named);
} // namespace

#if defined(FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE)
namespace fixture {
void arm(std::size_t fail_ordinal,std::atomic_bool* final_stop,BeforeFinalObservation before_observe,void* context) noexcept {
    probe={fail_ordinal,final_stop,before_observe,context,{}};
}
Observation observe() noexcept { return probe.observed; }
void clear() noexcept { probe={}; }
} // namespace fixture
#endif
Inspection inspect(View wire) noexcept {
    const auto p=parse(wire);
    if (p.status!=Status::ok) return {p.status};
    return {Status::ok,p.meta};
}
Measurement measure(store::Info observed,std::uint64_t expected_generation) noexcept {
    if (observed.status!=store::Status::observed) return {from_owner(observed.status)};
    if (!observed.ready || observed.closed) return {Status::owner_state};
    if (observed.generation!=expected_generation) return {Status::owner_stale};
    if (observed.slots==0U || observed.slots>store::maximum_slots || observed.occupied>observed.slots ||
        observed.named_retained<store::fixed_named || observed.named_retained>store::maximum_retained ||
        observed.retained_limit<observed.named_retained || observed.retained_limit>store::maximum_retained ||
        observed.logical>observed.occupied*codec::maximum ||
        (observed.occupied!=0U && observed.generation==0U)) return {Status::geometry};
    const auto payload=observed.named_retained-store::fixed_named;
    if (payload<observed.occupied*(codec::fixed+1U) || payload>observed.occupied*codec::maximum_wire ||
        observed.logical<observed.occupied) return {Status::geometry};
    const auto extent=header_bytes+observed.occupied*row_bytes+payload;
    return {Status::ok,extent,fixed_named+observed.named_retained+extent};
}
ExportResult export_into(const store::StoreV1& owner,std::uint64_t generation,Mutable output,
                         std::size_t named_budget,const std::atomic_bool& stop) noexcept {
    const auto cancel=object_bytes(stop);
    if (overlaps(output,object_bytes(owner)) || overlaps(output,cancel) ||
        overlaps(cancel,object_bytes(owner))) return {Status::alias};
    if (named_budget>maximum_stage) return {Status::limits};
    if (stopped(stop)) return {Status::cancelled};
    const auto first=owner.observe();
    const auto measured=measure(first,generation);
    if (measured.status!=Status::ok) return {measured.status};
    if (output.size()!=measured.extent) return {Status::extent};
    if (named_budget<measured.required_stage) return {Status::staging_quota};
    if (stopped(stop)) return {Status::cancelled};
    auto storage=allocate(measured.extent);
    if (!storage) return {Status::allocation};
    const Mutable staged{storage.get(),measured.extent};
    const auto dir=first.occupied*row_bytes,payload=first.named_retained-store::fixed_named;
    const auto payload_start=header_bytes+dir;
    std::fill(staged.begin(),staged.begin()+static_cast<std::ptrdiff_t>(payload_start),Byte{});
    std::size_t count=0U,offset=0U,logical=0U;
    for (std::size_t i=0U;i<first.slots;++i) {
        if (stopped(stop)) return {Status::cancelled};
        const auto slot=owner.slot_info(generation,i);
        if (slot.status==store::Status::empty) {
            if (slot!=store::SlotInfo{store::Status::empty}) return {Status::owner_record};
            continue;
        }
        if (slot.status!=store::Status::observed) return {from_owner(slot.status)};
        if (slot.index!=i || count>=first.occupied || slot.revision==0U || slot.revision>generation ||
            !meta_shape(slot.meta,slot.wire_bytes) || offset>payload || slot.wire_bytes>payload-offset)
            return {Status::owner_record};
        auto wire=staged.subspan(payload_start+offset,slot.wire_bytes);
        const auto status=owner.export_wire(generation,i,wire,first.named_retained,stop);
        if (status!=store::Status::exported) return {from_owner(status)};
        if (!exact_wire(wire,slot.meta) || !write_row(staged.subspan(header_bytes+count*row_bytes,row_bytes),slot,offset,wire))
            return {Status::owner_record};
        ++count;offset+=slot.wire_bytes;logical+=slot.meta.logical;
    }
    if (count!=first.occupied || offset!=payload || logical!=first.logical) return {Status::owner_record};
    std::copy(magic.begin(),magic.end(),staged.begin());
    write(staged,8U,4U,1U);write(staged,12U,4U,header_bytes);
    write(staged,16U,4U,first.slots);write(staged,20U,4U,count);write(staged,24U,4U,dir);
    write(staged,28U,4U,payload);write(staged,32U,4U,measured.extent);
    write(staged,40U,8U,generation);write(staged,48U,8U,logical);write(staged,56U,8U,first.named_retained);
    if (!write_digest(staged,64U,staged.subspan(header_bytes,dir)) ||
        !write_digest(staged,96U,staged.first(96U))) return {Status::owner_record};
    const auto checked=inspect(staged);
    if (checked.status!=Status::ok) return {checked.status};
    before_observe_probe();
    const auto last=owner.observe();
    if (last.status!=store::Status::observed) return {from_owner(last.status)};
    if (last!=first) return {Status::owner_stale};
    final_probe(stop);
    if (stopped(stop)) return {Status::cancelled};
    std::memcpy(output.data(),staged.data(),staged.size());
    return {Status::ok,checked.meta,measured.extent,measured.required_stage,count};
}
RestoreResult restore(View wire,Meta expected,std::size_t retained_limit,std::size_t named_budget,
                      const std::atomic_bool& stop) noexcept {
    if (overlaps(wire,object_bytes(stop))) return {Status::alias};
    if (named_budget>maximum_stage || retained_limit<store::fixed_named || retained_limit>store::maximum_retained)
        return {Status::limits};
    if (stopped(stop)) return {Status::cancelled};
    const auto plan=parse(wire);
    if (plan.status!=Status::ok) return {plan.status};
    if (plan.meta!=expected) return {Status::expected};
    if (plan.meta.named_retained>retained_limit) return {Status::retained_quota};
    const auto admission=restore_bound(plan);
    if (admission.stage>named_budget) return {Status::staging_quota};
    if (stopped(stop)) return {Status::cancelled};
    auto creation=store::StoreV1::create(plan.meta.slots,retained_limit);
    if (creation.status!=store::Status::created || !creation.owner) return {from_owner(creation.status)};
    auto& owner=*creation.owner;
    const auto payload_start=header_bytes+plan.meta.directory;
    std::size_t retained=store::fixed_named,logical=0U,occupied=0U,batches=0U;
    for (std::size_t i=0U;i<plan.meta.occupied;) {
        if (stopped(stop)) return {Status::cancelled};
        const auto count=(std::min)(store::maximum_edits,static_cast<std::size_t>(plan.meta.occupied)-i);
        std::array<store::RecoveryEdit,store::maximum_edits> edits{};
        std::size_t added=0U,added_logical=0U,max_logical=0U;
        for (std::size_t j=0U;j<count;++j) {
            const auto& item=plan.rows[i+j];
            edits[j]={item.index,store::Change::put,wire.subspan(payload_start+item.offset,item.wire),item.meta};
            added+=item.wire;added_logical+=item.meta.logical;
            max_logical=(std::max)(max_logical,static_cast<std::size_t>(item.meta.logical));
        }
        const auto child_stage=retained+added+max_logical+codec::decode_named;
        const auto result=owner.recover(static_cast<std::uint64_t>(batches),std::span<const store::RecoveryEdit>{edits}.first(count),child_stage,stop);
        if (result.status!=store::Status::committed) return {from_owner(result.status)};
        ++batches;occupied+=count;retained+=added;logical+=added_logical;i+=count;
        if (result.generation!=batches || result.occupied!=occupied || result.logical!=logical ||
            result.named_retained!=retained || result.required_stage!=child_stage ||
            result.changed!=count || result.formed!=count || result.cold!=count) return {Status::owner_record};
    }
    if (occupied!=plan.meta.occupied || logical!=plan.meta.logical || retained!=plan.meta.named_retained)
        return {Status::owner_record};
    if (stopped(stop)) return {Status::cancelled};
    Owner scratch{};
    if (admission.max_wire!=0U) {
        scratch=allocate(admission.max_wire);
        if (!scratch) return {Status::allocation};
    }
    std::size_t present=0U;
    for (std::size_t i=0U;i<plan.meta.slots;++i) {
        if (stopped(stop)) return {Status::cancelled};
        const auto slot=owner.slot_info(static_cast<std::uint64_t>(batches),i);
        if (present>=plan.meta.occupied || plan.rows[present].index!=i) {
            if (slot!=store::SlotInfo{store::Status::empty}) return {Status::owner_record};
            continue;
        }
        const auto& item=plan.rows[present];
        const auto revision=static_cast<std::uint64_t>(present/store::maximum_edits+1U);
        if (slot!=store::SlotInfo{store::Status::observed,i,revision,item.meta,item.wire}) return {Status::owner_record};
        auto output=Mutable{scratch.get(),admission.max_wire}.first(item.wire);
        const auto status=owner.export_wire(static_cast<std::uint64_t>(batches),i,output,retained,stop);
        if (status!=store::Status::exported) return {from_owner(status)};
        const auto expected_wire=wire.subspan(payload_start+item.offset,item.wire);
        if (!std::equal(output.begin(),output.end(),expected_wire.begin())) return {Status::owner_record};
        ++present;
    }
    if (present!=occupied) return {Status::owner_record};
    const auto last=owner.observe();
    if (last!=store::Info{store::Status::observed,true,false,static_cast<std::uint64_t>(batches),plan.meta.slots,
                         occupied,logical,retained,retained_limit}) return {Status::owner_record};
    scratch.reset();
    final_probe(stop);
    if (stopped(stop)) return {Status::cancelled};
    return {Status::ok,std::move(creation.owner),admission.stage,occupied,batches};
}
} // namespace flitz::research::private_v1_snapshot
