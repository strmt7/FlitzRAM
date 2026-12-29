// Original bounded pressure snapshot access over the unchanged private V1 owner.
#include "pressure_snapshot_access_v1.hpp"
#if defined(FLITZ_PRIVATE_V1_PRESSURE_SNAPSHOT_TEST_PROBE)
#include "pressure_snapshot_access_v1_test_probe.hpp"
#endif
#include <algorithm>
#include <cstring>
#include <functional>
#include <new>
#include <span>
#include <utility>

namespace flitz::research::private_v1_pressure {
namespace {
using Byte=codec::Byte;
using Buffer=std::unique_ptr<Byte[]>;
constexpr std::size_t max_snapshot_stage=snapshot::fixed_named+store::maximum_retained+snapshot::maximum_manifest;
constexpr std::size_t max_export_stage=max_snapshot_stage+snapshot::maximum_manifest;
constexpr std::size_t max_export_charge=max_export_stage+snapshot::maximum_manifest+wrapper_named;
constexpr std::size_t max_restore_stage=snapshot::fixed_named+store::maximum_retained+codec::maximum+codec::decode_named;
constexpr std::size_t max_restore_charge=max_restore_stage+snapshot::maximum_manifest+wrapper_named;
static_assert(max_snapshot_stage==33751168U&&max_export_stage==50577664U&&max_export_charge==67469696U);
static_assert(max_restore_stage==27121468U&&max_restore_charge==44013500U);
static_assert(max_export_stage<store::maximum_stage&&max_export_charge>maximum_charge&&max_restore_charge<maximum_charge);
static_assert(codec::decode_named>=codec::maximum_wire);
static_assert(sizeof(PressureStoreV1)+sizeof(SnapshotPlan)+sizeof(SnapshotReceipt)+
              2U*sizeof(snapshot::Meta)+2U*sizeof(store::Info)+8192U<=wrapper_named);
struct Lock final {
    explicit Lock(std::atomic_flag& flag) noexcept:flag_(flag),held_(!flag_.test_and_set(std::memory_order_acquire)){}
    ~Lock() noexcept {if(held_)flag_.clear(std::memory_order_release);}
    Lock(const Lock&)=delete;
    Lock& operator=(const Lock&)=delete;
    [[nodiscard]] bool held() const noexcept{return held_;}
  private:
    std::atomic_flag& flag_;
    bool held_;
};
template<class T> [[nodiscard]] View bytes_of(const T& value) noexcept {
    return std::as_bytes(std::span<const T>{&value,1U});
}
[[nodiscard]] bool intersects(View a,View b) noexcept {
    if(a.empty()||b.empty())return false;
    const std::less<const void*> less{};
    return less(a.data(),b.data()+b.size())&&less(b.data(),a.data()+a.size());
}
[[nodiscard]] bool stopped(const std::atomic_bool& stop) noexcept {
    return stop.load(std::memory_order_seq_cst);
}
struct Geometry {
    bool valid{};
    std::size_t extent{},child_export{},child_restore{};
};
[[nodiscard]] Geometry geometry(std::size_t slots,std::size_t n,std::size_t payload,
                                std::uint64_t logical,std::uint64_t origin,std::size_t retained_limit) noexcept {
    if(slots==0U||slots>store::maximum_slots||n>slots||payload<n*(codec::fixed+1U)||
       payload>n*codec::maximum_wire||logical<n||logical>n*codec::maximum||
       payload>logical+n*codec::fixed||(n!=0U&&origin==0U))return {};
    const auto retained=store::fixed_named+payload;
    const auto extent=snapshot::header_bytes+n*snapshot::row_bytes+payload;
    if(retained_limit<retained||retained_limit>store::maximum_retained||extent>snapshot::maximum_manifest)return {};
    const auto child_export=snapshot::fixed_named+retained+extent;
    const auto logical_bound=static_cast<std::size_t>((std::min)(logical,static_cast<std::uint64_t>(codec::maximum)));
    const auto child_restore=snapshot::fixed_named+retained+(n==0U?0U:logical_bound+codec::decode_named);
    return {true,extent,child_export,child_restore};
}
[[nodiscard]] Geometry observed_geometry(store::Info observed,std::uint64_t generation) noexcept {
    if(observed.status!=store::Status::observed||!observed.ready||observed.closed||
       observed.generation!=generation||observed.named_retained<store::fixed_named||
       observed.named_retained>store::maximum_retained)return {};
    return geometry(observed.slots,observed.occupied,observed.named_retained-store::fixed_named,
                    observed.logical,observed.generation,observed.retained_limit);
}
[[nodiscard]] Geometry declared_geometry(snapshot::Meta meta,std::size_t retained_limit) noexcept {
    const auto g=geometry(meta.slots,meta.occupied,meta.payload,meta.logical,meta.origin_generation,retained_limit);
    if(!g.valid||meta.directory!=snapshot::row_bytes*meta.occupied||meta.total!=g.extent||
       meta.named_retained!=store::fixed_named+meta.payload)return {};
    return g;
}
[[nodiscard]] SnapshotPlan make_plan(Geometry g,std::size_t extent,std::size_t ceiling,bool exporting) noexcept {
    if(!g.valid||extent!=g.extent)return {};
    const auto child=exporting?g.child_export:g.child_restore;
    const auto stage=exporting?child+extent:child;
    const auto charge=stage+extent+wrapper_named;
    if(stage>store::maximum_stage||charge>maximum_charge)
        return {SnapshotPlanState::global_charge,child,stage,charge,extent};
    if(ceiling<stage||ceiling>store::maximum_stage)
        return {SnapshotPlanState::stage,child,stage,charge,extent};
    return {SnapshotPlanState::planned,child,stage,charge,extent};
}
[[nodiscard]] SnapshotReceipt receipt_for(SnapshotPlan plan) noexcept {
    const auto status=plan.state==SnapshotPlanState::planned?Status::planned:
        plan.state==SnapshotPlanState::stage?Status::stage:Status::request;
    return {status,plan.state,snapshot::Status::extent,plan.child_stage,plan.stage,plan.charge,plan.extent};
}
[[nodiscard]] bool exact_export_meta(snapshot::Meta meta,store::Info initial,std::size_t extent) noexcept {
    return meta.slots==initial.slots&&meta.occupied==initial.occupied&&
           meta.directory==initial.occupied*snapshot::row_bytes&&
           meta.payload==initial.named_retained-store::fixed_named&&meta.total==extent&&
           meta.origin_generation==initial.generation&&meta.logical==initial.logical&&
           meta.named_retained==initial.named_retained;
}
[[nodiscard]] bool empty_export(const snapshot::ExportResult& result) noexcept {
    return result.meta==snapshot::Meta{}&&result.written==0U&&result.required_stage==0U&&result.rows==0U;
}
[[nodiscard]] bool empty_restore(const snapshot::RestoreResult& result) noexcept {
    return !result.owner&&result.required_stage==0U&&result.rows==0U&&result.batches==0U;
}
#if defined(FLITZ_PRIVATE_V1_PRESSURE_SNAPSHOT_TEST_PROBE)
struct Probe {
    std::size_t fail{};
    std::atomic_bool* final_stop{};
    bool corrupt{};
    snapshot_fixture::Observation observations{};
};
thread_local Probe probe{};
[[nodiscard]] bool allocation_allowed() noexcept {return ++probe.observations.allocations!=probe.fail;}
void corrupt_export(snapshot::ExportResult& child) noexcept {
    if(probe.corrupt&&child.status==snapshot::Status::ok){child.written=0U;++probe.observations.corruptions;}
}
void corrupt_restore(snapshot::RestoreResult& child) noexcept {
    if(probe.corrupt&&child.status==snapshot::Status::ok){++child.rows;++probe.observations.corruptions;}
}
void final_probe(const std::atomic_bool& stop) noexcept {
    ++probe.observations.final_checks;
    if(probe.final_stop==&stop)probe.final_stop->store(true,std::memory_order_seq_cst);
}
#else
[[nodiscard]] bool allocation_allowed() noexcept{return true;}
void corrupt_export(snapshot::ExportResult&) noexcept{}
void corrupt_restore(snapshot::RestoreResult&) noexcept{}
void final_probe(const std::atomic_bool&) noexcept{}
#endif
} // namespace

#if defined(FLITZ_PRIVATE_V1_PRESSURE_SNAPSHOT_TEST_PROBE)
namespace snapshot_fixture {
void arm(std::size_t fail_allocation,std::atomic_bool* final_stop,bool corrupt_child) noexcept {
    probe={fail_allocation,final_stop,corrupt_child,{}};
}
Observation observe() noexcept{return probe.observations;}
void clear() noexcept{probe={};}
} // namespace snapshot_fixture
#endif

SnapshotPlan PressureSnapshotAccessV1::plan_declared(SnapshotDeclaredShape shape,std::size_t caller_extent,
                                                      std::size_t ceiling,bool exporting) noexcept {
    const auto g=geometry(shape.slots,shape.occupied,shape.payload,shape.logical,
                          shape.origin_generation,shape.retained_limit);
    if(!g.valid||shape.directory!=snapshot::row_bytes*shape.occupied||shape.extent!=g.extent||
       shape.named_retained!=store::fixed_named+shape.payload)return {};
    return make_plan(g,caller_extent,ceiling,exporting);
}
SnapshotPlan PressureSnapshotAccessV1::plan_export(store::Info observed,std::uint64_t generation,
                                                    std::size_t caller_extent,std::size_t ceiling) noexcept {
    return make_plan(observed_geometry(observed,generation),caller_extent,ceiling,true);
}
SnapshotPlan PressureSnapshotAccessV1::plan_restore(snapshot::Meta declared,std::size_t caller_extent,
                                                     std::size_t retained_limit,std::size_t ceiling) noexcept {
    return make_plan(declared_geometry(declared,retained_limit),caller_extent,ceiling,false);
}
SnapshotExport PressureSnapshotAccessV1::export_into(PressureStoreV1& owner,std::uint64_t generation,
                                                    Mutable output,std::size_t ceiling,Sample sample,
                                                    std::uint64_t now,const std::atomic_bool& stop) noexcept {
    const auto self=bytes_of(owner),cancel=bytes_of(stop);
    if(intersects(self,cancel)||intersects(output,self)||intersects(output,cancel))return {{Status::alias}};
    const Lock lock(owner.busy_);
    if(!lock.held())return {{Status::busy}};
    store::Info initial{};
    const auto state=owner.ready(generation,initial);
    if(state!=Status::planned)return {{state}};
    const auto g=observed_geometry(initial,generation);
    const auto measured=snapshot::measure(initial,generation);
    if(!g.valid||measured.status!=snapshot::Status::ok||measured.extent!=g.extent||
       measured.required_stage!=g.child_export){
        owner.quarantined_=true;return {{Status::quarantined}};
    }
    const auto plan=make_plan(g,output.size(),ceiling,true);
    auto receipt=receipt_for(plan);
    if(receipt.status!=Status::planned)return {receipt};
    const Plan pressure_plan{Status::planned,plan.stage,plan.charge,plan.extent,false};
    const auto admitted=owner.admit(pressure_plan,ceiling,sample,now,stop);
    receipt.status=admitted.status;receipt.sequence=admitted.sequence;receipt.consumed=admitted.consumed;
    if(receipt.status!=Status::admitted)return {receipt};
    Buffer private_output{};
    if(allocation_allowed())private_output.reset(new(std::nothrow) Byte[plan.extent]);
    if(!private_output){receipt.status=Status::allocation;return {receipt};}
    if(stopped(stop)){receipt.status=Status::cancelled;return {receipt};}
    const Mutable staged{private_output.get(),plan.extent};
    receipt.child_invoked=true;
    auto child=snapshot::export_into(*owner.owner_,generation,staged,plan.child_stage,stop);
    receipt.child=child.status;
    corrupt_export(child);
    if(child.status!=snapshot::Status::ok){
        if(empty_export(child)&&(child.status==snapshot::Status::allocation||child.status==snapshot::Status::cancelled)){
            receipt.status=Status::child_result;return {receipt};
        }
        owner.quarantined_=true;receipt.status=Status::quarantined;return {receipt};
    }
    if(child.written!=plan.extent||child.required_stage!=plan.child_stage||child.rows!=initial.occupied||
       !exact_export_meta(child.meta,initial,plan.extent)){
        owner.quarantined_=true;receipt.status=Status::quarantined;return {receipt};
    }
    receipt.actual_child_stage=child.required_stage;
    if(stopped(stop)){receipt.status=Status::cancelled;return {receipt};}
    const auto checked=snapshot::inspect(staged);
    if(checked.status!=snapshot::Status::ok||checked.meta!=child.meta||owner.owner_->observe()!=initial){
        owner.quarantined_=true;receipt.status=Status::quarantined;return {receipt};
    }
    final_probe(stop);
    if(stopped(stop)){receipt.status=Status::cancelled;return {receipt};}
    receipt.status=Status::child_result;
    std::memcpy(output.data(),staged.data(),staged.size());
    return {receipt,child.meta,child.written,child.rows};
}
SnapshotRestoration PressureSnapshotAccessV1::restore(View wire,snapshot::Meta expected,
                                                       std::size_t retained_limit,std::size_t ceiling,
                                                       Policy policy,Sample sample,std::uint64_t now,
                                                       const std::atomic_bool& stop) noexcept {
    if(intersects(wire,bytes_of(stop)))return {{Status::alias}};
    if(!valid_policy(policy))return {{Status::configuration}};
    const auto plan=plan_restore(expected,wire.size(),retained_limit,ceiling);
    auto receipt=receipt_for(plan);
    if(receipt.status!=Status::planned)return {receipt};
    if(stopped(stop)){receipt.status=Status::cancelled;return {receipt};}
    const auto decision=evaluate(policy,{},sample,now,receipt.charge);
    receipt.status=decision.status;receipt.consumed=decision.consumed;
    if(decision.consumed)receipt.sequence=decision.cursor.sequence;
    if(receipt.status!=Status::admitted)return {receipt};
    if(stopped(stop)){receipt.status=Status::cancelled;return {receipt};}
    receipt.child_invoked=true;
    auto child=snapshot::restore(wire,expected,retained_limit,plan.child_stage,stop);
    receipt.child=child.status;
    corrupt_restore(child);
    if(child.status!=snapshot::Status::ok){
        receipt.status=empty_restore(child)?Status::child_result:Status::quarantined;
        return {receipt};
    }
    const auto batches=(expected.occupied+store::maximum_edits-1U)/store::maximum_edits;
    if(!child.owner||child.required_stage<snapshot::fixed_named+store::fixed_named||
       child.required_stage>plan.child_stage||child.rows!=expected.occupied||child.batches!=batches||
       child.owner->observe()!=store::Info{store::Status::observed,true,false,static_cast<std::uint64_t>(batches),
            expected.slots,expected.occupied,static_cast<std::size_t>(expected.logical),
            static_cast<std::size_t>(expected.named_retained),retained_limit}){
        receipt.status=Status::quarantined;return {receipt};
    }
    receipt.actual_child_stage=child.required_stage;
    if(stopped(stop)){receipt.status=Status::cancelled;return {receipt};}
    std::unique_ptr<PressureStoreV1> owner{};
    if(allocation_allowed())owner.reset(new(std::nothrow) PressureStoreV1(std::move(child.owner),policy,decision.cursor));
    if(!owner){receipt.status=Status::allocation;return {receipt};}
    final_probe(stop);
    if(stopped(stop)){receipt.status=Status::cancelled;return {receipt};}
    receipt.status=Status::child_result;
    return {receipt,std::move(owner),child.rows,child.batches};
}
#if defined(FLITZ_PRIVATE_V1_PRESSURE_SNAPSHOT_TEST_PROBE)
PressureSnapshotAccessV1::BusyControl PressureSnapshotAccessV1::busy_export_for_test(
    PressureStoreV1& owner,std::uint64_t generation,Mutable output,std::size_t ceiling,Sample sample,
    std::uint64_t now,const std::atomic_bool& stop) noexcept {
    const Lock outer(owner.busy_);
    if(!outer.held())return {};
    return {true,export_into(owner,generation,output,ceiling,sample,now,stop)};
}
#endif
} // namespace flitz::research::private_v1_pressure
