// Original portable pressure admission around the unchanged private V1 owner.
#include "pressure_store_v1.hpp"
#if defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE)
#include "batch_read_v1_test_probe.hpp"
#endif
#include <algorithm>
#include <array>
#include <functional>
#include <limits>
#include <new>
#include <utility>

namespace flitz::research::private_v1_pressure {
namespace {
constexpr auto serial_max=(std::numeric_limits<std::uint64_t>::max)();
constexpr auto max_apply=store::maximum_retained+store::maximum_edits*codec::maximum_wire+
                         codec::maximum+codec::maximum_wire+codec::encode_named+codec::decode_named;
constexpr auto max_recover=store::maximum_retained+store::maximum_edits*codec::maximum_wire+
                           codec::maximum+codec::decode_named;
constexpr auto max_read=store::maximum_retained+codec::maximum+codec::decode_named;
static_assert(max_apply==48787640U && max_recover==27580732U && max_read==27055932U);
static_assert(max_apply+store::maximum_edits*codec::maximum+wrapper_named==maximum_charge);
static_assert(max_recover+store::maximum_edits*codec::maximum_wire+wrapper_named==28171068U);
static_assert(max_read+codec::maximum+wrapper_named==27187004U);
static_assert(store::maximum_retained+codec::maximum_wire+wrapper_named==16990272U);
constexpr auto max_batch_stage=max_read+store::maximum_batch_output;
constexpr auto max_batch_charge=max_batch_stage+store::maximum_batch_output+
    store::maximum_batch_ranges*store::batch_range_named+wrapper_named;
static_assert(max_batch_stage==27580220U&&max_batch_charge==28170300U);
static_assert(max_batch_stage<store::maximum_stage&&max_batch_charge<maximum_charge);
static_assert(sizeof(PressureStoreV1)+3U*sizeof(store::BatchReadPlan)+sizeof(store::BatchRead)+
    sizeof(std::array<store::ReadShape,store::maximum_batch_ranges>)+sizeof(Receipt)+8192U<=wrapper_named);
#if defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE)
thread_local std::atomic_bool* batch_after_admission{};
void batch_admission_probe(const std::atomic_bool& stop) noexcept {
    if(batch_after_admission==&stop){
        batch_after_admission->store(true,std::memory_order_seq_cst);
        batch_after_admission=nullptr;
    }
}
#else
void batch_admission_probe(const std::atomic_bool&) noexcept{}
#endif
static_assert(minimum_charge==131072U && maximum_charge<store::maximum_stage);
static_assert(sizeof(PressureStoreV1)+sizeof(std::array<ShapeEdit,store::maximum_edits>)+
              sizeof(std::array<store::Edit,store::maximum_edits>)+
              sizeof(std::array<store::RecoveryEdit,store::maximum_edits>)+
              sizeof(std::array<std::size_t,store::maximum_edits>)+sizeof(std::atomic_bool)+8192U
              <=wrapper_named);
static_assert(sizeof(store::Edit)<=128U && sizeof(store::RecoveryEdit)<=128U);
class Lock final {
  public:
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
[[nodiscard]] bool stopped(const std::atomic_bool& stop) noexcept{return stop.load(std::memory_order_seq_cst);}
[[nodiscard]] bool old_shape(std::size_t old) noexcept {
    return old>=store::fixed_named&&old<=store::maximum_retained;
}
[[nodiscard]] bool slots_shape(std::size_t slots) noexcept{return slots!=0U&&slots<=store::maximum_slots;}
[[nodiscard]] Plan planned(std::size_t stage,std::size_t caller,bool retiring=false) noexcept {
    if(stage>store::maximum_stage)return {};
    if(retiring)return {Status::planned,stage,0U,caller,true};
    if(stage>maximum_charge-wrapper_named||caller>maximum_charge-wrapper_named-stage)return {};
    const auto charge=stage+caller+wrapper_named;
    if(charge<minimum_charge)return {};
    return {Status::planned,stage,charge,caller,false};
}
[[nodiscard]] bool valid_shape(ShapeEdit e,bool importing) noexcept {
    if(e.change==store::Change::erase)
        return e.logical==0U&&e.body==0U&&e.wire==0U&&e.codec==0U;
    if(e.change!=store::Change::put||e.logical==0U||e.logical>codec::maximum)return false;
    if(!importing)return e.body==0U&&e.wire==0U&&e.codec==0U;
    return e.body!=0U&&e.body<=e.logical&&e.wire==codec::fixed+e.body&&
           e.codec<=static_cast<std::uint32_t>(codec::Codec::jr_tail);
}
[[nodiscard]] bool failure(store::Status s) noexcept {
    switch(s){
    case store::Status::busy: case store::Status::state: case store::Status::stale:
    case store::Status::exhausted: case store::Status::extent: case store::Status::sequence:
    case store::Status::overlap: case store::Status::limits: case store::Status::staging_quota:
    case store::Status::retained_quota: case store::Status::allocation: case store::Status::codec_failed:
    case store::Status::cancelled: case store::Status::record: case store::Status::empty:return true;
    default:return false;
    }
}
[[nodiscard]] Receipt plan_receipt(Plan plan,std::size_t ceiling) noexcept {
    if(plan.status!=Status::planned)return {Status::request};
    Receipt result{Status::planned,store::Status::record,plan.stage,plan.charge,0U,false,false,plan.retiring};
    result.status=check_ceiling(plan,ceiling);
    return result;
}
} // namespace
#if defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE)
namespace batch_fixture {
void arm_after_admission(std::atomic_bool* stop) noexcept {batch_after_admission=stop;}
void clear_admission() noexcept {batch_after_admission=nullptr;}
} // namespace batch_fixture
#endif
bool valid_policy(Policy p) noexcept {
    return p.reserve>=minimum_reserve&&p.reserve<=maximum_reserve&&
           p.max_charge>=minimum_charge&&p.max_charge<=maximum_charge&&
           p.max_age_ms>=1U&&p.max_age_ms<=1000U;
}
Decision evaluate(Policy p,Cursor prior,Sample s,std::uint64_t now,std::size_t charge) noexcept {
    if(!valid_policy(p)||charge<minimum_charge||charge>maximum_charge)return {Status::configuration,prior,false};
    if((prior.sequence==0U&&(prior.measured_ms!=0U||prior.now_ms!=0U))||
       (prior.sequence!=0U&&prior.measured_ms>prior.now_ms)||
       (s.level!=Level::clear&&s.level!=Level::pressure&&s.level!=Level::unavailable)||
       s.sequence==0U||s.measured_ms>now)return {Status::sample_invalid,prior,false};
    if(s.sequence<=prior.sequence||s.measured_ms<prior.measured_ms||now<prior.now_ms||
       now-s.measured_ms>p.max_age_ms)return {Status::sample_stale,prior,false};
    const Cursor next{s.sequence,s.measured_ms,now};
    if(s.level!=Level::clear)return {Status::pressure,next,true};
    if(charge>p.max_charge)return {Status::charge_cap,next,true};
    if(s.physical_available<p.reserve||s.physical_available-p.reserve<charge)return {Status::physical,next,true};
    if(s.commit_available<p.reserve||s.commit_available-p.reserve<charge)return {Status::commit,next,true};
    return {Status::admitted,next,true};
}
Plan plan_create(std::size_t slots,std::size_t retained) noexcept {
    if(!slots_shape(slots)||!old_shape(retained))return {};
    return planned(store::fixed_named,0U);
}
Plan plan_mutate(std::size_t old,std::size_t slots,std::span<const ShapeEdit> edits,bool importing) noexcept {
    if(!old_shape(old)||!slots_shape(slots)||edits.empty()||edits.size()>store::maximum_edits)return {};
    std::size_t caller=0U,pending=0U,max_logical=0U,temp=0U;
    for(std::size_t i=0U;i<edits.size();++i){
        const auto e=edits[i];
        if(e.index>=slots||(i!=0U&&e.index<=edits[i-1U].index)||!valid_shape(e,importing))return {};
        if(e.change==store::Change::erase)continue;
        max_logical=(std::max)(max_logical,e.logical);
        const auto wire=importing?e.wire:codec::fixed+e.logical;
        caller+=importing?e.wire:e.logical;
        pending+=wire;
        if(!importing)temp=(std::max)(temp,wire);
    }
    if(pending==0U)return {};
    return planned(old+pending+max_logical+temp+codec::decode_named+(importing?0U:codec::encode_named),caller);
}
Plan plan_read(std::size_t old,std::size_t logical,std::size_t offset,std::size_t output) noexcept {
    if(!old_shape(old)||logical==0U||logical>codec::maximum||offset>=logical||output==0U||
       output>logical-offset)return {};
    return planned(old+logical+codec::decode_named,output);
}
BatchGeometry plan_batch_read_declared(std::size_t old_named,std::size_t slots,
    std::span<const store::ReadShape> ranges,std::size_t output,std::size_t ceiling) noexcept {
    const auto child=store::plan_read_batch_shape(old_named,slots,ranges,output);
    if(!child.valid)return {};
    const auto caller=child.output+child.count*store::batch_range_named;
    const auto charge=child.required_stage+caller+wrapper_named;
    const auto state=child.required_stage>store::maximum_stage||charge>maximum_charge?
        BatchGeometryState::global_charge:ceiling<child.required_stage||ceiling>store::maximum_stage?
        BatchGeometryState::stage:BatchGeometryState::planned;
    return {state,child.required_stage,charge,child.output,child.logical,
            child.maximum_logical,child.count,caller};
}
Plan plan_export(std::size_t old,std::size_t wire,std::size_t output) noexcept {
    if(!old_shape(old)||wire<=codec::fixed||wire>codec::maximum_wire||output!=wire)return {};
    return planned(old,output);
}
Plan plan_erase(std::size_t old,std::size_t slots,std::span<const std::size_t> indices) noexcept {
    if(!old_shape(old)||!slots_shape(slots)||indices.empty()||indices.size()>store::maximum_edits)return {};
    for(std::size_t i=0U;i<indices.size();++i)
        if(indices[i]>=slots||(i!=0U&&indices[i]<=indices[i-1U]))return {};
    return planned(old,0U,true);
}
Plan plan_close() noexcept{return planned(0U,0U,true);}
Status check_ceiling(Plan plan,std::size_t ceiling) noexcept {
    if(plan.status!=Status::planned)return Status::request;
    if(ceiling>store::maximum_stage||ceiling<plan.stage)return Status::stage;
    return Status::planned;
}
PressureStoreV1::PressureStoreV1(std::unique_ptr<store::StoreV1> owner,Policy policy,Cursor cursor) noexcept
    :owner_(std::move(owner)),policy_(policy),cursor_(cursor){}
Creation PressureStoreV1::create(std::size_t slots,std::size_t retained,Policy policy,Sample sample,
                                 std::uint64_t now,const std::atomic_bool& stop) noexcept {
    if(!valid_policy(policy))return {{Status::configuration},{}};
    auto receipt=plan_receipt(plan_create(slots,retained),store::maximum_stage);
    if(receipt.status!=Status::planned)return {receipt,{}};
    if(stopped(stop)){receipt.status=Status::cancelled;return {receipt,{}};}
    const auto decision=evaluate(policy,{},sample,now,receipt.charge);
    receipt.status=decision.status;receipt.consumed=decision.consumed;
    if(decision.consumed)receipt.sequence=decision.cursor.sequence;
    if(receipt.status!=Status::admitted)return {receipt,{}};
    if(stopped(stop)){receipt.status=Status::cancelled;return {receipt,{}};}
    auto child=store::StoreV1::create(slots,retained);
    receipt.child_invoked=true;receipt.child=child.status;
    if(child.status!=store::Status::created||!child.owner){
        receipt.status=failure(child.status)&&!child.owner?Status::child_result:Status::quarantined;
        return {receipt,{}};
    }
    auto owner=std::unique_ptr<PressureStoreV1>{new(std::nothrow) PressureStoreV1(std::move(child.owner),policy,decision.cursor)};
    if(!owner){receipt.status=Status::allocation;return {receipt,{}};}
    if(stopped(stop)){receipt.status=Status::cancelled;return {receipt,{}};}
    receipt.status=Status::child_result;
    return {receipt,std::move(owner)};
}
Status PressureStoreV1::ready(std::uint64_t generation,store::Info& info) noexcept {
    if(quarantined_||!owner_)return Status::quarantined;
    info=owner_->observe();
    if(info.status!=store::Status::observed){
        if(info.status==store::Status::busy)return Status::busy;
        quarantined_=true;return Status::quarantined;
    }
    if(!info.ready||info.closed)return Status::state;
    if(info.generation!=generation)return Status::stale_generation;
    if(!old_shape(info.named_retained)||!slots_shape(info.slots)){
        quarantined_=true;return Status::quarantined;
    }
    return Status::planned;
}
Observation PressureStoreV1::observe() noexcept {
    const Lock lock(busy_);
    if(!lock.held())return {Status::busy};
    if(quarantined_||!owner_)return {Status::quarantined};
    const auto info=owner_->observe();
    if(info.status==store::Status::observed)return {Status::child_result,info,cursor_};
    if(info.status==store::Status::busy)return {Status::busy};
    quarantined_=true;return {Status::quarantined};
}
SlotObservation PressureStoreV1::slot_info(std::uint64_t generation,std::size_t index) noexcept {
    const Lock lock(busy_);
    if(!lock.held())return {Status::busy};
    store::Info info{};
    const auto status=ready(generation,info);
    if(status!=Status::planned)return {status};
    if(index>=info.slots)return {Status::request};
    const auto result=owner_->slot_info(generation,index);
    if(result.status==store::Status::observed||(failure(result.status)&&result.status!=store::Status::record))return {Status::child_result,result};
    quarantined_=true;return {Status::quarantined};
}
Receipt PressureStoreV1::admit(Plan plan,std::size_t ceiling,Sample sample,std::uint64_t now,
                               const std::atomic_bool& stop) noexcept {
    auto receipt=plan_receipt(plan,ceiling);
    if(receipt.status!=Status::planned)return receipt;
    if(stopped(stop)){receipt.status=Status::cancelled;return receipt;}
    const auto decision=evaluate(policy_,cursor_,sample,now,receipt.charge);
    receipt.status=decision.status;receipt.consumed=decision.consumed;
    if(decision.consumed){cursor_=decision.cursor;receipt.sequence=cursor_.sequence;}
    if(receipt.status==Status::admitted&&stopped(stop))receipt.status=Status::cancelled;
    return receipt;
}
void PressureStoreV1::finish(Receipt& receipt,store::Status result,store::Status positive) noexcept {
    receipt.child_invoked=true;receipt.child=result;
    if(result==positive||(failure(result)&&result!=store::Status::record)){receipt.status=Status::child_result;return;}
    quarantined_=true;receipt.status=Status::quarantined;
}
Mutation PressureStoreV1::apply(std::uint64_t generation,std::span<const store::Edit> edits,
                               std::size_t ceiling,Sample sample,std::uint64_t now,
                               const std::atomic_bool& stop) noexcept {
    return mutate(generation,edits,{},false,ceiling,sample,now,stop);
}
Mutation PressureStoreV1::recover(std::uint64_t generation,std::span<const store::RecoveryEdit> edits,
                                 std::size_t ceiling,Sample sample,std::uint64_t now,
                                 const std::atomic_bool& stop) noexcept {
    return mutate(generation,{},edits,true,ceiling,sample,now,stop);
}
Mutation PressureStoreV1::mutate(std::uint64_t generation,std::span<const store::Edit> edits,
                                 std::span<const store::RecoveryEdit> recovery,bool importing,
                                 std::size_t ceiling,Sample sample,std::uint64_t now,
                                 const std::atomic_bool& stop) noexcept {
    const auto count=importing?recovery.size():edits.size();
    if(count==0U||count>store::maximum_edits||(importing?!edits.empty():!recovery.empty()))return {{Status::request},{}};
    const auto self=bytes_of(*this),cancel=bytes_of(stop);
    const auto descriptors=importing?std::as_bytes(recovery):std::as_bytes(edits);
    if(intersects(self,cancel)||intersects(self,descriptors)||intersects(cancel,descriptors))return {{Status::alias},{}};
    std::array<ShapeEdit,store::maximum_edits> shape{};
    std::array<View,store::maximum_edits> inputs{};
    for(std::size_t i=0U;i<count;++i){
        if(importing){
            const auto& e=recovery[i];
            inputs[i]=e.wire;
            shape[i]={e.index,e.change,e.expected.logical,e.expected.body,e.wire.size(),static_cast<std::uint32_t>(e.expected.codec)};
            if(e.change==store::Change::erase&&e.expected!=store::Meta{})return {{Status::request},{}};
        }else{
            const auto& e=edits[i];
            inputs[i]=e.source;shape[i]={e.index,e.change,e.source.size(),0U,0U,0U};
        }
        if(intersects(inputs[i],self)||intersects(inputs[i],cancel)||intersects(inputs[i],descriptors))return {{Status::alias},{}};
        for(std::size_t j=0U;j<i;++j)if(intersects(inputs[i],inputs[j]))return {{Status::alias},{}};
    }
    const Lock lock(busy_);
    if(!lock.held())return {{Status::busy},{}};
    store::Info info{};const auto state=ready(generation,info);
    if(state!=Status::planned)return {{state},{}};
    if(generation==serial_max)return {{Status::state},{}};
    const auto plan=plan_mutate(info.named_retained,info.slots,std::span<const ShapeEdit>{shape}.first(count),importing);
    auto receipt=admit(plan,ceiling,sample,now,stop);
    if(receipt.status!=Status::admitted)return {receipt,{}};
    const auto result=importing?owner_->recover(generation,recovery,receipt.stage,stop):
                                owner_->apply(generation,edits,receipt.stage,stop);
    finish(receipt,result.status,store::Status::committed);
    return {receipt,result};
}
Receipt PressureStoreV1::read_into(std::uint64_t generation,std::size_t index,std::size_t offset,
                                   Mutable output,std::size_t ceiling,Sample sample,std::uint64_t now,
                                   const std::atomic_bool& stop) noexcept {
    return read_or_export(generation,index,offset,output,false,ceiling,sample,now,stop);
}
BatchRead PressureStoreV1::read_batch_into(std::uint64_t generation,
    std::span<const store::ReadRange> ranges,Mutable output,std::size_t ceiling,
    Sample sample,std::uint64_t now,const std::atomic_bool& stop) noexcept {
    if(ranges.empty()||ranges.size()>store::maximum_batch_ranges||output.empty()||
       output.size()>store::maximum_batch_output)return {{Status::request},{}};
    const auto self=bytes_of(*this),cancel=bytes_of(stop),descriptors=std::as_bytes(ranges);
    if(intersects(self,cancel)||intersects(self,descriptors)||intersects(self,output)||
       intersects(cancel,descriptors)||intersects(cancel,output)||intersects(descriptors,output))
        return {{Status::alias},{}};
    const Lock lock(busy_);
    if(!lock.held())return {{Status::busy},{}};
    store::Info initial{};
    const auto state=ready(generation,initial);
    if(state!=Status::planned)return {{state},{}};
    if(stopped(stop))return {{Status::cancelled},{}};
    const auto measured=owner_->measure_read_batch(generation,ranges,output,stop);
    if(measured.status!=store::Status::observed){
        switch(measured.status){
        case store::Status::busy:return {{Status::busy,measured.status},{}};
        case store::Status::cancelled:return {{Status::cancelled,measured.status},{}};
        case store::Status::overlap:return {{Status::alias,measured.status},{}};
        case store::Status::extent:case store::Status::sequence:case store::Status::empty:
            return {{Status::request,measured.status},{}};
        default:
            quarantined_=true;return {{Status::quarantined,measured.status},{}};
        }
    }
    const auto quarantine=[this]() noexcept {
        quarantined_=true;return BatchRead{{Status::quarantined},{}};
    };
    if(measured.owner!=initial||measured.count!=ranges.size()||measured.output!=output.size())
        return quarantine();
    std::array<store::ReadShape,store::maximum_batch_ranges> shape{};
    for(std::size_t i=0U;i<store::maximum_batch_ranges;++i){
        const auto slot=measured.metadata[i];
        if(i>=measured.count){
            if(measured.request[i]!=store::ReadRange{}||slot!=store::SlotInfo{})return quarantine();
            continue;
        }
        const auto request=ranges[i];
        if(measured.request[i]!=request||slot.status!=store::Status::observed||
           slot.index!=request.index||slot.revision==0U||slot.revision>generation||
           slot.meta.logical==0U||slot.meta.logical>codec::maximum||
           slot.meta.body==0U||slot.meta.body>slot.meta.logical||
           static_cast<std::uint32_t>(slot.meta.codec)>static_cast<std::uint32_t>(codec::Codec::jr_tail)||
           slot.wire_bytes!=codec::fixed+slot.meta.body)return quarantine();
        shape[i]={request.index,slot.meta.logical,request.offset,request.size};
    }
    const auto declared=plan_batch_read_declared(initial.named_retained,initial.slots,
        std::span<const store::ReadShape>{shape}.first(measured.count),output.size(),ceiling);
    if(declared.state==BatchGeometryState::geometry||declared.state==BatchGeometryState::global_charge||
       declared.stage!=measured.required_stage||declared.count!=measured.count||
       declared.output!=measured.output||declared.logical!=measured.logical||
       declared.maximum_logical!=measured.maximum_logical)return quarantine();
    const Plan pressure_plan{Status::planned,declared.stage,declared.charge,declared.caller,false};
    auto receipt=admit(pressure_plan,ceiling,sample,now,stop);
    if(receipt.status!=Status::admitted)return {receipt,{}};
    batch_admission_probe(stop);
    if(stopped(stop)){receipt.status=Status::cancelled;return {receipt,{}};}
    // The exact owned child repeats the plan and all aliases before work and
    // publishes only once after complete private cold verification. No
    // fallible wrapper validation or new cancellation decision after success.
    const auto result=owner_->read_batch_into(generation,ranges,output,measured,
                                               measured.required_stage,stop);
    receipt.child_invoked=true;receipt.child=result.status;
    if(result.status==store::Status::restored){
        receipt.status=Status::child_result;return {receipt,result};
    }
    const bool known=result.status==store::Status::busy||result.status==store::Status::allocation||
        result.status==store::Status::codec_failed||result.status==store::Status::cancelled;
    if(known&&result.plan==store::BatchReadPlan{}&&result.verified==0U&&result.written==0U){
        receipt.status=Status::child_result;return {receipt,result};
    }
    quarantined_=true;receipt.status=Status::quarantined;return {receipt,{}};
}
#if defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE)
PressureStoreV1::BusyBatchControl PressureStoreV1::busy_read_batch_for_test(std::uint64_t generation,
    std::span<const store::ReadRange> ranges,Mutable output,std::size_t ceiling,
    Sample sample,std::uint64_t now,const std::atomic_bool& stop) noexcept {
    const Lock lock(busy_);
    if(!lock.held())return {false,{{Status::busy},{}}};
    return {true,read_batch_into(generation,ranges,output,ceiling,sample,now,stop)};
}
#endif
Receipt PressureStoreV1::export_wire(std::uint64_t generation,std::size_t index,Mutable output,
                                     std::size_t ceiling,Sample sample,std::uint64_t now,
                                     const std::atomic_bool& stop) noexcept {
    return read_or_export(generation,index,0U,output,true,ceiling,sample,now,stop);
}
Receipt PressureStoreV1::read_or_export(std::uint64_t generation,std::size_t index,std::size_t offset,
                                       Mutable output,bool exporting,std::size_t ceiling,Sample sample,
                                       std::uint64_t now,const std::atomic_bool& stop) noexcept {
    const auto self=bytes_of(*this),cancel=bytes_of(stop);
    if(intersects(self,cancel)||intersects(self,output)||intersects(cancel,output))return {Status::alias};
    if(output.empty())return {Status::request};
    const Lock lock(busy_);
    if(!lock.held())return {Status::busy};
    store::Info info{};const auto state=ready(generation,info);
    if(state!=Status::planned)return {state};
    if(index>=info.slots)return {Status::request};
    if(stopped(stop))return {Status::cancelled};
    const auto slot=owner_->slot_info(generation,index);
    if(slot.status!=store::Status::observed){
        if(failure(slot.status)&&slot.status!=store::Status::record)return {Status::request,slot.status};
        quarantined_=true;return {Status::quarantined,slot.status};
    }
    if(slot.index!=index||slot.revision==0U||slot.revision>generation||slot.meta.logical==0U||
       slot.meta.logical>codec::maximum||slot.meta.body==0U||slot.meta.body>slot.meta.logical||
       slot.wire_bytes!=codec::fixed+slot.meta.body){
        quarantined_=true;return {Status::quarantined};
    }
    const auto plan=exporting?plan_export(info.named_retained,slot.wire_bytes,output.size()):
                              plan_read(info.named_retained,slot.meta.logical,offset,output.size());
    auto receipt=admit(plan,ceiling,sample,now,stop);
    if(receipt.status!=Status::admitted)return receipt;
    const auto result=exporting?owner_->export_wire(generation,index,output,receipt.stage,stop):
                                owner_->read_into(generation,index,offset,output,receipt.stage,stop);
    finish(receipt,result,exporting?store::Status::exported:store::Status::restored);
    return receipt;
}
Mutation PressureStoreV1::erase(std::uint64_t generation,std::span<const std::size_t> indices,
                               std::size_t ceiling,const std::atomic_bool& stop) noexcept {
    if(indices.empty()||indices.size()>store::maximum_edits)return {{Status::request},{}};
    const auto self=bytes_of(*this),cancel=bytes_of(stop),descriptors=std::as_bytes(indices);
    if(intersects(self,cancel)||intersects(self,descriptors)||intersects(cancel,descriptors))return {{Status::alias},{}};
    const Lock lock(busy_);
    if(!lock.held())return {{Status::busy},{}};
    store::Info info{};const auto state=ready(generation,info);
    if(state!=Status::planned)return {{state},{}};
    if(generation==serial_max)return {{Status::state},{}};
    auto receipt=plan_receipt(plan_erase(info.named_retained,info.slots,indices),ceiling);
    if(receipt.status!=Status::planned)return {receipt,{}};
    if(stopped(stop)){receipt.status=Status::cancelled;return {receipt,{}};}
    std::array<store::Edit,store::maximum_edits> edits{};
    for(std::size_t i=0U;i<indices.size();++i)edits[i]={indices[i],store::Change::erase,{}};
    const auto result=owner_->apply(generation,std::span<const store::Edit>{edits}.first(indices.size()),receipt.stage,stop);
    finish(receipt,result.status,store::Status::committed);
    return {receipt,result};
}
Receipt PressureStoreV1::close(std::uint64_t generation,const std::atomic_bool& stop) noexcept {
    if(intersects(bytes_of(*this),bytes_of(stop)))return {Status::alias};
    const Lock lock(busy_);
    if(!lock.held())return {Status::busy};
    store::Info info{};const auto state=ready(generation,info);
    if(state!=Status::planned)return {state};
    auto receipt=plan_receipt(plan_close(),0U);
    if(stopped(stop)){receipt.status=Status::cancelled;return receipt;}
    const auto result=owner_->close(generation);
    finish(receipt,result,store::Status::closed);
    return receipt;
}
} // namespace flitz::research::private_v1_pressure
