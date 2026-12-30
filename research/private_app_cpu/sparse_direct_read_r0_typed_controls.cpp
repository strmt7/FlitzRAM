// Original private synthetic direct-read relation controls, no owning native/store attempt.
// Exact independently frozen scalar receipts; no fabricated actual provider result.
#include "volatile_sparse_volume_direct_read_r0.hpp"
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE) || defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE) || defined(FLITZ_PRIVATE_V1_VOLUME_TEST_PROBE)
#error Sparse direct relation uses the no-probe owner source.
#endif
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>

namespace {
namespace v=flitz::research::private_v1_sparse_volume_direct;
namespace p=v::p;
namespace s=v::s;
enum class Tri {na,no,yes};
enum class Canary {retained,changed,not_applicable};
enum class Successor {existing,close_only,held};
struct Result {
 v::Status status{v::Status::state};
 v::Phase phase{v::Phase::open};
 std::uint64_t generation{};
 std::size_t raw{},parent{},child{},direct{},batch{},parentOnly{};
 bool childInvoked{},published{};
 std::size_t written{};
 Canary canary{Canary::retained};
 bool ownerKnown{true},cursorKnown{true};
 Successor successor{Successor::existing};
 bool operator==(const Result&) const noexcept=default;
};
struct Control {
 const char* id;
 v::Op op;
 std::uint64_t generation,current,offset;
 std::size_t size,pages,ranges;
 bool stopBefore;
 std::uint64_t rawBefore;
 bool stopParent,repeatBefore;
 Tri repeatAfter,finalStop;
 bool hasReceipt;
 p::Receipt receipt;
 Result expected;
};
struct GeometryCase {
 std::size_t size,offset,logical,named,oldStage,oldCaller,oldCharge,directStage,
             directCaller,directCharge,parentCharge,oldMinimum,directMinimum,difference;
 bool parentBroadening;
};
struct Threshold {
 const char* id;
 p::Sample sample;
 std::uint64_t now;
 p::Cursor parent,child;
 p::Status parentResult;
 std::size_t parentConsumed,directCall,childConsumed;
 p::Status directOnly;
 bool unchanged;
};
constexpr std::array<GeometryCase,5> geometry_cases{{
 GeometryCase{512u,0u,65536u,281032u,10478340u,544u,10544420u,10477828u,512u,10543876u,10544420u,1086383396u,1086382852u,544u,false},
 GeometryCase{512u,65024u,65536u,281032u,10478340u,544u,10544420u,10477828u,512u,10543876u,10544420u,1086383396u,1086382852u,544u,false},
 GeometryCase{4096u,0u,65536u,281032u,10481924u,4128u,10551588u,10477828u,4096u,10547460u,10551588u,1086390564u,1086386436u,4128u,false},
 GeometryCase{4096u,61440u,65536u,281032u,10481924u,4128u,10551588u,10477828u,4096u,10547460u,10551588u,1086390564u,1086386436u,4128u,false},
 GeometryCase{65536u,0u,65536u,281032u,10543364u,65568u,10674468u,10477828u,65536u,10608900u,10674468u,1086513444u,1086447876u,65568u,false}
}};
constexpr std::array<Threshold,8> thresholds{{
 Threshold{"EXACT",p::Sample{p::Level::clear,8u,8000u,1086390564ULL,1086390564ULL},8002u,p::Cursor{7u,7000u,7002u},p::Cursor{7u,7000u,7002u},p::Status::admitted,1u,1u,1u,p::Status::admitted,true},
 Threshold{"PHYS_ONE_BELOW",p::Sample{p::Level::clear,8u,8000u,1086390563ULL,1086390564ULL},8002u,p::Cursor{7u,7000u,7002u},p::Cursor{7u,7000u,7002u},p::Status::physical,1u,0u,0u,p::Status::admitted,true},
 Threshold{"COMMIT_ONE_BELOW",p::Sample{p::Level::clear,8u,8000u,1086390564ULL,1086390563ULL},8002u,p::Cursor{7u,7000u,7002u},p::Cursor{7u,7000u,7002u},p::Status::commit,1u,0u,0u,p::Status::admitted,true},
 Threshold{"DIRECT_ONLY_PHYS",p::Sample{p::Level::clear,8u,8000u,1086386436ULL,1086390564ULL},8002u,p::Cursor{7u,7000u,7002u},p::Cursor{7u,7000u,7002u},p::Status::physical,1u,0u,0u,p::Status::admitted,true},
 Threshold{"DIRECT_ONLY_COMMIT",p::Sample{p::Level::clear,8u,8000u,1086390564ULL,1086386436ULL},8002u,p::Cursor{7u,7000u,7002u},p::Cursor{7u,7000u,7002u},p::Status::commit,1u,0u,0u,p::Status::admitted,true},
 Threshold{"DIRECT_ONLY_BOTH",p::Sample{p::Level::clear,8u,8000u,1086386436ULL,1086386436ULL},8002u,p::Cursor{7u,7000u,7002u},p::Cursor{7u,7000u,7002u},p::Status::physical,1u,0u,0u,p::Status::admitted,true},
 Threshold{"PRESSURE",p::Sample{p::Level::pressure,8u,8000u,1086390564ULL,1086390564ULL},8002u,p::Cursor{7u,7000u,7002u},p::Cursor{7u,7000u,7002u},p::Status::pressure,1u,0u,0u,p::Status::pressure,true},
 Threshold{"UNAVAILABLE",p::Sample{p::Level::unavailable,8u,8000u,1086390564ULL,1086390564ULL},8002u,p::Cursor{7u,7000u,7002u},p::Cursor{7u,7000u,7002u},p::Status::pressure,1u,0u,0u,p::Status::pressure,true}
}};
constexpr std::array<Control,29> controls{{
 Control{"P01",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::yes,Tri::no,true,p::Receipt{p::Status::child_result,s::Status::restored,10477828u,10547460u,8u,true,true,false},
  Result{v::Status::restored,v::Phase::open,2u,1u,1u,1u,1u,0u,0u,true,true,4096u,Canary::changed,true,true,Successor::existing}},
 Control{"P02",v::Op::read,2u,2u,0u,65536u,1u,1u,false,7u,false,true,Tri::yes,Tri::no,true,p::Receipt{p::Status::child_result,s::Status::restored,10477828u,10608900u,8u,true,true,false},
  Result{v::Status::restored,v::Phase::open,2u,1u,1u,1u,1u,0u,0u,true,true,65536u,Canary::changed,true,true,Successor::existing}},
 Control{"P03",v::Op::read,2u,2u,0u,4096u,1u,0u,false,7u,false,true,Tri::na,Tri::no,false,p::Receipt{},
  Result{v::Status::restored,v::Phase::open,2u,1u,1u,0u,0u,0u,1u,false,true,4096u,Canary::changed,true,true,Successor::existing}},
 Control{"P04",v::Op::read,2u,2u,63488u,4096u,2u,1u,false,7u,false,true,Tri::yes,Tri::no,false,p::Receipt{},
  Result{v::Status::restored,v::Phase::open,2u,1u,1u,1u,0u,1u,0u,true,true,4096u,Canary::changed,true,true,Successor::existing}},
 Control{"P05",v::Op::read,2u,2u,63488u,4096u,2u,2u,false,7u,false,true,Tri::yes,Tri::no,false,p::Receipt{},
  Result{v::Status::restored,v::Phase::open,2u,1u,1u,1u,0u,1u,0u,true,true,4096u,Canary::changed,true,true,Successor::existing}},
 Control{"P06",v::Op::write,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::yes,Tri::na,false,p::Receipt{},
  Result{v::Status::committed,v::Phase::open,3u,2u,2u,2u,0u,1u,0u,true,false,0u,Canary::not_applicable,true,true,Successor::existing}},
 Control{"K01",v::Op::read,1u,2u,0u,4096u,1u,1u,false,7u,false,false,Tri::na,Tri::na,false,p::Receipt{},
  Result{v::Status::stale,v::Phase::open,2u,0u,0u,0u,0u,0u,0u,false,false,0u,Canary::retained,true,true,Successor::existing}},
 Control{"K02",v::Op::read,2u,2u,0u,4096u,1u,1u,true,7u,false,false,Tri::na,Tri::na,false,p::Receipt{},
  Result{v::Status::cancelled,v::Phase::open,2u,0u,0u,0u,0u,0u,0u,false,false,0u,Canary::retained,true,true,Successor::existing}},
 Control{"K03",v::Op::read,2u,2u,0u,4096u,1u,1u,false,v::serial_max,false,false,Tri::na,Tri::na,false,p::Receipt{},
  Result{v::Status::sequence_exhausted,v::Phase::failed_known,2u,0u,0u,0u,0u,0u,0u,false,false,0u,Canary::retained,true,true,Successor::close_only}},
 Control{"K04",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,true,true,Tri::na,Tri::na,false,p::Receipt{},
  Result{v::Status::cancelled,v::Phase::open,2u,1u,1u,0u,0u,0u,0u,false,false,0u,Canary::retained,true,true,Successor::existing}},
 Control{"K05",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::yes,Tri::na,true,p::Receipt{p::Status::cancelled,s::Status::record,0u,0u,0u,false,false,false},
  Result{v::Status::cancelled,v::Phase::open,2u,1u,1u,0u,1u,0u,0u,false,false,0u,Canary::retained,true,true,Successor::existing}},
 Control{"K06",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::yes,Tri::na,true,p::Receipt{p::Status::cancelled,s::Status::record,10477828u,10547460u,0u,false,false,false},
  Result{v::Status::cancelled,v::Phase::open,2u,1u,1u,0u,1u,0u,0u,false,false,0u,Canary::retained,true,true,Successor::existing}},
 Control{"K07",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::yes,Tri::na,true,p::Receipt{p::Status::cancelled,s::Status::record,10477828u,10547460u,8u,true,false,false},
  Result{v::Status::cancelled,v::Phase::open,2u,1u,1u,1u,1u,0u,0u,false,false,0u,Canary::retained,true,true,Successor::existing}},
 Control{"K08",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::yes,Tri::na,true,p::Receipt{p::Status::child_result,s::Status::allocation,10477828u,10547460u,8u,true,true,false},
  Result{v::Status::child_allocation,v::Phase::open,2u,1u,1u,1u,1u,0u,0u,true,false,0u,Canary::retained,true,true,Successor::existing}},
 Control{"K09",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::yes,Tri::na,true,p::Receipt{p::Status::child_result,s::Status::codec_failed,10477828u,10547460u,8u,true,true,false},
  Result{v::Status::child_codec_failed,v::Phase::open,2u,1u,1u,1u,1u,0u,0u,true,false,0u,Canary::retained,true,true,Successor::existing}},
 Control{"K10",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::yes,Tri::na,true,p::Receipt{p::Status::child_result,s::Status::cancelled,10477828u,10547460u,8u,true,true,false},
  Result{v::Status::cancelled,v::Phase::open,2u,1u,1u,1u,1u,0u,0u,true,false,0u,Canary::retained,true,true,Successor::existing}},
 Control{"K11",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::yes,Tri::yes,true,p::Receipt{p::Status::child_result,s::Status::restored,10477828u,10547460u,8u,true,true,false},
  Result{v::Status::cancelled,v::Phase::open,2u,1u,1u,1u,1u,0u,0u,true,false,0u,Canary::retained,true,true,Successor::existing}},
 Control{"U01",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::na,Tri::na,true,p::Receipt{p::Status::child_result,s::Status::restored,10477829u,10547460u,8u,true,true,false},
  Result{v::Status::held,v::Phase::held,2u,1u,1u,0u,1u,0u,0u,true,false,0u,Canary::retained,false,false,Successor::held}},
 Control{"U02",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::na,Tri::na,true,p::Receipt{p::Status::child_result,s::Status::restored,10477828u,10547461u,8u,true,true,false},
  Result{v::Status::held,v::Phase::held,2u,1u,1u,0u,1u,0u,0u,true,false,0u,Canary::retained,false,false,Successor::held}},
 Control{"U03",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::na,Tri::na,true,p::Receipt{p::Status::child_result,s::Status::restored,10477828u,10547460u,9u,true,true,false},
  Result{v::Status::held,v::Phase::held,2u,1u,1u,0u,1u,0u,0u,true,false,0u,Canary::retained,false,false,Successor::held}},
 Control{"U04",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::na,Tri::na,true,p::Receipt{p::Status::child_result,s::Status::restored,10477828u,10547460u,0u,false,true,false},
  Result{v::Status::held,v::Phase::held,2u,1u,1u,0u,1u,0u,0u,true,false,0u,Canary::retained,false,false,Successor::held}},
 Control{"U05",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::na,Tri::na,true,p::Receipt{p::Status::child_result,s::Status::restored,10477828u,10547460u,8u,true,false,false},
  Result{v::Status::held,v::Phase::held,2u,1u,1u,1u,1u,0u,0u,false,false,0u,Canary::retained,false,false,Successor::held}},
 Control{"U06",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::na,Tri::na,true,p::Receipt{p::Status::quarantined,s::Status::record,10477828u,10547460u,8u,true,true,false},
  Result{v::Status::held,v::Phase::held,2u,1u,1u,1u,1u,0u,0u,true,false,0u,Canary::retained,false,false,Successor::held}},
 Control{"U07",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::na,Tri::na,true,p::Receipt{p::Status::busy,s::Status::record,0u,0u,0u,false,false,false},
  Result{v::Status::held,v::Phase::held,2u,1u,1u,0u,1u,0u,0u,false,false,0u,Canary::retained,false,false,Successor::held}},
 Control{"U08",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::na,Tri::na,true,p::Receipt{p::Status::cancelled,s::Status::record,0u,0u,8u,false,false,false},
  Result{v::Status::held,v::Phase::held,2u,1u,1u,0u,1u,0u,0u,false,false,0u,Canary::retained,false,false,Successor::held}},
 Control{"U09",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::na,Tri::na,true,p::Receipt{p::Status::child_result,s::Status::restored,10477828u,10547460u,8u,true,true,true},
  Result{v::Status::held,v::Phase::held,2u,1u,1u,0u,1u,0u,0u,true,false,0u,Canary::retained,false,false,Successor::held}},
 Control{"U10",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::na,Tri::na,true,p::Receipt{p::Status::child_result,s::Status::record,10477828u,10547460u,8u,true,true,false},
  Result{v::Status::held,v::Phase::held,2u,1u,1u,1u,1u,0u,0u,true,false,0u,Canary::retained,false,false,Successor::held}},
 Control{"U11",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::no,Tri::na,true,p::Receipt{p::Status::child_result,s::Status::allocation,10477828u,10547460u,8u,true,true,false},
  Result{v::Status::held,v::Phase::held,2u,1u,1u,1u,1u,0u,0u,true,false,0u,Canary::retained,false,false,Successor::held}},
 Control{"U12",v::Op::read,2u,2u,0u,4096u,1u,1u,false,7u,false,true,Tri::no,Tri::na,true,p::Receipt{p::Status::child_result,s::Status::restored,10477828u,10547460u,8u,true,true,false},
  Result{v::Status::held,v::Phase::held,2u,1u,1u,1u,1u,0u,0u,true,false,0u,Canary::retained,false,false,Successor::held}}
}};
constexpr std::size_t anchor=281032u;
constexpr p::Sample admitted_sample{p::Level::clear,8u,8000u,2147483648ULL,2147483648ULL};
constexpr p::Cursor old_cursor{7u,7000u,7002u};
constexpr std::uint64_t now=8002u;
static_assert(v::policy.reserve==1075838976ULL&&v::policy.max_charge==49377464u&&
              v::policy.max_age_ms==100u&&p::wrapper_named==65536u&&v::c::decode_named==10131260u);
[[nodiscard]] p::BatchGeometry old_plan(std::size_t offset,std::size_t size) noexcept {
 const std::array<s::ReadShape,1> shapes{{{0u,v::page,offset,size}}};
 return p::plan_batch_read_declared(anchor,v::slots,shapes,size,s::maximum_stage);
}
[[nodiscard]] bool geometry_checks() noexcept {
 for(const auto& row:geometry_cases){
  const auto b=old_plan(row.offset,row.size);
  const auto d=p::plan_read(row.named,row.logical,row.offset,row.size);
  if(b.state!=p::BatchGeometryState::planned||b.count!=1u||b.logical!=row.logical||
     b.output!=row.size||b.maximum_logical!=row.logical||
     b.stage!=row.oldStage||b.caller!=row.oldCaller||b.charge!=row.oldCharge||
     d.status!=p::Status::planned||d.retiring||d.stage!=row.directStage||
     d.caller!=row.directCaller||d.charge!=row.directCharge||
     b.charge!=row.parentCharge||v::policy.reserve+b.charge!=row.oldMinimum||
     v::policy.reserve+d.charge!=row.directMinimum||
     b.charge<d.charge||b.charge-d.charge!=row.difference||row.parentBroadening||
     row.named!=anchor)return false;
 }
 return true;
}
[[nodiscard]] bool threshold_checks() noexcept {
 const auto b=old_plan(0u,4096u);const auto d=p::plan_read(anchor,v::page,0u,4096u);
 if(b.state!=p::BatchGeometryState::planned||d.status!=p::Status::planned)return false;
 for(const auto& row:thresholds){
  const auto parent=p::evaluate(v::policy,row.parent,row.sample,row.now,b.charge);
  const auto hypothetical=p::evaluate(v::policy,row.child,row.sample,row.now,d.charge);
  const auto child_call=static_cast<std::size_t>(parent.status==p::Status::admitted);
  const auto child_credit=child_call*static_cast<std::size_t>(hypothetical.consumed&&hypothetical.status==p::Status::admitted);
  if(!row.unchanged||parent.status!=row.parentResult||hypothetical.status!=row.directOnly||
     static_cast<std::size_t>(parent.consumed)!=row.parentConsumed||
     child_call!=row.directCall||child_credit!=row.childConsumed)return false;
 }
 return true;
}
[[nodiscard]] Result held(Result r) noexcept {
 r.status=v::Status::held;r.phase=v::Phase::held;r.ownerKnown=false;r.cursorKnown=false;
 r.successor=Successor::held;return r;
}
// No actual owner is constructed here. Unchanged paths are typed projections
// only; the candidate's actual two matched workloads exercise maintained
// owner transitions. The direct join itself is the exact candidate helper.
[[nodiscard]] bool evaluate(const Control& row,Result& r) noexcept {
 r.generation=row.current;
 if(row.op==v::Op::write)r.canary=Canary::not_applicable;
 if(row.generation!=row.current){
  if(row.repeatBefore||row.hasReceipt)return false;
  r.status=v::Status::stale;return true;
 }
 const auto g=v::detail::geometry(row.offset,row.size);
 if(!g.present||g.pages!=row.pages||row.ranges>row.pages)return false;
 if(row.stopBefore){
  if(row.repeatBefore||row.hasReceipt)return false;
  r.status=v::Status::cancelled;return true;
 }
 if(!v::detail::sequence_available(row.rawBefore)){
  if(row.repeatBefore||row.hasReceipt)return false;
  r.status=v::Status::sequence_exhausted;r.phase=v::Phase::failed_known;
  r.successor=Successor::close_only;return true;
 }
 if(!row.repeatBefore)return false;
 r.raw=r.parent=1u;
 if(row.stopParent){
  if(row.hasReceipt)return false;
  r.status=v::Status::cancelled;return true;
 }
 if(row.op==v::Op::write){
  if(v::detail::direct_eligible(row.op,g,row.ranges)||row.hasReceipt||
     row.repeatAfter!=Tri::yes||row.finalStop!=Tri::na||row.ranges!=1u)return false;
  r.status=v::Status::committed;++r.generation;r.raw=r.parent=r.child=2u;
  r.batch=1u;r.childInvoked=true;return true;
 }
 if(!v::detail::direct_eligible(row.op,g,row.ranges)){
  if(row.hasReceipt)return false;
  if(row.ranges==0u){if(row.repeatAfter!=Tri::na)return false;r.parentOnly=1u;}
  else{if(row.repeatAfter!=Tri::yes)return false;r.batch=r.child=1u;r.childInvoked=true;}
  if(row.finalStop!=Tri::no)return false;
  r.status=v::Status::restored;r.published=true;r.written=row.size;r.canary=Canary::changed;
  return true;
 }
 if(!row.hasReceipt)return false;
 const auto b=old_plan(row.offset,row.size);
 const auto plan=p::plan_read(anchor,v::page,row.offset,row.size);
 if(b.state!=p::BatchGeometryState::planned||plan.status!=p::Status::planned||
    plan.charge>b.charge)return false;
 const auto parent=p::evaluate(v::policy,old_cursor,admitted_sample,now,b.charge);
 const auto child=p::evaluate(v::policy,old_cursor,admitted_sample,now,plan.charge);
 if(parent.status!=p::Status::admitted||!parent.consumed)return false;
 r.direct=1u;r.childInvoked=row.receipt.child_invoked;
 const auto joined=v::detail::join_direct(row.receipt,plan,child);
 r.child=static_cast<std::size_t>(joined.consumed);
 if(!joined.repeat){
  if(row.repeatAfter!=Tri::na||row.finalStop!=Tri::na||joined.status!=v::Status::held)return false;
  r=held(r);return true;
 }
 if(row.repeatAfter==Tri::na)return false;
 if(row.repeatAfter==Tri::no){if(row.finalStop!=Tri::na)return false;r=held(r);return true;}
 if(joined.status!=v::Status::observed){
  if(row.finalStop!=Tri::na)return false;
  r.status=joined.status;return true;
 }
 if(row.finalStop==Tri::na)return false;
 if(row.finalStop==Tri::yes){r.status=v::Status::cancelled;return true;}
 r.status=v::Status::restored;r.published=true;r.written=row.size;r.canary=Canary::changed;
 return true;
}
}
int main() {
 if(!geometry_checks()||!threshold_checks())return 78;
 std::size_t positive=0u,known=0u,unknown=0u;
 for(const auto& row:controls){
  Result actual{};
  if(!evaluate(row,actual)||actual!=row.expected){
   if(std::fprintf(stderr,"SPARSE_DIRECT_R0_CONTROL %s\n",row.id)<0)return 79;
   return 78;
  }
  if(actual.status==v::Status::held)++unknown;
  else if(actual.status==v::Status::restored||actual.status==v::Status::committed)++positive;
  else ++known;
 }
 if(positive!=6u||known!=11u||unknown!=12u)return 78;
 if(std::printf("RAM_SPARSE_DIRECT_R0_TYPED PASS geometry=5 threshold=8 directed=29 positive=6 known=11 sticky=12 candidateOwner=NO native=NO\n")<0)return 79;
 return std::fflush(stdout)==0?0:79;
}
