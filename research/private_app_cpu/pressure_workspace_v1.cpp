// Original separate private pressure-admitted V1 workspace controller.
// No direct owner fallback or sample creation; declared caller advisory only.
#include "pressure_workspace_v1.hpp"
#include <algorithm>
#include <functional>
#include <limits>
#include <span>
#include <utility>

namespace flitz::research::private_v1_pressure_workspace {
namespace {
using View=codec::View;
using Op=workspace::Op;
template<class T> View bytes_of(const T& value) noexcept {
    return std::as_bytes(std::span<const T>{&value,1U});
}
bool intersects(View a,View b) noexcept {
    if(a.empty()||b.empty())return false;
    const std::less<const Byte*> less{};
    return less(a.data(),b.data()+b.size())&&less(b.data(),a.data()+a.size());
}
bool stopped(const std::atomic_bool& stop) noexcept {return stop.load(std::memory_order_seq_cst);}
struct Guard final {
    std::atomic_flag& flag;bool held;
    explicit Guard(std::atomic_flag& f) noexcept:flag(f),held(!flag.test_and_set(std::memory_order_acquire)){}
    ~Guard() noexcept{if(held)flag.clear(std::memory_order_release);}
    Guard(const Guard&)=delete;Guard& operator=(const Guard&)=delete;
};
bool needs_sample(Op op) noexcept {
    return op==Op::create||op==Op::put||op==Op::replace||op==Op::read||op==Op::batch;
}
bool absent(const Advisory& a) noexcept {
    return !a.present&&a.sample.level==pressure::Level::unavailable&&a.sample.sequence==0U&&
        a.sample.measured_ms==0U&&a.sample.physical_available==0U&&a.sample.commit_available==0U&&a.now_ms==0U;
}
bool info_shape(const store::Info& i) noexcept {
    if(i.status!=store::Status::observed||!i.ready||i.closed||i.slots!=workspace::slots||
       i.retained_limit!=workspace::retained_limit||i.occupied>workspace::slots||
       i.logical>workspace::max_preview||i.logical<i.occupied||i.logical>i.occupied*workspace::max_each||
       i.named_retained<store::fixed_named+i.occupied*(codec::fixed+1U)||
       i.named_retained>store::fixed_named+i.occupied*workspace::max_wire_each)return false;
    return true;
}
bool slot_shape(const store::SlotInfo& s,std::size_t index,std::uint64_t gen) noexcept {
    if(s.status!=store::Status::observed||s.index!=index||s.revision==0U||s.revision>gen||
       s.meta.logical==0U||s.meta.logical>workspace::max_each||s.meta.body==0U||s.meta.body>s.meta.logical||
       s.wire_bytes!=codec::fixed+s.meta.body||s.wire_bytes>workspace::max_wire_each)return false;
    switch(s.meta.codec) {
    case codec::Codec::raw:return s.meta.body==s.meta.logical;
    case codec::Codec::js:case codec::Codec::jl:case codec::Codec::jt:
    case codec::Codec::jr_literal:case codec::Codec::jr_tail:return s.meta.body<s.meta.logical;
    }
    return false;
}
SlotSummary summary(const store::SlotInfo& s) noexcept {
    return {true,s.revision,s.meta.logical,s.wire_bytes,s.meta.codec};
}
bool plan_exact(pressure::Plan p,std::size_t stage,std::size_t caller,bool retiring=false) noexcept {
    return p.status==pressure::Status::planned&&p.stage==stage&&p.caller==caller&&p.retiring==retiring&&
        p.charge==(retiring?0U:stage+caller+pressure::wrapper_named)&&
        p.stage<=workspace::child_stage_cap&&p.charge<=maximum_put_charge;
}
bool ordinary_child_refusal(store::Status s) noexcept {
    switch(s) {
    case store::Status::cancelled:case store::Status::allocation:case store::Status::codec_failed:
    case store::Status::staging_quota:case store::Status::retained_quota:
    case store::Status::exhausted:return true;
    default:return false;
    }
}
enum class Joined : std::uint8_t { denied, cancelled, child, create_allocation, bad };
enum class AdmissionRoute : std::uint8_t { create, mutate, read, batch };
// READ may stop before its internal slot/plan. BATCH may additionally stop
// within its internal measured plan. Neither form consumes a sample.
constexpr bool early_cancel_receipt(pressure::Receipt r,AdmissionRoute route) noexcept {
    if(r.status!=pressure::Status::cancelled||r.stage!=0U||r.charge!=0U||
       r.sequence!=0U||r.consumed||r.child_invoked||r.retiring)return false;
    return (route==AdmissionRoute::read&&r.child==store::Status::record)||
        (route==AdmissionRoute::batch&&(r.child==store::Status::record||r.child==store::Status::cancelled));
}
constexpr pressure::Receipt early_record{pressure::Status::cancelled};
constexpr pressure::Receipt early_child_cancel{pressure::Status::cancelled,store::Status::cancelled};
static_assert(early_cancel_receipt(early_record,AdmissionRoute::read));
static_assert(early_cancel_receipt(early_record,AdmissionRoute::batch));
static_assert(early_cancel_receipt(early_child_cancel,AdmissionRoute::batch));
static_assert(!early_cancel_receipt(early_child_cancel,AdmissionRoute::read));
static_assert(!early_cancel_receipt(early_record,AdmissionRoute::create));
static_assert(!early_cancel_receipt(early_record,AdmissionRoute::mutate));
static_assert(!early_cancel_receipt(early_child_cancel,AdmissionRoute::create));
static_assert(!early_cancel_receipt(early_child_cancel,AdmissionRoute::mutate));
static_assert(!early_cancel_receipt({pressure::Status::request},AdmissionRoute::read));
static_assert(!early_cancel_receipt({pressure::Status::cancelled,store::Status::record,1U},AdmissionRoute::read));
static_assert(!early_cancel_receipt({pressure::Status::cancelled,store::Status::record,0U,1U},AdmissionRoute::read));
static_assert(!early_cancel_receipt({pressure::Status::cancelled,store::Status::record,0U,0U,1U},AdmissionRoute::read));
static_assert(!early_cancel_receipt({pressure::Status::cancelled,store::Status::record,0U,0U,0U,true},AdmissionRoute::read));
static_assert(!early_cancel_receipt({pressure::Status::cancelled,store::Status::record,0U,0U,0U,false,true},AdmissionRoute::read));
static_assert(!early_cancel_receipt({pressure::Status::cancelled,store::Status::record,0U,0U,0U,false,false,true},AdmissionRoute::read));
static_assert(!early_cancel_receipt({pressure::Status::cancelled,store::Status::allocation},AdmissionRoute::batch));
#if defined(FLITZ_PRIVATE_V1_PRESSURE_WORKSPACE_TEST_PROBE)
thread_local std::atomic_bool* late_read_stop{};
void late_read_probe(const std::atomic_bool& stop) noexcept {
    if(late_read_stop==&stop) {
        auto* const selected=late_read_stop;
        late_read_stop=nullptr;
        selected->store(true,std::memory_order_seq_cst);
    }
}
#endif
bool exact_extent(pressure::Receipt r,pressure::Plan p) noexcept {
    return r.stage==p.stage&&r.charge==p.charge&&r.retiring==p.retiring;
}
Joined join_admission(pressure::Receipt r,pressure::Plan p,pressure::Decision expect,
                      pressure::Cursor& cursor,const std::atomic_bool& stop,AdmissionRoute route) noexcept {
    const bool creating=route==AdmissionRoute::create;
    if(!expect.consumed||expect.cursor.sequence==0U||p.retiring)return Joined::bad;
    if(!r.consumed) {
        // A late stop may win before evaluation. READ and BATCH each have
        // an exact earlier receipt shape before their internal plan.
        const bool normal=exact_extent(r,p)&&r.child==store::Status::record;
        if(r.status==pressure::Status::cancelled&&r.sequence==0U&&!r.child_invoked&&stopped(stop)&&
           (normal||early_cancel_receipt(r,route)))return Joined::cancelled;
        return Joined::bad;
    }
    if(!exact_extent(r,p)||r.sequence!=expect.cursor.sequence)return Joined::bad;
    // Exact known consumption precedes every later child interpretation.
    // Even a refused or failed creation with no owner keeps this cursor.
    cursor=expect.cursor;
    if(expect.status!=pressure::Status::admitted) {
        if(r.status==expect.status&&!r.child_invoked&&r.child==store::Status::record)return Joined::denied;
        return Joined::bad;
    }
    if(r.status==pressure::Status::cancelled) {
        if(!stopped(stop))return Joined::bad;
        if(!r.child_invoked&&r.child==store::Status::record)return Joined::cancelled;
        // create may retire its known private local owner before returning
        // a cancellation with no externally admitted owner.
        if(creating&&r.child_invoked&&r.child==store::Status::created)return Joined::cancelled;
        return Joined::bad;
    }
    if(creating&&r.status==pressure::Status::allocation&&r.child_invoked&&r.child==store::Status::created)
        return Joined::create_allocation;
    if(r.status==pressure::Status::child_result&&r.child_invoked)return Joined::child;
    return Joined::bad;
}
Joined join_retiring(pressure::Receipt r,pressure::Plan p,const std::atomic_bool& stop) noexcept {
    if(!p.retiring||r.consumed||r.sequence!=0U||!exact_extent(r,p))return Joined::bad;
    if(r.status==pressure::Status::cancelled&&!r.child_invoked&&r.child==store::Status::record&&stopped(stop))
        return Joined::cancelled;
    if(r.status==pressure::Status::child_result&&r.child_invoked)return Joined::child;
    return Joined::bad;
}
Status publish(Reply& r,Status s,const store::Info& i) noexcept {
    r.status=s;r.generation=i.generation;r.occupied=i.occupied;r.logical=i.logical;
    r.named_retained=i.named_retained;return s;
}
bool untouched(const std::array<Byte,workspace::max_preview>& b,std::size_t offset=0U) noexcept {
    if(offset>b.size())return false;
    return std::all_of(b.begin()+static_cast<std::ptrdiff_t>(offset),b.end(),
        [](Byte v) noexcept{return v==Byte{0xa5};});
}
} // namespace
PolicyPlan plan_policy(Config c) noexcept {
    if(c.base_reserve<pressure::minimum_reserve||
       c.base_reserve>pressure::maximum_reserve-controller_outer||
       c.max_age_ms==0U||c.max_age_ms>1000U)return {};
    const pressure::Policy p{c.base_reserve+controller_outer,maximum_put_charge,c.max_age_ms};
    return pressure::valid_policy(p)?PolicyPlan{true,p}:PolicyPlan{};
}
Session::Session(Config c) noexcept:policy_(plan_policy(c)){}
Status Session::dispatch(const Command& c,const Advisory& advisory,Reply& out,
                         const std::atomic_bool& stop) noexcept {
    const std::array<View,5U> objects{bytes_of(*this),bytes_of(c),bytes_of(advisory),bytes_of(out),bytes_of(stop)};
    for(std::size_t i=0U;i<objects.size();++i)for(std::size_t j=0U;j<i;++j)
        if(intersects(objects[i],objects[j]))return Status::alias;
    Guard lock(entered_);
    if(!lock.held)return Status::busy;
    out=Reply{};out.cursor=cursor_;
    const auto refuse=[&](Status status,pressure::Status gate=pressure::Status::request) noexcept {
        out.status=status;out.gate=gate;out.cursor=cursor_;return status;
    };
    const auto hold=[&]() noexcept {
        phase_=Phase::quarantined;
        return refuse(Status::quarantined,pressure::Status::quarantined);
    };
    const auto observe_receipt=[&](pressure::Receipt r) noexcept {
        out.operation_called=true;out.receipt=r;out.gate=r.status;
    };
    const auto known_child_failure=[&](store::Status child) noexcept {
        if(child==store::Status::cancelled)
            return stopped(stop)?refuse(Status::cancelled,pressure::Status::child_result):hold();
        if(ordinary_child_refusal(child))return refuse(Status::child_refused,pressure::Status::child_result);
        return hold();
    };
    const auto expected=[&](pressure::Plan p) noexcept {
        return pressure::evaluate(policy_.effective,cursor_,advisory.sample,advisory.now_ms,p.charge);
    };
    const auto allowed_decision=[](pressure::Decision d) noexcept {
        return d.consumed&&(d.status==pressure::Status::admitted||d.status==pressure::Status::pressure||
            d.status==pressure::Status::charge_cap||d.status==pressure::Status::physical||
            d.status==pressure::Status::commit);
    };
    const auto before_sample_failure=[&](pressure::Decision d) noexcept {
        if(!d.consumed&&(d.status==pressure::Status::sample_stale||d.status==pressure::Status::sample_invalid))
            return refuse(Status::sample_refused,d.status);
        return hold();
    };
    const auto joined_failure=[&](Joined j,pressure::Receipt r) noexcept {
        if(j==Joined::denied)return refuse(Status::sample_refused,r.status);
        if(j==Joined::cancelled)return refuse(Status::cancelled,r.status);
        if(j==Joined::create_allocation)return refuse(Status::child_refused,r.status);
        return hold();
    };
    if(phase_==Phase::quarantined)return refuse(Status::quarantined,pressure::Status::quarantined);
    if(!workspace::canonical_command(c))return refuse(Status::syntax);
    if(!policy_.valid)return refuse(Status::configuration,pressure::Status::configuration);
    if(c.op==Op::create) {
        if(phase_!=Phase::fresh||owner_)return refuse(Status::state);
        if(!advisory.present)return absent(advisory)?refuse(Status::sample_required):refuse(Status::sample_unexpected);
        if(stopped(stop))return refuse(Status::cancelled,pressure::Status::cancelled);
        const auto plan=pressure::plan_create(workspace::slots,workspace::retained_limit);
        if(!plan_exact(plan,store::fixed_named,0U))return hold();
        // Pure pre-evaluation uses OUR retained failed-create cursor.
        // The separate child evaluates its own empty cursor only when this
        // sample is proven fresh against prior consumed attempts.
        const auto decision=expected(plan);
        if(!allowed_decision(decision))return before_sample_failure(decision);
        auto result=pressure::PressureStoreV1::create(workspace::slots,workspace::retained_limit,
            policy_.effective,advisory.sample,advisory.now_ms,stop);
        observe_receipt(result.receipt);
        const auto joined=join_admission(result.receipt,plan,decision,cursor_,stop,AdmissionRoute::create);
        if(result.owner) {
            // Reserve retained ownership before interpreting a possibly
            // contradictory result. No dispose on uncertainty in this call.
            owner_=std::move(result.owner);
            if(joined!=Joined::child||result.receipt.child!=store::Status::created)return hold();
            const auto o=owner_->observe();
            if(o.status!=pressure::Status::child_result||o.cursor!=cursor_||!info_shape(o.info)||
               o.info.generation!=0U||o.info.occupied!=0U||o.info.logical!=0U||
               o.info.named_retained!=store::fixed_named)return hold();
            out.cursor=cursor_;phase_=Phase::open;return publish(out,Status::created,o.info);
        }
        if(joined==Joined::child) {
            if(result.receipt.child==store::Status::created)return hold();
            return known_child_failure(result.receipt.child);
        }
        return joined_failure(joined,result.receipt);
    }
    if(phase_!=Phase::open||!owner_)return refuse(Status::state);
    const auto observed=owner_->observe();
    if(observed.status!=pressure::Status::child_result||observed.cursor!=cursor_||
       !info_shape(observed.info))return hold();
    const auto info=observed.info;
    if(c.op!=Op::status&&c.generation!=info.generation)return refuse(Status::stale);
    if(needs_sample(c.op)) {
        if(!advisory.present)return absent(advisory)?refuse(Status::sample_required):refuse(Status::sample_unexpected);
    }else if(!absent(advisory))return refuse(Status::sample_unexpected);
    if(c.op==Op::status) {
        std::array<SlotSummary,workspace::slots> rows{};
        std::size_t n=0U,logical=0U,named=store::fixed_named;
        for(std::size_t i=0U;i<workspace::slots;++i) {
            const auto s=owner_->slot_info(info.generation,i);
            if(s.status!=pressure::Status::child_result)return hold();
            if(s.slot.status==store::Status::empty)continue;
            if(!slot_shape(s.slot,i,info.generation))return hold();
            rows[i]=summary(s.slot);++n;logical+=s.slot.meta.logical;named+=s.slot.wire_bytes;
        }
        if(n!=info.occupied||logical!=info.logical||named!=info.named_retained)return hold();
        out.rows=rows;out.gate=pressure::Status::child_result;
        return publish(out,Status::observed,info);
    }
    // Even CLOSE has its own explicit new operation stop; an already
    // requested flag never gets reset or silently ignored.
    if(stopped(stop))return refuse(Status::cancelled,pressure::Status::cancelled);
    if(c.op==Op::close) {
        const auto plan=pressure::plan_close();
        if(!plan_exact(plan,0U,0U,true))return hold();
        const auto receipt=owner_->close(info.generation,stop);
        observe_receipt(receipt);
        const auto joined=join_retiring(receipt,plan,stop);
        if(joined==Joined::cancelled)return joined_failure(joined,receipt);
        if(joined!=Joined::child)return hold();
        if(receipt.child!=store::Status::closed)return known_child_failure(receipt.child);
        owner_.reset();phase_=Phase::closed;
        out.generation=info.generation;out.status=Status::closed;return out.status;
    }
    if(c.op==Op::batch) {
        std::array<store::SlotInfo,workspace::slots> metas{};
        std::array<store::ReadShape,workspace::slots> shapes{};
        std::size_t total=0U,logical=0U,max_logical=0U;
        for(std::size_t i=0U;i<c.count;++i) {
            const auto req=c.ranges[i];const auto s=owner_->slot_info(info.generation,req.index);
            if(s.status!=pressure::Status::child_result)return hold();
            if(s.slot.status==store::Status::empty)return refuse(Status::empty);
            if(!slot_shape(s.slot,req.index,info.generation))return hold();
            const auto n=static_cast<std::size_t>(s.slot.meta.logical);
            if(req.offset>n||req.size>n-req.offset)return refuse(Status::extent);
            metas[i]=s.slot;shapes[i]={req.index,n,req.offset,req.size};
            total+=req.size;logical+=n;max_logical=(std::max)(max_logical,n);
        }
        if(c.count>info.occupied||logical>info.logical)return hold();
        const auto declared=pressure::plan_batch_read_declared(info.named_retained,workspace::slots,
            std::span<const store::ReadShape>{shapes}.first(c.count),total,workspace::child_stage_cap);
        const pressure::Plan plan{pressure::Status::planned,declared.stage,declared.charge,declared.caller,false};
        const auto stage=info.named_retained+codec::decode_named+max_logical+total;
        const auto caller=total+c.count*store::batch_range_named;
        if(declared.state!=pressure::BatchGeometryState::planned||declared.output!=total||
           declared.logical!=logical||declared.maximum_logical!=max_logical||declared.count!=c.count||
           !plan_exact(plan,stage,caller))return hold();
        const auto decision=expected(plan);
        if(!allowed_decision(decision))return before_sample_failure(decision);
        std::array<Byte,workspace::max_preview> private_preview{};private_preview.fill(Byte{0xa5});
        const auto requests=std::span<const store::ReadRange>{c.ranges}.first(c.count);
        const auto output=codec::Mutable{private_preview}.first(total);
        const auto result=owner_->read_batch_into(info.generation,requests,output,workspace::child_stage_cap,
            advisory.sample,advisory.now_ms,stop);
        observe_receipt(result.receipt);
        const auto joined=join_admission(result.receipt,plan,decision,cursor_,stop,AdmissionRoute::batch);
        out.cursor=cursor_;
        if(joined!=Joined::child) {
            if(!untouched(private_preview)||result.result!=store::BatchRead{})return hold();
            return joined_failure(joined,result.receipt);
        }
        if(result.receipt.child!=store::Status::restored) {
            if(!untouched(private_preview)||result.result!=store::BatchRead{result.receipt.child})return hold();
            return known_child_failure(result.receipt.child);
        }
        const auto& actual_plan=result.result.plan;
        if(result.result.status!=store::Status::restored||result.result.verified!=c.count||
           result.result.written!=total||actual_plan.status!=store::Status::observed||
           actual_plan.owner!=info||actual_plan.count!=c.count||actual_plan.output!=total||
           actual_plan.logical!=logical||actual_plan.maximum_logical!=max_logical||
           actual_plan.required_stage!=stage||actual_plan.request!=c.ranges||actual_plan.metadata!=metas||
           !untouched(private_preview,total))return hold();
        std::copy_n(private_preview.begin(),total,out.preview.begin());
        out.preview_size=total;return publish(out,Status::restored,info);
    }
    const auto prior_obs=owner_->slot_info(info.generation,c.index);
    if(prior_obs.status!=pressure::Status::child_result)return hold();
    const auto prior=prior_obs.slot;
    const bool present=prior.status!=store::Status::empty;
    if(present&&(!slot_shape(prior,c.index,info.generation)||info.occupied==0U||
       prior.meta.logical>info.logical||prior.wire_bytes>info.named_retained-store::fixed_named))return hold();
    if(!present&&info.occupied==workspace::slots)return hold();
    if(c.op==Op::read) {
        if(!present)return refuse(Status::empty);
        const auto n=static_cast<std::size_t>(prior.meta.logical);
        if(c.offset>n||c.size>n-c.offset)return refuse(Status::extent);
        const auto plan=pressure::plan_read(info.named_retained,n,c.offset,c.size);
        if(!plan_exact(plan,info.named_retained+codec::decode_named+n,c.size))return hold();
        const auto decision=expected(plan);
        if(!allowed_decision(decision))return before_sample_failure(decision);
        std::array<Byte,workspace::max_preview> private_preview{};private_preview.fill(Byte{0xa5});
        const auto output=codec::Mutable{private_preview}.first(c.size);
#if defined(FLITZ_PRIVATE_V1_PRESSURE_WORKSPACE_TEST_PROBE)
        late_read_probe(stop);
#endif
        const auto receipt=owner_->read_into(info.generation,c.index,c.offset,output,workspace::child_stage_cap,
            advisory.sample,advisory.now_ms,stop);
        observe_receipt(receipt);
        const auto joined=join_admission(receipt,plan,decision,cursor_,stop,AdmissionRoute::read);
        out.cursor=cursor_;
        if(joined!=Joined::child) {
            if(!untouched(private_preview))return hold();
            return joined_failure(joined,receipt);
        }
        if(receipt.child!=store::Status::restored) {
            if(!untouched(private_preview))return hold();
            return known_child_failure(receipt.child);
        }
        if(!untouched(private_preview,c.size))return hold();
        std::copy_n(private_preview.begin(),c.size,out.preview.begin());
        out.preview_size=c.size;return publish(out,Status::restored,info);
    }
    if(c.op==Op::put&&present)return refuse(Status::occupied);
    if((c.op==Op::replace||c.op==Op::erase)&&!present)return refuse(Status::empty);
    const bool erasing=c.op==Op::erase;
    if(c.op!=Op::put&&c.op!=Op::replace&&!erasing)return hold();
    if(info.generation==(std::numeric_limits<std::uint64_t>::max)())return refuse(Status::child_refused);
    const auto stage=info.named_retained+(erasing?0U:
        2U*(codec::fixed+c.size)+c.size+codec::encode_named+codec::decode_named);
    pressure::Plan plan{};
    pressure::Mutation result{};
    Joined joined=Joined::bad;
    if(erasing) {
        plan=pressure::plan_erase(info.named_retained,workspace::slots,std::span<const std::size_t>{&c.index,1U});
        if(!plan_exact(plan,stage,0U,true))return hold();
        result=owner_->erase(info.generation,std::span<const std::size_t>{&c.index,1U},workspace::child_stage_cap,stop);
        observe_receipt(result.receipt);
        joined=join_retiring(result.receipt,plan,stop);
    }else{
        const pressure::ShapeEdit shape{c.index,store::Change::put,c.size,0U,0U,0U};
        plan=pressure::plan_mutate(info.named_retained,workspace::slots,
            std::span<const pressure::ShapeEdit>{&shape,1U},false);
        if(!plan_exact(plan,stage,c.size))return hold();
        const auto decision=expected(plan);
        if(!allowed_decision(decision))return before_sample_failure(decision);
        const store::Edit edit{c.index,store::Change::put,View{c.data}.first(c.size)};
        result=owner_->apply(info.generation,std::span<const store::Edit>{&edit,1U},workspace::child_stage_cap,
            advisory.sample,advisory.now_ms,stop);
        observe_receipt(result.receipt);
        joined=join_admission(result.receipt,plan,decision,cursor_,stop,AdmissionRoute::mutate);
    }
    out.cursor=cursor_;
    if(joined!=Joined::child) {
        if(result.result!=store::Mutation{})return hold();
        return joined_failure(joined,result.receipt);
    }
    const auto& mutation=result.result;
    if(result.receipt.child!=store::Status::committed) {
        if(mutation!=store::Mutation{result.receipt.child})return hold();
        return known_child_failure(result.receipt.child);
    }
    const auto old_logical=present?static_cast<std::size_t>(prior.meta.logical):0U;
    const auto old_wire=present?prior.wire_bytes:0U;
    auto after=info;
    after.generation=info.generation+1U;
    after.occupied=info.occupied-(present?1U:0U)+(erasing?0U:1U);
    after.logical=info.logical-old_logical+(erasing?0U:c.size);
    after.named_retained=mutation.named_retained;
    const auto base_named=info.named_retained-old_wire;
    if(mutation.status!=store::Status::committed||mutation.generation!=after.generation||
       mutation.occupied!=after.occupied||mutation.logical!=after.logical||
       mutation.changed!=1U||mutation.formed!=(erasing?0U:1U)||mutation.cold!=(erasing?0U:1U)||
       mutation.required_stage!=stage||!info_shape(after)||
       (erasing?mutation.named_retained!=base_named:
           mutation.named_retained<base_named+codec::fixed+1U||mutation.named_retained>base_named+codec::fixed+c.size))
        return hold();
    return publish(out,Status::committed,after);
}
#if defined(FLITZ_PRIVATE_V1_PRESSURE_WORKSPACE_TEST_PROBE)
Status fixture::dispatch_late_read_stop(Session& session,const Command& command,const Advisory& advisory,
                                     Reply& reply,std::atomic_bool& stop) noexcept {
    if(late_read_stop!=nullptr||command.op!=Op::read||stopped(stop))return Status::syntax;
    // The test caller retains the nonconst flag for this synchronous call.
    // Always drop the pointer even if a preflight refusal precedes the hook.
    late_read_stop=&stop;
    const auto result=session.dispatch(command,advisory,reply,stop);
    late_read_stop=nullptr;
    return result;
}
#endif
static_assert(sizeof(Session)+sizeof(Command)*3U+sizeof(Reply)*2U+workspace::max_preview+
    sizeof(Advisory)*4U+sizeof(store::SlotInfo)*workspace::slots+
    sizeof(store::ReadShape)*workspace::slots+workspace::line_limit+1U+
    workspace::token_limit*sizeof(std::string_view)+sizeof(store::BatchRead)*2U+
    sizeof(pressure::BatchRead)+sizeof(pressure::Mutation)+sizeof(pressure::Creation)+
    sizeof(pressure::Decision)*4U+sizeof(pressure::Plan)*4U+16384U<=controller_outer);
} // namespace flitz::research::private_v1_pressure_workspace
