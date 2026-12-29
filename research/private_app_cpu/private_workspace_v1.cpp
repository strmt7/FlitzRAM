// Original internal private-app direct V1 workspace, portable and no I/O.
#include "private_workspace_v1.hpp"
#include <algorithm>
#include <functional>
#include <limits>
#include <span>
#include <utility>

namespace flitz::research::private_v1_workspace {
namespace {
using View=codec::View;
template <class T> View object_bytes(const T& value) noexcept {
    return std::as_bytes(std::span<const T>{&value,1U});
}
bool overlap(View a,View b) noexcept {
    if (a.empty()||b.empty()) return false;
    const std::less<const Byte*> less{};
    return less(a.data(),b.data()+b.size())&&less(b.data(),a.data()+a.size());
}
struct Guard final {
    std::atomic_flag& flag;
    bool held;
    explicit Guard(std::atomic_flag& f) noexcept:flag(f),held(!flag.test_and_set(std::memory_order_acquire)) {}
    ~Guard() noexcept {if(held) flag.clear(std::memory_order_release);}
    Guard(const Guard&)=delete;
    Guard& operator=(const Guard&)=delete;
};
bool info_shape(const store::Info& i) noexcept {
    if(i.status!=store::Status::observed||!i.ready||i.closed||i.slots!=slots||
       i.retained_limit!=retained_limit||i.occupied>slots||i.logical>max_preview||
       i.logical<i.occupied||i.logical>i.occupied*max_each||
       i.named_retained<store::fixed_named+i.occupied*(codec::fixed+1U)||
       i.named_retained>store::fixed_named+i.occupied*max_wire_each) return false;
    return true;
}
bool slot_shape(const store::SlotInfo& s,std::size_t index,std::uint64_t generation) noexcept {
    if(s.status!=store::Status::observed||s.index!=index||s.revision==0U||s.revision>generation||
       s.meta.logical==0U||s.meta.logical>max_each||s.meta.body==0U||s.meta.body>s.meta.logical||
       s.wire_bytes!=codec::fixed+s.meta.body||s.wire_bytes>max_wire_each) return false;
    switch(s.meta.codec) {
    case codec::Codec::raw: return s.meta.body==s.meta.logical;
    case codec::Codec::js: case codec::Codec::jl: case codec::Codec::jt:
    case codec::Codec::jr_literal: case codec::Codec::jr_tail: return s.meta.body<s.meta.logical;
    }
    return false;
}
SlotSummary summary(const store::SlotInfo& s) noexcept {
    return {true,s.revision,s.meta.logical,s.wire_bytes,s.meta.codec};
}
Status refuse(Reply& r,Status s,store::Status child=store::Status::record) noexcept {
    r=Reply{};r.status=s;r.child=child;return s;
}
Status publish(Reply& r,Status s,store::Status child,const store::Info& i) noexcept {
    r.status=s;r.child=child;r.generation=i.generation;
    r.occupied=i.occupied;r.logical=i.logical;r.named_retained=i.named_retained;
    return s;
}
bool ordinary_child_refusal(store::Status s) noexcept {
    switch(s) {
    case store::Status::cancelled: case store::Status::allocation: case store::Status::codec_failed:
    case store::Status::staging_quota: case store::Status::retained_quota:
    case store::Status::exhausted: return true;
    default: return false;
    }
}
} // namespace
std::string_view status_name(Status s) noexcept {
    switch(s) {
    case Status::syntax:return "syntax";case Status::alias:return "alias";case Status::busy:return "busy";
    case Status::state:return "state";case Status::stale:return "stale";case Status::occupied:return "occupied";
    case Status::empty:return "empty";case Status::extent:return "extent";case Status::cancelled:return "cancelled";
    case Status::child_refused:return "child-refused";case Status::quarantined:return "quarantined";
    case Status::created:return "created";case Status::observed:return "observed";case Status::committed:return "committed";
    case Status::restored:return "restored";case Status::closed:return "closed";
    }
    return "unknown";
}
bool success(Status s) noexcept {
    return s==Status::created||s==Status::observed||s==Status::committed||s==Status::restored||s==Status::closed;
}
Status Session::dispatch(const Command& c,Reply& out,const std::atomic_bool& stop) noexcept {
    const std::array<View,4U> ranges{object_bytes(*this),object_bytes(c),object_bytes(out),object_bytes(stop)};
    for(std::size_t i=0U;i<ranges.size();++i) for(std::size_t j=0U;j<i;++j)
        if(overlap(ranges[i],ranges[j])) return Status::alias;
    Guard guard(entered_);
    if(!guard.held) return Status::busy;
    out=Reply{};
    const auto hold=[&](store::Status why) noexcept {
        phase_=Phase::quarantined;return refuse(out,Status::quarantined,why);
    };
    const auto child_refusal=[&](store::Status s) noexcept {
        if(s==store::Status::cancelled) return refuse(out,Status::cancelled,s);
        if(ordinary_child_refusal(s)) return refuse(out,Status::child_refused,s);
        return hold(s);
    };
    if(phase_==Phase::quarantined) return refuse(out,Status::quarantined);
    if(!canonical_command(c)) return refuse(out,Status::syntax);
    if(c.op==Op::create) {
        if(phase_!=Phase::fresh||owner_) return refuse(out,Status::state);
        if(stop.load(std::memory_order_seq_cst)) return refuse(out,Status::cancelled);
        auto created=store::StoreV1::create(slots,retained_limit);
        if(created.status!=store::Status::created||!created.owner) {
            if(created.owner) {owner_=std::move(created.owner);return hold(created.status);}
            return child_refusal(created.status);
        }
        owner_=std::move(created.owner);
        const auto info=owner_->observe();
        if(!info_shape(info)||info.generation!=0U||info.occupied!=0U||info.logical!=0U||
           info.named_retained!=store::fixed_named) return hold(info.status);
        if(stop.load(std::memory_order_seq_cst)) {
            const auto closed=owner_->close(0U);
            if(closed!=store::Status::closed) return hold(closed);
            owner_.reset();return refuse(out,Status::cancelled);
        }
        phase_=Phase::open;return publish(out,Status::created,created.status,info);
    }
    if(phase_!=Phase::open||!owner_) return refuse(out,Status::state);
    const auto info=owner_->observe();
    if(!info_shape(info)) return hold(info.status);
    if(c.op!=Op::status&&c.generation!=info.generation) return refuse(out,Status::stale);
    if(c.op==Op::status) {
        std::array<SlotSummary,slots> rows{};
        std::size_t occupied=0U,logical=0U,named=store::fixed_named;
        for(std::size_t i=0U;i<slots;++i) {
            const auto s=owner_->slot_info(info.generation,i);
            if(s.status==store::Status::empty) continue;
            if(!slot_shape(s,i,info.generation)) return hold(s.status);
            rows[i]=summary(s);++occupied;logical+=s.meta.logical;named+=s.wire_bytes;
        }
        if(occupied!=info.occupied||logical!=info.logical||named!=info.named_retained) return hold(store::Status::record);
        out.rows=rows;return publish(out,Status::observed,info.status,info);
    }
    if(c.op==Op::close) {
        const auto result=owner_->close(info.generation);
        if(result!=store::Status::closed) return hold(result);
        owner_.reset();phase_=Phase::closed;out.generation=info.generation;
        out.child=result;out.status=Status::closed;return out.status;
    }
    if(stop.load(std::memory_order_seq_cst)) return refuse(out,Status::cancelled);
    if(c.op==Op::batch) {
        std::array<store::SlotInfo,slots> metas{};
        std::size_t total=0U,logical=0U,max_logical=0U;
        for(std::size_t i=0U;i<c.count;++i) {
            const auto req=c.ranges[i];const auto s=owner_->slot_info(info.generation,req.index);
            if(s.status==store::Status::empty) return refuse(out,Status::empty,s.status);
            if(!slot_shape(s,req.index,info.generation)) return hold(s.status);
            const auto n=static_cast<std::size_t>(s.meta.logical);
            if(req.offset>n||req.size>n-req.offset) return refuse(out,Status::extent);
            metas[i]=s;total+=req.size;logical+=n;max_logical=(std::max)(max_logical,n);
        }
        if(c.count>info.occupied||logical>info.logical) return hold(store::Status::record);
        std::array<Byte,max_preview> private_preview{};
        const auto requests=std::span<const store::ReadRange>{c.ranges}.first(c.count);
        const auto output=codec::Mutable{private_preview}.first(total);
        const auto plan=owner_->measure_read_batch(info.generation,requests,output,stop);
        if(plan.status!=store::Status::observed) return child_refusal(plan.status);
        if(plan.owner!=info||plan.count!=c.count||plan.output!=total||plan.logical!=logical||
           plan.maximum_logical!=max_logical||plan.required_stage!=info.named_retained+codec::decode_named+max_logical+total||
           plan.required_stage>child_stage_cap||plan.request!=c.ranges||plan.metadata!=metas) return hold(store::Status::record);
        const auto result=owner_->read_batch_into(info.generation,requests,output,plan,child_stage_cap,stop);
        if(result.status!=store::Status::restored) return child_refusal(result.status);
        if(result.plan!=plan||result.verified!=c.count||result.written!=total) return hold(store::Status::record);
        std::copy_n(private_preview.begin(),total,out.preview.begin());
        out.preview_size=total;return publish(out,Status::restored,result.status,info);
    }
    const auto prior=owner_->slot_info(info.generation,c.index);
    const bool present=prior.status!=store::Status::empty;
    if(present&&(!slot_shape(prior,c.index,info.generation)||info.occupied==0U||
       prior.meta.logical>info.logical||prior.wire_bytes>info.named_retained-store::fixed_named)) return hold(prior.status);
    if(!present&&info.occupied==slots) return hold(store::Status::record);
    if(c.op==Op::read) {
        if(!present) return refuse(out,Status::empty,prior.status);
        const auto n=static_cast<std::size_t>(prior.meta.logical);
        if(c.offset>n||c.size>n-c.offset) return refuse(out,Status::extent);
        std::array<Byte,max_preview> private_preview{};
        const auto output=codec::Mutable{private_preview}.first(c.size);
        const auto result=owner_->read_into(info.generation,c.index,c.offset,output,child_stage_cap,stop);
        if(result!=store::Status::restored) return child_refusal(result);
        std::copy_n(private_preview.begin(),c.size,out.preview.begin());
        out.preview_size=c.size;return publish(out,Status::restored,result,info);
    }
    if(c.op==Op::put&&present) return refuse(out,Status::occupied,prior.status);
    if((c.op==Op::replace||c.op==Op::erase)&&!present) return refuse(out,Status::empty,prior.status);
    const bool erasing=c.op==Op::erase;
    if(c.op!=Op::put&&c.op!=Op::replace&&!erasing) return hold(store::Status::sequence);
    if(info.generation==(std::numeric_limits<std::uint64_t>::max)()) return refuse(out,Status::child_refused,store::Status::exhausted);
    const store::Edit edit{c.index,erasing?store::Change::erase:store::Change::put,
                           erasing?View{}:View{c.data}.first(c.size)};
    const auto result=owner_->apply(info.generation,std::span<const store::Edit>{&edit,1U},child_stage_cap,stop);
    if(result.status!=store::Status::committed) return child_refusal(result.status);
    const auto old_logical=present?static_cast<std::size_t>(prior.meta.logical):0U;
    const auto old_wire=present?prior.wire_bytes:0U;
    auto after=info;
    after.generation=info.generation+1U;
    after.occupied=info.occupied-(present?1U:0U)+(erasing?0U:1U);
    after.logical=info.logical-old_logical+(erasing?0U:c.size);
    after.named_retained=result.named_retained;
    const auto base_named=info.named_retained-old_wire;
    const std::size_t expected_stage=info.named_retained+(erasing?0U:
        2U*(codec::fixed+c.size)+c.size+codec::encode_named+codec::decode_named);
    if(result.generation!=after.generation||result.occupied!=after.occupied||result.logical!=after.logical||
       result.changed!=1U||result.formed!=(erasing?0U:1U)||result.cold!=(erasing?0U:1U)||
       result.required_stage!=expected_stage||!info_shape(after)||
       (erasing?result.named_retained!=base_named:
           result.named_retained<base_named+codec::fixed+1U||result.named_retained>base_named+codec::fixed+c.size))
        return hold(store::Status::record);
    return publish(out,Status::committed,result.status,after);
}
static_assert(sizeof(Session)+sizeof(Command)*3U+sizeof(Reply)*2U+max_preview+
              line_limit+1U+token_limit*sizeof(std::string_view)+8192U<=outer_named);
} // namespace flitz::research::private_v1_workspace
