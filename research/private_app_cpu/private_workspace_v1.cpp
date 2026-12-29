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
bool decimal(std::string_view s,std::uint64_t limit,std::uint64_t& value) noexcept {
    if (s.empty()||s.size()>20U||(s.size()>1U&&s.front()=='0')) return false;
    std::uint64_t n=0U;
    for (const char c:s) {
        if (c<'0'||c>'9') return false;
        const auto digit=static_cast<std::uint64_t>(c-'0');
        if (digit>limit||n>(limit-digit)/10U) return false;
        n=n*10U+digit;
    }
    value=n;
    return true;
}
bool dimension(std::string_view s,std::size_t limit,std::size_t& out) noexcept {
    std::uint64_t value=0U;
    if (!decimal(s,limit,value)) return false;
    out=static_cast<std::size_t>(value);
    return true;
}
int nibble(char c) noexcept {
    if(c>='0'&&c<='9') return c-'0';
    if(c>='a'&&c<='f') return c-'a'+10;
    return -1;
}
bool range_shape(std::size_t off,std::size_t size) noexcept {
    return size!=0U&&off<max_each&&size<=max_each-off;
}
bool all_zero(const std::array<Byte,max_each>& data,std::size_t start) noexcept {
    if(start>data.size()) return false;
    return std::all_of(data.begin()+static_cast<std::ptrdiff_t>(start),data.end(),
                       [](Byte b) noexcept {return b==Byte{};});
}
bool shape(const Command& c) noexcept {
    const auto no_ranges=[&]() noexcept {
        return c.count==0U&&std::all_of(c.ranges.begin(),c.ranges.end(),
            [](store::ReadRange r) noexcept {return r==store::ReadRange{};});
    };
    switch(c.op) {
    case Op::create: case Op::status:
        return !c.confirmed&&c.generation==0U&&c.index==0U&&c.offset==0U&&c.size==0U&&
            no_ranges()&&all_zero(c.data,0U);
    case Op::put: case Op::replace:
        return !c.confirmed&&c.index<slots&&c.offset==0U&&c.size!=0U&&c.size<=max_each&&
            no_ranges()&&all_zero(c.data,c.size);
    case Op::read:
        return !c.confirmed&&c.index<slots&&range_shape(c.offset,c.size)&&no_ranges()&&all_zero(c.data,0U);
    case Op::batch: {
        if(c.confirmed||c.index!=0U||c.offset!=0U||c.size!=0U||c.count==0U||c.count>slots||
           !all_zero(c.data,0U)) return false;
        std::size_t quantity=0U;
        for(std::size_t i=0U;i<c.ranges.size();++i) {
            const auto r=c.ranges[i];
            if(i>=c.count) {if(r!=store::ReadRange{}) return false;continue;}
            if(r.index>=slots||!range_shape(r.offset,r.size)||(i!=0U&&r.index<=c.ranges[i-1U].index)||
               r.size>max_preview-quantity) return false;
            quantity+=r.size;
        }
        return quantity!=0U;
    }
    case Op::erase:
        return c.confirmed&&c.index<slots&&c.offset==0U&&c.size==0U&&no_ranges()&&all_zero(c.data,0U);
    case Op::close:
        return c.confirmed&&c.index==0U&&c.offset==0U&&c.size==0U&&no_ranges()&&all_zero(c.data,0U);
    case Op::invalid: return false;
    }
    return false;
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
Command parse(std::string_view line) noexcept {
    if(line.empty()||line.size()>line_limit||line.front()==' '||line.back()==' ') return {};
    for(char c:line) if(c<' '||c>'~') return {};
    std::array<std::string_view,token_limit> tokens{};
    std::size_t count=0U,start=0U;
    for(std::size_t i=0U;i<=line.size();++i) {
        if(i!=line.size()&&line[i]!=' ') continue;
        if(i==start||count==tokens.size()) return {};
        tokens[count++]=line.substr(start,i-start);start=i+1U;
    }
    Command c{};
    const auto op=tokens[0];
    if(op=="NEW"||op=="STATUS") {
        if(count!=1U) return {};
        c.op=op=="NEW"?Op::create:Op::status;
        return c;
    }
    if(count<2U||!decimal(tokens[1],(std::numeric_limits<std::uint64_t>::max)(),c.generation)) return {};
    if(op=="CLOSE") {
        if(count!=3U||tokens[2]!="CONFIRM_VOLATILE") return {};
        c.op=Op::close;c.confirmed=true;return c;
    }
    if(op=="BATCH") {
        if(count<5U||(count-2U)%3U!=0U||(count-2U)/3U>slots) return {};
        c.op=Op::batch;c.count=(count-2U)/3U;
        for(std::size_t i=0U;i<c.count;++i) {
            auto& r=c.ranges[i];
            if(!dimension(tokens[2U+3U*i],slots-1U,r.index)||
               !dimension(tokens[3U+3U*i],max_each-1U,r.offset)||
               !dimension(tokens[4U+3U*i],max_each,r.size)) return {};
        }
        return shape(c)?c:Command{};
    }
    if(count<3U||!dimension(tokens[2],slots-1U,c.index)) return {};
    if(op=="ERASE") {
        if(count!=4U||tokens[3]!="CONFIRM") return {};
        c.op=Op::erase;c.confirmed=true;return c;
    }
    if(op=="READ") {
        if(count!=5U||!dimension(tokens[3],max_each-1U,c.offset)||
           !dimension(tokens[4],max_each,c.size)||!range_shape(c.offset,c.size)) return {};
        c.op=Op::read;return c;
    }
    if(op=="PUT"||op=="REPLACE") {
        if(count!=4U||tokens[3].size()<2U||tokens[3].size()>2U*max_each||
           tokens[3].size()%2U!=0U) return {};
        c.op=op=="PUT"?Op::put:Op::replace;c.size=tokens[3].size()/2U;
        for(std::size_t i=0U;i<c.size;++i) {
            const int a=nibble(tokens[3][2U*i]),b=nibble(tokens[3][2U*i+1U]);
            if(a<0||b<0) return {};
            c.data[i]=static_cast<Byte>(static_cast<unsigned>(a*16+b));
        }
        return c;
    }
    return {};
}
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
    if(!shape(c)) return refuse(out,Status::syntax);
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
