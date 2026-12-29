// Original split16 stable-rank predecessor bridge research. Portable CPU
// model and cold receipt verification using the existing tile ledger shape.
// No HLSL change, actual provider, GPU/device, codec dispatch or wire change.
#pragma once
#include "tile_dispatch_ledger.hpp"
#include "../private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <limits>
#include <new>
#include <span>
#include <vector>

namespace flitz::research::split16_rank_bridge {
namespace ledger=flitz::research::tile_dispatch_ledger;
namespace digest=flitz::research::app_owned_v2::digest;
using U32=std::uint32_t;
using U64=std::uint64_t;
using Bytes=std::span<const std::byte>;
using Words=std::span<const U32>;
inline constexpr U32 unavailable=(std::numeric_limits<U32>::max)();
inline constexpr std::size_t maximum=65536U;
inline constexpr U64 fixed=8192U, named_cap=5193924U;
inline constexpr std::size_t bins=16U, pass_count=8U, role_count=14U;
enum class Fault:std::uint8_t {extent,width,budget,cancel,source,half,shift,offset,alias,
    role_extent,status,rank,input,digit,prefix,histogram,column,bin_total,base,output,inverse,previous,capacity,work};
class Hold final:public std::exception {
  public:
    explicit Hold(Fault why) noexcept:why_(why){}
    [[nodiscard]] Fault why() const noexcept {return why_;}
    [[nodiscard]] const char* what() const noexcept override {return "split16 rank bridge held";}
  private:
    Fault why_;
};
inline void need(bool good,Fault why) {if(!good)throw Hold(why);}
inline void stop(const std::atomic_bool* flag) {
    need(flag==nullptr||!flag->load(std::memory_order_seq_cst),Fault::cancel);
}
enum class Half:std::uint8_t {low,high};
[[nodiscard]] constexpr Half half_for(std::size_t number) noexcept {return number<4U?Half::low:Half::high;}
[[nodiscard]] constexpr U32 shift_for(std::size_t number) noexcept {return static_cast<U32>(4U*(number%4U));}
[[nodiscard]] constexpr U32 mask_for(std::size_t completed) noexcept {
    return completed>=8U?unavailable:static_cast<U32>((U64{1U}<<(4U*completed))-1U);
}
struct Plan {
    std::size_t logical{},keys{};
    U32 width{};
    U64 host_pass{},host_final{},named{};
    ledger::Plan pass{};
    constexpr bool operator==(const Plan&) const noexcept=default;
};
[[nodiscard]] inline Plan admit(std::size_t n,U32 width,U64 budget=named_cap,
    U64 ledger_budget=ledger::max_named_bytes) {
    need(n>0U&&n<=maximum,Fault::extent);
    need(width==128U||width==256U,Fault::width);
    need(budget<=named_cap&&ledger_budget<=ledger::max_named_bytes,Fault::budget);
    const auto k=n>=4U?n-3U:0U;
    Plan p{};p.logical=n;p.keys=k;p.width=width;
    p.host_final=5U*static_cast<U64>(n)+4U*static_cast<U64>(k)+fixed;
    if(k){
        auto r=ledger::make_plan(static_cast<U32>(k),width,ledger_budget);
        need(r.status==ledger::Status::admitted,Fault::budget);
        p.pass=r.plan;
        p.host_pass=static_cast<U64>(n)+16U*static_cast<U64>(k)+fixed;
    }
    p.named=(std::max)(p.host_final,p.host_pass+p.pass.named_bytes);
    need(p.named<=budget&&p.named<=named_cap,Fault::budget);
    return p;
}
inline void canonical(const Plan& p) {
    need(admit(p.logical,p.width,p.named,p.pass.named_bytes)==p,Fault::work);
}
[[nodiscard]] inline U32 key_at(Bytes source,std::size_t i) noexcept {
    U32 key=0U;
    for(std::size_t j=0U;j<4U;++j)key=(key<<8U)|std::to_integer<U32>(source[i+j]);
    return key;
}
[[nodiscard]] constexpr U32 half_key(U32 key,Half half) noexcept {
    return half==Half::low?key&65535U:key>>16U;
}
namespace detail {
[[nodiscard]] inline bool overlap(Bytes a,Bytes b) noexcept {
    if(a.empty()||b.empty())return false;
    const auto x=reinterpret_cast<std::uintptr_t>(a.data()),y=reinterpret_cast<std::uintptr_t>(b.data());
    constexpr auto max=(std::numeric_limits<std::uintptr_t>::max)();
    if(a.size()>max-x||b.size()>max-y)return true;
    return x<y+b.size()&&y<x+a.size();
}
[[nodiscard]] inline Bytes flag_bytes(const std::atomic_bool* flag) noexcept {
    if(flag==nullptr)return {};
    return {reinterpret_cast<const std::byte*>(flag),sizeof(*flag)};
}
[[nodiscard]] inline digest::Digest source_hash(Bytes source) {
    auto h=digest::sha256(source);need(h.has_value(),Fault::source);return *h;
}
inline void strict_order(Bytes source,Words order,U32 mask,const std::atomic_bool* flag,Fault f) {
    bool first=true;U32 old_key=0U,old_ordinal=0U;
    for(std::size_t i=0U;i<order.size();++i){
        if((i&255U)==0U)stop(flag);
        const auto ord=order[i];need(ord<order.size(),f);
        const auto key=key_at(source,ord)&mask;
        need(first||old_key<key||(old_key==key&&old_ordinal<ord),f);
        first=false;old_key=key;old_ordinal=ord;
    }
    // Exact row count and strict (masked key,ordinal) imply a full permutation.
}
}
enum class Role:std::size_t {input_order,rank_values,lane_digit,lane_before,tile_histogram,tile_status,
    tile_before,bin_total,bin_status,bin_base,base_status,output_order,destination_by_input,scatter_status};
[[nodiscard]] constexpr std::size_t ix(Role role) noexcept {return static_cast<std::size_t>(role);}
struct PassView {
    std::array<Words,role_count> roles{};
    std::array<U32,8U> constants{};
    [[nodiscard]] Words get(Role role) const noexcept {return roles[ix(role)];}
};
inline void verify_pass(Bytes source,const Plan& plan,std::size_t number,Half half,U32 shift,U32 offset,
    Words expected_input,const PassView& view,const digest::Digest& expected_source,const std::atomic_bool* flag=nullptr) {
    using R=Role;
    canonical(plan);
    need(source.size()==plan.logical,Fault::extent);
    need(!detail::overlap(source,detail::flag_bytes(flag)),Fault::alias);stop(flag);
    need(number<pass_count&&half==half_for(number),Fault::half);
    need(shift==shift_for(number),Fault::shift);
    need(offset==0U,Fault::offset);
    const auto k=plan.keys;need(k>0U,Fault::role_extent);
    const auto t=static_cast<std::size_t>(plan.pass.tiles),e=static_cast<std::size_t>(plan.pass.table_entries);
    const std::array<std::size_t,role_count> extents{k,k,k,k,e,t,e,16U,16U,16U,1U,k,k,t};
    for(std::size_t i=0U;i<role_count;++i)need(view.roles[i].size()==extents[i],Fault::role_extent);
    need(expected_input.size()==k,Fault::role_extent);
    // Exact bounded extents precede span byte arithmetic. The expected input
    // may be the same immutable input role, but never another role.
    const auto cancel_bytes=detail::flag_bytes(flag),expected_bytes=std::as_bytes(expected_input);
    need(!detail::overlap(source,cancel_bytes)&&!detail::overlap(source,expected_bytes)&&
        !detail::overlap(expected_bytes,cancel_bytes),Fault::alias);
    for(std::size_t i=0U;i<role_count;++i){
        const auto a=std::as_bytes(view.roles[i]);
        need(!detail::overlap(a,source)&&!detail::overlap(a,cancel_bytes),Fault::alias);
        if(detail::overlap(a,expected_bytes))need(i==ix(R::input_order)&&
            a.data()==expected_bytes.data()&&a.size()==expected_bytes.size(),Fault::alias);
        for(std::size_t j=0U;j<i;++j)need(!detail::overlap(a,std::as_bytes(view.roles[j])),Fault::alias);
    }
    need(detail::source_hash(source)==expected_source,Fault::source);
    const auto control=ledger::constants(plan.pass,offset,shift);
    need(control.status==ledger::Status::admitted&&view.constants==control.words,Fault::role_extent);
    for(auto role:{R::tile_status,R::bin_status,R::base_status,R::scatter_status})
        need(std::ranges::all_of(view.get(role),[](U32 value) noexcept{return value==0U;}),Fault::status);
    const auto rank=view.get(R::rank_values),input=view.get(R::input_order),digits=view.get(R::lane_digit);
    const auto local=view.get(R::lane_before),hist=view.get(R::tile_histogram),before=view.get(R::tile_before);
    const auto totals=view.get(R::bin_total),base=view.get(R::bin_base);
    const auto output=view.get(R::output_order),inverse=view.get(R::destination_by_input);
    for(std::size_t i=0U;i<k;++i){
        if((i&255U)==0U)stop(flag);
        need(rank[i]<=65535U&&rank[i]==half_key(key_at(source,i),half),Fault::rank);
    }
    need(std::ranges::equal(input,expected_input),Fault::input);
    detail::strict_order(source,input,mask_for(number),flag,Fault::input);
    // Validate all digits independently before any prefix comparison.
    for(std::size_t i=0U;i<k;++i){
        if((i&255U)==0U)stop(flag);
        need(digits[i]==((rank[input[i]]>>shift)&15U),Fault::digit);
    }
    for(std::size_t tile=0U;tile<t;++tile){
        stop(flag);
        std::array<U32,bins> counts{};
        const auto first=tile*plan.width,last=(std::min)(first+plan.width,k);
        for(std::size_t i=first;i<last;++i){
            const auto d=digits[i];need(local[i]==counts[d],Fault::prefix);++counts[d];
        }
        for(std::size_t d=0U;d<bins;++d)need(hist[tile*bins+d]==counts[d],Fault::histogram);
    }
    std::array<U32,bins> sums{};
    for(std::size_t d=0U;d<bins;++d){
        for(std::size_t tile=0U;tile<t;++tile){
            if((tile&255U)==0U)stop(flag);
            const auto at=tile*bins+d;need(before[at]==sums[d]&&hist[at]<=k-sums[d],Fault::column);
            sums[d]+=hist[at];
        }
    }
    need(std::ranges::equal(totals,sums),Fault::bin_total);
    U32 cursor=0U;
    for(std::size_t d=0U;d<bins;++d){
        need(base[d]==cursor&&sums[d]<=k-cursor,Fault::base);cursor+=sums[d];
    }
    need(cursor==k,Fault::base);
    detail::strict_order(source,output,mask_for(number+1U),flag,Fault::output);
    for(std::size_t i=0U;i<k;++i){
        if((i&255U)==0U)stop(flag);
        const auto d=digits[i];
        const U64 dest=static_cast<U64>(base[d])+before[(i/plan.width)*bins+d]+local[i];
        need(dest<k&&inverse[i]==dest&&output[static_cast<std::size_t>(dest)]==input[i],Fault::inverse);
    }
    need(detail::source_hash(source)==expected_source,Fault::source);
    stop(flag);
}
// Identity evidence only; full cold comparisons above are the authority.
// Reuse the existing first-party SHA compression recurrence for a bounded
// streaming role frame larger than the existing one-shot source hash cap.
struct FrameIdentity {
    U64 bytes{};
    digest::Digest sha{};
    constexpr bool operator==(const FrameIdentity&) const noexcept=default;
};
namespace detail {
class FrameHash {
  public:
    void word(U32 value){
        need(total_<=ledger::max_named_bytes+60U-4U,Fault::work);
        for(unsigned j=0U;j<4U;++j)append(static_cast<std::byte>((value>>(8U*j))&255U));
    }
    void role(Words values,const std::atomic_bool* flag){
        need(values.size()<=maximum,Fault::work);word(static_cast<U32>(values.size()));
        for(std::size_t i=0U;i<values.size();++i){if((i&255U)==0U)stop(flag);word(values[i]);}
    }
    [[nodiscard]] FrameIdentity finish() const {
        need(used_<block_.size()&&total_<=ledger::max_named_bytes+60U&&
            used_==total_%block_.size(),Fault::work);
        auto h=hash_;
        std::array<std::byte,64U> last{};
        std::copy_n(block_.begin(),used_,last.begin());
        last[used_]=std::byte{0x80};
        const auto bits=total_*8U;
        if(used_<=55U){
            for(std::size_t i=0U;i<8U;++i)
                last[63U-i]=static_cast<std::byte>((bits>>static_cast<unsigned>(8U*i))&255U);
            digest::detail::sha_block(h,last);
        }else{
            digest::detail::sha_block(h,last);
            last.fill(std::byte{0});
            for(std::size_t i=0U;i<8U;++i)
                last[63U-i]=static_cast<std::byte>((bits>>static_cast<unsigned>(8U*i))&255U);
            digest::detail::sha_block(h,last);
        }
        digest::Digest out{};
        for(std::size_t i=0U;i<h.size();++i)
            for(unsigned j=0U;j<4U;++j)out[i*4U+j]=static_cast<std::byte>((h[i]>>(24U-8U*j))&255U);
        return {total_,out};
    }
  private:
    void append(std::byte value) noexcept {
        block_[used_++]=value;++total_;
        if(used_==block_.size()){digest::detail::sha_block(hash_,block_);used_=0U;}
    }
    digest::detail::Hash hash_{0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,
        0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U};
    std::array<std::byte,64U> block_{};
    std::size_t used_{};U64 total_{};
};
struct PassScratch {
    std::vector<U32> digit,local,hist,tile_status,before,scatter_status;
    std::array<U32,bins> totals{},bin_status{},base{};
    std::array<U32,1U> base_status{};
    explicit PassScratch(const Plan& p):digit(p.keys),local(p.keys),hist(p.pass.table_entries),
        tile_status(p.pass.tiles),before(p.pass.table_entries),scatter_status(p.pass.tiles) {
        need(digit.capacity()==digit.size()&&local.capacity()==local.size()&&hist.capacity()==hist.size()&&
            tile_status.capacity()==tile_status.size()&&before.capacity()==before.size()&&
            scatter_status.capacity()==scatter_status.size(),Fault::capacity);
    }
    [[nodiscard]] PassView view(Words input,Words rank,Words output,Words inverse,
        std::array<U32,8U> control) const noexcept {
        return {std::array<Words,role_count>{input,rank,Words{digit},Words{local},Words{hist},
            Words{tile_status},Words{before},Words{totals},Words{bin_status},Words{base},Words{base_status},
            output,inverse,Words{scatter_status}},control};
    }
};
inline void build_pass(Bytes source,const Plan& p,std::size_t number,Words input,std::span<U32> rank,
    std::span<U32> output,std::span<U32> inverse,PassScratch& s,const std::atomic_bool* flag) {
    const auto k=p.keys,t=static_cast<std::size_t>(p.pass.tiles);
    const auto half=half_for(number);
    const auto shift=shift_for(number);
    for(std::size_t i=0U;i<k;++i){
        if((i&255U)==0U)stop(flag);
        rank[i]=half_key(key_at(source,i),half);
    }
    for(std::size_t tile=0U;tile<t;++tile){
        stop(flag);std::array<U32,bins> count{};
        const auto first=tile*p.width,last=(std::min)(first+p.width,k);
        for(std::size_t pos=first;pos<last;++pos){
            need(input[pos]<k,Fault::input);const auto d=(rank[input[pos]]>>shift)&15U;
            s.digit[pos]=d;s.local[pos]=count[d]++;
        }
        for(std::size_t d=0U;d<bins;++d)s.hist[tile*bins+d]=count[d];
        s.tile_status[tile]=0U;s.scatter_status[tile]=0U;
    }
    s.totals.fill(0U);s.bin_status.fill(0U);s.base_status.fill(0U);
    for(std::size_t tile=0U;tile<t;++tile){
        stop(flag);
        for(std::size_t d=0U;d<bins;++d){
            const auto at=tile*bins+d;s.before[at]=s.totals[d];s.totals[d]+=s.hist[at];
        }
    }
    U32 cursor=0U;
    for(std::size_t d=0U;d<bins;++d){s.base[d]=cursor;cursor+=s.totals[d];}
    need(cursor==k,Fault::work);
    std::ranges::fill(output,unavailable);std::ranges::fill(inverse,unavailable);
    for(std::size_t pos=0U;pos<k;++pos){
        if((pos&255U)==0U)stop(flag);
        const auto d=s.digit[pos];const auto dest=s.base[d]+s.before[(pos/p.width)*bins+d]+s.local[pos];
        need(dest<k&&output[dest]==unavailable,Fault::work);
        output[dest]=input[pos];inverse[pos]=dest;
    }
}
}
[[nodiscard]] inline FrameIdentity frame(PassView view,const std::atomic_bool* flag=nullptr) {
    detail::FrameHash sha;
    for(auto values:view.roles)sha.role(values,flag);
    sha.role(view.constants,flag);stop(flag);return sha.finish();
}
[[nodiscard]] inline FrameIdentity previous_frame(Words previous,const std::atomic_bool* flag=nullptr) {
    detail::FrameHash sha;sha.role(previous,flag);stop(flag);return sha.finish();
}
inline void verify_previous(Bytes source,Words order,Words previous,const digest::Digest& expected_source,
    const std::atomic_bool* flag=nullptr) {
    const auto n=source.size();need(n>0U&&n<=maximum,Fault::extent);
    const auto k=n>=4U?n-3U:0U;
    need(order.size()==k&&previous.size()==n,Fault::role_extent);
    const auto a=std::as_bytes(order),b=std::as_bytes(previous),c=detail::flag_bytes(flag);
    need(!detail::overlap(source,a)&&!detail::overlap(source,b)&&!detail::overlap(a,b)&&
        !detail::overlap(source,c)&&!detail::overlap(a,c)&&!detail::overlap(b,c),Fault::alias);
    stop(flag);need(detail::source_hash(source)==expected_source,Fault::source);
    detail::strict_order(source,order,unavailable,flag,Fault::previous);
    for(std::size_t i=0U;i<k;++i){
        if((i&255U)==0U)stop(flag);
        const auto ord=order[i];U32 expected=unavailable;
        if(i&&key_at(source,order[i-1U])==key_at(source,ord))expected=order[i-1U];
        need(previous[ord]==expected,Fault::previous);
    }
    for(std::size_t i=k;i<n;++i)need(previous[i]==unavailable,Fault::previous);
    need(detail::source_hash(source)==expected_source,Fault::source);stop(flag);
}
struct Work {
    U64 named{},positions{},role_frame_bytes{},duplicates{};
    std::size_t passes{};
};
struct Result {
    std::vector<U32> previous;
    std::array<FrameIdentity,pass_count> frames{};
    FrameIdentity previous_identity{};
    Work work{};
};
static_assert(sizeof(Plan)*2U+sizeof(Result)+sizeof(PassView)*2U+sizeof(detail::PassScratch)+
    sizeof(detail::FrameHash)+4U*sizeof(std::vector<U32>)+1024U<fixed);
[[nodiscard]] inline Result chain(Bytes source,U32 width,U64 budget=named_cap,
    U64 ledger_budget=ledger::max_named_bytes,const std::atomic_bool* flag=nullptr) {
    const auto p=admit(source.size(),width,budget,ledger_budget);
    need(!detail::overlap(source,detail::flag_bytes(flag)),Fault::alias);stop(flag);
    const auto expected_source=detail::source_hash(source);
    try {
        Result result{};result.work.named=p.named;
        std::vector<U32> current(p.keys);
        need(current.capacity()==p.keys,Fault::capacity);
        for(std::size_t i=0U;i<p.keys;++i)current[i]=static_cast<U32>(i);
        if(p.keys){
            std::vector<U32> rank(p.keys),next(p.keys),inverse(p.keys);
            need(rank.capacity()==p.keys&&next.capacity()==p.keys&&inverse.capacity()==p.keys,Fault::capacity);
            detail::PassScratch scratch(p);
            for(std::size_t number=0U;number<pass_count;++number){
                stop(flag);
                detail::build_pass(source,p,number,current,rank,next,inverse,scratch,flag);
                const auto control=ledger::constants(p.pass,0U,shift_for(number));
                need(control.status==ledger::Status::admitted,Fault::work);
                const auto view=scratch.view(current,rank,next,inverse,control.words);
                verify_pass(source,p,number,half_for(number),shift_for(number),0U,current,view,expected_source,flag);
                result.frames[number]=frame(view,flag);
                need(result.frames[number].bytes==p.pass.core_named_bytes+60U,Fault::work);
                result.work.role_frame_bytes+=result.frames[number].bytes;
                result.work.positions+=p.keys;++result.work.passes;
                current.swap(next); // exact known verified result, no borrowed span escapes
            }
        } // All half/next/inverse/per-pass scratch roles retire before result allocation.
        stop(flag);need(detail::source_hash(source)==expected_source,Fault::source);
        detail::strict_order(source,current,unavailable,flag,Fault::previous);
        result.previous=std::vector<U32>(p.logical,unavailable);
        need(result.previous.capacity()==p.logical,Fault::capacity);
        for(std::size_t i=1U;i<p.keys;++i){
            if((i&255U)==0U)stop(flag);
            const auto prior=current[i-1U],now=current[i];
            if(key_at(source,prior)==key_at(source,now)){
                need(prior<now,Fault::previous);result.previous[now]=prior;++result.work.duplicates;
            }
        }
        verify_previous(source,current,result.previous,expected_source,flag);
        result.previous_identity=previous_frame(result.previous,flag);
        need(result.work.passes==(p.keys?pass_count:0U)&&result.work.positions==pass_count*p.keys&&
            detail::source_hash(source)==expected_source,Fault::work);
        stop(flag);return result;
    } catch(const std::bad_alloc&) {throw Hold(Fault::budget);}
}
} // namespace flitz::research::split16_rank_bridge
