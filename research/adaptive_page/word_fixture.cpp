// Separate portable full-page word-worker conformance. Single-TU test-only
// friend copy of current adopted owner. Not a shipping importer or GPU runtime.
#include "tier_fixture_owner.hpp"
#include "word_page.hpp"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string_view>
#include <vector>

namespace flitzram::experimental::adaptive_page {
struct PrivateTierFixtureAccess {
    static View current(const OwnedAdaptivePage& p) noexcept {return View{p.record_};}
};
}
namespace {
namespace ap=flitzram::experimental::adaptive_page;
namespace wp=flitzram::experimental::word_page;
using Page=std::array<ap::Octet,ap::page_bytes>;
using Guarded=std::array<ap::Octet,ap::page_bytes+2U>;
constexpr auto unlimited=(std::numeric_limits<std::size_t>::max)();
static_assert(std::numeric_limits<unsigned>::digits>=32);
constexpr std::array qualities{ap::Quality::base,ap::Quality::quick,ap::Quality::balanced,ap::Quality::deep};
Page input(unsigned kind) noexcept {
    Page bytes{};
    constexpr std::array<ap::Octet, 11> phrase{'f','o','r','m','a','t',' ','v','1',';','\n'};
    std::uint32_t noise = 0x7f4a7c15U;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        noise ^= noise << 13U; noise ^= noise >> 17U; noise ^= noise << 5U;
        const auto stripe = i / 4U, lane = i % 4U;
        std::size_t v{};
        switch (kind) {
        case 0: v = 18; break;
        case 1: v = stripe * stripe + 11U * lane + 9U; break;
        case 2: v = phrase[(i + i / 47U) % phrase.size()]; break;
        case 3: v = noise & 255U; break;
        case 4: v = (i % 43U < 37U) ? 0U : (noise & 255U); break;
        case 5: v = (i % 179U < 52U) ? (i & 255U) : (stripe * 3U + lane * 17U); break;
        case 6: v = (i % 96U < 4U) ? 11U + lane : 0U; break;
        default: v = (i % 113U < 27U) ? (noise & 255U) : phrase[i % phrase.size()]; break;
        }
        bytes[i] = static_cast<ap::Octet>(v & 255U);
    }
    return bytes;
}

constexpr Page causal_input(unsigned idx) noexcept {
    Page out{};
    std::uint32_t state=0x9e3779b9U;
    unsigned x=0;
    for (std::size_t j=0;j<out.size();++j) {
        state^=state<<13;state^=state>>17;state^=state<<5;
        const unsigned g=x==0 ? 0U : x<8 ? 1U : x<64 ? 2U : 3U;
        const auto z=state&15U;
        if (z<4) { constexpr std::array<unsigned,4> lo{0,1,3,7};x=lo[(state>>4U)&3U]; }
        else if (z<8) x=32U+((5U*g+((state>>8U)&3U))%32U);
        else if (z<12) x=64U+((15U*g+((state>>8U)&7U))%64U);
        else x=128U+((31U*g+((state>>8U)&7U))%128U);
        const auto i=idx<2 ? j : (j%1024U)*4U+j/1024U;
        int value=static_cast<int>(x);
        if ((idx==1 || idx>=3) && i>=4) {
            const auto prior=static_cast<int>(out[i-4]);
            const auto pred=(idx==4 && i>=8) ? 2*prior-static_cast<int>(out[i-8]) : prior;
            value=pred+(x%2U ? -static_cast<int>(x/2U)-1 : static_cast<int>(x/2U));
        }
        out[i]=static_cast<ap::Octet>(value);
    }
    return out;
}
constexpr wp::U poison=0x5c11ba7eU;
struct WorkGuard {std::array<wp::U,4> lo;wp::Work body;std::array<wp::U,4> hi;};
struct FrameGuard {std::array<wp::U,4> lo;wp::Frame body;std::array<wp::U,4> hi;};
constexpr std::array<wp::U,4> left{0x18b903d1U,0xa18cd695U,0x24adbe12U,0xa719b610U};
constexpr std::array<wp::U,4> right{0xf1496790U,0xd18c2d10U,0x77c4a6b0U,0x58637101U};
void reset(WorkGuard& work,FrameGuard& out) noexcept {
    work.lo=left;work.hi=right;out.lo=left;out.hi=right;
    std::ranges::fill(work.body.transformed,poison);
    std::ranges::fill(work.body.front,poison);
    std::ranges::fill(work.body.side,poison);
    std::ranges::fill(work.body.recent,poison);
    std::ranges::fill(work.body.prob,poison);
    std::ranges::fill(out.body.word,poison);
}
bool guards(const WorkGuard& work,const FrameGuard& out) noexcept {
    return work.lo==left&&work.hi==right&&out.lo==left&&out.hi==right;
}
wp::Page pack(const Page& source) noexcept {
    wp::Page p{};
    for(wp::U i=0;i<wp::page;++i)wp::or_byte(p.word,i,static_cast<wp::U>(source[i]));
    return p;
}
bool complete(const wp::Frame& frame,const wp::Result& result,ap::View current) noexcept {
    if(result.status!=wp::Status::stored||current.size()<16U||result.wire!=current.size()||result.wire>wp::frame_bytes||
       result.used!=static_cast<wp::U>(current[8])+256U*current[9]||result.kind!=current[5]||result.transform!=current[6])return false;
    for(wp::U i=0;i<result.wire;++i)if(wp::get_byte(frame.word,i)!=current[i])return false;
    for(wp::U i=result.wire;i<wp::frame_bytes;++i)if(wp::get_byte(frame.word,i)!=0U)return false;
    return true;
}
bool checked_restore(const ap::OwnedAdaptivePage& owner,const Page& source) noexcept {
    Page scratch{};Guarded out{};
    out.front()=0x91U;out.back()=0x5bU;
    for(std::size_t i=0;i<source.size();++i)out[i+1U]=static_cast<ap::Octet>(source[i]^255U);
    return owner.copy_page_into(scratch,ap::Output{out}.subspan(1,ap::page_bytes))==ap::Result::restored&&
      out.front()==0x91U&&out.back()==0x5bU&&std::equal(source.begin(),source.end(),out.begin()+1);
}
bool same_input(const wp::Page& p,const Page& source) noexcept {
    for(wp::U i=0;i<wp::page;++i)if(wp::get_byte(p.word,i)!=source[i])return false;
    return true;
}
bool same_selected(const wp::Result& a,const wp::Result& b) noexcept {
    // A tighter legal cap can change the winning trial's incoming bound,
    // without changing the selected rank, streams or stored bytes.
    return a.status==b.status&&a.kind==b.kind&&a.transform==b.transform&&a.winner==b.winner&&
        a.used==b.used&&a.wire==b.wire&&a.front==b.front&&a.side==b.side;
}
void print_result(const wp::Result& r) {
    std::printf(" %u %u %u %u %u %u %u %u %u",static_cast<unsigned>(r.status),
        static_cast<unsigned>(r.kind),static_cast<unsigned>(r.transform),static_cast<unsigned>(r.winner),
        static_cast<unsigned>(r.incoming),static_cast<unsigned>(r.used),static_cast<unsigned>(r.wire),
        static_cast<unsigned>(r.front),static_cast<unsigned>(r.side));
}
struct Count {
    std::size_t rows{},frame_bytes{},logical{},holds{},plus{},copies{},changed_incoming{};
    bool bound_metadata{};
};
bool row(const Page& source,unsigned page_id,unsigned t,Count& count) {
    const auto packed=pack(source);
    ap::OwnedAdaptivePage owner;
    ap::EncodeScratch scratch{};
    if(owner.put_tier_below(source,qualities[t],scratch,unlimited)!=ap::Retain::stored||!checked_restore(owner,source))return false;
    ++count.copies;
    const auto actual=ap::PrivateTierFixtureAccess::current(owner);
    const auto charge=owner.charge();
    // Exact observed wire-sized vector capacity is this fixture's ABI eligibility,
    // not a portable allocator promise. The word core has no owner/allocation claim.
    if(actual.size()<16U||actual.size()>wp::frame_bytes||charge.actual_capacity!=actual.size()||charge.spare!=0U||charge.envelope_bytes!=16U||
       charge.retained()!=charge.object_bytes+actual.size()||charge.retained()==unlimited)return false;
    const auto total=static_cast<wp::U>(actual.size());
    WorkGuard work{};FrameGuard out{};reset(work,out);
    const auto best=wp::evaluate(packed,static_cast<wp::U>(t),wp::none,work.body,out.body);
    if(!guards(work,out)||!same_input(packed,source)||!complete(out.body,best,actual))return false;
    if(page_id>=8U&&(best.kind!=19U||best.winner!=2U*(page_id-8U)+1U||best.used!=3365U||
       best.front!=574U||best.side!=26311U||best.wire!=3392U))return false;
    const wp::Frame original=out.body; // fixture-only independent output copy, not retained owner
    const auto same_wire=[&]() {return std::ranges::equal(original.word,out.body.word);};
    reset(work,out);
    const auto equal=wp::evaluate(packed,static_cast<wp::U>(t),total,work.body,out.body);
    if(equal.status!=wp::Status::quota||!guards(work,out)||!same_input(packed,source)||
       !std::ranges::all_of(out.body.word,[](auto x){return x==poison;}))return false;
    const std::vector<ap::Octet> saved(actual.begin(),actual.end());
    if(owner.put_tier_below(source,qualities[t],scratch,charge.retained())!=ap::Retain::quota||
       !std::ranges::equal(ap::PrivateTierFixtureAccess::current(owner),saved)||
       owner.charge().retained()!=charge.retained()||!checked_restore(owner,source))return false;
    ++count.copies;++count.holds;
    reset(work,out);
    const auto plus=wp::evaluate(packed,static_cast<wp::U>(t),total+1U,work.body,out.body);
    if(!guards(work,out)||!same_input(packed,source)||!same_selected(best,plus)||!same_wire()||
       !complete(out.body,plus,ap::View{saved}))return false;
    if(owner.put_tier_below(source,qualities[t],scratch,charge.retained()+1U)!=ap::Retain::stored||
       !std::ranges::equal(ap::PrivateTierFixtureAccess::current(owner),saved)||
       owner.charge().retained()!=charge.retained()||!checked_restore(owner,source))return false;
    ++count.copies;++count.plus;
    if(count.bound_metadata) {
        // Exclusive room is one above the complete wire. A selected adaptive
        // body has a strictly smaller stripe than the prior stripe, and both
        // are 16-aligned. Thus its incoming cutoff is exactly total, not a
        // promise that the unlimited winner used the same incoming bound.
        const auto expected_incoming=plus.winner==wp::none?0U:total;
        if(equal.status!=wp::Status::quota||equal.kind!=0U||equal.transform!=0U||equal.winner!=wp::none||
           equal.incoming!=0U||equal.used!=0U||equal.wire!=0U||equal.front!=0U||equal.side!=0U||
           plus.incoming!=expected_incoming)return false;
        if(best.incoming!=plus.incoming)++count.changed_incoming;
    }
    // Actual full proposed bytes, not a copied reference stream. No addresses,
    // timing, GPU/allocator claim, or raw user data (authored fixture only).
    std::printf("WORD_ROW %u %u %u %u %u %u %u %u %u %u ",page_id,t,
        static_cast<unsigned>(best.kind),static_cast<unsigned>(best.transform),static_cast<unsigned>(best.winner),
        static_cast<unsigned>(best.incoming),static_cast<unsigned>(best.used),static_cast<unsigned>(best.wire),
        static_cast<unsigned>(best.front),static_cast<unsigned>(best.side));
    for(wp::U i=0;i<best.wire;++i)std::printf("%02x",static_cast<unsigned>(wp::get_byte(original.word,i)));
    std::putchar('\n');
    if(count.bound_metadata) {
        std::printf("WORD_BOUND %u %u %u",page_id,t,static_cast<unsigned>(total));
        print_result(equal);
        std::printf(" %u",static_cast<unsigned>(total+1U));
        print_result(plus);
        std::putchar('\n');
    }
    ++count.rows;count.frame_bytes+=best.wire;count.logical+=wp::page;
    return true;
}
bool invalid() noexcept {
    const auto source=pack(input(0));
    WorkGuard work{};FrameGuard out{};reset(work,out);
    if(wp::evaluate(source,4,wp::none,work.body,out.body).status!=wp::Status::tier||
       !guards(work,out)||!std::ranges::all_of(out.body.word,[](auto x){return x==poison;}))return false;
    reset(work,out);
    if(wp::evaluate(source,3,32,work.body,out.body).status!=wp::Status::quota||
       !guards(work,out)||!std::ranges::all_of(out.body.word,[](auto x){return x==poison;}))return false;
    return true;
}
}
int main(int argc,char** argv) {
    const bool bound_metadata=argc==2&&std::string_view{argv[1]}=="--bound-metadata";
    if(argc!=1&&!bound_metadata)return 64;
    Count count{};count.bound_metadata=bound_metadata;
    for(unsigned p=0;p<8;++p)for(unsigned t=0;t<4;++t)if(!row(input(p),p,t,count))return 41;
    for(unsigned p=0;p<5;++p)if(!row(causal_input(p),p+8U,3,count))return 42;
    if(!invalid()||count.rows!=37U||count.frame_bytes!=65056U||count.logical!=151552U||
       count.holds!=37U||count.plus!=37U||count.copies!=111U)return 43;
    if(count.bound_metadata&&count.changed_incoming!=22U)return 44;
    std::printf("WORD_PAGE portable=37 wire=65056 logical=151552 equal=37 plus=37 restored=111 invalid=2\n");
    if(count.bound_metadata)std::printf("WORD_BOUND_METADATA equal=37 plus=37 changed_incoming=22 same_incoming=15\n");
    return std::ferror(stdout)?74:0;
}
