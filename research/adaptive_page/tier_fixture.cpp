// Private tier correctness witness; eight deterministic owned pages, not a corpus or timing run.
#include "tier_fixture_owner.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <vector>

namespace flitzram::experimental::adaptive_page {
// This helper exists only with the separately held single-TU fixture copy.
struct PrivateTierFixtureAccess {
    static View current(const OwnedAdaptivePage& p) noexcept { return View{p.record_}; }
};
}

namespace {
namespace ap = flitzram::experimental::adaptive_page;
namespace wr = ap::writer_detail;
using Page = std::array<ap::Octet, ap::page_bytes>;
using Guarded = std::array<ap::Octet, ap::page_bytes + 2>;
constexpr auto unlimited = (std::numeric_limits<std::size_t>::max)();
constexpr auto no_winner = unlimited;
constexpr std::array modes{ap::Mode::pooled, ap::Mode::causal};
constexpr std::array transforms{ap::Transform::identity, ap::Transform::delta4,
    ap::Transform::lanes4, ap::Transform::delta4_lanes, ap::Transform::delta2_4_lanes};
constexpr std::array tiers{ap::Quality::base, ap::Quality::quick, ap::Quality::balanced, ap::Quality::deep};
constexpr std::array<std::size_t, 4> ranks{0, 1, 3, 10};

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

bool restored(const Guarded& out, const Page& expected) noexcept {
    return out.front() == 0x91U && out.back() == 0x5bU &&
        std::equal(expected.begin(), expected.end(), out.begin() + 1);
}

std::size_t rle_count(const Page& input) noexcept {
    std::size_t chunks=0;
    for (std::size_t start=0; start<input.size();) {
        auto end=start+1;
        while (end<input.size() && input[end]==input[start]) ++end;
        chunks+=(end-start+254U)/255U;
        start=end;
    }
    return 2U*chunks;
}

std::size_t aligned(std::size_t n) noexcept { return ((n+15U)/16U)*16U; }

struct Trial {
    std::size_t rank{}, used{}, front{}, side{};
    std::vector<ap::Octet> across;
};
Trial price(const Page& page, std::size_t rank, ap::EncodeScratch& work, std::size_t cutoff) {
    const auto body=wr::trial(page,modes[rank%2],ap::detail::shape(transforms[rank/2]),cutoff,work);
    Trial t{rank,body.used,body.front_bits,body.side_bits,{}};
    if (t.used) {
        const auto f=(t.front+7U)/8U, s=(t.side+7U)/8U;
        if (f>work.front.size() || s>work.side.size() || 4U+f+s!=t.used) return {};
        t.across.reserve(f+s);
        for (std::size_t i=0;i<f;++i) t.across.push_back(work.front[i]);
        for (std::size_t i=0;i<s;++i) t.across.push_back(work.side[i]);
    }
    return t;
}

bool match(const Trial& t, const ap::EncodeScratch& work) {
    std::size_t i=0;
    for (std::size_t f=0;f<(t.front+7U)/8U;++f) {
        if (t.across[i++] != work.front[f]) return false;
    }
    for (std::size_t s=0;s<(t.side+7U)/8U;++s) {
        if (t.across[i++] != work.side[s]) return false;
    }
    return i==t.across.size();
}


std::vector<ap::Octet> expected_wire(const Page& page, std::size_t n,
                                    std::size_t winner, const Trial* t) {
    std::vector<ap::Octet> frame(16U+aligned(n),ap::Octet{0});
    frame[0]=0x4c;frame[1]=0x31;frame[2]=0x36;frame[3]=0x50;frame[4]=1;
    const auto set16=[&](std::size_t at,std::size_t v) {
        frame[at]=static_cast<ap::Octet>(v%256U);
        frame[at+1U]=static_cast<ap::Octet>(v/256U);
    };
    set16(8,n);set16(10,4096);set16(12,aligned(n));
    if (t) {
        frame[5]=static_cast<ap::Octet>(modes[winner%2U]);
        frame[6]=static_cast<ap::Octet>(transforms[winner/2U]);
        frame[7]=1;
        set16(16,t->front);set16(18,t->side);
        if (t->across.size()+4U!=n) return {};
        for (std::size_t i=0;i<t->across.size();++i) frame[20+i]=t->across[i];
        return frame;
    }
    if (n==4096) {
        for (std::size_t i=0;i<page.size();++i) frame[16+i]=page[i];
        return frame;
    }
    frame[5]=1;
    std::size_t written=0;
    for (std::size_t at=0;at<page.size();) {
        auto end=at+1;
        while (end<page.size() && page[end]==page[at]) ++end;
        for (auto left=end-at;left;) {
            const auto part=(std::min)(left,std::size_t{255});
            if (written+2U>n) return {};
            frame[16+written]=static_cast<ap::Octet>(part);
            frame[17+written]=page[at];
            written+=2;left-=part;
        }
        at=end;
    }
    if (written!=n) return {};
    return frame;
}

bool same_record(const ap::OwnedAdaptivePage& owner,const std::vector<ap::Octet>& wire) {
    return !wire.empty() && std::ranges::equal(ap::PrivateTierFixtureAccess::current(owner),wire);
}

struct Counts { std::size_t ties{}, wins{}, adaptive{}, replayed{}, full_recovered{}; };
bool one(const Page& page, Counts& counts) {
    ap::EncodeScratch theory, work;
    // Enumerate all ten at the broad legal cutoff, once. This deliberately does
    // not use the evolving incumbent or owner trial selection of the subject.
    std::array<Trial,10> prices{};
    for (std::size_t i=0;i<prices.size();++i)
        prices[i]=price(page,i,theory,ap::page_bytes);
    const auto rle=rle_count(page);
    const auto simple=aligned(rle)<ap::page_bytes ? rle : ap::page_bytes;
    std::size_t previous_charge=0, previous_winner=no_winner;
    std::vector<ap::Octet> previous_wire;
    for (std::size_t t=0;t<tiers.size();++t) {
        auto n=simple, winner=no_winner, incoming=std::size_t{0};
        for (std::size_t i=0;i<ranks[t];++i) if (prices[i].used && aligned(prices[i].used)<aligned(n)) {
            incoming=aligned(n);
            n=prices[i].used;
            winner=i;
        }
        ap::OwnedAdaptivePage owner;
        if (owner.put_tier_below(page,tiers[t],work,unlimited)!=ap::Retain::stored) return false;
        const auto bill=owner.charge();
        const auto kind=winner==no_winner ? (simple==ap::page_bytes ? ap::RecordKind::raw : ap::RecordKind::runs) :
            (modes[winner%2]==ap::Mode::pooled ? ap::RecordKind::adaptive_pooled : ap::RecordKind::adaptive_causal);
        if (owner.kind()!=kind || bill.envelope_bytes!=16 || bill.payload_bytes!=n ||
            bill.stripe_pad!=aligned(n)-n || bill.actual_capacity<16U+aligned(n) ||
            bill.spare!=bill.actual_capacity-(16U+aligned(n))) return false;
        const auto wire=expected_wire(page,n,winner,winner==no_winner ? nullptr : &prices[winner]);
        if (!same_record(owner,wire)) return false;
        if (t==1) {
            ap::OwnedAdaptivePage previous_api;
            if (previous_api.put_below(page,ap::Mode::pooled,ap::Transform::identity,theory,unlimited)!=
                ap::Retain::stored || !same_record(previous_api,wire)) return false;
        }
        if (t) {
            if (aligned(n)>previous_charge) return false;
            if (aligned(n)==previous_charge) {
                if (winner!=previous_winner || previous_wire!=wire) return false;
                ++counts.ties;
            } else ++counts.wins;
        }
        if (winner!=no_winner) {
            ++counts.adaptive;
            if (!match(prices[winner],work)) return false;
            if (winner+1U<ranks[t]) {
                // Both predicates are actual encoding invocations on this exact
                // selected page/offer. The strict replay bound is not a size cap.
                if (price(page,winner,theory,aligned(n)).used!=0) return false;
                const auto replay=price(page,winner,theory,incoming);
                if (replay.used!=n || replay.front!=prices[winner].front || replay.side!=prices[winner].side ||
                    replay.across!=prices[winner].across) return false;
                ++counts.replayed;
            }
        }
        Page scratch{};
        Guarded out{};
        out.front()=0x91U;
        out.back()=0x5bU;
        const auto span=ap::Output{out}.subspan(1,ap::page_bytes);
        if (owner.copy_page_into(scratch,span)!=ap::Result::restored || !restored(out,page)) return false;
        const auto pre=out;
        const auto unchanged=bill.retained();
        if (owner.put_tier_below(page,tiers[t],work,bill.object_bytes+16U+aligned(n))!=ap::Retain::quota ||
            owner.put_tier_below(ap::View{work.transformed},tiers[t],work,unlimited)!=ap::Retain::overlap ||
            owner.put_tier_below(ap::View{page}.first(ap::page_bytes-1),tiers[t],work,unlimited)!=ap::Retain::extent ||
            owner.put_tier_below(page,static_cast<ap::Quality>(91),work,unlimited)!=ap::Retain::profile ||
            owner.kind()!=kind || owner.charge().retained()!=unchanged || !same_record(owner,wire) ||
            owner.copy_page_into(scratch,span)!=ap::Result::restored || out!=pre) return false;
        // Exercise the real exclusive retained boundary against a different
        // live record. The equal-budget refusal must leave that record intact.
        Page prior_page{};
        prior_page.fill(static_cast<ap::Octet>(page.front() ^ 0xffU));
        ap::OwnedAdaptivePage boundary;
        if (boundary.put_tier_below(prior_page,ap::Quality::base,work,unlimited)!=ap::Retain::stored) return false;
        const auto old=ap::PrivateTierFixtureAccess::current(boundary);
        const std::vector<ap::Octet> saved(old.begin(),old.end());
        const auto saved_charge=boundary.charge().retained();
        if (boundary.put_tier_below(page,tiers[t],work,unchanged)!=ap::Retain::quota ||
            boundary.charge().retained()!=saved_charge || !same_record(boundary,saved) ||
            boundary.copy_page_into(scratch,span)!=ap::Result::restored || !restored(out,prior_page)) return false;
        if (boundary.put_tier_below(page,tiers[t],work,unchanged+1U)!=ap::Retain::stored ||
            boundary.charge().retained()!=unchanged || !same_record(boundary,wire) ||
            boundary.copy_page_into(scratch,span)!=ap::Result::restored || !restored(out,page)) return false;
        previous_charge=aligned(n);
        previous_winner=winner;
        previous_wire=wire;
        ++counts.full_recovered;
    }
    return true;
}
} // namespace

int main(int argc, char*[]) {
    if (argc!=1) return 2;
    Counts counts;
    try {
        for (unsigned i=0;i<8;++i) if (!one(input(i),counts)) return 3;
    } catch (...) { return 4; }
    if (counts.full_recovered!=32 || counts.ties+counts.wins!=24) return 5;
    return std::printf("U16_TIER owned_pages=8 whole_frames=32 restored=%zu ties=%zu strict=%zu adaptive=%zu replayed=%zu\n",
        counts.full_recovered,counts.ties,counts.wins,counts.adaptive,counts.replayed)<0 || std::fflush(stdout)!=0 ? 6 : 0;
}
