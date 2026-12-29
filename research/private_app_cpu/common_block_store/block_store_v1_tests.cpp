// Original fixed9 directed store controls; no product, GPU, external input or performance benchmark.
#include "block_store_v1.hpp"
#include "../owned_clean_phrase/owned_v2_sha256.hpp"
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
#include "block_store_v1_test_probe.hpp"
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {
namespace st=flitz::research::private_v1_store;
namespace codec=flitz::codec::v1;
namespace sha=flitz::research::app_owned_v2::digest;
using Byte=codec::Byte;
using Bytes=std::vector<Byte>;
using Status=st::Status;
constexpr auto limit=st::maximum_stage;
std::size_t checks=0U, full_reads=0U, slice_reads=0U, exported=0U, commits=0U, refused=0U, faults=0U;
void check(bool ok,const char* why) {
    if (!ok) throw std::logic_error(why);
    ++checks;
}
void refuse(st::Mutation got,Status want) {
    check(got==st::Mutation{want},"mutation refusal zero");
    ++refused;
}
void refuse(Status got,Status want) {
    check(got==want,"status refusal");
    ++refused;
}
enum class Kind { constant,counter,motif,structured,xorshift,sparse };
struct Spec { const char* id;std::size_t n;Kind kind;std::uint32_t seed;std::string_view sha256; };
constexpr std::array<Spec,9U> specs{{
    {"A01",1U,Kind::constant,173U,"22adaf058a2cb668b15cb4c1f30e7cc720bbe38c146544169db35fbf630389c4"},
    {"A02",65U,Kind::counter,31U,"70aa60d752a96bb3ddf0be94426e7388d5e6dbcd20a7bb1f1fce5817866b4064"},
    {"A03",257U,Kind::constant,93U,"9bf440c26b8118104b7c62e342d912f15adb644459fa3c1b0019b4ed15402cff"},
    {"A04",4096U,Kind::motif,19U,"57495b36c329b2d8aacef4efbb859be00e8f0f245924afcc7f2d270dbc34e56f"},
    {"A05",511U,Kind::structured,127U,"5b34b72d51718f6fee1b0699ac3cbac6a628d427d4c307d17ae4303b86e2a6e8"},
    {"A06",1553U,Kind::xorshift,2317637329U,"243229bb853654e951d0ef8432651f9297d272ee1b08e84947734fe1774adfb3"},
    {"A07",65536U,Kind::xorshift,1369174140U,"acd80c1575cb5f83aebc95ea05cec99331678290049879d4bd892da5b05cfcd8"},
    {"A08",8191U,Kind::sparse,41U,"827ebc7a53b3d245b1f72336fa339fa3bc51a2343443e421563eb48edecf2ffc"},
    {"A09",777U,Kind::counter,188U,"9c2fab955ef1dc4737e4c80977ee3cd46ef47672c10e7c403fc1f8947e2ba529"}
}};
[[nodiscard]] std::string hex(const codec::Digest& digest) {
    constexpr std::string_view digits="0123456789abcdef";
    std::string s;
    s.reserve(64U);
    for (const auto b : digest) {
        const auto v=std::to_integer<unsigned>(b);
        s.push_back(digits[v>>4U]);s.push_back(digits[v&15U]);
    }
    return s;
}
[[nodiscard]] Bytes make(Spec s) {
    Bytes out(s.n);
    auto v=s.seed;
    for (std::size_t i=0U;i<s.n;++i) {
        const auto p=static_cast<std::uint32_t>(i);
        std::uint32_t q=0U;
        switch (s.kind) {
            case Kind::constant:q=s.seed;break;
            case Kind::counter:q=s.seed+37U*p+p/8U;break;
            case Kind::motif:q=17U*(p%13U)+s.seed;break;
            case Kind::structured:q=(p%31U<25U)?7U*(p%31U)+s.seed:(p/32U^s.seed);break;
            case Kind::xorshift:v^=v<<13U;v^=v>>17U;v^=v<<5U;q=v;break;
            case Kind::sparse:q=(p%127U<7U)?s.seed+19U*(p%7U):0U;break;
        }
        out[i]=static_cast<Byte>(q&255U);
    }
    return out;
}
struct Baseline { Bytes source,wire;codec::Meta meta{}; };
using Baselines=std::array<Baseline,specs.size()>;
[[nodiscard]] Baselines baseline() {
    Baselines r{};
    const std::atomic_bool stop{false};
    for (std::size_t i=0U;i<r.size();++i) {
        auto& b=r[i];
        b.source=make(specs[i]);
        const auto digest=sha::sha256(b.source);
        check(digest.has_value() && hex(*digest)==specs[i].sha256,"fixed input pin");
        b.wire.resize(codec::fixed+b.source.size());
        const auto result=codec::encode(b.source,b.wire,codec::encode_named,stop);
        check(result.status==codec::Status::ok && result.meta.digest==*digest &&
              result.meta.logical==b.source.size() && result.written<=b.wire.size(),"direct old encoder");
        b.meta=result.meta;b.wire.resize(result.written);
        const auto inspection=codec::inspect(b.wire);
        check(inspection.status==codec::Status::ok && inspection.meta==b.meta,"direct inspect");
        Bytes cold(b.source.size());
        check(codec::decode(b.wire,b.meta,0U,cold,codec::decode_named,stop)==codec::Status::ok &&
              cold==b.source,"direct independent cold");
        std::cout << "BASELINE " << specs[i].id << " logical=" << b.source.size() << " wire=" << b.wire.size()
                  << " mode=" << static_cast<std::uint32_t>(b.meta.codec) << '\n';
    }
    return r;
}
struct Snapshot {
    st::Info info{};
    std::array<st::SlotInfo,st::maximum_slots> meta{};
    std::array<Bytes,st::maximum_slots> wire{};
    bool operator==(const Snapshot&) const = default;
};
[[nodiscard]] Snapshot snapshot(const st::StoreV1& owner) {
    Snapshot r{};
    r.info=owner.observe();
    check(r.info.status==Status::observed && r.info.ready && !r.info.closed,"snapshot owner ready");
    const std::atomic_bool stop{false};
    std::size_t occupied=0U, logical=0U, retained=st::fixed_named;
    for (std::size_t i=0U;i<r.info.slots;++i) {
        r.meta[i]=owner.slot_info(r.info.generation,i);
        if (r.meta[i].status==Status::empty) {
            check(r.meta[i]==st::SlotInfo{Status::empty},"empty zero meta");
            continue;
        }
        check(r.meta[i].status==Status::observed && r.meta[i].index==i &&
              r.meta[i].revision>0U && r.meta[i].revision<=r.info.generation,"slot identity");
        r.wire[i].resize(r.meta[i].wire_bytes);
        check(owner.export_wire(r.info.generation,i,r.wire[i],r.info.named_retained,stop)==Status::exported,"exact export snapshot");
        ++exported;++occupied;logical+=r.meta[i].meta.logical;retained+=r.meta[i].wire_bytes;
    }
    check(occupied==r.info.occupied && logical==r.info.logical && retained==r.info.named_retained,"external accounting");
    return r;
}
void retained(const st::StoreV1& owner,const Snapshot& before) {
    check(snapshot(owner)==before,"old owner byte-exact");
}
[[nodiscard]] std::size_t apply_need(std::size_t old,std::span<const st::Edit> edits) {
    std::size_t sum=0U, largest=0U, logical=0U, formed=0U;
    for (const auto& e : edits) {
        if (e.change==st::Change::put) {
            const auto upper=e.source.size()+codec::fixed;
            sum+=upper;largest=(std::max)(largest,upper);logical=(std::max)(logical,e.source.size());
            ++formed;
        }
    }
    return old+sum+largest+logical+(formed?codec::encode_named+codec::decode_named:0U);
}
[[nodiscard]] std::size_t recover_need(std::size_t old,std::span<const st::RecoveryEdit> edits) {
    std::size_t sum=0U, logical=0U, formed=0U;
    for (const auto& e : edits) {
        if (e.change==st::Change::put) {
            sum+=e.wire.size();logical=(std::max)(logical,static_cast<std::size_t>(e.expected.logical));++formed;
        }
    }
    return old+sum+logical+(formed?codec::decode_named:0U);
}
void commit(const st::Mutation& m,std::uint64_t gen,std::size_t required,std::size_t changed,std::size_t formed,
            const st::StoreV1& owner) {
    check(m.status==Status::committed && m.generation==gen && m.required_stage==required &&
          m.changed==changed && m.formed==formed && m.cold==formed,"commit typed result");
    const auto obs=owner.observe();
    check(obs.generation==gen && obs.occupied==m.occupied && obs.logical==m.logical &&
          obs.named_retained==m.named_retained,"commit accounting");
    ++commits;
}
void slot(const st::StoreV1& owner,std::uint64_t gen,std::size_t index,std::uint64_t revision,const Baseline& b) {
    const std::atomic_bool stop{false};
    const auto info=owner.slot_info(gen,index);
    check(info==st::SlotInfo{Status::observed,index,revision,b.meta,b.wire.size()},"slot meta exact");
    const auto old=owner.observe();
    const auto required=old.named_retained+codec::decode_named+b.source.size();
    Bytes out(b.source.size(),Byte{0xa5}), before=out;
    refuse(owner.read_into(gen,index,0U,out,required-1U,stop),Status::staging_quota);
    check(out==before,"read stage refusal canary");
    check(owner.read_into(gen,index,0U,out,required,stop)==Status::restored && out==b.source,"full cold restore");
    ++full_reads;
    const auto offset=b.source.size()/2U, count=b.source.size()-offset;
    Bytes slice(count,Byte{0xa5});
    check(owner.read_into(gen,index,offset,slice,required+1U,stop)==Status::restored &&
          std::equal(slice.begin(),slice.end(),b.source.begin()+static_cast<std::ptrdiff_t>(offset)),"cold slice restore");
    ++slice_reads;
    Bytes wire(b.wire.size(),Byte{0xa5}), wire_before=wire;
    refuse(owner.export_wire(gen,index,wire,old.named_retained-1U,stop),Status::staging_quota);
    check(wire==wire_before,"export refusal canary");
    check(owner.export_wire(gen,index,wire,old.named_retained,stop)==Status::exported && wire==b.wire,"wire exact old direct");
    ++exported;
}
// Small direct single-read slices must not change full conservative admission.
void slice_boundaries(const st::StoreV1& owner,std::uint64_t gen,std::size_t index,
                      const Baseline& b,codec::Codec mode,std::size_t interior) {
    const std::atomic_bool stop{false},cancelled{true};
    const auto old=owner.observe();
    const auto info=owner.slot_info(gen,index);
    const auto logical=b.source.size();
    check((mode==codec::Codec::raw || mode==codec::Codec::js) && b.meta.codec==mode &&
          logical>=9U && interior>0U && interior<=logical-7U,"small slice fixed geometry");
    check(old.status==Status::observed && old.ready && !old.closed && old.generation==gen &&
          info.status==Status::observed && info.index==index && info.revision>0U &&
          info.revision<=gen && info.meta==b.meta && info.wire_bytes==b.wire.size(),"small slice pre-owner");
    const auto required=old.named_retained+codec::decode_named+logical;
    struct Range { std::size_t offset,count; };
    const std::array<Range,3U> ranges{{{0U,1U},{interior,7U},{logical-2U,2U}}};
    std::array<Byte,9U> sentinel{};
    sentinel.fill(Byte{0xa5});
    for (const auto range : ranges) {
        auto arena=sentinel,expected=sentinel;
        std::copy_n(b.source.begin()+static_cast<std::ptrdiff_t>(range.offset),range.count,expected.begin()+1);
        auto output=std::span<Byte>{arena}.subspan(1U,range.count);
        check(owner.read_into(gen,index,range.offset,output,required,stop)==Status::restored &&
              arena==expected,"small slice exact guarded restore");
        ++slice_reads;
    }
    auto arena=sentinel;
    const auto refusal=[&](std::size_t offset,std::size_t count,std::size_t stage,
                           const std::atomic_bool& flag,Status want) {
        refuse(owner.read_into(gen,index,offset,std::span<Byte>{arena}.subspan(1U,count),stage,flag),want);
        check(arena==sentinel,"small slice full refusal canary");
    };
    refusal(0U,0U,required,stop,Status::extent);
    refusal(logical+1U,1U,required,stop,Status::extent);
    refusal(logical-1U,2U,required,stop,Status::extent);
    refusal(interior,7U,required-1U,stop,Status::staging_quota);
    refusal(logical-1U,1U,required,cancelled,Status::cancelled);
    check(owner.observe()==old && owner.slot_info(gen,index)==info,"small slice owner unchanged");
    Bytes wire(info.wire_bytes,Byte{0xa5});
    check(owner.export_wire(gen,index,wire,old.named_retained,stop)==Status::exported &&
          wire==b.wire,"small slice old wire unchanged");
    ++exported;
}
void mutation_and_recovery(const Baselines& b) {
    const std::atomic_bool stop{false},cancelled{true};
    auto c=st::StoreV1::create(16U,st::maximum_retained);
    check(c.status==Status::created && c.owner!=nullptr,"create");
    auto& owner=*c.owner;
    const auto empty=snapshot(owner);
    check(empty.info.generation==0U && empty.info.named_retained==st::fixed_named,"empty owner");
    const std::array e1{st::Edit{1U,st::Change::put,b[0].source},st::Edit{5U,st::Change::put,b[2].source},
                        st::Edit{12U,st::Change::put,b[3].source}};
    const auto n1=apply_need(empty.info.named_retained,e1);
    refuse(owner.apply(0U,e1,n1-1U,stop),Status::staging_quota);retained(owner,empty);
    refuse(owner.apply(0U,e1,n1,cancelled),Status::cancelled);retained(owner,empty);
    commit(owner.apply(0U,e1,n1,stop),1U,n1,3U,3U,owner);
    slot(owner,1U,1U,1U,b[0]);slot(owner,1U,5U,1U,b[2]);slot(owner,1U,12U,1U,b[3]);
    slice_boundaries(owner,1U,12U,b[3],codec::Codec::js,137U);
    const auto first=snapshot(owner);
    const std::array e2{st::Edit{1U,st::Change::erase,{}},st::Edit{5U,st::Change::put,b[4].source},
                        st::Edit{9U,st::Change::put,b[1].source}};
    const auto n2=apply_need(first.info.named_retained,e2);
    refuse(owner.apply(0U,e2,n2,stop),Status::stale);retained(owner,first);
    refuse(owner.apply(1U,e2,n2-1U,stop),Status::staging_quota);retained(owner,first);
    commit(owner.apply(1U,e2,n2+1U,stop),2U,n2,3U,2U,owner);
    check(owner.slot_info(2U,1U)==st::SlotInfo{Status::empty},"erased slot");
    refuse(owner.slot_info(1U,12U).status,Status::stale);
    slot(owner,2U,5U,2U,b[4]);slot(owner,2U,9U,2U,b[1]);slot(owner,2U,12U,1U,b[3]);
    const auto second=snapshot(owner);
    check(second.meta[12]==first.meta[12] && second.wire[12]==first.wire[12],"untouched revision and wire");
    const std::array recovery{st::RecoveryEdit{0U,st::Change::put,b[5].wire,b[5].meta},
                              st::RecoveryEdit{3U,st::Change::put,b[7].wire,b[7].meta},
                              st::RecoveryEdit{12U,st::Change::put,b[8].wire,b[8].meta}};
    const auto nr=recover_need(second.info.named_retained,recovery);
    refuse(owner.recover(2U,recovery,nr-1U,stop),Status::staging_quota);retained(owner,second);
    commit(owner.recover(2U,recovery,nr,stop),3U,nr,3U,3U,owner);
    slot(owner,3U,0U,3U,b[5]);slot(owner,3U,3U,3U,b[7]);slot(owner,3U,12U,3U,b[8]);
    const auto third=snapshot(owner);
    check(third.meta[5]==second.meta[5] && third.wire[5]==second.wire[5],"second untouched wire");
    const std::array erase{st::Edit{0U,st::Change::erase,{}},st::Edit{9U,st::Change::erase,{}}};
    commit(owner.apply(3U,erase,third.info.named_retained,stop),4U,third.info.named_retained,2U,0U,owner);
    check(owner.slot_info(4U,0U).status==Status::empty && owner.slot_info(4U,9U).status==Status::empty,"erase-only");
    const auto fourth=snapshot(owner);
    const std::array over{st::Edit{0U,st::Change::erase,{}}};
    refuse(owner.apply(4U,over,limit,stop),Status::empty);retained(owner,fourth);
    const std::array bad_order{st::Edit{5U,st::Change::put,b[0].source},st::Edit{3U,st::Change::put,b[1].source}};
    refuse(owner.apply(4U,bad_order,limit,stop),Status::sequence);
    const std::array duplicate{st::Edit{5U,st::Change::put,b[0].source},st::Edit{5U,st::Change::put,b[1].source}};
    refuse(owner.apply(4U,duplicate,limit,stop),Status::sequence);
    const std::array beyond{st::Edit{16U,st::Change::put,b[0].source}};
    refuse(owner.apply(4U,beyond,limit,stop),Status::sequence);
    const std::array invalid{st::Edit{2U,static_cast<st::Change>(7),b[0].source}};
    refuse(owner.apply(4U,invalid,limit,stop),Status::sequence);
    const std::array empty_put{st::Edit{2U,st::Change::put,{}}};
    refuse(owner.apply(4U,empty_put,limit,stop),Status::extent);
    const std::array dirty_erase{st::Edit{5U,st::Change::erase,b[0].source}};
    refuse(owner.apply(4U,dirty_erase,limit,stop),Status::extent);
    refuse(owner.apply(4U,{},limit,stop),Status::extent);
    std::array<st::Edit,9U> too_many{};
    refuse(owner.apply(4U,too_many,limit,stop),Status::extent);
    const std::array valid{st::Edit{2U,st::Change::put,b[0].source}};
    refuse(owner.apply(4U,valid,limit+1U,stop),Status::limits);
    auto wrong=b[0].meta;wrong.digest[0]^=Byte{1};
    const std::array wrong_meta{st::RecoveryEdit{2U,st::Change::put,b[0].wire,wrong}};
    refuse(owner.recover(4U,wrong_meta,limit,stop),Status::record);
    Bytes corrupt=b[0].wire;corrupt[0]^=Byte{1};
    const std::array wrong_wire{st::RecoveryEdit{2U,st::Change::put,corrupt,b[0].meta}};
    refuse(owner.recover(4U,wrong_wire,limit,stop),Status::record);
    wrong=b[0].meta;++wrong.body;
    const std::array wrong_extent{st::RecoveryEdit{2U,st::Change::put,b[0].wire,wrong}};
    refuse(owner.recover(4U,wrong_extent,limit,stop),Status::extent);
    const std::array dirty_import_erase{st::RecoveryEdit{5U,st::Change::erase,{},b[0].meta}};
    refuse(owner.recover(4U,dirty_import_erase,limit,stop),Status::extent);
    // Pairwise source alias, descriptors, cancellation and full owner object extent.
    const std::array same{st::Edit{2U,st::Change::put,b[1].source},st::Edit{4U,st::Change::put,b[1].source}};
    refuse(owner.apply(4U,same,limit,stop),Status::overlap);
    std::array self{st::Edit{2U,st::Change::put,{}}};
    self[0].source=std::as_bytes(std::span<const st::Edit>{self});
    refuse(owner.apply(4U,self,limit,stop),Status::overlap);
    const std::array stop_alias{st::Edit{2U,st::Change::put,std::as_bytes(std::span<const std::atomic_bool>{&stop,1U})}};
    refuse(owner.apply(4U,stop_alias,limit,stop),Status::overlap);
    const std::array owner_alias{st::Edit{2U,st::Change::put,std::as_bytes(std::span<const st::StoreV1>{&owner,1U})}};
    refuse(owner.apply(4U,owner_alias,limit,stop),Status::overlap);
    retained(owner,fourth);
    Bytes out(1U,Byte{0xa5}),before=out;
    refuse(owner.read_into(3U,5U,0U,out,limit,stop),Status::stale);
    refuse(owner.read_into(4U,2U,0U,out,limit,stop),Status::empty);
    refuse(owner.read_into(4U,5U,b[4].source.size(),out,limit,stop),Status::extent);
    refuse(owner.read_into(4U,5U,0U,out,limit,cancelled),Status::cancelled);
    refuse(owner.export_wire(4U,5U,out,limit,stop),Status::extent);
    check(out==before,"read and export failures unchanged");
    std::atomic_bool mutable_stop{false};
    auto overlap_stop=std::as_writable_bytes(std::span<std::atomic_bool>{&mutable_stop,1U}).first(1U);
    refuse(owner.read_into(4U,5U,0U,overlap_stop,limit,mutable_stop),Status::overlap);
    auto overlap_owner=std::as_writable_bytes(std::span<st::StoreV1>{&owner,1U}).first(1U);
    refuse(owner.read_into(4U,5U,0U,overlap_owner,limit,stop),Status::overlap);
    retained(owner,fourth);
    refuse(owner.close(3U),Status::stale);retained(owner,fourth);
    check(owner.close(4U)==Status::closed,"close");
    const auto closed=owner.observe();
    check(closed.status==Status::observed && closed.closed && !closed.ready && closed.generation==4U &&
          closed.occupied==0U && closed.named_retained==st::fixed_named,"closed ledger");
    refuse(owner.apply(4U,valid,limit,stop),Status::state);
    refuse(owner.read_into(4U,5U,0U,out,limit,stop),Status::state);
    refuse(owner.close(4U),Status::state);
}
void quotas(const Baselines& b) {
    const std::atomic_bool stop{false};
    check(st::StoreV1::create(0U,st::maximum_retained).status==Status::extent,"zero cap");
    check(st::StoreV1::create(st::maximum_slots+1U,st::maximum_retained).status==Status::extent,"slot cap");
    check(st::StoreV1::create(1U,st::fixed_named-1U).status==Status::limits,"fixed floor");
    check(st::StoreV1::create(1U,st::maximum_retained+1U).status==Status::limits,"retained cap");
    const std::array too_low{st::Edit{0U,st::Change::put,b[0].source}};
    auto a=st::StoreV1::create(1U,st::fixed_named+codec::fixed);
    check(a.owner!=nullptr,"prequota owner");
    const auto old=snapshot(*a.owner);
    refuse(a.owner->apply(0U,too_low,limit,stop),Status::retained_quota);retained(*a.owner,old);
    auto c=st::StoreV1::create(1U,st::fixed_named+b[0].wire.size());
    check(c.owner!=nullptr,"postquota owner");
    const auto pre=snapshot(*c.owner);
    const std::array post{st::Edit{0U,st::Change::put,b[1].source}};
    refuse(c.owner->apply(0U,post,limit,stop),Status::retained_quota);retained(*c.owner,pre);
    const std::array rec{st::RecoveryEdit{0U,st::Change::put,b[1].wire,b[1].meta}};
    refuse(c.owner->recover(0U,rec,limit,stop),Status::retained_quota);retained(*c.owner,pre);
    const auto needed=apply_need(pre.info.named_retained,too_low);
    commit(c.owner->apply(0U,too_low,needed,stop),1U,needed,1U,1U,*c.owner);
    slot(*c.owner,1U,0U,1U,b[0]);
    auto d=st::StoreV1::create(1U,st::fixed_named+b[2].wire.size());
    check(d.owner!=nullptr,"exact selected retained owner");
    const std::array compressed{st::Edit{0U,st::Change::put,b[2].source}};
    const auto n=apply_need(st::fixed_named,compressed);
    commit(d.owner->apply(0U,compressed,n,stop),1U,n,1U,1U,*d.owner);
    slot(*d.owner,1U,0U,1U,b[2]);
    // Maximum slot ordinal and maximum logical block; independent direct wire.
    auto m=st::StoreV1::create(st::maximum_slots,st::maximum_retained);
    check(m.owner!=nullptr,"max store");
    const std::array max_block{st::Edit{255U,st::Change::put,b[6].source}};
    const auto need=apply_need(st::fixed_named,max_block);
    commit(m.owner->apply(0U,max_block,need,stop),1U,need,1U,1U,*m.owner);
    slot(*m.owner,1U,255U,1U,b[6]);
    slice_boundaries(*m.owner,1U,255U,b[6],codec::Codec::raw,32767U);
}
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
void injected(const Baselines& b) {
    namespace fp=st::fixture;
    std::atomic_bool stop{false};
    auto c=st::StoreV1::create(4U,st::maximum_retained);
    check(c.owner!=nullptr,"probe owner");
    auto& owner=*c.owner;
    const std::array initial{st::Edit{1U,st::Change::put,b[0].source}};
    const auto n0=apply_need(st::fixed_named,initial);
    commit(owner.apply(0U,initial,n0,stop),1U,n0,1U,1U,owner);
    const auto old=snapshot(owner);
    const std::array edits{st::Edit{0U,st::Change::put,b[1].source},st::Edit{1U,st::Change::put,b[4].source}};
    const auto need=apply_need(old.info.named_retained,edits);
    for (std::size_t i=1U;i<=6U;++i) {
        fp::arm(i,nullptr,false);
        refuse(owner.apply(1U,edits,need,stop),Status::allocation);
        check(fp::observe().allocations==i,"exact own apply allocation fault");
        fp::clear();retained(owner,old);++faults;
    }
    std::atomic_bool final_stop{false};
    fp::arm(0U,&final_stop,true);
    refuse(owner.apply(1U,edits,need,final_stop),Status::cancelled);
    const auto final_probe=fp::observe();
    check(final_stop.load() && final_probe.allocations==6U && final_probe.stop_injected && final_probe.busy_seen,
          "final cancellation and deterministic busy");
    fp::clear();retained(owner,old);
    const std::array rec{st::RecoveryEdit{0U,st::Change::put,b[1].wire,b[1].meta},
                         st::RecoveryEdit{1U,st::Change::put,b[4].wire,b[4].meta}};
    const auto n=recover_need(old.info.named_retained,rec);
    for (std::size_t i=1U;i<=4U;++i) {
        fp::arm(i,nullptr,false);
        refuse(owner.recover(1U,rec,n,stop),Status::allocation);
        check(fp::observe().allocations==i,"exact own recovery allocation fault");
        fp::clear();retained(owner,old);++faults;
    }
    Bytes out(1U,Byte{0xa5}),before=out;
    fp::arm(1U,nullptr,false);
    refuse(owner.read_into(1U,1U,0U,out,limit,stop),Status::allocation);
    check(fp::observe().allocations==1U && out==before,"read private scratch allocation hold");
    fp::clear();++faults;
    std::atomic_bool late_read{false};
    fp::arm(0U,&late_read,false);
    refuse(owner.read_into(1U,1U,0U,out,limit,late_read),Status::cancelled);
    check(late_read.load() && fp::observe().stop_injected && out==before,"read before publish cancel");
    fp::clear();
    Bytes wire(b[0].wire.size(),Byte{0xa5}),wire_before=wire;
    std::atomic_bool late_export{false};
    fp::arm(0U,&late_export,false);
    refuse(owner.export_wire(1U,1U,wire,limit,late_export),Status::cancelled);
    check(late_export.load() && fp::observe().stop_injected && wire==wire_before,"export before publish cancel");
    fp::clear();retained(owner,old);
    fp::arm(0U,nullptr,true);
    commit(owner.recover(1U,rec,n,stop),2U,n,2U,2U,owner);
    check(fp::observe().allocations==4U && fp::observe().busy_seen,"known probe recovery");
    fp::clear();
    slot(owner,2U,0U,2U,b[1]);slot(owner,2U,1U,2U,b[4]);
}
#endif
} // namespace
int main() {
    try {
        const auto b=baseline();
        mutation_and_recovery(b);quotas(b);
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
        injected(b);
        constexpr auto profile="PROBE";
#else
        constexpr auto profile="NORMAL";
#endif
        std::size_t logical=0U,selected=0U;
        for (const auto& x : b) {logical+=x.source.size();selected+=x.wire.size();}
        check(logical==80987U && selected<=logical+b.size()*codec::fixed,"fixed9 complete wire");
        std::cout << "PRIVATE_V1_STORE_PASS profile=" << profile << " fixtures=" << b.size()
                  << " logical=" << logical << " raw=" << logical+b.size()*codec::fixed
                  << " selected=" << selected << " commits=" << commits << " full=" << full_reads
                  << " slices=" << slice_reads << " exports=" << exported << " refusals=" << refused
                  << " allocation_faults=" << faults << " checks=" << checks
                  << " old_wire=YES cold=YES driver=NO gpu=NO product=NO\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "PRIVATE_V1_STORE_HOLD " << e.what() << '\n';
        return 1;
    }
}
