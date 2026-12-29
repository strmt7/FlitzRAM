// Original invented-only fake-map and typed retirement controls. No OS calls.
// Independent fixed fake data and actual portable Bridge code; no native handles.
#include "split16_tiny_handoff.hpp"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <source_location>
#include <string_view>
#include <type_traits>
#include <utility>
#ifndef FLITZ_TINY_WIDTH
#error "Explicit fixed width required"
#endif
namespace {
namespace th=flitz::research::split16_tiny_handoff;
namespace tr=th::tr;
namespace rb=th::rb;
using th::U32;
using th::Bytes;
inline constexpr U32 width=FLITZ_TINY_WIDTH;
static_assert(width==128U||width==256U);
using Bridge=th::Bridge<width>;
static_assert(!std::is_copy_constructible_v<Bridge>&&!std::is_move_constructible_v<Bridge>);
static_assert(sizeof(th::Receipt)>=th::logical);
std::size_t checks{};
void need(bool good,std::source_location at=std::source_location::current()){
    ++checks;
    if(!good){std::cerr<<"TINY_HANDOFF_FAIL line="<<at.line()<<'\n';std::exit(78);}
}
enum class Kind {positive,pre,data,unknown,resource_unknown,post_cancel,complete,final_refuse,known_fail,
    capture_shape,stage_delta,resource_delta,host_unknown,host_delta,host_pending};
enum class Mutation {none,wrong_width,wrong_extent,wrong_source,wrong_pass,wrong_half,wrong_shift,wrong_offset,
    input_alias,output_alias,wrong_layout,before_cancel,
    set1,copy0,xor1,plus1,swap_pair,prior_pass};
enum class Region {none,stage,full};
struct Case {
    std::string_view name;
    U32 width_tag;
    std::size_t target;
    U32 stage;
    Kind kind;
    th::Reason reason;
    Mutation mutation;
    Region region;
    std::size_t role,at,ordinal;
    bool retry,extra;
    th::Phase phase;
    U32 accepted,attempts,fences,retired,equal,started,resources;
    std::string_view order;
    bool published;
};
inline constexpr std::array<Case,46> cases{{
    {"positive-128",128U,8U,0U,Kind::positive,th::Reason::none,
     Mutation::none,Region::none,0U,0U,0U,false,false,
     th::Phase::complete,8U,32U,32U,32U,32U,8U,8U,
     "5b43fcb0e1e0fc968bcefc83ed57690f9375356cef4f1f59bcbd46472e0e4ecc",true},
    {"positive-256",256U,8U,0U,Kind::positive,th::Reason::none,
     Mutation::none,Region::none,0U,0U,0U,false,false,
     th::Phase::complete,8U,32U,32U,32U,32U,8U,8U,
     "5b43fcb0e1e0fc968bcefc83ed57690f9375356cef4f1f59bcbd46472e0e4ecc",true},
    {"wrong-width",128U,0U,0U,Kind::pre,th::Reason::width,
     Mutation::wrong_width,Region::none,0U,0U,0U,false,false,
     th::Phase::refused,0U,0U,0U,0U,0U,0U,0U,
     "bbed213a1165499b1b0932b8841545eb9f21ce151362dece6fbd2bc1796715c3",false},
    {"wrong-extent",256U,0U,0U,Kind::pre,th::Reason::extent,
     Mutation::wrong_extent,Region::none,0U,0U,0U,false,false,
     th::Phase::refused,0U,0U,0U,0U,0U,0U,0U,
     "bbed213a1165499b1b0932b8841545eb9f21ce151362dece6fbd2bc1796715c3",false},
    {"wrong-source",128U,0U,0U,Kind::pre,th::Reason::source,
     Mutation::wrong_source,Region::none,0U,0U,0U,false,false,
     th::Phase::refused,0U,0U,0U,0U,0U,0U,0U,
     "bbed213a1165499b1b0932b8841545eb9f21ce151362dece6fbd2bc1796715c3",false},
    {"wrong-pass",256U,2U,0U,Kind::pre,th::Reason::pass,
     Mutation::wrong_pass,Region::none,0U,0U,0U,false,false,
     th::Phase::refused,2U,8U,8U,8U,8U,2U,2U,
     "a35c0adaab322d4eddb4d6b686b09d733b0f786ee8dd25b5e2575dfd71dbfbdc",false},
    {"wrong-half",128U,4U,0U,Kind::pre,th::Reason::half,
     Mutation::wrong_half,Region::none,0U,0U,0U,false,false,
     th::Phase::refused,4U,16U,16U,16U,16U,4U,4U,
     "307247e3b2cd50febb169cd70fee63139daf49800e6393c86ad8e66242787d0c",false},
    {"wrong-shift",256U,2U,0U,Kind::pre,th::Reason::shift,
     Mutation::wrong_shift,Region::none,0U,0U,0U,false,false,
     th::Phase::refused,2U,8U,8U,8U,8U,2U,2U,
     "a35c0adaab322d4eddb4d6b686b09d733b0f786ee8dd25b5e2575dfd71dbfbdc",false},
    {"wrong-offset",128U,3U,0U,Kind::pre,th::Reason::offset,
     Mutation::wrong_offset,Region::none,0U,0U,0U,false,false,
     th::Phase::refused,3U,12U,12U,12U,12U,3U,3U,
     "09628902de8c7433e303e18698a57f0364a5f9b59921bdf998e51f3c664855b7",false},
    {"input-alias",256U,1U,0U,Kind::pre,th::Reason::alias,
     Mutation::input_alias,Region::none,0U,0U,0U,false,false,
     th::Phase::refused,1U,4U,4U,4U,4U,1U,1U,
     "1960bf996c73a0a74c5529b97dc31f1a879f7f19d730aee648b88e773b88f8a7",false},
    {"layout-overlap",128U,1U,0U,Kind::pre,th::Reason::layout,
     Mutation::wrong_layout,Region::none,0U,0U,0U,false,false,
     th::Phase::refused,1U,4U,4U,4U,4U,1U,1U,
     "1960bf996c73a0a74c5529b97dc31f1a879f7f19d730aee648b88e773b88f8a7",false},
    {"status-one",256U,1U,1U,Kind::data,th::Reason::data,
     Mutation::set1,Region::stage,5U,0U,0U,false,false,
     th::Phase::refused,1U,5U,5U,5U,4U,2U,2U,
     "1960bf996c73a0a74c5529b97dc31f1a879f7f19d730aee648b88e773b88f8a7",false},
    {"input-final-other",128U,2U,4U,Kind::data,th::Reason::data,
     Mutation::copy0,Region::full,0U,1U,0U,false,false,
     th::Phase::refused,2U,12U,12U,12U,11U,3U,3U,
     "a35c0adaab322d4eddb4d6b686b09d733b0f786ee8dd25b5e2575dfd71dbfbdc",false},
    {"rank-final-other",256U,4U,4U,Kind::data,th::Reason::data,
     Mutation::xor1,Region::full,1U,0U,0U,false,false,
     th::Phase::refused,4U,20U,20U,20U,19U,5U,5U,
     "307247e3b2cd50febb169cd70fee63139daf49800e6393c86ad8e66242787d0c",false},
    {"lane-other",128U,0U,1U,Kind::data,th::Reason::data,
     Mutation::xor1,Region::stage,2U,0U,0U,false,false,
     th::Phase::refused,0U,1U,1U,1U,0U,1U,1U,
     "bbed213a1165499b1b0932b8841545eb9f21ce151362dece6fbd2bc1796715c3",false},
    {"prefix-other",256U,2U,1U,Kind::data,th::Reason::data,
     Mutation::plus1,Region::stage,3U,0U,0U,false,false,
     th::Phase::refused,2U,9U,9U,9U,8U,3U,3U,
     "a35c0adaab322d4eddb4d6b686b09d733b0f786ee8dd25b5e2575dfd71dbfbdc",false},
    {"hist-other",128U,3U,1U,Kind::data,th::Reason::data,
     Mutation::plus1,Region::stage,4U,0U,0U,false,false,
     th::Phase::refused,3U,13U,13U,13U,12U,4U,4U,
     "09628902de8c7433e303e18698a57f0364a5f9b59921bdf998e51f3c664855b7",false},
    {"column-other",256U,5U,2U,Kind::data,th::Reason::data,
     Mutation::plus1,Region::stage,6U,0U,0U,false,false,
     th::Phase::refused,5U,22U,22U,22U,21U,6U,6U,
     "d433cd0758b53c375b60ffca39fe55b9032f512e76308630db911f8cb680b32c",false},
    {"bin-total-other",128U,6U,2U,Kind::data,th::Reason::data,
     Mutation::plus1,Region::stage,7U,0U,0U,false,false,
     th::Phase::refused,6U,26U,26U,26U,25U,7U,7U,
     "ac11cb35ceb58b674cde07d27cab8306231023888c0a785843b1fed280eb1a9a",false},
    {"bin-base-other",256U,0U,3U,Kind::data,th::Reason::data,
     Mutation::plus1,Region::stage,9U,0U,0U,false,false,
     th::Phase::refused,0U,3U,3U,3U,2U,1U,1U,
     "bbed213a1165499b1b0932b8841545eb9f21ce151362dece6fbd2bc1796715c3",false},
    {"inverse-other",128U,0U,4U,Kind::data,th::Reason::data,
     Mutation::xor1,Region::stage,12U,0U,0U,false,false,
     th::Phase::refused,0U,4U,4U,4U,3U,1U,1U,
     "bbed213a1165499b1b0932b8841545eb9f21ce151362dece6fbd2bc1796715c3",false},
    {"equal-digit-swap",256U,0U,4U,Kind::data,th::Reason::data,
     Mutation::swap_pair,Region::stage,11U,0U,0U,false,false,
     th::Phase::refused,0U,4U,4U,4U,3U,1U,1U,
     "bbed213a1165499b1b0932b8841545eb9f21ce151362dece6fbd2bc1796715c3",false},
    {"stale-image",128U,2U,4U,Kind::data,th::Reason::data,
     Mutation::prior_pass,Region::full,0U,0U,0U,false,false,
     th::Phase::refused,2U,12U,12U,12U,11U,3U,3U,
     "a35c0adaab322d4eddb4d6b686b09d733b0f786ee8dd25b5e2575dfd71dbfbdc",false},
    {"missing-stage2",256U,3U,2U,Kind::unknown,th::Reason::stage_receipt,
     Mutation::none,Region::none,0U,0U,0U,false,false,
     th::Phase::held,3U,14U,13U,13U,13U,4U,3U,
     "09628902de8c7433e303e18698a57f0364a5f9b59921bdf998e51f3c664855b7",false},
    {"fence-unknown",128U,2U,2U,Kind::unknown,th::Reason::fence,
     Mutation::none,Region::none,0U,0U,0U,false,false,
     th::Phase::held,2U,10U,9U,9U,9U,3U,2U,
     "a35c0adaab322d4eddb4d6b686b09d733b0f786ee8dd25b5e2575dfd71dbfbdc",false},
    {"map-unknown",256U,1U,3U,Kind::unknown,th::Reason::map,
     Mutation::none,Region::none,0U,0U,0U,false,false,
     th::Phase::held,1U,7U,7U,6U,6U,2U,1U,
     "1960bf996c73a0a74c5529b97dc31f1a879f7f19d730aee648b88e773b88f8a7",false},
    {"unmap-unknown",128U,7U,4U,Kind::unknown,th::Reason::unmap,
     Mutation::none,Region::none,0U,0U,0U,false,false,
     th::Phase::held,7U,32U,32U,31U,31U,8U,7U,
     "fcbf6d36d166ddb31d0fcbdd38504230cca8451141428ddc7d82f0335127bac0",false},
    {"stage-retire-unknown",256U,3U,2U,Kind::unknown,th::Reason::stage_retire,
     Mutation::none,Region::none,0U,0U,0U,false,false,
     th::Phase::held,3U,14U,14U,13U,14U,4U,3U,
     "09628902de8c7433e303e18698a57f0364a5f9b59921bdf998e51f3c664855b7",false},
    {"resources-retire-unknown",128U,7U,4U,Kind::resource_unknown,th::Reason::resource_retire,
     Mutation::none,Region::none,0U,0U,0U,false,false,
     th::Phase::held,7U,32U,32U,32U,32U,8U,7U,
     "fcbf6d36d166ddb31d0fcbdd38504230cca8451141428ddc7d82f0335127bac0",false},
    {"retry-held",256U,4U,1U,Kind::unknown,th::Reason::fence,
     Mutation::none,Region::none,0U,0U,0U,true,false,
     th::Phase::held,4U,17U,16U,16U,16U,5U,4U,
     "307247e3b2cd50febb169cd70fee63139daf49800e6393c86ad8e66242787d0c",false},
    {"retry-known-mismatch",128U,2U,3U,Kind::data,th::Reason::data,
     Mutation::plus1,Region::stage,9U,0U,0U,true,false,
     th::Phase::refused,2U,11U,11U,11U,10U,3U,3U,
     "a35c0adaab322d4eddb4d6b686b09d733b0f786ee8dd25b5e2575dfd71dbfbdc",false},
    {"cancel-before",256U,3U,0U,Kind::pre,th::Reason::cancel,
     Mutation::before_cancel,Region::none,0U,0U,0U,false,false,
     th::Phase::refused,3U,12U,12U,12U,12U,3U,3U,
     "09628902de8c7433e303e18698a57f0364a5f9b59921bdf998e51f3c664855b7",false},
    {"cancel-after-retire",128U,5U,4U,Kind::post_cancel,th::Reason::cancel,
     Mutation::none,Region::none,0U,0U,0U,false,false,
     th::Phase::refused,5U,24U,24U,24U,24U,6U,6U,
     "d433cd0758b53c375b60ffca39fe55b9032f512e76308630db911f8cb680b32c",false},
    {"duplicate-complete",256U,8U,0U,Kind::complete,th::Reason::none,
     Mutation::none,Region::none,0U,0U,7U,true,false,
     th::Phase::complete,8U,32U,32U,32U,32U,8U,8U,
     "5b43fcb0e1e0fc968bcefc83ed57690f9375356cef4f1f59bcbd46472e0e4ecc",true},
    {"ninth-complete",128U,8U,0U,Kind::complete,th::Reason::none,
     Mutation::none,Region::none,0U,0U,8U,true,false,
     th::Phase::complete,8U,32U,32U,32U,32U,8U,8U,
     "5b43fcb0e1e0fc968bcefc83ed57690f9375356cef4f1f59bcbd46472e0e4ecc",true},
    {"false-full-predecessor",128U,8U,0U,Kind::final_refuse,th::Reason::previous,
     Mutation::none,Region::none,0U,0U,4U,false,false,
     th::Phase::refused,8U,32U,32U,32U,32U,8U,8U,
     "5b43fcb0e1e0fc968bcefc83ed57690f9375356cef4f1f59bcbd46472e0e4ecc",false},
    {"tail-false-predecessor",256U,8U,0U,Kind::final_refuse,th::Reason::previous,
     Mutation::none,Region::none,0U,0U,259U,false,false,
     th::Phase::refused,8U,32U,32U,32U,32U,8U,8U,
     "5b43fcb0e1e0fc968bcefc83ed57690f9375356cef4f1f59bcbd46472e0e4ecc",false},
    {"output-alias",128U,0U,0U,Kind::pre,th::Reason::alias,
     Mutation::output_alias,Region::none,0U,0U,0U,false,false,
     th::Phase::refused,0U,0U,0U,0U,0U,0U,0U,
     "bbed213a1165499b1b0932b8841545eb9f21ce151362dece6fbd2bc1796715c3",false},
    {"known-native-no-submit",256U,2U,1U,Kind::known_fail,th::Reason::native_known,
     Mutation::none,Region::none,0U,0U,0U,false,false,
     th::Phase::refused,2U,8U,8U,8U,8U,3U,3U,
     "a35c0adaab322d4eddb4d6b686b09d733b0f786ee8dd25b5e2575dfd71dbfbdc",false},
    {"capture-nonfinal-size",128U,1U,2U,Kind::capture_shape,th::Reason::capture_shape,
     Mutation::none,Region::none,0U,0U,0U,true,true,
     th::Phase::held,1U,6U,6U,5U,5U,2U,1U,
     "1960bf996c73a0a74c5529b97dc31f1a879f7f19d730aee648b88e773b88f8a7",false},
    {"capture-final-short",256U,0U,4U,Kind::capture_shape,th::Reason::capture_shape,
     Mutation::none,Region::none,0U,0U,0U,true,true,
     th::Phase::held,0U,4U,4U,3U,3U,1U,0U,
     "bbed213a1165499b1b0932b8841545eb9f21ce151362dece6fbd2bc1796715c3",false},
    {"stage-delta-other",128U,2U,3U,Kind::stage_delta,th::Reason::stage_retire,
     Mutation::none,Region::none,0U,0U,0U,true,true,
     th::Phase::held,2U,11U,11U,10U,11U,3U,2U,
     "a35c0adaab322d4eddb4d6b686b09d733b0f786ee8dd25b5e2575dfd71dbfbdc",false},
    {"resource-delta-other",256U,6U,4U,Kind::resource_delta,th::Reason::resource_retire,
     Mutation::none,Region::none,0U,0U,0U,true,true,
     th::Phase::held,6U,28U,28U,28U,28U,7U,6U,
     "ac11cb35ceb58b674cde07d27cab8306231023888c0a785843b1fed280eb1a9a",false},
    {"host-retire-unknown",128U,8U,0U,Kind::host_unknown,th::Reason::host_retire,
     Mutation::none,Region::none,0U,0U,0U,true,true,
     th::Phase::held,8U,32U,32U,32U,32U,8U,8U,
     "5b43fcb0e1e0fc968bcefc83ed57690f9375356cef4f1f59bcbd46472e0e4ecc",false},
    {"host-retire-delta-other",256U,8U,0U,Kind::host_delta,th::Reason::host_retire,
     Mutation::none,Region::none,0U,0U,0U,true,true,
     th::Phase::held,8U,32U,32U,32U,32U,8U,8U,
     "5b43fcb0e1e0fc968bcefc83ed57690f9375356cef4f1f59bcbd46472e0e4ecc",false},
    {"final-private-not-published",256U,8U,0U,Kind::host_pending,th::Reason::none,
     Mutation::none,Region::none,0U,0U,0U,false,true,
     th::Phase::host,8U,32U,32U,32U,32U,8U,8U,
     "5b43fcb0e1e0fc968bcefc83ed57690f9375356cef4f1f59bcbd46472e0e4ecc",false}
}};

constexpr auto logical=th::logical,keys=th::keys;
constexpr auto extent=th::layout_for(width).total;
using Image=std::array<std::byte,extent>;
using Mapping=std::array<std::byte,extent*2U>;
using Order=std::array<U32,keys>;
using Prev=std::array<U32,logical>;
using ValueOrder=std::pair<U32,U32>;
using Resolver=std::array<ValueOrder,keys>;

[[nodiscard]] U32 key(const std::array<std::byte,logical>& raw,std::size_t at) noexcept {
    return (std::to_integer<U32>(raw[at])<<24U)|(std::to_integer<U32>(raw[at+1U])<<16U)|
        (std::to_integer<U32>(raw[at+2U])<<8U)|std::to_integer<U32>(raw[at+3U]);
}
void put(std::span<std::byte> bytes,std::size_t at,U32 value) {
    need(at<=bytes.size()&&bytes.size()-at>=4U);
    for(unsigned i=0U;i<4U;++i)bytes[at+i]=static_cast<std::byte>((value>>(8U*i))&255U);
}
// Independent fake provider: local histogram counters and globally sorted
// (digit,input position) pairs. No Bridge expected data used to create bytes.
void fake_fixture(const std::array<std::byte,logical>& raw,const Order& prior_order,
                  std::size_t pass,tr::Fixture& f){
    constexpr auto n=static_cast<U32>(keys),t=(n+width-1U)/width;
    constexpr auto l=th::layout_for(width);
    const auto shift=static_cast<U32>(4U*(pass%4U));
    f.control={n,t,0U,shift,16U*t,width,0U,0U};
    for(std::size_t role=0U;role<tr::role_count;++role){
        f.roles[role].used=l.bytes[role]/4U;f.roles[role].words.fill(0U);
    }
    auto& order=f.role(tr::Role::input_order).words;
    auto& rank=f.role(tr::Role::rank_values).words;
    auto& digit=f.role(tr::Role::lane_digit).words;
    auto& local=f.role(tr::Role::lane_before).words;
    auto& hist=f.role(tr::Role::tile_histogram).words;
    auto& before=f.role(tr::Role::tile_before).words;
    auto& total=f.role(tr::Role::bin_total).words;
    auto& base=f.role(tr::Role::bin_base).words;
    auto& output=f.role(tr::Role::output_order).words;
    auto& dest=f.role(tr::Role::destination_by_input).words;
    Resolver sorted{};
    for(std::size_t i=0U;i<keys;++i){
        order[i]=prior_order[i];const auto v=key(raw,i);
        rank[i]=pass<4U?v&65535U:v>>16U;
    }
    for(std::size_t tile=0U;tile<t;++tile){
        std::array<U32,16> counts{};
        const auto first=tile*width,last=(std::min)(first+width,keys);
        for(std::size_t i=first;i<last;++i){
            need(order[i]<keys);const auto d=(rank[order[i]]>>shift)&15U;
            digit[i]=d;local[i]=counts[d]++;sorted[i]={d,static_cast<U32>(i)};
        }
        for(std::size_t d=0U;d<16U;++d)hist[tile*16U+d]=counts[d];
    }
    for(std::size_t d=0U;d<16U;++d){
        U32 count=0U;
        for(std::size_t tile=0U;tile<t;++tile){before[tile*16U+d]=count;count+=hist[tile*16U+d];}
        total[d]=count;
    }
    U32 sum=0U;
    for(std::size_t d=0U;d<16U;++d){base[d]=sum;sum+=total[d];}
    need(sum==keys);
    std::ranges::sort(sorted);
    for(std::size_t i=0U;i<keys;++i){
        const auto pos=sorted[i].second;need(pos<keys);
        output[i]=order[pos];dest[pos]=static_cast<U32>(i);
    }
}
void role_bytes(std::span<std::byte> bytes,const tr::Fixture& f,std::size_t role){
    const auto l=th::layout_for(width);
    for(std::size_t i=0U;i<f.roles[role].used;++i)put(bytes,l.offset[role]+4U*i,f.roles[role].words[i]);
}
void fill_map(Mapping& mapped,const tr::Fixture& f,U32 stage){
    mapped.fill(std::byte{0x5a});
    auto first=std::span<std::byte>(mapped).first(extent);
    const auto b=tr::bind(static_cast<tr::Stage>(stage),f.control[1]);
    need(tr::disjoint(b));
    for(std::size_t i=0U;i<b.write_count;++i)role_bytes(first,f,static_cast<std::size_t>(b.writes[i]));
    if(stage==4U){
        auto second=std::span<std::byte>(mapped).subspan(extent,extent);
        for(std::size_t role=0U;role<tr::role_count;++role)role_bytes(second,f,role);
    }
}
void mutate(std::span<std::byte> region,const tr::Fixture& fake,const Case& c,const Image& old){
    const auto layout=th::layout_for(width);
    if(c.mutation==Mutation::prior_pass){
        std::ranges::copy(old,region.begin());return;
    }
    const auto pos=static_cast<std::size_t>(layout.offset[c.role])+4U*c.at;
    const auto value=th::little(region,pos);
    switch(c.mutation){
    case Mutation::set1:put(region,pos,1U);break;
    case Mutation::copy0:put(region,pos,th::little(region,layout.offset[c.role]));break;
    case Mutation::xor1:put(region,pos,value^1U);break;
    case Mutation::plus1:put(region,pos,value+1U);break;
    case Mutation::swap_pair:{
        const auto a=th::little(region,layout.offset[11]),b=th::little(region,layout.offset[11]+4U);
        const auto input=fake.role(tr::Role::input_order).view(),digits=fake.role(tr::Role::lane_digit).view();
        const auto pa=static_cast<std::size_t>(std::ranges::find(input,a)-input.begin());
        const auto pb=static_cast<std::size_t>(std::ranges::find(input,b)-input.begin());
        need(pa<pb&&pb<keys&&digits[pa]==digits[pb]);
        put(region,layout.offset[11],b);put(region,layout.offset[11]+4U,a);
        put(region,layout.offset[12]+4U*pa,1U);put(region,layout.offset[12]+4U*pb,0U);
        break;
    }
    default:need(false);
    }
}
[[nodiscard]] th::Facts facts(U32 acquired,U32 retired,bool resource_empty=true,bool host_empty=false) noexcept {
    return {acquired,retired,true,true,resource_empty,true,false,host_empty};
}
[[nodiscard]] th::Request request(std::size_t pass,Bytes source) noexcept {
    return {width,pass,rb::half_for(pass),rb::shift_for(pass),0U,source,th::layout_for(width),false};
}
void pre_mutate(th::Request& r,const Case& c,Bridge& owner,th::Receipt& out,
                std::array<std::byte,logical>& altered) {
    switch(c.mutation){
    case Mutation::wrong_width:r.width=width==128U?256U:128U;break;
    case Mutation::wrong_extent:r.source=r.source.first(logical-1U);break;
    case Mutation::wrong_source:altered[0]^=std::byte{1};r.source=altered;break;
    case Mutation::wrong_pass:++r.number;break;
    case Mutation::wrong_half:r.half=r.half==rb::Half::low?rb::Half::high:rb::Half::low;break;
    case Mutation::wrong_shift:r.shift=(r.shift+4U)%16U;break;
    case Mutation::wrong_offset:r.offset=1U;break;
    case Mutation::input_alias:r.source=std::as_bytes(std::span<const Bridge>(&owner,1U)).first(logical);break;
    case Mutation::output_alias:r.source=std::as_bytes(std::span<const th::Receipt>(&out,1U)).first(logical);break;
    case Mutation::wrong_layout:r.layout.offset[1]=0U;break;
    case Mutation::before_cancel:r.cancelled=true;break;
    default:need(false);
    }
}
[[nodiscard]] Prev independent_previous(const std::array<std::byte,logical>& raw) noexcept {
    Prev p{};p.fill(rb::unavailable);
    for(std::size_t i=1U;i<keys;++i)
        for(std::size_t older=i;older>0U;--older)
            if(key(raw,i)==key(raw,older-1U)){p[i]=static_cast<U32>(older-1U);break;}
    return p;
}
void run(const Case& c){
    th::Receipt receipt{};receipt.width=999U;receipt.counts.attempts=77U;
    Bridge b{}; // external receipt outlives even the retained fake Bridge
    const auto untouched=receipt;
    const auto source=th::fixed_source();
    auto altered=source;
    Order independent{};
    for(std::size_t i=0U;i<keys;++i)independent[i]=static_cast<U32>(i);
    Image old_image{};
    bool prior_present=false;
    U32 acquired=12U,retired=5U;
    bool stopped=false;
    for(std::size_t pass=0U;pass<th::passes&&!stopped;++pass){
        auto req=request(pass,source);
        const bool at_pass=pass==c.target;
        if(at_pass&&c.kind==Kind::pre){
            pre_mutate(req,c,b,receipt,altered);
            need(!b.begin(req,receipt,facts(acquired,retired)));stopped=true;break;
        }
        need(b.begin(req,receipt,facts(acquired,retired)));
        need(receipt==untouched&&!b.has_publication()&&b.expected()!=nullptr);
        tr::Fixture fake{};
        fake_fixture(source,independent,pass,fake);
        const auto* expected=b.expected();
        need(expected!=nullptr&&expected->control==fake.control);
        for(std::size_t role=0U;role<tr::role_count;++role)
            need(std::ranges::equal(expected->roles[role].view(),fake.roles[role].view()));
        acquired+=th::resource_owners;
        need(b.resources_ready(facts(acquired,retired,false)));
        for(U32 stage=1U;stage<=4U;++stage){
            const bool hit=at_pass&&stage==c.stage;
            if(hit&&c.kind==Kind::known_fail){
                acquired+=2U;retired+=2U;
                need(b.known_no_submit(facts(acquired,retired,false)));break;
            }
            need(b.submitted(stage));
            if(hit&&c.kind==Kind::unknown&&c.reason==th::Reason::stage_receipt){
                need(!b.missing_stage());stopped=true;break;
            }
            if(hit&&c.kind==Kind::unknown&&c.reason==th::Reason::fence){
                need(!b.fence(b.counts().attempts,false));stopped=true;break;
            }
            need(b.fence(b.counts().attempts,true));
            if(hit&&c.kind==Kind::capture_shape){
                const auto second=stage==4U?extent-1U:1U;
                need(!b.map_ready(stage,extent,second));stopped=true;break;
            }
            need(b.map_ready(stage,extent,stage==4U?extent:0U));
            if(hit&&c.kind==Kind::unknown&&c.reason==th::Reason::map){
                need(!b.map_unknown());stopped=true;break;
            }
            Mapping mapped{};
            fill_map(mapped,fake,stage);
            if(hit&&c.kind==Kind::data){
                need(c.region!=Region::none);
                if(c.mutation==Mutation::prior_pass)need(prior_present);
                auto region=std::span<std::byte>(mapped).subspan(c.region==Region::full?extent:0U,extent);
                mutate(region,fake,c,old_image);
            }
            const auto first=Bytes(mapped).first(extent);
            const auto second=stage==4U?Bytes(mapped).subspan(extent,extent):Bytes{};
            const auto observation=b.compare_mapped(first,second);
            need(observation==(hit&&c.kind==Kind::data?th::Compared::mismatch:th::Compared::equal));
            if(hit&&c.kind==Kind::unknown&&c.reason==th::Reason::unmap){
                need(!b.unmapped(false));stopped=true;break;
            }
            need(b.unmapped(true));
            acquired+=th::stage_owners;retired+=th::stage_owners;
            if(hit&&c.kind==Kind::unknown&&c.reason==th::Reason::stage_retire){
                auto uncertain=facts(acquired,retired,false);uncertain.known=false;
                need(!b.retire_stage(uncertain));stopped=true;break;
            }
            if(hit&&c.kind==Kind::stage_delta){
                need(!b.retire_stage(facts(acquired,retired-1U,false)));stopped=true;break;
            }
            need(b.retire_stage(facts(acquired,retired,false)));
            if(hit&&c.kind==Kind::data)break;
            if(stage==4U){std::ranges::copy(second,old_image.begin());prior_present=true;}
        }
        if(stopped)break;
        retired+=th::resource_owners;
        if(at_pass&&c.kind==Kind::resource_unknown){
            auto uncertain=facts(acquired,retired);uncertain.known=false;
            need(!b.retire_resources(uncertain));stopped=true;break;
        }
        if(at_pass&&c.kind==Kind::resource_delta){
            need(!b.retire_resources(facts(acquired,retired-1U)));stopped=true;break;
        }
        if(at_pass&&(c.kind==Kind::data||c.kind==Kind::known_fail||c.kind==Kind::post_cancel)){
            need(!b.retire_resources(facts(acquired,retired),c.kind==Kind::post_cancel));stopped=true;break;
        }
        need(b.retire_resources(facts(acquired,retired)));
        std::ranges::copy(fake.role(tr::Role::output_order).view(),independent.begin());
        need(receipt==untouched&&!b.has_publication());
    }
    if(!stopped){
        auto previous=independent_previous(source);
        if(c.kind==Kind::final_refuse){
            previous[c.ordinal]=0U;
            need(!b.prepare_final(previous));stopped=true;
        }else{
            need(b.prepare_final(previous));
            need(b.phase()==th::Phase::host&&!b.has_publication()&&receipt==untouched);
            if(c.kind==Kind::host_pending){stopped=true;}
            else if(c.kind==Kind::host_unknown){
                auto uncertain=facts(acquired,retired+th::host_owners,true,true);uncertain.known=false;
                need(!b.retire_host(uncertain));stopped=true;
            }else if(c.kind==Kind::host_delta){
                need(!b.retire_host(facts(acquired,retired+th::host_owners-1U,true,true)));stopped=true;
            }else{
                retired+=th::host_owners;need(b.retire_host(facts(acquired,retired,true,true)));
            }
        }
    }
    const auto before=b.counts();
    const auto before_order=b.order_identity();
    if(c.retry){
        const auto req=request(c.kind==Kind::complete?c.ordinal:c.target,source);
        auto saved_receipt=receipt;
        need(!b.begin(req,receipt,facts(acquired,retired)));
        need(b.counts()==before&&b.order_identity()==before_order&&receipt==saved_receipt);
    }
    need(b.phase()==c.phase&&b.reason()==c.reason&&b.has_publication()==c.published);
    need(before.accepted==c.accepted&&before.attempts==c.attempts&&before.fences==c.fences&&
        before.stages_retired==c.retired&&before.equal_stages==c.equal&&before.resources_started==c.started&&
        before.resources_retired==c.resources);
    need(before_order.bytes==1032U&&th::hash_matches(before_order.sha,c.order));
    if(c.published){
        need(receipt.width==width&&receipt.counts==before&&receipt.previous.bytes==1044U&&
            th::hash_matches(receipt.previous.sha,th::previous_pin));
        for(std::size_t i=0U;i<th::passes;++i)
            need(th::hash_matches(receipt.frames[i].sha,th::frame_pins[width==128U?0U:1U][i]));
    }else need(receipt==untouched);
}
} // namespace

int main(){
    std::size_t positive=0U,directed=0U,extra=0U,held=0U,refused=0U,blocked=0U,extra_held=0U,extra_host=0U;
    U32 attempts=0U,fences=0U,retired=0U,equal=0U,accepted=0U;
    for(const auto& c:cases){
        if(c.width_tag!=width)continue;
        run(c);
        if(c.extra){
            ++extra;
            extra_held+=c.phase==th::Phase::held;
            extra_host+=c.phase==th::Phase::host;
        }else if(c.kind==Kind::positive)++positive;
        else{
            ++directed;held+=c.phase==th::Phase::held;refused+=c.phase==th::Phase::refused;
            blocked+=c.kind==Kind::complete;
            attempts+=c.attempts;fences+=c.fences;retired+=c.retired;equal+=c.equal;accepted+=c.accepted;
        }
    }
    need(positive==1U&&checks>0U);
    std::cout<<"FLITZ_RAM_TINY_SPLIT16_PORTABLE_R1 PASS width="<<width<<" positive="<<positive
        <<" directed="<<directed<<" held="<<held<<" refused="<<refused<<" blocked="<<blocked
        <<" extra="<<extra<<" extra_held="<<extra_held<<" extra_host="<<extra_host
        <<" attempts="<<attempts<<" fences="<<fences<<" retired="<<retired<<" equal="<<equal
        <<" accepted="<<accepted<<" positive_compared="<<(width==128U?91904U:89728U)
        <<" native=NO handles=NO device=NO\n";
}
