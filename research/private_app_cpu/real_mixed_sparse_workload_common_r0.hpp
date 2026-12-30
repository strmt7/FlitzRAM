#if !defined(FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT) || (FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT != 128 && FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT != 1024)
#error Exact private mixed-workload test variant required.
#endif
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD) && FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD != 1
#error The exact sparse-direct workload selector must be 1.
#endif
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
// Original matched mixed128 explicit opt-in sparse-direct workload.
#else
// Original matched mixed1024 explicit opt-in sparse-direct workload.
#endif
// Separate private candidate owner over maintained production no-probe Store/PressureStore.
#include "volatile_sparse_volume_direct_read_r0.hpp"
#else
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
// Original mixed128 continuity reconstitution R1; prior unavailable candidate not relabelled.
#else
// Original full mixed1024 distinct fixed workload, extending the exact independently qualified mixed128 R1a.
#endif
// Same immutable independently verified workload, maintained production no-probe owner only.
#include "volatile_sparse_volume_r0.hpp"
#endif
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE) || defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE) || defined(FLITZ_PRIVATE_V1_VOLUME_TEST_PROBE)
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
#error Mixed128 direct read uses the maintained production no-probe Store.
#else
#error Mixed1024 direct read uses the maintained production no-probe Store.
#endif
#else
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
#error Mixed128 uses the production no-probe owner.
#else
#error Mixed1024 uses the production no-probe owner.
#endif
#endif
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <new>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace {
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
namespace v=flitz::research::private_v1_sparse_volume_direct;
#else
namespace v=flitz::research::private_v1_sparse_volume;
#endif
namespace p=v::p;
namespace s=v::s;
namespace c=v::c;
namespace d=v::d;
using Byte=v::Byte;
using View=v::View;
using Mutable=v::Mutable;
using SV=std::string_view;
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
constexpr std::size_t case_count=136u, trace_count=128u, block=4096u, pages=16u, image=pages*v::page;
#else
constexpr std::size_t case_count=1032u, trace_count=1024u, block=4096u, pages=16u, image=pages*v::page;
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
constexpr std::size_t max_fixture=4u*1024u*1024u, fixture_bytes=6477456u;
#else
constexpr std::size_t max_fixture=4u*1024u*1024u, fixture_bytes=6476432u;
#endif
#endif
static_assert(v::page==65536u&&v::sector==512u&&v::slots==256u&&v::max_pages==8u&&v::max_bytes==524288u&&image==1048576u&&block==4096u);
constexpr Byte canary{0xa5};
struct File {const char* path;std::size_t size;SV sha;};
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
constexpr std::array<File,8u> files{{
#else
constexpr std::array<File,7u> files{{
#endif
 File{"data/initial-1MiB.raw",1048576u,"6d20a78e3ed80a789f2f5800203ba5cadee813ec7eb7769944890e4e9d649476"},
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
 File{"data/prefix128-schedule.raw",640u,"371cd8be31101fa52a72318e9c56e63d7d8329fe41deeb03da9db7a47f1866ef"},
 File{"data/prefix128-write-stream.raw",172032u,"0f06b355b684147bf58125579c88c30cbb13943139600ebf020001c9f183a54e"},
 File{"data/prefix128-read-stream.raw",352256u,"887aec65359b92f506875c64ccc01ef7e1510b8ecfbe250f99c91d89984a852e"},
#else
 File{"data/schedule-1024.raw",5120u,"2f217c40feb93f1ef56d9995f104249f8a6f1c6830d1f3db4b4557f7a520a6aa"},
 File{"data/write-stream-1024.raw",1257472u,"80cd2ea6a6a9bb69864ae74245eb09ef55d7c45e23ec7fc04b0e816d2ed5d3e7"},
 File{"data/read-stream-1024.raw",2936832u,"dd2349b592d0f6eb0661abd69cba29b6823cd5c2010c9b579cef7b99d7d87bc5"},
#endif
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
 File{"data/direct-trace-128.raw",22400u,"3f197e57a455a35122038d1b2f105e3695f44e965380018a670ee97eb81063c3"},
#else
 File{"data/direct-trace-1024.raw",179200u,"93711a76eb2de813a592b43f2451e9b8387188e2d4307805468960cae330726c"},
#endif
#else
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
 File{"data/prefix128-trace.raw",22400u,"192923578cbd8dd14292879d2fd967bd15be414cd229d96af928335762f5ea2e"},
#else
 File{"data/trace-1024.raw",179200u,"3185ccb23acf868b21448838566c560ada23d6cd4e71517318020c477100d5a2"},
#endif
#endif
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
 File{"data/prefix128-final-1MiB.raw",1048576u,"73d2589afeb698ba1d599aa853d167b9a49c43040e2ab5c79379ca917bd348ad"},
#else
 File{"data/full1024-final-1MiB.raw",1048576u,"284c174987b4f6e99af72e3075622908f9c1efc4b888638720cbe09191eb8aa4"},
#endif
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
 File{"data/prefix128-final-meta.raw",656u,"24b0ac077d4a62955c129a6653022a00e297f8ee682592895cede35bb4d0e686"},
 File{"data/direct-read-flags-128.raw",128u,"d6069e3fa78e26d8107c0ed57aa769952562ec3ce9388c793c800ba88d279004"}
#else
 File{"data/full1024-final-meta.raw",656u,"71b3e134f200a64414733e5f9b0883a8cddd4d167b65640c539e9b8ad292becb"},
 File{"data/direct-read-flags-1024.raw",1024u,"ee52a2ea3de0c18a51f264efc4930e14bea12fb701486add992a6a74854fb300"}
#endif
#else
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
 File{"data/prefix128-final-meta.raw",656u,"24b0ac077d4a62955c129a6653022a00e297f8ee682592895cede35bb4d0e686"}
#else
 File{"data/full1024-final-meta.raw",656u,"71b3e134f200a64414733e5f9b0883a8cddd4d167b65640c539e9b8ad292becb"}
#endif
#endif
}};
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
static_assert([]() constexpr {std::size_t n=0u;for(const auto& f:files){if(f.size>1048576u)return false;n+=f.size;}return n==2645264u;}());
#else
#endif
#else
static_assert([]() constexpr {std::size_t n=0u;for(const auto& f:files){if(f.size>max_fixture)return false;n+=f.size;}return n==fixture_bytes;}());
#endif
// Exact original same SHA block recurrence, private test extent only. This
// does not widen the maintained product hash API's 65599-byte guard.
[[nodiscard]] std::optional<d::Digest> workload_sha(View input) noexcept {
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
 if(input.size()>1048576u)return std::nullopt;
#else
 if(input.size()>max_fixture)return std::nullopt;
#endif
 d::detail::Hash h{0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U};
 std::size_t pos=0u;
 while(input.size()-pos>=64u){
  d::detail::sha_block(h,std::span<const Byte,64u>{input.data()+pos,64u});pos+=64u;
 }
 std::array<Byte,128u> last{};
 const auto remain=input.size()-pos;
 std::copy(input.begin()+static_cast<std::ptrdiff_t>(pos),input.end(),last.begin());
 last[remain]=Byte{0x80};
 const auto extent=remain<=55u?64u:128u;
 const auto bits=static_cast<std::uint64_t>(input.size())*8u;
 for(std::size_t j=0u;j<8u;++j)last[extent-1u-j]=static_cast<Byte>((bits>>static_cast<unsigned>(8u*j))&255u);
 d::detail::sha_block(h,std::span<const Byte,64u>{last.data(),64u});
 if(extent==128u)d::detail::sha_block(h,std::span<const Byte,64u>{last.data()+64u,64u});
 d::Digest result{};
 for(std::size_t i=0u;i<h.size();++i)
  for(unsigned j=0u;j<4u;++j)result[i*4u+j]=static_cast<Byte>((h[i]>>(24u-8u*j))&255u);
 return result;
}
[[nodiscard]] bool digest_equal(const d::Digest& digest,SV expected) noexcept {
 if(expected.size()!=64u)return false;
 constexpr SV hex="0123456789abcdef";
 for(std::size_t i=0u;i<digest.size();++i){
  const auto b=std::to_integer<unsigned>(digest[i]);
  if(hex[b>>4u]!=expected[i*2u]||hex[b&15u]!=expected[i*2u+1u])return false;
 }
 return true;
}
[[nodiscard]] bool verify(View bytes,SV expected) noexcept {
 const auto got=workload_sha(bytes);
 if(!got||!digest_equal(*got,expected))return false;
 return bytes.size()>d::maximum||d::sha256(bytes)==got;
}

struct Data {
 std::array<std::vector<Byte>,files.size()> roles{};
 std::array<Byte,image> shadow{};
 std::array<Byte,v::max_bytes> output{};
};
alignas(Data) static std::byte data_storage[sizeof(Data)]{};
enum class InputState { ready,known_refused,unknown };
[[nodiscard]] InputState read_files(Data& data) {
 for(std::size_t i=0u;i<files.size();++i){
  const auto& row=files[i];auto& dest=data.roles[i];
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
  if(row.size==0u||row.size>image)return InputState::known_refused;
#else
  if(row.size==0u||row.size>max_fixture)return InputState::known_refused;
#endif
  dest.resize(row.size);
  if(dest.capacity()>row.size)return InputState::known_refused;
  std::FILE* file=std::fopen(row.path,"rb");
  if(file==nullptr)return InputState::known_refused;
  const auto got=std::fread(dest.data(),1u,row.size,file);
  const auto extra=std::fgetc(file);
  const bool complete=got==row.size&&extra==EOF&&std::feof(file)!=0&&std::ferror(file)==0;
  if(std::fclose(file)!=0)return InputState::unknown;
  if(!complete||!verify(dest,row.sha))return InputState::known_refused;
 }
 return InputState::ready;
}
struct Fake {
 bool active{},terminal{},bad{};std::uint64_t seq{};std::size_t starts{},samples{},ticks{},retires{};
 v::n::Lifecycle start(std::uint64_t maximum,const std::atomic_bool& stop) noexcept {
  if(active||terminal||maximum!=v::bracket||stop.load(std::memory_order_seq_cst)){bad=true;return {v::n::Status::ownership_unknown,v::n::Uncertain::both};}
  active=true;++starts;return {v::n::Status::ready,v::n::Uncertain::none};
 }
 v::n::Observation sample(const std::atomic_bool& stop) noexcept {
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
  if(!active||terminal||stop.load(std::memory_order_seq_cst)||seq>=176u){bad=true;return {v::n::Status::ownership_unknown,v::n::Uncertain::both,{},0u};}
#else
  if(!active||terminal||stop.load(std::memory_order_seq_cst)||seq>=1336u){bad=true;return {v::n::Status::ownership_unknown,v::n::Uncertain::both,{},0u};}
#endif
  ++samples;++seq;const auto measured=seq*1000u;
  return {v::n::Status::observed,v::n::Uncertain::none,p::Sample{p::Level::clear,seq,measured,2147483648ULL,2147483648ULL},measured+1u};
 }
 v::n::Tick read_tick(const std::atomic_bool& stop) noexcept {
  if(!active||terminal||stop.load(std::memory_order_seq_cst)||ticks>=samples){bad=true;return {v::n::Status::ownership_unknown,v::n::Uncertain::both,0u};}
  ++ticks;return {v::n::Status::tick,v::n::Uncertain::none,seq*1000u+2u};
 }
 v::n::Lifecycle retire() noexcept {
  if(!active||terminal){bad=true;return {v::n::Status::ownership_unknown,v::n::Uncertain::both};}
  ++retires;active=false;terminal=true;return {v::n::Status::retired,v::n::Uncertain::none};
 }
};

#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
using Volume=v::VolatileSparseVolumeDirectReadR0<Fake>;
#else
using Volume=v::VolatileSparseVolumeR0<Fake>;
#endif
static_assert(v::named_shell_fit<Fake>);
struct Wire {std::size_t index{},bytes{};unsigned codec{};};
struct Price {std::size_t named{},occupied{},logical{};std::uint64_t generation{};std::array<Wire,pages> wire{};};
struct Owner {Fake fake{};Volume volume{fake};v::Reply reply{};std::atomic_bool stop{false};std::array<Price,case_count> price{};};
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
#else
static_assert(sizeof(Data)+sizeof(Owner)+fixture_bytes<=16u*1024u*1024u);
#endif
alignas(Owner) static std::byte owner_storage[sizeof(Owner)]{};
struct Expected {
 v::Status status{};v::Geometry geometry{};v::Calls calls{};
 std::size_t prep_count{},range_count{},edit_count{},parentOnly{},written{};bool published{};
 std::array<std::size_t,v::max_pages> prep{};
 std::array<s::ReadRange,v::max_pages> ranges{};
 std::array<v::EditFact,v::max_pages> edits{};
};
struct State {
 std::array<std::uint64_t,pages> revision{};
 std::array<d::Digest,pages> digest{};
 std::uint64_t generation{},raw{},parent{},child{};
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
 std::size_t sample{},tick{},batch{},direct{},apply{},parentOnly{},parentConsumed{},childConsumed{},start{},create{},close{},retire{},occupied{};
#else
 std::size_t sample{},tick{},batch{},apply{},parentOnly{},parentConsumed{},childConsumed{},start{},create{},close{},retire{},occupied{};
#endif
 bool retired{};
};
[[nodiscard]] constexpr p::Cursor cursor(std::uint64_t n) noexcept {
 return n==0u?p::Cursor{}:p::Cursor{n,n*1000u,n*1000u+2u};
}
void add_calls(State& st,const Expected& e) noexcept {
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
 st.sample+=e.calls.sample;st.tick+=e.calls.tick;st.batch+=e.calls.batch;st.direct+=e.calls.direct;st.apply+=e.calls.apply;
#else
 st.sample+=e.calls.sample;st.tick+=e.calls.tick;st.batch+=e.calls.batch;st.apply+=e.calls.apply;
#endif
 st.parentOnly+=e.parentOnly;st.parentConsumed+=e.calls.parent_consumed;st.childConsumed+=e.calls.child_consumed;
 st.start+=e.calls.start;st.create+=e.calls.create;st.close+=e.calls.close;st.retire+=e.calls.retire;
 st.raw+=e.calls.sample;if(e.calls.parent_consumed!=0u)st.parent=st.raw;
 if(e.calls.child_consumed!=0u)st.child=st.raw;
}
[[nodiscard]] bool plan(Data& data,State& st,const v::Command& cmd,View in,Expected& e) noexcept {
 if(st.retired||cmd.generation!=st.generation||!cmd.confirm)return false;
 if(cmd.op==v::Op::open){
  if(st.raw!=0u||cmd.size!=0u||cmd.offset!=0u||!in.empty())return false;
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
  e.status=v::Status::opened;e.calls={1u,1u,1u,1u,0u,0u,0u,0u,0u,1u,1u,0u};
#else
  e.status=v::Status::opened;e.calls={1u,1u,1u,1u,0u,0u,0u,0u,0u,1u,1u};
#endif
 }else if(cmd.op==v::Op::close){
  if(cmd.offset!=0u||cmd.size!=0u||!in.empty())return false;
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
  e.status=v::Status::closed;e.calls={0u,0u,0u,0u,0u,0u,0u,1u,1u,0u,0u,0u};
#else
  e.status=v::Status::closed;e.calls={0u,0u,0u,0u,0u,0u,0u,1u,1u,0u,0u};
#endif
  st.retired=true;st.occupied=0u;st.revision.fill(0u);st.digest.fill({});
 }else{
  if(cmd.offset>=image||cmd.size==0u||cmd.size>v::max_bytes||cmd.offset%v::sector!=0u||
     cmd.size%v::sector!=0u||cmd.size>image-cmd.offset)return false;
  const auto off=static_cast<std::size_t>(cmd.offset),last=(off+cmd.size-1u)/v::page,first=off/v::page;
  e.geometry={true,first,last,last-first+1u};
  if(e.geometry.pages>v::max_pages)return false;
  if(cmd.op==v::Op::write){
   if(in.size()!=cmd.size)return false;
   e.status=v::Status::committed;
   for(std::size_t page=first;page<=last;++page){
    const auto base=page*v::page;
    const auto begin=(std::max)(base,off),end=(std::min)(base+v::page,off+cmd.size);
    const bool full=begin==base&&end==base+v::page;
    if(!full&&st.revision[page]!=0u){
     e.prep[e.prep_count++]=page;e.ranges[e.range_count++]={page,0u,v::page};
    }
   }
   e.calls.sample=e.calls.tick=1u+static_cast<std::size_t>(e.prep_count!=0u);
   e.calls.batch=static_cast<std::size_t>(e.prep_count!=0u);e.calls.apply=1u;
   e.calls.parent_consumed=e.calls.child_consumed=e.calls.sample;
   ++st.generation;
   std::copy(in.begin(),in.end(),data.shadow.begin()+static_cast<std::ptrdiff_t>(off));
   for(std::size_t page=first;page<=last;++page){
    const View raw=View(data.shadow).subspan(page*v::page,v::page);
    if(std::all_of(raw.begin(),raw.end(),[](Byte b){return b==Byte{};}))return false;
    const auto h=workload_sha(raw);if(!h||d::sha256(raw)!=h)return false;
    if(st.revision[page]==0u)++st.occupied;
    st.revision[page]=st.generation;st.digest[page]=*h;
    e.edits[e.edit_count++]={page,s::Change::put,st.generation,*h};
   }
  }else if(cmd.op==v::Op::read){
   if(!in.empty())return false;
   e.status=v::Status::restored;e.calls.sample=e.calls.tick=e.calls.parent_consumed=1u;
   for(std::size_t page=first;page<=last;++page){
    if(st.revision[page]==0u)continue;
    const auto base=page*v::page;
    const auto begin=(std::max)(base,off),end=(std::min)(base+v::page,off+cmd.size);
    e.ranges[e.range_count++]={page,begin-base,end-begin};
   }
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
   e.calls.child_consumed=static_cast<std::size_t>(e.range_count!=0u);
   e.calls.direct=static_cast<std::size_t>(e.geometry.pages==1u&&e.range_count==1u);
   e.calls.batch=e.calls.child_consumed-e.calls.direct;
#else
   e.calls.batch=e.calls.child_consumed=static_cast<std::size_t>(e.range_count!=0u);
#endif
   e.parentOnly=1u-e.calls.child_consumed;e.published=true;e.written=cmd.size;
  }else return false;
 }
 add_calls(st,e);return true;
}
[[nodiscard]] bool snapshot(const v::Snapshot& got,const State& st,Price& price) noexcept {
 if(got.phase!=(st.retired?v::Phase::retired:v::Phase::open)||!got.owner_known||!got.cursor_known||
    got.store_open==st.retired||got.generation!=st.generation||got.raw_sequence!=st.raw||
    got.raw_time!=st.raw*1000u+2u||got.parent!=cursor(st.parent)||got.child!=cursor(st.child)||
    got.occupied!=st.occupied||got.logical!=st.occupied*v::page)return false;
 std::size_t count=0u,named=s::fixed_named;
 for(std::size_t i=0u;i<got.pages.size();++i){
  const auto& slot=got.pages[i];
  const auto rev=i<pages?st.revision[i]:0u;
  if(rev==0u){if(slot!=s::SlotInfo{s::Status::empty})return false;continue;}
  if(count>=pages||slot.status!=s::Status::observed||slot.index!=i||slot.revision!=rev||
     slot.revision>got.generation||slot.meta.logical!=v::page||slot.meta.body==0u||slot.meta.body>v::page||
     slot.wire_bytes!=c::fixed+slot.meta.body||slot.meta.digest!=st.digest[i])return false;
  switch(slot.meta.codec){
   case c::Codec::raw:if(slot.meta.body!=v::page)return false;break;
   case c::Codec::js:case c::Codec::jl:case c::Codec::jt:case c::Codec::jr_literal:case c::Codec::jr_tail:
    if(slot.meta.body>=v::page)return false;
    break;
   default:return false;
  }
  named+=slot.wire_bytes;price.wire[count++]={i,slot.wire_bytes,static_cast<unsigned>(slot.meta.codec)};
 }
 if(count!=st.occupied||named!=got.named)return false;
 price.named=named;price.occupied=count;price.logical=got.logical;price.generation=got.generation;
 return true;
}
[[nodiscard]] bool receipt(const v::Reply& actual,const Expected& e,const State& st,Price& price) noexcept {
 return actual.status==e.status&&actual.calls==e.calls&&actual.geometry==e.geometry&&
   actual.prep_count==e.prep_count&&actual.range_count==e.range_count&&actual.edit_count==e.edit_count&&
   actual.prep==e.prep&&actual.ranges==e.ranges&&actual.edits==e.edits&&
   actual.parent_only==e.parentOnly&&actual.written==e.written&&actual.published==e.published&&
   snapshot(actual.snapshot,st,price);
}
using Meta=std::array<Byte,pages*41u>;
void put(Mutable data,std::size_t at,std::size_t width,std::uint64_t value) noexcept {
 for(std::size_t j=0u;j<width;++j)data[at+j]=static_cast<Byte>((value>>(8u*static_cast<unsigned>(j)))&255u);
}
[[nodiscard]] std::uint64_t get(View data,std::size_t at,std::size_t width) noexcept {
 std::uint64_t value=0u;
 for(std::size_t j=0u;j<width;++j)value|=static_cast<std::uint64_t>(std::to_integer<unsigned>(data[at+j]))<<(8u*static_cast<unsigned>(j));
 return value;
}
[[nodiscard]] Meta meta(const State& st) noexcept {
 Meta result{};
 for(std::size_t i=0u;i<pages;++i){
  const auto at=i*41u;result[at]=st.revision[i]==0u?Byte{}:Byte{1};
  put(result,at+1u,8u,st.revision[i]);
  std::copy(st.digest[i].begin(),st.digest[i].end(),result.begin()+static_cast<std::ptrdiff_t>(at+9u));
 }
 return result;
}
[[nodiscard]] bool trace_match(View expected,std::size_t ordinal,const v::Command& cmd,
                               std::uint64_t before,const Expected& e,const State& st,View payload) noexcept {
 if(expected.size()!=175u||payload.size()!=block)return false;
 const auto ph=workload_sha(payload),mh=workload_sha(meta(st));if(!ph||!mh)return false;
 const auto page=static_cast<std::size_t>(cmd.offset/v::page);
 if(page>=pages)return false;
 const bool wr=cmd.op==v::Op::write;
 std::array<Byte,175u> row{};
 put(row,0u,4u,ordinal);put(row,4u,1u,wr?1u:0u);put(row,5u,4u,cmd.offset);
 put(row,9u,8u,before);put(row,17u,8u,st.generation);put(row,25u,8u,st.raw);
 put(row,33u,8u,st.parent);put(row,41u,8u,st.child);put(row,49u,2u,st.occupied);
 put(row,51u,4u,st.occupied*v::page);
 const std::array<std::size_t,12u> scalar{e.calls.sample,e.calls.tick,e.calls.batch,e.calls.apply,e.parentOnly,
  e.calls.parent_consumed,e.calls.child_consumed,e.prep_count,e.range_count,e.edit_count,
  static_cast<std::size_t>(e.published),wr?1u+ordinal%3u:0u};
 for(std::size_t i=0u;i<scalar.size();++i){if(scalar[i]>255u)return false;put(row,55u+i,1u,scalar[i]);}
 put(row,67u,4u,e.written);put(row,71u,8u,st.revision[page]);
 std::copy(ph->begin(),ph->end(),row.begin()+79);
 std::copy(st.digest[page].begin(),st.digest[page].end(),row.begin()+111);
 std::copy(mh->begin(),mh->end(),row.begin()+143);
 return std::equal(row.begin(),row.end(),expected.begin(),expected.end());
}
[[nodiscard]] bool step(Data& data,Owner& work,State& st,std::size_t& count,
                         const v::Command& cmd,View in,View expected_read,
                         std::optional<std::size_t> ordinal=std::nullopt) noexcept {
 if(count>=case_count)return false;
 const auto before=st.generation;Expected e{};
 if(!plan(data,st,cmd,in,e))return false;
 const auto off=static_cast<std::size_t>(cmd.offset);
 const bool read=cmd.op==v::Op::read,wr=cmd.op==v::Op::write;
 const View expected_mirror=read?View(data.shadow).subspan(off,cmd.size):View{};
 if(read&&!std::equal(expected_read.begin(),expected_read.end(),expected_mirror.begin(),expected_mirror.end()))return false;
 if(!read&&!expected_read.empty())return false;
 if(ordinal){
  if(*ordinal>=trace_count||(!read&&!wr))return false;
  const auto tr=View(data.roles[4]).subspan(*ordinal*175u,175u);
  if(!trace_match(tr,*ordinal,cmd,before,e,st,read?expected_read:in))return false;
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
  if(std::to_integer<std::size_t>(data.roles[7][*ordinal])!=e.calls.direct)return false;
#else
#endif
 }
 Mutable output{};
 if(read){data.output.fill(canary);output=Mutable(data.output).first(cmd.size);}
 const auto status=work.volume.dispatch(cmd,in,output,work.reply,work.stop);
 if(status!=e.status||work.fake.bad||!receipt(work.reply,e,st,work.price[count]))return false;
 if(read){
  if(!std::equal(output.begin(),output.end(),expected_read.begin(),expected_read.end())||
     !std::equal(output.begin(),output.end(),expected_mirror.begin(),expected_mirror.end())||
     !std::all_of(data.output.begin()+static_cast<std::ptrdiff_t>(cmd.size),data.output.end(),[](Byte b){return b==canary;}))return false;
 }
 ++count;return true;
}
[[nodiscard]] bool drive(Data& data,Owner& work) noexcept {
 State st{};std::size_t count=0u,w=0u,r=0u;
 const View initial=data.roles[0],final_image=data.roles[5],final_meta=data.roles[6];
 const View schedule=data.roles[1],writes=data.roles[2],reads=data.roles[3];
 if(!step(data,work,st,count,{v::Op::open,0u,0u,0u,true},{},{}))return false;
 if(!step(data,work,st,count,{v::Op::write,0u,0u,8u*v::page,true},initial.first(8u*v::page),{}))return false;
 if(!step(data,work,st,count,{v::Op::write,1u,8u*v::page,6u*v::page,true},initial.subspan(8u*v::page,6u*v::page),{}))return false;
 if(!step(data,work,st,count,{v::Op::read,2u,0u,8u*v::page,true},{},initial.first(8u*v::page)))return false;
 if(!step(data,work,st,count,{v::Op::read,2u,8u*v::page,8u*v::page,true},{},initial.subspan(8u*v::page)))return false;
 if(!std::equal(data.shadow.begin(),data.shadow.end(),initial.begin(),initial.end())||
    st.raw!=5u||st.parent!=5u||st.child!=5u||st.occupied!=14u)return false;
 for(std::size_t i=0u;i<trace_count;++i){
  const auto op=get(schedule,i*5u,1u),bi=get(schedule,i*5u+1u,4u);
  if(op>1u||bi>=256u)return false;
  const auto off=bi*block;
  if(op==1u){
   if(w> writes.size()||block>writes.size()-w)return false;
   const View payload=writes.subspan(w,block);
   const auto before=View(data.shadow).subspan(static_cast<std::size_t>(off),block);
   if(std::equal(payload.begin(),payload.end(),before.begin(),before.end()))return false;
   if(!step(data,work,st,count,{v::Op::write,st.generation,off,block,true},payload,{},i))return false;
   w+=block;
  }else{
   if(r>reads.size()||block>reads.size()-r)return false;
   if(!step(data,work,st,count,{v::Op::read,st.generation,off,block,true},{},reads.subspan(r,block),i))return false;
   r+=block;
  }
 }
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
 if(w!=writes.size()||r!=reads.size()||st.generation!=44u||st.raw!=174u||st.parent!=174u||st.child!=174u||
    st.occupied!=15u||!std::equal(data.shadow.begin(),data.shadow.end(),final_image.begin(),final_image.end()))return false;
#else
 if(w!=writes.size()||r!=reads.size()||st.generation!=309u||st.raw!=1334u||st.parent!=1334u||st.child!=1334u||
    st.occupied!=16u||!std::equal(data.shadow.begin(),data.shadow.end(),final_image.begin(),final_image.end()))return false;
#endif
 const auto final=meta(st);
 if(!std::equal(final.begin(),final.end(),final_meta.begin(),final_meta.end()))return false;
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
 if(!step(data,work,st,count,{v::Op::read,44u,0u,8u*v::page,true},{},final_image.first(8u*v::page)))return false;
 if(!step(data,work,st,count,{v::Op::read,44u,8u*v::page,8u*v::page,true},{},final_image.subspan(8u*v::page)))return false;
 if(!step(data,work,st,count,{v::Op::close,44u,0u,0u,true},{},{}))return false;
 return count==case_count&&st.retired&&st.occupied==0u&&st.raw==176u&&st.parent==176u&&st.child==176u&&
#else
 if(!step(data,work,st,count,{v::Op::read,309u,0u,8u*v::page,true},{},final_image.first(8u*v::page)))return false;
 if(!step(data,work,st,count,{v::Op::read,309u,8u*v::page,8u*v::page,true},{},final_image.subspan(8u*v::page)))return false;
 if(!step(data,work,st,count,{v::Op::close,309u,0u,0u,true},{},{}))return false;
 return count==case_count&&st.retired&&st.occupied==0u&&st.raw==1336u&&st.parent==1336u&&st.child==1336u&&
#endif
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
  st.sample==176u&&st.tick==176u&&st.batch==45u&&st.direct==77u&&st.apply==44u&&st.parentOnly==9u&&
#else
  st.sample==1336u&&st.tick==1336u&&st.batch==309u&&st.direct==706u&&st.apply==309u&&st.parentOnly==11u&&
#endif
#else
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
  st.sample==176u&&st.tick==176u&&st.batch==122u&&st.apply==44u&&st.parentOnly==9u&&
#else
  st.sample==1336u&&st.tick==1336u&&st.batch==1015u&&st.apply==309u&&st.parentOnly==11u&&
#endif
#endif
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
  st.parentConsumed==176u&&st.childConsumed==167u&&st.start==1u&&st.create==1u&&st.close==1u&&st.retire==1u&&
#else
  st.parentConsumed==1336u&&st.childConsumed==1325u&&st.start==1u&&st.create==1u&&st.close==1u&&st.retire==1u&&
#endif
  !work.fake.active&&work.fake.terminal&&!work.fake.bad&&work.fake.starts==1u&&
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
  work.fake.samples==176u&&work.fake.ticks==176u&&work.fake.retires==1u;
#else
  work.fake.samples==1336u&&work.fake.ticks==1336u&&work.fake.retires==1u;
#endif
}
}
int main() {
 // No explicit destructor, retry or successor on uncertain source/volume ownership.
 auto& data=*::new(static_cast<void*>(data_storage)) Data{};
 try{
  const auto state=read_files(data);
  if(state==InputState::unknown)return 79;
  if(state!=InputState::ready)return 78;
 }catch(...){return 78;}
 auto& work=*::new(static_cast<void*>(owner_storage)) Owner{};
 if(!drive(data,work))return 79;
 for(std::size_t i=0u;i<case_count;++i){
  const auto& q=work.price[i];
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
  if(std::printf("MIXED128_R1 row=%zu gen=%llu occupied=%zu logical=%zu named=%zu",i,
#else
  if(std::printf("MIXED1024_R0 row=%zu gen=%llu occupied=%zu logical=%zu named=%zu",i,
#endif
      static_cast<unsigned long long>(q.generation),q.occupied,q.logical,q.named)<0)return 79;
  for(std::size_t j=0u;j<q.occupied;++j){
   const auto& slot=q.wire[j];if(std::printf(" page=%zu:%zu:%u",slot.index,slot.bytes,slot.codec)<0)return 79;
  }
  if(std::putchar('\n')==EOF)return 79;
 }
#if defined(FLITZ_PRIVATE_V1_SPARSE_DIRECT_WORKLOAD)
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
 if(std::printf("FLITZ_RAM_REAL_MIXED128_DIRECT_R0 PASS cases=136 trace=128 read=86 write=42 readBytes=352256 writeBytes=172032 initial=14 preclose=15 generation=44 sample=176 tick=176 batch=45 direct=77 apply=44 parentOnly=9 parentConsumed=176 childConsumed=167 retired=1 native=NO realPressure=NO mount=NO timing=NO\n")<0)return 79;
#else
 if(std::printf("FLITZ_RAM_REAL_MIXED1024_DIRECT_R0 PASS cases=1032 trace=1024 read=717 write=307 readBytes=2936832 writeBytes=1257472 initial=14 preclose=16 generation=309 sample=1336 tick=1336 batch=309 direct=706 apply=309 parentOnly=11 parentConsumed=1336 childConsumed=1325 retired=1 native=NO realPressure=NO mount=NO timing=NO\n")<0)return 79;
#endif
#else
#if FLITZ_PRIVATE_V1_MIXED_WORKLOAD_VARIANT == 128
 if(std::printf("FLITZ_RAM_REAL_MIXED128_R1 PASS cases=136 trace=128 read=86 write=42 readBytes=352256 writeBytes=172032 initial=14 preclose=15 generation=44 sample=176 tick=176 batch=122 apply=44 parentOnly=9 parentConsumed=176 childConsumed=167 retired=1 native=NO realPressure=NO mount=NO timing=NO\n")<0)return 79;
#else
 if(std::printf("FLITZ_RAM_REAL_MIXED1024_R0 PASS cases=1032 trace=1024 read=717 write=307 readBytes=2936832 writeBytes=1257472 initial=14 preclose=16 generation=309 sample=1336 tick=1336 batch=1015 apply=309 parentOnly=11 parentConsumed=1336 childConsumed=1325 retired=1 native=NO realPressure=NO mount=NO timing=NO\n")<0)return 79;
#endif
#endif
 return std::fflush(stdout)==0?0:79;
}
