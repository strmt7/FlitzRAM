// Frozen invented logical-volume controls. No file, native call or real sampler.
#include "volatile_sparse_volume_r0.hpp"
// The two separate portable templates consume the same native sampler gate.
#include "volatile_sparse_volume_direct_read_r0.hpp"
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE) != defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE)
#error "Use the two maintained probe macros together."
#endif
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
#include "common_block_store/block_store_v1_test_probe.hpp"
#include "common_block_store/batch_read_v1_test_probe.hpp"
#endif
#if !defined(FLITZ_PRIVATE_V1_VOLUME_TEST_PROBE) || FLITZ_PRIVATE_V1_VOLUME_TEST_PROBE != 1
#error "Private exact final publication witness only."
#endif
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <new>
#include <string>
#include <string_view>
#include <vector>

namespace {
namespace v=flitz::research::private_v1_sparse_volume;
namespace p=v::p;
namespace s=v::s;
namespace n=v::n;
namespace c=v::c;
namespace d=v::d;
using v::Byte;using v::View;using v::Mutable;
using SV=std::string_view;
constexpr Byte canary{0xa7};
constexpr std::size_t expect_pages=9U,max_chunks=9U;
enum class Data : std::uint8_t { none,Z,A,C,AB,ZC,M };
enum class Action : std::uint8_t { none,pressure,physical,commit,prep_pressure,repeat_sequence,backward_tick,
    stale_age,late_stop,unknown_sample,unknown_tick,unknown_retire };
enum class Feature : std::uint8_t { none,parent_final_stop,alias,nested_busy,alloc4,commit_stop,decode2 };
struct Page {std::size_t index{};std::uint64_t revision{};SV digest{};};
struct Edit {std::size_t index{};s::Change change{s::Change::put};std::uint64_t revision{};SV digest{};};
struct Digests {bool present{};std::size_t bytes{},count{};SV whole{};std::array<SV,max_chunks> chunks{};};
struct State {
    v::Phase phase{};
    bool owner_known{},cursor_known{},store_open{};
    std::uint64_t generation{},raw_sequence{},raw_time{};
    p::Cursor parent{},child{};
    std::size_t occupied{},logical{};
    std::array<Page,expect_pages> pages{};
};
struct Row {
    SV name{};
    std::size_t ordinal{};
    v::Command command{};
    Data data{};
    Action action{};
    Feature feature{};
    v::Status status{};
    State state{};
    v::Calls calls{};
    std::size_t nested{};
    v::Geometry geometry{};
    std::size_t prep_count{},range_count{},edit_count{},parent_only{};
    std::array<std::size_t,v::max_pages> prep{};
    std::array<s::ReadRange,v::max_pages> ranges{};
    std::array<Edit,v::max_pages> edits{};
    bool published{};
    Digests input{},output{};
};
struct Threshold {std::size_t charge{};std::uint64_t physical{},commit{};p::Status status{};};
constexpr std::array<Row,122U> rows{{
    Row{"primary",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"primary",1U,v::Command{v::Op::read,0ULL,0ULL,1024U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,0ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},true,Digests{},Digests{true,1024U,1U,"5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef",std::array<SV,9U>{"5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"}}},
    Row{"primary",2U,v::Command{v::Op::write,0ULL,66048ULL,512U,true},Data::Z,Action::none,Feature::none,v::Status::zero_noop,State{v::Phase::open,true,true,true,0ULL,3ULL,3002ULL,p::Cursor{3ULL,3000ULL,3002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,1U,1U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{true,512U,1U,"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",std::array<SV,9U>{"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560"}},Digests{}},
    Row{"primary",3U,v::Command{v::Op::write,0ULL,0ULL,512U,true},Data::A,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,1ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{4ULL,4000ULL,4002ULL},1U,65536U,std::array<Page,9U>{Page{0U,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,0U,1U},0U,0U,1U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}},false,Digests{true,512U,1U,"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab",std::array<SV,9U>{"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab"}},Digests{}},
    Row{"primary",4U,v::Command{v::Op::read,1ULL,0ULL,1024U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,1ULL,5ULL,5002ULL,p::Cursor{5ULL,5000ULL,5002ULL},p::Cursor{5ULL,5000ULL,5002ULL},1U,65536U,std::array<Page,9U>{Page{0U,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,0U,1U},0U,1U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{0U,0U,1024U}},std::array<Edit,8U>{},true,Digests{},Digests{true,1024U,1U,"9abf053d85e60c6b5c76c7944574ef9651c67257bf99a5f425cbddf0611c5652",std::array<SV,9U>{"9abf053d85e60c6b5c76c7944574ef9651c67257bf99a5f425cbddf0611c5652"}}},
    Row{"primary",5U,v::Command{v::Op::write,1ULL,65024ULL,1024U,true},Data::AB,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,2ULL,7ULL,7002ULL,p::Cursor{7ULL,7000ULL,7002ULL},p::Cursor{7ULL,7000ULL,7002ULL},2U,131072U,std::array<Page,9U>{Page{0U,2ULL,"06e19603c2d384a414e598006c3fa52b99e4d73d38dd3d66e55904e6dbc9de6d"},Page{1U,2ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,2U,2U,0U,1U,1U,0U,0U,0U,2U,2U},0U,v::Geometry{true,0U,1U,2U},1U,1U,2U,0U,std::array<std::size_t,8U>{0U},std::array<s::ReadRange,8U>{s::ReadRange{0U,0U,65536U}},std::array<Edit,8U>{Edit{0U,s::Change::put,2ULL,"06e19603c2d384a414e598006c3fa52b99e4d73d38dd3d66e55904e6dbc9de6d"},Edit{1U,s::Change::put,2ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}},false,Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}},Digests{}},
    Row{"primary",6U,v::Command{v::Op::read,2ULL,64512ULL,1536U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,2ULL,8ULL,8002ULL,p::Cursor{8ULL,8000ULL,8002ULL},p::Cursor{8ULL,8000ULL,8002ULL},2U,131072U,std::array<Page,9U>{Page{0U,2ULL,"06e19603c2d384a414e598006c3fa52b99e4d73d38dd3d66e55904e6dbc9de6d"},Page{1U,2ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,2U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{0U,64512U,1024U},s::ReadRange{1U,0U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,1536U,1U,"e1b126ceb2421fbfc4b48355d0328e15efb10f0b64826039299c5ba8195c6d71",std::array<SV,9U>{"e1b126ceb2421fbfc4b48355d0328e15efb10f0b64826039299c5ba8195c6d71"}}},
    Row{"primary",7U,v::Command{v::Op::write,2ULL,0ULL,512U,true},Data::Z,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,3ULL,10ULL,10002ULL,p::Cursor{10ULL,10000ULL,10002ULL},p::Cursor{10ULL,10000ULL,10002ULL},2U,131072U,std::array<Page,9U>{Page{0U,3ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,2ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,2U,2U,0U,1U,1U,0U,0U,0U,2U,2U},0U,v::Geometry{true,0U,0U,1U},1U,1U,1U,0U,std::array<std::size_t,8U>{0U},std::array<s::ReadRange,8U>{s::ReadRange{0U,0U,65536U}},std::array<Edit,8U>{Edit{0U,s::Change::put,3ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"}},false,Digests{true,512U,1U,"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",std::array<SV,9U>{"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560"}},Digests{}},
    Row{"primary",8U,v::Command{v::Op::read,3ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,3ULL,11ULL,11002ULL,p::Cursor{11ULL,11000ULL,11002ULL},p::Cursor{11ULL,11000ULL,11002ULL},2U,131072U,std::array<Page,9U>{Page{0U,3ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,2ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,0U,1U},0U,1U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{0U,0U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,512U,1U,"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",std::array<SV,9U>{"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560"}}},
    Row{"primary",9U,v::Command{v::Op::write,3ULL,65024ULL,512U,true},Data::Z,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,4ULL,13ULL,13002ULL,p::Cursor{13ULL,13000ULL,13002ULL},p::Cursor{12ULL,12000ULL,12002ULL},1U,65536U,std::array<Page,9U>{Page{1U,2ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,2U,2U,0U,1U,0U,1U,0U,0U,2U,1U},0U,v::Geometry{true,0U,0U,1U},1U,1U,1U,1U,std::array<std::size_t,8U>{0U},std::array<s::ReadRange,8U>{s::ReadRange{0U,0U,65536U}},std::array<Edit,8U>{Edit{0U,s::Change::erase,0ULL,""}},false,Digests{true,512U,1U,"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",std::array<SV,9U>{"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560"}},Digests{}},
    Row{"primary",10U,v::Command{v::Op::read,4ULL,65024ULL,1024U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,4ULL,14ULL,14002ULL,p::Cursor{14ULL,14000ULL,14002ULL},p::Cursor{14ULL,14000ULL,14002ULL},1U,65536U,std::array<Page,9U>{Page{1U,2ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,1U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{1U,0U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,1024U,1U,"3adb24cbef57d23c4e0940af24f925b4a06b4a838f09505743c3032efce9bce2",std::array<SV,9U>{"3adb24cbef57d23c4e0940af24f925b4a06b4a838f09505743c3032efce9bce2"}}},
    Row{"primary",11U,v::Command{v::Op::write,4ULL,65536ULL,65536U,true},Data::Z,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,5ULL,15ULL,15002ULL,p::Cursor{15ULL,15000ULL,15002ULL},p::Cursor{14ULL,14000ULL,14002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,1U,0U,0U,1U,0U},0U,v::Geometry{true,1U,1U,1U},0U,0U,1U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{1U,s::Change::erase,0ULL,""}},false,Digests{true,65536U,1U,"de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31",std::array<SV,9U>{"de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"}},Digests{}},
    Row{"primary",12U,v::Command{v::Op::read,5ULL,65536ULL,1024U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,5ULL,16ULL,16002ULL,p::Cursor{16ULL,16000ULL,16002ULL},p::Cursor{14ULL,14000ULL,14002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,1U,1U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},true,Digests{},Digests{true,1024U,1U,"5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef",std::array<SV,9U>{"5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"}}},
    Row{"primary",13U,v::Command{v::Op::write,5ULL,16776704ULL,512U,true},Data::C,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,6ULL,17ULL,17002ULL,p::Cursor{17ULL,17000ULL,17002ULL},p::Cursor{17ULL,17000ULL,17002ULL},1U,65536U,std::array<Page,9U>{Page{255U,6ULL,"77beca6cccdaefadb1fd85414459f30b701ffa8221e9a79f1e4df6cd5b602116"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,255U,255U,1U},0U,0U,1U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{255U,s::Change::put,6ULL,"77beca6cccdaefadb1fd85414459f30b701ffa8221e9a79f1e4df6cd5b602116"}},false,Digests{true,512U,1U,"bfbd1e93c197f2c844cb0a0fbfbc317436f1efd6c5188256e2c44f204087e0d8",std::array<SV,9U>{"bfbd1e93c197f2c844cb0a0fbfbc317436f1efd6c5188256e2c44f204087e0d8"}},Digests{}},
    Row{"primary",14U,v::Command{v::Op::read,6ULL,16776704ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,6ULL,18ULL,18002ULL,p::Cursor{18ULL,18000ULL,18002ULL},p::Cursor{18ULL,18000ULL,18002ULL},1U,65536U,std::array<Page,9U>{Page{255U,6ULL,"77beca6cccdaefadb1fd85414459f30b701ffa8221e9a79f1e4df6cd5b602116"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,255U,255U,1U},0U,1U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{255U,65024U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,512U,1U,"bfbd1e93c197f2c844cb0a0fbfbc317436f1efd6c5188256e2c44f204087e0d8",std::array<SV,9U>{"bfbd1e93c197f2c844cb0a0fbfbc317436f1efd6c5188256e2c44f204087e0d8"}}},
    Row{"primary",15U,v::Command{v::Op::write,6ULL,655360ULL,524288U,true},Data::M,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,7ULL,19ULL,19002ULL,p::Cursor{19ULL,19000ULL,19002ULL},p::Cursor{19ULL,19000ULL,19002ULL},9U,589824U,std::array<Page,9U>{Page{10U,7ULL,"b1e078082cbb06b3660a080133c3cee44c410b8b3f5f9124048beadf3e315224"},Page{11U,7ULL,"b8cc71e1ee0e53082dbbf89f57fde81672663da23f466ecf04b2df2bc9a6e24b"},Page{12U,7ULL,"b3da63da71a9f6752c92782118f6eac2ffdafd0831d7b0f8fbb9b0a9d0a28d59"},Page{13U,7ULL,"129d99d0d405c451ca70c7d17f53c78023b7d707f25c58a2da2c836860b01d7d"},Page{14U,7ULL,"122fe13927fbcf22d1351eb0d80b1ae91f4c861fb6a570f45c80e389fd5ac85e"},Page{15U,7ULL,"6b5d5c161a176da1e40e78046f3e1daeb271fdf4cab87069a82c870b02b3669b"},Page{16U,7ULL,"e2b5e57034f8d529dba95c29cdbba1b8fd480f4ff4e2832b151714b090261fc6"},Page{17U,7ULL,"cf9f060aaf4442740e65ed84a584a054a5d2bf217a5697d9ecbac2b2c15c45e1"},Page{255U,6ULL,"77beca6cccdaefadb1fd85414459f30b701ffa8221e9a79f1e4df6cd5b602116"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,10U,17U,8U},0U,0U,8U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{10U,s::Change::put,7ULL,"b1e078082cbb06b3660a080133c3cee44c410b8b3f5f9124048beadf3e315224"},Edit{11U,s::Change::put,7ULL,"b8cc71e1ee0e53082dbbf89f57fde81672663da23f466ecf04b2df2bc9a6e24b"},Edit{12U,s::Change::put,7ULL,"b3da63da71a9f6752c92782118f6eac2ffdafd0831d7b0f8fbb9b0a9d0a28d59"},Edit{13U,s::Change::put,7ULL,"129d99d0d405c451ca70c7d17f53c78023b7d707f25c58a2da2c836860b01d7d"},Edit{14U,s::Change::put,7ULL,"122fe13927fbcf22d1351eb0d80b1ae91f4c861fb6a570f45c80e389fd5ac85e"},Edit{15U,s::Change::put,7ULL,"6b5d5c161a176da1e40e78046f3e1daeb271fdf4cab87069a82c870b02b3669b"},Edit{16U,s::Change::put,7ULL,"e2b5e57034f8d529dba95c29cdbba1b8fd480f4ff4e2832b151714b090261fc6"},Edit{17U,s::Change::put,7ULL,"cf9f060aaf4442740e65ed84a584a054a5d2bf217a5697d9ecbac2b2c15c45e1"}},false,Digests{true,524288U,8U,"24172fc48a0c4922d2af5da2ae0b93a791e642b4b12822a6c66940df44fd21bc",std::array<SV,9U>{"b1e078082cbb06b3660a080133c3cee44c410b8b3f5f9124048beadf3e315224","b8cc71e1ee0e53082dbbf89f57fde81672663da23f466ecf04b2df2bc9a6e24b","b3da63da71a9f6752c92782118f6eac2ffdafd0831d7b0f8fbb9b0a9d0a28d59","129d99d0d405c451ca70c7d17f53c78023b7d707f25c58a2da2c836860b01d7d","122fe13927fbcf22d1351eb0d80b1ae91f4c861fb6a570f45c80e389fd5ac85e","6b5d5c161a176da1e40e78046f3e1daeb271fdf4cab87069a82c870b02b3669b","e2b5e57034f8d529dba95c29cdbba1b8fd480f4ff4e2832b151714b090261fc6","cf9f060aaf4442740e65ed84a584a054a5d2bf217a5697d9ecbac2b2c15c45e1"}},Digests{}},
    Row{"primary",16U,v::Command{v::Op::read,7ULL,655360ULL,524288U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,7ULL,20ULL,20002ULL,p::Cursor{20ULL,20000ULL,20002ULL},p::Cursor{20ULL,20000ULL,20002ULL},9U,589824U,std::array<Page,9U>{Page{10U,7ULL,"b1e078082cbb06b3660a080133c3cee44c410b8b3f5f9124048beadf3e315224"},Page{11U,7ULL,"b8cc71e1ee0e53082dbbf89f57fde81672663da23f466ecf04b2df2bc9a6e24b"},Page{12U,7ULL,"b3da63da71a9f6752c92782118f6eac2ffdafd0831d7b0f8fbb9b0a9d0a28d59"},Page{13U,7ULL,"129d99d0d405c451ca70c7d17f53c78023b7d707f25c58a2da2c836860b01d7d"},Page{14U,7ULL,"122fe13927fbcf22d1351eb0d80b1ae91f4c861fb6a570f45c80e389fd5ac85e"},Page{15U,7ULL,"6b5d5c161a176da1e40e78046f3e1daeb271fdf4cab87069a82c870b02b3669b"},Page{16U,7ULL,"e2b5e57034f8d529dba95c29cdbba1b8fd480f4ff4e2832b151714b090261fc6"},Page{17U,7ULL,"cf9f060aaf4442740e65ed84a584a054a5d2bf217a5697d9ecbac2b2c15c45e1"},Page{255U,6ULL,"77beca6cccdaefadb1fd85414459f30b701ffa8221e9a79f1e4df6cd5b602116"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,10U,17U,8U},0U,8U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{10U,0U,65536U},s::ReadRange{11U,0U,65536U},s::ReadRange{12U,0U,65536U},s::ReadRange{13U,0U,65536U},s::ReadRange{14U,0U,65536U},s::ReadRange{15U,0U,65536U},s::ReadRange{16U,0U,65536U},s::ReadRange{17U,0U,65536U}},std::array<Edit,8U>{},true,Digests{},Digests{true,524288U,8U,"24172fc48a0c4922d2af5da2ae0b93a791e642b4b12822a6c66940df44fd21bc",std::array<SV,9U>{"b1e078082cbb06b3660a080133c3cee44c410b8b3f5f9124048beadf3e315224","b8cc71e1ee0e53082dbbf89f57fde81672663da23f466ecf04b2df2bc9a6e24b","b3da63da71a9f6752c92782118f6eac2ffdafd0831d7b0f8fbb9b0a9d0a28d59","129d99d0d405c451ca70c7d17f53c78023b7d707f25c58a2da2c836860b01d7d","122fe13927fbcf22d1351eb0d80b1ae91f4c861fb6a570f45c80e389fd5ac85e","6b5d5c161a176da1e40e78046f3e1daeb271fdf4cab87069a82c870b02b3669b","e2b5e57034f8d529dba95c29cdbba1b8fd480f4ff4e2832b151714b090261fc6","cf9f060aaf4442740e65ed84a584a054a5d2bf217a5697d9ecbac2b2c15c45e1"}}},
    Row{"primary",17U,v::Command{v::Op::write,7ULL,655360ULL,524288U,true},Data::Z,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,8ULL,21ULL,21002ULL,p::Cursor{21ULL,21000ULL,21002ULL},p::Cursor{20ULL,20000ULL,20002ULL},1U,65536U,std::array<Page,9U>{Page{255U,6ULL,"77beca6cccdaefadb1fd85414459f30b701ffa8221e9a79f1e4df6cd5b602116"}}},v::Calls{0U,1U,1U,0U,0U,0U,1U,0U,0U,1U,0U},0U,v::Geometry{true,10U,17U,8U},0U,0U,8U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{10U,s::Change::erase,0ULL,""},Edit{11U,s::Change::erase,0ULL,""},Edit{12U,s::Change::erase,0ULL,""},Edit{13U,s::Change::erase,0ULL,""},Edit{14U,s::Change::erase,0ULL,""},Edit{15U,s::Change::erase,0ULL,""},Edit{16U,s::Change::erase,0ULL,""},Edit{17U,s::Change::erase,0ULL,""}},false,Digests{true,524288U,8U,"07854d2fef297a06ba81685e660c332de36d5d18d546927d30daad6d7fda1541",std::array<SV,9U>{"de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"}},Digests{}},
    Row{"primary",18U,v::Command{v::Op::read,8ULL,655360ULL,524288U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,8ULL,22ULL,22002ULL,p::Cursor{22ULL,22000ULL,22002ULL},p::Cursor{20ULL,20000ULL,20002ULL},1U,65536U,std::array<Page,9U>{Page{255U,6ULL,"77beca6cccdaefadb1fd85414459f30b701ffa8221e9a79f1e4df6cd5b602116"}}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,10U,17U,8U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},true,Digests{},Digests{true,524288U,8U,"07854d2fef297a06ba81685e660c332de36d5d18d546927d30daad6d7fda1541",std::array<SV,9U>{"de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31","de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"}}},
    Row{"primary",19U,v::Command{v::Op::write,8ULL,1375744ULL,1024U,true},Data::AB,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,9ULL,23ULL,23002ULL,p::Cursor{23ULL,23000ULL,23002ULL},p::Cursor{23ULL,23000ULL,23002ULL},3U,196608U,std::array<Page,9U>{Page{20U,9ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{21U,9ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"},Page{255U,6ULL,"77beca6cccdaefadb1fd85414459f30b701ffa8221e9a79f1e4df6cd5b602116"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,20U,21U,2U},0U,0U,2U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{20U,s::Change::put,9ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Edit{21U,s::Change::put,9ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}},false,Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}},Digests{}},
    Row{"primary",20U,v::Command{v::Op::write,9ULL,1375744ULL,1024U,true},Data::ZC,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,10ULL,25ULL,25002ULL,p::Cursor{25ULL,25000ULL,25002ULL},p::Cursor{25ULL,25000ULL,25002ULL},2U,131072U,std::array<Page,9U>{Page{21U,10ULL,"b74eeef011b545c556206e7399f30cfbfeda7f378efa9e9f9dc57d1076e96629"},Page{255U,6ULL,"77beca6cccdaefadb1fd85414459f30b701ffa8221e9a79f1e4df6cd5b602116"}}},v::Calls{0U,2U,2U,0U,1U,1U,0U,0U,0U,2U,2U},0U,v::Geometry{true,20U,21U,2U},2U,2U,2U,0U,std::array<std::size_t,8U>{20U,21U},std::array<s::ReadRange,8U>{s::ReadRange{20U,0U,65536U},s::ReadRange{21U,0U,65536U}},std::array<Edit,8U>{Edit{20U,s::Change::erase,0ULL,""},Edit{21U,s::Change::put,10ULL,"b74eeef011b545c556206e7399f30cfbfeda7f378efa9e9f9dc57d1076e96629"}},false,Digests{true,1024U,1U,"234034adde9dcc86b16e3373a9bb57bb20cf2d9ee4f594aebb0d474aba9933f6",std::array<SV,9U>{"234034adde9dcc86b16e3373a9bb57bb20cf2d9ee4f594aebb0d474aba9933f6"}},Digests{}},
    Row{"primary",21U,v::Command{v::Op::read,10ULL,1375744ULL,1024U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,10ULL,26ULL,26002ULL,p::Cursor{26ULL,26000ULL,26002ULL},p::Cursor{26ULL,26000ULL,26002ULL},2U,131072U,std::array<Page,9U>{Page{21U,10ULL,"b74eeef011b545c556206e7399f30cfbfeda7f378efa9e9f9dc57d1076e96629"},Page{255U,6ULL,"77beca6cccdaefadb1fd85414459f30b701ffa8221e9a79f1e4df6cd5b602116"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,20U,21U,2U},0U,1U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{21U,0U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,1024U,1U,"234034adde9dcc86b16e3373a9bb57bb20cf2d9ee4f594aebb0d474aba9933f6",std::array<SV,9U>{"234034adde9dcc86b16e3373a9bb57bb20cf2d9ee4f594aebb0d474aba9933f6"}}},
    Row{"primary",22U,v::Command{v::Op::write,10ULL,1376256ULL,512U,true},Data::C,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,11ULL,28ULL,28002ULL,p::Cursor{28ULL,28000ULL,28002ULL},p::Cursor{28ULL,28000ULL,28002ULL},2U,131072U,std::array<Page,9U>{Page{21U,11ULL,"b74eeef011b545c556206e7399f30cfbfeda7f378efa9e9f9dc57d1076e96629"},Page{255U,6ULL,"77beca6cccdaefadb1fd85414459f30b701ffa8221e9a79f1e4df6cd5b602116"}}},v::Calls{0U,2U,2U,0U,1U,1U,0U,0U,0U,2U,2U},0U,v::Geometry{true,21U,21U,1U},1U,1U,1U,0U,std::array<std::size_t,8U>{21U},std::array<s::ReadRange,8U>{s::ReadRange{21U,0U,65536U}},std::array<Edit,8U>{Edit{21U,s::Change::put,11ULL,"b74eeef011b545c556206e7399f30cfbfeda7f378efa9e9f9dc57d1076e96629"}},false,Digests{true,512U,1U,"bfbd1e93c197f2c844cb0a0fbfbc317436f1efd6c5188256e2c44f204087e0d8",std::array<SV,9U>{"bfbd1e93c197f2c844cb0a0fbfbc317436f1efd6c5188256e2c44f204087e0d8"}},Digests{}},
    Row{"primary",23U,v::Command{v::Op::read,11ULL,1375744ULL,1024U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,11ULL,29ULL,29002ULL,p::Cursor{29ULL,29000ULL,29002ULL},p::Cursor{29ULL,29000ULL,29002ULL},2U,131072U,std::array<Page,9U>{Page{21U,11ULL,"b74eeef011b545c556206e7399f30cfbfeda7f378efa9e9f9dc57d1076e96629"},Page{255U,6ULL,"77beca6cccdaefadb1fd85414459f30b701ffa8221e9a79f1e4df6cd5b602116"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,20U,21U,2U},0U,1U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{21U,0U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,1024U,1U,"234034adde9dcc86b16e3373a9bb57bb20cf2d9ee4f594aebb0d474aba9933f6",std::array<SV,9U>{"234034adde9dcc86b16e3373a9bb57bb20cf2d9ee4f594aebb0d474aba9933f6"}}},
    Row{"primary",24U,v::Command{v::Op::status,11ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::observed,State{v::Phase::open,true,true,true,11ULL,29ULL,29002ULL,p::Cursor{29ULL,29000ULL,29002ULL},p::Cursor{29ULL,29000ULL,29002ULL},2U,131072U,std::array<Page,9U>{Page{21U,11ULL,"b74eeef011b545c556206e7399f30cfbfeda7f378efa9e9f9dc57d1076e96629"},Page{255U,6ULL,"77beca6cccdaefadb1fd85414459f30b701ffa8221e9a79f1e4df6cd5b602116"}}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"primary",25U,v::Command{v::Op::close,11ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,11ULL,29ULL,29002ULL,p::Cursor{29ULL,29000ULL,29002ULL},p::Cursor{29ULL,29000ULL,29002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"primary",26U,v::Command{v::Op::read,11ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::state,State{v::Phase::retired,true,true,false,11ULL,29ULL,29002ULL,p::Cursor{29ULL,29000ULL,29002ULL},p::Cursor{29ULL,29000ULL,29002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"geometry",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"geometry",1U,v::Command{v::Op::read,0ULL,1ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::geometry,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"geometry",2U,v::Command{v::Op::read,0ULL,0ULL,511U,true},Data::none,Action::none,Feature::none,v::Status::geometry,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,511U,1U,"50be129e61c4d74afba2694efa221866b50c72b4c42524669b94534c6ad81964",std::array<SV,9U>{"50be129e61c4d74afba2694efa221866b50c72b4c42524669b94534c6ad81964"}}},
    Row{"geometry",3U,v::Command{v::Op::read,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::geometry,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",std::array<SV,9U>{}}},
    Row{"geometry",4U,v::Command{v::Op::read,0ULL,16777216ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::geometry,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"geometry",5U,v::Command{v::Op::read,0ULL,512ULL,524288U,true},Data::none,Action::none,Feature::none,v::Status::geometry,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{true,0U,8U,9U},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,524288U,8U,"ec71c9265fe7a7be86ce8d5b80abbc5b8c376b15a1104566662276191c4454df",std::array<SV,9U>{"391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4"}}},
    Row{"geometry",6U,v::Command{v::Op::read,0ULL,0ULL,524800U,true},Data::none,Action::none,Feature::none,v::Status::geometry,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,524800U,9U,"4ded0f649300511fb49b68d270e25a855c1644a6fe07e0e467b019bcf565892d",std::array<SV,9U>{"391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","391f637d45955f2ea51a2b5a25a02830ccef78af06b6e2cf9807439fcceedfd4","58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"geometry",7U,v::Command{v::Op::read,0ULL,18446744073709551104ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::geometry,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"geometry",8U,v::Command{v::Op::read,1ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::stale,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"geometry",9U,v::Command{v::Op::close,0ULL,0ULL,0U,false},Data::none,Action::none,Feature::none,v::Status::confirmation,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"geometry",10U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,0ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},true,Digests{},Digests{true,512U,1U,"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",std::array<SV,9U>{"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560"}}},
    Row{"geometry",11U,v::Command{v::Op::close,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,0ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"parent_pressure",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"parent_pressure",1U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::pressure,Feature::none,v::Status::pressure,State{v::Phase::open,true,true,true,0ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"parent_pressure",2U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,0ULL,3ULL,3002ULL,p::Cursor{3ULL,3000ULL,3002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},true,Digests{},Digests{true,512U,1U,"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",std::array<SV,9U>{"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560"}}},
    Row{"parent_pressure",3U,v::Command{v::Op::write,0ULL,0ULL,512U,true},Data::Z,Action::pressure,Feature::none,v::Status::pressure,State{v::Phase::open,true,true,true,0ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{true,512U,1U,"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",std::array<SV,9U>{"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560"}},Digests{}},
    Row{"parent_pressure",4U,v::Command{v::Op::write,0ULL,0ULL,512U,true},Data::Z,Action::none,Feature::none,v::Status::zero_noop,State{v::Phase::open,true,true,true,0ULL,5ULL,5002ULL,p::Cursor{5ULL,5000ULL,5002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{true,512U,1U,"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",std::array<SV,9U>{"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560"}},Digests{}},
    Row{"parent_pressure",5U,v::Command{v::Op::close,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,0ULL,5ULL,5002ULL,p::Cursor{5ULL,5000ULL,5002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"parent_physical",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"parent_physical",1U,v::Command{v::Op::write,0ULL,0ULL,512U,true},Data::A,Action::physical,Feature::none,v::Status::physical,State{v::Phase::open,true,true,true,0ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,1U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}},false,Digests{true,512U,1U,"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab",std::array<SV,9U>{"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab"}},Digests{}},
    Row{"parent_physical",2U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,0ULL,3ULL,3002ULL,p::Cursor{3ULL,3000ULL,3002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},true,Digests{},Digests{true,512U,1U,"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",std::array<SV,9U>{"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560"}}},
    Row{"parent_physical",3U,v::Command{v::Op::close,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,0ULL,3ULL,3002ULL,p::Cursor{3ULL,3000ULL,3002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"commit_after_prep",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"commit_after_prep",1U,v::Command{v::Op::write,0ULL,65024ULL,1024U,true},Data::AB,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,1ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{2ULL,2000ULL,2002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,0U,2U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Edit{1U,s::Change::put,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}},false,Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}},Digests{}},
    Row{"commit_after_prep",2U,v::Command{v::Op::write,1ULL,65024ULL,1024U,true},Data::ZC,Action::commit,Feature::none,v::Status::commit,State{v::Phase::open,true,true,true,1ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{3ULL,3000ULL,3002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,2U,2U,0U,1U,0U,0U,0U,0U,2U,1U},0U,v::Geometry{true,0U,1U,2U},2U,2U,2U,0U,std::array<std::size_t,8U>{0U,1U},std::array<s::ReadRange,8U>{s::ReadRange{0U,0U,65536U},s::ReadRange{1U,0U,65536U}},std::array<Edit,8U>{Edit{0U,s::Change::erase,0ULL,""},Edit{1U,s::Change::put,2ULL,"b74eeef011b545c556206e7399f30cfbfeda7f378efa9e9f9dc57d1076e96629"}},false,Digests{true,1024U,1U,"234034adde9dcc86b16e3373a9bb57bb20cf2d9ee4f594aebb0d474aba9933f6",std::array<SV,9U>{"234034adde9dcc86b16e3373a9bb57bb20cf2d9ee4f594aebb0d474aba9933f6"}},Digests{}},
    Row{"commit_after_prep",3U,v::Command{v::Op::read,1ULL,65024ULL,1024U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,1ULL,5ULL,5002ULL,p::Cursor{5ULL,5000ULL,5002ULL},p::Cursor{5ULL,5000ULL,5002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,2U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{0U,65024U,512U},s::ReadRange{1U,0U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}}},
    Row{"commit_after_prep",4U,v::Command{v::Op::close,1ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,1ULL,5ULL,5002ULL,p::Cursor{5ULL,5000ULL,5002ULL},p::Cursor{5ULL,5000ULL,5002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"prep_pressure",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"prep_pressure",1U,v::Command{v::Op::write,0ULL,65024ULL,1024U,true},Data::AB,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,1ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{2ULL,2000ULL,2002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,0U,2U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Edit{1U,s::Change::put,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}},false,Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}},Digests{}},
    Row{"prep_pressure",2U,v::Command{v::Op::write,1ULL,65024ULL,1024U,true},Data::ZC,Action::prep_pressure,Feature::none,v::Status::pressure,State{v::Phase::open,true,true,true,1ULL,3ULL,3002ULL,p::Cursor{3ULL,3000ULL,3002ULL},p::Cursor{2ULL,2000ULL,2002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,0U,1U,2U},2U,2U,0U,0U,std::array<std::size_t,8U>{0U,1U},std::array<s::ReadRange,8U>{s::ReadRange{0U,0U,65536U},s::ReadRange{1U,0U,65536U}},std::array<Edit,8U>{},false,Digests{true,1024U,1U,"234034adde9dcc86b16e3373a9bb57bb20cf2d9ee4f594aebb0d474aba9933f6",std::array<SV,9U>{"234034adde9dcc86b16e3373a9bb57bb20cf2d9ee4f594aebb0d474aba9933f6"}},Digests{}},
    Row{"prep_pressure",3U,v::Command{v::Op::read,1ULL,65024ULL,1024U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,1ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{4ULL,4000ULL,4002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,2U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{0U,65024U,512U},s::ReadRange{1U,0U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}}},
    Row{"prep_pressure",4U,v::Command{v::Op::close,1ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,1ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{4ULL,4000ULL,4002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"repeat_sample",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"repeat_sample",1U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::repeat_sequence,Feature::none,v::Status::held,State{v::Phase::held,false,false,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"repeat_sample",2U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::held,State{v::Phase::held,false,false,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"repeat_sample",3U,v::Command{v::Op::close,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::held,State{v::Phase::held,false,false,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"backward_tick",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"backward_tick",1U,v::Command{v::Op::write,0ULL,0ULL,512U,true},Data::A,Action::backward_tick,Feature::none,v::Status::held,State{v::Phase::held,false,false,true,0ULL,2ULL,2001ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,1U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}},false,Digests{true,512U,1U,"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab",std::array<SV,9U>{"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab"}},Digests{}},
    Row{"backward_tick",2U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::held,State{v::Phase::held,false,false,true,0ULL,2ULL,2001ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"backward_tick",3U,v::Command{v::Op::close,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::held,State{v::Phase::held,false,false,true,0ULL,2ULL,2001ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"stale_age",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"stale_age",1U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::stale_age,Feature::none,v::Status::sample_stale,State{v::Phase::open,true,true,true,0ULL,2ULL,2101ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"stale_age",2U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,0ULL,3ULL,3002ULL,p::Cursor{3ULL,3000ULL,3002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},true,Digests{},Digests{true,512U,1U,"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",std::array<SV,9U>{"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560"}}},
    Row{"stale_age",3U,v::Command{v::Op::close,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,0ULL,3ULL,3002ULL,p::Cursor{3ULL,3000ULL,3002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"late_stop_after_prep",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"late_stop_after_prep",1U,v::Command{v::Op::write,0ULL,65024ULL,1024U,true},Data::AB,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,1ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{2ULL,2000ULL,2002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,0U,2U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Edit{1U,s::Change::put,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}},false,Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}},Digests{}},
    Row{"late_stop_after_prep",2U,v::Command{v::Op::write,1ULL,65024ULL,1024U,true},Data::ZC,Action::late_stop,Feature::none,v::Status::cancelled,State{v::Phase::open,true,true,true,1ULL,4ULL,4001ULL,p::Cursor{3ULL,3000ULL,3002ULL},p::Cursor{3ULL,3000ULL,3002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,2U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},2U,2U,2U,0U,std::array<std::size_t,8U>{0U,1U},std::array<s::ReadRange,8U>{s::ReadRange{0U,0U,65536U},s::ReadRange{1U,0U,65536U}},std::array<Edit,8U>{Edit{0U,s::Change::erase,0ULL,""},Edit{1U,s::Change::put,2ULL,"b74eeef011b545c556206e7399f30cfbfeda7f378efa9e9f9dc57d1076e96629"}},false,Digests{true,1024U,1U,"234034adde9dcc86b16e3373a9bb57bb20cf2d9ee4f594aebb0d474aba9933f6",std::array<SV,9U>{"234034adde9dcc86b16e3373a9bb57bb20cf2d9ee4f594aebb0d474aba9933f6"}},Digests{}},
    Row{"late_stop_after_prep",3U,v::Command{v::Op::read,1ULL,65024ULL,1024U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,1ULL,5ULL,5002ULL,p::Cursor{5ULL,5000ULL,5002ULL},p::Cursor{5ULL,5000ULL,5002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,2U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{0U,65024U,512U},s::ReadRange{1U,0U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}}},
    Row{"late_stop_after_prep",4U,v::Command{v::Op::close,1ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,1ULL,5ULL,5002ULL,p::Cursor{5ULL,5000ULL,5002ULL},p::Cursor{5ULL,5000ULL,5002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"final_read_stop",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"final_read_stop",1U,v::Command{v::Op::write,0ULL,0ULL,512U,true},Data::A,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,1ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{2ULL,2000ULL,2002ULL},1U,65536U,std::array<Page,9U>{Page{0U,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,0U,1U},0U,0U,1U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}},false,Digests{true,512U,1U,"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab",std::array<SV,9U>{"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab"}},Digests{}},
    Row{"final_read_stop",2U,v::Command{v::Op::read,1ULL,0ULL,512U,true},Data::none,Action::none,Feature::parent_final_stop,v::Status::cancelled,State{v::Phase::open,true,true,true,1ULL,3ULL,3002ULL,p::Cursor{3ULL,3000ULL,3002ULL},p::Cursor{3ULL,3000ULL,3002ULL},1U,65536U,std::array<Page,9U>{Page{0U,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,0U,1U},0U,1U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{0U,0U,512U}},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"final_read_stop",3U,v::Command{v::Op::read,1ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,1ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{4ULL,4000ULL,4002ULL},1U,65536U,std::array<Page,9U>{Page{0U,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,0U,1U},0U,1U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{0U,0U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,512U,1U,"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab",std::array<SV,9U>{"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab"}}},
    Row{"final_read_stop",4U,v::Command{v::Op::close,1ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,1ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{4ULL,4000ULL,4002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"unknown_sample",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"unknown_sample",1U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::unknown_sample,Feature::none,v::Status::held,State{v::Phase::held,false,false,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"unknown_sample",2U,v::Command{v::Op::close,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::held,State{v::Phase::held,false,false,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"unknown_sample",3U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::held,State{v::Phase::held,false,false,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"unknown_tick",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"unknown_tick",1U,v::Command{v::Op::write,0ULL,0ULL,512U,true},Data::A,Action::unknown_tick,Feature::none,v::Status::held,State{v::Phase::held,false,false,true,0ULL,2ULL,2001ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,1U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}},false,Digests{true,512U,1U,"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab",std::array<SV,9U>{"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab"}},Digests{}},
    Row{"unknown_tick",2U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::held,State{v::Phase::held,false,false,true,0ULL,2ULL,2001ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"unknown_tick",3U,v::Command{v::Op::close,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::held,State{v::Phase::held,false,false,true,0ULL,2ULL,2001ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"unknown_retire",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"unknown_retire",1U,v::Command{v::Op::write,0ULL,0ULL,512U,true},Data::A,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,1ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{2ULL,2000ULL,2002ULL},1U,65536U,std::array<Page,9U>{Page{0U,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,0U,1U},0U,0U,1U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}},false,Digests{true,512U,1U,"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab",std::array<SV,9U>{"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab"}},Digests{}},
    Row{"unknown_retire",2U,v::Command{v::Op::close,1ULL,0ULL,0U,true},Data::none,Action::unknown_retire,Feature::none,v::Status::held,State{v::Phase::held,false,false,false,1ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{2ULL,2000ULL,2002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"unknown_retire",3U,v::Command{v::Op::read,1ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::held,State{v::Phase::held,false,false,false,1ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{2ULL,2000ULL,2002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"unknown_retire",4U,v::Command{v::Op::close,1ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::held,State{v::Phase::held,false,false,false,1ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{2ULL,2000ULL,2002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"open_pressure",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::pressure,Feature::none,v::Status::pressure,State{v::Phase::ready_empty,true,true,false,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{0ULL,0ULL,0ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"open_pressure",1U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::state,State{v::Phase::ready_empty,true,true,false,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{0ULL,0ULL,0ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{true,512U,1U,"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17",std::array<SV,9U>{"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17"}}},
    Row{"open_pressure",2U,v::Command{v::Op::close,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{0ULL,0ULL,0ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"parent_erase_pressure",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"parent_erase_pressure",1U,v::Command{v::Op::write,0ULL,0ULL,512U,true},Data::A,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,1ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{2ULL,2000ULL,2002ULL},1U,65536U,std::array<Page,9U>{Page{0U,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,0U,1U},0U,0U,1U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}},false,Digests{true,512U,1U,"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab",std::array<SV,9U>{"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab"}},Digests{}},
    Row{"parent_erase_pressure",2U,v::Command{v::Op::write,1ULL,0ULL,65536U,true},Data::Z,Action::pressure,Feature::none,v::Status::pressure,State{v::Phase::open,true,true,true,1ULL,3ULL,3002ULL,p::Cursor{3ULL,3000ULL,3002ULL},p::Cursor{2ULL,2000ULL,2002ULL},1U,65536U,std::array<Page,9U>{Page{0U,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,1U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::erase,0ULL,""}},false,Digests{true,65536U,1U,"de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31",std::array<SV,9U>{"de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"}},Digests{}},
    Row{"parent_erase_pressure",3U,v::Command{v::Op::read,1ULL,0ULL,512U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,1ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{4ULL,4000ULL,4002ULL},1U,65536U,std::array<Page,9U>{Page{0U,1ULL,"39f3b1454728b35b2663403e454488d42804f9dadec9c34a92e38a69aa379d2d"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,0U,1U},0U,1U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{0U,0U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,512U,1U,"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab",std::array<SV,9U>{"06bfb795792399bc1d51735b9fcc4c903d27975bfbad6a0aa7f879d1402d6fab"}}},
    Row{"parent_erase_pressure",4U,v::Command{v::Op::write,1ULL,0ULL,65536U,true},Data::Z,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,2ULL,5ULL,5002ULL,p::Cursor{5ULL,5000ULL,5002ULL},p::Cursor{4ULL,4000ULL,4002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,1U,0U,0U,1U,0U},0U,v::Geometry{true,0U,0U,1U},0U,0U,1U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::erase,0ULL,""}},false,Digests{true,65536U,1U,"de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31",std::array<SV,9U>{"de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"}},Digests{}},
    Row{"parent_erase_pressure",5U,v::Command{v::Op::close,2ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,2ULL,5ULL,5002ULL,p::Cursor{5ULL,5000ULL,5002ULL},p::Cursor{4ULL,4000ULL,4002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"alias_busy",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"alias_busy",1U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::none,Feature::alias,v::Status::alias,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"alias_busy",2U,v::Command{v::Op::read,0ULL,0ULL,512U,true},Data::none,Action::none,Feature::nested_busy,v::Status::restored,State{v::Phase::open,true,true,true,0ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,1U,1U,0U,0U,0U,0U,0U,0U,1U,0U},1U,v::Geometry{true,0U,0U,1U},0U,0U,0U,1U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},true,Digests{},Digests{true,512U,1U,"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",std::array<SV,9U>{"076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560"}}},
    Row{"alias_busy",3U,v::Command{v::Op::close,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,0ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"probe_second_put_alloc",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"probe_second_put_alloc",1U,v::Command{v::Op::write,0ULL,65024ULL,1024U,true},Data::AB,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,1ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{2ULL,2000ULL,2002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,0U,2U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Edit{1U,s::Change::put,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}},false,Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}},Digests{}},
    Row{"probe_second_put_alloc",2U,v::Command{v::Op::write,1ULL,0ULL,131072U,true},Data::M,Action::none,Feature::alloc4,v::Status::child_allocation,State{v::Phase::open,true,true,true,1ULL,3ULL,3002ULL,p::Cursor{3ULL,3000ULL,3002ULL},p::Cursor{3ULL,3000ULL,3002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,0U,2U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,2ULL,"b1e078082cbb06b3660a080133c3cee44c410b8b3f5f9124048beadf3e315224"},Edit{1U,s::Change::put,2ULL,"b8cc71e1ee0e53082dbbf89f57fde81672663da23f466ecf04b2df2bc9a6e24b"}},false,Digests{true,131072U,2U,"c8a3d2cdbff97b3b09047fddb72139e01eedeb4175de0cd7dbedfd03872a5ce2",std::array<SV,9U>{"b1e078082cbb06b3660a080133c3cee44c410b8b3f5f9124048beadf3e315224","b8cc71e1ee0e53082dbbf89f57fde81672663da23f466ecf04b2df2bc9a6e24b"}},Digests{}},
    Row{"probe_second_put_alloc",3U,v::Command{v::Op::read,1ULL,65024ULL,1024U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,1ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{4ULL,4000ULL,4002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,2U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{0U,65024U,512U},s::ReadRange{1U,0U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}}},
    Row{"probe_second_put_alloc",4U,v::Command{v::Op::close,1ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,1ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{4ULL,4000ULL,4002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"probe_final_commit_cancel",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"probe_final_commit_cancel",1U,v::Command{v::Op::write,0ULL,65024ULL,1024U,true},Data::AB,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,1ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{2ULL,2000ULL,2002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,0U,2U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Edit{1U,s::Change::put,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}},false,Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}},Digests{}},
    Row{"probe_final_commit_cancel",2U,v::Command{v::Op::write,1ULL,0ULL,131072U,true},Data::M,Action::none,Feature::commit_stop,v::Status::cancelled,State{v::Phase::open,true,true,true,1ULL,3ULL,3002ULL,p::Cursor{3ULL,3000ULL,3002ULL},p::Cursor{3ULL,3000ULL,3002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,0U,2U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,2ULL,"b1e078082cbb06b3660a080133c3cee44c410b8b3f5f9124048beadf3e315224"},Edit{1U,s::Change::put,2ULL,"b8cc71e1ee0e53082dbbf89f57fde81672663da23f466ecf04b2df2bc9a6e24b"}},false,Digests{true,131072U,2U,"c8a3d2cdbff97b3b09047fddb72139e01eedeb4175de0cd7dbedfd03872a5ce2",std::array<SV,9U>{"b1e078082cbb06b3660a080133c3cee44c410b8b3f5f9124048beadf3e315224","b8cc71e1ee0e53082dbbf89f57fde81672663da23f466ecf04b2df2bc9a6e24b"}},Digests{}},
    Row{"probe_final_commit_cancel",3U,v::Command{v::Op::read,1ULL,65024ULL,1024U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,1ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{4ULL,4000ULL,4002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,2U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{0U,65024U,512U},s::ReadRange{1U,0U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}}},
    Row{"probe_final_commit_cancel",4U,v::Command{v::Op::close,1ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,1ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{4ULL,4000ULL,4002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"probe_second_decode",0U,v::Command{v::Op::open,0ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::opened,State{v::Phase::open,true,true,true,0ULL,1ULL,1002ULL,p::Cursor{1ULL,1000ULL,1002ULL},p::Cursor{1ULL,1000ULL,1002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{1U,1U,1U,1U,0U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
    Row{"probe_second_decode",1U,v::Command{v::Op::write,0ULL,65024ULL,1024U,true},Data::AB,Action::none,Feature::none,v::Status::committed,State{v::Phase::open,true,true,true,1ULL,2ULL,2002ULL,p::Cursor{2ULL,2000ULL,2002ULL},p::Cursor{2ULL,2000ULL,2002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,0U,1U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,0U,2U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{Edit{0U,s::Change::put,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Edit{1U,s::Change::put,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}},false,Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}},Digests{}},
    Row{"probe_second_decode",2U,v::Command{v::Op::read,1ULL,65024ULL,1024U,true},Data::none,Action::none,Feature::decode2,v::Status::child_codec_failed,State{v::Phase::open,true,true,true,1ULL,3ULL,3002ULL,p::Cursor{3ULL,3000ULL,3002ULL},p::Cursor{3ULL,3000ULL,3002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,2U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{0U,65024U,512U},s::ReadRange{1U,0U,512U}},std::array<Edit,8U>{},false,Digests{},Digests{true,1024U,1U,"801ef25dcaf548e555fe8508315384dcbf7eebd5369b0ec125dc3adc5cfdd6b6",std::array<SV,9U>{"801ef25dcaf548e555fe8508315384dcbf7eebd5369b0ec125dc3adc5cfdd6b6"}}},
    Row{"probe_second_decode",3U,v::Command{v::Op::read,1ULL,65024ULL,1024U,true},Data::none,Action::none,Feature::none,v::Status::restored,State{v::Phase::open,true,true,true,1ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{4ULL,4000ULL,4002ULL},2U,131072U,std::array<Page,9U>{Page{0U,1ULL,"4918759ffe6e6cd8a067330a138e1116dd07400bf7321aad0c272475dec59206"},Page{1U,1ULL,"bc09ebf978405ae31d2730db33143ad4ba75dd14fe43cf98ca32dbeeb63a0312"}}},v::Calls{0U,1U,1U,0U,1U,0U,0U,0U,0U,1U,1U},0U,v::Geometry{true,0U,1U,2U},0U,2U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{s::ReadRange{0U,65024U,512U},s::ReadRange{1U,0U,512U}},std::array<Edit,8U>{},true,Digests{},Digests{true,1024U,1U,"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33",std::array<SV,9U>{"82bd9f50c42ff57887f2b8ef2a66f55a5db17208662a89865802734e97db9a33"}}},
    Row{"probe_second_decode",4U,v::Command{v::Op::close,1ULL,0ULL,0U,true},Data::none,Action::none,Feature::none,v::Status::closed,State{v::Phase::retired,true,true,false,1ULL,4ULL,4002ULL,p::Cursor{4ULL,4000ULL,4002ULL},p::Cursor{4ULL,4000ULL,4002ULL},0U,0U,std::array<Page,9U>{}},v::Calls{0U,0U,0U,0U,0U,0U,0U,1U,1U,0U,0U},0U,v::Geometry{},0U,0U,0U,0U,std::array<std::size_t,8U>{},std::array<s::ReadRange,8U>{},std::array<Edit,8U>{},false,Digests{},Digests{}},
}};
constexpr std::array<Threshold,18U> thresholds{{
    Threshold{49377464U,1125216439ULL,2147483648ULL,p::Status::physical},
    Threshold{49377464U,1125216440ULL,2147483648ULL,p::Status::admitted},
    Threshold{49377464U,1125216441ULL,2147483648ULL,p::Status::admitted},
    Threshold{49377464U,2147483648ULL,1125216439ULL,p::Status::commit},
    Threshold{49377464U,2147483648ULL,1125216440ULL,p::Status::admitted},
    Threshold{49377464U,2147483648ULL,1125216441ULL,p::Status::admitted},
    Threshold{131584U,1075970559ULL,2147483648ULL,p::Status::physical},
    Threshold{131584U,1075970560ULL,2147483648ULL,p::Status::admitted},
    Threshold{131584U,1075970561ULL,2147483648ULL,p::Status::admitted},
    Threshold{131584U,2147483648ULL,1075970559ULL,p::Status::commit},
    Threshold{131584U,2147483648ULL,1075970560ULL,p::Status::admitted},
    Threshold{131584U,2147483648ULL,1075970561ULL,p::Status::admitted},
    Threshold{17448960U,1093287935ULL,2147483648ULL,p::Status::physical},
    Threshold{17448960U,1093287936ULL,2147483648ULL,p::Status::admitted},
    Threshold{17448960U,1093287937ULL,2147483648ULL,p::Status::admitted},
    Threshold{17448960U,2147483648ULL,1093287935ULL,p::Status::commit},
    Threshold{17448960U,2147483648ULL,1093287936ULL,p::Status::admitted},
    Threshold{17448960U,2147483648ULL,1093287937ULL,p::Status::admitted},
}};

SV active="setup";std::size_t ordinal=0U;
[[noreturn]] void fail(SV label) {
    std::cerr<<"sparse "<<active<<" row "<<ordinal<<" "<<label<<'\n';std::abort();
}
void need(bool x,SV label){if(!x)fail(label);}
std::string hex(c::Digest value) {
    constexpr SV alphabet="0123456789abcdef";
    std::string out;out.reserve(64U);
    for(const auto b:value){
        const auto x=std::to_integer<unsigned>(b);
        out.push_back(alphabet[x>>4U]);out.push_back(alphabet[x&15U]);
    }
    return out;
}
void verify_digest(View bytes,SV expected) {
    const auto value=d::sha256(bytes);
    need(value.has_value()&&hex(*value)==expected,"exact frozen SHA256");
}
void verify_digests(View bytes,const Digests& e) {
    need(e.present&&e.bytes==bytes.size(),"declared digest geometry");
    std::size_t off=0U;
    for(std::size_t i=0U;i<e.count;++i){
        const auto count=(std::min)(v::page,bytes.size()-off);
        need(count!=0U,"digest chunk nonempty");verify_digest(bytes.subspan(off,count),e.chunks[i]);off+=count;
    }
    need(off==bytes.size()&&e.count==(bytes.size()+v::page-1U)/v::page,"all digest chunks");
    if(bytes.size()<=d::maximum)verify_digest(bytes,e.whole);
    for(std::size_t i=e.count;i<e.chunks.size();++i)need(e.chunks[i].empty(),"inactive digest tail");
}
std::vector<Byte> payload(Data kind,std::size_t size) {
    std::vector<Byte> out(size);
    for(std::size_t i=0U;i<size;++i){
        std::size_t x=0U;
        switch(kind){
        case Data::Z:break;
        case Data::A:x=i*17U+3U;break;
        case Data::C:x=i*43U+11U;break;
        case Data::AB:x=i<512U?i*17U+3U:(i-512U)*29U+7U;break;
        case Data::ZC:x=i<512U?0U:(i-512U)*43U+11U;break;
        case Data::M:x=(i/v::page)*17U+((i%v::page)/v::sector)*29U+(i%16U)*3U+1U;break;
        case Data::none:fail("missing payload");
        }
        out[i]=static_cast<Byte>(x&255U);
    }
    return out;
}
struct Fake;
using Volume=v::VolatileSparseVolumeR0<Fake>;
struct Nested {
    v::Command command{v::Op::read,0U,0U,512U,true};
    v::Reply reply{};
    std::atomic_bool stop{false};
    std::array<Byte,512U> output{};
};
struct Fake {
    Volume* volume{};Nested* nested{};std::atomic_bool* current_stop{};
    Action action{};Feature feature{};
    std::uint64_t sequence{},last_measured{};
    std::size_t step_sample{},starts{},samples{},ticks{},retires{},nested_calls{};
    bool active_owner{},terminal{};
    void configure(Action a,Feature f,std::atomic_bool& stop) noexcept {
        action=a;feature=f;step_sample=0U;current_stop=&stop;
    }
    n::Lifecycle start(std::uint64_t maximum,const std::atomic_bool& stop) noexcept {
        need(maximum==v::bracket&&!active_owner&&!terminal&&!stop.load(std::memory_order_seq_cst),"exact fake start");
        ++starts;active_owner=true;return {n::Status::ready,n::Uncertain::none};
    }
    [[nodiscard]] n::Observation sample(const std::atomic_bool& stop) noexcept;
    [[nodiscard]] n::Tick read_tick(const std::atomic_bool& stop) noexcept {
        need(active_owner&&!terminal&&!stop.load(std::memory_order_seq_cst)&&current_stop==&stop,"exact fake tick");
        ++ticks;
        if(action==Action::unknown_tick)return {n::Status::ownership_unknown,n::Uncertain::both,0U};
        if(action==Action::backward_tick)return {n::Status::tick,n::Uncertain::none,last_measured};
        if(action==Action::stale_age)return {n::Status::tick,n::Uncertain::none,last_measured+101U};
        return {n::Status::tick,n::Uncertain::none,last_measured+2U};
    }
    [[nodiscard]] n::Lifecycle retire() noexcept {
        need(active_owner&&!terminal,"exact fake retirement");
        ++retires;
        if(action==Action::unknown_retire){terminal=true;return {n::Status::ownership_unknown,n::Uncertain::both};}
        active_owner=false;terminal=true;return {n::Status::retired,n::Uncertain::none};
    }
};
n::Observation Fake::sample(const std::atomic_bool& stop) noexcept {
    need(active_owner&&!terminal&&!stop.load(std::memory_order_seq_cst)&&current_stop==&stop,"exact fake sample");
    ++samples;++step_sample;
    if(action==Action::unknown_sample)return {n::Status::ownership_unknown,n::Uncertain::both,{},0U};
    if(action!=Action::repeat_sequence)++sequence;
    last_measured=sequence*1000U;
    p::Sample sample{p::Level::clear,sequence,last_measured,2147483648ULL,2147483648ULL};
    if((action==Action::pressure||action==Action::prep_pressure)&&step_sample==1U)sample.level=p::Level::pressure;
    if(action==Action::physical&&step_sample==1U)sample.physical_available=0U;
    if(action==Action::commit&&step_sample==2U)sample.commit_available=0U;
    if(feature==Feature::nested_busy&&step_sample==1U){
        need(volume&&nested&&nested_calls==0U,"nested owner census");
        nested->output.fill(canary);nested->reply.status=v::Status::geometry;
        const auto before=nested->reply;
        const auto result=volume->dispatch(nested->command,{},Mutable(nested->output),nested->reply,nested->stop);
        need(result==v::Status::busy&&nested->reply==before&&
             std::all_of(nested->output.begin(),nested->output.end(),[](Byte b){return b==canary;}),"nested busy no output");
        verify_digest(View(nested->output),"58ff90ea7ba4fd42fda3c6badedaaa1bcfaac01ebf0d3e5cb587c026fd1a3a17");
        ++nested_calls;
    }
    if(action==Action::late_stop&&step_sample==2U)current_stop->store(true,std::memory_order_seq_cst);
    return {n::Status::observed,n::Uncertain::none,sample,last_measured+1U};
}
struct Owner {
    Fake sampler{};
    Volume volume{sampler};
    Nested nested{};
    std::array<std::atomic_bool,32U> stops{};
    v::Reply reply{};
    Owner() noexcept {sampler.volume=&volume;sampler.nested=&nested;}
};
static_assert(v::named_shell_fit<Fake>);
void check_snapshot(const v::Snapshot& actual,const State& expected) {
    need(actual.phase==expected.phase&&actual.owner_known==expected.owner_known&&actual.cursor_known==expected.cursor_known&&
         actual.store_open==expected.store_open&&actual.generation==expected.generation&&
         actual.raw_sequence==expected.raw_sequence&&actual.raw_time==expected.raw_time&&
         actual.parent==expected.parent&&actual.child==expected.child&&actual.occupied==expected.occupied&&
         actual.logical==expected.logical,"exact typed owner/cursor/aggregate");
    std::size_t count=0U,named=s::fixed_named;
    for(std::size_t i=0U;i<v::slots;++i){
        const auto row=actual.pages[i];
        if(row.status==s::Status::empty){need(row==s::SlotInfo{s::Status::empty},"canonical empty slot");continue;}
        need(count<expected.occupied&&count<expected.pages.size(),"occupied range");
        const auto e=expected.pages[count++];
        need(v::detail::slot_valid(row,i,actual.generation)&&e.index==i&&e.revision==row.revision&&
             hex(row.meta.digest)==e.digest,"exact occupied page digest/revision");
        named+=row.wire_bytes;
    }
    need(count==expected.occupied&&actual.logical==count*v::page,"exact page count");
    need((actual.store_open||actual.named!=0U)?actual.named==named:count==0U,"typed named wire sum");
    for(std::size_t i=count;i<expected.pages.size();++i)
        need(expected.pages[i].digest.empty()&&expected.pages[i].revision==0U,"inactive page expectation");
}
void check_ledger(const v::Reply& out,const Row& row) {
    need(out.status==row.status&&out.calls==row.calls&&out.geometry==row.geometry&&
         out.prep_count==row.prep_count&&out.range_count==row.range_count&&out.edit_count==row.edit_count&&
         out.parent_only==row.parent_only&&out.published==row.published,"exact per-command typed ledger");
    for(std::size_t i=0U;i<v::max_pages;++i){
        need(out.prep[i]==row.prep[i]&&out.ranges[i]==row.ranges[i],"exact prep/range and inactive tail");
        const auto e=row.edits[i];const auto a=out.edits[i];
        if(i>=row.edit_count){need(a==v::EditFact{}&&e.digest.empty(),"inactive edit tail");continue;}
        need(a.index==e.index&&a.change==e.change&&a.revision==e.revision,"exact ordered edit and revision");
        if(e.change==s::Change::erase)need(a.digest==c::Digest{}&&e.digest.empty(),"canonical erase");
        else need(hex(a.digest)==e.digest,"exact staged edit SHA");
    }
}
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
constexpr bool probe_lane=true;
#else
constexpr bool probe_lane=false;
#endif
bool probe_case(SV name){return name.starts_with("probe_");}
struct Totals {
    std::size_t rows{},owners{},published{},nested{};
    v::Calls calls{};
    void add(const v::Calls& x) noexcept {
        calls.start+=x.start;calls.sample+=x.sample;calls.tick+=x.tick;calls.create+=x.create;
        calls.batch+=x.batch;calls.apply+=x.apply;calls.erase+=x.erase;calls.close+=x.close;
        calls.retire+=x.retire;calls.parent_consumed+=x.parent_consumed;calls.child_consumed+=x.child_consumed;
    }
};
void run_rows(){
    alignas(Owner) static std::byte arena[sizeof(Owner)*20U]{};
    Owner* owner=nullptr;v::Snapshot previous{};
    std::vector<Byte> model(static_cast<std::size_t>(v::capacity));
    Totals totals{};
    for(const auto& row:rows){
        if(!probe_lane&&probe_case(row.name))continue;
        active=row.name;ordinal=row.ordinal;
        if(row.ordinal==0U){
            if(owner!=nullptr){
                const auto phase=owner->volume.cached_snapshot().phase;
                need(phase==v::Phase::retired||phase==v::Phase::held,"known-retired or sticky prior case");
                if(phase==v::Phase::retired)owner->~Owner();
            }
            need(totals.owners<20U,"bounded test owners");
            owner=::new(static_cast<void*>(arena+totals.owners*sizeof(Owner))) Owner{};
            ++totals.owners;std::fill(model.begin(),model.end(),Byte{});
            previous=owner->volume.cached_snapshot();
            need(previous.phase==v::Phase::cold&&previous.generation==0U&&previous.raw_sequence==0U&&
                 previous.parent==p::Cursor{}&&previous.child==p::Cursor{}&&previous.occupied==0U,"cold owner");
        }
        need(owner!=nullptr&&row.ordinal<owner->stops.size(),"bounded stable stop");
        const auto before=owner->volume.cached_snapshot();
        need(before==previous,"before full typed cached state");
        auto& stop=owner->stops[row.ordinal];
        need(!stop.load(std::memory_order_seq_cst),"fresh distinct stop");
        const auto old_start=owner->sampler.starts,old_sample=owner->sampler.samples,old_tick=owner->sampler.ticks,
            old_retire=owner->sampler.retires,old_nested=owner->sampler.nested_calls;
        if(before.phase!=v::Phase::held&&before.phase!=v::Phase::retired)
            owner->sampler.configure(row.action,row.feature,stop);
        std::vector<Byte> in;
        if(row.data!=Data::none){
            in=payload(row.data,row.command.size);verify_digests(View(in),row.input);
        }else need(!row.input.present,"no input row");
        std::vector<Byte> out(row.command.op==v::Op::read&&row.feature!=Feature::alias?row.command.size:0U,canary);
        if(row.feature==Feature::parent_final_stop)
            need(owner->volume.arm_final_read_stop_for_test(stop),"armed exact parent final read");
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
        if(row.feature==Feature::alloc4)s::fixture::arm(4U,nullptr,false);
        if(row.feature==Feature::commit_stop)s::fixture::arm(0U,&stop,false);
        if(row.feature==Feature::decode2)s::batch_fixture::arm_decode_failure(2U);
#endif
        const auto previous_reply=owner->reply;
        Mutable target(out);
        if(row.feature==Feature::alias)
            target=std::as_writable_bytes(std::span<Volume>{&owner->volume,1U}).first(512U);
        const auto result=owner->volume.dispatch(row.command,View(in),target,owner->reply,stop);
        need(result==row.status,"frozen status");
        const auto after=owner->volume.cached_snapshot();
        check_snapshot(after,row.state);
        if(row.feature==Feature::alias){
            need(before==after&&owner->reply==previous_reply&&!row.output.present&&row.calls==v::Calls{},"alias typed no mutation");
        }else{
            need(owner->reply.snapshot==after,"full reply snapshot");
            check_ledger(owner->reply,row);totals.add(owner->reply.calls);
            need(owner->reply.written==(row.published?row.command.size:0U),"published extent only");
        }
        need(owner->sampler.starts-old_start==row.calls.start&&owner->sampler.samples-old_sample==row.calls.sample&&
             owner->sampler.ticks-old_tick==row.calls.tick&&owner->sampler.retires-old_retire==row.calls.retire&&
             owner->sampler.nested_calls-old_nested==row.nested,"actual fake call deltas");
        totals.nested+=owner->sampler.nested_calls-old_nested;
        if(row.command.op==v::Op::write&&(result==v::Status::committed||result==v::Status::zero_noop)){
            const auto off=static_cast<std::size_t>(row.command.offset);
            std::copy(in.begin(),in.end(),Mutable(model).subspan(off,in.size()).begin());
        }
        if(row.command.op==v::Op::close&&before.store_open&&!after.store_open)
            std::fill(model.begin(),model.end(),Byte{});
        if(row.output.present){
            verify_digests(View(out),row.output);
            if(row.published){
                const auto expected=View(model).subspan(static_cast<std::size_t>(row.command.offset),row.command.size);
                need(std::equal(out.begin(),out.end(),expected.begin(),expected.end()),"complete restored logical bytes");
                totals.published+=out.size();
            }else need(std::all_of(out.begin(),out.end(),[](Byte b){return b==canary;}),"complete refusal sentinel");
        }else need(out.empty(),"no caller output witness");
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
        if(row.feature==Feature::alloc4){
            const auto x=s::fixture::observe();need(x.allocations==4U&&!x.stop_injected,"exact second put allocation fault");s::fixture::clear();
        }
        if(row.feature==Feature::commit_stop){
            const auto x=s::fixture::observe();need(x.allocations==6U&&x.stop_injected&&stop.load(std::memory_order_seq_cst),"exact final Store stop");
            s::fixture::clear();
        }
        if(row.feature==Feature::decode2){
            const auto x=s::batch_fixture::observe();need(x.attempts==2U&&x.completed==1U,"exact second batch decode refusal");
            s::batch_fixture::clear_decode();
        }
#endif
        if(row.feature==Feature::parent_final_stop||row.action==Action::late_stop)
            need(stop.load(std::memory_order_seq_cst),"monotonic stop retained");
        previous=after;++totals.rows;
    }
    need(owner!=nullptr,"owner present");
    const auto final=owner->volume.cached_snapshot().phase;
    need(final==v::Phase::retired||final==v::Phase::held,"final exact phase");
    if(final==v::Phase::retired)owner->~Owner();
    const v::Calls full{20U,90U,87U,19U,25U,19U,4U,15U,16U,84U,63U};
    const v::Calls normal{17U,78U,75U,16U,21U,14U,4U,12U,13U,72U,51U};
    need(totals.rows==(probe_lane?122U:107U)&&totals.owners==(probe_lane?20U:17U)&&
         totals.published==(probe_lane?1067008U:1063936U)&&totals.nested==1U&&
         totals.calls==(probe_lane?full:normal),"exact full frozen aggregate");
}
void run_thresholds(){
    active="thresholds";ordinal=0U;
    for(const auto& x:thresholds){
        const p::Sample sample{p::Level::clear,1U,1000U,x.physical,x.commit};
        const auto decision=p::evaluate(v::policy,{},sample,1002U,x.charge);
        need(decision.status==x.status&&decision.consumed&&decision.cursor==p::Cursor{1U,1000U,1002U},
             "exact parent threshold");
        ++ordinal;
    }
    need(ordinal==18U,"all thresholds");
}
void run_sequence(){
    active="scalar-max-sequence";ordinal=0U;
    const auto limit=v::serial_max;
    need(!v::detail::sequence_available(limit)&&!v::detail::sequence_next(limit,0U)&&
         !v::detail::sequence_next(limit,limit),"exhausted before sample");
    ++ordinal;
    const p::Cursor prior{limit-1U,1000U,1002U};
    const p::Sample sample{p::Level::clear,limit,2000U,2147483648ULL,2147483648ULL};
    need(v::detail::sequence_available(limit-1U)&&v::detail::sequence_next(limit-1U,limit)&&
         !v::detail::sequence_next(limit-1U,0U),"one final exact raw sequence");
    const auto admitted=p::evaluate(v::policy,prior,sample,2002U,131584U);
    need(admitted.status==p::Status::admitted&&admitted.consumed&&admitted.cursor==p::Cursor{limit,2000U,2002U}&&
         !v::detail::sequence_available(admitted.cursor.sequence)&&!v::detail::sequence_next(limit,0U),
         "final max admitted, then no successor raw sample");
    ++ordinal;need(ordinal==2U,"two scalar max controls");
}
// Additive separate fake graphs exercise both consumers of the shared gate.
// Preserve every original frozen row and aggregate; no mount/native sampler.
enum class PrecontactAction : std::uint8_t {
    normal,sample_stop,tick_stop,sample_forged,tick_payload,sample_started,tick_started
};
struct PrecontactSampler {
    PrecontactAction action{};
    std::atomic_bool* token{};
    std::uint64_t sequence{};
    std::size_t starts{},samples{},ticks{},retires{};
    bool active{},failed{},terminal{};
    n::Lifecycle start(std::uint64_t bracket,const std::atomic_bool& stop) noexcept {
        need(bracket==v::bracket&&!active&&!terminal&&token==&stop&&!stop.load(std::memory_order_seq_cst),"new graph start");
        ++starts;active=true;return {n::Status::ready};
    }
    n::Observation sample(const std::atomic_bool& stop) noexcept {
        need(active&&!failed&&!terminal&&token==&stop&&!stop.load(std::memory_order_seq_cst),"new graph sample");
        ++samples;
        if(action==PrecontactAction::sample_forged)return {n::Status::cancelled_before_contact};
        if(action==PrecontactAction::sample_stop||action==PrecontactAction::sample_started){
            token->store(true,std::memory_order_seq_cst);
            if(action==PrecontactAction::sample_started){failed=true;return {n::Status::cancelled};}
            return {n::Status::cancelled_before_contact};
        }
        ++sequence;
        return {n::Status::observed,n::Uncertain::none,
                p::Sample{p::Level::clear,sequence,1000U*sequence,2147483648ULL,2147483648ULL},1000U*sequence+1U};
    }
    n::Tick read_tick(const std::atomic_bool& stop) noexcept {
        need(active&&!failed&&!terminal&&token==&stop&&!stop.load(std::memory_order_seq_cst),"new graph tick");
        ++ticks;
        if(action==PrecontactAction::tick_stop||action==PrecontactAction::tick_payload||
           action==PrecontactAction::tick_started){
            token->store(true,std::memory_order_seq_cst);
            if(action==PrecontactAction::tick_started){failed=true;return {n::Status::cancelled};}
            if(action==PrecontactAction::tick_payload)return {n::Status::cancelled_before_contact,n::Uncertain::none,1U};
            return {n::Status::cancelled_before_contact};
        }
        return {n::Status::tick,n::Uncertain::none,1000U*sequence+2U};
    }
    n::Lifecycle retire() noexcept {
        need(active&&!terminal,"new graph known retire only");
        ++retires;active=false;terminal=true;return {n::Status::retired};
    }
};
template<class VolumeT,class ReplyT> struct PrecontactGraph {
    PrecontactSampler sampler{};
    VolumeT volume{sampler};
    ReplyT reply{};
    std::array<std::atomic_bool,8U> stops{};
    std::array<bool,8U> requested{};
    std::size_t next{};
};
template<class VolumeT,class CommandT,class ReplyT,class PhaseT,class StatusT,class OpT>
void run_precontact_variant() {
    using A=PrecontactAction;
    using Graph=PrecontactGraph<VolumeT,ReplyT>;
    // Retain every held fake graph without destructor or retry until process
    // termination, matching the original frozen owner's custody convention.
    constexpr std::size_t owners=7U;
    alignas(Graph) static std::byte arena[sizeof(Graph)*owners]{};
    std::size_t constructed=0U;
    auto new_graph=[&]() -> Graph& {
        need(constructed<owners,"new graph cap");
        return *::new(static_cast<void*>(arena+sizeof(Graph)*constructed++)) Graph{};
    };
    auto step=[](Graph& g,A action,CommandT cmd,View in,Mutable out) {
        need(g.next<g.stops.size(),"new distinct stop cap");
        auto& stop=g.stops[g.next++];
        need(!stop.load(std::memory_order_seq_cst),"new distinct stop");
        g.sampler.action=action;g.sampler.token=&stop;
        const auto result=g.volume.dispatch(cmd,in,out,g.reply,stop);
        g.requested[g.next-1U]=action!=A::normal&&action!=A::sample_forged;
        for(std::size_t i=0U;i<g.next;++i)
            need(g.stops[i].load(std::memory_order_seq_cst)==g.requested[i],"new current and every earlier stop retained");
        return result;
    };
    auto untouched_output=[](const auto& out) {
        return std::all_of(out.begin(),out.end(),[](Byte b){return b==canary;});
    };
    auto no_admission=[](const ReplyT& r,bool tick) {
        const auto& c=r.calls;
        need(c.start==0U&&c.sample==1U&&c.tick==static_cast<std::size_t>(tick)&&
             c.create==0U&&c.batch==0U&&c.apply==0U&&c.erase==0U&&c.close==0U&&c.retire==0U&&
             c.parent_consumed==0U&&c.child_consumed==0U&&!r.published&&r.written==0U,"no child or public output before contact refusal");
        if constexpr(requires {c.direct;})need(c.direct==0U,"no direct read on refusal");
    };
    auto close_known=[&](Graph& g,std::uint64_t generation,bool had_store) {
        need(step(g,A::normal,CommandT{OpT::close,generation,0U,0U,true},{},{})==StatusT::closed&&
             g.reply.snapshot.phase==PhaseT::retired&&!g.reply.snapshot.store_open&&
             g.reply.calls.close==static_cast<std::size_t>(had_store)&&g.reply.calls.retire==1U&&
             g.sampler.retires==1U&&g.sampler.terminal&&!g.sampler.active,"known closure after distinct new request");
        g.~Graph();
    };
    auto open_known=[&](Graph& g) {
        need(step(g,A::normal,CommandT{OpT::open,0U,0U,0U,true},{},{})==StatusT::opened&&
             g.reply.snapshot.phase==PhaseT::open&&g.reply.snapshot.raw_sequence==1U&&
             g.reply.snapshot.generation==0U&&g.reply.snapshot.parent.sequence==1U&&g.reply.snapshot.child.sequence==1U,
             "new open exact identities");
    };
    auto& positive=new_graph();open_known(positive);
    std::array<Byte,v::sector> input{},out{};
    for(std::size_t i=0U;i<input.size();++i)input[i]=static_cast<Byte>((17U*i+3U)&255U);
    need(step(positive,A::normal,CommandT{OpT::write,0U,0U,input.size(),true},View(input),{})==StatusT::committed&&
         positive.reply.snapshot.generation==1U&&positive.reply.snapshot.raw_sequence==2U&&
         positive.reply.snapshot.parent.sequence==2U&&positive.reply.snapshot.child.sequence==2U,"new retained bytes");
    const auto anchor=positive.reply.snapshot;
    for(const auto action:std::array{A::sample_stop,A::tick_stop}){
        out.fill(canary);
        need(step(positive,action,CommandT{OpT::read,1U,0U,out.size(),true},{},Mutable(out))==StatusT::cancelled&&
             untouched_output(out),"cancelled read never publishes");
        no_admission(positive.reply,action==A::tick_stop);
        auto expected=anchor;
        if(action==A::tick_stop){expected.raw_sequence=3U;expected.raw_time=3001U;}
        need(positive.reply.snapshot==expected&&positive.sampler.sequence==expected.raw_sequence&&
             !positive.sampler.failed&&positive.sampler.active,"only completed raw sample is retained");
    }
    out.fill(canary);
    need(step(positive,A::normal,CommandT{OpT::read,1U,0U,out.size(),true},{},Mutable(out))==StatusT::restored&&
         out==input&&positive.reply.published&&positive.reply.written==out.size()&&
         positive.reply.snapshot.raw_sequence==4U&&positive.reply.snapshot.parent.sequence==4U&&
         positive.reply.snapshot.child.sequence==4U&&positive.reply.snapshot.generation==1U&&
         positive.reply.snapshot.pages==anchor.pages,"subsequent fresh read restores retained bytes");
    if constexpr(requires {positive.reply.calls.direct;})
        need(positive.reply.calls.direct==1U&&positive.reply.calls.batch==0U,"direct path exercised");
    else need(positive.reply.calls.batch==1U,"ordinary batch path exercised");
    close_known(positive,1U,true);
    for(const auto action:std::array{A::sample_stop,A::tick_stop}){
        auto& fresh=new_graph();
        need(step(fresh,action,CommandT{OpT::open,0U,0U,0U,true},{},{})==StatusT::cancelled&&
             fresh.reply.snapshot.phase==PhaseT::ready_empty&&!fresh.reply.snapshot.store_open&&
             fresh.reply.snapshot.generation==0U&&fresh.reply.snapshot.parent==p::Cursor{}&&
             fresh.reply.snapshot.child==p::Cursor{}&&fresh.reply.calls.create==0U&&
             fresh.reply.snapshot.raw_sequence==static_cast<std::uint64_t>(action==A::tick_stop),
             "one-shot before admission open cancellation remains close-only");
        close_known(fresh,0U,false);
    }
    for(const auto action:std::array{A::sample_forged,A::tick_payload,A::sample_started,A::tick_started}){
        auto& g=new_graph();open_known(g);out.fill(canary);
        const bool began=action==A::sample_started||action==A::tick_started;
        const bool tick=action==A::tick_payload||action==A::tick_started;
        const auto result=step(g,action,CommandT{OpT::read,0U,0U,out.size(),true},{},Mutable(out));
        need(result==(began?StatusT::sampler_failed:StatusT::held)&&untouched_output(out)&&
             g.reply.snapshot.phase==(began?PhaseT::failed_known:PhaseT::held),"forged or started cancellation refuses");
        no_admission(g.reply,tick);
        const auto before=g.volume.cached_snapshot();
        const auto samples=g.sampler.samples,ticks=g.sampler.ticks;
        need(step(g,A::normal,CommandT{OpT::read,0U,0U,out.size(),true},{},Mutable(out))==
             (began?StatusT::state:StatusT::held)&&untouched_output(out)&&g.volume.cached_snapshot()==before&&
             g.sampler.samples==samples&&g.sampler.ticks==ticks,"no successor after failed or unknown");
        if(began)close_known(g,0U,true);
        else need(step(g,A::normal,CommandT{OpT::close,0U,0U,0U,true},{},{})==StatusT::held&&
                  g.volume.cached_snapshot()==before&&g.sampler.retires==0U,"unknown remains held, not retired");
    }
    need(constructed==owners,"all seven additional graph cases");
}
void run_precontact(){
    active="precontact-both-volume-owners";ordinal=0U;
    run_precontact_variant<v::VolatileSparseVolumeR0<PrecontactSampler>,v::Command,v::Reply,v::Phase,v::Status,v::Op>();
    namespace direct=flitz::research::private_v1_sparse_volume_direct;
    run_precontact_variant<direct::VolatileSparseVolumeDirectReadR0<PrecontactSampler>,direct::Command,direct::Reply,
                          direct::Phase,direct::Status,direct::Op>();
}
} // namespace
int main(){
    run_rows();run_thresholds();run_sequence();run_precontact();
    std::cout<<"RAM_VOLATILE_SPARSE_R0 PASS rows="<<(probe_lane?122U:107U)
             <<" owners="<<(probe_lane?20U:17U)<<" thresholds=18 max=2 samples="<<(probe_lane?90U:78U)
             <<" parent="<<(probe_lane?84U:72U)<<" child="<<(probe_lane?63U:51U)
             <<" restoredBytes="<<(probe_lane?1067008U:1063936U)
             <<" precontactVariants=2 precontactGraphs=14 native=NO realPressure=NO mount=NO default=UNCHANGED\n";
    return 0;
}
