// Original directed fixed snapshot-delta fixture controls, independent wire builders.
// No provider, external data, filesystem persistence, native or GPU.
#include "snapshot_delta_v1.hpp"
#include "../owned_clean_phrase/owned_v2_sha256.hpp"
#if defined(FLITZ_PRIVATE_V1_DELTA_TEST_PROBE)
#include "snapshot_delta_v1_test_probe.hpp"
#include "snapshot_manifest_v1_test_probe.hpp"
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
#include <utility>
#include <vector>

namespace {
namespace d=flitz::research::private_v1_delta;
namespace sn=flitz::research::private_v1_snapshot;
namespace st=flitz::research::private_v1_store;
namespace codec=flitz::codec::v1;
namespace sha=flitz::research::app_owned_v2::digest;
using Byte=codec::Byte;
using Bytes=std::vector<Byte>;
using View=codec::View;
using Mutable=codec::Mutable;
using Status=d::Status;
std::size_t checks=0U,offers=0U,nooffers=0U,shape_refused=0U,malformed=0U,
            cold=0U,cold_refused=0U,full_reads=0U,exports=0U,refusals=0U,allocation_faults=0U;
void check(bool ok,std::string_view what){
    ++checks;
    if(!ok)throw std::runtime_error(std::string(what));
}
[[nodiscard]] std::uint64_t read(View wire,std::size_t at,std::size_t width){
    check(at<=wire.size()&&width<=wire.size()-at&&width<=8U,"oracle read");
    std::uint64_t val=0U;
    for(std::size_t i=0U;i<width;++i)val|=std::to_integer<std::uint64_t>(wire[at+i])<<(8U*i);
    return val;
}
void put(Mutable wire,std::size_t at,std::size_t width,std::uint64_t val){
    check(at<=wire.size()&&width<=wire.size()-at&&width<=8U,"oracle put");
    for(std::size_t i=0U;i<width;++i){wire[at+i]=static_cast<Byte>(val&255U);val>>=8U;}
    check(val==0U,"oracle width");
}
void place(Mutable wire,std::size_t at,View from){
    check(at<=wire.size()&&from.size()<=wire.size()-at,"oracle placement");
    if(!from.empty())std::copy(from.begin(),from.end(),wire.begin()+static_cast<std::ptrdiff_t>(at));
}
[[nodiscard]] codec::Digest hash(View b){
    const auto value=sha::sha256(b);
    check(value.has_value(),"oracle bounded hash");
    return *value;
}
[[nodiscard]] std::string hex(const codec::Digest& digest){
    constexpr std::string_view alphabet="0123456789abcdef";
    std::string s;s.reserve(64U);
    for(const auto b:digest){auto x=std::to_integer<unsigned int>(b);s.push_back(alphabet[x>>4U]);s.push_back(alphabet[x&15U]);}
    return s;
}
[[nodiscard]] codec::Digest digest(View b,std::size_t at){
    codec::Digest r{};
    check(at<=b.size()&&r.size()<=b.size()-at,"oracle digest extent");
    std::copy_n(b.begin()+static_cast<std::ptrdiff_t>(at),r.size(),r.begin());
    return r;
}
void ascii(Mutable b,std::string_view text){
    check(text.size()<=b.size(),"oracle magic");
    for(std::size_t i=0U;i<text.size();++i)b[i]=static_cast<Byte>(static_cast<unsigned char>(text[i]));
}
[[nodiscard]] std::uint32_t crc(View b) noexcept {
    std::uint32_t c=0xffffffffU;
    for(const auto v:b){c^=std::to_integer<std::uint32_t>(v);for(unsigned i=0U;i<8U;++i)c=(c>>1U)^((c&1U)?0x82f63b78U:0U);}
    return c^0xffffffffU;
}

struct RowSpec {std::size_t index{},logical{};std::uint32_t seed{};std::uint64_t revision{};};
struct PairSpec {std::string_view id;std::size_t base_slots{},result_slots{};std::uint64_t base_gen{},result_gen{};Status expected;std::size_t candidate{},changes{},stage{},restore{};bool poison{},cold_refused{};};
constexpr std::array<PairSpec,21U> pairs{{
    {"E0",8U,8U,0ULL,1ULL,Status::no_offer,384U,0U,0U,0U,false,false},
    {"T1",8U,8U,1ULL,2ULL,Status::no_offer,608U,1U,0U,0U,false,false},
    {"S8",16U,16U,1ULL,2ULL,Status::ok,8242U,3U,338356U,27459824U,false,false},
    {"RV1",8U,8U,1ULL,2ULL,Status::ok,528U,1U,279696U,27401164U,false,false},
    {"G0",8U,8U,3ULL,4ULL,Status::ok,384U,0U,268672U,27390140U,false,false},
    {"MAXREV",256U,256U,5ULL,6ULL,Status::ok,37248U,256U,399988U,27521456U,false,false},
    {"MAXPUT",256U,256U,5ULL,6ULL,Status::no_offer,54520U,256U,0U,0U,false,false},
    {"CH3",32U,32U,1ULL,2ULL,Status::ok,623U,1U,591696U,27713164U,false,false},
    {"DEL1",16U,16U,2ULL,3ULL,Status::ok,528U,1U,306896U,27428364U,false,false},
    {"NEW0",8U,8U,0ULL,1ULL,Status::no_offer,4688U,1U,0U,0U,false,false},
    {"PRICE79",8U,8U,1ULL,2ULL,Status::no_offer,689U,1U,0U,0U,false,false},
    {"PRICE80",8U,8U,1ULL,2ULL,Status::no_offer,689U,1U,0U,0U,false,false},
    {"PRICE81",8U,8U,1ULL,2ULL,Status::ok,689U,1U,264213U,27385681U,false,false},
    {"MAXGEN",8U,8U,18446744073709551614ULL,18446744073709551615ULL,Status::ok,528U,1U,271504U,27392972U,false,false},
    {"ALT",16U,16U,1ULL,2ULL,Status::ok,8242U,3U,338356U,27459824U,false,false},
    {"BAD_EPOCH",8U,8U,3ULL,3ULL,Status::epoch,0U,0U,0U,0U,false,false},
    {"BAD_SLOTS",8U,9U,1ULL,2ULL,Status::slots,0U,0U,0U,0U,false,false},
    {"BAD_REV_PUT",8U,8U,3ULL,4ULL,Status::revision,0U,0U,0U,0U,false,false},
    {"BAD_REV_SAME",8U,8U,3ULL,4ULL,Status::revision,0U,0U,0U,0U,false,false},
    {"BAD_REV_NEW",8U,8U,3ULL,4ULL,Status::revision,0U,0U,0U,0U,false,false},
    {"COLD_ALTERED",8U,8U,1ULL,2ULL,Status::ok,1616U,1U,283216U,27404684U,true,true}
}};
[[nodiscard]] std::vector<RowSpec> rows_for(std::string_view id,bool result) {
    if(id=="MAXREV"||id=="MAXPUT"){
        std::vector<RowSpec> rows;rows.reserve(256U);
        for(std::size_t i=0U;i<256U;++i){
            auto seed=0x890100U+static_cast<std::uint32_t>(i)*73U;
            if(result&&id=="MAXPUT")seed+=0x11223U;
            rows.push_back({i,1U+i%7U,seed,result?6U:5U});
        }
        return rows;
    }
    if(id=="E0"){
        if(result){return {};}
        return {};
    }
    if(id=="T1"){
        if(result){return {{0U,16U,4402U,2ULL}};}
        return {{0U,16U,4401U,1ULL}};
    }
    if(id=="S8"){
        if(result){return {{0U,4096U,3299841U,1ULL},{2U,4096U,3299872U,1ULL},{4U,4101U,37719U,2ULL},{7U,3197U,33575U,2ULL},{8U,4096U,3299965U,1ULL},{10U,4096U,3299996U,1ULL},{12U,4096U,3300027U,1ULL},{14U,4096U,3300058U,1ULL}};}
        return {{0U,4096U,3299841U,1ULL},{2U,4096U,3299872U,1ULL},{4U,4096U,3299903U,1ULL},{6U,4096U,3299934U,1ULL},{8U,4096U,3299965U,1ULL},{10U,4096U,3299996U,1ULL},{12U,4096U,3300027U,1ULL},{14U,4096U,3300058U,1ULL}};
    }
    if(id=="RV1"){
        if(result){return {{2U,8192U,43474U,2ULL}};}
        return {{2U,8192U,43474U,1ULL}};
    }
    if(id=="G0"){
        if(result){return {{1U,1024U,49313U,2ULL},{5U,1536U,49314U,3ULL}};}
        return {{1U,1024U,49313U,2ULL},{5U,1536U,49314U,3ULL}};
    }
    if(id=="CH3"){
        if(result){return {{2U,31U,51377U,2ULL},{10U,65473U,74750U,1ULL},{22U,65536U,284188U,1ULL}};}
        return {{2U,65472U,37697U,1ULL},{10U,65473U,74750U,1ULL},{22U,65536U,284188U,1ULL}};
    }
    if(id=="DEL1"){
        if(result){return {{1U,1024U,209U,1ULL},{14U,4096U,211U,2ULL}};}
        return {{1U,1024U,209U,1ULL},{7U,32768U,210U,2ULL},{14U,4096U,211U,2ULL}};
    }
    if(id=="NEW0"){
        if(result){return {{4U,4096U,471U,1ULL}};}
        return {};
    }
    if(id=="PRICE79"){
        if(result){return {{0U,79U,57680U,1ULL},{4U,97U,57862U,2ULL}};}
        return {{0U,79U,57680U,1ULL},{4U,97U,57861U,1ULL}};
    }
    if(id=="PRICE80"){
        if(result){return {{0U,80U,57681U,1ULL},{4U,97U,57862U,2ULL}};}
        return {{0U,80U,57681U,1ULL},{4U,97U,57861U,1ULL}};
    }
    if(id=="PRICE81"){
        if(result){return {{0U,81U,57682U,1ULL},{4U,97U,57862U,2ULL}};}
        return {{0U,81U,57682U,1ULL},{4U,97U,57861U,1ULL}};
    }
    if(id=="MAXGEN"){
        if(result){return {{1U,4096U,6305U,18446744073709551615ULL}};}
        return {{1U,4096U,6305U,18446744073709551614ULL}};
    }
    if(id=="ALT"){
        if(result){return {{0U,4096U,3299841U,1ULL},{2U,4096U,3299872U,1ULL},{4U,4101U,37726U,2ULL},{7U,3197U,33575U,2ULL},{8U,4096U,3299965U,1ULL},{10U,4096U,3299996U,1ULL},{12U,4096U,3300027U,1ULL},{14U,4096U,3300058U,1ULL}};}
        return {{0U,4096U,3299841U,1ULL},{2U,4096U,3299872U,1ULL},{4U,4096U,3299903U,1ULL},{6U,4096U,3299934U,1ULL},{8U,4096U,3299965U,1ULL},{10U,4096U,3299996U,1ULL},{12U,4096U,3300027U,1ULL},{14U,4096U,3300058U,1ULL}};
    }
    if(id=="BAD_EPOCH"){
        if(result){return {{1U,1024U,2001U,3ULL}};}
        return {{1U,1024U,2001U,2ULL}};
    }
    if(id=="BAD_SLOTS"){
        if(result){return {{1U,1024U,2002U,2ULL}};}
        return {{1U,1024U,2002U,1ULL}};
    }
    if(id=="BAD_REV_PUT"){
        if(result){return {{1U,1024U,2004U,3ULL}};}
        return {{1U,1024U,2003U,1ULL}};
    }
    if(id=="BAD_REV_SAME"){
        if(result){return {{1U,1024U,2005U,2ULL}};}
        return {{1U,1024U,2005U,1ULL}};
    }
    if(id=="BAD_REV_NEW"){
        if(result){return {{1U,1024U,2006U,1ULL},{2U,64U,2007U,3ULL}};}
        return {{1U,1024U,2006U,1ULL}};
    }
    if(id=="COLD_ALTERED"){
        if(result){return {{0U,8192U,2163U,1ULL},{4U,1024U,2165U,2ULL}};}
        return {{0U,8192U,2163U,1ULL},{4U,1024U,2164U,1ULL}};
    }
    throw std::runtime_error("unknown pair");
}
enum class MutationKind {set,xor_byte,slice,append,base_wire};
struct Edit {MutationKind kind{};std::size_t offset{},width{};std::uint64_t value{};};
struct Mutation {std::string_view id,base_id;Status expected;std::array<Edit,3U> edits{};std::size_t count{};bool repair_dir{},repair_header{},repair_result_header{},embedded_result{},base_corrupt{};std::string_view expected_base,expected_result;};
constexpr std::array<Mutation,57U> mutations{{
    {"TRUNC_HEADER","S8",Status::extent,{{{MutationKind::slice,0U,0U,383ULL}}},1U,false,false,false,false,false,"",""},
    {"TRUNC_PAYLOAD","S8",Status::geometry,{{{MutationKind::slice,0U,0U,8241ULL}}},1U,false,false,false,false,false,"",""},
    {"APPEND","S8",Status::geometry,{{{MutationKind::append,0U,0U,1ULL}}},1U,false,false,false,false,false,"",""},
    {"MAGIC","S8",Status::magic,{{{MutationKind::xor_byte,0U,0U,1ULL}}},1U,false,false,false,false,false,"",""},
    {"VERSION","S8",Status::version,{{{MutationKind::set,8U,2U,2ULL}}},1U,false,false,false,false,false,"",""},
    {"HEADER_WIDTH","S8",Status::version,{{{MutationKind::set,10U,2U,383ULL}}},1U,false,false,false,false,false,"",""},
    {"ROW_WIDTH","S8",Status::version,{{{MutationKind::set,12U,2U,143ULL}}},1U,false,false,false,false,false,"",""},
    {"HEADER_RESERVED","S8",Status::reserved,{{{MutationKind::set,14U,2U,1ULL}}},1U,false,false,false,false,false,"",""},
    {"HEADER_ZERO32","S8",Status::reserved,{{{MutationKind::xor_byte,320U,0U,1ULL}}},1U,false,false,false,false,false,"",""},
    {"COUNT257","S8",Status::geometry,{{{MutationKind::set,16U,4U,257ULL}}},1U,false,false,false,false,false,"",""},
    {"DIR_EXTENT","S8",Status::geometry,{{{MutationKind::set,20U,4U,431ULL}}},1U,false,false,false,false,false,"",""},
    {"PAYLOAD_EXTENT","S8",Status::geometry,{{{MutationKind::set,24U,4U,7427ULL}}},1U,false,false,false,false,false,"",""},
    {"TOTAL","S8",Status::geometry,{{{MutationKind::set,28U,4U,8243ULL}}},1U,false,false,false,false,false,"",""},
    {"HEADER_DIGEST","S8",Status::header_digest,{{{MutationKind::xor_byte,352U,0U,1ULL}}},1U,false,false,false,false,false,"",""},
    {"DIR_DIGEST","S8",Status::directory_digest,{{{MutationKind::xor_byte,288U,0U,1ULL}}},1U,false,true,false,false,false,"",""},
    {"WRONG_BASE_HEADER","S8",Status::expected_base,{{{MutationKind::xor_byte,32U,0U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"WRONG_RESULT_HEADER","S8",Status::expected_result,{{{MutationKind::xor_byte,160U,0U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"EXPECTED_BASE_ALT","S8",Status::expected_base,{{}},0U,false,false,false,false,false,"RV1",""},
    {"EXPECTED_RESULT_ALT","S8",Status::expected_result,{{}},0U,false,false,false,false,false,"","ALT"},
    {"RESULT_HEADER_RESERVED","S8",Status::result_header,{{{MutationKind::set,196U,4U,1ULL}}},1U,true,true,true,true,false,"",""},
    {"RESULT_SLOTS","S8",Status::slots,{{{MutationKind::set,176U,4U,17ULL}}},1U,true,true,true,true,false,"",""},
    {"RESULT_EPOCH","S8",Status::epoch,{{{MutationKind::set,200U,8U,1ULL}}},1U,true,true,true,true,false,"",""},
    {"ROW_RESERVED","S8",Status::row_reserved,{{{MutationKind::set,387U,1U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"ROW_TAIL_RESERVED","S8",Status::row_reserved,{{{MutationKind::set,524U,4U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"ROW_DUPLICATE","S8",Status::row_order,{{{MutationKind::set,528U,2U,4ULL}}},1U,true,true,false,false,false,"",""},
    {"ROW_DESCEND","S8",Status::row_order,{{{MutationKind::set,528U,2U,3ULL}}},1U,true,true,false,false,false,"",""},
    {"ROW_OUTSIDE","S8",Status::row_order,{{{MutationKind::set,528U,2U,16ULL}}},1U,true,true,false,false,false,"",""},
    {"ROW_KIND_ZERO","S8",Status::row_kind,{{{MutationKind::set,386U,1U,0ULL}}},1U,true,true,false,false,false,"",""},
    {"ROW_KIND_FOUR","S8",Status::row_kind,{{{MutationKind::set,386U,1U,4ULL}}},1U,true,true,false,false,false,"",""},
    {"PUT_OFFSET","S8",Status::row_offset,{{{MutationKind::set,388U,4U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"ERASE_OFFSET","S8",Status::row_offset,{{{MutationKind::set,532U,4U,4164ULL}}},1U,true,true,false,false,false,"",""},
    {"PUT_EMPTY","S8",Status::row_extent,{{{MutationKind::set,392U,4U,0ULL}}},1U,true,true,false,false,false,"",""},
    {"PUT_TOO_WIDE","S8",Status::row_extent,{{{MutationKind::set,392U,4U,65601ULL}}},1U,true,true,false,false,false,"",""},
    {"PUT_ROW_WIRE","S8",Status::row_extent,{{{MutationKind::set,404U,4U,4164ULL}}},1U,true,true,false,false,false,"",""},
    {"PUT_ROW_SLOT","S8",Status::result_row,{{{MutationKind::set,396U,2U,3ULL}}},1U,true,true,false,false,false,"",""},
    {"PUT_ROW_RESERVED","S8",Status::result_row,{{{MutationKind::set,398U,2U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"PUT_REV_OLD","S8",Status::revision,{{{MutationKind::set,420U,8U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"PUT_REV_FUTURE","S8",Status::revision,{{{MutationKind::set,420U,8U,3ULL}}},1U,true,true,false,false,false,"",""},
    {"PUT_RESULT_OFFSET","S8",Status::result_geometry,{{{MutationKind::set,400U,4U,8321ULL}}},1U,true,true,false,false,false,"",""},
    {"PUT_RESULT_LOGICAL","S8",Status::result_geometry,{{{MutationKind::set,408U,4U,4100ULL}}},1U,true,true,false,false,false,"",""},
    {"PUT_CHUNK","S8",Status::result_snapshot,{{{MutationKind::xor_byte,460U,0U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"PUT_PAYLOAD","S8",Status::result_snapshot,{{{MutationKind::xor_byte,896U,0U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"ERASE_PAYLOAD","S8",Status::row_extent,{{{MutationKind::set,536U,4U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"ERASE_ROW","S8",Status::erase_row,{{{MutationKind::xor_byte,540U,0U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"ERASE_MISSING","S8",Status::erase_missing,{{{MutationKind::set,528U,2U,5ULL}}},1U,true,true,false,false,false,"",""},
    {"REVISE_PAYLOAD","RV1",Status::row_extent,{{{MutationKind::set,392U,4U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"REVISE_MISSING","RV1",Status::revise_missing,{{{MutationKind::set,384U,2U,3ULL},{MutationKind::set,396U,2U,3ULL}}},2U,true,true,false,false,false,"",""},
    {"REVISE_OLD","RV1",Status::revision,{{{MutationKind::set,420U,8U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"REVISE_META","RV1",Status::revise_relation,{{{MutationKind::xor_byte,428U,0U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"REVISE_OFFSET","RV1",Status::result_geometry,{{{MutationKind::set,400U,4U,1ULL}}},1U,true,true,false,false,false,"",""},
    {"PUT_REDUNDANT","PRICE81",Status::put_redundant,{{{MutationKind::base_wire,528U,0U,4ULL}}},1U,true,true,false,false,false,"",""},
    {"TIE_DELTA","PRICE80",Status::price,{{}},0U,false,false,false,false,false,"",""},
    {"LOSING_DELTA","PRICE79",Status::price,{{}},0U,false,false,false,false,false,"",""},
    {"EMPTY_LOSING","E0",Status::price,{{}},0U,false,false,false,false,false,"",""},
    {"BASE_CORRUPT","S8",Status::base,{{}},0U,false,false,false,false,true,"",""},
    {"RETAINED_DIR_MISMATCH","G0",Status::result_snapshot,{{{MutationKind::xor_byte,224U,0U,1ULL}}},1U,true,true,true,true,false,"",""},
    {"RESULT_COUNT_CHANGED","G0",Status::result_geometry,{{{MutationKind::set,180U,4U,1ULL},{MutationKind::set,184U,4U,128ULL},{MutationKind::set,192U,4U,2944ULL}}},3U,true,true,true,true,false,"",""}
}};
struct Witness {std::string_view id;std::size_t extent{},first{},count{};};
struct Chunk {std::size_t offset{},extent{};std::string_view digest;};
constexpr std::array<Witness,116U> witnesses{{
    {"E0:base",128U,0U,1U},
    {"E0:result",128U,1U,1U},
    {"E0:candidate",384U,2U,1U},
    {"T1:base",336U,3U,1U},
    {"T1:result",336U,4U,1U},
    {"T1:candidate",608U,5U,1U},
    {"S8:base",34432U,6U,1U},
    {"S8:result",33538U,7U,1U},
    {"S8:candidate",8242U,8U,1U},
    {"RV1:base",8512U,9U,1U},
    {"RV1:result",8512U,10U,1U},
    {"RV1:candidate",528U,11U,1U},
    {"G0:base",3072U,12U,1U},
    {"G0:result",3072U,13U,1U},
    {"G0:candidate",384U,14U,1U},
    {"MAXREV:base",50298U,15U,1U},
    {"MAXREV:result",50298U,16U,1U},
    {"MAXREV:candidate",37248U,17U,1U},
    {"MAXPUT:base",50298U,18U,1U},
    {"MAXPUT:result",50298U,19U,1U},
    {"MAXPUT:candidate",54520U,20U,1U},
    {"CH3:base",197185U,21U,4U},
    {"CH3:result",131744U,25U,3U},
    {"CH3:candidate",623U,28U,1U},
    {"DEL1:base",38592U,29U,1U},
    {"DEL1:result",5632U,30U,1U},
    {"DEL1:candidate",528U,31U,1U},
    {"NEW0:base",128U,32U,1U},
    {"NEW0:result",4416U,33U,1U},
    {"NEW0:candidate",4688U,34U,1U},
    {"PRICE79:base",688U,35U,1U},
    {"PRICE79:result",688U,36U,1U},
    {"PRICE79:candidate",689U,37U,1U},
    {"PRICE80:base",689U,38U,1U},
    {"PRICE80:result",689U,39U,1U},
    {"PRICE80:candidate",689U,40U,1U},
    {"PRICE81:base",690U,41U,1U},
    {"PRICE81:result",690U,42U,1U},
    {"PRICE81:candidate",689U,43U,1U},
    {"MAXGEN:base",4416U,44U,1U},
    {"MAXGEN:result",4416U,45U,1U},
    {"MAXGEN:candidate",528U,46U,1U},
    {"ALT:base",34432U,47U,1U},
    {"ALT:result",33538U,48U,1U},
    {"ALT:candidate",8242U,49U,1U},
    {"BAD_EPOCH:base",1344U,50U,1U},
    {"BAD_EPOCH:result",1344U,51U,1U},
    {"BAD_SLOTS:base",1344U,52U,1U},
    {"BAD_SLOTS:result",1344U,53U,1U},
    {"BAD_REV_PUT:base",1344U,54U,1U},
    {"BAD_REV_PUT:result",1344U,55U,1U},
    {"BAD_REV_SAME:base",1344U,56U,1U},
    {"BAD_REV_SAME:result",1344U,57U,1U},
    {"BAD_REV_NEW:base",1344U,58U,1U},
    {"BAD_REV_NEW:result",1600U,59U,1U},
    {"COLD_ALTERED:base",9728U,60U,1U},
    {"COLD_ALTERED:result",9728U,61U,1U},
    {"COLD_ALTERED:candidate",1616U,62U,1U},
    {"TRUNC_HEADER:malformed",383U,63U,1U},
    {"TRUNC_PAYLOAD:malformed",8241U,64U,1U},
    {"APPEND:malformed",8243U,65U,1U},
    {"MAGIC:malformed",8242U,66U,1U},
    {"VERSION:malformed",8242U,67U,1U},
    {"HEADER_WIDTH:malformed",8242U,68U,1U},
    {"ROW_WIDTH:malformed",8242U,69U,1U},
    {"HEADER_RESERVED:malformed",8242U,70U,1U},
    {"HEADER_ZERO32:malformed",8242U,71U,1U},
    {"COUNT257:malformed",8242U,72U,1U},
    {"DIR_EXTENT:malformed",8242U,73U,1U},
    {"PAYLOAD_EXTENT:malformed",8242U,74U,1U},
    {"TOTAL:malformed",8242U,75U,1U},
    {"HEADER_DIGEST:malformed",8242U,76U,1U},
    {"DIR_DIGEST:malformed",8242U,77U,1U},
    {"WRONG_BASE_HEADER:malformed",8242U,78U,1U},
    {"WRONG_RESULT_HEADER:malformed",8242U,79U,1U},
    {"EXPECTED_BASE_ALT:malformed",8242U,80U,1U},
    {"EXPECTED_RESULT_ALT:malformed",8242U,81U,1U},
    {"RESULT_HEADER_RESERVED:malformed",8242U,82U,1U},
    {"RESULT_SLOTS:malformed",8242U,83U,1U},
    {"RESULT_EPOCH:malformed",8242U,84U,1U},
    {"ROW_RESERVED:malformed",8242U,85U,1U},
    {"ROW_TAIL_RESERVED:malformed",8242U,86U,1U},
    {"ROW_DUPLICATE:malformed",8242U,87U,1U},
    {"ROW_DESCEND:malformed",8242U,88U,1U},
    {"ROW_OUTSIDE:malformed",8242U,89U,1U},
    {"ROW_KIND_ZERO:malformed",8242U,90U,1U},
    {"ROW_KIND_FOUR:malformed",8242U,91U,1U},
    {"PUT_OFFSET:malformed",8242U,92U,1U},
    {"ERASE_OFFSET:malformed",8242U,93U,1U},
    {"PUT_EMPTY:malformed",8242U,94U,1U},
    {"PUT_TOO_WIDE:malformed",8242U,95U,1U},
    {"PUT_ROW_WIRE:malformed",8242U,96U,1U},
    {"PUT_ROW_SLOT:malformed",8242U,97U,1U},
    {"PUT_ROW_RESERVED:malformed",8242U,98U,1U},
    {"PUT_REV_OLD:malformed",8242U,99U,1U},
    {"PUT_REV_FUTURE:malformed",8242U,100U,1U},
    {"PUT_RESULT_OFFSET:malformed",8242U,101U,1U},
    {"PUT_RESULT_LOGICAL:malformed",8242U,102U,1U},
    {"PUT_CHUNK:malformed",8242U,103U,1U},
    {"PUT_PAYLOAD:malformed",8242U,104U,1U},
    {"ERASE_PAYLOAD:malformed",8242U,105U,1U},
    {"ERASE_ROW:malformed",8242U,106U,1U},
    {"ERASE_MISSING:malformed",8242U,107U,1U},
    {"REVISE_PAYLOAD:malformed",528U,108U,1U},
    {"REVISE_MISSING:malformed",528U,109U,1U},
    {"REVISE_OLD:malformed",528U,110U,1U},
    {"REVISE_META:malformed",528U,111U,1U},
    {"REVISE_OFFSET:malformed",528U,112U,1U},
    {"PUT_REDUNDANT:malformed",689U,113U,1U},
    {"TIE_DELTA:malformed",689U,114U,1U},
    {"LOSING_DELTA:malformed",689U,115U,1U},
    {"EMPTY_LOSING:malformed",384U,116U,1U},
    {"BASE_CORRUPT:malformed",8242U,117U,1U},
    {"BASE_CORRUPT:base",34432U,118U,1U},
    {"RETAINED_DIR_MISMATCH:malformed",384U,119U,1U},
    {"RESULT_COUNT_CHANGED:malformed",384U,120U,1U}
}};
constexpr std::array<Chunk,121U> chunks{{
    {0U,128U,"4aaf2a1979f7708e0a8ebc5c812d77919428ef0e24b6b3d04260e1e278de56f0"},
    {0U,128U,"04461aded1025dd44cf956f7d726a8081a57db03e160e46f6259a5c276cd13d8"},
    {0U,384U,"7c1c1068253d18fe76d4ea3c95b2384065100da3bdd4e15323879fa849e88f6f"},
    {0U,336U,"cf79b841fc17807aec0eafca38c950e43540c18c2133a5c95d4e3298c8051f93"},
    {0U,336U,"d96ce4a7e0d481e1e4405c454d99432ea2b518a7f93a8c25c994c23a7515aa1d"},
    {0U,608U,"2d30e79dc0355d4cc094cd72f9394f856f5b8b976a559c56639242f1f7b8b404"},
    {0U,34432U,"5beb4ff213f433ce714e6b1622f59a1d33c19769ecb6e6857211574470977e0c"},
    {0U,33538U,"5700c38132373f504039838863036e6fb2f37ff0f710908fda9134579c156425"},
    {0U,8242U,"972f7d0f93e6f31435ba435c06194dd9bd3b719f480bbd3877cb4aa08a9b8ed8"},
    {0U,8512U,"15b80593c947e2e98123e58950f2f96213fec09fdadf50607d4cd1221cb4d253"},
    {0U,8512U,"5690683a6c42c69ffeddb2f36d8dfba862cada055200c9851bc63aed528c41ea"},
    {0U,528U,"c58e9ad61052cfe0b736875cc43a3a08ac8c1dc7dc92f48fcde2b40c16737113"},
    {0U,3072U,"6610e60fbd6ea26c85f405b11439691e3911743da04ff5ea58ba09182710dc74"},
    {0U,3072U,"692e5c074740fe4011f3f6a88364a04f32da47e1125edfec6d0d0ecefabe3426"},
    {0U,384U,"7e8f5429350bed9bb15fbfb08d8e7b82c6dafe06e182108993a00afa2372d880"},
    {0U,50298U,"68f52671f10f8e9afc19cc0e1b98b877f38bc5063352bddba9b4f6cddfd117db"},
    {0U,50298U,"e1a95d604b5ea232ee0badf1a6fc2891b1861d42a7f2ced0b077737619c31edb"},
    {0U,37248U,"12a83f078f6580151d17f3d2a901caa9f9aaf1d5903b2b2c3f03af403814ed42"},
    {0U,50298U,"68f52671f10f8e9afc19cc0e1b98b877f38bc5063352bddba9b4f6cddfd117db"},
    {0U,50298U,"188c9187835de1ae0bb582ac4934271f1ba38407b83f75a298d470f19d755d1a"},
    {0U,54520U,"f5a678229d06b43244872ea4d6e72ffe1ab8b1e3052009fb991c8901306f76ef"},
    {0U,65536U,"ed6bd463c40810e6b023781187b56267e4cc3469993121e94a6d29921a99f8eb"},
    {65536U,65536U,"d3347d17d4c479afd6bf30f0f6c932b3ceec08f92c8a9b2d3631a824c9c9be3f"},
    {131072U,65536U,"d8f6297cb0afce0dacdeab2c901e520b1cd1baaf90cfa279c856b96d41e1c49c"},
    {196608U,577U,"c09d0c523794b0ee5024b2286edf663402aec5da2e8601f7d93554258b01e9a4"},
    {0U,65536U,"cd37be86e9ba6d5955bac25d091846eb621ac88f4c756cd33444421c4f1a5306"},
    {65536U,65536U,"2ce90596ed2a4e6255a12a9e1607ec23c643f5774dfec12c5794c00704a08966"},
    {131072U,672U,"449e8b22410a8852dcc156394b601663dd71a6dfd195dc2dff24e6696d7b17be"},
    {0U,623U,"a0c6f7bc3545879f53f2b51269321e7f028a302726eb9e909552f0d5598117dc"},
    {0U,38592U,"70d66b50932a3d7075ad1bcac1dacd165b9c336ea528d7f6bb978609f5bc2440"},
    {0U,5632U,"209d9a85a7c021c9b07d18e62459c0f8341be3af0eae67fd790507b4246d1952"},
    {0U,528U,"d4918b3f999f104e38fb08b5bfe4b1516edc57635e222920f4303ed1b06b4bef"},
    {0U,128U,"4aaf2a1979f7708e0a8ebc5c812d77919428ef0e24b6b3d04260e1e278de56f0"},
    {0U,4416U,"2a834cd418e83a1104fd1ad35badb92083b421c99e5b12017a3c77bb9413fdb1"},
    {0U,4688U,"df7921aad3b11acf57b9b1ec53d5cce3e70040db8ed46e9687c786842e5675f6"},
    {0U,688U,"b4aaef7358a739aaaab4414f007f767a0a5c5cbe742b93ad46cede8358d05252"},
    {0U,688U,"8f0d16266598cddb52d2c4b0304095d7dd87ca472d0269f401f140d826780e42"},
    {0U,689U,"9a2cdc8df50d7e2c15c1ba13eac526e2f35682a69c2918836a1995e0bffe1221"},
    {0U,689U,"f76e2e30eb4016e88e6cd8b306a84ac76fdd3fccf25a1864aeb07eac0e8a5fba"},
    {0U,689U,"6d94d845101b0a203f41443f671932d1b4b00f85d5e5cc9211740047d0cef862"},
    {0U,689U,"d5764bb78b04ac32bb22d2779bae69566169f66388283cca2dbbe12e4674a29c"},
    {0U,690U,"b8950d80ae1f1472be04902217cdf48c08f8215fd256e4663465893f44a1bdbd"},
    {0U,690U,"5b1c3997821303918d1453f73c0c81074ccc27ab5422301fdb3e3b14a23c36e2"},
    {0U,689U,"f0062a08f0ec6628bfd800a1f705b6dd0b2f0cb8923b9f70e85e777d5089fe62"},
    {0U,4416U,"9574ddc396100a81043d89e74fbc1f5f186e82743ca9100f769cc89949e84a37"},
    {0U,4416U,"6873091658823bb5cf7f94ec534c97f262e97bd310270de8154f1ee3e188e9ea"},
    {0U,528U,"e446c008b5985aedaf05967fddb08315580c81f2a39523c12100b7a7075df646"},
    {0U,34432U,"5beb4ff213f433ce714e6b1622f59a1d33c19769ecb6e6857211574470977e0c"},
    {0U,33538U,"4ebf85a5d9c1e68548ba8b732df9b87970138593e3b7f0f7a59f9257173d3b12"},
    {0U,8242U,"1bfddbfd63d6a0dea6f9f9efa880e9bd9f5c35f85d9443c8ef287f647942b1e7"},
    {0U,1344U,"9e0b272672521c330530eae9e48303c85538fb2f360a3b14aa32b7f228c742b0"},
    {0U,1344U,"9fe69d680e469fc7113d7c9e4f87a15125c38d607fa25a6589593cc840711af0"},
    {0U,1344U,"68f57131d1bbede0aa7a1b08865126fafc215291276379a44e9ede77f0509128"},
    {0U,1344U,"1fbfea8c659b14534ffcc52d22720ec5e04db614c3cd761092cbf23ebf665ba9"},
    {0U,1344U,"9acebf98828203a0c865192117f562576c85862415428e2eef3a81729583d3ab"},
    {0U,1344U,"150c2ab3ea8592db383fdf152d89f14b752b82427846b1a351856ee2e9b95659"},
    {0U,1344U,"f214582f7a0f6f5d991102cc29fe7ff1d4829d3897f2dd42dbd3d10a022f5484"},
    {0U,1344U,"0acab09c419f8b142e0627b5371764b71594066b1356ecc6be72bec14ab477bc"},
    {0U,1344U,"656f8f2e65394a8b5d4e8822b2562cfc20ca485a67cc013abfbc7f9459f6773b"},
    {0U,1600U,"28b44fb44a4857fc9097d8276f62546fc6d6d15f3303881247cfda111cacbe8a"},
    {0U,9728U,"db8ea465ce9113e33617fa064ac4ecf9675dda2de85df67252a27bf5204a7775"},
    {0U,9728U,"369d9f41a4ced53eb85547117ac30d8ec5a5fbc00ee9a10743920a4ffa5c41e1"},
    {0U,1616U,"ada930695e860b4377f29f07d4fdd7b5553feed965e5783cb8e3f1be5473ebc0"},
    {0U,383U,"09f8a53692efbdf6795bc7e49c0e8e5f5b3b3e86938125a92d59a57f432e0769"},
    {0U,8241U,"1347af08f039c461955c2ff65ae59d1a2824baff40623486e0aac846d17513fd"},
    {0U,8243U,"4fc5d6e8d1eb752e0d83fb11d34ada3d26721a53aa5f6a3e9968fd4344080759"},
    {0U,8242U,"90c3b9ec79e48db10719a5e3d6f479c4c883a080a7bf73c6a99b8c22901785f6"},
    {0U,8242U,"3caa8110a63f109fa9c03b5b7e9af4ca9a34f94dc88822bb288068e43916cc87"},
    {0U,8242U,"0ecf0acc2529c8dadb9c6c53b98613f71c47ff399e0210597e8bd2bae3275e8c"},
    {0U,8242U,"19feb7e16535b0ab6761ecbfb24901c59ee669621846700478b9db2b372d6bc9"},
    {0U,8242U,"70af7824db20a1222717e0413e3ab247b5472e7a599c5e85da86b62b9183944d"},
    {0U,8242U,"1e8d473f928e4c926cbb4b75d1f1b5a5d34ccd01314e9f8b93b63043e63239d7"},
    {0U,8242U,"9779457b67f63e6b3cb5136344d05d80c0cfaceee07681c08b2c8d5a52ff727d"},
    {0U,8242U,"990734f8ef14b7f43e2b5aa4df2f42c8f954ca4fdd9232c482a8e7d7c2dcbd00"},
    {0U,8242U,"6f71fb9d54a59fb1ca16d88e3051a17586028ec8caf7a6a0b766b1dcbc3e1b2e"},
    {0U,8242U,"cf6cc177c235f05522c472850d912fcc44277761bf547cc4e3c103da3e359bc8"},
    {0U,8242U,"41fff585aa3472ef1cf69f410fa69daf63c416300d5492943ba116fc0a6d4f34"},
    {0U,8242U,"7061ec8d5d23266b4d6fe120e3aeeebed0b0399a16f87deac7c56496411d6e08"},
    {0U,8242U,"b40f18031aa746d120f2a00c5303c88036474b2ffa0a3383542957d6b2386aaf"},
    {0U,8242U,"d423cdbf692fe94791e27bba76c94fac3e2ec19f78a096bc226b16ea675a827c"},
    {0U,8242U,"972f7d0f93e6f31435ba435c06194dd9bd3b719f480bbd3877cb4aa08a9b8ed8"},
    {0U,8242U,"972f7d0f93e6f31435ba435c06194dd9bd3b719f480bbd3877cb4aa08a9b8ed8"},
    {0U,8242U,"9a4268921305c41f0c5d4a9d10b995c60e22cc2664178396b6f07963faddef80"},
    {0U,8242U,"6caf6e05c0e24f4f17ca659fc0348d4200915d2326ab366b8abe1a868c609b99"},
    {0U,8242U,"3a306a0bea2b00dda60ff5daeec40f06e99c4945e3bf96508594998c3cb6e062"},
    {0U,8242U,"f9c95429c4e244e84befc19afd3ffcc1dee7ed0b16a1030f4f3f13cc5a749cce"},
    {0U,8242U,"2efda32621eb71a46feb6234fb832d972704b533ef2e55556406a5d0b171e0ab"},
    {0U,8242U,"e5999fac5781e836476f1b6639a79082d8a17a1995d7467ddfa32273436869e2"},
    {0U,8242U,"3bb328a0b7eea2cc0844501a974e66a7e9136c8bd638b3c6a469c9ab126d0cc0"},
    {0U,8242U,"f10dcc5a734ff94f2c03d6796a570b440933685ddba8b59b2abfb974fe4f3ce6"},
    {0U,8242U,"f3e4022ed1328a576724a7511bd1ed4b9f673f2de103d147a2343c0783c9796e"},
    {0U,8242U,"09cd3b13ba6e657bbbabfd1e80c85d860f330886e289d49694410822edcfb892"},
    {0U,8242U,"a6003cad9b98e859734d44547e7238a374e77eda4719fe21f8e99f35b3cefa83"},
    {0U,8242U,"890c663f580cc5cb1d9ba1ed3f5fef87592f18a39183c5549d93ca1c12134819"},
    {0U,8242U,"4bf04be8500e37db39cc230e90c5c4cf1d4a088a898c2879f50cd74a62d743f5"},
    {0U,8242U,"678f55bef6c729b084e0de02afd0c1d2eecf6200bb7173758f99316cba91877b"},
    {0U,8242U,"0fcf4499a5eb57b2343ea032133e79582c90c58b7fa2503ac5ad547a89531957"},
    {0U,8242U,"7dd0238e4388dd1be0ed39f7d211db43135846e891f46a516f2aeae5156075cf"},
    {0U,8242U,"7db22f6f3daeeaab2e4797557f39d9cf05608bda4657d63e6794e01b5947e897"},
    {0U,8242U,"a33d97810e4b4f7780a69a7056561fecaf2d011a76557c3a81b285bb1147800a"},
    {0U,8242U,"47548f9ef5e22b75a943a22b010a3bc748e1e5d7b2fbd16f34113ead48daa9e5"},
    {0U,8242U,"1e67e36bf798cc5402addc3799432645a39cc4b7748b620690f5bcf4be07e0ab"},
    {0U,8242U,"20501c0b06da423d35cd241dbe9596b0cb622dd08ffe46828ba71ac4cf5fcfda"},
    {0U,8242U,"0533871bac32b5dc572eb4b254b106d52f7207b215829c396d32120126da800d"},
    {0U,8242U,"cfc3ce5eb4bd68f8bfbf66b4ae9ce054ac41c8bdc99b4d8894a827a7b7d9cf35"},
    {0U,8242U,"d6602f176bdda7d8f7c250843fa03ad3889e043ffb8198500a83cc67bc3ac447"},
    {0U,8242U,"1f349a77a4cccb86c9166f0bc5bee8fd5c1e459d01e59149ea729e4bd6e90315"},
    {0U,8242U,"f98c781199770238979ecd05d54d9c712d297eff184715a443c25cf90c02c4c7"},
    {0U,528U,"fcd802de0294d19711185915eaedd144626ec3508e53a78f753862addc625c7a"},
    {0U,528U,"9086270a36070bba5831d1abeb7d46f0af640befedcd8f871847b4b2338e8b67"},
    {0U,528U,"bd3130326c708f28c8918c7025f2e4a198a83db87bbe8f24300d1f18b8409195"},
    {0U,528U,"85d1700a316727277fb02e88664d70c78f54a44ab858fc30c27fc17d58251a3e"},
    {0U,528U,"823a414473e26034154e1947afc70cd83d410aac5fd7e66c2b6851a910a8d3f9"},
    {0U,689U,"97ac9e0bdabca80f292848daf08a6e9e411dc8f708e01ac2012aabc9cf36fd67"},
    {0U,689U,"d5764bb78b04ac32bb22d2779bae69566169f66388283cca2dbbe12e4674a29c"},
    {0U,689U,"9a2cdc8df50d7e2c15c1ba13eac526e2f35682a69c2918836a1995e0bffe1221"},
    {0U,384U,"7c1c1068253d18fe76d4ea3c95b2384065100da3bdd4e15323879fa849e88f6f"},
    {0U,8242U,"972f7d0f93e6f31435ba435c06194dd9bd3b719f480bbd3877cb4aa08a9b8ed8"},
    {0U,34432U,"de9f516e38d91457f90a5a5b51cd539415abdd5a691780c4ca663e6b474d4d5e"},
    {0U,384U,"696d35c3a63cd88e4ff5a4360f006c38c6cbdb3c52a5746dbebc421c1f17e225"},
    {0U,384U,"6494137937796845650c92126ce014432e4235297a2a574e7b66c155f9cb6b75"}
}};

[[nodiscard]] Bytes source(const RowSpec& row){
    Bytes out(row.logical);
    auto state=row.seed;
    for(auto& byte:out){state^=state<<13U;state^=state>>17U;state^=state<<5U;byte=static_cast<Byte>(state&255U);}
    return out;
}
[[nodiscard]] Bytes raw_wire(const RowSpec& row){
    const auto src=source(row);
    Bytes out(64U+src.size());
    ascii(out,"FZBCPU01");put(out,8U,4U,src.size());put(out,12U,4U,src.size());
    place(out,24U,hash(src));put(out,56U,4U,crc(src));put(out,60U,4U,crc(View{out}.first(60U)));
    place(out,64U,src);
    return out;
}
void repair_snapshot(Mutable frame){
    const auto dir=static_cast<std::size_t>(read(frame,24U,4U));
    place(frame,64U,hash(View{frame}.subspan(128U,dir)));
    place(frame,96U,hash(View{frame}.first(96U)));
}
[[nodiscard]] Bytes build_snapshot(std::size_t slots,std::uint64_t gen,const std::vector<RowSpec>& specs){
    std::vector<Bytes> wires;wires.reserve(specs.size());std::size_t payload=0U;std::uint64_t logical=0U;
    for(const auto& r:specs){wires.push_back(raw_wire(r));payload+=wires.back().size();logical+=r.logical;}
    Bytes out(128U+128U*specs.size()+payload);
    ascii(out,"FZBSNP01");put(out,8U,4U,1U);put(out,12U,4U,128U);put(out,16U,4U,slots);
    put(out,20U,4U,specs.size());put(out,24U,4U,128U*specs.size());put(out,28U,4U,payload);
    put(out,32U,4U,out.size());put(out,40U,8U,gen);put(out,48U,8U,logical);put(out,56U,8U,65536U+payload);
    std::size_t offset=0U;
    for(std::size_t i=0U;i<specs.size();++i){
        const auto& r=specs[i];const auto& w=wires[i];auto rr=Mutable{out}.subspan(128U+128U*i,128U);
        put(rr,0U,2U,r.index);put(rr,4U,4U,offset);put(rr,8U,4U,w.size());
        put(rr,12U,4U,r.logical);put(rr,16U,4U,r.logical);put(rr,24U,8U,r.revision);
        place(rr,32U,View{w}.subspan(24U,32U));
        const auto cut=(std::min)(std::size_t{65536U},w.size());
        place(rr,64U,hash(View{w}.first(cut)));place(rr,96U,hash(View{w}.subspan(cut)));
        place(out,128U+128U*specs.size()+offset,w);offset+=w.size();
    }
    repair_snapshot(out);
    return out;
}
struct Record {std::size_t index{};View row{},wire{};};
[[nodiscard]] std::vector<Record> records(View packet){
    const auto count=static_cast<std::size_t>(read(packet,20U,4U));
    const auto dir=static_cast<std::size_t>(read(packet,24U,4U));
    std::vector<Record> out;out.reserve(count);
    for(std::size_t i=0U;i<count;++i){
        const auto row=packet.subspan(128U+128U*i,128U);
        const auto index=static_cast<std::size_t>(read(row,0U,2U));
        const auto offset=static_cast<std::size_t>(read(row,4U,4U));
        const auto extent=static_cast<std::size_t>(read(row,8U,4U));
        out.push_back({index,row,packet.subspan(128U+dir+offset,extent)});
    }
    return out;
}
[[nodiscard]] const Record* find(const std::vector<Record>& rows,std::size_t index){
    const auto p=std::find_if(rows.begin(),rows.end(),[&](const Record& r){return r.index==index;});
    return p==rows.end()?nullptr:&*p;
}
void poison(Bytes& frame,std::size_t index){
    auto rows=records(frame);const auto* record=find(rows,index);check(record!=nullptr,"poison slot");
    const auto row_index=static_cast<std::size_t>(record-rows.data());
    auto rr=Mutable{frame}.subspan(128U+128U*row_index,128U);
    const auto offset=static_cast<std::size_t>(read(rr,4U,4U));
    auto wire=Mutable{frame}.subspan(128U+128U*rows.size()+offset,record->wire.size());
    wire[24U]^=Byte{1U};put(wire,60U,4U,crc(View{wire}.first(60U)));
    place(rr,32U,View{wire}.subspan(24U,32U));
    const auto cut=(std::min)(std::size_t{65536U},wire.size());
    place(rr,64U,hash(View{wire}.first(cut)));place(rr,96U,hash(View{wire}.subspan(cut)));
    repair_snapshot(frame);
}
[[nodiscard]] sn::Meta meta(View h){
    return {static_cast<std::uint32_t>(read(h,16U,4U)),static_cast<std::uint32_t>(read(h,20U,4U)),
            static_cast<std::uint32_t>(read(h,24U,4U)),static_cast<std::uint32_t>(read(h,28U,4U)),
            static_cast<std::uint32_t>(read(h,32U,4U)),read(h,40U,8U),read(h,48U,8U),read(h,56U,8U),
            digest(h,64U),digest(h,96U)};
}
[[nodiscard]] bool equals(View a,View b){
    return a.size()==b.size()&&(a.empty()||std::equal(a.begin(),a.end(),b.begin()));
}
[[nodiscard]] bool same_except_offset(View a,View b){
    return equals(a.first(4U),b.first(4U))&&equals(a.subspan(8U),b.subspan(8U));
}
void repair_delta(Mutable b,bool directory){
    if(directory){const auto dir=static_cast<std::size_t>(read(b,20U,4U));place(b,288U,hash(View{b}.subspan(384U,dir)));}
    place(b,352U,hash(View{b}.first(352U)));
}
struct RecipeRow {std::size_t slot{},kind{};View row{},wire{};};
[[nodiscard]] Bytes oracle_delta(View base,View result){
    const auto old=records(base),now=records(result);
    std::vector<RecipeRow> changes;
    std::size_t payload=0U;
    for(std::size_t slot=0U;slot<meta(base).slots;++slot){
        const auto* a=find(old,slot);const auto* b=find(now,slot);
        if(a==nullptr&&b==nullptr)continue;
        if(b==nullptr){changes.push_back({slot,3U,{},{}});continue;}
        if(a!=nullptr&&equals(a->wire,b->wire)){
            if(same_except_offset(a->row,b->row))continue;
            changes.push_back({slot,2U,b->row,{}});
        }else{changes.push_back({slot,1U,b->row,b->wire});payload+=b->wire.size();}
    }
    const auto dir=144U*changes.size();
    Bytes out(384U+dir+payload);
    ascii(out,"FZBDEL01");put(out,8U,2U,1U);put(out,10U,2U,384U);put(out,12U,2U,144U);
    put(out,16U,4U,changes.size());put(out,20U,4U,dir);put(out,24U,4U,payload);put(out,28U,4U,out.size());
    place(out,32U,base.first(128U));place(out,160U,result.first(128U));std::size_t offset=0U;
    for(std::size_t i=0U;i<changes.size();++i){
        const auto& c=changes[i];auto row=Mutable{out}.subspan(384U+144U*i,144U);
        put(row,0U,2U,c.slot);put(row,2U,1U,c.kind);put(row,4U,4U,offset);put(row,8U,4U,c.wire.size());
        place(row,12U,c.row);place(out,384U+dir+offset,c.wire);offset+=c.wire.size();
    }
    repair_delta(out,true);
    return out;
}
void witness(std::string_view id,View b){
    const auto p=std::find_if(witnesses.begin(),witnesses.end(),[&](const Witness& w){return w.id==id;});
    check(p!=witnesses.end()&&p->extent==b.size(),"fixture exact extent");
    std::size_t offset=0U;
    for(std::size_t i=0U;i<p->count;++i){
        const auto& ch=chunks[p->first+i];
        check(ch.offset==offset&&offset<=b.size()&&ch.extent==(std::min)(std::size_t{65536U},b.size()-offset)&&ch.extent>0U,
              "fixture chunk shape");
        check(hex(hash(b.subspan(offset,ch.extent)))==ch.digest,"fixture chunk bytes");offset+=ch.extent;
    }
    check(offset==b.size(),"fixture complete coverage");
}

struct Made {PairSpec spec;Bytes base,result,candidate;sn::Meta base_meta,result_meta;};
[[nodiscard]] Made make(PairSpec p){
    auto b=build_snapshot(p.base_slots,p.base_gen,rows_for(p.id,false));
    auto r=build_snapshot(p.result_slots,p.result_gen,rows_for(p.id,true));
    if(p.poison)poison(r,4U);
    witness(std::string(p.id)+":base",b);
    witness(std::string(p.id)+":result",r);
    const auto bm=meta(b),rm=meta(r);
    check(sn::inspect(b)==sn::Inspection{sn::Status::ok,bm}&&sn::inspect(r)==sn::Inspection{sn::Status::ok,rm},
          "independent raw snapshot declarations");
    Bytes candidate;
    if(p.expected==Status::ok||p.expected==Status::no_offer){
        candidate=oracle_delta(b,r);
        witness(std::string(p.id)+":candidate",candidate);
        check(candidate.size()==p.candidate&&read(candidate,16U,4U)==p.changes,"complete oracle candidate");
    }
    return {p,std::move(b),std::move(r),std::move(candidate),bm,rm};
}
void refused(const d::Measurement& value,Status status){
    check(value==d::Measurement{status},"typed measurement refusal");
    ++refusals;
}
void refused(const d::Publication& value,Status status){
    check(value==d::Publication{status},"typed publication refusal");
    ++refusals;
}
void refused(const d::Restoration& value,Status status){
    check(value.status==status&&!value.owner&&value.required_stage==0U&&value.child_stage==0U&&
          value.changes==0U&&value.rows==0U&&value.batches==0U,"typed restoration refusal");
    ++refusals;
}
void verify_owner(const st::StoreV1& owner,View result){
    const auto rows=records(result);
    const auto m=meta(result);
    const auto batches=(rows.size()+st::maximum_edits-1U)/st::maximum_edits;
    const auto gen=static_cast<std::uint64_t>(batches);
    const auto info=owner.observe();
    check(info==st::Info{st::Status::observed,true,false,gen,m.slots,m.occupied,m.logical,m.named_retained,st::maximum_retained},
          "fresh owner exact total");
    std::size_t next=0U;
    const std::atomic_bool stop{false};
    for(std::size_t i=0U;i<m.slots;++i){
        const auto slot=owner.slot_info(gen,i);
        if(next>=rows.size()||rows[next].index!=i){
            check(slot==st::SlotInfo{st::Status::empty},"exact fresh empty slot");
            continue;
        }
        const auto& r=rows[next];
        const codec::Meta want{static_cast<std::uint32_t>(read(r.row,12U,4U)),
                               static_cast<std::uint32_t>(read(r.row,16U,4U)),
                               static_cast<codec::Codec>(read(r.row,20U,4U)),digest(r.row,32U)};
        const auto revision=static_cast<std::uint64_t>(next/st::maximum_edits+1U);
        check(slot==st::SlotInfo{st::Status::observed,i,revision,want,r.wire.size()},"fresh independent revision and wire");
        Bytes wire(r.wire.size()),logical(want.logical);
        check(owner.export_wire(gen,i,wire,info.named_retained,stop)==st::Status::exported&&equals(wire,r.wire),
              "fresh cold owner whole wire");
        ++exports;
        check(owner.read_into(gen,i,0U,logical,info.named_retained+codec::decode_named+logical.size(),stop)==st::Status::restored&&
              equals(logical,r.wire.subspan(64U)),"fresh owner separate raw byte read");
        ++full_reads;++next;
    }
    check(next==rows.size(),"fresh all occupied");
}
void valid_case(const Made& f){
    const std::atomic_bool stop{false},stopped{true};
    const auto& p=f.spec;
    const auto measurement=d::measure(f.base,f.base_meta,f.result,f.result_meta,stop);
    if(p.expected!=Status::ok){
        refused(measurement,p.expected);
        Bytes out(31U,Byte{0xa5});const auto before=out;
        refused(d::encode_into(f.base,f.base_meta,f.result,f.result_meta,out,d::maximum_encode_apply,stop),p.expected);
        check(out==before,"no offer or invalid pair unchanged");
        if(p.expected==Status::no_offer)++nooffers;
        else ++shape_refused;
        return;
    }
    ++offers;
    check(measurement==d::Measurement{Status::ok,p.candidate,p.stage,p.changes},"exact complete price and stage");
    check(p.candidate<f.result.size()&&p.stage==d::fixed_named+f.base.size()+f.result.size()+f.candidate.size()&&
          p.restore==p.stage+d::child_restore_bound,"strict full envelope and complete named charge");
    Bytes out(p.candidate,Byte{0xa5}),restored(f.result.size(),Byte{0x5a});
    const auto before=out,old_result=restored;
    refused(d::encode_into(f.base,f.base_meta,f.result,f.result_meta,out,p.stage-1U,stop),Status::staging_quota);
    refused(d::encode_into(f.base,f.base_meta,f.result,f.result_meta,Mutable{out}.first(out.size()-1U),p.stage,stop),Status::extent);
    refused(d::encode_into(f.base,f.base_meta,f.result,f.result_meta,out,p.stage,stopped),Status::cancelled);
    check(out==before,"encode refusal unchanged");
    auto written=d::encode_into(f.base,f.base_meta,f.result,f.result_meta,out,p.stage,stop);
    check(written==d::Publication{Status::ok,f.result_meta,p.candidate,p.stage,p.changes}&&out==f.candidate,
          "exact independent canonical delta");
    witness(std::string(p.id)+":candidate",out);
    check(d::encode_into(f.base,f.base_meta,f.result,f.result_meta,out,p.stage+1U,stop)==written&&out==f.candidate,
          "encode exact-plus-one repeat");
    refused(d::apply_into(f.base,f.base_meta,out,f.result_meta,restored,p.stage-1U,stop),Status::staging_quota);
    refused(d::apply_into(f.base,f.base_meta,out,f.result_meta,Mutable{restored}.first(restored.size()-1U),p.stage,stop),Status::extent);
    refused(d::apply_into(f.base,f.base_meta,out,f.result_meta,restored,p.stage,stopped),Status::cancelled);
    check(restored==old_result,"apply refusal unchanged");
    const auto applied=d::apply_into(f.base,f.base_meta,out,f.result_meta,restored,p.stage,stop);
    check(applied==d::Publication{Status::ok,f.result_meta,f.result.size(),p.stage,p.changes}&&restored==f.result,
          "full canonical result");
    witness(std::string(p.id)+":result",restored);
    check(d::apply_into(f.base,f.base_meta,out,f.result_meta,restored,p.stage+1U,stop)==applied&&restored==f.result,
          "apply exact-plus-one repeat");
    refused(d::restore_from_delta(f.base,f.base_meta,out,f.result_meta,st::maximum_retained,p.restore-1U,stop),Status::staging_quota);
    refused(d::restore_from_delta(f.base,f.base_meta,out,f.result_meta,st::maximum_retained,p.restore,stopped),Status::cancelled);
    if(f.result_meta.named_retained>st::fixed_named){
        refused(d::restore_from_delta(f.base,f.base_meta,out,f.result_meta,
                                     static_cast<std::size_t>(f.result_meta.named_retained-1U),p.restore,stop),Status::retained_quota);
    }
    auto recovered=d::restore_from_delta(f.base,f.base_meta,out,f.result_meta,st::maximum_retained,p.restore,stop);
    if(p.cold_refused){
        refused(recovered,Status::owner_decode);
        ++cold_refused;
    }else{
        check(recovered.status==Status::ok&&recovered.owner&&recovered.required_stage==p.restore&&
              recovered.child_stage<=d::child_restore_bound&&recovered.changes==p.changes&&
              recovered.rows==f.result_meta.occupied&&
              recovered.batches==(f.result_meta.occupied+st::maximum_edits-1U)/st::maximum_edits,"fresh cold result");
        ++cold;
        verify_owner(*recovered.owner,restored);
        auto plus=d::restore_from_delta(f.base,f.base_meta,out,f.result_meta,st::maximum_retained,p.restore+1U,stop);
        check(plus.status==Status::ok&&plus.owner&&plus.owner.get()!=recovered.owner.get()&&plus.required_stage==p.restore,
              "separate exact-plus-one fresh owner");
        check(plus.owner->observe()==recovered.owner->observe(),"fresh owner complete repeated observation");
    }
}
[[nodiscard]] Bytes changed_delta(const Made& f,const Mutation& m){
    Bytes out=f.candidate;
    for(std::size_t i=0U;i<m.count;++i){
        const auto& op=m.edits[i];
        switch(op.kind){
        case MutationKind::set:put(out,op.offset,op.width,op.value);break;
        case MutationKind::xor_byte:check(op.offset<out.size()&&op.value<=255U,"xor range");out[op.offset]^=static_cast<Byte>(op.value);break;
        case MutationKind::slice:check(op.value<=out.size(),"slice range");out.resize(static_cast<std::size_t>(op.value));break;
        case MutationKind::append:out.resize(out.size()+static_cast<std::size_t>(op.value));break;
        case MutationKind::base_wire:{
            const auto rs=records(f.base);const auto* row=find(rs,static_cast<std::size_t>(op.value));check(row!=nullptr,"copy base wire fixture");
            place(out,op.offset,row->wire);break;
        }
        }
    }
    if(m.repair_result_header)place(out,256U,hash(View{out}.subspan(160U,96U)));
    if(m.repair_header)repair_delta(out,m.repair_dir);
    return out;
}
void malformed_case(const std::vector<Made>& all,const Mutation& mutation){
    const auto locate=[&](std::string_view id)->const Made&{
        const auto p=std::find_if(all.begin(),all.end(),[&](const Made& f){return f.spec.id==id;});
        check(p!=all.end(),"known malformed base");return *p;
    };
    const auto& f=locate(mutation.base_id);
    Bytes delta=changed_delta(f,mutation),base=f.base;
    witness(std::string(mutation.id)+":malformed",delta);
    auto eb=mutation.expected_base.empty()?f.base_meta:locate(mutation.expected_base).base_meta;
    auto er=mutation.embedded_result?meta(View{delta}.subspan(160U,128U)):
            mutation.expected_result.empty()?f.result_meta:locate(mutation.expected_result).result_meta;
    if(mutation.base_corrupt){base[0U]^=Byte{1U};witness(std::string(mutation.id)+":base",base);}
    check(er.total<=sn::maximum_manifest,"bounded malformed output fixture");
    Bytes out(er.total,Byte{0x3c});const auto before=out;
    const std::atomic_bool stop{false};
    refused(d::apply_into(base,eb,delta,er,out,d::maximum_encode_apply,stop),mutation.expected);
    check(out==before,"malformed output unchanged");
    refused(d::restore_from_delta(base,eb,delta,er,st::maximum_retained,d::maximum_restore,stop),mutation.expected);
    ++malformed;
}
void aliases(const Made& f){
    auto base=f.base;const auto before=base;
    std::atomic_bool stop{false};
    refused(d::measure(base,f.base_meta,base,f.base_meta,stop),Status::alias);
    refused(d::encode_into(base,f.base_meta,f.result,f.result_meta,base,d::maximum_encode_apply,stop),Status::alias);
    refused(d::apply_into(base,f.base_meta,f.candidate,f.result_meta,base,d::maximum_encode_apply,stop),Status::alias);
    refused(d::apply_into(f.base,f.base_meta,f.candidate,f.result_meta,
                         std::as_writable_bytes(std::span<std::atomic_bool>{&stop,1U}),d::maximum_encode_apply,stop),Status::alias);
    refused(d::restore_from_delta(base,f.base_meta,base,f.result_meta,st::maximum_retained,d::maximum_restore,stop),Status::alias);
    check(base==before&&!stop.load(),"alias unchanged");
}
#if defined(FLITZ_PRIVATE_V1_DELTA_TEST_PROBE)
void injected(const Made& f){
    namespace probe=d::fixture;
    namespace snapshot_probe=sn::fixture;
    std::atomic_bool stop{false};
    const auto& p=f.spec;
    Bytes delta(f.candidate.size(),Byte{0x2a}),result(f.result.size(),Byte{0x3a});
    const auto before_delta=delta,before_result=result;
    probe::arm(1U,nullptr);
    refused(d::encode_into(f.base,f.base_meta,f.result,f.result_meta,delta,p.stage,stop),Status::allocation);
    check(probe::observe().allocations==1U&&delta==before_delta,"delta writer private allocation fault");
    probe::clear();++allocation_faults;
    probe::arm(1U,nullptr);
    refused(d::apply_into(f.base,f.base_meta,f.candidate,f.result_meta,result,p.stage,stop),Status::allocation);
    check(probe::observe().allocations==1U&&result==before_result,"delta apply private allocation fault");
    probe::clear();++allocation_faults;
    probe::arm(1U,nullptr);
    refused(d::restore_from_delta(f.base,f.base_meta,f.candidate,f.result_meta,st::maximum_retained,p.restore,stop),Status::allocation);
    check(probe::observe().allocations==1U,"delta restore private allocation fault");
    probe::clear();++allocation_faults;
    snapshot_probe::arm(1U,nullptr,nullptr,nullptr);
    refused(d::restore_from_delta(f.base,f.base_meta,f.candidate,f.result_meta,st::maximum_retained,p.restore,stop),Status::allocation);
    check(snapshot_probe::observe().allocations==1U,"late child snapshot scratch allocation fault");
    snapshot_probe::clear();++allocation_faults;
    std::atomic_bool late_encode{false};
    probe::arm(0U,&late_encode);
    refused(d::encode_into(f.base,f.base_meta,f.result,f.result_meta,delta,p.stage,late_encode),Status::cancelled);
    check(delta==before_delta&&late_encode.load()&&probe::observe().stop_injected,"late encode stop unchanged");
    probe::clear();
    std::atomic_bool late_apply{false};
    probe::arm(0U,&late_apply);
    refused(d::apply_into(f.base,f.base_meta,f.candidate,f.result_meta,result,p.stage,late_apply),Status::cancelled);
    check(result==before_result&&late_apply.load()&&probe::observe().stop_injected,"late apply stop unchanged");
    probe::clear();
    std::atomic_bool late_restore{false};
    probe::arm(0U,&late_restore);
    refused(d::restore_from_delta(f.base,f.base_meta,f.candidate,f.result_meta,st::maximum_retained,p.restore,late_restore),Status::cancelled);
    check(late_restore.load()&&probe::observe().stop_injected,"late private child restore stop no owner");
    probe::clear();
}
#endif
} // namespace
int main(){
    try{
        std::vector<Made> all;all.reserve(pairs.size());
        for(const auto& p:pairs){all.push_back(make(p));valid_case(all.back());}
        for(const auto& m:mutations)malformed_case(all,m);
        const auto found=std::find_if(all.begin(),all.end(),[](const Made& f){return f.spec.id=="RV1";});
        check(found!=all.end(),"known alias fixture");aliases(*found);
#if defined(FLITZ_PRIVATE_V1_DELTA_TEST_PROBE)
        injected(*found);constexpr auto profile="PROBE";
#else
        constexpr auto profile="NORMAL";
#endif
        check(offers==10U&&nooffers==6U&&shape_refused==5U&&cold==9U&&cold_refused==1U&&malformed==57U,
              "fixed pair and malformed census");
        std::cout << "PRIVATE_V1_SPARSE_DELTA_PASS profile=" << profile
                  << " pairs=21 offers=" << offers << " no_offer=" << nooffers << " shape_refused=" << shape_refused
                  << " cold=" << cold << " cold_refused=" << cold_refused << " malformed=" << malformed
                  << " full_reads=" << full_reads << " exports=" << exports << " refusals=" << refusals
                  << " allocation_faults=" << allocation_faults << " checks=" << checks
                  << " full_wire=YES fresh_owner=YES persistence=NO driver=NO gpu=NO product=NO\n";
        return 0;
    }catch(const std::exception& e){std::cerr << "PRIVATE_V1_SPARSE_DELTA_HOLD " << e.what() << '\n';return 1;}
}
