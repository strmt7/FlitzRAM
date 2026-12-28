// Original independent manifest/fixture builder, closed directed controls. No file/provider/device.
#include "snapshot_manifest_v1.hpp"
#include "../owned_clean_phrase/owned_v2_sha256.hpp"
#if defined(FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE)
#include "snapshot_manifest_v1_test_probe.hpp"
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
#include <utility>
#include <vector>

namespace {
namespace sn=flitz::research::private_v1_snapshot;
namespace st=flitz::research::private_v1_store;
namespace codec=flitz::codec::v1;
namespace sha=flitz::research::app_owned_v2::digest;
using Byte=codec::Byte;
using Bytes=std::vector<Byte>;
using View=codec::View;
using Mutable=codec::Mutable;
using Status=sn::Status;
constexpr auto cap=sn::maximum_stage;
std::size_t checks=0U,valid=0U,malformed=0U,full_reads=0U,exports=0U,restores=0U,refusals=0U,faults=0U;
void check(bool v,const char* why) {if(!v) throw std::logic_error(why);++checks;}
void refused(const sn::RestoreResult& v,Status expected) {
    check(v.status==expected && !v.owner && v.required_stage==0U && v.rows==0U && v.batches==0U,"restore refusal zero");
    ++refusals;
}
void refused(const sn::ExportResult& v,Status expected) {
    check(v==sn::ExportResult{expected},"export refusal zero");++refusals;
}
[[nodiscard]] codec::Digest hash(View b) {
    const auto d=sha::sha256(b);
    check(d.has_value(),"bounded SHA helper");
    return *d;
}
[[nodiscard]] std::string hex(const codec::Digest& digest) {
    constexpr std::string_view digits="0123456789abcdef";
    std::string s;s.reserve(64U);
    for(const auto b:digest){const auto v=std::to_integer<unsigned>(b);s.push_back(digits[v>>4U]);s.push_back(digits[v&15U]);}
    return s;
}
[[nodiscard]] std::uint32_t crc(View b) noexcept {
    std::uint32_t state=0xffffffffU;
    for(const auto c:b) {
        state^=std::to_integer<std::uint32_t>(c);
        for(unsigned j=0U;j<8U;++j) state=(state>>1U)^((state&1U)?0x82f63b78U:0U);
    }
    return state^0xffffffffU;
}
void put(Mutable b,std::size_t at,std::size_t width,std::uint64_t value) {
    check(at<=b.size() && width<=b.size()-at && width<=8U,"oracle write extent");
    for(std::size_t i=0U;i<width;++i){b[at+i]=static_cast<Byte>(value&255U);value>>=8U;}
    check(value==0U,"oracle width");
}
[[nodiscard]] std::uint64_t get(View b,std::size_t at,std::size_t width) {
    check(at<=b.size() && width<=b.size()-at && width<=8U,"oracle read extent");
    std::uint64_t v=0U;for(std::size_t i=width;i>0U;--i)v=(v<<8U)|std::to_integer<std::uint64_t>(b[at+i-1U]);
    return v;
}
void digest_put(Mutable b,std::size_t at,const codec::Digest& d) {
    check(at<=b.size() && d.size()<=b.size()-at,"oracle digest extent");
    std::copy(d.begin(),d.end(),b.begin()+static_cast<std::ptrdiff_t>(at));
}
[[nodiscard]] codec::Digest digest_get(View b,std::size_t at) {
    codec::Digest d{};
    check(at<=b.size() && d.size()<=b.size()-at,"oracle digest read");
    std::copy_n(b.begin()+static_cast<std::ptrdiff_t>(at),d.size(),d.begin());return d;
}
void magic_put(Mutable b,std::string_view m) {
    check(m.size()==8U && b.size()>=8U,"oracle magic");
    for(std::size_t i=0U;i<m.size();++i)b[i]=static_cast<Byte>(static_cast<unsigned char>(m[i]));
}
[[nodiscard]] Bytes source(std::size_t n,std::uint32_t seed) {
    Bytes b(n);auto v=seed;
    for(auto& c:b){v^=v<<13U;v^=v>>17U;v^=v<<5U;c=static_cast<Byte>(v&255U);}return b;
}
struct RawSpec {std::size_t index{},n{};std::uint32_t seed{};std::uint64_t revision{};};
struct Row {std::size_t index{};std::uint64_t revision{};codec::Meta meta{};Bytes wire{},source{};};
[[nodiscard]] Row raw(RawSpec s) {
    auto input=source(s.n,s.seed);const auto d=hash(input);
    Bytes wire(codec::fixed+input.size());magic_put(wire,"FZBCPU01");
    put(wire,8U,4U,input.size());put(wire,12U,4U,input.size());
    digest_put(wire,24U,d);put(wire,56U,4U,crc(input));put(wire,60U,4U,crc(View{wire}.first(60U)));
    std::copy(input.begin(),input.end(),wire.begin()+static_cast<std::ptrdiff_t>(codec::fixed));
    const auto n=static_cast<std::uint32_t>(input.size());
    return {s.index,s.revision,{n,n,codec::Codec::raw,d},std::move(wire),std::move(input)};
}
struct Fixture {std::string_view id;std::size_t slots{};std::uint64_t generation{};std::size_t extent{};};
constexpr std::array<Fixture,9U> fixtures{{
    {"E0",1U,0ULL,128U},
    {"E1",256U,17ULL,128U},
    {"T1",1U,1ULL,321U},
    {"M1",256U,18446744073709551615ULL,65856U},
    {"S8",16U,9ULL,3167U},
    {"S9",256U,29ULL,8371U},
    {"F256",256U,32ULL,49791U},
    {"CH3",8U,14ULL,197185U},
    {"ALT",1U,1ULL,321U}
}};
[[nodiscard]] std::vector<RawSpec> rows_for(std::string_view id) {
    if (id=="T1") return {{0U,1U,340931501U,1ULL}};
    if (id=="M1") return {{255U,65536U,1541537817U,18446744073709551615ULL}};
    if (id=="S8") return {{0U,2U,272773265U,1ULL},{1U,19U,272773266U,2ULL},{3U,65U,272773267U,3ULL},{5U,257U,272773268U,4ULL},{7U,513U,272773269U,5ULL},{9U,9U,272773270U,6ULL},{12U,511U,272773271U,7ULL},{15U,127U,272773272U,8ULL}};
    if (id=="S9") return {{0U,1U,1345622961U,1ULL},{4U,17U,1345622962U,2ULL},{8U,257U,1345622963U,3ULL},{17U,511U,1345622964U,4ULL},{31U,1024U,1345622965U,5ULL},{63U,65U,1345622966U,6ULL},{91U,4096U,1345622967U,7ULL},{127U,513U,1345622968U,8ULL},{255U,31U,1345622969U,9ULL}};
    if (id=="CH3") return {{0U,65472U,1596183712U,1ULL},{4U,65473U,1596183713U,2ULL},{7U,65536U,1596183714U,14ULL}};
    if (id=="ALT") return {{0U,1U,340931502U,1ULL}};
    if (id=="F256") {
        std::vector<RawSpec> out;out.reserve(256U);
        for(std::size_t i=0U;i<256U;++i)out.push_back({i,1U+i%3U,0x6a2f0001U+static_cast<std::uint32_t>(i),static_cast<std::uint64_t>(1U+i/8U)});
        return out;
    }
    check(id=="E0" || id=="E1","unknown fixture");return {};
}
[[nodiscard]] Bytes build(std::size_t slots,std::uint64_t generation,const std::vector<Row>& rows) {
    std::size_t payload=0U,logical=0U;
    for(const auto& r:rows){payload+=r.wire.size();logical+=r.source.size();}
    const auto dir=128U*rows.size(),start=128U+dir;
    Bytes b(start+payload);
    magic_put(b,"FZBSNP01");put(b,8U,4U,1U);put(b,12U,4U,128U);put(b,16U,4U,slots);
    put(b,20U,4U,rows.size());put(b,24U,4U,dir);put(b,28U,4U,payload);put(b,32U,4U,b.size());
    put(b,40U,8U,generation);put(b,48U,8U,logical);put(b,56U,8U,65536U+payload);
    std::size_t count=0U,offset=0U;
    for(const auto& r:rows) {
        auto row=Mutable{b}.subspan(128U+128U*count,128U);
        put(row,0U,2U,r.index);put(row,4U,4U,offset);put(row,8U,4U,r.wire.size());
        put(row,12U,4U,r.meta.logical);put(row,16U,4U,r.meta.body);
        put(row,20U,4U,static_cast<std::uint32_t>(r.meta.codec));put(row,24U,8U,r.revision);
        digest_put(row,32U,r.meta.digest);
        const auto split=(std::min)(std::size_t{65536U},r.wire.size());
        digest_put(row,64U,hash(View{r.wire}.first(split)));digest_put(row,96U,hash(View{r.wire}.subspan(split)));
        std::copy(r.wire.begin(),r.wire.end(),b.begin()+static_cast<std::ptrdiff_t>(start+offset));
        offset+=r.wire.size();++count;
    }
    digest_put(b,64U,hash(View{b}.subspan(128U,dir)));digest_put(b,96U,hash(View{b}.first(96U)));
    return b;
}
[[nodiscard]] sn::Meta meta_for(View bytes) {
    return {static_cast<std::uint32_t>(get(bytes,16U,4U)),static_cast<std::uint32_t>(get(bytes,20U,4U)),
            static_cast<std::uint32_t>(get(bytes,24U,4U)),static_cast<std::uint32_t>(get(bytes,28U,4U)),
            static_cast<std::uint32_t>(get(bytes,32U,4U)),get(bytes,40U,8U),get(bytes,48U,8U),get(bytes,56U,8U),
            digest_get(bytes,64U),digest_get(bytes,96U)};
}
struct Witness {std::string_view id;std::size_t extent{};std::string_view digest;};
constexpr std::array<Witness,59U> witnesses{{
    {"E0",128U,"d8666fca4eb058611dddd839dc7690eea2fc36c2f80058799eba4a412df47b2d"},
    {"E1",128U,"9da3c5bc7f99183a214cd0c3ea088428f8aa3ba3f85c8c2f029d0cb484e18610"},
    {"T1",321U,"088c073ba2c097731f4b2d662ee352de928ee3b2b60e0c47b2d189f30709b1f2"},
    {"M1",65536U,"1b1d737f984fad6b533752d0ff1de18c17d240f0eeb7a6306535deee42968417"},
    {"M1",320U,"f70d93796babceea69072e85d487f79c12ed1a45ba5751be7c439894d93d06a4"},
    {"S8",3167U,"94a516bd13906b51ebfc21814089d4678b60be3c9132f5c28603b66eed90064f"},
    {"S9",8371U,"cd80b71929f6fc61a8cb48b1393eee2e9a7b9a2ec58eec5471511fbce373dc6b"},
    {"F256",49791U,"e6c37de74edd532e109cba359265958ddf218f2886562a84356acaa62a4c5b3b"},
    {"CH3",65536U,"1cb6d7c5de2fabb55b50a812150a5f5ee4364738a0808ae64c7e76fe5d36eb25"},
    {"CH3",65536U,"8baea0e0f2cb9e0073af37c6cfabc6963f385158a825044fa89f1025f1fc4e86"},
    {"CH3",65536U,"014b114c38c909d29f06d3dbece96136b5c685eb3ea8f068f09757ee4ea768fb"},
    {"CH3",577U,"bda15310d5cf9cb7fca003b64c6442d8299cf0bb8ee743b8d8896eefcd59d7b9"},
    {"ALT",321U,"214d25e604eb11b08f3a738a5e58d74437cd479e3e17a5d79d7f8e9b58ed078a"},
    {"short127",127U,"404f0a068b26573e27b6bd697ec4e08edbeaa225043b8830657a196e73679cdf"},
    {"trunc1",320U,"e5c3525102a4bd2be8baae0ff0554d49d0956c595e56dd2360b47ac98593da48"},
    {"append1",322U,"49992555068d0d7ea0fbd0c3163b1f032f6c87a791f79b6179992aa676232880"},
    {"magic",321U,"72d0e16820303183a5bd8e8cfba808523b505c16f57fe237146ba06ca9825639"},
    {"version",321U,"ec1eb6619b1cf15ded1d3e3ce035bb3a469e5d150b90d75460e40b4ff6bae874"},
    {"hdr_size",321U,"1dc47513a4f229262d81dcdb815d9633cf8bb5e3d7a4b3b6570b4d0faaa4dfb6"},
    {"reserved",321U,"b4897d650a1a82a4f887d8d957f2473f6c1c373ed75903d960b341d47a09c834"},
    {"slots0",321U,"90b8033db47f48523f5e7be50aa34cb4f70b9ae6b647364d3adcf0db65ded27e"},
    {"slots257",321U,"e7e17b34a86793ed4da4130d4e40e434c9244d73021c06ff46f6af9a8b1ccc2d"},
    {"count2",321U,"8fc721af7045c773cda77c01d109b81b031d323a4e918dc1f847678b3ef1e43a"},
    {"dir_127",321U,"08a8a07a32eab941f5f5e47968f594478de9881b0a4c283023b30394abd68147"},
    {"payload_zero",321U,"b8dced0c498921231fae999d95c744012f5a873dd54af9c991527e3f55b3f346"},
    {"payload_max",321U,"6c14b32225700a7fee094193d07bb9ab99954c3432a8cace300121a3f49d3c7d"},
    {"total_wrap",321U,"aad29ed66a9cff893810c11f48b3f2470b160ac6804c1dd79ada62f7ab67ef7a"},
    {"named_wrong",321U,"9240cae15f616cf32e7f327126351abfe4b73491cfffd02b3e20054f84ff4e28"},
    {"gen_zero",321U,"b4d6c13f9100fec4216f50ca3b9b75536087213437b5c62a6cde693b019e3aa4"},
    {"logical_wrong",321U,"98c597f3632877fdcf888db998ffd558e467c2f86e55ebeced47e18e27241f88"},
    {"header_hash",321U,"52ca8f58e3bf2fbac4b79150ce8e7505a4940eec43d6665ae5fb43e0f12a1cea"},
    {"directory_hash",321U,"9a409d292e40261ee5b78c25c28ade21d0279c31de95db5ebd5c09acddc0a9ef"},
    {"directory_body",321U,"ccd7e98625569326cab17ab5040e26c1a30af4b4048698ff8e4d427dd55703bf"},
    {"row_reserved",321U,"70a68d6d4e2a8bb6fb76bd41d5045222d534ada86d417bdbea8e5204b3a40ed2"},
    {"row_outside",321U,"06eeff711ae0e8cb7ba3dd826498f05ee9a55f6493a6cc22e3d2d1836e22c33a"},
    {"duplicate",3167U,"19f8bef5efe4d8d284a4e2a3d1f6101fcae63cfdb5e7c8755d6843f07005f5ef"},
    {"descending",3167U,"449a065a3edb44ff0e4005288434b2b843952daab19f2e287eb64695c40f074e"},
    {"rev_zero",321U,"c9788249f6dc4437b5956b151f1ffa2e4fc144472c4c8f536bf9438312100bbc"},
    {"rev_future",321U,"e2dff8bddb5d384ce6813d00674440258a4696f520026dac0710cfc5d26558e3"},
    {"logical0",321U,"7c22d73ed81f36396de20bdbcc7bb600430fd17f44d25fa85dd582c498985779"},
    {"logical65537",321U,"9959e8bfb14ab9644f920283b77b8411e0453d06b8e37dd82f4a93631d6fe0e1"},
    {"body0",321U,"ad7b5b975a2c30afcd5ebb05f83651714bf7be64ecaa910ee398f3855a13cff5"},
    {"bodygt",321U,"552b61ba20fd6c3e262a2b6b99d73793af9cbe5d62266860c4093703e93049cb"},
    {"codec6",321U,"8c4ffcfde0b16e8b4458f3a529fe450fcce331214add0b004e47321f5e424cff"},
    {"wire64",321U,"6f2ed3d782039613a57da7246db5455fb69d107662890a5f24ee49582f247405"},
    {"wire65601",65536U,"f9724e5dbc823e628eaf67eef44f5a5a56b53fab45a2b1d507347f0bdaab3f27"},
    {"wire65601",320U,"f70d93796babceea69072e85d487f79c12ed1a45ba5751be7c439894d93d06a4"},
    {"first_gap",321U,"6cd05fcb669d0a44ab2c1c51ed51214d94d1e23f6020ececd1ef399a7b15a7eb"},
    {"second_overlap",3167U,"29862035d495e4ccce8cfd4a3d7e6334a4906da87ccc522ae86e6724406aef09"},
    {"offset_wrap",3167U,"7e7d2f402c2c24b5cdcdfeb4129c30eaf25e3e88c0918cffd3522ab2d82388a9"},
    {"chunk_first",321U,"5d18a503d7c55512e92cf99c8122e8a6ab8610d71a5210a57791fb645e6b6314"},
    {"chunk_tail_zero",321U,"f018e51df76daef2a5848922046b1f392519140bd1fa0025704cea0c38064efb"},
    {"chunk_tail_max",65536U,"6e44ea1db35aaedba88e0658f65430687948f8960c3106be00baf7dc4b0e2593"},
    {"chunk_tail_max",320U,"f70d93796babceea69072e85d487f79c12ed1a45ba5751be7c439894d93d06a4"},
    {"source_meta",321U,"4fd1c612140379878ee9cd04ffb11647c4479b58ee5391788a246274bf8264f8"},
    {"wire_body_chunk",321U,"3d8faee795de24c3ee70b9bda87749189bcb28acec26bb6d72a365c59fc9bfcf"},
    {"wire_body_crc",321U,"9e609c746696e7330ae98b1fc79251d6b448786793715c85333f65ad6972ac25"},
    {"wire_header_crc",321U,"4e14f7859315ba75e262a5820f1efad4f61bdea0ddc7417f4d63f3f08e8cd0d0"},
    {"wire_magic",321U,"b663ec62bc9017a7985e71aa80ec5cf560fa779c277896630a36069105bcf63b"}
}};
void witness(std::string_view id,View b,std::size_t expected) {
    check(b.size()==expected,"pre-result exact snapshot extent");
    std::size_t at=0U;
    for(const auto& w:witnesses) {
        if(w.id!=id) continue;
        check(at<=b.size() && w.extent>0U && w.extent==(std::min)(std::size_t{65536U},b.size()-at),"chunk witness geometry");
        check(hex(hash(b.subspan(at,w.extent)))==w.digest,"exact snapshot chunk identity");
        at+=w.extent;
    }
    check(at==b.size(),"all chunk witness bytes");
}
enum class MutationKind {slice,append,set_value,bit_xor,wire_xor};
enum class Repair {none,header,both};
struct MutSpec {
    std::string_view id,base;
    MutationKind kind{};
    std::size_t offset{},width{};
    std::uint64_t value{};
    std::size_t n{},row{};
    bool rehash_wire{};
    Repair repair{};
    Status expected{};
    std::size_t extent{};
};
constexpr std::array<MutSpec,45U> mutations{{
    {"short0","T1",MutationKind::slice,0U,0U,0ULL,0U,0U,false,Repair::none,Status::extent,0U},
    {"short127","T1",MutationKind::slice,0U,0U,0ULL,127U,0U,false,Repair::none,Status::extent,127U},
    {"trunc1","T1",MutationKind::slice,0U,0U,0ULL,320U,0U,false,Repair::none,Status::geometry,320U},
    {"append1","T1",MutationKind::append,0U,0U,0ULL,1U,0U,false,Repair::none,Status::geometry,322U},
    {"magic","T1",MutationKind::bit_xor,0U,0U,1ULL,0U,0U,false,Repair::none,Status::magic,321U},
    {"version","T1",MutationKind::set_value,8U,4U,2ULL,0U,0U,false,Repair::both,Status::version,321U},
    {"hdr_size","T1",MutationKind::set_value,12U,4U,127ULL,0U,0U,false,Repair::both,Status::version,321U},
    {"reserved","T1",MutationKind::set_value,36U,4U,1ULL,0U,0U,false,Repair::both,Status::reserved,321U},
    {"slots0","T1",MutationKind::set_value,16U,4U,0ULL,0U,0U,false,Repair::both,Status::geometry,321U},
    {"slots257","T1",MutationKind::set_value,16U,4U,257ULL,0U,0U,false,Repair::both,Status::geometry,321U},
    {"count2","T1",MutationKind::set_value,20U,4U,2ULL,0U,0U,false,Repair::none,Status::geometry,321U},
    {"dir_127","T1",MutationKind::set_value,24U,4U,127ULL,0U,0U,false,Repair::none,Status::geometry,321U},
    {"payload_zero","T1",MutationKind::set_value,28U,4U,0ULL,0U,0U,false,Repair::both,Status::geometry,321U},
    {"payload_max","T1",MutationKind::set_value,28U,4U,4294967295ULL,0U,0U,false,Repair::none,Status::geometry,321U},
    {"total_wrap","T1",MutationKind::set_value,32U,4U,4294967295ULL,0U,0U,false,Repair::both,Status::geometry,321U},
    {"named_wrong","T1",MutationKind::set_value,56U,8U,65536ULL,0U,0U,false,Repair::both,Status::geometry,321U},
    {"gen_zero","T1",MutationKind::set_value,40U,8U,0ULL,0U,0U,false,Repair::both,Status::geometry,321U},
    {"logical_wrong","T1",MutationKind::set_value,48U,8U,2ULL,0U,0U,false,Repair::both,Status::geometry,321U},
    {"header_hash","T1",MutationKind::bit_xor,96U,0U,1ULL,0U,0U,false,Repair::none,Status::header_digest,321U},
    {"directory_hash","T1",MutationKind::bit_xor,64U,0U,1ULL,0U,0U,false,Repair::header,Status::directory_digest,321U},
    {"directory_body","T1",MutationKind::bit_xor,130U,0U,1ULL,0U,0U,false,Repair::none,Status::directory_digest,321U},
    {"row_reserved","T1",MutationKind::set_value,130U,2U,1ULL,0U,0U,false,Repair::both,Status::row_reserved,321U},
    {"row_outside","T1",MutationKind::set_value,128U,2U,1ULL,0U,0U,false,Repair::both,Status::row_order,321U},
    {"duplicate","S8",MutationKind::set_value,256U,2U,0ULL,0U,0U,false,Repair::both,Status::row_order,3167U},
    {"descending","S8",MutationKind::set_value,384U,2U,0ULL,0U,0U,false,Repair::both,Status::row_order,3167U},
    {"rev_zero","T1",MutationKind::set_value,152U,8U,0ULL,0U,0U,false,Repair::both,Status::row_revision,321U},
    {"rev_future","T1",MutationKind::set_value,152U,8U,2ULL,0U,0U,false,Repair::both,Status::row_revision,321U},
    {"logical0","T1",MutationKind::set_value,140U,4U,0ULL,0U,0U,false,Repair::both,Status::row_extent,321U},
    {"logical65537","T1",MutationKind::set_value,140U,4U,65537ULL,0U,0U,false,Repair::both,Status::row_extent,321U},
    {"body0","T1",MutationKind::set_value,144U,4U,0ULL,0U,0U,false,Repair::both,Status::row_extent,321U},
    {"bodygt","T1",MutationKind::set_value,144U,4U,2ULL,0U,0U,false,Repair::both,Status::row_extent,321U},
    {"codec6","T1",MutationKind::set_value,148U,4U,6ULL,0U,0U,false,Repair::both,Status::row_extent,321U},
    {"wire64","T1",MutationKind::set_value,136U,4U,64ULL,0U,0U,false,Repair::both,Status::row_extent,321U},
    {"wire65601","M1",MutationKind::set_value,136U,4U,65601ULL,0U,0U,false,Repair::both,Status::row_extent,65856U},
    {"first_gap","T1",MutationKind::set_value,132U,4U,1ULL,0U,0U,false,Repair::both,Status::row_offset,321U},
    {"second_overlap","S8",MutationKind::set_value,260U,4U,0ULL,0U,0U,false,Repair::both,Status::row_offset,3167U},
    {"offset_wrap","S8",MutationKind::set_value,260U,4U,4294967295ULL,0U,0U,false,Repair::both,Status::row_offset,3167U},
    {"chunk_first","T1",MutationKind::bit_xor,192U,0U,1ULL,0U,0U,false,Repair::both,Status::chunk_digest,321U},
    {"chunk_tail_zero","T1",MutationKind::bit_xor,224U,0U,1ULL,0U,0U,false,Repair::both,Status::chunk_digest,321U},
    {"chunk_tail_max","M1",MutationKind::bit_xor,224U,0U,1ULL,0U,0U,false,Repair::both,Status::chunk_digest,65856U},
    {"source_meta","T1",MutationKind::bit_xor,160U,0U,1ULL,0U,0U,false,Repair::both,Status::wire_meta,321U},
    {"wire_body_chunk","T1",MutationKind::wire_xor,64U,0U,1ULL,0U,0U,false,Repair::none,Status::chunk_digest,321U},
    {"wire_body_crc","T1",MutationKind::wire_xor,64U,0U,1ULL,0U,0U,true,Repair::both,Status::wire_meta,321U},
    {"wire_header_crc","T1",MutationKind::wire_xor,60U,0U,1ULL,0U,0U,true,Repair::both,Status::wire_meta,321U},
    {"wire_magic","T1",MutationKind::wire_xor,0U,0U,1ULL,0U,0U,true,Repair::both,Status::wire_meta,321U}
}};
[[nodiscard]] Bytes mutated(View old,MutSpec m) {
    Bytes out(old.begin(),old.end());
    if (m.kind==MutationKind::slice) {out.resize(m.n);return out;}
    if (m.kind==MutationKind::append) {out.resize(out.size()+m.n);return out;}
    if (m.kind==MutationKind::set_value) put(out,m.offset,m.width,m.value);
    else if (m.kind==MutationKind::bit_xor) out[m.offset]^=static_cast<Byte>(m.value);
    else {
        const auto dir=static_cast<std::size_t>(get(out,24U,4U));
        const auto row=128U+128U*m.row;
        const auto position=128U+dir+static_cast<std::size_t>(get(out,row+4U,4U));
        const auto wire_bytes=static_cast<std::size_t>(get(out,row+8U,4U));
        out[position+m.offset]^=static_cast<Byte>(m.value);
        if(m.rehash_wire) {
            const auto wire=View{out}.subspan(position,wire_bytes),first=wire.first((std::min)(wire.size(),std::size_t{65536U}));
            digest_put(out,row+64U,hash(first));digest_put(out,row+96U,hash(wire.subspan(first.size())));
        }
    }
    if(m.repair==Repair::both)digest_put(out,64U,hash(View{out}.subspan(128U,static_cast<std::size_t>(get(out,24U,4U)))));
    if(m.repair!=Repair::none)digest_put(out,96U,hash(View{out}.first(96U)));
    return out;
}
[[nodiscard]] std::size_t restore_need(const std::vector<Row>& rows) {
    std::size_t old=st::fixed_named,peak=old,mx=0U;
    for(std::size_t i=0U;i<rows.size();i+=8U) {
        const auto n=(std::min)(std::size_t{8U},rows.size()-i);
        std::size_t add=0U,logical=0U;
        for(std::size_t j=0U;j<n;++j){const auto& r=rows[i+j];add+=r.wire.size();logical=(std::max)(logical,r.source.size());mx=(std::max)(mx,r.wire.size());}
        peak=(std::max)(peak,old+add+logical+codec::decode_named);old+=add;
    }
    return sn::fixed_named+(std::max)(peak,old+mx);
}
void verify_owner(const st::StoreV1& owner,std::size_t slots,const std::vector<Row>& rows,std::uint64_t gen) {
    const std::atomic_bool stop{false};
    const auto info=owner.observe();
    std::size_t retained=st::fixed_named,logical=0U,index=0U;
    for(const auto& r:rows){retained+=r.wire.size();logical+=r.source.size();}
    check(info.status==st::Status::observed && info.ready && !info.closed && info.generation==gen &&
          info.slots==slots && info.occupied==rows.size() && info.logical==logical &&
          info.named_retained==retained,"complete owner observation");
    for(std::size_t i=0U;i<slots;++i) {
        const auto slot=owner.slot_info(gen,i);
        if(index==rows.size() || rows[index].index!=i) {
            check(slot==st::SlotInfo{st::Status::empty},"complete empty slots");continue;
        }
        const auto& row=rows[index];
        check(slot==st::SlotInfo{st::Status::observed,i,row.revision,row.meta,row.wire.size()},"exact fresh slot");
        Bytes wire(row.wire.size()),output(row.source.size());
        check(owner.export_wire(gen,i,wire,info.named_retained,stop)==st::Status::exported && wire==row.wire,"whole restored wire");++exports;
        check(owner.read_into(gen,i,0U,output,info.named_retained+codec::decode_named+row.source.size(),stop)==st::Status::restored &&
              output==row.source,"whole independent owner bytes");++full_reads;
        ++index;
    }
    check(index==rows.size(),"all present slots");
}
struct Made {Fixture spec;std::vector<Row> rows;Bytes wire;sn::Meta meta;};
[[nodiscard]] Made make(Fixture f) {
    std::vector<Row> rows;
    for(const auto& r:rows_for(f.id))rows.push_back(raw(r));
    auto wire=build(f.slots,f.generation,rows);witness(f.id,wire,f.extent);
    auto meta=meta_for(wire);
    return {f,std::move(rows),std::move(wire),meta};
}
void valid_case(const Made& f) {
    const std::atomic_bool stop{false},cancelled{true};
    check(sn::inspect(f.wire)==sn::Inspection{Status::ok,f.meta},"manifest inspect exact");
    ++valid;
    const auto need=restore_need(f.rows);
    const auto retained=static_cast<std::size_t>(f.meta.named_retained);
    refused(sn::restore(f.wire,f.meta,retained,need-1U,stop),Status::staging_quota);
    refused(sn::restore(f.wire,f.meta,retained,need,cancelled),Status::cancelled);
    if(retained>st::fixed_named)refused(sn::restore(f.wire,f.meta,retained-1U,need,stop),Status::retained_quota);
    else refused(sn::restore(f.wire,f.meta,retained-1U,need,stop),Status::limits);
    auto restored=sn::restore(f.wire,f.meta,retained,need,stop);
    const auto batches=(f.rows.size()+7U)/8U;
    check(restored.status==Status::ok && restored.owner && restored.required_stage==need &&
          restored.rows==f.rows.size() && restored.batches==batches,"fresh recovery result");
    ++restores;
    auto fresh=f.rows;
    for(std::size_t i=0U;i<fresh.size();++i)fresh[i].revision=static_cast<std::uint64_t>(i/8U+1U);
    const auto gen=static_cast<std::uint64_t>(batches);
    verify_owner(*restored.owner,f.spec.slots,fresh,gen);
    const auto expected=build(f.spec.slots,gen,fresh);
    const auto old=restored.owner->observe();
    const auto measurement=sn::measure(old,gen);
    const auto export_need=sn::fixed_named+old.named_retained+expected.size();
    check(measurement==sn::Measurement{Status::ok,expected.size(),export_need},"exact export measurement");
    Bytes out(expected.size(),Byte{0xa5}),before=out;
    refused(sn::export_into(*restored.owner,gen,out,export_need-1U,stop),Status::staging_quota);
    refused(sn::export_into(*restored.owner,gen+1U,out,export_need,stop),Status::owner_stale);
    refused(sn::export_into(*restored.owner,gen,out,export_need,cancelled),Status::cancelled);
    refused(sn::export_into(*restored.owner,gen,Mutable{out}.first(out.size()-1U),export_need,stop),Status::extent);
    check(out==before,"export failures unchanged");
    const auto result=sn::export_into(*restored.owner,gen,out,export_need+1U,stop);
    check(result==sn::ExportResult{Status::ok,meta_for(expected),expected.size(),export_need,f.rows.size()} &&
          out==expected,"fresh generation complete snapshot exact");++exports;
    check(sn::inspect(out)==sn::Inspection{Status::ok,meta_for(expected)},"fresh snapshot inspect");
}
[[nodiscard]] Bytes fresh_source(std::size_t which) {
    const std::size_t n=which==0U?2049U:which==1U?1023U:4097U;
    const std::uint32_t seed=which==0U?109U:which==1U?43U:67U;
    constexpr std::array<std::string_view,3U> pins{{
        "fbf8d68de61610c6f9a0b168847b5867c61f9782d7a4bd634be767da8df183f1",
        "ba368d6eb3990473d9f1fc56910b3b59345535de9e4a25bb4831b6b7b9ddde7f",
        "9689f72a112f4df50a8ebb0f84ed9d3278aca451737e3b0a4811f03b8725eea3"}};
    Bytes b(n);
    for(std::size_t i=0U;i<n;++i) {
        const auto p=static_cast<std::uint32_t>(i);
        const auto v=which==0U?seed:which==1U?seed+17U*(p%11U):(p%79U<5U?seed+31U*(p%5U):0U);
        b[i]=static_cast<Byte>(v&255U);
    }
    check(hex(hash(b))==pins[which],"fixed direct input");return b;
}
void direct_owner() {
    const std::atomic_bool stop{false};
    constexpr std::array<std::size_t,3U> indexes{{1U,7U,30U}};
    std::vector<Row> rows;rows.reserve(3U);
    for(std::size_t i=0U;i<indexes.size();++i) {
        auto src=fresh_source(i);Bytes wire(codec::fixed+src.size());
        const auto result=codec::encode(src,wire,codec::encode_named,stop);
        check(result.status==codec::Status::ok && result.written<=wire.size(),"ordinary V1 direct");
        wire.resize(result.written);rows.push_back({indexes[i],1U,result.meta,std::move(wire),std::move(src)});
    }
    auto created=st::StoreV1::create(32U,st::maximum_retained);
    check(created.status==st::Status::created && created.owner,"direct owner create");
    auto& owner=*created.owner;
    const std::array edits{st::Edit{1U,st::Change::put,rows[0].source},
                           st::Edit{7U,st::Change::put,rows[1].source},
                           st::Edit{30U,st::Change::put,rows[2].source}};
    check(owner.apply(0U,edits,st::maximum_stage,stop).status==st::Status::committed,"direct apply");
    verify_owner(owner,32U,rows,1U);
    const auto expected=build(32U,1U,rows);Bytes actual(expected.size(),Byte{0xa5});
    const auto measurement=sn::measure(owner.observe(),1U);
    const auto result=sn::export_into(owner,1U,actual,measurement.required_stage,stop);
    check(result.status==Status::ok && actual==expected && result.meta==meta_for(expected),"direct V1 snapshot equality");
    ++exports;
    const auto need=restore_need(rows);
    auto rec=sn::restore(actual,result.meta,st::maximum_retained,need+1U,stop);
    check(rec.status==Status::ok && rec.owner && rec.batches==1U && rec.required_stage==need,"restore direct selected wires");
    ++restores;verify_owner(*rec.owner,32U,rows,1U);
    std::cout << "DIRECT3 logical=" << owner.observe().logical << " v1_payload=" << result.meta.payload
              << " manifest=" << result.written << '\n';
}
void alias_and_closed(const Made& f) {
    std::atomic_bool stop{false};
    const auto alias_manifest=std::as_bytes(std::span<const std::atomic_bool>{&stop,1U});
    refused(sn::restore(alias_manifest,f.meta,st::maximum_retained,cap,stop),Status::alias);
    auto creation=st::StoreV1::create(1U,st::maximum_retained);
    check(creation.owner!=nullptr,"alias owner");
    auto& owner=*creation.owner;
    auto owner_bytes=std::as_writable_bytes(std::span<st::StoreV1>{&owner,1U});
    refused(sn::export_into(owner,0U,owner_bytes,cap,stop),Status::alias);
    auto cancel_bytes=std::as_writable_bytes(std::span<std::atomic_bool>{&stop,1U});
    refused(sn::export_into(owner,0U,cancel_bytes,cap,stop),Status::alias);
    check(owner.observe().generation==0U && owner.observe().ready,"alias leaves owner");
    check(owner.close(0U)==st::Status::closed,"close owner");
    Bytes out(128U,Byte{0xa5}),before=out;
    refused(sn::export_into(owner,0U,out,cap,stop),Status::owner_state);
    check(out==before,"closed unchanged");
}
#if defined(FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE)
struct ChangeContext {
    st::StoreV1* owner{};
    std::atomic_bool* stop{};
    View bytes{};
    bool close{},success{};
};
void change_owner(void* context) noexcept {
    auto& c=*static_cast<ChangeContext*>(context);
    if(c.close){c.success=c.owner->close(1U)==st::Status::closed;return;}
    const std::array e{st::Edit{0U,st::Change::put,c.bytes}};
    c.success=c.owner->apply(1U,e,st::maximum_stage,*c.stop).status==st::Status::committed;
}
void injected(const Made& tiny,const Made& sparse) {
    namespace probe=sn::fixture;
    namespace store_probe=st::fixture;
    std::atomic_bool stop{false};
    const auto need=restore_need(tiny.rows);
    auto init=sn::restore(tiny.wire,tiny.meta,st::maximum_retained,need,stop);
    check(init.status==Status::ok && init.owner,"probe owner ready");
    auto& owner=*init.owner;
    const auto before_info=owner.observe();
    const auto measurement=sn::measure(before_info,1U);
    Bytes out(measurement.extent,Byte{0xa5}),before=out;
    probe::arm(1U,nullptr,nullptr,nullptr);
    refused(sn::export_into(owner,1U,out,measurement.required_stage,stop),Status::allocation);
    check(probe::observe().allocations==1U && out==before && owner.observe()==before_info,"own export allocation fault");probe::clear();++faults;
    probe::arm(1U,nullptr,nullptr,nullptr);
    refused(sn::restore(tiny.wire,tiny.meta,st::maximum_retained,need,stop),Status::allocation);
    check(probe::observe().allocations==1U,"own late restore scratch fault");probe::clear();++faults;
    std::atomic_bool late_export{false};
    probe::arm(0U,&late_export,nullptr,nullptr);
    refused(sn::export_into(owner,1U,out,measurement.required_stage,late_export),Status::cancelled);
    check(late_export.load() && probe::observe().stop_injected && out==before && owner.observe()==before_info,"late snapshot export stop");probe::clear();
    std::atomic_bool late_restore{false};
    probe::arm(0U,&late_restore,nullptr,nullptr);
    refused(sn::restore(tiny.wire,tiny.meta,st::maximum_retained,need,late_restore),Status::cancelled);
    check(late_restore.load() && probe::observe().stop_injected,"late fresh-owner publication stop");probe::clear();
    const auto sparse_need=restore_need(sparse.rows);
    store_probe::arm(17U,nullptr,false);
    refused(sn::restore(sparse.wire,sparse.meta,st::maximum_retained,sparse_need,stop),Status::allocation);
    check(store_probe::observe().allocations==17U,"second recovery batch own fault");
    store_probe::clear();++faults;check(owner.observe()==before_info,"unrelated old owner preserved");
    const auto changed=source(1U,0xabc123U);
    ChangeContext context{&owner,&stop,changed,false,false};
    probe::arm(0U,nullptr,change_owner,&context);
    refused(sn::export_into(owner,1U,out,measurement.required_stage,stop),Status::owner_stale);
    check(context.success && probe::observe().before_observe_called && out==before &&
          owner.observe().generation==2U,"last generation check blocks mixed export");
    probe::clear();
    auto close_init=sn::restore(tiny.wire,tiny.meta,st::maximum_retained,need,stop);
    check(close_init.owner!=nullptr,"close probe owner");
    ChangeContext closed{close_init.owner.get(),&stop,{},true,false};
    probe::arm(0U,nullptr,change_owner,&closed);
    refused(sn::export_into(*close_init.owner,1U,out,measurement.required_stage,stop),Status::owner_stale);
    check(closed.success && close_init.owner->observe().closed && probe::observe().before_observe_called && out==before,
          "last ready check blocks closed same generation");
    probe::clear();
}
#endif
} // namespace
int main() {
    try {
        std::vector<Made> all;all.reserve(fixtures.size());
        for(const auto& f:fixtures){all.push_back(make(f));valid_case(all.back());}
        const auto find=[&](std::string_view id)->const Made& {
            const auto i=std::find_if(all.begin(),all.end(),[&](const Made& f){return f.spec.id==id;});
            check(i!=all.end(),"known invented fixture");return *i;
        };
        const std::atomic_bool stop{false};
        for(const auto& m:mutations) {
            const auto& f=find(m.base);const auto b=mutated(f.wire,m);witness(m.id,b,m.extent);
            check(sn::inspect(b)==sn::Inspection{m.expected},"exact manifest refusal");
            refused(sn::restore(b,f.meta,st::maximum_retained,cap,stop),m.expected);++malformed;
        }
        const auto& tiny=find("T1");const auto& altered=find("ALT");
        check(tiny.meta!=altered.meta,"valid altered separate expected");
        refused(sn::restore(altered.wire,tiny.meta,st::maximum_retained,cap,stop),Status::expected);
        alias_and_closed(tiny);direct_owner();
#if defined(FLITZ_PRIVATE_V1_SNAPSHOT_TEST_PROBE)
        injected(tiny,find("S9"));constexpr auto profile="PROBE";
#else
        constexpr auto profile="NORMAL";
#endif
        std::cout << "PRIVATE_V1_SNAPSHOT_PASS profile=" << profile << " valid=" << valid
                  << " malformed=" << malformed << " fresh_restores=" << restores << " full_reads=" << full_reads
                  << " exports=" << exports << " refusals=" << refusals << " allocation_faults=" << faults
                  << " checks=" << checks << " whole_wire=YES fresh_owner=YES persistence=NO driver=NO gpu=NO product=NO\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "PRIVATE_V1_SNAPSHOT_HOLD " << e.what() << '\n';return 1;
    }
}
