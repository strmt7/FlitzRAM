// Original fixed invented PE declaration controls; no real executable or PKCS#7.
#include "pe_embedded_range_plan.hpp"
#include "../../private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {
namespace pe = flitz::research::r7c::pe_embedded_range;
namespace digest = flitz::research::app_owned_v2::digest;
using Byte = std::byte;
using Bytes = std::vector<Byte>;
using U32 = std::uint32_t;
using View = std::span<const Byte>;
enum class Where { absolute, pe, optional, section, certificate, body, truncate, append };
struct Edit {
    Where where{};
    U32 row{}, field{}, width{}, value{};
};
struct Spec {
    bool extent_only{};
    U32 extent{}, pe_offset{64U}, alignment{512U}, cert_size{16U};
    std::vector<U32> units{1U};
    std::vector<U32> order{0U};
    std::vector<Edit> edits;
};
struct Chunk { U32 count{}, bytes{}; std::string_view sha; };
struct Totals {
    U32 cases{}, accepted{}, refused{}, observations{}, raw_chunks{}, range_chunks{};
    std::uint64_t fixture_bytes{}, range_bytes{};
    pe::Work work{};
};
void need(bool pass, std::string_view id) {
    if (!pass)
        throw std::runtime_error(std::string(id));
}
void write(Bytes& b, U32 offset, U32 width, U32 value) {
    need(width==1U || width==2U || width==4U,"fixture-width");
    need(offset<=b.size() && width<=b.size()-offset,"fixture-write");
    for (U32 j=0U;j<width;++j)
        b[offset+j]=static_cast<Byte>((value>>(8U*j))&255U);
}
Bytes make(const Spec& s) {
    if (s.extent_only) {
        need(s.extent<=pe::input_cap+1U,"fixture-extent");
        return Bytes(s.extent);
    }
    const U32 count=static_cast<U32>(s.order.size());
    need(count>=1U && count<=96U && s.units.size()==count,"fixture-count");
    const U32 opt=s.pe_offset+24U, table=opt+240U;
    const U32 table_end=table+40U*count;
    const U32 hdr=((table_end+s.alignment-1U)/s.alignment)*s.alignment;
    std::vector<U32> starts;
    starts.reserve(count);
    U32 cursor=hdr;
    for (U32 units:s.units) {
        starts.push_back(units==0U?0U:cursor);
        cursor+=units*s.alignment;
    }
    const U32 cert=cursor;
    need(cert<=pe::input_cap && s.cert_size<=pe::input_cap-cert,"fixture-cert-extent");
    Bytes b(cert+s.cert_size);
    write(b,0U,2U,0x5a4dU);write(b,60U,4U,s.pe_offset);
    write(b,s.pe_offset,4U,0x4550U);write(b,s.pe_offset+4U,2U,0x8664U);
    write(b,s.pe_offset+6U,2U,count);write(b,s.pe_offset+20U,2U,240U);write(b,s.pe_offset+22U,2U,2U);
    write(b,opt,2U,0x20bU);write(b,opt+32U,4U,4096U);write(b,opt+36U,4U,s.alignment);
    write(b,opt+60U,4U,hdr);write(b,opt+64U,4U,0x11223344U);write(b,opt+108U,4U,16U);
    write(b,opt+144U,4U,cert);write(b,opt+148U,4U,s.cert_size);
    for (U32 i=0U;i<count;++i) {
        const U32 ordinal=s.order[i],row=table+40U*i;
        need(ordinal<count,"fixture-order");
        b[row]=Byte{0x2e};b[row+1U]=Byte{0x78};b[row+2U]=static_cast<Byte>(65U+i%26U);
        write(b,row+16U,4U,s.units[ordinal]*s.alignment);write(b,row+20U,4U,starts[ordinal]);
    }
    for (U32 i=hdr;i<cert;++i)
        b[i]=static_cast<Byte>((i*29U+17U)&255U);
    write(b,cert,4U,s.cert_size);write(b,cert+4U,2U,0x0200U);write(b,cert+6U,2U,2U);
    for (U32 i=8U;i<s.cert_size;++i)
        b[cert+i]=static_cast<Byte>((i*13U+7U)&255U);
    for (const auto& m : s.edits) {
        U32 base{};
        switch (m.where) {
            case Where::absolute: base=0U;break;
            case Where::pe: base=s.pe_offset;break;
            case Where::optional: base=opt;break;
            case Where::section: base=table+40U*m.row;break;
            case Where::certificate: base=cert;break;
            case Where::body: base=hdr;break;
            case Where::truncate:
                need(m.value<=b.size(),"fixture-truncate");b.resize(m.value);return b;
            case Where::append:
                need(m.value<=pe::input_cap-b.size(),"fixture-append");
                b.resize(b.size()+m.value);return b;
        }
        write(b,base+m.field,m.width,m.value);
    }
    return b;
}
bool equal_hex(const digest::Digest& value, std::string_view expected) {
    constexpr std::string_view digits="0123456789abcdef";
    if (expected.size()!=64U)
        return false;
    for (std::size_t i=0U;i<value.size();++i) {
        const auto n=std::to_integer<unsigned>(value[i]);
        if (expected[2U*i]!=digits[n>>4U] || expected[2U*i+1U]!=digits[n&15U])
            return false;
    }
    return true;
}
U32 check_chunks(View body, std::initializer_list<Chunk> witness, std::string_view id) {
    std::size_t at=0U;
    U32 checks=0U;
    for (const auto& run : witness) {
        need(run.count>=1U && run.count<=513U && run.bytes<=65536U,id);
        for (U32 i=0U;i<run.count;++i) {
            need(at<=body.size() && run.bytes<=body.size()-at,id);
            need(run.bytes!=0U || (body.empty() && at==0U && checks==0U),id);
            const auto part=run.bytes==0U?View{}:body.subspan(at,run.bytes);
            const auto observed=digest::sha256(part);
            need(observed.has_value() && equal_hex(*observed,run.sha),id);
            at+=run.bytes;++checks;
        }
    }
    need(at==body.size() && checks>=1U,id);
    return checks;
}
void run_case(Totals& total, std::string_view id, const Spec& spec, std::size_t extent,
              pe::Status expected, const pe::Plan& plan, const pe::Work& work,
              std::initializer_list<Chunk> raw, std::initializer_list<Chunk> range) {
    const auto b=make(spec);
    need(b.size()==extent,id);
    total.raw_chunks+=check_chunks(b,raw,id);
    total.fixture_bytes+=b.size();
    const auto r=pe::inspect(b),again=pe::inspect(b);
    need(r==again && r.status==expected,id);
    ++total.cases;total.observations+=2U;
    if (expected!=pe::Status::Ok) {
        need(r.plan==pe::Plan{} && r.work==pe::Work{} && range.size()==0U,id);
        ++total.refused;
        return;
    }
    need(r.plan==plan && r.work==work,id);
    ++total.accepted;
    total.work.sectionRows+=r.work.sectionRows;
    total.work.comparisons+=r.work.comparisons;
    total.work.shifts+=r.work.shifts;
    total.work.placements+=r.work.placements;
    total.work.partitionChecks+=r.work.partitionChecks;
    Bytes included;
    included.reserve(r.plan.hashedBytes);
    for (const auto& part : r.plan.ranges) {
        need(part.offset<=b.size() && part.extent<=b.size()-part.offset,id);
        const auto piece=View{b}.subspan(part.offset,part.extent);
        included.insert(included.end(),piece.begin(),piece.end());
    }
    Bytes mask;
    mask.reserve(r.plan.hashedBytes);
    for (U32 i=0U;i<r.plan.certificateOffset;++i) {
        if ((i>=r.plan.checksumOffset && i-r.plan.checksumOffset<4U) ||
            (i>=r.plan.securityDirectoryOffset && i-r.plan.securityDirectoryOffset<8U))
            continue;
        mask.push_back(b[i]);
    }
    need(included==mask && included.size()==r.plan.hashedBytes,id);
    total.range_chunks+=check_chunks(included,range,id);
    total.range_bytes+=included.size();
}
}  // namespace

int main() {
    Totals total{};
    run_case(total,"base-one",Spec{false,0U,64U,512U,16U,{1U},{0U},{}},1040U,pe::Status::Ok,
        pe::Plan{64U,512U,512U,1U,1U,152U,232U,1024U,16U,1012U,{{{0U,152U},{156U,76U},{240U,784U}}}},pe::Work{1U,0U,0U,1U,1U},
        {{1U,1040U,"ca2e87d6d79822bc7a7ad4d91e8b886195eabf5c24b3ced8a88fb0d62deae203"}},{{1U,1012U,"ce54a72d7e7120fb2cb7dd57f1c1b7eb0e8ac7cb67dbed8f567864b091e29f5a"}});
    run_case(total,"checksum-altered",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,64U,4U,2779096485U}}},1040U,pe::Status::Ok,
        pe::Plan{64U,512U,512U,1U,1U,152U,232U,1024U,16U,1012U,{{{0U,152U},{156U,76U},{240U,784U}}}},pe::Work{1U,0U,0U,1U,1U},
        {{1U,1040U,"0918d42aaa80b06e5b01d41ed660498df5cca6c343918c0d4b27efa53e3af7fd"}},{{1U,1012U,"ce54a72d7e7120fb2cb7dd57f1c1b7eb0e8ac7cb67dbed8f567864b091e29f5a"}});
    run_case(total,"opaque-payload-altered",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::certificate,0U,9U,1U,51U}}},1040U,pe::Status::Ok,
        pe::Plan{64U,512U,512U,1U,1U,152U,232U,1024U,16U,1012U,{{{0U,152U},{156U,76U},{240U,784U}}}},pe::Work{1U,0U,0U,1U,1U},
        {{1U,1040U,"04f42cb19863c59bd8972f4ab0ee25d664215fff8236cf956b29255ef85c916f"}},{{1U,1012U,"ce54a72d7e7120fb2cb7dd57f1c1b7eb0e8ac7cb67dbed8f567864b091e29f5a"}});
    run_case(total,"cert-expanded",Spec{false,0U,64U,512U,24U,{1U},{0U},{}},1048U,pe::Status::Ok,
        pe::Plan{64U,512U,512U,1U,1U,152U,232U,1024U,24U,1012U,{{{0U,152U},{156U,76U},{240U,784U}}}},pe::Work{1U,0U,0U,1U,1U},
        {{1U,1048U,"7c3996b4e5e05320b38fc2eae7dcc4a8c17d011214d020566c8c109aa4817d9b"}},{{1U,1012U,"ce54a72d7e7120fb2cb7dd57f1c1b7eb0e8ac7cb67dbed8f567864b091e29f5a"}});
    run_case(total,"hashed-byte-altered",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::body,0U,17U,1U,253U}}},1040U,pe::Status::Ok,
        pe::Plan{64U,512U,512U,1U,1U,152U,232U,1024U,16U,1012U,{{{0U,152U},{156U,76U},{240U,784U}}}},pe::Work{1U,0U,0U,1U,1U},
        {{1U,1040U,"558f0a516fd5c8c44dae9160bf6eaa7546c54040aff569aa22d3411bad187804"}},{{1U,1012U,"b7dd5d967aa9a9c54b692c29fcd3e1020736866586c19960617aa9124beb1eae"}});
    run_case(total,"reverse-raw-order",Spec{false,0U,64U,512U,16U,{1U,2U,1U},{2U,0U,1U},{}},2576U,pe::Status::Ok,
        pe::Plan{64U,512U,512U,3U,3U,152U,232U,2560U,16U,2548U,{{{0U,152U},{156U,76U},{240U,2320U}}}},pe::Work{3U,3U,2U,3U,3U},
        {{1U,2576U,"1283abfe02199cf25d4b5a9321ed7c9b19a03f7da4608c6351db579b80c6dbf4"}},{{1U,2548U,"a81a0a58528579af76ccafee6e24957c8071c6f42854b22581dc976137f6dac7"}});
    run_case(total,"zero-raw-middle",Spec{false,0U,64U,512U,16U,{1U,0U,2U},{0U,1U,2U},{}},2064U,pe::Status::Ok,
        pe::Plan{64U,512U,512U,3U,2U,152U,232U,2048U,16U,2036U,{{{0U,152U},{156U,76U},{240U,1808U}}}},pe::Work{3U,1U,0U,2U,2U},
        {{1U,2064U,"b93650716c18766cebc883f45f0b374a7f919fca68cbe212be24b4da6b34aa4b"}},{{1U,2036U,"dc7ff3ee53607f1e2a514454018302d541f078849b7ea93d9b43d17225d8a572"}});
    run_case(total,"alignment1024",Spec{false,0U,128U,1024U,32U,{1U,2U},{0U,1U},{}},4128U,pe::Status::Ok,
        pe::Plan{128U,1024U,1024U,2U,2U,216U,296U,4096U,32U,4084U,{{{0U,216U},{220U,76U},{304U,3792U}}}},pe::Work{2U,1U,0U,2U,2U},
        {{1U,4128U,"c3859bc64012d0fab0c371078abac711d2844eb75b7e833faeecad56b560a0e7"}},{{1U,4084U,"c23c09b9d493bebdf4d6e5b1bd58c757f3c54567e3e6b1392869bb97189b323b"}});
    run_case(total,"sections96-offset4096",Spec{false,0U,4096U,512U,16U,{1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U,1U},{95U,94U,93U,92U,91U,90U,89U,88U,87U,86U,85U,84U,83U,82U,81U,80U,79U,78U,77U,76U,75U,74U,73U,72U,71U,70U,69U,68U,67U,66U,65U,64U,63U,62U,61U,60U,59U,58U,57U,56U,55U,54U,53U,52U,51U,50U,49U,48U,47U,46U,45U,44U,43U,42U,41U,40U,39U,38U,37U,36U,35U,34U,33U,32U,31U,30U,29U,28U,27U,26U,25U,24U,23U,22U,21U,20U,19U,18U,17U,16U,15U,14U,13U,12U,11U,10U,9U,8U,7U,6U,5U,4U,3U,2U,1U,0U},{}},57872U,pe::Status::Ok,
        pe::Plan{4096U,512U,8704U,96U,96U,4184U,4264U,57856U,16U,57844U,{{{0U,4184U},{4188U,76U},{4272U,53584U}}}},pe::Work{96U,4560U,4560U,96U,96U},
        {{1U,57872U,"98fc43c5d8924503bbb8a4c8bfd063f85f37c25b9d8eb5d2c7230c91c27147c8"}},{{1U,57844U,"11e28b14e7ddb3f4cbf243ab1db76751fe75f75fa1aa592cec82435b965b956c"}});
    run_case(total,"maximum-file-alignment",Spec{false,0U,64U,65536U,16U,{1U},{0U},{}},131088U,pe::Status::Ok,
        pe::Plan{64U,65536U,65536U,1U,1U,152U,232U,131072U,16U,131060U,{{{0U,152U},{156U,76U},{240U,130832U}}}},pe::Work{1U,0U,0U,1U,1U},
        {{1U,65536U,"b5d327bd474ce2ce55c1b8d580ab39ec8af2840731abab5c90e904ce1c2a4796"},{1U,65536U,"b8d2543cb5061ac23b5a939480f1955749d9885b42f7b1eb364a32cdec982410"},{1U,16U,"6e6d96a388424eecbf2f5ec5b1fe551bd6aac1c45567fefd08deef5a9b1150e4"}},{{1U,65536U,"0023d534e1522215b604908621892f0f347bb02cb1240054f2ae1d78fd32efa7"},{1U,65524U,"ec971431e7870e5002ee6e85aac4038665deb5899802cc05ad11b482ee08abf9"}});
    run_case(total,"certificate-cap",Spec{false,0U,64U,512U,1048576U,{1U},{0U},{}},1049600U,pe::Status::Ok,
        pe::Plan{64U,512U,512U,1U,1U,152U,232U,1024U,1048576U,1012U,{{{0U,152U},{156U,76U},{240U,784U}}}},pe::Work{1U,0U,0U,1U,1U},
        {{1U,65536U,"e920f25b4049f4b018d7a803b840ac242bb33dc66bf4ce222e5d1d7cd44e15ed"},{15U,65536U,"66fb03546d769ec76bf18b880f9bfa39f8826da39acc420b88d10202bf7aa46d"},{1U,1024U,"5c4ec75221d7de1d903915d958d14e9f35a6e52c1c10e13d2e39a88d4e6dda8a"}},{{1U,1012U,"ce54a72d7e7120fb2cb7dd57f1c1b7eb0e8ac7cb67dbed8f567864b091e29f5a"}});
    run_case(total,"extent-zero",Spec{true,0U,64U,512U,16U,{1U},{0U},{}},0U,pe::Status::InputExtent,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}},{});
    run_case(total,"extent63",Spec{true,63U,64U,512U,16U,{1U},{0U},{}},63U,pe::Status::InputExtent,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,63U,"c7723fa1e0127975e49e62e753db53924c1bd84b8ac1ac08df78d09270f3d971"}},{});
    run_case(total,"extent-max-plus1",Spec{true,33554433U,64U,512U,16U,{1U},{0U},{}},33554433U,pe::Status::InputExtent,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{512U,65536U,"de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"},{1U,1U,"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"}},{});
    run_case(total,"dos-wrong",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::absolute,0U,0U,2U,4660U}}},1040U,pe::Status::DosMagic,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"ce9e1996c8717a4add3420feac30f578c49b813c056591f4ffaa3460a54a0c37"}},{});
    run_case(total,"offset-before64",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::absolute,0U,60U,4U,63U}}},1040U,pe::Status::PeOffset,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"dd41ceda18dfc274681fa1251022b6fda191e33ee961af2f0bfbf5b75e7cc262"}},{});
    run_case(total,"offset-after4096",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::absolute,0U,60U,4U,4104U}}},1040U,pe::Status::PeOffset,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"c980c375327ede8c7f97f755c27447448dbc7606cfd5be98e79b89baacc724f2"}},{});
    run_case(total,"offset-unaligned",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::absolute,0U,60U,4U,65U}}},1040U,pe::Status::PeOffset,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"241a6a26c813068eb7fafcd3dddf71fb9e14b38d031ea1803c7883223cc6e9ca"}},{});
    run_case(total,"pe-extent-truncated",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::truncate,0U,0U,0U,80U}}},80U,pe::Status::PeHeader,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,80U,"1744bf1717ae79b53ed232f61f7de9b518f85d78c5f73f91b050c6dd3c50c742"}},{});
    run_case(total,"pe-signature",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::pe,0U,0U,4U,17733U}}},1040U,pe::Status::PeHeader,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"95f7f3c8efab703fd29aba9a42aa058e0baa675ad0b617ab60dc7b9a36935f38"}},{});
    run_case(total,"machine-i386",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::pe,0U,4U,2U,332U}}},1040U,pe::Status::CoffShape,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"49142c5e9cb4499607c22785f3c4ce673344121a5d2d10ce27c20d253a0775c5"}},{});
    run_case(total,"section-count0",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::pe,0U,6U,2U,0U}}},1040U,pe::Status::CoffShape,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"d02a7e4780135245a0ddfd26a3c37693424f9938cd091095061c13091beba566"}},{});
    run_case(total,"section-count97",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::pe,0U,6U,2U,97U}}},1040U,pe::Status::CoffShape,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"a6a054a26effc97966bef3e846e24cc9f5b6d53d3cae43892d18865b22624e9c"}},{});
    run_case(total,"optional-size239",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::pe,0U,20U,2U,239U}}},1040U,pe::Status::CoffShape,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"34529d8482101b2be57e3ff4b015df7eea3ec4ab7ba62c9cc1b4a2957c4f3955"}},{});
    run_case(total,"not-executable",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::pe,0U,22U,2U,0U}}},1040U,pe::Status::CoffShape,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"ae11df39bafe19214832269bbb47871a1edfab79cb3aa9889c1ee1b0fbd1e2a9"}},{});
    run_case(total,"coff-symbol-pointer",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::pe,0U,12U,4U,512U}}},1040U,pe::Status::CoffShape,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"c2637bfb838613841d1e255a0dec016adee5851147b8c5484d3eb1e97055199a"}},{});
    run_case(total,"coff-symbol-count",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::pe,0U,16U,4U,1U}}},1040U,pe::Status::CoffShape,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"eb0b9608200a6cd99fd522424ac99c7ea03143786b835ecf4882a08d3421a35b"}},{});
    run_case(total,"optional-truncated",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::truncate,0U,0U,0U,100U}}},100U,pe::Status::OptionalShape,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,100U,"1fc151568a2e4063b37a20503a7cf5d5d128b7008fd0c6a35c3a9c99035d6cc5"}},{});
    run_case(total,"magic-pe32",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,0U,2U,267U}}},1040U,pe::Status::OptionalShape,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"da2c35d500c20b56939f867e093b0bc4923da1eddf88cd5b04f9f5b6764c1b12"}},{});
    run_case(total,"directories15",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,108U,4U,15U}}},1040U,pe::Status::OptionalShape,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"90b85ba4510b0eae800b0fc62c38b1ac49a614d62d3b999d248e60b65cbfbd35"}},{});
    run_case(total,"directories17",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,108U,4U,17U}}},1040U,pe::Status::OptionalShape,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"6009b1d1b84a9ee667b3aa9d5f9c585b280215f9b258dc245f53448e133f5d4c"}},{});
    run_case(total,"alignment256",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,36U,4U,256U}}},1040U,pe::Status::HeaderGeometry,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"6744aff04416d1a1b3ff2c900687f1f45d509f03112d980494e745e3ad2da9a6"}},{});
    run_case(total,"alignment768",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,36U,4U,768U}}},1040U,pe::Status::HeaderGeometry,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"866b24caff6667f563929cc1601df8a43ef03670e946296edc506d438131bd7b"}},{});
    run_case(total,"alignment131072",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,36U,4U,131072U}}},1040U,pe::Status::HeaderGeometry,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"aaa8fb01e264b07941751c0fd3727dc3a00558707d7be63e14e411cecbf29071"}},{});
    run_case(total,"headers-small",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,60U,4U,256U}}},1040U,pe::Status::HeaderGeometry,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"c274203ab638786865a6bcb1331b5931b1787332e570710fcf176256a93ec0e1"}},{});
    run_case(total,"headers-too-large",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,60U,4U,1024U}}},1040U,pe::Status::HeaderGeometry,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"a3c1abe9494c6a0e3427ceb95c20b63718b0b1ebfa91a005e4709ac95cd36ffb"}},{});
    run_case(total,"section-table-truncated",Spec{false,0U,64U,512U,16U,{1U,1U,1U,1U,1U,1U},{0U,1U,2U,3U,4U,5U},{{Where::truncate,0U,0U,0U,500U}}},500U,pe::Status::HeaderGeometry,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,500U,"b8d4c1a01c4194a90eb0c8a7ef328c7c421dfcd458b6decb87e870184ea560dc"}},{});
    run_case(total,"cert-offset-zero",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,144U,4U,0U}}},1040U,pe::Status::CertDirectory,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"db49dfb1886e693f7b4e5e06aac8993d73f40b5512161237260a61dca6f6fae4"}},{});
    run_case(total,"cert-size-zero",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,148U,4U,0U}}},1040U,pe::Status::CertDirectory,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"f98f110fcab8e4996ad59fbc57c991e7621e651dcc65854473cf688c35b6f123"}},{});
    run_case(total,"cert-size8",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,148U,4U,8U}}},1040U,pe::Status::CertDirectory,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"4062ce4e32ad4034db6ab2b792a704c1b028cc8c3a96d1b1b512ee53a9d83203"}},{});
    run_case(total,"cert-offset-unaligned",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,144U,4U,1025U}}},1040U,pe::Status::CertDirectory,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"d77645bbcc4024437bff97fddcf76d1225d253771341ee541202e815ed0bfa74"}},{});
    run_case(total,"cert-size-unaligned",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,148U,4U,15U}}},1040U,pe::Status::CertDirectory,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"0cbde1c49ba615a2d4e65f7686914bf05e6d47e82801dfbd6951cfac8be8c939"}},{});
    run_case(total,"cert-size-overcap",Spec{false,0U,64U,512U,1048584U,{1U},{0U},{}},1049608U,pe::Status::CertDirectory,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,65536U,"d0fd8ff69a6172086d269d7939712acc68df1d0f364b39656ff8e34f4d152638"},{15U,65536U,"66fb03546d769ec76bf18b880f9bfa39f8826da39acc420b88d10202bf7aa46d"},{1U,1032U,"b03ef0fa96ac9a9dbf81cc201889e03a387f1450db79ca348a50e1eaeb538d93"}},{});
    run_case(total,"cert-overflow",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,144U,4U,4294967288U},{Where::optional,0U,148U,4U,32U}}},1040U,pe::Status::CertDirectory,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"1d5db29ac4b2e48ac7ee3791ba0d67ea2bdbfd720b18dc585a1aa355c3d87c2b"}},{});
    run_case(total,"cert-overlay",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::append,0U,0U,0U,8U}}},1048U,pe::Status::CertDirectory,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1048U,"c5eb453c37c3b9491a28b33f56689c7e7f9632ca457d4decd8d06382ca538990"}},{});
    run_case(total,"cert-in-headers",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::optional,0U,144U,4U,256U},{Where::optional,0U,148U,4U,784U}}},1040U,pe::Status::CertDirectory,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"25693223ae47661cb117d6c85c84ee92dbf52af2d36cc53502085b8cf2b56935"}},{});
    run_case(total,"zero-raw-nonzero-ptr",Spec{false,0U,64U,512U,16U,{1U,0U},{0U,1U},{{Where::section,1U,20U,4U,512U}}},1040U,pe::Status::SectionRaw,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"82fee6f2d58bc816f7f09d0809a92c197b16ed27efc6092a57ad07fef20ade88"}},{});
    run_case(total,"nonzero-raw-zero-ptr",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::section,0U,20U,4U,0U}}},1040U,pe::Status::SectionRaw,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"8534f8ae2399bd7fdf64888b0c6b3dd3a5a6d83d317cb6751a1415d03212a80c"}},{});
    run_case(total,"raw-size-unaligned",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::section,0U,16U,4U,511U}}},1040U,pe::Status::SectionRaw,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"4cf22ec89dc38480803cc76fbf94936cb56801e2accabd46e14aeba67be6c42f"}},{});
    run_case(total,"raw-ptr-unaligned",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::section,0U,20U,4U,513U}}},1040U,pe::Status::SectionRaw,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"9dc80fa2ca75add9d36dff03762da06bf3c7fa6cfd0c4b4a36e814aa5146ef88"}},{});
    run_case(total,"raw-before-header",Spec{false,0U,1024U,512U,16U,{1U},{0U},{{Where::section,0U,20U,4U,512U}}},2064U,pe::Status::SectionRaw,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,2064U,"40c49fa967020b8fe0e104d85bc29217884e412bac49cdca226db857183f8912"}},{});
    run_case(total,"raw-cross-certificate",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::section,0U,16U,4U,1024U}}},1040U,pe::Status::SectionRaw,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"cc92c2a9c081558b1f21a8993e75f698d139fe21f89a94996e3fac91bbfc46f0"}},{});
    run_case(total,"raw-pointer-overflow",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::section,0U,20U,4U,4294966784U}}},1040U,pe::Status::SectionRaw,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"b2991d8afb25a33a1acbb37dabb1e6768c13cbd6643e8b3982f9ace5d421cd9f"}},{});
    run_case(total,"raw-size-overflow",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::section,0U,16U,4U,4294966784U}}},1040U,pe::Status::SectionRaw,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"54b0178244fa6bf28feef361cb50a9854bc57087a8023213962e89441e9e394e"}},{});
    run_case(total,"relocation-pointer",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::section,0U,24U,4U,1U}}},1040U,pe::Status::SectionCoff,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"1bedf67db43edf85a978a766ef71b5a53afdc68e3c16bfd43da58ba4520c5ccf"}},{});
    run_case(total,"line-pointer",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::section,0U,28U,4U,1U}}},1040U,pe::Status::SectionCoff,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"f1501d922d13b16047145a2f9f132df34c9015d7b22957c761a0436da5b68f07"}},{});
    run_case(total,"relocation-count",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::section,0U,32U,2U,1U}}},1040U,pe::Status::SectionCoff,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"badf6f29722947e3cc9d6b7868da328cc352a2af7de4a5ad5a5c1be246216812"}},{});
    run_case(total,"line-count",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::section,0U,34U,2U,1U}}},1040U,pe::Status::SectionCoff,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"5c89b2bc1bbc465fc1c3628b11507b73ced5ddd50ab6cc89c7a8219070d2157c"}},{});
    run_case(total,"all-zero-raw",Spec{false,0U,64U,512U,16U,{0U},{0U},{}},528U,pe::Status::SectionPartition,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,528U,"90548e255e6ca869753f3782a601023db67520e8055559f2f63bda4165727ad2"}},{});
    run_case(total,"raw-start-gap",Spec{false,0U,64U,512U,16U,{1U,1U},{0U,1U},{{Where::section,0U,16U,4U,0U},{Where::section,0U,20U,4U,0U}}},1552U,pe::Status::SectionPartition,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1552U,"57fe102f5a3b5300ee951c54f087567aaa4a80fe74ad282a1a0f561a90f274e5"}},{});
    run_case(total,"raw-inner-gap",Spec{false,0U,64U,512U,16U,{1U,1U,1U},{0U,1U,2U},{{Where::section,1U,16U,4U,0U},{Where::section,1U,20U,4U,0U}}},2064U,pe::Status::SectionPartition,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,2064U,"03451e575a49d4c29d2d63b72080f8dad39910f21fedeb10c1cde8eb3d1de4d3"}},{});
    run_case(total,"raw-duplicate",Spec{false,0U,64U,512U,16U,{1U,1U},{0U,1U},{{Where::section,1U,20U,4U,512U}}},1552U,pe::Status::SectionPartition,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1552U,"498497ab1b169bddd52a92b09fed5b777779a644e36197823bab7442bdd18a41"}},{});
    run_case(total,"raw-overlap",Spec{false,0U,64U,512U,16U,{2U,1U},{0U,1U},{{Where::section,1U,20U,4U,1024U}}},2064U,pe::Status::SectionPartition,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,2064U,"a53a51c600c54aebce4631df0fdd0565e48fded8e4d8301c9a86edb544920de9"}},{});
    run_case(total,"raw-tail-gap",Spec{false,0U,64U,512U,16U,{2U},{0U},{{Where::section,0U,16U,4U,512U}}},1552U,pe::Status::SectionPartition,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1552U,"f9d94dcb6aea12b21c7c023a90217791629adcc7f83e0b28b5f929c7babe1071"}},{});
    run_case(total,"certificate-length8",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::certificate,0U,0U,4U,8U}}},1040U,pe::Status::CertDeclaration,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"06ee60bde507b4ee102e11accd577e5e5fc13c6620a6499f0e31d4569632b9f1"}},{});
    run_case(total,"certificate-length15",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::certificate,0U,0U,4U,15U}}},1040U,pe::Status::CertDeclaration,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"b23d2eac63e52126cda56b79b0494835373245555c4822e6305cb0f64674d75c"}},{});
    run_case(total,"certificate-length-short",Spec{false,0U,64U,512U,32U,{1U},{0U},{{Where::certificate,0U,0U,4U,16U}}},1056U,pe::Status::CertDeclaration,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1056U,"4f70ae4fe3370addcb6ff1ffc83c919dea293521af0912e3fa2fd4d946835079"}},{});
    run_case(total,"certificate-length-long",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::certificate,0U,0U,4U,24U}}},1040U,pe::Status::CertDeclaration,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"fabe0fa669767bb4c5bec8ab2de1b5086b796020a67041e71ded8911ffe73f61"}},{});
    run_case(total,"certificate-length-overflow",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::certificate,0U,0U,4U,4294967288U}}},1040U,pe::Status::CertDeclaration,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"11247e0e91e38f1e263329f9d8f7a0b549721b3a8ed66cb2ceacdf4691aacbbe"}},{});
    run_case(total,"certificate-revision1",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::certificate,0U,4U,2U,256U}}},1040U,pe::Status::CertDeclaration,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"281d72b5ccd049a89f01695e7dab5349a16b3f32cf53003f7ab8a4941b80285a"}},{});
    run_case(total,"certificate-type-x509",Spec{false,0U,64U,512U,16U,{1U},{0U},{{Where::certificate,0U,6U,2U,1U}}},1040U,pe::Status::CertDeclaration,
        pe::Plan{},pe::Work{0U,0U,0U,0U,0U},
        {{1U,1040U,"9f12e78bc2a5dbbfd50e21d053c21c91bd930b53e8ae5be9637a0e9731564d9c"}},{});
    need(total.cases==71U && total.accepted==11U && total.refused==60U && total.observations==142U &&
         total.fixture_bytes==35916560ULL && total.range_bytes==203644ULL && total.raw_chunks==617U &&
         total.range_chunks==12U && total.work==pe::Work{111U,4565U,4562U,110U,110U},"totals");
    std::cout << "FLITZ_R7C_PE_EMBEDDED_RANGE_PLAN_PASS cases=71 accepted=11 refused=60 observations=142 fixture_bytes=35916560 range_bytes=203644 raw_chunks=617 range_chunks=12 section_rows=111 comparisons=4565 shifts=4562 placements=110 partition_checks=110 stock=NO provider=NO trust=NO loader=NO gpu=NO\n";
    return 0;
}
