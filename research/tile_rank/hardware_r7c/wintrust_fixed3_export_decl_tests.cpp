// Original fixed invented PE declaration controls; no stock image acquisition.
#include "wintrust_fixed3_export_decl.hpp"
#include "../../private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {
namespace dut = flitz::research::wintrust_export_decl;
namespace digest = flitz::research::app_owned_v2::digest;
using Bytes = std::vector<std::byte>;
struct Named {
    std::string_view text{};
    std::uint16_t index{};
    std::uint32_t alias{};
};
struct Patch {
    std::size_t offset{}, count{};
    unsigned width{};
    std::uint32_t value{};
};
struct Fixture {
    std::vector<std::uint32_t> functions{0x1010U,0x1020U,0x1030U,0x1040U,0x1050U};
    std::vector<Named> names{
        {"Alpha",3U,0U}, {"WTHelperGetProvSignerFromChain",2U,0U},
        {"WTHelperProvDataFromStateData",0U,0U}, {"WinVerifyTrustEx",1U,0U},
        {"Zeta",4U,0U}};
    std::uint32_t base{1U}, directory_size{0x700U};
    std::vector<Patch> patches{};
    std::size_t take{3584U};
};
std::size_t checks{}, positives{}, negatives{}, fixture_bytes{};
void require(bool condition, std::string_view id) {
    ++checks;
    if (!condition) throw std::runtime_error(std::string{id});
}
void put(Bytes& bytes, std::size_t at, unsigned width, std::uint32_t value) {
    if ((width != 1U && width != 2U && width != 4U) || at > bytes.size() ||
        width > bytes.size()-at) throw std::runtime_error("fixture put");
    for (unsigned i=0U; i<width; ++i)
        bytes[at+i]=static_cast<std::byte>((value>>(8U*i))&255U);
}
void write_name(Bytes& bytes, std::size_t at, std::string_view value) {
    if (at >= bytes.size() || value.size() >= bytes.size()-at)
        throw std::runtime_error("fixture string");
    for (std::size_t i=0U; i<value.size(); ++i)
        bytes[at+i]=static_cast<std::byte>(static_cast<unsigned char>(value[i]));
    bytes[at+value.size()]=std::byte{};
}
Bytes build(const Fixture& s) {
    Bytes bytes(3584U);
    put(bytes,0U,2U,0x5a4dU); put(bytes,60U,4U,128U);
    put(bytes,128U,4U,0x4550U); put(bytes,132U,2U,0x8664U);
    put(bytes,134U,2U,3U); put(bytes,148U,2U,240U); put(bytes,150U,2U,0x2002U);
    put(bytes,152U,2U,0x20bU); put(bytes,184U,4U,4096U); put(bytes,188U,4U,512U);
    put(bytes,208U,4U,16384U); put(bytes,212U,4U,512U);
    put(bytes,260U,4U,16U); put(bytes,264U,4U,0x2040U); put(bytes,268U,4U,s.directory_size);
    struct SectionFixture {
        std::string_view name;
        std::uint32_t vsize,rva,raw_size,raw,flags;
    };
    constexpr std::array<SectionFixture,3U> sections{{
        {".text",384U,4096U,512U,512U,0x60000020U},
        {".rdata",2048U,8192U,2048U,1024U,0x40000040U},
        {".data",512U,12288U,512U,3072U,0xc0000040U}}};
    for (std::size_t i=0U;i<sections.size();++i) {
        const auto& x=sections[i];
        const auto at=392U+40U*i;
        write_name(bytes,at,x.name); put(bytes,at+8U,4U,x.vsize); put(bytes,at+12U,4U,x.rva);
        put(bytes,at+16U,4U,x.raw_size); put(bytes,at+20U,4U,x.raw); put(bytes,at+36U,4U,x.flags);
    }
    if (s.functions.size()>8U || s.names.size()>8U || s.take>bytes.size())
        throw std::runtime_error("fixture bounds");
    put(bytes,1100U,4U,0x2080U); put(bytes,1104U,4U,s.base);
    put(bytes,1108U,4U,static_cast<std::uint32_t>(s.functions.size()));
    put(bytes,1112U,4U,static_cast<std::uint32_t>(s.names.size()));
    put(bytes,1116U,4U,0x20a0U); put(bytes,1120U,4U,0x20e0U); put(bytes,1124U,4U,0x2120U);
    write_name(bytes,1152U,"Fixture.dll");
    for (std::size_t i=0U;i<s.functions.size();++i)
        put(bytes,1184U+4U*i,4U,s.functions[i]);
    for (std::size_t i=0U;i<s.names.size();++i) {
        const auto& n=s.names[i];
        const auto rva=static_cast<std::uint32_t>(0x2180U+128U*i);
        put(bytes,1248U+4U*i,4U,n.alias==0U?rva:n.alias);
        put(bytes,1312U+2U*i,2U,n.index);
        if (n.alias==0U) write_name(bytes,1408U+128U*i,n.text);
    }
    for (const auto& patch:s.patches) {
        if (patch.width==0U) {
            if (patch.offset>bytes.size()||patch.count>bytes.size()-patch.offset||patch.value>255U)
                throw std::runtime_error("fixture fill");
            for (std::size_t i=0U;i<patch.count;++i)
                bytes[patch.offset+i]=static_cast<std::byte>(patch.value);
        } else put(bytes,patch.offset,patch.width,patch.value);
    }
    bytes.resize(s.take);
    return bytes;
}
std::array<char,64U> hex(const digest::Digest& sum) {
    constexpr std::string_view digits="0123456789abcdef";
    std::array<char,64U> text{};
    for (std::size_t i=0U;i<sum.size();++i) {
        const auto b=std::to_integer<unsigned>(sum[i]);
        text[2U*i]=digits[b>>4U]; text[2U*i+1U]=digits[b&15U];
    }
    return text;
}
void check(std::string_view id,const Fixture& fixture,std::size_t expected_extent,
           std::string_view expected_sha,std::string_view expected_native,
           dut::Result expected) {
    const auto bytes=build(fixture);
    require(bytes.size()==expected_extent,id);
    const auto raw=digest::sha256(bytes);
    require(raw.has_value(),id);
    const auto raw_hex=hex(*raw);
    require(std::string_view{raw_hex.data(),raw_hex.size()}==expected_sha,id);
    const auto prefix=std::string{"blob "}+std::to_string(bytes.size());
    Bytes framed{};
    framed.reserve(prefix.size()+1U+bytes.size());
    for (const auto value:prefix)
        framed.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    framed.push_back(std::byte{});
    framed.insert(framed.end(),bytes.begin(),bytes.end());
    const auto native=digest::sha256(framed);
    require(native.has_value(),id);
    const auto native_hex=hex(*native);
    require(std::string_view{native_hex.data(),native_hex.size()}==expected_native,id);
    const auto first=dut::inspect(bytes);
    const auto second=dut::inspect(bytes);
    require(first==expected,id);
    require(second==first,id);
    if (expected.status==dut::Status::ok) ++positives;
    else {
        require(first.functions==0U&&first.names==0U&&first.base==0U&&
                first.selected==std::array<dut::Role,3U>{},id);
        ++negatives;
    }
    fixture_bytes+=bytes.size();
}
void all_cases() {
    {
        Fixture f{};
        check("ordinary-direct-three",f,3584U,
              "b9229c96155bd14590de1fff18ec246ceea39757fb37975d526fe1c29a245279",
              "f8687f2829e2e9b205666054510eed9ebbc5c5051b72a4dc2e777638787720ee",
              dut::Result{dut::Status::ok,5U,5U,1U,{{{1U,2U,4128U},{0U,1U,4112U},{2U,3U,4144U}}}});
    }
    {
        Fixture f{};
        f.base=7U;
        check("ordinal-base-seven",f,3584U,
              "84427ee2d93ffb2ac2464677176fe8de766ca82e42593f61dc9a86fa78462be2",
              "aaa92763dc407005535a0aaa06d34883c584e721765e7942ef8b42137d3480bc",
              dut::Result{dut::Status::ok,5U,5U,7U,{{{1U,8U,4128U},{0U,7U,4112U},{2U,9U,4144U}}}});
    }
    {
        Fixture f{};
        f.directory_size=128U;
        check("noncontiguous-tables",f,3584U,
              "6c59564f6eb1bf67c4ac7f1fe173b72bf4be1004ae898bc3a3d48537d0d81782",
              "2cba1e6f191214fd70e1c7d095a99686486eee3927c3d1f07aec0c15e2d2005b",
              dut::Result{dut::Status::ok,5U,5U,1U,{{{1U,2U,4128U},{0U,1U,4112U},{2U,3U,4144U}}}});
    }
    {
        Fixture f{};
        f.functions={4112U,4128U,4144U,8272U,4176U,0U};
        check("unrelated-forwarder-and-hole",f,3584U,
              "bb6626933e69815fc5e62a7eb53213edd5ec64313b261aed2285285fc7dad765",
              "c398ba33487e1a2bc21deeeda452d39787c478f2083f2be7d9de890c0b3217c9",
              dut::Result{dut::Status::ok,6U,5U,1U,{{{1U,2U,4128U},{0U,1U,4112U},{2U,3U,4144U}}}});
    }
    {
        Fixture f{};
        f.names={{"Alpha",3U,0U},{"WTHelperGetProvSignerFromChain",2U,0U},{"WTHelperProvDataFromStateData",0U,0U},{"WinVerifyTrustEx",1U,0U},{"Zeta",4U,0U},{"Zzz",4U,0U}};
        check("unrelated-name-alias",f,3584U,
              "8ab9c65bc6950ef16a5ed68c363ce0a77dfc5f3a700f33e40a947a055f999e0e",
              "30e45b7176d3c841ac1f1a2731c77ff02af380272b7fffbc9fc67ae022d140b5",
              dut::Result{dut::Status::ok,5U,6U,1U,{{{1U,2U,4128U},{0U,1U,4112U},{2U,3U,4144U}}}});
    }
    {
        Fixture f{};
        f.functions={4112U,4128U,4144U,4160U,4160U};
        check("unrelated-eat-rva-alias",f,3584U,
              "59c90a1bcb9147ac0373269bc19f3551733748a82011ee43483b15df44d1b4b1",
              "d134b3d072a758fcdccba9cb91bfba9b2a18ebf0e454b94abc4f8c69a3f57324",
              dut::Result{dut::Status::ok,5U,5U,1U,{{{1U,2U,4128U},{0U,1U,4112U},{2U,3U,4144U}}}});
    }
    {
        Fixture f{};
        f.base=4294967291U;
        check("max-ordinal-base",f,3584U,
              "268c1572d0ad956c12b0a194b05f1b8e3e887a75ec724b5214aee8a5d1497a04",
              "0a9bd2657ae9bc8f095287cc63b813f6ee3117a49916fe4839a835289ed8eda2",
              dut::Result{dut::Status::ok,5U,5U,4294967291U,{{{1U,4294967292U,4128U},{0U,4294967291U,4112U},{2U,4294967293U,4144U}}}});
    }
    {
        Fixture f{};
        f.take=511U;
        check("extent-short",f,511U,
              "3328a22561e511bcae1e779345fbcefe09de8df5941c39a7f2c43a932e8434f7",
              "0dd611ca3b1586b89d419829bd24b21bcf841ccefc5903ce86a5f859118d9f19",
              dut::Result{dut::Status::extent});
    }
    {
        Fixture f{};
        f.patches={{0U,1U,2U,0U}};
        check("dos-magic",f,3584U,
              "d4ac37194ee905ecc3c094d63f6a6d3996dc987358a5bc40748fa19bd8ec2bc9",
              "f47b7a3bc7fda10d7d96c35363de2f706c5a2a648257b405d4f8172109fe5cfd",
              dut::Result{dut::Status::dos});
    }
    {
        Fixture f{};
        f.patches={{60U,1U,4U,63U}};
        check("lfanew-before-dos",f,3584U,
              "2aba8f4286ca548926ce0dde7f9182ab23a5781af2c2bfe5db698cb7d1113664",
              "2416cad6dc1e40ca93328507a98a682bd7b3b44863c9ae0550d128e6e983f589",
              dut::Result{dut::Status::dos});
    }
    {
        Fixture f{};
        f.patches={{60U,1U,4U,1048577U}};
        check("lfanew-beyond-cap",f,3584U,
              "25efa4c2462fa7af45a374365a2bce379ab4e1fadf36863e8aa671ed32794997",
              "25274020655393232e70ef0087e69cf80474d1c01eab862c14c8ae5c32b9757e",
              dut::Result{dut::Status::dos});
    }
    {
        Fixture f{};
        f.patches={{60U,1U,4U,3580U}};
        check("lfanew-truncated-pe",f,3584U,
              "0e29c0571c665c1ac3ef67dfb4732d21656edfe5cb551f92dff607fe3e4f9fb4",
              "3adbb9a3bec6d323deaa3f43ca992ff16bfa7d61d3eb9a6bb7c995e453c9f192",
              dut::Result{dut::Status::dos});
    }
    {
        Fixture f{};
        f.patches={{128U,1U,4U,17733U}};
        check("pe-signature",f,3584U,
              "3a50f16a4cff9f470ee70fc7e3c1966efe13eb4a0f4cdde80f02238ba9892598",
              "3a679db7a0faf1ab21b9c2d1d4da6e5e64ef581109b5fb04f577d7d0ad045abc",
              dut::Result{dut::Status::pe});
    }
    {
        Fixture f{};
        f.patches={{132U,1U,2U,332U}};
        check("wrong-machine",f,3584U,
              "005c5425300a27dcc117ded9d88758fb1c8eeefa60225b5d03cc1c78fc4cbc32",
              "01d8d7c637efb2d92c8814519a45a67d2f7aba3e31c0b6b824146bda4b2b388f",
              dut::Result{dut::Status::coff});
    }
    {
        Fixture f{};
        f.patches={{150U,1U,2U,2U}};
        check("no-dll",f,3584U,
              "db325947575e6d0e039416c0d8942356a49fbacace3414f4d352c756989ed2b6",
              "0133f482466b2717434819f476da055e678f959c9674c8634b8a232972765ed7",
              dut::Result{dut::Status::coff});
    }
    {
        Fixture f{};
        f.patches={{150U,1U,2U,8192U}};
        check("no-image-execute",f,3584U,
              "a1c11a25807ea5b5950a30455ebdb1b716e6253059b91eb292ab748f09cec5fd",
              "569d5994fc2b476a2ac6de2b95e5602ba0bed39f716094bd66ff4780e9efc2da",
              dut::Result{dut::Status::coff});
    }
    {
        Fixture f{};
        f.patches={{134U,1U,2U,0U}};
        check("zero-sections",f,3584U,
              "da3b9f938411399fb4a815a048b9818c9e3984ccdf9d49e3750befb91391671a",
              "cf2bd0e4edb60a1c54273f9245c5a2ef31961884d717789a1a2a415ad30486ca",
              dut::Result{dut::Status::coff});
    }
    {
        Fixture f{};
        f.patches={{134U,1U,2U,33U}};
        check("too-many-sections",f,3584U,
              "d83dff7ff2debc1769f7e768c677b50df5bbeadca41df29a466d6c98c756b2ab",
              "f4f3d6b09193ffc7d0d091aba0de4395fc0b898e772298fe5d62b5108eb8d8ab",
              dut::Result{dut::Status::coff});
    }
    {
        Fixture f{};
        f.patches={{152U,1U,2U,267U}};
        check("pe32-not-plus",f,3584U,
              "d3c8039f5913ced5855aec443b5d3a648aa2e91f658969c676f5a3921f8fe373",
              "d4906593d310af2186c95f533c62eec5766579a5028d75cbd87d2a84389eb671",
              dut::Result{dut::Status::optional});
    }
    {
        Fixture f{};
        f.patches={{148U,1U,2U,119U}};
        check("optional-short",f,3584U,
              "deb7dbe953bae6d3b3c9ea9e69b07c8b8664e3e2295c54a79df6a0ef2975a6f0",
              "5dd65d1902d9606f5fa5ac2eec6aa10c045e7c44ce21f79755101186e0ba6ca8",
              dut::Result{dut::Status::optional});
    }
    {
        Fixture f{};
        f.patches={{148U,1U,2U,4097U}};
        check("optional-wide",f,3584U,
              "c463416bd82a71c51529cb4292fcc66d5191c26931ceb35719add779bfe2c8f6",
              "313c44a276cb8e3e8ff8dc2c9b0bd2ad9885891408a1ebba5724342914dcf74f",
              dut::Result{dut::Status::optional});
    }
    {
        Fixture f{};
        f.patches={{260U,1U,4U,0U}};
        check("optional-dir-zero",f,3584U,
              "84c84512d7af0e155a8238b2979002b339bf28c60d12cd137ea34f011b7227c1",
              "0a7d1c19043678242f68764c8da36bbea220c39baa5ccebb7747e461f43d2f58",
              dut::Result{dut::Status::optional});
    }
    {
        Fixture f{};
        f.patches={{260U,1U,4U,17U}};
        check("optional-dir-wide",f,3584U,
              "ea9cd90f041f11cb7a5b82452b2e5347d4954b15b12eb4155ac11883d4aafd8f",
              "e05b2b5333608e3f6ff380efdc6473507e7cf20344df823f8058d41fcddf58ef",
              dut::Result{dut::Status::optional});
    }
    {
        Fixture f{};
        f.patches={{148U,1U,2U,120U}};
        check("optional-declared-dir-overrun",f,3584U,
              "d664a22cf5f9c475b941de938526311add0eecc86bbd0d44cbe595e49f428db3",
              "2fa22442faf3fa6cb6deda6615c5dc112715f3e1dbe6ea4cc876d00538bb4ae3",
              dut::Result{dut::Status::optional});
    }
    {
        Fixture f{};
        f.patches={{188U,1U,4U,768U}};
        check("file-align-not-power",f,3584U,
              "17721573c726e3a31d90ab950c12234e4b649d04d153673432205bc3a7807f4b",
              "0be75394adbf7954504e9f1b34db2e55667f627db56aecccbbc741895024f2c2",
              dut::Result{dut::Status::alignment});
    }
    {
        Fixture f{};
        f.patches={{188U,1U,4U,256U}};
        check("file-align-below-min",f,3584U,
              "8bed42d62a6fe4e72a8c0af7254db033ba970bdec527bf44fe0c0236b55e34d1",
              "48aaffa10eec865b5016b7e7164414835082d5148610c4f6de7b966f25c39b4a",
              dut::Result{dut::Status::alignment});
    }
    {
        Fixture f{};
        f.patches={{184U,1U,4U,512U}};
        check("section-align-small",f,3584U,
              "ced5d5eb96fe110e54455d0e86ea7ff0e0b0c4b06feaccd766011117f7f3bd6c",
              "f6eb22f121a7bbb1b6eb67abcfde92cf7a967d9514a5627989c8ec36fb04a3c0",
              dut::Result{dut::Status::alignment});
    }
    {
        Fixture f{};
        f.patches={{208U,1U,4U,16383U}};
        check("image-align",f,3584U,
              "52308809d53b73be9087b90de7f6810749eb0ae177afd79e6b8d8a2a625ef27c",
              "997ab7075de47820529b65018eb9145dd1286de0d455493cc79173eb1418af05",
              dut::Result{dut::Status::alignment});
    }
    {
        Fixture f{};
        f.patches={{212U,1U,4U,511U}};
        check("headers-align",f,3584U,
              "96575bc5b6b5bc9e8100ba16703236f9c65b05c03f0649fcb3d1b926b1fb252b",
              "7c18c6929fbe932144a86c4fcb461a49cf704c78ba3dba7462c9adfe7460be0a",
              dut::Result{dut::Status::alignment});
    }
    {
        Fixture f{};
        f.patches={{148U,1U,2U,248U}};
        check("section-table-outside-headers",f,3584U,
              "b227dd5d4623b961979c17b16475c4fa5b948084192cfb03c9c0e57c8efe6409",
              "b5c4570bee5d8f00ba61fd19f191b68bafd76a64479a4eb2ef0264af72b29827",
              dut::Result{dut::Status::section_table});
    }
    {
        Fixture f{};
        f.patches={{212U,1U,4U,4096U}};
        check("headers-beyond-file",f,3584U,
              "b8c722f3ce6b27b954f447c502b9df1d73b541a1c0f08f607f7f27d977477383",
              "3b28d736b782311dc96a0c9b2495ffd4d2f918b4c8b95313c7e48a259ed546a1",
              dut::Result{dut::Status::section_table});
    }
    {
        Fixture f{};
        f.patches={{412U,1U,4U,0U}};
        check("raw-offset-header-alias",f,3584U,
              "3b304a84d3483302c6a85ea0f438b76dc2c7a74fbb2e4d5d08717afda20fd6fb",
              "85d0472aa3db94b1dbc6110eec7ed6a216399e700a782c5c394a04a3fecb957a",
              dut::Result{dut::Status::section_raw});
    }
    {
        Fixture f{};
        f.patches={{412U,1U,4U,513U}};
        check("raw-offset-misaligned",f,3584U,
              "30a2bbd7f66c923a1e3195a8f3908a822f56cadb7d6bd35d6be72ab524f7df7d",
              "07563a8dfc30e910db36cf5e6e9f6885afa24373eb9d7c83ba6cc1dfd3e63659",
              dut::Result{dut::Status::section_raw});
    }
    {
        Fixture f{};
        f.patches={{408U,1U,4U,513U}};
        check("raw-size-misaligned",f,3584U,
              "f90ad8988f5c9c9afd6e4131f4f17fb3f7888028dfd6e9eb63e50597e3f0419a",
              "98adcb78a7c889b4b14411be549ffdb07dacd10627aa843b87b9dde0d41f5b60",
              dut::Result{dut::Status::section_raw});
    }
    {
        Fixture f{};
        f.patches={{408U,1U,4U,4096U}};
        check("raw-size-outside",f,3584U,
              "bdf846192b8c7af229d3eeaad92ea9a3618798759a24ac4f04bcb0ce90657c3f",
              "87c38146bd10b07ed85d629c83c31c10a80ba89d3ea0accbb2b42bc296d64351",
              dut::Result{dut::Status::section_raw});
    }
    {
        Fixture f{};
        f.patches={{408U,1U,4U,0U}};
        check("raw-zero-offset-nonzero",f,3584U,
              "008ef2cc708c756d66b2705589c773f61f0552e18590f9012d6318c4eb4b923f",
              "a73a5603a8f2d58c40943d166dda4ea0fb301f760748e44034cfbd7b001efc68",
              dut::Result{dut::Status::section_raw});
    }
    {
        Fixture f{};
        f.patches={{400U,1U,4U,0U}};
        check("virtual-zero-size",f,3584U,
              "8aa4585b6439e9d0a6422f29600ebe00e87c5ffdc71282ecbd02d4ae284a7027",
              "c24a3feedce51e7a45801943163815ef42cee92ab10f16922e0241d6656774a1",
              dut::Result{dut::Status::section_virtual});
    }
    {
        Fixture f{};
        f.patches={{404U,1U,4U,0U}};
        check("virtual-header-alias",f,3584U,
              "d3e575cbe307673cbca1c0fd7cc7e350aa5d4f3e0aff5edc63e7ace5dc714d26",
              "344e7087263cc9f6ffa2a054e6540d3daa4a932072e1847face637a9396cc61d",
              dut::Result{dut::Status::section_virtual});
    }
    {
        Fixture f{};
        f.patches={{404U,1U,4U,4097U}};
        check("virtual-rva-misaligned",f,3584U,
              "4f0fe064078fee4ec9f89f3e7be69087cacc03bb638f6e8d3800365e22f842d6",
              "d10916d1b0452302f7ae5f59be2abff91dced59e35ec99a8fa1539098db2ebf3",
              dut::Result{dut::Status::section_virtual});
    }
    {
        Fixture f{};
        f.patches={{404U,1U,4U,16384U}};
        check("virtual-past-image",f,3584U,
              "87c8a80ef48f0cea49fdf0a62542dffa0a4ad90334e725b7d0b948bb44583d8c",
              "f5eca839b09a84af528d8188bb1ef95bba260d3514ccc3037ba8e7e924403a22",
              dut::Result{dut::Status::section_virtual});
    }
    {
        Fixture f{};
        f.patches={{400U,1U,4U,4294967295U}};
        check("virtual-overflow",f,3584U,
              "d063cebea693249a13c6ab12ccd80d921e5ae0427ebd75c55145139136ec3fb6",
              "45c67b5ad07b18467a7b826e4bd808e0ec61e16710fcbbb87b90c989ac7c5da4",
              dut::Result{dut::Status::section_virtual});
    }
    {
        Fixture f{};
        f.patches={{452U,1U,4U,512U}};
        check("raw-section-alias",f,3584U,
              "1e880c1980c663c3accb589ffaac325019cff407b5092e4369cf4fb5ab6c88b8",
              "665ce357983da4d62b7c7422fcefb3e362014678ef3be4cd6cbe3c11cc4fd33d",
              dut::Result{dut::Status::section_alias});
    }
    {
        Fixture f{};
        f.patches={{444U,1U,4U,4096U}};
        check("virtual-section-alias",f,3584U,
              "6e49f83263f83bce7ea1bbfe24e693891300ffb351b5f376d938e5f91175bd48",
              "4ad027e3ada6570a8d46a66677491deb57b49d1e661adf2b886751fd1a3b88e5",
              dut::Result{dut::Status::section_alias});
    }
    {
        Fixture f{};
        f.patches={{264U,1U,4U,0U}};
        check("export-zero-rva",f,3584U,
              "8cd125822a8ad825e928afe5340bdcd32dfc131bdce030bd35caf5acb5b52d46",
              "687770b96061eb45c1286481de628f76ada5c3a543cb5f12191c06c8f15e079c",
              dut::Result{dut::Status::export_extent});
    }
    {
        Fixture f{};
        f.patches={{264U,1U,4U,8257U}};
        check("export-misaligned",f,3584U,
              "396125e78e1d0083dc89e08cd73ec2984364a041d7a7cee8084c39163f4df53f",
              "3a120a0bf27d879d0fae673e7c983d8af29cdb39bdafa996cbd13a0ba812f744",
              dut::Result{dut::Status::export_extent});
    }
    {
        Fixture f{};
        f.patches={{268U,1U,4U,39U}};
        check("export-too-small",f,3584U,
              "52a3dc714382f3b6729c72bf734c9b972ae39b8cecec4cab889696401249601d",
              "94293de801b0a01868caa503bc69f4053f3961418e1748268750b6df7008bc2f",
              dut::Result{dut::Status::export_extent});
    }
    {
        Fixture f{};
        f.patches={{268U,1U,4U,1048577U}};
        check("export-too-large",f,3584U,
              "47850c24a44cfdd96d7ccdc08508b45f59a2f1a581676bcd76ae1201483a76a8",
              "ca9e72437ad0b77e4a09e4a9ac129fdf6d2f1d400d56534a7c1c3eb53811ceef",
              dut::Result{dut::Status::export_extent});
    }
    {
        Fixture f{};
        f.patches={{264U,1U,4U,256U}};
        check("export-header-backed",f,3584U,
              "8cc79a0acb9110a57530179bb27b128a5b98eb3131fb319e81e0db797b7f70bd",
              "5a71658a7deef62ddcd2af5684a95fea134dde89c8c0c1c80c2afe924456f473",
              dut::Result{dut::Status::export_extent});
    }
    {
        Fixture f{};
        f.patches={{264U,1U,4U,4480U},{268U,1U,4U,40U}};
        check("export-padding-backed",f,3584U,
              "7a179061cb9abd8a991f58ce6245f4ac11ed338466f0c97ca72e185e03d518f8",
              "c7f9972b3a133e07804e38cbfdc0a09075583b3d94e7f5903495a998c047173a",
              dut::Result{dut::Status::export_extent});
    }
    {
        Fixture f{};
        f.patches={{268U,1U,4U,2048U}};
        check("export-cross-section",f,3584U,
              "74d23cfbeafee09f1521696803602de5bd467376d785c0f4de852ac6f2d197bc",
              "9c615aa7bb803095b630f9b25b65dedfb33114a3975b5d2c50352502400122c1",
              dut::Result{dut::Status::export_extent});
    }
    {
        Fixture f{};
        f.patches={{1088U,1U,4U,1U}};
        check("reserved-export-flags",f,3584U,
              "1001c6bf9070f68b7b3d374ee6faf294d03b9c5bef50df6e5de9f068eb2970f9",
              "08edb1dab9ce205388ce5e08cd2f0659e2e436e92e1a7b7fc84a388b17549b27",
              dut::Result{dut::Status::export_header});
    }
    {
        Fixture f{};
        f.patches={{1100U,1U,4U,0U}};
        check("missing-module-rva",f,3584U,
              "9d48f0dd22771bb71b96d089e6b630a677ad58a5b8f4838b52a8362872028c41",
              "3e61f9ab3bf9b699f14129529716fe9aada3b1dce1eb98c0e321c80849ee5c23",
              dut::Result{dut::Status::export_header});
    }
    {
        Fixture f{};
        f.patches={{1108U,1U,4U,0U}};
        check("zero-functions",f,3584U,
              "945b7e87a120d8c6a1f06fbd9e98b50aa01f3a3aa755901a97f92c697b026a03",
              "14ff3d9b3bfcb4ff14842eee18e1ece3c9b4db6ae1c046970674f67d84720c5c",
              dut::Result{dut::Status::counts});
    }
    {
        Fixture f{};
        f.patches={{1108U,1U,4U,4097U}};
        check("too-many-functions",f,3584U,
              "c4f144769255ec58b6368b424043cf66d8a0659d3262f3727ef61988b39bcf8e",
              "df5c94320eaf6e4b91f4e62a49a5367a782d6288aa1287a31f6e5428b6c0c3e5",
              dut::Result{dut::Status::counts});
    }
    {
        Fixture f{};
        f.patches={{1112U,1U,4U,2U}};
        check("too-few-names",f,3584U,
              "80bb960fc64800e39fdec96c9035b15538ed5c7e0877967c275da0ea97a70298",
              "4871208d66aa45dd1d7e8dbbdf1af8587db99e608f0d34aca2f7d5e0ab661700",
              dut::Result{dut::Status::counts});
    }
    {
        Fixture f{};
        f.patches={{1112U,1U,4U,4097U}};
        check("too-many-names",f,3584U,
              "d6687f3a9823246c6d72c9ddbb110165b302d3c3d994eb0c97edc6c05f48d34a",
              "85698f40429a889f8bf2f9aefbf4ac4b039f287a2041a66aaa5901cea55bacf7",
              dut::Result{dut::Status::counts});
    }
    {
        Fixture f{};
        f.base=4294967292U;
        check("ordinal-overflow",f,3584U,
              "f89edb989a578e2aa1275757a784bb42b415332113900be420623e0e26b40402",
              "f0c6b069d7f325f92765d15bb48a043b23a579ca5fe2463280f2e17b40190f31",
              dut::Result{dut::Status::counts});
    }
    {
        Fixture f{};
        f.patches={{1116U,1U,4U,8353U}};
        check("eat-misaligned",f,3584U,
              "b8ecdd1167fc1a7c0e1d7748b7f95971b90e0259184e1c0c23d33f61e327c34a",
              "dbb50000133341e7b236232dfea1eeaa667a7fc65f4a8f992977a4be15e07b3a",
              dut::Result{dut::Status::table_extent});
    }
    {
        Fixture f{};
        f.patches={{1120U,1U,4U,16384U}};
        check("name-table-outside",f,3584U,
              "c3790287f6217aace5cf3a39c0cb13e155a764fe24981565f1f1c5d1a8c9aa5a",
              "699686b8fc91c990113c5463d4bd10fd931d034a91dc0370a5ced6b57467c2dc",
              dut::Result{dut::Status::table_extent});
    }
    {
        Fixture f{};
        f.patches={{1124U,1U,4U,8481U}};
        check("ordinal-table-misaligned",f,3584U,
              "9273f96546c3cf2db5852ba72bbd2ca63bc9df42cd67f16fbf228fb752195874",
              "637629fbc3e4526bf53fa0a33d78c7bc98d03bb8b7309302bfdda926fbbdec18",
              dut::Result{dut::Status::table_extent});
    }
    {
        Fixture f{};
        f.patches={{1116U,1U,4U,8256U}};
        check("eat-header-overlap",f,3584U,
              "3c7d33cdf916479a2ff8ae376584339c4fbe6dd0c030759139d11974e5c71631",
              "3fcb7baa0fba426a87ef4ed5e9953f4fd9927f77acf5eba2484cb74c3820d445",
              dut::Result{dut::Status::table_alias});
    }
    {
        Fixture f{};
        f.patches={{1120U,1U,4U,8352U}};
        check("name-eat-overlap",f,3584U,
              "6916d57c66e7c74e0c54817ce6da38cd3475938d0bb1cb08c3d073a41754f27f",
              "35d3ea5bd67896fbac8ddd1c07b01ede038094274270100ab3c0dc2b0d6d0cb5",
              dut::Result{dut::Status::table_alias});
    }
    {
        Fixture f{};
        f.patches={{1124U,1U,4U,8416U}};
        check("ordinal-name-overlap",f,3584U,
              "0269420a9b96f0e6017a3b172b994f45b7734c36b628c8302fab37685c8340ad",
              "3ab4d15d386dae8a662b53f8e0c44574f10bdd5e0770470ba89df914536d795c",
              dut::Result{dut::Status::table_alias});
    }
    {
        Fixture f{};
        f.patches={{1152U,1U,1U,0U}};
        check("module-empty",f,3584U,
              "18a05fa4a2dced7f2f11b5bc09629a981bf4dccba21cfde7c3172645373f12f9",
              "dc162174b540736f8ac557ac869ea44dcf80dc66370e274f9ae0b1700cb2868b",
              dut::Result{dut::Status::module_name});
    }
    {
        Fixture f{};
        f.patches={{1152U,1U,1U,128U}};
        check("module-bad-ascii",f,3584U,
              "04d12562c5f6937c93704330a00acf637194d1e6603666cf2acefc2e618234dd",
              "ea39e8ecfd8e332781946e6e8f09eada369e5cbdc5b2e4ecee44d6ce178497e4",
              dut::Result{dut::Status::module_name});
    }
    {
        Fixture f{};
        f.patches={{1152U,128U,0U,65U}};
        check("module-unterminated",f,3584U,
              "41310a28056bb4744523ab7b18dd115296e8fb3e13b60556ec5903343094f472",
              "3d90f19987af6f77e340daacaec969f632a4c4226c67bacb7bf20f88f793b1d1",
              dut::Result{dut::Status::module_name});
    }
    {
        Fixture f{};
        f.patches={{1100U,1U,4U,8352U}};
        check("module-table-alias",f,3584U,
              "28557cd8e5082886036595da4fd2b85b927ad5a3c22dd09267cca8d4c37b5cfa",
              "9b82469bc21959b5a40f5c46609e1c1b0f4d9fc7d372a008190dd011637a3508",
              dut::Result{dut::Status::module_name});
    }
    {
        Fixture f{};
        f.patches={{1408U,1U,1U,0U}};
        check("name-empty",f,3584U,
              "5ff7dd17b20572e4db813307e314c48f46ed8ccfa032345a585599877c7c76f8",
              "cded5addb15cf2de8d2ab9393975c315c4830c6960d6db3d96a44ec5db348a29",
              dut::Result{dut::Status::name_shape});
    }
    {
        Fixture f{};
        f.patches={{1408U,1U,1U,127U}};
        check("name-bad-ascii",f,3584U,
              "f569f9fcf9e43074404f7ac35c4d91a1028210765925a5d73d63213d4e06aa3f",
              "8636a7c6f5d9793b1f11fa8b57f0677fcc8a40471a4b61bcac4b4173c807768e",
              dut::Result{dut::Status::name_shape});
    }
    {
        Fixture f{};
        f.patches={{1408U,128U,0U,65U}};
        check("name-unterminated",f,3584U,
              "b4dca00f2c83cdec6c1c377aef12803554420190bbf50487645c5b91533410fc",
              "6ea7cc296b4f14337aeeb613a2703403f2af81c59421dd40f7f8656cce402219",
              dut::Result{dut::Status::name_shape});
    }
    {
        Fixture f{};
        f.patches={{1248U,1U,4U,256U}};
        check("name-header-backed",f,3584U,
              "825ea75e7264a9ea799af62bf14c346145222565d73dbae40fa133d14cd7061e",
              "75fd2c7adbcf9ea0286b9ecb80b2870e78aa2010ea5c8a698aa2731221407606",
              dut::Result{dut::Status::name_shape});
    }
    {
        Fixture f{};
        f.patches={{1248U,1U,4U,8320U}};
        check("name-module-alias",f,3584U,
              "fc6a926e108e3509afa1ede75978805cb90b0e92193e29f424fb49c00e44d173",
              "bf12ad685b4fb5a9823307bb82b18510a57db736af1adb580c5aa6d27a4d6f7f",
              dut::Result{dut::Status::name_shape});
    }
    {
        Fixture f{};
        f.patches={{1248U,1U,4U,8352U}};
        check("name-table-alias",f,3584U,
              "d3ff1a46c33bcde9112f0cf37392c911ff5e9e330de6f559f509b2fd7d28e2fe",
              "bb858c8d319d5bb84c9b9f9d0b70c24a861426f405018ae00b0f43e926b95225",
              dut::Result{dut::Status::name_shape});
    }
    {
        Fixture f{};
        f.names={{"WTHelperGetProvSignerFromChain",2U,0U},{"Alpha",3U,0U},{"WTHelperProvDataFromStateData",0U,0U},{"WinVerifyTrustEx",1U,0U},{"Zeta",4U,0U}};
        check("name-order-descending",f,3584U,
              "5261bed5f8eff5d4796071ba8b07f57424b9af6ce6c1dd63ce07041815f29595",
              "df347d329586ce213d46603f75550628259ba7fad6d8ed340a806892e1953f11",
              dut::Result{dut::Status::name_order});
    }
    {
        Fixture f{};
        f.names={{"Alpha",3U,0U},{"Alpha",3U,0U},{"WTHelperGetProvSignerFromChain",2U,0U},{"WTHelperProvDataFromStateData",0U,0U},{"WinVerifyTrustEx",1U,0U},{"Zeta",4U,0U}};
        check("name-duplicate",f,3584U,
              "573652771b9b6d515333f74b42db077a9ffb1c339ea3eb64819b6216bae91867",
              "59c0e0cf5e3c7dad1d80a419c9663147caed7af6979f6061e12ff5ddcb428310",
              dut::Result{dut::Status::name_order});
    }
    {
        Fixture f{};
        f.patches={{1312U,1U,2U,5U}};
        check("ordinal-out-of-range",f,3584U,
              "937d8397de270d8f351727a13ab05c63e2b00dcac7cee6d6b81437e8290fb49d",
              "a39bdc0ef2f54dfc401befc99fe1bc50e63bd432260858e919c4f79ec9598283",
              dut::Result{dut::Status::name_ordinal});
    }
    {
        Fixture f{};
        f.patches={{1196U,1U,4U,0U}};
        check("named-hole",f,3584U,
              "74bc789f3e6f1088f84bd837d210cae0f85c5056ada3ed7ae74c5f1c2e7731bd",
              "25f4b93c1252f66800bd5d527e2a83cc535722d92b709583d969bd28336c7892",
              dut::Result{dut::Status::named_hole});
    }
    {
        Fixture f{};
        f.names={{"Alpha",3U,0U},{"WTHelperGetProvSignerFromChain",2U,0U},{"WTHelperProvDataFromStateData",0U,0U},{"WjnVerifyTrustEx",1U,0U},{"Zeta",4U,0U}};
        check("missing-selected",f,3584U,
              "5d7f580da8fb869bd20305806355980f432548db0169aad0eba12a558c13f88e",
              "36a14c73a15774b2d93165a4f0b2691dbfa017770c9811cf0b22436ef4b27a04",
              dut::Result{dut::Status::missing});
    }
    {
        Fixture f{};
        f.names={{"Alpha",3U,0U},{"WTHelperGetProvSignerFromChain",2U,0U},{"WTHelperProvDataFromStateData",0U,0U},{"Zeta",4U,0U},{"winVerifyTrustEx",1U,0U}};
        check("selected-case-variant",f,3584U,
              "142a595f96731b43f2248308b0c9f76a97eecfe71239b0f51cceb7f88f53dda3",
              "e4c55bdd19026e7804e1a1238bf74168c42bd9342f004d22efd205d0bc47cae1",
              dut::Result{dut::Status::missing});
    }
    {
        Fixture f{};
        f.patches={{1188U,1U,4U,8256U}};
        check("selected-forwarder-start",f,3584U,
              "1c8fe26f7cbf84ac03a5976d932717bf877f9df2700880ce3173677f815ab2db",
              "fb06c4b30ae14fe7747cce12ea521f766120eebaa8e8c70c6ff99b2568dc779f",
              dut::Result{dut::Status::selected_forwarder});
    }
    {
        Fixture f{};
        f.patches={{1188U,1U,4U,10047U}};
        check("selected-forwarder-last-byte",f,3584U,
              "ecb9a77d04548dc281f6bc8c8a1d53ccec238f5b6961a77018bbd707e04b9f66",
              "861b0cd77475e96b86e5ca64b637a856b166a494d6a56203d75c27e937b874fc",
              dut::Result{dut::Status::selected_forwarder});
    }
    {
        Fixture f{};
        f.patches={{1188U,1U,4U,10048U}};
        check("selected-export-end-nonexec-target",f,3584U,
              "bb331ff8954c27741858114f701a86fe50d1896c6913bfe5e98a1015465925f9",
              "6e33d354c2e2fa9dd220b9ae5ac56332fe96d2e1e0c8882007b22e1716c0380c",
              dut::Result{dut::Status::selected_target});
    }
    {
        Fixture f{};
        f.patches={{1188U,1U,4U,256U}};
        check("selected-target-header",f,3584U,
              "2a929087cf0f6818ee2ae8a4f209b62cefb3b75fe114214420d7d12f833295e7",
              "05a0b51c51a8e677bc138462dd79ed1ffe9ea40f43ff0a45a4d297cf921824fc",
              dut::Result{dut::Status::selected_target});
    }
    {
        Fixture f{};
        f.patches={{1188U,1U,4U,12289U}};
        check("selected-target-data",f,3584U,
              "302324a3b8cb2c5adb9dfb71b8bb79ef1a003e1865fa1392095837886ddf93b5",
              "56dc06e8a3d6ee65af49999d6c5338fe574e355edd1fc97489c90b34facb25ba",
              dut::Result{dut::Status::selected_target});
    }
    {
        Fixture f{};
        f.patches={{1188U,1U,4U,4480U}};
        check("selected-target-padding",f,3584U,
              "5a77ba893cb234a951b6ba413be4a1716bf3559df906f668ece02978c16e23fe",
              "0cf30b28f222304462ddf868e6ec46501cec0059177a555cc830151e5ea2ed65",
              dut::Result{dut::Status::selected_target});
    }
    {
        Fixture f{};
        f.patches={{1188U,1U,4U,16384U}};
        check("selected-target-outside",f,3584U,
              "18111aca1f56596ce7c336756c1b057446d51cdb274b4bfc96131b0bc67d4198",
              "c492604f3ae7054d346dc660d63a32c23ba90a51cfa93bf243ad376a8e1e04cf",
              dut::Result{dut::Status::selected_target});
    }
    {
        Fixture f{};
        f.patches={{428U,1U,4U,1610612736U}};
        check("selected-exec-without-code",f,3584U,
              "cf023e64b68b18066695650e6e449db39e2b9a3e0231e3b073ec0ab0e36ab9a2",
              "0ebcc67dee45b385636195d8105c75f0d9271018fe39eb948440f326d4300d8e",
              dut::Result{dut::Status::selected_target});
    }
    {
        Fixture f{};
        f.patches={{428U,1U,4U,1073741856U}};
        check("selected-code-without-exec",f,3584U,
              "5fc0dd12331517a56abfe8457e20f95d182a5ac1ea6cc38c5cbb029d413db658",
              "5b308dfb4b23cccde32a9e6b90e101c706f4b0f5791a28f62bb20af25f85785e",
              dut::Result{dut::Status::selected_target});
    }
    {
        Fixture f{};
        f.patches={{1316U,1U,2U,1U}};
        check("selected-shared-ordinal",f,3584U,
              "262f8688f23fc019afd75d38fa9d90cf7a7e6f6c15aa92706c92f8796733e700",
              "3e970a9bd2dd5f620a0d31feb9ee4277919f212808a70cceb295a08fec38d2f0",
              dut::Result{dut::Status::selected_alias});
    }
    {
        Fixture f{};
        f.patches={{1196U,1U,4U,4128U}};
        check("selected-unnamed-rva-alias",f,3584U,
              "8a1a6fb95dacc574212aabd34759dd88470b040fa0ea6c3cdd71cccdfbc31524",
              "86725eeb6b247e774d7b51a3ef8337991fa6f4f40d0681d1dce9c0392335d8f5",
              dut::Result{dut::Status::selected_alias});
    }
    {
        Fixture f{};
        f.names={{"Alpha",1U,0U},{"WTHelperGetProvSignerFromChain",2U,0U},{"WTHelperProvDataFromStateData",0U,0U},{"WinVerifyTrustEx",1U,0U},{"Zeta",4U,0U}};
        check("selected-named-ordinal-alias",f,3584U,
              "decb0e6ea8eb93a98643d3cbfc7888b99793b6f77d63f4bd1cc182a1192bdd8e",
              "4f896ad149f2192dbc0183eb250083fb1158a3eea1e2ed8264c6ab0d38cbadf5",
              dut::Result{dut::Status::selected_alias});
    }
    {
        Fixture f{};
        f.functions={4112U,4128U,4144U,4160U,4176U,4144U};
        check("selected-unnamed-rva-alias-new-slot",f,3584U,
              "59274b5ae7a3782dbad283da3e42bec18be6204ec98d6e09802d590bc8678f1d",
              "f9191b8979f294090fbe1938bd03f8654df8720ef5eb1fafab98be15a9a335b7",
              dut::Result{dut::Status::selected_alias});
    }
    {
        Fixture f{};
        f.names={{"Alpha",3U,0U},{"WTHelperGetProvSignerFromChain",2U,0U},{"WTHelperProvDataFromStateData",0U,0U},{"WinVerifyTrustEx",1U,0U},{"Zeta",4U,0U},{"inVerifyTrustEx",4U,8961U}};
        check("selected-suffix-name-alias",f,3584U,
              "bca35e782ae1b148262ba24ee4fb87c206421c420e8369baa1419d3e3c4603b6",
              "92909cc65804554655bf491a109a2ca672267bf16e3b5d0a1c4361dea1b45c50",
              dut::Result{dut::Status::selected_name_alias});
    }
    {
        Fixture f{};
        f.functions={4112U,4128U,4144U};
        f.names={{"WTHelperGetProvSignerFromChain",2U,0U},{"WTHelperProvDataFromStateData",0U,0U},{"WinVerifyTrustEx",1U,0U}};
        check("exact-three-functions-and-names",f,3584U,
              "ed6e5f7fd7366e600c3efd18c525541f935fb2c67c41465f4eff50b03b9a8e0b",
              "63aabb409a9479580e1f2c602499717f71e53476c2c6e8dc11a94d9027e88e4e",
              dut::Result{dut::Status::ok,3U,3U,1U,{{{1U,2U,4128U},{0U,1U,4112U},{2U,3U,4144U}}}});
    }
    {
        Fixture f{};
        f.patches={{468U,1U,4U,1610612768U},{1188U,1U,4U,8255U}};
        check("direct-target-byte-before-export-start",f,3584U,
              "6962bd143d9df06dc0ac6141bdb73ac5d2f32cc81e4adf6e736c856e8865a641",
              "f3208d4e3e6b7feb7799926536262a4dd0a0011a15dfb4b3d29c8f0aa31a158b",
              dut::Result{dut::Status::ok,5U,5U,1U,{{{1U,2U,8255U},{0U,1U,4112U},{2U,3U,4144U}}}});
    }
    {
        Fixture f{};
        f.patches={{468U,1U,4U,1610612768U},{1188U,1U,4U,10048U}};
        check("direct-target-byte-at-export-end",f,3584U,
              "2d3686b324f729daf0c0423bce9e47a3183e9133c57dbacdba9816c0acd337f4",
              "c743571f54b5cdffa3b4856461853d2e07e2aa5e9b331805c1fc792662b5bede",
              dut::Result{dut::Status::ok,5U,5U,1U,{{{1U,2U,10048U},{0U,1U,4112U},{2U,3U,4144U}}}});
    }
    {
        Fixture f{};
        f.names={{"Alpha",3U,0U},{"WTHelperGetProvSignerFromChain",2U,0U},{"WTHelperProvDataFromStateData",0U,0U},{"WinVerifyTrustEx",1U,0U},{"Zeta",4U,0U},{"lpha",4U,8577U}};
        check("unrelated-suffix-name-alias",f,3584U,
              "ee222431a4a5756370f2795fd87aae77e4e59e9708e34a1d723c47ee890022f0",
              "20bfef34f493c274580db6e1607e8a19a87ec42e2d376490208d9351d57da500",
              dut::Result{dut::Status::ok,5U,6U,1U,{{{1U,2U,4128U},{0U,1U,4112U},{2U,3U,4144U}}}});
    }
    {
        Fixture f{};
        f.names={{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",3U,0U},{"WTHelperGetProvSignerFromChain",2U,0U},{"WTHelperProvDataFromStateData",0U,0U},{"WinVerifyTrustEx",1U,0U},{"Zeta",4U,0U}};
        check("maximum-length-name",f,3584U,
              "12d3bfb9f0f02eec30042a400b6618781e59126a862dc4e29156110aa13afa5c",
              "87b2750b5b9c75ce7ddfe1e4f539eeab17b79bf16f5b210d37d27425abc0f2ce",
              dut::Result{dut::Status::ok,5U,5U,1U,{{{1U,2U,4128U},{0U,1U,4112U},{2U,3U,4144U}}}});
    }
    {
        Fixture f{};
        f.patches={{488U,1U,4U,0U},{492U,1U,4U,0U}};
        check("unrelated-zero-raw-section",f,3584U,
              "330e4e2d97460939f328ed2a3596ca3d722b0797258409d9e9f88094e7a3e704",
              "98b0c96dd70d3b6502a61a3ad3877e01858e478e040b801d764673afb5ad7273",
              dut::Result{dut::Status::ok,5U,5U,1U,{{{1U,2U,4128U},{0U,1U,4112U},{2U,3U,4144U}}}});
    }
    {
        Fixture f{};
        f.patches={{1248U,1U,4U,4479U},{895U,1U,1U,65U}};
        check("name-terminated-beyond-virtual-limit",f,3584U,
              "0dd9ceb0b6f0a5f4acf12b97effb67a4be9b2f15ad5a8e213b6801de861c43ca",
              "94d5bd249cd5e8ec6b5afe27d45e8fd24902168fd990e05047c82a8676f147d3",
              dut::Result{dut::Status::name_shape});
    }
}
} // namespace
int main() {
    try {
        all_cases();
        require(positives==13U&&negatives==87U&&fixture_bytes==355327U,"summary");
        std::printf("WINTRUST_EXPORT_DECL_PURE cases=%zu accept=%zu refuse=%zu observations=%zu fixture_bytes=%zu checks=%zu stock=NO loader=NO trust=NO device=NO\n",
                    positives+negatives,positives,negatives,2U*(positives+negatives),fixture_bytes,checks);
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr,"invented fixture failed: %s\n",e.what());
        return 1;
    }
}
