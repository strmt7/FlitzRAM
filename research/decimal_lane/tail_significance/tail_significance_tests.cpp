// Original standalone significance-conditioned tail controls, no corpus,
// native, product, timing or device operation.
#include "tail_significance_reference.hpp"
#include "tail_significance_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
namespace q = flitz::research::tail_significance;
namespace o = flitz::research::tail_significance_oracle;
namespace p = flitz::research::distance_tail_stripe;
namespace op = flitz::research::distance_tail_stripe_oracle;
using q::Bytes;
using q::Joins;
using q::RowMode;
using q::View;
using q::Work;
using StripeCounts = p::Counts;
void require(bool yes) {
    if (!yes)
        throw std::runtime_error("private significance control failed");
}
[[nodiscard]] unsigned nibble(char c) {
    require((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    return c <= '9' ? static_cast<unsigned>(c - '0') : static_cast<unsigned>(c - 'a') + 10U;
}
[[nodiscard]] Bytes hex(std::string_view s) {
    require(s.size() % 2U == 0U);
    Bytes b(s.size() / 2U);
    for (std::size_t i = 0U; i < b.size(); ++i) {
        b[i] = static_cast<std::byte>(16U * nibble(s[2U * i]) + nibble(s[2U * i + 1U]));
    }
    return b;
}
[[nodiscard]] Bytes distance_plane(std::span<const std::uint32_t> v) {
    require(v.size() <= 16384U);
    Bytes b(2U * v.size());
    for (std::size_t i = 0U; i < v.size(); ++i) {
        require(v[i] >= 1U && v[i] <= 65536U);
        b[i] = static_cast<std::byte>((v[i] - 1U) % 256U);
        b[v.size() + i] = static_cast<std::byte>((v[i] - 1U) / 256U);
    }
    return b;
}
[[nodiscard]] std::vector<std::uint32_t> cycle(std::size_t n) {
    std::vector<std::uint32_t> v(n);
    for (std::size_t i = 0U; i < n; ++i) {
        v[i] = 32769U + static_cast<std::uint32_t>(i % 5U);
    }
    return v;
}
struct Kat {
    std::size_t count{};
    std::vector<std::uint32_t> values;
    bool generated{};
    std::string_view tags, stripe, wire;
    std::size_t logical{};
    std::uint32_t bits{};
    Work work{};
    Joins joins{};
    bool smaller{};
    StripeCounts counts{};
};
const std::array<Kat, 12U> kKats{
    {Kat{0U,
         {},
         false,
         "",
         "",
         "4000000000",
         0U,
         34U,
         Work{0U, 0U, 0U, 0U, 0U},
         Joins{0U, 0U},
         false,
         StripeCounts{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
     Kat{1U,
         {1U},
         false,
         "04",
         "",
         "4000000000",
         0U,
         34U,
         Work{0U, 0U, 0U, 0U, 0U},
         Joins{0U, 0U},
         false,
         StripeCounts{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
     Kat{4U,
         {2U, 1U, 2U, 1U},
         false,
         "05040101",
         "",
         "4000000000",
         0U,
         34U,
         Work{0U, 0U, 0U, 0U, 0U},
         Joins{0U, 0U},
         false,
         StripeCounts{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
     Kat{13U,
         {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U, 65536U},
         false,
         "04050606070707070808080814",
         "556670fff8",
         "65677fcec50000000000",
         5U,
         73U,
         Work{37U, 39U, 15U, 0U, 7U},
         Joins{26U, 10U},
         false,
         StripeCounts{11U, 9U, 5U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U}},
     Kat{8U,
         {32769U, 32770U, 32771U, 32772U, 32773U, 32769U, 65536U, 32770U},
         false,
         "1414141414141414",
         "53320a020202020202020202020202",
         "63c96720fa1c4739538839a16000000000",
         15U,
         133U,
         Work{120U, 99U, 30U, 0U, 3U},
         Joins{112U, 0U},
         false,
         StripeCounts{8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U, 8U}},
     Kat{8U,
         {5U, 7U, 5U, 8U, 7U, 9U, 5U, 7U},
         false,
         "0707010702080302",
         "2600",
         "44e000000000",
         2U,
         43U,
         Work{9U, 9U, 6U, 0U, 3U},
         Joins{5U, 4U},
         false,
         StripeCounts{4U, 4U, 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
     Kat{9U,
         {3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U, 11U},
         false,
         "060607070707080808",
         "551900",
         "654a6800000000",
         3U,
         53U,
         Work{19U, 19U, 6U, 0U, 2U},
         Joins{10U, 9U},
         false,
         StripeCounts{9U, 7U, 3U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
     Kat{8U,
         {65536U, 32769U, 65536U, 32770U, 32771U, 32772U, 32773U, 32769U},
         false,
         "1414011414141414",
         "a932140810204081020408102000",
         "9a4b0575b770011a6424ece000000000",
         14U,
         125U,
         Work{105U, 91U, 45U, 0U, 8U},
         Joins{98U, 0U},
         false,
         StripeCounts{7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U}},
     Kat{16U,
         {3U, 8U, 2U, 65536U, 5U, 9U, 1U, 7U, 10U, 12U, 32769U, 32770U, 32771U, 32772U, 32773U, 3U},
         false,
         "06070514070804070808141414141406",
         "635329a030410410410410410400",
         "6ca510c8d1300416413f4ad7be00000000",
         14U,
         135U,
         Work{107U, 101U, 47U, 0U, 5U},
         Joins{93U, 8U},
         false,
         StripeCounts{14U, 12U, 9U, 6U, 6U, 6U, 6U, 6U, 6U, 6U, 6U, 6U, 6U, 6U, 6U}},
     Kat{128U,
         {},
         true,
         "",
         "",
         "6372fb9f6110d51f87fe35578010337fbf833bd83adbbaa835a1a74f3c338967e3d166e214e8c4d60000000000000020"
         "00000000",
         240U,
         411U,
         Work{1920U, 377U, 159U, 0U, 9U},
         Joins{1792U, 0U},
         true,
         StripeCounts{128U, 128U, 128U, 128U, 128U, 128U, 128U, 128U, 128U, 128U, 128U, 128U, 128U, 128U, 128U}},
     Kat{2048U,
         {},
         true,
         "",
         "",
         "6372fb9f6110d51f87fe355780cdc42aee2568f16297c8f78f7c4fb11d6b8776999656be7ceacaba19252c3f218c8dfa"
         "bac9bb5cbed552e40034ad6996bcd26488e0c1653f1185f20dcb821e76fd0ee3581bebeb95bb2246bcad31f06a30238d"
         "76983b30fab5bc1490d5b13c23cedd97dab3d13571be650b15edfbb924956b3764c4ecbe28467477af0e51f63266c44f"
         "fa81e63d017265d1db8d64e0dfcaf6ae9d456e0b93a017cc36922069512addc2bdcbf934d96aff01ecf1b3c722df315f"
         "8a74cec311785cd9efa2eca2be9daff9fa0df3a7621c85d6200b7d2daea51505464c272e9fa4d756953b072d2ad815fd"
         "d6fb4218bea4d13378cf0e4762ef841d4436716da8581c715b95b4f100771ca300d9fc0d0f2cffa40240cda0a2f66812"
         "29ffbb9f4487489712bfb2cdc1daeb23225fa368d1b215bc510ead2c4c0d2733cb25982b3efdcc0485a4d83bbe3c3e50"
         "060809584d4780b434f85c2a211fc4dd0cc2ca9697aa901dea3157e63575e951b3be66df842aa8b4fefb77fdbcde328c"
         "6cbf52b8193aa9e071985a3f4b51b2e34cc7a3682175c977093ad6397fec3d84029cb651af2352d4bc75e65c64e92d4b"
         "3abf56fcb9b1fc2b1dbd848dd294900c86754713d460b9e514ae500000000000000000000000000000004000000000",
         3840U,
         3826U,
         Work{30720U, 3792U, 1823U, 126U, 11U},
         Joins{28672U, 0U},
         true,
         StripeCounts{2048U, 2048U, 2048U, 2048U, 2048U, 2048U, 2048U, 2048U, 2048U, 2048U, 2048U, 2048U, 2048U, 2048U,
                      2048U}},
     Kat{16384U,
         {},
         true,
         "",
         "",
         "6372fb9f6110d51f87fe355780cdc42aee2568f16297c8f78f7c4fb11d6b8776999656be7ceacaba19252c3f218c8dfa"
         "bac9bb5cbed552e40034ad6996bcd26488e0c1653f1185f20dcb821e76fd0ee3581bebeb95bb2246bcad31f06a30238d"
         "76983b30fab5bc1490d5b13c23cedd97dab3d13571be650b15edfbb924956b3764c4ecbe28467477af0e51f63266c44f"
         "fa81e63d017265d1db8d64e0dfcaf6ae9d456e0b93a017cc369220695131c80b801c9b03863887993466681e1bdc6fa9"
         "d78766e8ffb41991d8044f107befa92bff29b466f5ba922dbb043de3bc17b8495f0a1032f9b010fdb1308e904acb9866"
         "4867e0631c53f10cc5cb2f1d20d5d2a8c121092d5894ee556561d49b3986dc622cb05c0d8e27cbb3443fb38cdb28a131"
         "f005e3b9e68df3f45894f8881a6fca1542d4fe5c5851e3e4ba064525ca6fbe219045bb951b45ce6a12b1c26d9aeaacb8"
         "b64c7e84a3a28fa81baf41256538481b934e894e5e87081b0fe8c1b4ebdad2a6b92b6daab3bb066ea42c0c63548aa8ba"
         "f1453422cb76b9bb141b4c73b9be891252f23d34adfda4bb255b3488bb55a6e265f968d30a495fd58caa3393cbd00d6b"
         "e13ff80a8e7ae0a657c18ac1fca22bbf1915e06c4baa2a0c6a753b62d8e707f7290b97709c9989f76534e607c9df2b23"
         "631e305ef5c177883a2b43c1885326ca2d47deb6c8c1d11321deab0bb0cc2810760e489364fb0daf3d2f655f1a5737d7"
         "de194485ab5eeadb9aecfa95ec75e15f05a22f90d6968964f153baeaeee21fdb786cb7a76a458d15e8379eab74625a46"
         "5c6cae32272ebeeef3fc54c9ef58862493d9cd615a0a22aaa597fe09290caca09903f52f41cc3bed13c28a9a1e991b5b"
         "bc56517756de6d89fdf2685512b4e00baa627c011403e0161a90a785cbb3da14905059617c5f0ce6ed81c6002e03bed7"
         "5f357dd1a7d876c10a6c04dd57d048ab5f32830c9520f4cc2e7f5a77228bd7d9bf581d907f6eb428090b70fc0214ed49"
         "005d2f02ec07fa402a484709b9de39705095a7ca7510410d9380f5db8a875b14b3eff116b099068b139e820b6d4474b7"
         "edb48c5859b980be552e4726e2b8a093e554242613531fc777a81205a314c7fb217b510bb57434698ad72aa211ff2bf0"
         "c9624236e432c51a066800bb4cfc81a73fda4e0a5cda998847459b257fb6eca931dd16e848c1b20b6614b3b355994d39"
         "d2007086a8e4c6072bcb69ca5997e4f7fb47b791b110422f4e6ef21ceda59d67b05ea42ce5f36a7331972c1d559e7e86"
         "16208e51f31eed7c99f3c097a5b6b2a52b9dbdef0e8295b07c435b7f61ce494508836eb2cb5b7d5f28b1d8df647be1ae"
         "c3aa342256874f47cd1527a0d54a5711c6c99ef4ff8b3e002611bff167625c5b54475e3e316e4532ae729ff4d106ee84"
         "465fd5dfa52f3da301a3eb907730fd3cc4787df0c52ac6344d30dbd9872f3e9042f22c5c73b4f3eaa6ad63f13b47b5fb"
         "095769765a722e1d37255c0d22f89adf4efaad55d83aac54c7ec31f0f1a2cb1aab1441ac73a5989ef05fb3d28317426b"
         "6e30528b464d224aaf453bdec642092e218089094999060105a8426a3cccba0075e0b5419161b2a7ba5d6042477c38c6"
         "c3b63dc8f604ba5d9a650ce721b9ce70f92fd71c4868297e998af33224d079893ca1867b6d6f52c620a9a5973a66abc3"
         "fbfe2de5cc1dd9ef1b22239ac224a6a979ced087803b6be93925322ef6827e57292fe993771689d48111435f35e103aa"
         "419fc5030a5975da503293679ee677b97d40dca72ba2f549fc872324811e8e385bafec8d04d9a37e3e51d3d8326de6cf"
         "5a96903323e2174a701a8a89822ca7fd3af20598cc256128376d5861f259f4135739b1b98436f6369079183fe123d646"
         "56cc4063d46c0aca41c482362b6395eeac9f6af9cf9d0ed66aa683ec0e5c14119331bfabceae870f1664e78f32a5d02e"
         "24d91adb3f080e5d3c329fa91d5c3c187524d84f6d72929be3708313ddae3a21503395e3838c382f130d13c130c3bfb9"
         "88f5db8a5ab74b1da9b1d43d359738fe28563c39616451053a4a224c524c175cdf72dcb4e85f200f8f09efb1ca83a9e4"
         "8d0454b5479e80d978c1abcf772bd880da098dc52c924c62c12d46a9df783aa8c5a89caf22952afe00a640c1b4adee3b"
         "9986bb75b1fde28f4796b8a9eb82da2e511ab1ce87de64bab220a1b15882bd0d9d7d6b83d62e025a8d01a10d8b0eeef3"
         "b11bc6c5d7dd9b34cef365f2d4859d5e2438c7fafc83643a3fe3ac268daa74b407769f77c3bccc98061a8d01af0f8c55"
         "909efd3aa5a39f2e9a3cc9068e8b114e3722a27ee15a71c3c76d6195d8b5ec5882a777e28956568a1497b85773d65dd5"
         "a4dd9e30a5e90b2116f58b2becf2f6e7a05c21443d35df8f045e634a84cf14c6d8b26d87c6cd4cf6404497188483bece"
         "639ee99d1118779cfe7a3dbdee4cc8d0be5aab82e2736c3a70c14c3b35fed5e7641b59d02277bf535f3949122d159cbc"
         "8eb2406f9103226492a5c35ee6ac28e1c32c5f20f09c81fdb0f57183c2db6cf2ee7ec8fdef60dc182cd05c0d1e15a535"
         "4601be741895841797900d40b62b144f1008495aceb96feaee5f9edb22457ce44468ffa59b2188eb69a0326b69187719"
         "45677195adbab373a6894301f5716c7c4ac0a8b31e4272bea97497ea2dd03389388a29a8e8e7449a55820bd833a5bf82"
         "5bfd7524a4a3b1652bb66db05f5b82477bc61a2e9d725218fb0c47031104bc236c5a7a8c4c821642ae3c3c5c09d3d3b2"
         "5092d3a5ee0d150e2c6b383dcddd0aa56b6b051f682382aaa21db14b5adb54d07043047318ffa967acc158272c78e759"
         "5d98c2ef4a21997b284343f052f6db99808e01098e18f6bf87da60467367e1ee2f7c5c4b5e7d028f98fd8b46ff412a7a"
         "4b2771904313886fc6e621bd1eed9ee88974384e1c6fedace5e4688e0f38d6d0cdc0f5d1a0d4dffc0b73a84759332680"
         "b0ad53072fed6c760c48771dfcaece2c2afde5138e776b281c587886a272feddd5e754d78fd002e9c2cf455c47f8ed3d"
         "3598d4bf457801a25530b6f24f05132d905cd924d37659a840f079f11d2ac4382ef9f486a98a46794cea657d01729ab5"
         "12f889c406127940934decd315499e2318e166795626c355a46796a6021075c61e6b29b631a710f0a7e93df1fd22487a"
         "a9ef8bedb6beaf2cf87e0013d16bba00e1c1006043306551cab33fcda9530c609be33958bc6188bc55338aacac21383d"
         "f1f345bf2b33cf3db5caaf4fb755a0abb901057e71d9f0de2f100ce124b6e82e2b4edf433a88067d2d44de8fcae92ab2"
         "72fd894b75d85029060d6c227d15be90044a34d03a9689252ebd5519cadbe8989df24b7210d03e65479d0020dcd4795c"
         "c030723c8d2368e9b53c85fb300d74d3a26be001038ab80017be7ec305003351eed6e313f02c005bc03f5b861059de4d"
         "c9f5842e519fc8ae213e7437b2f63dfe999fbcd72a3b95e0027a6bdaaaaa0e8af8d80e5491755d38eeb79178d74ae8f5"
         "378d0e68b0f491b09aaba2b73b6d5eec4e5f3f823c9b6cede9492a28a9cb9a09874ea601875dfd3e7447e130101e6fd6"
         "131698f3415f0b6cea16ef4a4d609d87a7a08c3212dadd1ade5aa717ff68e5c541f0ecfa793318c3155725e3dbf34d6d"
         "afdfdc00d9045ba1f5e4a53c913a2e1d7eacb5600c6f75e3458fb9958e0a3549153d3e284a4a4e4ba3e5d40ececd6dac"
         "fbedb8cf66b113c0e29e628704c6947997f99751dfbe1215824471be263145c10255eacc41a7b82128e331634fda2613"
         "b82b8bb1b6c09805bf62a667214cab921cf14a50d6d63ece5374f74990821aff483c2fc3fed1988c314fb41fbb96fc01"
         "324d676827c4b5dffae05dae14a13e05cd067f5da2cbe1e81eed30063783b4a55073b87c6f2d369037fa708d15bc97e5"
         "4a2b513797983943878c5b4b29789c46b4004f747b03cbf6b4ca7ab606e53f71bcddbe85b79db783cf21d68b469be052"
         "650792273244afc0ac3e53e07fcd5b9e3423874eceab69574e2eab256c85a3515b248fa9b429f75069029957247d4b75"
         "b475c5c0ea1630ed91753ac1bc0faea3bedbd21009d560648058e2813ecc70c74e8aa02bbae3c4dbf096c5d5e347431c"
         "d4d79d1bcf2d4a4549f16e9ecd77f5f119354d44d45a41e19d1f1979c383ad2e19ba039b154c3fd8ba77ef11378f6853"
         "c50f190bb17c98386bd161270fc4fdc1f8dc2f03f52249050396fe1782fec2b1f9dff8ab0d169bce109f1023d812e9fe"
         "45aee202130971d33c4da1b210432be67472b799fa4202306c418c80a3280ca101c940c6427e4dabf940c4678cc4ebcb"
         "1b6a51204621fef8b843542119854f4076ba7b2d899d410ccc17b032550181a3c63584fe4f5bc03cd5978a947e53e153"
         "c854d9e61c7579b4ebb56b0b72bb7dea8a295d35de5c860b20bbed953fdaae231e2836a5cb5747db029ba6ba9a98df6e"
         "84b49edb1847e0f4ce83fa0f6f07332dd96407abdf4a2b9dfd4b1a36c34f757c3ecd25244a52415fe1508d0b4b772cf1"
         "31bd72ebbf7f6918967141634ce5fd61d403714ae0b11cf4878d53dfbf9d68fc2af88aaffa16706ab7c9c1ee572c080a"
         "76e76e4d7ff7c3563f8a3e15ed5658d76bbb76eed144048de661004cbbb224bf1d8838be587b76cf4da4febab428ef14"
         "3dcebbd7472afa1f2649fd0e5e4ad5c5107750c7561376ee2540447eb05f6ae211d735305ff672a49e674c6411db3f72"
         "69ee7966ec5b91e2276d5830f1f3537cde01d2e7eceed1d2621c3ecad9e4bbcc4ca0e94ab61bbafc3270c9817c029d09"
         "3ac1093b252a5aba76eef34012ac512a6c196d09f1005d623b5b6a170c3ce9d35c6aae5fa1e275df61fa9d8549e6ef19"
         "7b74e7fe16f3bbeb7c5fa90437454028edbe7809e94ddb31ab978a99f9d16a919cef647dffcf3d0bebaf6caa2d6ffc33"
         "7fb792bb44eeba5278127511f1160f7db4cfa2f21ceb922cec03c9a7373b0a8395b4d1e6d0b494076b432a44c9c1976c"
         "c1bb202d97dc800000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "00000000000000000000000000000000000000004000000000",
         30720U,
         28994U,
         Work{245760U, 28960U, 14054U, 1382U, 13U},
         Joins{229376U, 0U},
         true,
         StripeCounts{16384U, 16384U, 16384U, 16384U, 16384U, 16384U, 16384U, 16384U, 16384U, 16384U, 16384U, 16384U,
                      16384U, 16384U, 16384U}}}};
void same_stream(const q::Stream& a, const q::Stream& b) {
    require(a.bytes == b.bytes && a.bits == b.bits && a.work == b.work && a.joins == b.joins);
}
void same_plain(const q::Plain& a, const q::Plain& b) {
    require(a.bytes == b.bytes && a.work == b.work && a.joins == b.joins);
}
void same_row(const q::Row& a, const q::Row& b) {
    require(a.mode == b.mode && a.bytes == b.bytes && a.bits == b.bits && a.work == b.work && a.joins == b.joins);
}
void kat_controls() {
    std::size_t offers = 0U, cap_refused = 0U;
    for (const auto& k : kKats) {
        const auto v = k.generated ? cycle(k.count) : k.values;
        require(v.size() == k.count);
        const auto source = distance_plane(v);
        const auto a = p::encode(source, k.count);
        const auto b = op::encode(source, k.count);
        require(a.tags == b.tags && a.tail == b.tail && a.work == b.work && a.planes == b.planes &&
                a.tags.size() == k.count && a.tail.size() == k.logical && a.planes == k.counts &&
                a.work.tail_bits == k.work.decisions);
        if (!k.generated) {
            require(a.tags == hex(k.tags) && a.tail == hex(k.stripe));
        } else {
            require(std::ranges::all_of(a.tags, [](std::byte x) { return x == std::byte{20U}; }));
            // Independent absolute position expression, no candidate stripe helper.
            for (std::size_t i = 0U; i < a.tail.size(); ++i) {
                unsigned expected = 0U;
                for (std::size_t t = 0U; t < 8U; ++t) {
                    const auto pos = 8U * i + t;
                    const auto plane = pos / k.count;
                    const auto ordinal = pos % k.count;
                    const auto digit = (static_cast<unsigned>(ordinal % 5U) >> static_cast<unsigned>(plane)) & 1U;
                    expected = 2U * expected + digit;
                }
                require(a.tail[i] == static_cast<std::byte>(expected));
            }
        }
        const auto expected = hex(k.wire);
        const auto x = q::encode(a.tags, a.tail, k.count, expected.size());
        const auto y = o::encode(a.tags, a.tail, k.count, expected.size());
        require(x.has_value() && y.has_value());
        same_stream(*x, *y);
        require(x->bytes == expected && x->bits == k.bits && x->work == k.work && x->joins == k.joins);
        require(!q::encode(a.tags, a.tail, k.count, expected.size() - 1U).has_value() &&
                !o::encode(a.tags, a.tail, k.count, expected.size() - 1U).has_value());
        ++cap_refused;
        const auto da = q::decode(a.tags, x->bytes, x->bits, k.count);
        const auto db = o::decode(a.tags, x->bytes, x->bits, k.count);
        same_plain(da, db);
        require(da.bytes == a.tail && da.work == k.work && da.joins == k.joins);
        const auto xa = p::decode(a.tags, da.bytes, k.count);
        const auto xb = op::decode(a.tags, db.bytes, k.count);
        require(xa.plane == source && xb.plane == source && xa.work == a.work && xb.work == a.work &&
                xa.planes == k.counts && xb.planes == k.counts);
        const auto ra = q::choose_row(a.tags, a.tail, k.count);
        const auto rb = o::choose_row(a.tags, a.tail, k.count);
        same_row(ra, rb);
        require((ra.mode == RowMode::conditioned) == k.smaller);
        if (k.smaller) {
            ++offers;
            require(ra.bytes == expected && ra.bits == k.bits && ra.work == k.work && ra.joins == k.joins &&
                    ra.bytes.size() < a.tail.size());
        } else {
            require(ra.mode == RowMode::raw && ra.bytes == a.tail && ra.bits == k.work.decisions && ra.work == Work{} &&
                    ra.joins == Joins{});
        }
        const auto pa = q::restore_row(a.tags, ra.bytes, k.count, ra.mode, ra.bits);
        const auto pb = o::restore_row(a.tags, rb.bytes, k.count, rb.mode, rb.bits);
        same_plain(pa, pb);
        require(pa.bytes == a.tail && pa.work == ra.work && pa.joins == ra.joins);
    }
    require(offers == 3U && cap_refused == 12U);
}
template <class F> void ref_hold(F&& f) {
    bool failed = false;
    try {
        f();
    } catch (const q::Hold&) {
        failed = true;
    }
    require(failed);
}
template <class F> void oracle_hold(F&& f) {
    bool failed = false;
    try {
        f();
    } catch (const o::Refused&) {
        failed = true;
    }
    require(failed);
}
template <class A, class B> void both(A&& a, B&& b, std::size_t& total) {
    ref_hold(a);
    oracle_hold(b);
    ++total;
}
void directed() {
    const Bytes empty{}, one = hex("06"), one_tail = hex("00");
    const auto base = q::encode(empty, empty, 0U, 5U);
    require(base.has_value() && base->bytes == hex("4000000000") && base->bits == 34U);
    std::size_t total = 0U;
    const auto encode_bad = [&](View tags, View tail, std::size_t n, std::size_t cap) {
        both([&] { (void)q::encode(tags, tail, n, cap); }, [&] { (void)o::encode(tags, tail, n, cap); }, total);
    };
    encode_bad(empty, empty, 16385U, 5U);
    encode_bad(empty, empty, 1U, 5U);
    encode_bad(hex("15"), empty, 1U, 5U);
    encode_bad(hex("00"), empty, 1U, 5U);
    encode_bad(hex("0401"), empty, 2U, 5U);
    encode_bad(one, empty, 1U, 5U);
    encode_bad(one, hex("0000"), 1U, 8U);
    encode_bad(one, hex("01"), 1U, 8U);
    encode_bad(empty, empty, 0U, q::kMaxWire + 1U);
    const auto decode_bad = [&](View tags, View wire, std::uint32_t bits, std::size_t n) {
        both([&] { (void)q::decode(tags, wire, bits, n); }, [&] { (void)o::decode(tags, wire, bits, n); }, total);
    };
    decode_bad(empty, base->bytes, 33U, 0U);
    decode_bad(empty, base->bytes, 35U, 0U);
    decode_bad(empty, hex("40000000"), 34U, 0U);
    decode_bad(empty, hex("400000000000"), 34U, 0U);
    decode_bad(empty, hex("4000000040"), 34U, 0U);
    decode_bad(empty, hex("4000000001"), 34U, 0U);
    decode_bad(empty, hex("8000000000"), 34U, 0U);
    decode_bad(hex("00"), base->bytes, 34U, 1U);
    const auto restore_bad = [&](View tags, View wire, std::size_t n, RowMode mode, std::uint32_t bits) {
        both([&] { (void)q::restore_row(tags, wire, n, mode, bits); },
             [&] { (void)o::restore_row(tags, wire, n, mode, bits); }, total);
    };
    restore_bad(one, one_tail, 1U, RowMode::raw, 0U);
    restore_bad(one, hex("01"), 1U, RowMode::raw, 1U);
    restore_bad(empty, empty, 0U, static_cast<RowMode>(2U), 0U);
    restore_bad(empty, base->bytes, 0U, RowMode::conditioned, 34U);
    const auto generated = p::encode(distance_plane(cycle(128U)), 128U);
    const auto chosen = q::choose_row(generated.tags, generated.tail, 128U);
    require(chosen.mode == RowMode::conditioned);
    restore_bad(generated.tags, generated.tail, 128U, RowMode::raw, 1920U);
    restore_bad(generated.tags, chosen.bytes, 128U, RowMode::conditioned, chosen.bits + 1U);
    restore_bad(generated.tags, generated.tail, 128U, RowMode::conditioned, 1920U);
    require(total == 24U);
    require(!q::encode(empty, empty, 0U, 0U).has_value() && !o::encode(empty, empty, 0U, 0U).has_value());
    const auto rr = q::restore_row(empty, empty, 0U, RowMode::raw, 0U);
    const auto ro = o::restore_row(empty, empty, 0U, RowMode::raw, 0U);
    same_plain(rr, ro);
    require(rr.bytes.empty() && rr.work == Work{} && rr.joins == Joins{});
}
}  // namespace
int main() {
    try {
        kat_controls();
        directed();
        std::cout << "FLITZ_T21_Q_SIGNIFICANCE_TAIL_R1 kat=12 cap=12 strict=3 raw=9 directed=24 paired=48 "
                     "maxsites=245760 maxbits=28994 maxrescales=1382 corpus=NO device=NO\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "private significance tail control failure\n";
        return 1;
    }
}
