// Original complete CR-JR successor fixed fresh10 synthetic controls.
#include "cr_joint_residual_frame_oracle.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstdio>
#include <iostream>
#include <source_location>
#include <string>
#include <string_view>
#include <vector>
namespace {
namespace f = flitz::research::cr_joint_residual_frame;
namespace fo = f::oracle;
namespace old = flitz::research::cr_joint_literal_frame;
namespace oldx = flitz::research::cr_joint_literal_frame_oracle;
namespace jt = flitz::research::cr_joint_tail_frame;
namespace jto = jt::oracle;
namespace jr = f::jr;
namespace js = f::js;
namespace jo = jr::oracle;
namespace so = js::oracle;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
using f::Bytes;
using f::View;
std::size_t checks = 0U, phase = 0U, ordinal = 0U, refused = 0U, extraRefused = 0U;
void check(bool good, const std::source_location where = std::source_location::current()) {
    ++checks;
    if (!good) {
        (void)std::fprintf(stderr, "CR_JR_FRAME_CHECK phase=%zu ordinal=%zu line=%u checks=%zu\n", phase, ordinal,
                           static_cast<unsigned>(where.line()), checks);
        throw std::runtime_error("CR-JR frame fixture mismatch");
    }
}
[[nodiscard]] std::string sha256(std::span<const std::uint8_t> input) {
    constexpr std::array<std::uint32_t, 64> constants{
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};
    std::array<std::uint32_t, 8> state{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                                       0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    check(input.size() <= 917509U);
    const auto bits = static_cast<std::uint64_t>(input.size()) * 8U;
    const auto padded = ((input.size() + 9U + 63U) / 64U) * 64U;
    for (std::size_t base = 0U; base < padded; base += 64U) {
        std::array<std::uint32_t, 64> w{};
        for (std::size_t i = 0U; i < 64U; ++i) {
            const auto p = base + i;
            std::uint32_t byte = 0U;
            if (p < input.size())
                byte = input[p];
            else if (p == input.size())
                byte = 128U;
            else if (p >= padded - 8U)
                byte = static_cast<std::uint32_t>((bits >> (static_cast<unsigned>(padded - 1U - p) * 8U)) & 255U);
            w[i / 4U] |= byte << (static_cast<unsigned>(3U - i % 4U) * 8U);
        }
        for (std::size_t i = 16U; i < 64U; ++i) {
            const auto x = w[i - 15U], y = w[i - 2U];
            w[i] = w[i - 16U] + (std::rotr(x, 7) ^ std::rotr(x, 18) ^ (x >> 3U)) + w[i - 7U] +
                   (std::rotr(y, 17) ^ std::rotr(y, 19) ^ (y >> 10U));
        }
        auto a = state[0], b = state[1], c = state[2], d = state[3], e = state[4], f = state[5], g = state[6],
             h = state[7];
        for (std::size_t i = 0U; i < 64U; ++i) {
            const auto first = h + (std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25)) + ((e & f) ^ ((~e) & g)) +
                               constants[i] + w[i];
            const auto second = (std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            h = g;
            g = f;
            f = e;
            e = d + first;
            d = c;
            c = b;
            b = a;
            a = first + second;
        }
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }
    constexpr std::string_view hex = "0123456789abcdef";
    std::string result;
    result.reserve(64U);
    for (const auto word : state)
        for (unsigned j = 0U; j < 8U; ++j)
            result.push_back(hex[(word >> (28U - 4U * j)) & 15U]);
    return result;
}

inline std::span<const std::uint8_t> octets(View b) {
    return {reinterpret_cast<const unsigned char*>(b.data()), b.size()};
}
std::string hash(View b) {
    return sha256(octets(b));
}

struct Spec {
    std::uint32_t n, period, seed, first, kind, c, m;
    std::array<std::string_view, 6U> hashes;
    bool jl, jt, offer;
    f::Variant variant;
    std::size_t jlBytes;
    std::string_view jlSha;
    std::size_t jtBytes;
    std::string_view jtSha;
    std::size_t G, P, oldComplete, newComplete;
    std::string_view newSha;
    std::uint32_t newBits;
    std::string_view scheduleSha;
    std::size_t direct, linked;
};
constexpr std::array<Spec, 10U> specs{{{16384U,
                                        29U,
                                        289911133U,
                                        2048U,
                                        0U,
                                        168U,
                                        530U,
                                        {"71e624cb60f24d73287a10e3ae8b255fcca04110277c082ec48b4e5f0b2c4426",
                                         "1f0a2ddd6cb3935eff4b6a3ee7e9cde256f94b057fda670bcfa88529f00b9bf6",
                                         "6de4da7e0c08c6f85be61877de928d3373fe316178701e6c8f20c307136905cb",
                                         "9e33557a8bd9141c076253a87e7299d3ebb1e0546917b6f0fd8ca67b52ca0439",
                                         "f1796eee794e0a69fdfb88c206969515cc1420addf904dff32e87f563df3be59",
                                         "1d9c7db9cbb3989d38cf30d068a9f56ded070d6b1672d8cfbe9649a160290d5b"},
                                        true,
                                        true,
                                        true,
                                        f::Variant::tail,
                                        228U,
                                        "055549798f086daadc693dbf78a86e3b33de557dcebd20a5c73b57f295a11d65",
                                        207U,
                                        "cbc5fc61c146b705ef9b83ed897bc82214eb140e47405a3a7feccd3ce0aa5dd3",
                                        28U,
                                        15U,
                                        271U,
                                        258U,
                                        "6c6723d95cbcb21b9d50170e51f0e6e9ea37833296fad6c10547ede4b0a4e576",
                                        117U,
                                        "a005a9014ef0c0f6a6da83b5d2b97e5b1822d758d19fa21e06fef36f6ad6d45e",
                                        0U,
                                        0U},
                                       {24576U,
                                        37U,
                                        1789932007U,
                                        4096U,
                                        1U,
                                        554U,
                                        3916U,
                                        {"766a77e7a7009e0bb7a95998e3f4a2a74f677b1bd3c7c02dffdea94da1833777",
                                         "f48631fc4e0b5fbe0bce34259e903a8f47e167e9be8fb489e003242888cbdd14",
                                         "f05ecf07e6be43234c8715777df5f01b0d504a14a552295f62046c338d153c83",
                                         "f9f9903deb1b047be957f8862c4b691cec4acfab2d62a7d214f39955a3bbefd2",
                                         "dbc9b30c9db9f27f7fd695986994030a561bea08d7099527c278114366cb7a44",
                                         "186804a93d09b19bbcf0665d918f898aa1a00923b898149e3b1bd034b1113bdd"},
                                        true,
                                        false,
                                        true,
                                        f::Variant::literal,
                                        564U,
                                        "4c97252e9f2eec9f13911529ba7834b64830a8915f125fa8888bfc2f8e171e3b",
                                        592U,
                                        "9277ce00f141ac2992a5a4ad8b4ebb3be7450bfb52e7e5bf5ec66ef530c3620d",
                                        78U,
                                        76U,
                                        628U,
                                        626U,
                                        "7b0b22047da5b7bcdabb4b498688fcb6757d95a0b1684985c6db3579b339ca98",
                                        606U,
                                        "db637474ea7689a30fc8502a32a325f8c5ba50b023ab0b3dc4fffe9c93336c2c",
                                        184U,
                                        736U},
                                       {32768U,
                                        41U,
                                        1950093963U,
                                        2048U,
                                        2U,
                                        305U,
                                        4197U,
                                        {"640346a5a0866886027611e0516b8f9bb1ac86b434e8a644c2987011d2a83d81",
                                         "180831c37b199a7ec5556e61ec7a80b318ffa6c82997e1d15dbc2005f281a7f7",
                                         "635a7f7b9f5f67ac646ec73be6b20acfc4e56f671917991228524afbec70f9cf",
                                         "c49f13ae7816308089ac9f66c073c7c53466761360282deac89d154cd868579b",
                                         "8e1b43ca45f6565a6d955ec813a4b55fc71f075421760cb38dbc6f6ab01ed289",
                                         "5fb22b01a997b01c0dd33e4a77bb4a82a3f0313f10f0ce2a14a2430a71ca57a5"},
                                        true,
                                        false,
                                        true,
                                        f::Variant::literal,
                                        521U,
                                        "2556014d51430b3c72111a11debcdca6a06560cab1a9bfe4dd0c45dd3c9c44ab",
                                        563U,
                                        "12c36ea3e70f77bb2e33ba9ec97c5a7aaac24d1c28055a3f5bd429275b23c449",
                                        51U,
                                        21U,
                                        585U,
                                        555U,
                                        "d7212a89de1001a779d0c16cb24a1748b166f2105168fcb39e7f206b7f824344",
                                        164U,
                                        "a787a86d1bf1137e5fbb3fb66f3969ef7195539b20804dff05a960ad57e26348",
                                        303U,
                                        909U},
                                       {65536U,
                                        5U,
                                        2285574626U,
                                        60000U,
                                        3U,
                                        722U,
                                        489U,
                                        {"131b6d18ccc89b22e7208eaf39645b5e347943a77b7c66d2d3ebfdf39fb0a13d",
                                         "51e48cf370ae17379536cabff91d2683081d501d4e14e7a3671690cbf5685deb",
                                         "9dfa5a1ccd84f44ea215261c1bb3f640613ed5574d343f1978bcc1e8f6b0160b",
                                         "2a840381e7c08c1ab95f0ab7d7eaed21f533828883847b37cad584c3be007e61",
                                         "b5fa2f14c75b0f5d58a919027fb615e8cb2e9585883550f5f9cceb8ffbb1aecb",
                                         "96408deb176266082a0a5e1a9aa648629c5525d578db91da6ec0d69c7e8e8d06"},
                                        true,
                                        true,
                                        true,
                                        f::Variant::tail,
                                        406U,
                                        "d5b213be2840aeb6595408893928f95723542a2ab24f0c6c6e38de426f960834",
                                        385U,
                                        "e54d391e6634609f6e0aa3e7fc464481f4905935ed85fb79058e82de0c6d89ef",
                                        266U,
                                        215U,
                                        449U,
                                        398U,
                                        "b763e412bbad4b64a7b88996ecada8bf8d928b39d0cf8a36f7aed93884aa0cd0",
                                        1714U,
                                        "a6632c7a10695f78bb64d7b934841a9c5151704720c78ddd58d900459ebee10b",
                                        0U,
                                        0U},
                                       {20480U,
                                        17U,
                                        1368027083U,
                                        3072U,
                                        4U,
                                        226U,
                                        2015U,
                                        {"652f107a4c7e47a690e5fc21020566e68247bf787cb6b40f17929e95fdb3ca3c",
                                         "b7ab49d05dba9c90a6fff66f81a56b90ced9d60d311ba5e24d9ba9717fe76257",
                                         "104476747195428193c4098312eb77073c1d76934fcb1d224834ba1424498d23",
                                         "8729aad736a2e592cce167f4cb3c7d01d9793500092a13f2b97326754ac1c6d2",
                                         "0887376d21f68552e410d19d0806def45d4159d8833184b4cd66f48cff3de662",
                                         "1f8dff9a090b6a64c87a3d3cd3b2112b98b7442928f0c7bf87ae81e25770569b"},
                                        true,
                                        true,
                                        false,
                                        f::Variant::tail,
                                        778U,
                                        "5506508ce1bb0653d9286bd494aa3403e2251a62c0140fe23d0e0abb48ed49e5",
                                        738U,
                                        "c614d2b5387df2f8f5790d9cbac24e562ad5a1354a2155af268abe4de2f75f19",
                                        341U,
                                        358U,
                                        802U,
                                        0U,
                                        "4599046da84ba58f0fcee6393e150da590973f8ba21defa040227228941e982a",
                                        2863U,
                                        "80a1e6bc55e99c6f4aaad4e58662d473a959e0c25f804e4cd5b3d5873633e659",
                                        72U,
                                        340U},
                                       {16384U,
                                        3U,
                                        423459620U,
                                        1024U,
                                        5U,
                                        3840U,
                                        4U,
                                        {"8ac745347402050272f4b6c165061884f6865b0b18f244f724214ebdb587a309",
                                         "2b3ac5a4f3626b2aa5a4c3888bec11075ba8f29180cd6b9ecbfdfb1d9793aba9",
                                         "63d46e0329e259ec8491637f893db834a9b6101949d971975bbdddac7e7108b1",
                                         "5433e7fe616b6ed10714105c6f0f0e14c328cd8a683f13e009c26812f7536053",
                                         "bf9b6a4b44565d4b5e12f6c4ae5d974b8c8742dc5cd8697909046b92b7acc3e2",
                                         "056448389aceeef957b5a51ebbc2678ff2af45e8cff1c51cc810ef8fc98b29c6"},
                                        false,
                                        false,
                                        false,
                                        f::Variant::tail,
                                        304U,
                                        "408f182a21ad17ae0de69d2939d845890db2a93b48ca495e3b228d189edd9567",
                                        1521U,
                                        "77d3f93caaeaa9fc579c0a75ff86efc77c3ce4a50a97847712a165fed1369f7f",
                                        0U,
                                        0U,
                                        0U,
                                        0U,
                                        "",
                                        0U,
                                        "",
                                        3412U,
                                        15350U},
                                       {8192U,
                                        11U,
                                        4208477777U,
                                        0U,
                                        6U,
                                        1U,
                                        8188U,
                                        {"37124d69a1285a7e41bbb1a1201c3af93ea0586eecf65767b181a411c14a5681",
                                         "f0d2b1963eef07a70049922fb536ba3fbe0802ab4da2819ab00a0393cbaad8b8",
                                         "eb73119d9224c42d98769891b12848f2dbd1b493b43acd4f26bfaf38b02ce76b",
                                         "f587d67e246f96d39292b3c5411a5673b5cf4eb5675426883d2f25fd383b43a5",
                                         "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
                                         "102b51b9765a56a3e899f7cf0ee38e5251f9c503b357b330a49183eb7b155604"},
                                        true,
                                        false,
                                        false,
                                        f::Variant::literal,
                                        375U,
                                        "531bb9499d7aad1cf6cc94dedc1b2e1d32c056f24e8dc8b4333096edf9407f1d",
                                        363U,
                                        "8a111a8794bc8ec97f2205a57da981f5c9d8c333493578c74791e8d3d647473d",
                                        8U,
                                        8U,
                                        439U,
                                        0U,
                                        "247a8223a8324402d1c3fcf167239cf0a556e0e53aae0c5e3ce1935485d902a6",
                                        58U,
                                        "371ed16c5e67b1cb4689d2f4751c8aa39b29aa045d14ff08f7649d0d20957d36",
                                        1U,
                                        1U},
                                       {8192U,
                                        0U,
                                        699715966U,
                                        0U,
                                        7U,
                                        229U,
                                        6227U,
                                        {"d6dbf3c40a5d94c78bc86e37c5db78110a47a6a37939f78ce378b337d59d9e14",
                                         "a73a43d82118174709deac0f34215ea72e805e4c69fdf65a9d084f0c413b6b54",
                                         "5e76f11c0911f79feb399d28f2db8d692235a44528863d7371680694e51f2ea1",
                                         "8a2a5728c4c13333556094b29b7501860f4c6dbc6912e28721e9b4486e072346",
                                         "529d50797857040bd86e4ce1f034f76a9821bd31e2e4a0dca760d3105f8b2e22",
                                         "377bf2c8458d5a67d5cf1324239f37ab3e819f76436b1abc58ceb8ba4f7cd03d"},
                                        false,
                                        false,
                                        false,
                                        f::Variant::tail,
                                        6867U,
                                        "31dc318e1ec756a09d26143381cac8c27188e06a0569d73dadca2c688987008b",
                                        6844U,
                                        "403ccb6c2d168606945187a7e033200c295006281a88e8a997e1c925f77c1960",
                                        0U,
                                        0U,
                                        0U,
                                        0U,
                                        "",
                                        0U,
                                        "",
                                        0U,
                                        0U},
                                       {32768U,
                                        1U,
                                        2178720503U,
                                        4096U,
                                        8U,
                                        85U,
                                        323U,
                                        {"c35020473aed1b4642cd726cad727b63fff2824ad68cedd7ffb73c7cbd890479",
                                         "e1ce337635c2684f43024a67656880ad3cc19cd94aecb2b47c18f13312067508",
                                         "1abf1cca24fd75fc6da6d3d03124921e3e6f4cf83ba83f0b8693082419edb4af",
                                         "8e08931f1f8e4663460bc7fc7edb6837a3f530abc710ace278d8fa478e31d2bd",
                                         "9e3b51dc5470fd928163b7162562875a19f42ca8a4faa67ac6477982bf850be1",
                                         "89d0e448b9e7c5e6349f0962ff52944bef49b88dc9da6bea25dd41ec8de53c5e"},
                                        true,
                                        true,
                                        true,
                                        f::Variant::tail,
                                        246U,
                                        "a9acc61282699963c8b6bc361244e7a58cd97553a6f7ba1e79ff4f17e990e1fc",
                                        229U,
                                        "64b6cc46ded912bea660437a653eeae05aa6c7c7fe685788a9f235ddf616ac6a",
                                        90U,
                                        87U,
                                        293U,
                                        290U,
                                        "cdf66a54c1d8ff4aa73b6e3167ceb5c98bbc3eddb94483b8f95cc46af466cbcc",
                                        690U,
                                        "9a10b662ebafbfa44a251bd80bac6bd13e135590116b421c4e073774847073d4",
                                        39U,
                                        179U},
                                       {65536U,
                                        15U,
                                        2557588202U,
                                        8192U,
                                        9U,
                                        21U,
                                        47270U,
                                        {"092a40fdf967498bbc54f322cab0b57a44505d156ff089b199928d28513f31e2",
                                         "6bf377eb2e555478f31662808445cd9c50d730f72150b3d66c86a789d3383391",
                                         "74566b0fb3073329552ec05aa73dce69f532f291a36e04abe393c084f2f68a5f",
                                         "3cb4e6a5a89a78f537a807d672b059f1b136bdfc2592632a86fe9878a875d69c",
                                         "878d21b47a46d13fadfcb6f39fbb9d922243c7d739aea16c6b8fb38af6e46e54",
                                         "223d2fbbfd59208157c0812aea6b4884090ec39dff71acd2610d49473915b48a"},
                                        true,
                                        true,
                                        false,
                                        f::Variant::tail,
                                        1319U,
                                        "4d0b3a65d960f0e37e3c5ffc9ba6f21ac5226899633438a18dc9ef8591b67a0c",
                                        1302U,
                                        "65ff95d8dd975ab93ba8c90ca8311def3e31bf07b25ab255a689e0c4125357da",
                                        47U,
                                        49U,
                                        1366U,
                                        0U,
                                        "b4e60281f3b492ffa1612a42aac89e5e2c1ac97474467cfed39b6e606bd31549",
                                        386U,
                                        "b15c93d1b68a6c5f2d4dd55d659a32abcee258d6c39e717f1ac6ec7e138b5034",
                                        15U,
                                        71U}}};
struct ScheduleSpec {
    bool enabled{};
    std::uint32_t oldBits{}, integers{}, decisions{}, width{}, tail{}, minF0{}, maxF0{};
    std::array<std::uint32_t, 4U> rescales{};
    std::string_view oldSha{};
    jr::Work fresh{};
};
constexpr std::array<ScheduleSpec, 10U> schedules{
    {{true,
      218U,
      337U,
      3033U,
      1685U,
      1348U,
      1U,
      254U,
      {0U, 0U, 0U, 0U},
      "e2a0bb4b506a949b3be7de5ba29735e2cef540a7830e9a4a7008f55f74d104ff",
      {{337U, 395U, 365U, 30U, {30U, 32U, 21U}, {0U, 0U, 0U, 0U}, 5U, 54U, 253U},
       335U,
       2U,
       208U,
       {{{3U, 0U, 166U}, {3U, 154U, 11U}}},
       {{{0U, 3U, 3U}, {24U, 79U, 79U}}},
       {{{76U, 20U, 16U}, {196U, 31U, 31U}}}}},
     {true,
      620U,
      1109U,
      6393U,
      3751U,
      2642U,
      1U,
      254U,
      {0U, 0U, 0U, 0U},
      "c6411aa316f6e6fad644a0a1197d6c22563678a9f5dfbc5b4a7b6836b5822759",
      {{1109U, 6382U, 3744U, 2638U, {154U, 168U, 250U}, {0U, 0U, 0U, 0U}, 7U, 1U, 254U},
       1107U,
       2U,
       208U,
       {{{555U, 0U, 0U}, {554U, 0U, 0U}}},
       {{{15U, 0U, 14U}, {0U, 64U, 36U}}},
       {{{61U, 122U, 122U}, {126U, 165U, 196U}}}}},
     {true,
      404U,
      611U,
      5641U,
      3126U,
      2515U,
      1U,
      254U,
      {0U, 0U, 0U, 0U},
      "6d6cfa8f82fd9931709587e255ce09061cdbe1baaf90d372bec016cf393aa79c",
      {{611U, 695U, 652U, 43U, {46U, 43U, 41U}, {0U, 0U, 0U, 0U}, 5U, 46U, 254U},
       609U,
       2U,
       208U,
       {{{3U, 213U, 90U}, {3U, 212U, 90U}}},
       {{{0U, 19U, 19U}, {68U, 113U, 113U}}},
       {{{136U, 31U, 31U}, {196U, 31U, 31U}}}}},
     {true,
      2125U,
      1445U,
      4023U,
      2734U,
      1289U,
      1U,
      254U,
      {0U, 0U, 0U, 0U},
      "cbfda9d8313a95092b7cb3f1e4ea75fc963e76a1fb81d231ba64fa9f0e11656f",
      {{1445U, 4018U, 2730U, 1288U, {437U, 435U, 808U}, {0U, 0U, 0U, 0U}, 10U, 1U, 253U},
       1443U,
       2U,
       97U,
       {{{723U, 0U, 0U}, {323U, 399U, 0U}}},
       {{{2U, 2U, 0U}, {6U, 5U, 4U}}},
       {{{32U, 46U, 32U}, {64U, 61U, 90U}}}}},
     {true,
      2726U,
      453U,
      3955U,
      2204U,
      1751U,
      4U,
      249U,
      {0U, 0U, 0U, 0U},
      "59d0f9d9d52b710b8d19129aea8a6c6fd51110c0409f24b4459440012e15cde3",
      {{453U, 3983U, 2216U, 1767U, {766U, 756U, 1307U}, {0U, 0U, 0U, 0U}, 8U, 4U, 242U},
       451U,
       2U,
       207U,
       {{{134U, 2U, 91U}, {96U, 22U, 108U}}},
       {{{0U, 3U, 1U}, {39U, 120U, 30U}}},
       {{{104U, 105U, 95U}, {166U, 182U, 184U}}}}},
     ScheduleSpec{},
     {true,
      61U,
      3U,
      27U,
      15U,
      12U,
      85U,
      128U,
      {0U, 0U, 0U, 0U},
      "1288ce247105148be23d42c7a263d6e2aefe70b98509d848875cff291d497d28",
      {{3U, 24U, 12U, 12U, {2U, 22U, 0U}, {0U, 0U, 0U, 0U}, 1U, 128U, 128U},
       1U,
       2U,
       25U,
       {{{2U, 0U, 0U}, {1U, 0U, 0U}}},
       {{{0U, 8188U, 0U}, {0U, 0U, 0U}}},
       {{{25U, 25U, 25U}, {1U, 1U, 1U}}}}},
     ScheduleSpec{},
     {true,
      713U,
      171U,
      1355U,
      763U,
      592U,
      9U,
      232U,
      {0U, 0U, 0U, 0U},
      "738fdbd3621229df31e03d60b7f56e9966d542919b247fde0ba76ea9a213212c",
      {{171U, 1329U, 748U, 581U, {193U, 164U, 299U}, {0U, 0U, 0U, 0U}, 7U, 9U, 232U},
       169U,
       2U,
       268U,
       {{{86U, 0U, 0U}, {85U, 0U, 0U}}},
       {{{0U, 2U, 0U}, {1396U, 1024U, 512U}}},
       {{{62U, 89U, 86U}, {204U, 222U, 237U}}}}},
     {true,
      373U,
      43U,
      487U,
      265U,
      222U,
      28U,
      207U,
      {0U, 0U, 0U, 0U},
      "9c7c5011ebb8e4ddfba91e32df203a1abcf115ed873dfb8d46abfc126abf2150",
      {{43U, 469U, 254U, 215U, {108U, 99U, 145U}, {0U, 0U, 0U, 0U}, 7U, 24U, 205U},
       41U,
       2U,
       176U,
       {{{21U, 1U, 0U}, {20U, 0U, 1U}}},
       {{{13683U, 1U, 128U}, {128U, 127U, 3U}}},
       {{{110U, 151U, 151U}, {137U, 155U, 166U}}}}}}};
inline constexpr old::Admission jlFull{old::named, 65536U, 65536U, 65536U};
inline constexpr jt::Admission jtFull{jt::named, 65536U, 65536U, 65536U};
inline constexpr f::Admission full{f::named, 65536U, 65536U, 65536U};
struct Input {
    Bytes source, literal, planWire;
    sp::Plan prior;
};
std::size_t width(std::size_t v) {
    return v < 128U ? 1U : v < 16384U ? 2U : 3U;
}
void finish(Input& in) {
    std::size_t p = 0U, price = 0U;
    for (auto& x : in.prior.phrases) {
        const auto r = static_cast<std::size_t>(x.start) - p;
        check(x.start >= p && x.distance > 0U && x.distance <= x.start && x.length >= 4U &&
              x.length <= in.source.size() - x.start);
        for (std::size_t i = 0U; i < r; ++i)
            in.literal.push_back(in.source[p++]);
        for (std::size_t i = 0U; i < x.length; ++i) {
            check(in.source[p] == in.source[p - x.distance]);
            ++p;
        }
        price += r + width(r) + 4U;
        for (auto v : std::array<std::uint32_t, 3U>{static_cast<std::uint32_t>(r), x.distance, x.length})
            for (unsigned j = 0U; j < 4U; ++j)
                in.planWire.push_back(static_cast<std::byte>((v >> (8U * j)) & 255U));
    }
    price += in.source.size() - p + width(in.source.size() - p);
    while (p < in.source.size())
        in.literal.push_back(in.source[p++]);
    in.prior.raw_lane_price = price;
}
Input input(const Spec& s) {
    Input in;
    in.source.resize(s.n);
    auto x = s.seed, y = s.seed ^ 0x9e3779b9U;
    auto rng = [](std::uint32_t& v) {
        v ^= v << 13U;
        v ^= v >> 17U;
        v ^= v << 5U;
        return v;
    };
    Bytes motif(s.period);
    for (std::size_t i = 0U; i < motif.size(); ++i)
        motif[i] = static_cast<std::byte>(s.kind == 8U ? 0U : s.kind == 6U ? (i * 19U + 5U) & 255U : rng(x) & 255U);
    std::size_t p = 0U;
    auto add = [&](std::size_t r, std::size_t d, std::size_t l) {
        check(r <= s.n - p && d >= 1U && d <= p + r && l >= 4U && l <= s.n - p - r);
        p += r;
        in.prior.phrases.push_back(
            {static_cast<std::uint32_t>(p), static_cast<std::uint32_t>(d), static_cast<std::uint32_t>(l)});
        p += l;
    };
    if (s.kind == 6U)
        add(s.n - 4U, s.period, 4U);
    else if (s.kind == 7U) {
        for (std::size_t i = 0U;; ++i) {
            const auto r = i == 0U ? 37U : 11U + rng(y) % 33U, l = 4U + rng(y) % 11U;
            if (s.n - p < r + 4U)
                break;
            const auto d = 1U + rng(y) % (std::min)(std::size_t{31U}, p + r);
            add(r, d, (std::min)(static_cast<std::size_t>(l), s.n - p - r));
        }
    } else {
        add(s.period, s.period, s.first);
        for (std::size_t i = 0U; p < s.n; ++i) {
            std::size_t r = 0U, l = 0U, d = 0U;
            switch (s.kind) {
            case 0U:
                r = 3U;
                l = 83U;
                d = s.period;
                break;
            case 1U: {
                constexpr std::array<std::size_t, 4U> ls{4U, 8U, 40U, 68U};
                constexpr std::array<std::size_t, 6U> ds{1U, 13U, 31U, 7U, 17U, 23U};
                r = i % 2U ? 14U : 0U;
                l = ls[i % 4U];
                d = s.period * ds[i % 6U];
                break;
            }
            case 2U:
                r = i < 90U ? 1U : 19U;
                l = i < 90U ? 17U : 117U;
                d = s.period * (1U + i % 5U);
                break;
            case 3U:
                r = i % 3U ? 0U : 2U;
                l = 4U + i % 7U;
                d = s.period;
                break;
            case 4U:
                r = rng(y) % 19U;
                l = 4U + rng(y) % 127U;
                d = s.period * (1U + rng(y) % 19U);
                break;
            case 5U:
                r = 0U;
                l = 4U;
                d = s.period * (1U + i % 9U);
                break;
            case 8U: {
                constexpr std::array<std::size_t, 6U> rs{0U, 1U, 4U, 16U, 0U, 2U};
                r = rs[i % 6U];
                l = 4U + (std::size_t{1U} << (i % 12U));
                d = 1U + i % 17U;
                break;
            }
            case 9U: {
                constexpr std::array<std::size_t, 8U> rs{0U, 127U, 128U, 1U, 16384U, 3U, 0U, 15U},
                    ls{0U, 3U, 127U, 128U, 4095U, 4U, 255U, 256U};
                r = rs[i % 8U];
                l = 4U + ls[i % 8U];
                d = s.period * (1U + i % 11U);
                break;
            }
            default:
                throw std::runtime_error("fixed fixture");
            }
            if (s.n - p < r + 4U) {
                break;
            }
            add(r, d, (std::min)(l, s.n - p - r));
        }
    }
    p = 0U;
    auto literal = [&]() {
        in.source[p] = s.period ? motif[p % s.period] : static_cast<std::byte>(rng(x) & 255U);
        ++p;
    };
    for (const auto& row : in.prior.phrases) {
        while (p < row.start)
            literal();
        for (std::size_t i = 0U; i < row.length; ++i) {
            const auto b = in.source[p - row.distance];
            if (s.period)
                check(b == motif[p % s.period]);
            in.source[p++] = b;
        }
    }
    while (p < s.n) {
        literal();
    }
    finish(in);
    return in;
}
void schedule_check(const Input& in, const Spec& s, const ScheduleSpec& want, View predecessor) {
    check(want.enabled);
    const auto a = f::detail::parse(predecessor, false, f::named, in.source.size());
    const auto b = fo::independent::header(predecessor, false, f::named, in.source.size());
    check(a.variant == s.variant && b.kind == s.variant && a.n == s.n && b.n == s.n && a.c == s.c && b.c == s.c &&
          a.m == s.m && b.m == s.m);
    const auto& row = a.rows[0];
    const auto& col = b.row[0];
    check(row.stored == s.G && col.size == s.G && row.bits == want.oldBits && col.bits == want.oldBits &&
          hash(row.body) == want.oldSha && hash(col.bytes) == want.oldSha);
    const js::Geometry g{s.n, s.c, s.m};
    const auto old0 = js::decode(g, row.body, row.bits, f::named), old1 = so::decode(g, col.bytes, col.bits, f::named);
    const auto raw =
        sp::pack_raw_lanes(in.source, in.prior, {sp::kLaneRawMaximum + sizeof(sp::Lanes), in.source.size()});
    check(old0.control == raw[0] && old1.control == raw[0] && old0.length == raw[2] && old1.length == raw[2] &&
          old0.work == old1.work);
    const auto& ow = old0.work;
    check(ow.integers == want.integers && ow.decisions == want.decisions && ow.width == want.width &&
          ow.tail == want.tail && ow.minF0 == want.minF0 && ow.maxF0 == want.maxF0 && ow.rescales == want.rescales);
    // Test-only exact frozen P materialization also proves the two losses and the tie.
    const auto fresh0 = jr::encode(g, old0.control, old0.length, s.P, f::named),
               fresh1 = jo::encode(g, old1.control, old1.length, s.P, f::named);
    check(fresh0.retained && fresh1.retained && fresh0.payload == fresh1.payload && fresh0.payload.size() == s.P &&
          fresh0.bits == s.newBits && fresh1.bits == s.newBits && hash(fresh0.payload) == s.scheduleSha &&
          fresh0.work == want.fresh && fresh1.work == want.fresh);
    const auto cold0 = jr::decode(g, fresh0.payload, fresh0.bits, f::named),
               cold1 = jo::decode(g, fresh1.payload, fresh1.bits, f::named);
    check(cold0.control == raw[0] && cold1.control == raw[0] && cold0.length == raw[2] && cold1.length == raw[2] &&
          cold0.work == want.fresh && cold1.work == want.fresh);
    check(!jr::encode(g, raw[0], raw[2], s.P - 1U, f::named).retained &&
          !jo::encode(g, raw[0], raw[2], s.P - 1U, f::named).retained);
    check((s.P < s.G) == s.offer && s.oldComplete == predecessor.size() + f::outer);
}
struct Selected {
    Bytes prior, body;
    f::Variant variant{};
};
Selected trial(const Input& in, const Spec& s, const ScheduleSpec* want, bool identities = true) {
    if (identities) {
        check(in.source.size() == s.n && in.prior.phrases.size() == s.c && in.literal.size() == s.m &&
              hash(in.source) == s.hashes[0] && hash(in.literal) == s.hashes[1] && hash(in.planWire) == s.hashes[2]);
        const auto raw =
            sp::pack_raw_lanes(in.source, in.prior, {sp::kLaneRawMaximum + sizeof(sp::Lanes), in.source.size()});
        check(hash(raw[0]) == s.hashes[3] && hash(raw[2]) == s.hashes[4] && hash(raw[1]) == s.hashes[5]);
    }
    const auto a = old::encode_phrase(in.source, in.prior, in.source.size(), jlFull),
               b = oldx::phrase(in.source, in.prior, in.source.size(), jlFull);
    check(a.has_value() == b.has_value() && (!identities || a.has_value() == s.jl));
    if (!a) {
        if (identities)
            check(want && !want->enabled);
        return {};
    }
    check(a->body == b->body && a->work == b->work &&
          (!identities || (a->body.size() == s.jlBytes && hash(a->body) == s.jlSha)));
    const auto p = jt::transcode(in.source, in.prior, a->body, a->body.size() + f::outer, jtFull),
               q = jto::transcode(in.source, in.prior, b->body, b->body.size() + f::outer, jtFull);
    check(p.has_value() == q.has_value() && (!identities || p.has_value() == s.jt));
    auto variant = p ? f::Variant::tail : f::Variant::literal;
    const auto& predecessor = p ? p->body : a->body;
    if (p)
        check(p->body == q->body && p->work == q->work &&
              (!identities || (p->body.size() == s.jtBytes && hash(p->body) == s.jtSha)));
    if (identities) {
        check(want && variant == s.variant && (p ? p->rank_resolution_probes : a->rank_resolution_probes) == s.direct &&
              (q ? q->rank_resolution_probes : b->rank_resolution_probes) == s.linked);
        schedule_check(in, s, *want, predecessor);
    }
    Selected result{predecessor, {}, variant};
    const auto n = f::encode_phrase(in.source, in.prior, predecessor, predecessor.size() + f::outer, full),
               o = fo::phrase(in.source, in.prior, predecessor, predecessor.size() + f::outer, full);
    check(n.has_value() == o.has_value() && (!identities || n.has_value() == s.offer));
    if (!n)
        return result;
    check(n->body == o->body && n->work == o->work && n->body.size() < predecessor.size() &&
          n->work.old_complete == predecessor.size() + f::outer && n->work.new_complete == n->body.size() + f::outer &&
          n->work.old_row > n->work.new_row);
    if (identities) {
        check(variant == s.variant && n->work.old_row == s.G && n->work.new_row == s.P &&
              n->work.old_complete == s.oldComplete && n->work.new_complete == s.newComplete &&
              hash(n->body) == s.newSha && n->work.new_bits == s.newBits);
        const auto hdr = f::detail::parse(n->body, true, f::named, in.source.size());
        check(hash(hdr.rows[0].body) == s.scheduleSha && n->rank_resolution_probes == s.direct &&
              o->rank_resolution_probes == s.linked);
    }
    const auto d = f::decode(variant, n->body, f::named, in.source.size()),
               e = fo::decode(variant, o->body, f::named, in.source.size());
    const auto raw =
        sp::pack_raw_lanes(in.source, in.prior, {sp::kLaneRawMaximum + sizeof(sp::Lanes), in.source.size()});
    check(d.bytes == in.source && e.bytes == in.source && d.distance_plane == raw[1] && e.distance_plane == raw[1] &&
          d.work == n->work && e.work == o->work && d.rank_resolution_probes == n->rank_resolution_probes &&
          e.rank_resolution_probes == o->rank_resolution_probes);
    result.body = n->body;
    return result;
}
Bytes fromHex(std::string_view s) {
    Bytes b;
    check(s.size() % 2U == 0U);
    auto nib = [](char c) {
        if (c >= '0' && c <= '9')
            return static_cast<unsigned>(c - '0');
        if (c >= 'a' && c <= 'f')
            return static_cast<unsigned>(c - 'a' + 10);
        throw std::runtime_error("fixed hex");
    };
    for (std::size_t i = 0U; i < s.size(); i += 2U)
        b.push_back(static_cast<std::byte>((nib(s[i]) << 4U) | nib(s[i + 1U])));
    return b;
}
struct Control {
    std::size_t base;
    f::Variant variant;
    unsigned kind;
    std::size_t at;
    std::uint32_t value;
    f::Fault why;
    std::string_view sha;
};
constexpr std::array<Control, 40U> controls{{{0U, f::Variant::tail, 2U, 0U, 1U, f::Fault::magic,
                                              "028c001ba2db78d275c341d16e756599a7cfebbde4b3d2346883b31b3880ce25"},
                                             {1U, f::Variant::literal, 2U, 0U, 1U, f::Fault::magic,
                                              "aa4ec80fbbeba4e80517ab9a4da50cd8bf9c1860f16d7aca1671ba873c93da1a"},
                                             {0U, f::Variant::literal, 0U, 0U, 0U, f::Fault::magic,
                                              "6c6723d95cbcb21b9d50170e51f0e6e9ea37833296fad6c10547ede4b0a4e576"},
                                             {1U, f::Variant::tail, 0U, 0U, 0U, f::Fault::magic,
                                              "7b0b22047da5b7bcdabb4b498688fcb6757d95a0b1684985c6db3579b339ca98"},
                                             {0U, f::Variant::tail, 3U, 0U, 75U, f::Fault::magic,
                                              "759103a8b5da31ba92b9628e1239e4d0664f638c229a555d27268453c4790f66"},
                                             {0U, f::Variant::tail, 4U, 0U, 1U, f::Fault::crc,
                                              "da63114668a260d532710340022cfb60c7d29c773cb11e57503c4d2259d11aaf"},
                                             {1U, f::Variant::literal, 4U, 0U, 1U, f::Fault::crc,
                                              "8511730b9045e0e9a10db8fe569e96bc8d191098042157479e69574609e74130"},
                                             {0U, f::Variant::tail, 1U, 8U, 4U, f::Fault::geometry,
                                              "65d217c1d0bafd3f0613e1a994db1743721aa226f6ed244dd227d552345e1a84"},
                                             {0U, f::Variant::tail, 1U, 8U, 65537U, f::Fault::geometry,
                                              "04186a0717c78ab39cc9fd8a0b496a44a639449350ec5c1743f6268a41ec2fa3"},
                                             {0U, f::Variant::tail, 1U, 8U, 194U, f::Fault::geometry,
                                              "dbedab0fac8b8a86c30b11bce00c6a5c993988a191b9b8e0c1da9b38dfb18152"},
                                             {0U, f::Variant::tail, 1U, 12U, 0U, f::Fault::geometry,
                                              "7dd854a496a3d1a88722bcc86e4d4470e8e32de4f49d175f0c3c621d22279594"},
                                             {0U, f::Variant::tail, 1U, 12U, 16384U, f::Fault::geometry,
                                              "53e73faa4580d0b0619142a07d653dff3d46274db1458c1d34a761994e5d5470"},
                                             {0U, f::Variant::tail, 1U, 16U, 4U, f::Fault::geometry,
                                              "ada4ac9abdaa040e1388cc481f932fc8241000d74693a58ab6486daed1d4dc66"},
                                             {0U, f::Variant::tail, 1U, 20U, 1U, f::Fault::geometry,
                                              "c8e41587b762c646f30b23229f2216c26a4a1791de47a2590d605927d3e3f683"},
                                             {0U, f::Variant::tail, 1U, 24U, 336U, f::Fault::row,
                                              "0ed68ca77044f872d3f85751b233965c416b8ffda89334b38f246ee98676c9d0"},
                                             {0U, f::Variant::tail, 1U, 36U, 2U, f::Fault::row,
                                              "541785cf522cdd24ce2747472dd4a209c6d701f1bd2d4ca40b764cb0dbc1c6d9"},
                                             {0U, f::Variant::tail, 1U, 36U, 4U, f::Fault::row,
                                              "67864c9647c729440feb654720dcd8e4617de81a3f46849b951cbe5a80f55836"},
                                             {0U, f::Variant::tail, 1U, 28U, 4294967295U, f::Fault::partition,
                                              "a2ae2e56ad85ba2a203bff732236c5ed1ebc922751f879bb6d9db2b106ddbbfb"},
                                             {0U, f::Variant::tail, 1U, 28U, 0U, f::Fault::row,
                                              "d4ef4a58d271d64e8a2f277bd1de66ba210337ef2cd2d29927afdc9330c723fd"},
                                             {0U, f::Variant::tail, 1U, 32U, 33U, f::Fault::row,
                                              "452e9b8e66384ec0bff743231167f8a99dc5751b462c6a578b23c6f063436c22"},
                                             {0U, f::Variant::tail, 1U, 32U, 150115U, f::Fault::row,
                                              "4f74bcf74acfcb16e4cf7483cab93350f428baab73b8f5d9bb17c382c176951e"},
                                             {0U, f::Variant::tail, 1U, 32U, 125U, f::Fault::row,
                                              "c43304fbe1fd366074d896a79c675650e47e186f0644b202bc927e95e86daeee"},
                                             {0U, f::Variant::tail, 1U, 40U, 169U, f::Fault::row,
                                              "1cb3819c26b4db3559f2fe8af0da02244182c90f305f76b388046e213b7924b5"},
                                             {0U, f::Variant::tail, 1U, 52U, 5U, f::Fault::row,
                                              "46a6aa4f2436b570c5bfc5d04be7c8533e4c5375b1096b22295004093ff24aee"},
                                             {0U, f::Variant::tail, 1U, 48U, 33U, f::Fault::row,
                                              "f28623e85e4bbad9556a9a2c332ac1e15f0136275b84f55e89247cfa9e580111"},
                                             {0U, f::Variant::tail, 1U, 56U, 0U, f::Fault::row,
                                              "234943ebde0c4c96be775c87a9b547a4ff6558935e57c9d293feb0402763e3fe"},
                                             {0U, f::Variant::tail, 1U, 56U, 15713U, f::Fault::row,
                                              "e2801679286efe7206189b3e89c179c0c371d0087e1341046370942d0b1d0e80"},
                                             {0U, f::Variant::tail, 1U, 68U, 1U, f::Fault::row,
                                              "c467396229f91fe6268112f615e3e1fe194cacd6b367ec15896d44b2c1def7ad"},
                                             {0U, f::Variant::tail, 5U, 0U, 0U, f::Fault::partition,
                                              "a50eafa0fa04cccfdd6e68511a763beef1b13789e70ff2f4cafeaff613736676"},
                                             {0U, f::Variant::tail, 6U, 116U, 0U, f::Fault::schedule_bits,
                                              "40394a3b20046b9530ec234073ad636a810381efdfc223bba4fcb6404624109b"},
                                             {0U, f::Variant::tail, 7U, 0U, 0U, f::Fault::schedule_bits,
                                              "33b3d8ff69356644de43ab95c33ad32e58a93e28b915f967d9e3edf9a5af5adc"},
                                             {0U, f::Variant::tail, 6U, 83U, 0U, f::Fault::schedule_coverage,
                                              "c1212e8556ce9ca03e821d0df9afdf9d085a209b0b3e4321bdfc4e9dd98ef3ae"},
                                             {0U, f::Variant::tail, 6U, 84U, 0U, f::Fault::schedule_canonical,
                                              "f55894458a2b3dc135fb54c5e287b2c6b43e131acd3a16c60592253033eac30a"},
                                             {1U, f::Variant::literal, 1U, 40U, 555U, f::Fault::row,
                                              "1e512422cc41b10cd4b4c9342a625ff1c34bb2ccb579a0c177dbb3c19c257de0"},
                                             {1U, f::Variant::literal, 1U, 52U, 3U, f::Fault::row,
                                              "86f552fa64129fad7ada580a08b8088102f9315c20825bfb76d6431a102480b1"},
                                             {1U, f::Variant::literal, 1U, 56U, 1040U, f::Fault::row,
                                              "0a4c4e3169ff575c1bce9ed40acb44e29dc4acc4e20f31cf499397e21455c20a"},
                                             {1U, f::Variant::literal, 1U, 84U, 1U, f::Fault::row,
                                              "5b08d05c1c39cb6a2096bffad277bf4f318691e4535203fd39187f382a04e995"},
                                             {4U, f::Variant::tail, 0U, 0U, 0U, f::Fault::price,
                                              "4599046da84ba58f0fcee6393e150da590973f8ba21defa040227228941e982a"},
                                             {6U, f::Variant::literal, 0U, 0U, 0U, f::Fault::price,
                                              "247a8223a8324402d1c3fcf167239cf0a556e0e53aae0c5e3ce1935485d902a6"},
                                             {9U, f::Variant::tail, 0U, 0U, 0U, f::Fault::price,
                                              "b4e60281f3b492ffa1612a42aac89e5e2c1ac97474467cfed39b6e606bd31549"}}};
inline void put(Bytes& b, std::size_t at, std::uint32_t x) {
    for (unsigned j = 0U; j < 4U; ++j)
        b[at + j] = static_cast<std::byte>((x >> (8U * j)) & 255U);
}
inline void repair(Bytes& b) {
    put(b, b.size() - 4U, flitz::research::selected_phrase_dependencies::wire::crc(View(b).first(b.size() - 4U)));
}
template <class A, class B> void both(f::Fault why, A&& a, B&& b) {
    ++refused;
    bool x = false, y = false;
    try {
        a();
    } catch (const f::Hold& e) {
        x = e.why() == why;
    }
    try {
        b();
    } catch (const f::Hold& e) {
        y = e.why() == why;
    }
    check(x && y);
}
void directed(const std::array<Selected, 10U>& selected) {
    std::array<Bytes, 10U> base{};
    base[0] = selected[0].body;
    base[1] = selected[1].body;
    base[4] = fromHex(
        "465a43524a52323100500000e20000000300000000000000c5010000660100002f0b000005000000e2000000c100000008060000040000"
        "00df07000080000000f903000003000000f0fff3fdb3186fcfbd28c841a2b62023c9b093ccf9b8e0a07330635e725d0aaff4b92ce8725c"
        "c40de2c54a04b20b523a040c3c5072a99d9034fe7cadfa01671f1f53263895ca57f451dfbbd3c98a10eac8f40bc08dc23f06a767f90f5a"
        "0403ead2db07ad188de8bea4f75613d1b82e1096a16e398d9f58c5fbe9ed8b5e0dfbd3588f3464d8c23b53c85214024adfc030c8d05cbe"
        "011d5d0a501ea1ce9fbab7c6c73d4427701638689e188a51cb686c6464e8b8d357cc475d72e0a6b69e50f03fd17e252fb8007141f67e44"
        "0eb69382ad6a09a944e392a83262a8406f1c397ad0adbc0512b457e7085f468c631b38dc6995fa72e4d626cd8631f06086bee93c4804b7"
        "091bd7d3b072a3941a5b126caee295e382a46e496d2256a7f8c0d803c8aecef09b8d86ca59257fb28672584a4c59efdca2bede33db36ad"
        "33a3a621cc8d38ad70cfd6c2a86dc5b69d48404e0b588363288f35e76d0da333419c8ef8c6c84b81d200000000ca185803d0bc0e46e1f5"
        "d158e2ab30dc6188773fd045f29f25c06b89e8cae6bf7bc3d9c0d66726f27d89cb268edf492854ab2d5fe6c408fcf7eeadba8d8b1b12e6"
        "43c5c79869c22bcec820e0c9be201753551650f38921c8ff46878ca2d724b785b2dad551cda760f89475f32e00b5a6301aa918ff710588"
        "2d3e981d1fa09bc6fc5909399a263b70b02f1402feedf1faaca4163af7602c10cb504fef892b04c5a5fd618a36da8aa22183192cbd8eb7"
        "caae5f623923007f24c54c811ff600000000b22b4e41f07b8549cb6b3760c9389cec869c297932f29942527576668bc74a4d8a474909d6"
        "74ad918f16d87a1302c2e900c2a5c83a75c138a3cd61b90f3bf67328068c95e2d9f9dca6d11b0ca3548d1ed5cffa69fcb8d31ef37c9b71"
        "47e9c4ec3533fae95b5d6b770ee8281fd699ac17c7805e9c8cc94fc9214c4c8000000000829efcbe");
    base[6] = fromHex(
        "465a43524a5231310020000001000000040000000000000003000000080000003a00000005000000010000000100000000000000000000"
        "0000000000000000000000000000000000fc1f0000120100008e08000003000000fffffc400000000004053fe799dca2682dc27eaccb04"
        "003868193216be7c3b72f3cb4a03a5b65910da8374113f16edb4be34f09f545274c53ce6a1c113c9268a1471c21b660439ef6743f4ae23"
        "1caaa559f71eca697f12d704ac39148c8de903439e9e6cffe83273d15f1467cb2eede110a56ab9be64b651d0544ff7dc3d4685ea57f532"
        "14ed3606fee7cdcbec5c94b8f86097c9ee4a82ceff75555418aa6aea4d0e76ba8104a4599b6c334034c07b56d6fca09d0e1083c96bd5a9"
        "8f996c23c8e35b3b54eae6e038198ac147f581f65c68dab9659b0ad6860171f5da8a6cbe53a303847a6034fd7f09a3da8157c5ac160d07"
        "11b7f36acafb29fd6624b85445233e53b0e4e15da55522dc4bc7ec6e44bd09bdd60d4bb22c00000000ee13163d");
    base[9] = fromHex(
        "465a43524a523231000001001500000003000000000000002b0000003100000082010000050000001500000015000000a1000000040000"
        "00a6b80000860400002b24000003000000efffeffd1bf57fa83a44ae28a8f478170f797820598f1e5d0d61601a9537529a0f6956a83fc6"
        "561db26f43814000000000c983584e29010836e96209efb8a1afb580000000007cef5738a66c2b58526e235e6a0e4f2ab377b5cbc46f1c"
        "3925473a46e0cc20df04dd517fc9ccc80eb2ee7f6f2a13c45ea1be72a672478ccf293588fb46abaf621781904f945d1b57b6d764c9a310"
        "c985a0448bd6ec123723725b3491090bd3089fa045aa6994d9ed505dd036c6d2f35f600b38670b1d2084f0311f333d6be70f3ca238268b"
        "b3eaba738b67cf6b0b4d259534b9ea07cd81c40d3da4520c3feff3a00364f670640d05687275da8dec8988023ac3290b756a8b93d50061"
        "2ef66141d2556b856ab606008942bc1552e7b2668b848f83f3d5217fdec6605c3c113156bffc9a7ae41348c29554d7df63526b8538cd82"
        "ac2602f3a076bb3c954db6f9d136eb0259872a36904d304a40c838d3b78117bb0d8ece0d73eef72ce836b4624e16b149f179ed10233927"
        "cdf3baca1de7f67ddcedda9b3ec400e8c185ac966868879a89a2af95c9158bfd0ed1b94c7ed0cb14551b7fb408f57bf3a919e21c835c9e"
        "015f409d7854ec2028073001ccb8b447cbfdd82676434efbecf28e3f4a94c9aa0c1d4e7a92cfb5c98bfa0a9e2be4a038383650c696db0e"
        "dd3c143ba93fc56bc41a2b808474d5c5d3e22f05ef1de05e3dbb54872d55d409f700e98d91bfc861e9d384745fad1f102f2f7291caaa56"
        "4d5fe9c7a70d63fe858270e704cf3182070382686d6d6c01bbf7101b332e8f30c30ffa31f50bb970012e998ce9f4be11b414283027367a"
        "d5e809eee0938551750f3aa446fe653e52b91648ef1ef59d1105b0767cdda5cada40f58f44e87f2912d038757efcd0ac0e57e065b3168b"
        "69ef5bddb56af1900c3500d7461b3a8069f7df0220023a3f111bee55555820e3648fd658fa9e11eb4ea10bd3c7a0205605c296f9ce924d"
        "4c7b23dc1236b9445b2536620e45f26429a9d41aec4c31a73ab7917fe22456a3b8d8974f8c43bc10f46304b7916d0c328f4e67bcb6cf90"
        "7e060a390ebff35ed5bc072402aab7d707c14c85347915a369b752498b50d7cba3520cabbdd1fc7cd84cacdda35889c79d6ad990cde39a"
        "c4f6f02cf70915bdf981b356f9665b04cce73f6bcb9092a712d9ed9c61bf84fe54bf29aaf8d24a378ee94feaf047ff33e10a4e0fe8b386"
        "679d1c639013beefefa2bf9beef94553246b47ba308515b8876ff18b49e08d81263c0d5eda32b09e3aebf44aed79796841da6cb815c131"
        "df6b817a1aa7dd7a47623b1e707bff0a6e163c769d1934e63a30521f8af75f4e2f9afcb205844b07c8d1610d79a03416abc51934f3db06"
        "4ab1a788d5aee0f1ab1a151b7faf9b0ca46757d77254b9214a06a9810a06d78c9af8a864a8efe07c82c654b739b833d2ef068e795d5fb9"
        "4d1fee6bd54f08dc01af6364da639dbb6e7c904ea0dcf07d68e485243b85401dbd3f455c3b40b2a5da84d0c788fa0768659000ff8646e7"
        "51f1c76058fa6ca4cdebc46005d130e220fd577db4b3c671a27b90877ac45e176021776d94400d8cb1e03da6e5c6cb6e380a861652d6ce"
        "feb98486a6633688887ef50b6c341ddb266e55c460b3772675c8fed194abb5637410bd505faa354be72eb485e30e148e41e668b31c8ded"
        "9b7bda8b717431c3d221b255654c35466156f15c8c16a2c01d76a9bce27f00000000001dace1dd");
    for (const auto& c : controls) {
        ++ordinal;
        Bytes b = base[c.base];
        if (c.kind == 1U) {
            put(b, c.at, c.value);
            repair(b);
        } else if (c.kind == 2U) {
            b[c.at] ^= static_cast<std::byte>(c.value);
            repair(b);
        } else if (c.kind == 3U)
            b.resize(c.value);
        else if (c.kind == 4U)
            b.back() ^= static_cast<std::byte>(c.value);
        else if (c.kind == 5U) {
            b.insert(b.end() - 4, std::byte{0U});
            repair(b);
        } else if (c.kind == 6U) {
            b[72U + c.at / 8U] ^= static_cast<std::byte>(1U << (7U - c.at % 8U));
            repair(b);
        } else if (c.kind == 7U) {
            const auto l = f::detail::parse(b, true, f::named, 65536U);
            b[72U + l.rows[0].stored - 1U] |= std::byte{1U};
            repair(b);
        }
        check(hash(b) == c.sha);
        both(
            c.why, [&] { (void)f::decode(c.variant, b, f::named, 65536U); },
            [&] { (void)fo::decode(c.variant, b, f::named, 65536U); });
    }
}
template <class A, class B> void extra(f::Fault why, A&& a, B&& b) {
    ++extraRefused;
    ++ordinal;
    bool x = false, y = false;
    try {
        a();
    } catch (const f::Hold& e) {
        x = e.why() == why;
    }
    try {
        b();
    } catch (const f::Hold& e) {
        y = e.why() == why;
    }
    check(x && y);
}
void admission_controls(const Selected& chosen) {
    const auto in = input(specs[0]);
    const auto& prior = chosen.prior;
    const auto& body = chosen.body;
    check(!prior.empty() && !body.empty());
    const auto incumbent = prior.size() + f::outer;
    const auto denied = [&](f::Fault why, View inputBytes, const sp::Plan& plan, View oldBody, std::size_t price,
                            f::Admission a, const std::atomic_bool* stop = nullptr) {
        extra(
            why, [&] { (void)f::encode_phrase(inputBytes, plan, oldBody, price, a, stop); },
            [&] { (void)fo::phrase(inputBytes, plan, oldBody, price, a, stop); });
    };
    auto a = full;
    a.named_bytes = f::named - 1U;
    denied(f::Fault::budget, in.source, in.prior, prior, incumbent, a);
    a = full;
    a.body_cap = prior.size() - 1U;
    denied(f::Fault::budget, in.source, in.prior, prior, incumbent, a);
    a = full;
    a.body_cap = f::maximum + 1U;
    denied(f::Fault::budget, in.source, in.prior, prior, incumbent, a);
    a = full;
    a.output_cap = in.source.size() - 1U;
    denied(f::Fault::budget, in.source, in.prior, prior, incumbent, a);
    a = full;
    a.output_cap = f::maximum + 1U;
    denied(f::Fault::budget, in.source, in.prior, prior, incumbent, a);
    a = full;
    a.verify_bytes = in.source.size() - 1U;
    denied(f::Fault::budget, in.source, in.prior, prior, incumbent, a);
    a = full;
    a.verify_bytes = f::maximum + 1U;
    denied(f::Fault::budget, in.source, in.prior, prior, incumbent, a);
    denied(f::Fault::geometry, in.source, in.prior, prior, incumbent + 1U, full);
    auto plan = in.prior;
    plan.phrases.clear();
    denied(f::Fault::geometry, in.source, plan, prior, incumbent, full);
    plan = in.prior;
    plan.phrases.pop_back();
    denied(f::Fault::plan, in.source, plan, prior, incumbent, full);
    plan = in.prior;
    plan.phrases.front().distance = 0U;
    denied(f::Fault::plan, in.source, plan, prior, incumbent, full);
    Bytes different = in.source;
    different.front() ^= std::byte{1U};
    denied(f::Fault::plan, different, in.prior, prior, incumbent, full);
    Bytes bad = prior;
    bad.front() ^= std::byte{1U};
    denied(f::Fault::magic, in.source, in.prior, bad, incumbent, full);
    bad = prior;
    bad.back() ^= std::byte{1U};
    denied(f::Fault::crc, in.source, in.prior, bad, incumbent, full);
    const std::atomic_bool stop{true};
    denied(f::Fault::cancelled, in.source, in.prior, prior, incumbent, full, &stop);
    const auto bad_decode = [&](f::Fault why, f::Variant v, View b, std::size_t budget, std::size_t count,
                                const std::atomic_bool* cancel = nullptr) {
        extra(
            why, [&] { (void)f::decode(v, b, budget, count, cancel); },
            [&] { (void)fo::decode(v, b, budget, count, cancel); });
    };
    bad_decode(f::Fault::magic, static_cast<f::Variant>(255U), body, f::named, in.source.size());
    bad_decode(f::Fault::budget, chosen.variant, body, f::named, in.source.size() - 1U);
    bad_decode(f::Fault::budget, chosen.variant, body, f::named - 1U, in.source.size());
    bad_decode(f::Fault::cancelled, chosen.variant, body, f::named, in.source.size(), &stop);
    bad_decode(f::Fault::magic, chosen.variant, prior, f::named, in.source.size());
}
void altered() {
    auto in = input(specs[0]);
    for (std::size_t i = 0U; i < in.source.size(); i += 29U)
        in.source[i] ^= std::byte{32U};
    in.literal.clear();
    in.planWire.clear();
    finish(in);
    check(hash(in.source) == "f5dc98b80f075f6936f44e6a21ee2a449abbf6007aa19063473faf806b7efad6" &&
          hash(in.literal) == "c3700039d998e38bbd451d539f6f2d0eac9fb272547669dc32679a49ffbc32b1");
    auto a = trial(in, specs[0], nullptr, false);
    check(hash(a.prior) == "1ed5fe9c65470208c3d1af1b4143d7f3e8ace63625b9972b56bcca3b98d2e3f0" &&
          hash(a.body) == "d70ddb6ad31fc873e610cbe03c492e4d612007f0b5a9d7846e22fa0187854903");
}
}  // namespace
int main() {
    check(hash({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    std::array<Selected, 10U> selected{};
    std::size_t logical = 0U, phrases = 0U, eligible = 0U, offers = 0U, oldTotal = 0U, retained = 0U;
    phase = 1U;
    for (std::size_t i = 0U; i < specs.size(); ++i) {
        ordinal = i + 1U;
        auto in = input(specs[i]);
        selected[i] = trial(in, specs[i], &schedules[i]);
        logical += in.source.size();
        phrases += in.prior.phrases.size();
        if (!selected[i].prior.empty()) {
            ++eligible;
            oldTotal += selected[i].prior.size() + f::outer;
            if (selected[i].body.empty())
                retained += selected[i].prior.size() + f::outer;
            else {
                ++offers;
                retained += selected[i].body.size() + f::outer;
            }
        }
    }
    check(logical == 290816U && phrases == 6151U && eligible == 8U && offers == 5U && oldTotal == 4833U &&
          retained == 4734U);
    phase = 2U;
    ordinal = 0U;
    directed(selected);
    phase = 3U;
    altered();
    check(refused == 40U);
    phase = 4U;
    ordinal = 0U;
    admission_controls(selected[0]);
    check(extraRefused == 20U);
    std::cout << "FLITZRAM_CR_JR_COMPLETE_DIRECTED PASS cases=10 logical=" << logical << " phrases=" << phrases
              << " eligible=" << eligible << " offers=" << offers << " old_complete=" << oldTotal
              << " selected_complete=" << retained << " malformed=" << refused << " admission=" << extraRefused
              << " checks=" << checks << " named=" << f::named
              << " cold=YES altered=YES corpus=NO device=NO default=NO\n";
}
