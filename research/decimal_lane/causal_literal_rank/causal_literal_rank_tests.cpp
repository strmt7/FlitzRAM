// Original synthetic-only fixed schedule fixture, separately frozen KATs.
// NOT the prospective strongest-old comparison cohort or natural data.
#include "causal_literal_rank_oracle.hpp"
#include "../context_rank/context_rank_frame_oracle.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace f = flitz::research::causal_literal_rank;
namespace o = flitz::research::causal_literal_rank_oracle;
namespace ac = flitz::research::adaptive_context;
namespace ao = flitz::research::adaptive_oracle;
namespace rp = flitz::research::byte_rank_permutation;
namespace ro = flitz::research::byte_rank_oracle;
namespace cr = flitz::research::context_rank;
namespace co = flitz::research::context_rank_oracle;
namespace cf = flitz::research::context_rank_frame;
namespace cfo = flitz::research::context_rank_frame_oracle;
namespace af = flitz::research::adaptive_frame;
namespace afo = flitz::research::adaptive_frame_oracle;
namespace th = flitz::research::tagged_context;
namespace to = flitz::research::tagged_oracle;
namespace sp = flitzzip::research::self_phrase;
using f::Bytes;
using f::View;
constexpr f::Admission full{f::kNamed, f::kMax, f::kMax, f::kMax};
void check(bool good) {
    if (!good)
        throw std::runtime_error("RPL fixed synthetic fixture mismatch");
}
// Original fixture-only standard SHA-256, independent of all codec code.
// FIPS 180-4 constants/round recurrence; no dynamic padding allocation.
using Hash = std::array<std::uint32_t, 8U>;
constexpr std::array<std::uint32_t, 64U> K{
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};
void sha_block(Hash& h, View b) {
    check(b.size() == 64U);
    std::array<std::uint32_t, 64U> w{};
    for (std::size_t i = 0U; i < 16U; ++i)
        for (std::size_t j = 0U; j < 4U; ++j)
            w[i] = w[i] * 256U + std::to_integer<std::uint32_t>(b[i * 4U + j]);
    for (std::size_t i = 16U; i < w.size(); ++i) {
        const auto x = w[i - 15U], y = w[i - 2U];
        const auto p = std::rotr(x, 7) ^ std::rotr(x, 18) ^ (x >> 3U);
        const auto q = std::rotr(y, 17) ^ std::rotr(y, 19) ^ (y >> 10U);
        w[i] = w[i - 16U] + p + w[i - 7U] + q;
    }
    auto v = h;
    for (std::size_t i = 0U; i < K.size(); ++i) {
        const auto a = v[0], b0 = v[1], c = v[2], d = v[3], e = v[4], ff = v[5], g = v[6];
        const auto s1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
        const auto ch = (e & ff) ^ (~e & g);
        const auto t1 = v[7] + s1 + ch + K[i] + w[i];
        const auto s0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
        const auto maj = (a & b0) ^ (a & c) ^ (b0 & c);
        v = {t1 + s0 + maj, a, b0, c, d + t1, e, ff, g};
    }
    for (std::size_t i = 0U; i < h.size(); ++i)
        h[i] += v[i];
}
std::string sha(View b) {
    check(b.size() <= ac::kMaxWireBytes + 44U);
    Hash h{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU, 0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    std::size_t p = 0U;
    while (b.size() - p >= 64U) {
        sha_block(h, b.subspan(p, 64U));
        p += 64U;
    }
    std::array<std::byte, 128U> last{};
    const auto remain = b.size() - p;
    std::ranges::copy(b.subspan(p), last.begin());
    last[remain] = std::byte{0x80};
    const auto extent = remain <= 55U ? 64U : 128U;
    const auto bits = static_cast<std::uint64_t>(b.size()) * 8U;
    for (std::size_t j = 0U; j < 8U; ++j)
        last[extent - 1U - j] = static_cast<std::byte>((bits >> static_cast<unsigned>(8U * j)) & 255U);
    sha_block(h, View{last}.first(64U));
    if (extent == 128U)
        sha_block(h, View{last}.subspan(64U));
    constexpr std::string_view hex = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (auto v : h)
        for (unsigned j = 8U; j != 0U; --j)
            out.push_back(hex[(v >> (4U * (j - 1U))) & 15U]);
    return out;
}

struct Kat {
    std::size_t recipe, n, c, l, old, cr_price, selected;
    unsigned mode;
    std::string_view input;
    std::array<std::string_view, 7U> raw_hash;
    std::array<std::size_t, 8U> distance, rank;
    std::size_t resolution;
    std::array<std::size_t, 5U> stored, bits;
    std::array<std::string_view, 5U> row_hash;
    std::array<std::size_t, 2U> rank_stored, rank_bits;
    std::array<std::string_view, 2U> rank_hash;
    std::string_view wire;
};
constexpr std::array<Kat, 14U> kats{{
    {0U,
     9U,
     1U,
     2U,
     73U,
     179U,
     73U,
     0U,
     "de224bbaf9446da7999b3105287eae97ee43ef62997da8f8f1de4e582281d647",
     {"9dcf97a184f32623d11a73124ceb99a5709b083721e878a16d78f596718ba7b2",
      "9b4fb24edd6d1d8830e272398263cdbf026b97392cc35387b991dc0248a628f9",
      "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
      "38164fbd17603d73f696b8b4d72664d735bb6a7c88577687fd2ae33fd6964153",
      "38164fbd17603d73f696b8b4d72664d735bb6a7c88577687fd2ae33fd6964153",
      "ef6cbd2161eaea7943ce8693b9824d23d1793ffb1c0fca05b600d3899b44c977",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
     {0U, 0U, 1U, 0U, 0U, 0U, 7U, 0U},
     {21U, 21U, 17U, 4U, 0U, 6U, 3U, 1U},
     0U,
     {2U, 1U, 0U, 2U, 2U},
     {0U, 0U, 0U, 0U, 0U},
     {"9dcf97a184f32623d11a73124ceb99a5709b083721e878a16d78f596718ba7b2",
      "ef6cbd2161eaea7943ce8693b9824d23d1793ffb1c0fca05b600d3899b44c977",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "9b4fb24edd6d1d8830e272398263cdbf026b97392cc35387b991dc0248a628f9",
      "38164fbd17603d73f696b8b4d72664d735bb6a7c88577687fd2ae33fd6964153"},
     {6U, 6U},
     {47U, 47U},
     {"40f4221211259284d5a1b4ba2e220b2bf3fa273a8becada8e864ea9ad18e8dca",
      "40f4221211259284d5a1b4ba2e220b2bf3fa273a8becada8e864ea9ad18e8dca"},
     ""},
    {1U,
     33U,
     2U,
     7U,
     97U,
     188U,
     97U,
     0U,
     "1b1c54d293b56671eba23853ecb0c2320838122730a9242397f60d3edbd5a0fc",
     {"f63893d26c31b9b18b52648ea348b6184f9f02f0c53334e512ea2081c357a371",
      "d778a0322bd61b92275b082fd6dbc96f42469449dd649aaf044aaa0d13253d12",
      "a0454a24dd4bc418448ca19320519ea3fe544fa1a910868b62ca210614f119f8",
      "a847c50e8eae71b9ab8935de239c935e32c957d433d4b7033cd1ccbb975bbf45",
      "30447544065dc2302a326283166ad5cb0fdb2df2814e1619a46d15d216612366",
      "f566cc6fccc657365c0197accf3a7d6f80f85209ff666ff774f4dcbc524aa842",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
     {1U, 0U, 1U, 1U, 1U, 0U, 31U, 0U},
     {117U, 117U, 86U, 31U, 0U, 25U, 8U, 2U},
     0U,
     {3U, 2U, 0U, 4U, 7U},
     {0U, 0U, 0U, 0U, 0U},
     {"f63893d26c31b9b18b52648ea348b6184f9f02f0c53334e512ea2081c357a371",
      "f566cc6fccc657365c0197accf3a7d6f80f85209ff666ff774f4dcbc524aa842",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "d778a0322bd61b92275b082fd6dbc96f42469449dd649aaf044aaa0d13253d12",
      "a847c50e8eae71b9ab8935de239c935e32c957d433d4b7033cd1ccbb975bbf45"},
     {10U, 10U},
     {75U, 75U},
     {"5eeafd566db12aa3e7f023715c5a47aa79ec1e0a566f670454c63d1eed302cd5",
      "5eeafd566db12aa3e7f023715c5a47aa79ec1e0a566f670454c63d1eed302cd5"},
     ""},
    {2U,
     40U,
     2U,
     30U,
     104U,
     202U,
     104U,
     0U,
     "1d6b576f413d503cfcf4843a17616c96bb8cf27b042cc13da895a9e08da0685f",
     {"d8f2936187fdf4a972d8518a9d2dd5872d8e2c9edc01caf4683564e3ffed2810",
      "bc3817c13bc4e6f192a840895fa937d252db153efb89bb14a6c2ddf1f9c55409",
      "219100f0efe9172146af8c8648ccfd9faa5586c5e5622f2beca8cea6b736f776",
      "01d84e1b311c62578474ac280eb9e9d4812942516e97e8a70401de33ff31623b",
      "446541ac3b4e5cc1236810aa8f9a6c9d27d98157f9164b2663e64a5f00cb80f5",
      "3380453357702bf7b814612834a3be3905440bd283033337adce6e56a6f0e45c",
      "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"},
     {0U, 1U, 1U, 1U, 2U, 16U, 38U, 2U},
     {145U, 145U, 59U, 86U, 0U, 20U, 20U, 5U},
     8U,
     {3U, 2U, 1U, 4U, 20U},
     {0U, 0U, 0U, 0U, 158U},
     {"d8f2936187fdf4a972d8518a9d2dd5872d8e2c9edc01caf4683564e3ffed2810",
      "3380453357702bf7b814612834a3be3905440bd283033337adce6e56a6f0e45c",
      "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
      "bc3817c13bc4e6f192a840895fa937d252db153efb89bb14a6c2ddf1f9c55409",
      "94dc8395f6d4d5954b2d5ada7ede5cf5b6d54f592424a474a642fe4984822146"},
     {20U, 20U},
     {160U, 160U},
     {"cac81d7c5a02e8ed2a6bfdecf404391b40ec16d40e8a7c56464f40b6431d5037",
      "a7f39bd7b4d2d66f9baa89e315a3c176026e8bd218ae62fbd726d2fd48779f1b"},
     ""},
    {3U,
     349U,
     2U,
     324U,
     413U,
     508U,
     413U,
     0U,
     "5c5af8834eaf0137a46df626cb2f2750d90a1448497d7ab20f62f00f3b72d727",
     {"df4f8fbe202d64b3e05d6ad88a962eb6e616b4a9bfe78a95938d24fa83a7e26f",
      "02cda61800ad0908cb1504d290d158e6340fa4438f5b88b21789ee92a7228db9",
      "bf8c2f5ec30652bdeb5cd1f4035f3233c80654b778ec6854af5f6b4f0eacbd0b",
      "5cdfe7b94cd35caa19911b311ea3977a1c0e463efd388cb55f78b19143b2c3cb",
      "e6bd47a1ca68f98406eb3ce14ef16d41065a99b85387e4050ea95b8bc7f74d83",
      "3902bc9a5d6fca267e15d6c0ca9f08e140746fd8a927df2e014d79380b8c114c",
      "85fc7c571e9936de760607ca686e26fd3371168d23414d09be9cc78c473833be"},
     {0U, 0U, 2U, 1U, 2U, 1U, 347U, 10U},
     {1381U, 1381U, 178U, 1184U, 19U, 47U, 302U, 3U},
     0U,
     {4U, 2U, 2U, 4U, 324U},
     {0U, 0U, 0U, 0U, 0U},
     {"df4f8fbe202d64b3e05d6ad88a962eb6e616b4a9bfe78a95938d24fa83a7e26f",
      "3902bc9a5d6fca267e15d6c0ca9f08e140746fd8a927df2e014d79380b8c114c",
      "85fc7c571e9936de760607ca686e26fd3371168d23414d09be9cc78c473833be",
      "02cda61800ad0908cb1504d290d158e6340fa4438f5b88b21789ee92a7228db9",
      "5cdfe7b94cd35caa19911b311ea3977a1c0e463efd388cb55f78b19143b2c3cb"},
     {348U, 348U},
     {2777U, 2778U},
     {"1918a721c751b7a61f18185ee529b9a14e5a05eb2899110ab633a7d0591f6555",
      "527685d6be0c0a7601c68c53d876a07d8ac59330fd78a9f087410ede14c85182"},
     ""},
    {4U,
     12316U,
     512U,
     4124U,
     832U,
     832U,
     525U,
     3U,
     "d64b0c8ea61223c76a659eaf5092a7ecdc0d26f3fb728ee13f1a42dfccb66024",
     {"c22ce31d631efa2ba4e5fe0f51d15833c45df88b6452d978ca78e1cf7548dac3",
      "87a2014a6146c27127f83804de3003089145fcaf7f06464bff88ffb526171a95",
      "0bdebc0a6eea00caadbcac57c221fb8033f8fc07519fba9881e2cac118c4c4da",
      "7d4286cfc8219ee850adbbafe4e0edc3aef3ee9e930cbd2096a0d715f70c0e51",
      "ef39d32b90fa559ee380ac7f9ccdf614d7287db54452311798ea489c42d4fc9e",
      "6138f12e519a775284d1027f1bc1d60abd422433450725ce2715c78305fa8562",
      "7d8c5da7fd418379048e430b33dc8ffcda739e44326b8a5d647dc0ad81ed2157"},
     {511U, 0U, 1U, 511U, 1U, 0U, 12314U, 3U},
     {49249U, 49249U, 48976U, 273U, 0U, 12250U, 66U, 4U},
     0U,
     {17U, 15U, 1U, 31U, 596U},
     {130U, 118U, 0U, 242U, 4768U},
     {"843288c26d6fe9e3f754efbc8bbc5782dca3adcca10ae60f8796acddf33c593d",
      "98cdcfee0a63bb7a6a50d0ab580e5a31688d3ca6e113abd0a42573ccad9c453e",
      "7d8c5da7fd418379048e430b33dc8ffcda739e44326b8a5d647dc0ad81ed2157",
      "d372c23ad9262054c754e4ab47be3b85f6009ff9d84a55bdf140517af7ab2161",
      "e3c5b39705e15c87dd3c16992cc43ea1b4b2fa392221b8117ecc3992ea1d39e3"},
     {303U, 289U},
     {2422U, 2308U},
     {"7ab58c6a0de58edfd31bc7a5972de663062fc86f7d65c95d5198e7600e10676e",
      "4bc028dc16c4f8ee14bff83ca2d4369450ccaa4d47539a6cef17ade2442caac8"},
     "465a52504c3030311c30000000020000050000000000000001020000110000008200000001000000000200000f000000"
     "760000000100000001000000010000000000000000000000000400001f000000f2000000010000001c10000021010000"
     "040900000300000020098d4f1483b5d781c470380000000000100000000000000000000400000000e00c1d916e6f9f17"
     "c75d7cfe75ec00000000000000000000000000400000000007508dd461bd3c8f502ce96acd3bb5194a867a0f0af2af9b"
     "674863a7e16ed4a0fbf24234026c82b663c6a98ae04916ecbabaecb8004f0d76e0424fc846d2a092ebefe16edb51605b"
     "579f300021d63da041ff2fd07ed5862997fd32c7df1db2445218d71da91166c08ee3c036083fee05725930dac1c2c161"
     "05292ad00355d8bc02d9380525cf74f05d469afff3e8853aab2b01ef3be047b3ffe6c13dc480ef727f2d2bfa04bfcc39"
     "d1642aad97218ed535427cd1acefaf914684c8717a1416312140f462293c3b4671baa7220e0121394cff9b1d32d8024e"
     "095374d3d7bdeb29cf4e9f964b79a4b710642dc5f26cb733299922fe70731d2c29f3334b5debf5a993ca3552bfaf2b26"
     "fc200340c12c27d9bdbd04e16f3fe3725872505de0000000003b0edcd6"},
    {5U,
     30788U,
     1024U,
     6204U,
     805U,
     805U,
     397U,
     3U,
     "78457422fcb77c55ded8c811def1d331307d0f5c7ffc2673feb21d55c4f0d88e",
     {"67a4d44e1ea91ef91c59bc71a3a0fcecdf5679b31224055733fca0aeb86b0fdd",
      "20a4b57f725376d4da3464d6992b4e0ff56c654384b0407f4d4fa711f64314bd",
      "71e2c82d86e6f2d798f424005b430748222d53a36ad0ead8856c3fe3e747cff1",
      "7a741d5bc49c3e99b9ae4356f3f9fd6f5cd074a3bb0b60b57593a2f6c25da09d",
      "f886383a38fba4b496d582a80d6511f93c8dcd578238a776baceec11352ab0a0",
      "b904e4261f353249ac83ea29b6a4abe3ca27f63dcf1863751b810321eadae02d",
      "50868f20258bbc9cce0da2719e8654c108733dd2f663b8737c574ec0ead93eb3"},
     {1022U, 0U, 2U, 1023U, 2U, 0U, 30786U, 8U},
     {123137U, 123137U, 122619U, 515U, 3U, 30666U, 122U, 3U},
     0U,
     {18U, 17U, 1U, 37U, 560U},
     {139U, 132U, 0U, 291U, 4476U},
     {"6ae32bbd4569f3c7060db3f36a715910f2977cd66dc0b0ad4c1214f04c9f38a2",
      "cd05f54993491f9e0a3f2136ad1f5cb00101b04d3824306640c02d6650c3058a",
      "50868f20258bbc9cce0da2719e8654c108733dd2f663b8737c574ec0ead93eb3",
      "45a24e2eeae65244a41b74c65849b0f8aa8f99d4b88f1934bce3bcca06c22003",
      "0f66f5758c8ba73f74fa0d7ab36d03d07925750a3b0844f2dfc0b8301f06b746"},
     {156U, 152U},
     {1243U, 1213U},
     {"b85b6e208b67f0ba615125831c5214c77845a78a7bee37ad2b7d2f5b9f9bb038",
      "3febc081c9c72352b8458a25bdf875068573be83febdd289470f1bf7726e91d9"},
     "465a52504c3030314478000000040000050000000000000001040000120000008b000000010000000004000011000000"
     "840000000100000001000000010000000000000000000000000800002500000023010000010000003c18000098000000"
     "bd040000030000004005636ab70a520fde2ded2bf94000000000111e3ee6c0400000000000001000000000f71c2207ed"
     "c44ae2e8793d6001e644eb800000000000000000000000000000000020000000003b778bca777f3225d9a1e3e17a97f5"
     "39a0054762767950ecca2bfe85f071ebcd5beb5753a13e733c5df81be974bf9ad8a2f17ec6374ca5897c7270164ddbd0"
     "e162e340d86a2efa7a7716306d414d6aa0363ea937f3abf6d7ff5252c92bda9ebffb626faf9efcfaf13293152c575163"
     "1ce2227c7fe7d6c1d84c10c000000000000000000000000000000000000000000012b594e000000000458f52b5"},
    {6U,
     65536U,
     16383U,
     4U,
     357U,
     357U,
     357U,
     0U,
     "a1cbdb30233f8ca5786202446a21157e21da0ba7dab4bd98740e785b69c7fc7f",
     {"f2056880ef8b8ef1ce7f4315b5d739eb57106a23d16e04dee5552528b7e4912a",
      "769701cab3315c81d4c0c68c0f9822a363a1a7b30d73d222ee038170482befc9",
      "769701cab3315c81d4c0c68c0f9822a363a1a7b30d73d222ee038170482befc9",
      "69bf0bc46f51b33377c4f3d92caf876714f6bbbe99e7544487327920873f9820",
      "e7ee7301c1b71eaee711eafa1bca86fa0ac689275a408673f6e2f639783ca100",
      "52ce1c28b70817b0a2c177b9a92e894dc1226f9afa57988a74de7d91b2001543",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
     {16382U, 1U, 0U, 16382U, 1U, 1U, 65533U, 0U},
     {262129U, 262129U, 262125U, 4U, 0U, 65534U, 2U, 1U},
     1U,
     {49U, 49U, 0U, 83U, 4U},
     {389U, 389U, 0U, 663U, 0U},
     {"26c699e026a3b316891be66996f49578f8be231a9d34dec94b5ed6ca95017363",
      "26c699e026a3b316891be66996f49578f8be231a9d34dec94b5ed6ca95017363",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "8c294f9ad52117e33c0a36153b5bb3855457dc5dadd29bf4e272a794f20592fb",
      "69bf0bc46f51b33377c4f3d92caf876714f6bbbe99e7544487327920873f9820"},
     {8U, 8U},
     {59U, 59U},
     {"15adef6c09aa4f65f9b693d7adbde294f12616288c57616c1b3bd5dcf4bb49ab",
      "15adef6c09aa4f65f9b693d7adbde294f12616288c57616c1b3bd5dcf4bb49ab"},
     ""},
    {7U,
     257U,
     0U,
     257U,
     321U,
     383U,
     321U,
     0U,
     "702e5e008c2f6971e969da8a7773298c4301551a00eb8fde73bf2a560fe132a9",
     {"e30f7e51e257e9f7da46b7cfb9174bf9ae2d238491fa07e9f85e2915bfa4d829",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "702e5e008c2f6971e969da8a7773298c4301551a00eb8fde73bf2a560fe132a9",
      "39a3039acbfdfabda30336649c51bf1fc0f18fa2fe384fe52122927d3aee2a8e",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
     {0U, 0U, 0U, 0U, 0U, 0U, 255U, 0U},
     {1013U, 1013U, 305U, 697U, 11U, 122U, 135U, 2U},
     0U,
     {2U, 0U, 0U, 0U, 209U},
     {0U, 0U, 0U, 0U, 1671U},
     {"e30f7e51e257e9f7da46b7cfb9174bf9ae2d238491fa07e9f85e2915bfa4d829",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "bc73b258f92bceb723854ed6d3f8772f1fe5f9e2e756e8aa4ba25f3667e33a9c"},
     {164U, 164U},
     {1309U, 1310U},
     {"91338f1f98adf7790de2a477eb59446140486050c146a04fa2700cc84b9bf6d2",
      "3d8669d179bddca7a849b24f5c5087af1f27b9f747a5c9c24381bf877c004566"},
     ""},
    {8U,
     65536U,
     1U,
     1U,
     178U,
     178U,
     178U,
     0U,
     "bf718b6f653bebc184e1479f1935b8da974d701b893afcf49e701f3e2f9f9c5a",
     {"47dc540c94ceb704a23875c11273e16bb0b8a87aed84de911f2133568115f254",
      "db8fed54159afe40ace5b49d702259fd88c9c4009307181824487baab5c6bdea",
      "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
      "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
      "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
      "ef6cbd2161eaea7943ce8693b9824d23d1793ffb1c0fca05b600d3899b44c977",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
     {0U, 0U, 1U, 0U, 0U, 0U, 65533U, 0U},
     {262129U, 262129U, 262125U, 4U, 0U, 65534U, 2U, 1U},
     0U,
     {2U, 1U, 0U, 2U, 1U},
     {0U, 0U, 0U, 0U, 0U},
     {"47dc540c94ceb704a23875c11273e16bb0b8a87aed84de911f2133568115f254",
      "ef6cbd2161eaea7943ce8693b9824d23d1793ffb1c0fca05b600d3899b44c977",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "db8fed54159afe40ace5b49d702259fd88c9c4009307181824487baab5c6bdea",
      "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"},
     {6U, 6U},
     {42U, 42U},
     {"2f4460de444dcd8f3037c1ef8758c1c1f98c9a99b566d86720a058cffce56e1f",
      "2f4460de444dcd8f3037c1ef8758c1c1f98c9a99b566d86720a058cffce56e1f"},
     ""},
    {9U,
     7585U,
     302U,
     3396U,
     4122U,
     4122U,
     4122U,
     0U,
     "ce63fa7f7d2b7871bb729a1213ea8edc9d953b2dd211e30d01aced6d74915ea6",
     {"4a4ddf5e584ad4eea812cf9b129741e5b3afe4f98b2c2848a5666bd744ac1b23",
      "45059abe158e400347a384bd39f1b9bb46d3afb4c7d7a0ffe3e757919641d149",
      "e7184622b5650aa26a9f823914545eb87caddd545e51362a7ab59a6ccfd44f34",
      "7c6cf65bf725765195571123bf403bc8f7f799632537d6d5af5aed1f6416f445",
      "721b48876372a9681612c4c3290e199169d2e23ca217370e4adb0137b68e5dc2",
      "39a8b0d56cb2bf0e9a249d9693fd3228220a641b4b0914b23f902d76bb2094af",
      "ab1b7253225661394a133caa953323fac4de6b5cdafc1c48412cc3d9cb40cd20"},
     {0U, 0U, 302U, 1198U, 302U, 17U, 7583U, 2886U},
     {30325U, 30325U, 15857U, 10394U, 4074U, 3931U, 3654U, 9U},
     0U,
     {16U, 52U, 361U, 125U, 3396U},
     {123U, 414U, 0U, 998U, 0U},
     {"8b23436a775e9046e04fd8b007c52baf0ce1869c9f0d574d27b65e5e6af3bcaf",
      "4216bbf6352b8ca2b487e0bd442fafb05b8cd47b4683f61bf254a10e4624295f",
      "ab1b7253225661394a133caa953323fac4de6b5cdafc1c48412cc3d9cb40cd20",
      "c19c2ec868b69843a17d6701f093d9e4343c8c0aa083cc58ec5b16e8b3dfa30f",
      "7c6cf65bf725765195571123bf403bc8f7f799632537d6d5af5aed1f6416f445"},
     {3456U, 3456U},
     {27643U, 27643U},
     {"4f3c00692aca25a47d1dc58fa6dd05adba2a38e928db557b50dfdb9f3002f2ab",
      "4f3c00692aca25a47d1dc58fa6dd05adba2a38e928db557b50dfdb9f3002f2ab"},
     ""},
    {10U,
     12U,
     1U,
     8U,
     76U,
     185U,
     76U,
     0U,
     "fcf61bdfa6b181613eea2d006a4abe10bc0d481afcd158651d7fc83670530c7b",
     {"88a570240d07fd1ed883b7b9088e175a70b2ea0dd11295678c248edcbeadea5e",
      "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
      "99be5efb88ca2013bd8e4eb035fd42d5245468fe9afa70d8ba9c1c419a48c4e8",
      "7c6ffafd3f4df0cbbe53b658b6d2eafa63a81284faec969250c71084e64fd6a1",
      "4ac0083a61fd11ed847d6b9e08fdc2c45a8a2eb4e67787edc48172394759bd2f",
      "e52d9c508c502347344d8c07ad91cbd6068afc75ff6292f062a09ca381c89e71",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
     {0U, 1U, 0U, 0U, 1U, 1U, 10U, 0U},
     {33U, 33U, 14U, 19U, 0U, 5U, 7U, 1U},
     1U,
     {2U, 1U, 0U, 2U, 8U},
     {0U, 0U, 0U, 0U, 0U},
     {"88a570240d07fd1ed883b7b9088e175a70b2ea0dd11295678c248edcbeadea5e",
      "e52d9c508c502347344d8c07ad91cbd6068afc75ff6292f062a09ca381c89e71",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
      "7c6ffafd3f4df0cbbe53b658b6d2eafa63a81284faec969250c71084e64fd6a1"},
     {11U, 11U},
     {85U, 85U},
     {"15fff7c800d2ae8e27fc5cf7a25dea3b7b54a9a74a65335f94cb2819eb07ecd1",
      "15fff7c800d2ae8e27fc5cf7a25dea3b7b54a9a74a65335f94cb2819eb07ecd1"},
     ""},
    {11U,
     12356U,
     768U,
     3140U,
     540U,
     540U,
     399U,
     3U,
     "49f4e06139dedfb76d4bbe58c7084dd1eb3e214050f79a70ee8e5aa1b17e564e",
     {"6a9d662386a85c797e8f6eb6b1c090af5ea1beecc800f699f20b562b5cc97f3c",
      "4fd254d272e94cf16ceff0755f075df9957a31f5eea3c88095202a0d4a6f5130",
      "7d4207e15b48f7418fe4ce729ec8726589313d4a02983618e095db0124172662",
      "897f39af86d1d952577b3b526a8e26270a229b36b9053e285bf883e64a548ecb",
      "faba37ede479b6fc08fe82f9ca873a3228991c7737b1c713bc089c02315740ec",
      "e8086fa8cccdc06ab82d6effaccc47142957645a328aab731c5204618662336b",
      "7d8c5da7fd418379048e430b33dc8ffcda739e44326b8a5d647dc0ad81ed2157"},
     {767U, 0U, 1U, 767U, 1U, 0U, 12354U, 3U},
     {49409U, 49409U, 49122U, 287U, 0U, 12285U, 71U, 3U},
     0U,
     {16U, 16U, 1U, 34U, 301U},
     {123U, 123U, 0U, 269U, 2403U},
     {"171a35dcb19179db82a39a62b3e74f1c3f2b025a6408628d3a7b6059e253939a",
      "f57b99a8aff6aea08a3e6e5d13bc3548d44daccb60bce851bf18396291f0bbe6",
      "7d8c5da7fd418379048e430b33dc8ffcda739e44326b8a5d647dc0ad81ed2157",
      "6cd2479a9db7ce017f86d4dfadc208bb26002c8f08c7187f84c104fe7789df9b",
      "cbfe0854e36368bf9492a04b40af8e202ee026fe6dbcae35b2b3aa3dd94f2fb8"},
     {326U, 160U},
     {2602U, 1275U},
     {"c3c2275ef89a1613d8981d51478b4bee168cd6e760b68408a15c5b43da934160",
      "10a435cfd07974f2c3f1536de54fb5bb6550878d7858cc6addedf1d719647708"},
     "465a52504c3030314430000000030000050000000000000001030000100000007b000000010000000003000010000000"
     "7b000000010000000100000001000000000000000000000000060000220000000d01000001000000440c0000a0000000"
     "fb040000030000004403969b9990ade0a3981de00000000010000000000000000000002000000000e00811b2eb34a3d8"
     "65b20685106f200000000000000000000000000000000800000000032691b5e0840489c78da22788e0000c24b2cf5783"
     "c768df192222cb0c26b5536120da21ec69ebc8b5ac1807c5333f89ed04d3afccd1e94796822cee5802196473bf81b4f1"
     "24e8ef6549b4a314cba522aca17596a369dcf914c7699ed699a2ab2553283608c545675eea89ce8268c0471f88f4de7c"
     "ca990b2ed96c2cef2fb7a6829d9d8dcd237c2431b43604f353390135a31bbd388d6b269060f6e0000000000b09b5f2"},
    {12U,
     13380U,
     1024U,
     5188U,
     861U,
     861U,
     359U,
     3U,
     "c786cd63ae54ab0c3b2fcca6f5b8b8508229dc025ef28acd2b702719571ee1a0",
     {"620818947012016a400c662b411959a70b70a5cf4d2f4c8f3758b1d281a932a1",
      "28df96630158c0dcf9a246eb5407868d5928a4af29933c899c2220b19520b568",
      "98f5c04eee33b1f2327a79f56cfe4cc98a8fc1e29c9b7bc0d0b0809124be361f",
      "39bd8c8e255cf9588927802961afbcd233047e311600d573ce841e182af4474a",
      "229fa905186a560ae02063c09138a795d3568f2b9950774b4f89ae54ecd80de0",
      "9dae99923b3c1091b291a967dbb60fb20e1b1d6f70fcfe23be20e1e70a7cab25",
      "148de9c5a7a44d19e56cd9ae1a554bf67847afb0c58f6e12fa29ac7ddfca9940"},
     {1023U, 0U, 1U, 1023U, 1U, 1U, 13378U, 4U},
     {53505U, 53505U, 53005U, 495U, 5U, 13291U, 89U, 7U},
     0U,
     {17U, 16U, 1U, 35U, 620U},
     {136U, 127U, 0U, 277U, 4955U},
     {"386a9e696eb3fa8537b2ffaf3f0f501d7681e7e499fe3136c89414adaf599f68",
      "68d6e7c03d105e126b99f1f470f5eea5ba29627a2d2648fa55243ea4889d2d41",
      "148de9c5a7a44d19e56cd9ae1a554bf67847afb0c58f6e12fa29ac7ddfca9940",
      "9a1faeba34acffc5a302b55d317bbf30a65179de1d505dbc1fc9c05df9964f63",
      "7ca3a93ea575924cf93e641ad19777dcedbda0bdc0d43be0e0b5a30a7aad0b89"},
     {148U, 118U},
     {1182U, 939U},
     {"b1a7235b052b22e1baeaf21f0f3fd84886a695b1fe48557b37cbdaf0971fa69f",
      "46297f12a99297f6455ee8cdf7f13e0e4c9830687d7b8e6e6362e97d26991d07"},
     "465a52504c30303144340000000400000500000000000000010400001100000088000000010000000004000010000000"
     "7f0000000100000001000000010000000000000000000000000800002300000015010000010000004414000076000000"
     "ab0300000300000045047e05baad2f05e1e52b9fd1000000001100000000000000000000020000000070040bdd3e069c"
     "839eb3080c9c1af1600000000000000000000000000000000800000000032691b5e0840489c78da22788e0000c24b2cf"
     "5783c768df192222cb0c26b5536120da21ec69ebc8b5ac1807c5333f89ed04d3afccd1e94796822cee5802196473bf81"
     "b4f124e8ef6fa89fffbbd6c3f117c4eb009c26e77005c0bcf9b4ccaff564c8fc4b9b4d0d7881f0c47cd106796a4d2000"
     "000000a38dc836"},
    {13U,
     11844U,
     512U,
     3652U,
     1789U,
     1789U,
     415U,
     3U,
     "83245ba9ebd13b5e20f2733ce6c51038cc04fe9202a8d0cf350fc0c4aa3b4d1c",
     {"c64f9c8de5ee3631ae6bcba330f166ae21a8bc37f82ab40f109de868814258f1",
      "87a2014a6146c27127f83804de3003089145fcaf7f06464bff88ffb526171a95",
      "baae4b5968c366f63ce2bbc4a3ec2611a6f43d3300ec9c8fb765eed5222a085b",
      "b7c53762f3096d4236450b43437fbda33ca33de85fe241354c52e57ccbe42e7e",
      "8dd607f221b41d9e8f71a1d680e8cd3f76c6413440169393846698d8be25a55e",
      "d1eab8cf42546e1379f0dd5bf7558bc5d95159415f672f285bd38bb7a7d1cf7e",
      "fde502858306c235a3121e42326b53228b7ef4690eeed92a2b2eafe73c03a3ef"},
     {511U, 0U, 1U, 511U, 1U, 0U, 11842U, 4U},
     {47361U, 47361U, 36576U, 7568U, 3217U, 10579U, 1265U, 8U},
     0U,
     {16U, 15U, 1U, 31U, 1554U},
     {128U, 118U, 0U, 242U, 12431U},
     {"8412a601c94b83ebec3fdcbd19b419d64e2608b782815966e628bf0161ccda0d",
      "daf40694e898c503d99b32680359b29385f6dda63934f71e1b58d5dbc7038cd4",
      "fde502858306c235a3121e42326b53228b7ef4690eeed92a2b2eafe73c03a3ef",
      "d372c23ad9262054c754e4ab47be3b85f6009ff9d84a55bdf140517af7ab2161",
      "0e9a20bdad9464f5f351f4efd8ac9e9dda38b84ec55b9458a6ed1becc30ef732"},
     {240U, 180U},
     {1915U, 1439U},
     {"55c21e53456fce67c67fe891859ab1d6512ba95b597a4bdc26864a922e06ba81",
      "5632ed2b3e33b9b11b42ebf2ec90e8fa537e194167ebab3a3d4ef50cc576597e"},
     "465a52504c303031442e000000020000050000000000000001020000100000008000000001000000000200000f000000"
     "760000000100000001000000010000000000000000000000000400001f000000f200000001000000440e0000b4000000"
     "9f0500000300000047064ad545e87c1713e3b8d300000000110000000000000000000400000000f00c1d916e6f9f17c7"
     "5d7cfe75ec000000000000000000000000004000000000032691b5e0840489c78da22788e0000c24b2cf5783c768df19"
     "2222cb0c26b5536120da21ec69ebc8b5ac1807c5333f89ed04d3afccd1e94796822cee5802196473bf81b4f124e8ef88"
     "5db0aa62e946d6893c43a9affd87df7cd96e213fdd46128920a88518eb78b69d0b51a30d2044c6f00125929ef9024ab4"
     "e86983759d899e24b528c8c554c2f9cd319a69e4954d27d2a06585c34743bd2889c19ba5683531aa2da7ff4148bde9bb"
     "fa7dd207d9974e00000000eab0660a"},
}};
struct Fixture {
    Bytes data;
    sp::Plan plan;
    std::size_t after{}, control{}, literals{};

    void literal(unsigned x) {
        data.push_back(static_cast<std::byte>(x & 255U));
        ++literals;
    }
    void literal(std::initializer_list<unsigned> v) {
        for (auto x : v)
            literal(x);
    }
    void match(std::size_t distance, std::size_t length) {
        const auto p = data.size();
        check(distance > 0U && distance <= p && length >= 4U && length <= 65535U && p + length <= 65536U && p >= after);
        plan.phrases.push_back(
            {static_cast<std::uint32_t>(p), static_cast<std::uint32_t>(distance), static_cast<std::uint32_t>(length)});
        control += sp::varint_size(p - after);
        for (std::size_t j = 0U; j < length; ++j)
            data.push_back(data[data.size() - distance]);
        after = data.size();
    }
    void add(std::initializer_list<unsigned> v, std::size_t distance, std::size_t length) {
        literal(v);
        match(distance, length);
    }
    void finish() {
        control += sp::varint_size(data.size() - after);
        plan.raw_lane_price = control + literals + 4U * plan.phrases.size();
        check(!data.empty() && data.size() <= 65536U);
    }
};
[[nodiscard]] Fixture fixture(std::size_t recipe) {
    Fixture b{};
    if (recipe == 0U) {
        b.add({65U}, 1U, 7U);
        b.literal(66U);
    } else if (recipe == 1U) {
        b.add({32U, 33U}, 2U, 17U);
        b.add({33U, 34U}, 2U, 9U);
        b.literal({35U, 36U, 32U});
    } else if (recipe == 2U) {
        for (unsigned j = 0U; j < 8U; ++j)
            b.literal({19U, 77U, j + 1U});
        b.literal({19U, 77U});
        b.match(24U, 4U);
        b.add({19U, 77U}, 5U, 6U);
        b.literal({77U, 19U});
    } else if (recipe == 3U) {
        for (unsigned i = 0U; i < 320U; ++i)
            b.literal(i * 67U + (i >> 3U) * 19U);
        b.match(319U, 17U);
        b.add({90U, 91U, 92U}, 7U, 8U);
        b.literal(14U);
    } else if (recipe == 4U) {
        for (unsigned i = 0U; i < 32U; ++i)
            b.literal((i * 29U + 7U) & 63U);
        b.match(16U, 16U);
        for (unsigned i = 0U; i < 511U; ++i) {
            const auto p = b.data.size();
            for (unsigned j = 0U; j < 8U; ++j)
                b.literal((std::to_integer<unsigned>(b.data[p - 1U - j]) ^ (i & 7U) ^ j) & 63U);
            b.match(16U, 16U);
        }
        b.literal({9U, 17U, 33U, 49U});
    } else if (recipe == 5U) {
        for (unsigned i = 0U; i < 64U; ++i)
            b.literal(i * 11U + 59U);
        b.match(32U, 32U);
        for (unsigned i = 0U; i < 1023U; ++i) {
            const auto p = b.data.size();
            for (unsigned j = 0U; j < 6U; ++j) {
                const auto k = j & 3U;
                b.literal((std::to_integer<unsigned>(b.data[p - 1U - k]) * 13U +
                           std::to_integer<unsigned>(b.data[p - 5U + k]) * 7U + (i & 3U) + j) &
                          127U);
            }
            b.match(24U, 24U);
        }
        b.literal({4U, 8U});
    } else if (recipe == 6U) {
        b.add({42U, 42U, 42U, 42U}, 1U, 4U);
        for (std::size_t i = 1U; i < 16383U; ++i)
            b.match(1U, 4U);
    } else if (recipe == 7U) {
        for (unsigned i = 0U; i < 257U; ++i)
            b.literal(i * 23U + (i >> 2U));
    } else if (recipe == 8U) {
        b.add({0x61U}, 1U, 65535U);
    } else if (recipe == 9U) {
        std::uint32_t state = 0x9bc7a15dU;
        auto random = [&]() {
            state ^= state << 13U;
            state ^= state >> 17U;
            state ^= state << 5U;
            return state;
        };
        for (unsigned i = 0U; i < 80U; ++i)
            b.literal(random());
        b.match(67U, 24U);
        for (unsigned i = 0U; i < 301U; ++i) {
            const auto p = b.data.size();
            for (unsigned j = 0U; j < 11U; ++j)
                b.literal(j % 3U == 0U ? random() : std::to_integer<unsigned>(b.data[p - 1U - j]) * 19U + i);
            b.match(1U + (i * 17U) % (std::min)(std::size_t{4096U}, p), 4U + i % 21U);
        }
        b.literal({71U, 72U, 73U, 74U, 75U});
    } else if (recipe == 10U) {
        b.add({19U, 77U, 1U, 19U, 77U}, 3U, 4U);
        b.literal({3U, 5U, 7U});
    } else {
        const auto k = recipe - 11U;
        check(k < 3U);
        constexpr std::array<std::size_t, 3U> lens{12U, 8U, 16U}, runs{4U, 5U, 7U}, counts{768U, 1024U, 512U},
            distances{16U, 24U, 32U};
        // Explicit prescribed literal ranks from the separate precommitted
        // branch fixtures. No metric-driven generation; exact hash below.
        ro::detail::Bank model;
        rp::Work work{};
        auto rank_lit = [&](unsigned rank) {
            const auto prepared = model.observe(b.data, work);
            check(rank < 256U);
            const auto value = prepared.alphabet[rank];
            model.update(prepared, value, work);
            b.literal(value);
        };
        for (unsigned i = 0U; i < 64U; ++i)
            rank_lit((i * 7U + 3U) & 255U);
        for (unsigned i = 0U; i < counts[k]; ++i) {
            for (unsigned j = 0U; j < runs[k]; ++j)
                rank_lit(k == 0U ? (j == 2U ? 1U : 0U) : k == 1U ? ((i + j) & 1U) : ((i * 3U + j * 5U) & 7U));
            const auto pos = b.data.size();
            b.match(distances[k], lens[k]);
            for (std::size_t j = pos; j < b.data.size(); ++j) {
                const auto prepared = model.observe(View{b.data}.first(j), work);
                model.update(prepared, std::to_integer<std::uint8_t>(b.data[j]), work);
            }
        }
        for (unsigned i = 0U; i < 4U; ++i)
            rank_lit(i);
    }
    b.finish();
    return b;
}
std::array<std::size_t, 8U> dist(const cr::Work& w) {
    return {w.repeat, w.ranked, w.fresh, w.repeat_probes, w.rank_queries, w.rank_probes, w.insertions, w.tail_bits};
}
std::array<std::size_t, 8U> rank(const rp::Work& w) {
    return {w.lookups, w.updates, w.hits, w.cold, w.evictions, w.known, w.unknown, w.max_union};
}
Bytes unhex(std::string_view hex) {
    check(hex.size() % 2U == 0U);
    Bytes out(hex.size() / 2U);
    auto digit = [](char x) {
        check((x >= '0' && x <= '9') || (x >= 'a' && x <= 'f'));
        return x <= '9' ? static_cast<unsigned>(x - '0') : static_cast<unsigned>(x - 'a' + 10);
    };
    for (std::size_t i = 0U; i < out.size(); ++i)
        out[i] = static_cast<std::byte>(16U * digit(hex[2U * i]) + digit(hex[2U * i + 1U]));
    return out;
}
template <class F> void refuses(F&& call) {
    bool got = false;
    try {
        call();
    } catch (const std::runtime_error&) {
        got = true;
    }
    check(got);
}
void repair_crc(Bytes& b) {
    const auto at = b.size() - 4U;
    const auto crc = ro::detail::crc(View{b}.first(at));
    for (std::size_t j = 0U; j < 4U; ++j)
        b[at + j] = static_cast<std::byte>((crc >> (8U * j)) & 255U);
}
void patch(Bytes& b, std::size_t at, std::size_t x) {
    check(at + 4U <= b.size());
    for (std::size_t j = 0U; j < 4U; ++j)
        b[at + j] = static_cast<std::byte>((x >> (8U * j)) & 255U);
}
void paired_frame(View bad) {
    refuses([&] { (void)f::decode(bad, f::kNamed, f::kMax); });
    refuses([&] { (void)o::decode(bad, f::kNamed, f::kMax); });
}
void paired_joint(std::size_t n, std::size_t c, View control, View tags, View tail, View lengths, View ranks) {
    refuses([&] { (void)f::detail::restore(n, c, control, tags, tail, lengths, ranks); });
    refuses([&] { (void)o::detail::restore(n, c, control, tags, tail, lengths, ranks); });
}
void directed() {
    auto good = unhex(kats[4U].wire);
    const auto n = kats[4U].n, c = kats[4U].c;
    paired_frame(View{good}.first(107U));
    paired_frame(View{good}.first(good.size() - 1U));
    {
        auto b = good;
        b.push_back(std::byte{0U});
        paired_frame(b);
    }
    {
        auto b = good;
        b[0] ^= std::byte{1U};
        repair_crc(b);
        paired_frame(b);
    }
    {
        auto b = good;
        b.back() ^= std::byte{1U};
        paired_frame(b);
    }
    constexpr std::array<std::pair<std::size_t, std::size_t>, 18U> fields{{{8U, 0U},
                                                                           {8U, 65537U},
                                                                           {8U, 461U},
                                                                           {12U, 0U},
                                                                           {12U, 16385U},
                                                                           {16U, 4U},
                                                                           {20U, 1U},
                                                                           {24U, 0U},
                                                                           {24U, 65537U},
                                                                           {28U, 65537U},
                                                                           {32U, 0U},
                                                                           {36U, 2U},
                                                                           {40U, 0U},
                                                                           {56U, 30721U},
                                                                           {72U, 1U},
                                                                           {88U, 0U},
                                                                           {100U, 0U},
                                                                           {100U, 1U}}};
    for (auto [at, value] : fields) {
        auto b = good;
        patch(b, at, value);
        repair_crc(b);
        paired_frame(b);
    }

    // Exact causal failures from valid directed source schedule rows.
    auto t = fixture(2U);
    auto raw = sp::pack_raw_lanes(t.data, t.plan, {cr::kOldRawMaximum + sizeof(sp::Lanes), 65536U});
    auto plane = cr::encode(t.data, {raw[0], raw[1], raw[2], raw[3]}, 2U, {f::kNamed, t.data.size()});
    auto ranks = f::detail::collect(t.data, raw, 2U).ranks;
    const auto tn = t.data.size();
    {
        auto q = raw[0];
        q[0] = std::byte{0xff};
        paired_joint(tn, 2U, q, plane.tags, plane.tail, raw[2], ranks);
    }
    {
        auto q = raw[0];
        q.push_back(std::byte{0U});
        paired_joint(tn, 2U, q, plane.tags, plane.tail, raw[2], ranks);
    }
    {
        auto q = raw[0];
        q[0] = std::byte{0U};
        paired_joint(tn, 2U, q, plane.tags, plane.tail, raw[2], ranks);
    }
    {
        auto q = plane.tags;
        q[0] = std::byte{29U};
        paired_joint(tn, 2U, raw[0], q, plane.tail, raw[2], ranks);
    }
    {
        auto q = plane.tags;
        q[0] = std::byte{0U};
        paired_joint(tn, 2U, raw[0], q, plane.tail, raw[2], ranks);
    }
    {
        auto q = plane.tail;
        q.back() |= std::byte{1U};
        paired_joint(tn, 2U, raw[0], plane.tags, q, raw[2], ranks);
    }
    paired_joint(tn, 2U, raw[0], plane.tags, {}, raw[2], ranks);
    paired_joint(tn, 2U, raw[0], plane.tags, plane.tail, View{raw[2]}.first(3U), ranks);
    {
        auto q = raw[2];
        q[0] = std::byte{255U};
        paired_joint(tn, 2U, raw[0], plane.tags, plane.tail, q, ranks);
    }
    paired_joint(tn, 2U, raw[0], plane.tags, plane.tail, raw[2], View{ranks}.first(ranks.size() - 1U));
    {
        auto q = ranks;
        q.push_back(std::byte{0U});
        paired_joint(tn, 2U, raw[0], plane.tags, plane.tail, raw[2], q);
    }
    paired_joint(tn + 1U, 2U, raw[0], plane.tags, plane.tail, raw[2], ranks);
    paired_joint(tn, 3U, raw[0], plane.tags, plane.tail, raw[2], ranks);
    refuses([&] { (void)f::decode(good, f::kNamed - 1U, n); });
    refuses([&] { (void)o::decode(good, f::kNamed - 1U, n); });
    refuses([&] { (void)f::decode(good, f::kNamed, n - 1U); });
    refuses([&] { (void)o::decode(good, f::kNamed, n - 1U); });
    auto p = fixture(4U);
    check(p.plan.phrases.size() == c);
    auto wrong = p.plan;
    wrong.raw_lane_price++;
    refuses([&] { (void)f::encode_phrase(p.data, wrong, n, full); });
    refuses([&] { (void)o::encode_phrase(p.data, wrong, n, full); });
    auto cap = full;
    cap.named_bytes--;
    refuses([&] { (void)f::encode_phrase(p.data, p.plan, n, cap); });
    refuses([&] { (void)o::encode_phrase(p.data, p.plan, n, cap); });
    check(f::detail::select_mode(20U, 10U, 11U) == 2U);
    check(f::detail::select_mode(20U, 10U, 10U) == 2U);
    check(f::detail::select_mode(20U, 11U, 10U) == 3U);
    check(f::detail::select_mode(20U, 20U, 20U) == 0U);
    check(f::detail::select_mode(20U, std::nullopt, 19U) == 3U);
    check(f::detail::select_mode(20U, 19U, std::nullopt) == 2U);
    check(f::detail::select_mode(20U, std::nullopt, std::nullopt) == 0U);
    check(f::detail::select_mode(20U, 0U, 21U) == 0U);
}
void one(const Kat& k) {
    const auto thing = fixture(k.recipe);
    check(thing.data.size() == k.n && thing.plan.phrases.size() == k.c && thing.literals == k.l &&
          sha(thing.data) == k.input);
    auto old = sp::pack_raw_lanes(thing.data, thing.plan, {cr::kOldRawMaximum + sizeof(sp::Lanes), 65536U});
    auto ca = cr::encode(thing.data, {old[0], old[1], old[2], old[3]}, k.c, {f::kNamed, k.n});
    auto cb = co::encode(thing.data, {old[0], old[1], old[2], old[3]}, k.c, {f::kNamed, k.n});
    auto ra = f::detail::collect(thing.data, old, k.c);
    auto rb = o::detail::collect(thing.data, old, k.c);
    check(ca.tags == cb.tags && ca.tail == cb.tail && ca.work == cb.work && dist(ca.work) == k.distance);
    check(ra.ranks == rb.ranks && ra.work.same_state(rb.work) && rank(ra.work) == k.rank);
    const std::array<View, 7U> raw{old[0], old[2], old[1], old[3], ra.ranks, ca.tags, ca.tail};
    for (std::size_t i = 0U; i < raw.size(); ++i)
        check(sha(raw[i]) == k.raw_hash[i]);
    auto ja = f::detail::restore(k.n, k.c, old[0], ca.tags, ca.tail, old[2], ra.ranks);
    auto jb = o::detail::restore(k.n, k.c, old[0], cb.tags, cb.tail, old[2], rb.ranks);
    check(ja.bytes == thing.data && jb.data == thing.data && ja.distance == old[1] && jb.distance == old[1] &&
          ja.literals == old[3] && jb.literal == old[3] && ja.distance_work == ca.work && jb.distances == ca.work &&
          ja.rank_work.same_state(ra.work) && jb.rank.same_state(rb.work) && jb.resolution == k.resolution &&
          ja.resolution == ca.work.ranked);
    const std::array<View, 5U> plain{old[0], ca.tags, ca.tail, old[2], old[3]};
    for (std::size_t i = 0U; i < plain.size(); ++i) {
        auto a = af::detail::choose(Bytes(plain[i].begin(), plain[i].end()));
        auto b = afo::detail::choose(Bytes(plain[i].begin(), plain[i].end()));
        check(a.body == b.bytes && a.bits == b.bits && a.mode == b.mode && a.body.size() == k.stored[i] &&
              a.bits == k.bits[i] && sha(a.body) == k.row_hash[i]);
    }
    {
        const auto a = ac::encode(ra.ranks, ac::kMaxWireBytes);
        const auto b = ao::encode(rb.ranks, ac::kMaxWireBytes);
        const auto t = th::encode(ra.ranks, ac::kMaxWireBytes);
        const auto u = to::encode(rb.ranks, ac::kMaxWireBytes);
        check(a && b && t && u);
        check(a->bytes == b->bytes && a->bits == b->bits && a->bytes.size() == k.rank_stored[0] &&
              a->bits == k.rank_bits[0] && sha(a->bytes) == k.rank_hash[0]);
        check(t->bytes == u->bytes && t->bits == u->bits && t->bytes.size() == k.rank_stored[1] &&
              t->bits == k.rank_bits[1] && sha(t->bytes) == k.rank_hash[1]);
    }
    const auto prior = cf::encode_phrase(thing.data, thing.plan, k.n, full);
    const auto oldprice = prior ? prior->body.size() + 64U : k.n + 64U;
    check(oldprice == k.old && k.old == (std::min)(k.n + 64U, k.cr_price));
    const auto incumbent = k.old - 64U;
    const auto a = f::encode_phrase(thing.data, thing.plan, incumbent, full);
    const auto b = o::encode_phrase(thing.data, thing.plan, incumbent, full);
    check(a.has_value() == b.has_value() && a.has_value() == !k.wire.empty());
    if (!a) {
        check(k.selected == k.old && k.mode == 0U);
        return;
    }
    const auto exact = unhex(k.wire);
    check(a->body == exact && b->body == exact && exact.size() + 64U == k.selected && a->work.same_state(b->work) &&
          a->work.mode == k.mode && a->work.generic_literal == k.stored[4]);
    const auto cold = f::decode(b->body, f::kNamed, k.n);
    const auto cold2 = o::decode(a->body, f::kNamed, k.n);
    check(cold.bytes == thing.data && cold2.bytes == thing.data && cold.distance_plane == old[1] &&
          cold2.distance_plane == old[1] && cold.work.same_state(cold2.work));
    const auto price = exact.size();
    check(!f::encode_phrase(thing.data, thing.plan, price, full) &&
          !o::encode_phrase(thing.data, thing.plan, price, full) &&
          !f::encode_phrase(thing.data, thing.plan, price - 1U, full) &&
          !o::encode_phrase(thing.data, thing.plan, price - 1U, full));
    const auto plus = f::encode_phrase(thing.data, thing.plan, price + 1U, full);
    const auto plus2 = o::encode_phrase(thing.data, thing.plan, price + 1U, full);
    check(plus && plus2 && plus->body == exact && plus2->body == exact);
    refuses([&] { (void)cf::decode(exact, cf::kNamed, k.n); });
    refuses([&] { (void)cfo::decode(exact, cf::kNamed, k.n); });
    if (prior)
        paired_frame(prior->body);
}
}  // namespace
int main() {
    for (const auto& k : kats)
        one(k);
    directed();
    std::puts("T21_RPL_STANDALONE_OK kat=14 accepted=5 nooffer=9 mode2_whole=0 mode3_whole=5 selector=8 tie=5 plus=5 "
              "minus=5 paired_frame=23 paired_causal=13 paired_admission=4 old_reader=10 reverse=5 max_n=65536 "
              "max_count=16383 named=5015554 cold=YES independent=YES full_old_plan=NO natural=NO device=NO");
}
