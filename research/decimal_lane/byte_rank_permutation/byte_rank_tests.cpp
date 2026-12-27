// Original frozen synthetic RP complete-price/direct-baseline fixtures.
// No natural data, device, product/default or universal ratio claim.
#include "byte_rank_oracle.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace rp = flitz::research::byte_rank_permutation;
namespace f = flitz::research::byte_rank_frame;
namespace o = flitz::research::byte_rank_oracle;
namespace ac = flitz::research::adaptive_context;
namespace tc = flitz::research::tagged_context;
namespace ao = flitz::research::adaptive_oracle;
namespace to = flitz::research::tagged_oracle;
using rp::Bytes;
using rp::View;
constexpr f::Admission full{rp::kNamed, rp::kMax, rp::kMax, rp::kMax};
void check(bool good) {
    if (!good)
        throw std::runtime_error("RP original synthetic fixture mismatch");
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
    std::size_t recipe, extent;
    std::string_view source, rank;
    std::array<std::size_t, 4U> bytes;
    std::array<std::uint32_t, 4U> bits;
    std::array<std::string_view, 4U> payloads;
    std::array<std::string_view, 2U> frames;
    std::array<std::size_t, 8U> work;
    std::size_t old_price, best;
    std::uint32_t selected;
};
constexpr std::array<Kat, 12U> kats{{{0U,
                                      65536U,
                                      "e959c7f60058f2059fed726c2715ce84ee09cf47f4a2f8634ce6afcf7d2e6447",
                                      "7e522d92b3ace9c61ac1f9113fa8585cb43a28d35fa79f878e0130426083a352",
                                      {66186U, 66186U, 66212U, 66212U},
                                      {529485U, 529486U, 529692U, 529692U},
                                      {"2273c10e02ac4beea80e49d9fc95e815021c8ab3b8efba8e9a2d34ff75420357",
                                       "2f4181eb278c16a3cf41348c4ba80eae3296332cf22fee2de88703b26d711d97",
                                       "a13f60cc3c4b69b49d6ed1fcb359ca1130e55c1848c1fc1402364edd4f0fe523",
                                       "fee4442367b6fd93c541e79112cf20a446d3b8ad5a7ba954a853d5accbeba13b"},
                                      {"c94e92b652701ebdb66992180941d85d6652587115cd5ac2665ced75c6cd0b51",
                                       "880a38d79a55040d12a23c0437bc9f6985a34506432da821a0717e2dd366e989"},
                                      {262129U, 262129U, 72384U, 24772U, 164973U, 1078U, 64458U, 8U},
                                      65600U,
                                      65600U,
                                      0U},
                                     {1U,
                                      65536U,
                                      "156c38442089c1323d3e3ba549a6ac24341c47e8b6367bec4740c9b8c865826e",
                                      "85efede9dd5168774a8f3b03e2fba885070dcb1795680ed5d03875fa00e11575",
                                      {148U, 148U, 156U, 156U},
                                      {1178U, 1181U, 1242U, 1245U},
                                      {"4a6ad33f14f64fd2609a7ef490f48682e1a97418fb374f5e921320af09362d37",
                                       "bdf3eba7607c478dac89013b676f47b5ea9ad4dc2e65f2673efa678530bd50a5",
                                       "47f7f0813a1692797b4ac7ce25489f85ef5a986e177dcb67c537e559f51cf1e0",
                                       "374b09bb04a83c5373daf087c1c28cda4143530f8d0ad5001e17aa8988a045d6"},
                                      {"af3452420caf59e271c1c7a64b02a61e2ca7edd655134c9f8c68435eae9ee85e",
                                       "64e956e91b8c68a8525533bdbd290abf2e667d17a1425e48740bd8c66041b319"},
                                      {262129U, 262129U, 262125U, 4U, 0U, 65534U, 2U, 1U},
                                      256U,
                                      256U,
                                      0U},
                                     {2U,
                                      65536U,
                                      "ca30b137ed7d5ff7c1a4a77058297d42a4d18e14c62147421ef41e14d565ed34",
                                      "acb23d67721b5657cf96c396ad3fae40594a2664c403b4fe9b163ba95d984ad2",
                                      {1471U, 471U, 163U, 163U},
                                      {11765U, 3767U, 1298U, 1299U},
                                      {"289d92b7f5a0a2cf8b342a801ce8fd52008aaaa2f52cabb928623539331f7e4f",
                                       "75a13b3c7a2bf7a53b2e925d7b6a8d45743a6c1b8bf1349e2dc7e12f153487e0",
                                       "73c687cf9bd26cf3d9dfb51b3e5d896a403ea46c604b44cfce1f3993d27ae528",
                                       "efba55f0e6f12c07a10aff4154db1a332fef856bd0be78763a08adfc6c8b79bd"},
                                      {"1fa2a38da1675e8c2ca7b74ebc1d5c51dcbf38878efbee320959098d1a068354",
                                       "d09ca5bf5835781a295d4d3923dd79fc217dd7f2e5ac2cdbcb43fe955b9b48db"},
                                      {262129U, 262129U, 262101U, 28U, 0U, 65528U, 8U, 1U},
                                      579U,
                                      271U,
                                      1U},
                                     {3U,
                                      65536U,
                                      "3b1d9e805314963bff352fc2006e4c6ea54dc62ea870253b856c99205b221f7c",
                                      "b60ce3b8c3d808cc8982f7ddb72683d733b3ba54352c3e7789e8c884debf9654",
                                      {59721U, 59721U, 59568U, 59536U},
                                      {477762U, 477762U, 476538U, 476281U},
                                      {"08e9ec66275c805ad02b0bc6a8396931d51aed2ad33a6f01da4af6444f9f633f",
                                       "d25c6de060e97a82e78c2e67f9593bbe47c134eceff7c47dd78de923d2226970",
                                       "49634a3fdffc556e9021beafcd63bd4242f150385e3153e3fb2cb1143909f5d5",
                                       "5509cc81cd4b29ab5f2f675305903540d9bd5868c3c3ed2e8ce6d91718efa61f"},
                                      {"1b3bf400e6498b999ce700450ba4337016a8d20c0a050dd3489400a79f4cb209",
                                       "1f3312bd4cc924dd1ebed509d5e4a58599f74557c8dcd9981a6d6134e4d1e1d3"},
                                      {262129U, 262129U, 69045U, 24808U, 168276U, 153U, 65383U, 5U},
                                      59829U,
                                      59644U,
                                      2U},
                                     {4U,
                                      16384U,
                                      "930c2e020cd002b71035b24cb53865b76e93daad6ecdbfecda61a8413a0fece6",
                                      "d392377ae6cdedceb439cfd5521ee55e144e893f84522e8f25036ddc957f2e6b",
                                      {10780U, 10481U, 9205U, 9175U},
                                      {86238U, 83848U, 73635U, 73394U},
                                      {"ba7ecba39329bdd292998a06a8611685d497f4ef7b600f08a129317ffbffee50",
                                       "d6b9cb9d6457075c25952f63a7499a7e0772051d0fb1f722a7c6e4be03e977c9",
                                       "f14458e1c4727224538c9fb169979f345972d2e39266243795863e426642e869",
                                       "5cbf0afa561609112b83eb0808957cb52e6c62bc3d41d6b71509a9c82dce839c"},
                                      {"d9ab4e05fc7650d9271c5e432e18bdb201150f378013ba6835ba1c35adbc8b08",
                                       "9e84fe92674e78889ecc35e69a900f8040b8a5bc21f9a9b66befcaae61c353fc"},
                                      {65521U, 65521U, 39301U, 16172U, 10048U, 8069U, 8315U, 7U},
                                      10589U,
                                      9283U,
                                      2U},
                                     {5U,
                                      16384U,
                                      "805faba0737266333279a6f69e4adaf4a27fade356001a7817eb6ed2f085f58a",
                                      "1ac9edd0d4a2eb8e371f5fa21b134317e5680b0d1cf16844f797e80afce207ee",
                                      {13839U, 13835U, 13781U, 13780U},
                                      {110706U, 110678U, 110244U, 110233U},
                                      {"b0cd2628d9c6ad2ad1f5f535a5c526abf63b19c495d7131f5084989efc1b4bdf",
                                       "9de1d37333cc0df82e9a137e4fae5c2ecbe4f4206621561dd06ed7962347142b",
                                       "5453ba7cfcb98921de75a66b3a42ccb201dc28bc6a448c7700381fb4ae53e831",
                                       "96c991a61332cdd96ae0b6e6ea71f45d4b0a2a2bd564b1408158522d771a8974"},
                                      {"4383e466a8e7ae4dd967a21b88b86d06a30c243ad915751fab516b882d5142ad",
                                       "0254960c1b312507468fb266efdb69956744584a052270f9eab099b2b3e40da9"},
                                      {65521U, 65521U, 19299U, 20814U, 25408U, 875U, 15509U, 8U},
                                      13943U,
                                      13888U,
                                      2U},
                                     {6U,
                                      65536U,
                                      "30c93b51e624ab8da28d1b911ec5d21ee635584f7c2468bb0d0fe18ef6d4a548",
                                      "34e6d54cc09be4ef40c3cdbb70579007f442e446a51706772f81f6226d13024a",
                                      {14217U, 13469U, 8592U, 8652U},
                                      {113729U, 107745U, 68729U, 69215U},
                                      {"438cf0b7b60f95daeac39724c7d227289d850bf7b8fe0c2b2584744c3ea967bd",
                                       "84f76a91dce5c4544ffd9bf80808b1cb58aa391029e98d3973b819abe438b406",
                                       "7d45e05bad69811921e3afc858b3cac04082748f33948380858f6a03a2a17abd",
                                       "4c696d9c6c6afde33059a0b595f0e3bf35f66ddce0ac3d21d92ca5dac7490507"},
                                      {"777414184fb1371bf3dcf24b8d5ba5b2488dec781828cbaafe92fefe6e58ff8f",
                                       "30be9ecbfb984aec7c60895b87e458479f2169c7cc386b72cc355a6828085258"},
                                      {262129U, 262129U, 227793U, 8808U, 25528U, 65100U, 436U, 2U},
                                      13577U,
                                      8700U,
                                      1U},
                                     {7U,
                                      65536U,
                                      "f4499ba3e1beaf62293dd818c1f6e22afc3702ec8b0f2d2b27a02873607a7eac",
                                      "f25906f1c47300635cdd3606ce792b0875bb0756275550a08c65fa23c9f7fc4a",
                                      {35886U, 34459U, 18211U, 18327U},
                                      {287085U, 275669U, 145684U, 146609U},
                                      {"1f79efd207e52e4a1a7d0dc8e326b0f28fd4e204cd6c51931af38b54fece7dc0",
                                       "c9a6ab5c92424230c0a5daa27b46fae1b1b5eaa978f9509c42cbcbd3a33988d5",
                                       "ec6a269359b697a410f2a6abe94399f46e5f1a555385396365786514ecb6fe5b",
                                       "a19a0872f1ef52a1a5258087b1338c1636514ad7aa4fcccf446f2c1407ab9906"},
                                      {"b3e1d0215ae0c476a05715f2504f17c5ad0305e005521a962f7bb31ad4d2bd13",
                                       "fe730ec1a53a9fea8da97fb533d06e8b9514b0a8cc628dc1237199226af39b7c"},
                                      {262129U, 262129U, 172712U, 16604U, 72813U, 55963U, 9573U, 6U},
                                      34567U,
                                      18319U,
                                      1U},
                                     {8U,
                                      65536U,
                                      "0e5fd65cde5f8002c99216917f9ebec13991fd5fb8d67217254ace217929042f",
                                      "81ac8917e1032382bae401d8ffb14c313524f33fe5351887ee809bc6f500d9ec",
                                      {32738U, 32641U, 28603U, 28769U},
                                      {261902U, 261126U, 228818U, 230150U},
                                      {"fa06aac9c5d330df8412cec69987cc88fb3667ddae11fd757b40233f15a34358",
                                       "9bcee874195a9848695a71d4f90040ea11c8eae1b8da07724793b9f4445809ce",
                                       "2a5d2af45dad60100fd6953bbfbb1d794bc5b6e49f7eb1d4520c50b984ea7008",
                                       "b6cd507209972c7a5e1b0bcb3c746b56e06cbc731041e51a6f9e94ea9eb652a5"},
                                      {"7240ea82ca68252f26fda679e2a486480e5bbefd7fbd7ebb6c854a9b5d66f547",
                                       "19ddf8522ab9ba4d66d4f26b6616ed1eb925660198860fe777a6db06a9287f96"},
                                      {262129U, 262129U, 160215U, 16136U, 85778U, 39331U, 26205U, 10U},
                                      32749U,
                                      28711U,
                                      1U},
                                     {9U,
                                      65536U,
                                      "c9fb5e29675651c00293127a7ca7729c96c8423fc38a2aee018d9c2b983cea29",
                                      "90dcf51437723740a603618be048f5e92994225cf16ce7ff1dddf352d784e3ac",
                                      {16549U, 16739U, 15776U, 16005U},
                                      {132386U, 133909U, 126201U, 128033U},
                                      {"94be780f1592dd2859c5d37285baac9191022a86048e2172635e0f20fd7232c0",
                                       "4f96c567c35a9bfdbbd1c117f9a3158c387932a40a838cf7cf034aa818222652",
                                       "c85be39b1447f427e93eca5bff85a3cc4dc4f7d4565d763cfc843a6e83c8dec9",
                                       "419dbe418b21ed27203463662272df333e6e8901bf1450e97945498b45a8a0b5"},
                                      {"0babd2eb542cd76b003785e6ce15b395e8b86813d75deda23ee2877875228ea6",
                                       "20f9a5c1ea44cff12d95a6c60a80e7c0936bea635670b536e03d6416090787ac"},
                                      {262129U, 262129U, 213618U, 8130U, 40381U, 65519U, 17U, 4U},
                                      16657U,
                                      15884U,
                                      1U},
                                     {10U,
                                      16384U,
                                      "39f2a5921c90beb153f10a122a207b94e56d2334ca69467e5e5c700268440867",
                                      "4f779da927dbc1d8c1c9ff9546e2ea0577f84def8d6fbe0bfc0ae9dd4a3b3722",
                                      {3407U, 2954U, 3253U, 3245U},
                                      {27255U, 23632U, 26020U, 25953U},
                                      {"34c82c5b0d3be9869281569a6036d24cb21c4ef66360c89bfc8ea58df558b799",
                                       "e029fa615fc71b1c2851a7ba966cb6236fb2bdff0d08706925806f5b81168c35",
                                       "59c5074adfbea60bd9e926293c2d9ca4cc154fb40a92575e04b32d55d798d204",
                                       "2079a6e0af4ab7a72d86fca304aeff646abf255fcb415f2ae7f06c52856905a4"},
                                      {"9cbd09ac3cd2361bacc4f7bcc06f5c2b9d51b1891407d61f85660f1a208e65b1",
                                       "5d21c71b54404d8f4f44778c8ae3a95586f4b30a1fa57dccea28bf3669901fb6"},
                                      {65521U, 65521U, 56296U, 6377U, 2848U, 14548U, 1836U, 11U},
                                      3062U,
                                      3062U,
                                      0U},
                                     {11U,
                                      65536U,
                                      "0705a1421b4675e673e985176c1c8e4c06e3eaab5738416b198960531c884283",
                                      "3a2bd2f4a23b2e415862395ccfc4143ddaf1f5a88bc0b4691ee56984fc6fc0c0",
                                      {26814U, 25755U, 25243U, 25236U},
                                      {214508U, 206033U, 201944U, 201886U},
                                      {"53686c85ae1769e28390433883ddc6177c7d875a383eb770838bfab29145d8a5",
                                       "559e3f8ca786bd3d2c9630045d1f1d5a8fb84e203dd8fc2f4e74c730b2016a61",
                                       "fe1a7c0ad8c0b22fa4b1b49d531edd1e0ade3459ba356a6d369eb493f9974e6c",
                                       "8e800850c4b49c3cec32edc28ad39e5a5e1bdfcec7d92bd90bcf711d8e635e61"},
                                      {"75ab9e97e085aa993f9af85b94b67c31b5510f2cb8d68bc7d8f23fb4f1fa3b81",
                                       "fef3da15d848d5d6d9b1a5dae245c0a1937b7c012085a67a3451e9f9c37cf4b2"},
                                      {262129U, 262129U, 195153U, 22940U, 44036U, 43981U, 21555U, 7U},
                                      25863U,
                                      25344U,
                                      2U}}};
constexpr std::array<std::uint32_t, 12U> seeds{0x91a425d7U, 0U,          0U,          0U,
                                               0xc037f891U, 0xa933e10bU, 0x3f74261dU, 0x9db31357U,
                                               0x20bbf3d9U, 0x1afcbe51U, 0xd23a9943U, 0xee98d4acU};
std::uint32_t rng(std::uint32_t& x) {
    x ^= x << 13U;
    x ^= x >> 17U;
    x ^= x << 5U;
    return x;
}
std::uint32_t mix(std::uint32_t x) {
    x = (x ^ (x >> 16U)) * 0x7feb352dU;
    x = (x ^ (x >> 15U)) * 0x846ca68bU;
    return x ^ (x >> 16U);
}
std::string hex_number(std::uint32_t x) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    do {
        out.push_back(digits[x & 15U]);
        x >>= 4U;
    } while (x != 0U);
    std::ranges::reverse(out);
    return out;
}
Bytes make(const Kat& k) {
    check(k.recipe < seeds.size());
    Bytes out(k.extent);
    auto state = seeds[k.recipe];
    if (k.recipe == 10U) {
        std::size_t p = 0U, i = 0U;
        while (p < out.size()) {
            const auto id = hex_number(rng(state) & 4095U);
            const auto v = rng(state) & 1023U, w = rng(state) & 31U;
            const auto line = std::string("record r") + id + " { x=" + std::to_string(v) + "; y=" + std::to_string(w) +
                              "; active=" + (i % 3U != 0U ? "true" : "false") + "; }\n";
            for (const auto c : line) {
                if (p == out.size())
                    break;
                out[p++] = static_cast<std::byte>(static_cast<unsigned char>(c));
            }
            ++i;
        }
        return out;
    }
    constexpr std::array<std::uint32_t, 7U> period{19U, 240U, 73U, 4U, 91U, 219U, 8U};
    constexpr std::array<std::uint32_t, 8U> drift{7U, 19U, 7U, 23U, 11U, 7U, 11U, 29U};
    const auto at = [&](std::size_t p) { return std::to_integer<std::uint32_t>(out[p]); };
    for (std::size_t i = 0U; i < out.size(); ++i) {
        const auto n = static_cast<std::uint32_t>(i);
        std::uint32_t x = 0U;
        switch (k.recipe) {
        case 0U:
            x = rng(state);
            break;
        case 1U:
            x = 65U;
            break;
        case 2U:
            x = period[i % period.size()];
            break;
        case 3U:
            x = (i & 1U) != 0U ? n >> 9U : n >> 1U;
            break;
        case 4U:
            x = i % 128U < 64U ? n >> 7U : rng(state);
            break;
        case 5U: {
            const auto d = n >> 2U, r = n & 3U;
            x = r == 0U ? d : r == 1U ? d >> 8U : r == 2U ? 3U * d + (rng(state) & 3U) : (3U * d) >> 8U;
            break;
        }
        case 6U:
            x = i == 0U ? 37U : (mix(at(i - 1U) + 0x8c3317b5U) & 255U) ^ ((rng(state) & 3U) == 0U ? 0x35U : 0U);
            break;
        case 7U:
            x = i < 2U ? rng(state) & 15U
                       : (mix((at(i - 1U) | (at(i - 2U) << 8U)) ^ 0xb8ab561dU) & 63U) ^
                             ((rng(state) & 3U) == 0U ? 7U : 0U);
            break;
        case 8U:
            x = i < 4U ? rng(state) & 15U
                       : (mix(at(i - 1U) | (at(i - 2U) << 8U) | (at(i - 3U) << 16U) | (at(i - 4U) << 24U)) & 15U) ^
                             ((rng(state) & 7U) == 0U ? 3U : 0U);
            break;
        case 9U:
            if (i < 8U)
                x = rng(state) & 3U;
            else {
                std::uint32_t lo = 0U, hi = 0U;
                for (std::size_t j = 0U; j < 4U; ++j) {
                    lo |= at(i - 1U - j) << static_cast<unsigned>(8U * j);
                    hi |= at(i - 5U - j) << static_cast<unsigned>(8U * j);
                }
                x = (mix(lo ^ (hi * 0x9e3779b1U)) & 3U) ^ ((rng(state) & 7U) == 0U ? 1U : 0U);
            }
            break;
        case 11U:
            x = i < 21845U   ? (i == 0U ? 1U : (at(i - 1U) + ((rng(state) & 3U) == 0U ? 2U : 1U)) & 15U)
                : i < 43690U ? rng(state)
                             : drift[i % drift.size()];
            break;
        default:
            throw std::runtime_error("RP recipe");
        }
        out[i] = static_cast<std::byte>(x & 255U);
    }
    return out;
}
std::array<std::size_t, 8U> semantics(const rp::Work& w) {
    return {w.lookups, w.updates, w.hits, w.cold, w.evictions, w.known, w.unknown, w.max_union};
}
template <class Left, class Right> void paired_refusal(Left left, Right right) {
    bool a = false, b = false;
    try {
        left();
    } catch (const ac::Hold&) {
        a = true;
    }
    try {
        right();
    } catch (const ao::Refused&) {
        b = true;
    }
    check(a && b);
}
void repair_crc(Bytes& b) {
    check(b.size() >= 4U);
    const auto n = b.size() - 4U;
    const auto crc = o::detail::crc(View{b}.first(n));
    for (std::size_t i = 0U; i < 4U; ++i)
        b[n + i] = static_cast<std::byte>((crc >> static_cast<unsigned>(8U * i)) & 255U);
}
void set32(Bytes& b, std::size_t at, std::uint32_t v) {
    check(at + 4U <= b.size());
    for (std::size_t i = 0U; i < 4U; ++i)
        b[at + i] = static_cast<std::byte>((v >> static_cast<unsigned>(8U * i)) & 255U);
}

std::size_t controls(const Bytes& wire, const Bytes& source) {
    std::size_t n = 0U;
    const auto reject = [&](const Bytes& b) {
        paired_refusal([&] { (void)f::decode(b, rp::kNamed, rp::kMax); },
                       [&] { (void)o::decode(b, rp::kNamed, rp::kMax); });
        ++n;
    };
    for (const auto& pair : std::array<std::pair<std::size_t, std::uint32_t>, 9U>{
             {{8U, 0U}, {12U, 1U}, {16U, 2U}, {20U, 3U}, {24U, 1U}, {28U, 0U}, {32U, 33U}, {36U, 0U}, {8U, 65537U}}}) {
        auto b = wire;
        set32(b, pair.first, pair.second);
        repair_crc(b);
        reject(b);
    }
    for (const auto marker : std::array<std::string_view, 7U>{"FZAC0001", "FZDT0001", "FZDP0001", "FZDQ0001",
                                                              "FZCR0001", "FZSL0001", "FZT21TH1"}) {
        auto b = wire;
        for (std::size_t j = 0U; j < marker.size(); ++j)
            b[j] = static_cast<std::byte>(static_cast<unsigned char>(marker[j]));
        repair_crc(b);
        reject(b);
    }
    auto b = wire;
    b.back() ^= std::byte{1};
    reject(b);
    b = wire;
    b.pop_back();
    reject(b);
    b = wire;
    b.push_back(std::byte{0});
    reject(b);
    b = wire;
    b.resize(48U);
    reject(b);
    const auto bits = f::detail::get(wire, 32U);
    if (bits % 8U != 0U) {
        b = wire;
        b[b.size() - 5U] |= std::byte{1};
        repair_crc(b);
        reject(b);
    }
    b = wire;
    const auto ordinal = bits - 1U;
    b[40U + ordinal / 8U] |= static_cast<std::byte>(1U << (7U - ordinal % 8U));
    repair_crc(b);
    reject(b);

    auto limits = full;
    const auto fail_admission = [&](f::Admission a, std::size_t incumbent, View plain) {
        paired_refusal([&] { (void)f::encode(plain, incumbent, a); }, [&] { (void)o::encode(plain, incumbent, a); });
        ++n;
    };
    fail_admission(full, 0U, source);
    fail_admission(full, source.size() + 1U, source);
    fail_admission(full, 1U, {});
    limits.named_bytes = rp::kNamed - 1U;
    fail_admission(limits, source.size(), source);
    limits = full;
    limits.body_cap = source.size() - 1U;
    fail_admission(limits, source.size(), source);
    limits = full;
    limits.body_cap = rp::kMax + 1U;
    fail_admission(limits, source.size(), source);
    limits = full;
    limits.output_cap = source.size() - 1U;
    fail_admission(limits, source.size(), source);
    limits = full;
    limits.output_cap = rp::kMax + 1U;
    fail_admission(limits, source.size(), source);
    limits = full;
    limits.verify_bytes = source.size() - 1U;
    fail_admission(limits, source.size(), source);
    limits = full;
    limits.verify_bytes = rp::kMax + 1U;
    fail_admission(limits, source.size(), source);
    paired_refusal([&] { (void)f::decode(wire, rp::kNamed - 1U, rp::kMax); },
                   [&] { (void)o::decode(wire, rp::kNamed - 1U, rp::kMax); });
    ++n;
    paired_refusal([&] { (void)f::decode(wire, rp::kNamed, source.size() - 1U); },
                   [&] { (void)o::decode(wire, rp::kNamed, source.size() - 1U); });
    ++n;
    return n;
}
}  // namespace

int main() {
    try {
        check(sha(View{}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        const Bytes abc{std::byte{'a'}, std::byte{'b'}, std::byte{'c'}};
        check(sha(abc) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        std::size_t old_total = 0U, new_total = 0U, wins = 0U, eligible = 0U, logical = 0U, controls_count = 0U,
                    ties = 0U;
        Bytes control_wire, control_source;
        for (const auto& k : kats) {
            const auto source = make(k);
            check(sha(source) == k.source);
            const auto r = rp::encode(source, rp::kNamed, rp::kMax);
            const auto alt = o::rank_bytes(source, rp::kNamed, rp::kMax);
            check(r.bytes == alt.bytes && sha(r.bytes) == k.rank && semantics(r.work) == k.work &&
                  r.work.same_state(alt.work));
            const auto cold = rp::decode(r.bytes, rp::kNamed, rp::kMax);
            const auto independent = o::unrank_bytes(r.bytes, rp::kNamed, rp::kMax);
            check(cold.bytes == source && independent.bytes == source && cold.work.same_state(r.work) &&
                  independent.work.same_state(r.work));
            const auto a = ac::encode(source, k.bytes[0]);
            const auto t = tc::encode(source, k.bytes[1]);
            const auto ra = ac::encode(r.bytes, k.bytes[2]);
            const auto rt = tc::encode(r.bytes, k.bytes[3]);
            check(a && t && ra && rt);
            const std::array<View, 4U> payload{a->bytes, t->bytes, ra->bytes, rt->bytes};
            const std::array<std::uint32_t, 4U> bits{a->bits, t->bits, ra->bits, rt->bits};
            check(bits == k.bits);
            for (std::size_t j = 0U; j < payload.size(); ++j) {
                check(payload[j].size() == k.bytes[j] && sha(payload[j]) == k.payloads[j]);
                const auto expected = j < 2U ? View{source} : View{r.bytes};
                const auto restored = (j & 1U) == 0U ? ao::decode(payload[j], bits[j], source.size()).bytes
                                                     : to::decode(payload[j], bits[j], source.size()).bytes;
                check(std::ranges::equal(restored, expected));
            }
            const auto old = 64U + (std::min)({source.size(), 44U + a->bytes.size(), 44U + t->bytes.size()});
            const auto best = (std::min)({old, 108U + ra->bytes.size(), 108U + rt->bytes.size()});
            check(old == k.old_price && best == k.best && old > 64U);
            const auto first = f::encode(source, old - 64U, full);
            const auto second = o::encode(source, old - 64U, full);
            check(first.has_value() == second.has_value() && first.has_value() == (k.selected != 0U));
            if (first) {
                check(first->body == second->body && first->work.same_state(second->work) &&
                      first->work.model == k.selected &&
                      sha(first->body) == k.frames[static_cast<std::size_t>(k.selected - 1U)] &&
                      first->body.size() + 64U == best);
                const auto pc = f::decode(first->body, rp::kNamed, rp::kMax),
                           oc = o::decode(first->body, rp::kNamed, rp::kMax);
                check(pc.bytes == source && oc.bytes == source && pc.work.same_state(oc.work));
                check(!f::encode(source, first->body.size(), full) && !o::encode(source, first->body.size(), full));
                ++ties;
                ++wins;
                if (control_wire.empty() && first->work.bits % 8U != 0U) {
                    control_wire = first->body;
                    control_source = source;
                }
            }
            eligible += static_cast<std::size_t>((old - best) * 100U >= 2U * old);
            logical += source.size();
            old_total += old;
            new_total += best;
        }
        // Fixed independent directed exact hash collision, two-byte tags34/133
        // map to slot7065. A mismatched tag cannot reuse stale successor.
        const Bytes l{std::byte{0}, std::byte{34}}, r0{std::byte{0}, std::byte{133}};
        const auto lk = rp::detail::key(l, 1U), rk = rp::detail::key(r0, 1U);
        const auto la = o::detail::address(l, 1U), ra0 = o::detail::address(r0, 1U);
        check(lk.lo == 34U && rk.lo == 133U && lk.slot == 7065U && rk.slot == 7065U && la.tag == 34U &&
              ra0.tag == 133U && la.slot == lk.slot && ra0.slot == rk.slot);
        {
            rp::detail::Model pm;
            o::detail::Bank om;
            rp::Work pw{}, ow{};
            const auto pl = pm.prepare(l, pw);
            const auto ol = om.observe(l, ow);
            pm.update(pl, 9U, pw);
            om.update(ol, 9U, ow);
            const auto pr = pm.prepare(r0, pw);
            const auto or0 = om.observe(r0, ow);
            pm.update(pr, 77U, pw);
            om.update(or0, 77U, ow);
            const auto again = pm.prepare(l, pw);
            const auto again_o = om.observe(l, ow);
            check(again.list.size == 1U && again.list.bytes[0] == 9U && again_o.known == 1U &&
                  again_o.alphabet[0] == 9U && pw.evictions == 1U && ow.evictions == 1U);
        }
        std::size_t generated = 0U;
        for (auto extent : std::array<std::size_t, 12U>{1U, 2U, 3U, 7U, 8U, 9U, 16U, 31U, 44U, 45U, 256U, 1024U}) {
            Bytes generated_source(extent);
            for (std::size_t i = 0U; i < extent; ++i)
                generated_source[i] = static_cast<std::byte>((i * 29U + i / 17U) & 255U);
            const auto p0 = rp::encode(generated_source, rp::kNamed, rp::kMax);
            const auto q0 = o::rank_bytes(generated_source, rp::kNamed, rp::kMax);
            check(p0.bytes == q0.bytes && p0.work.same_state(q0.work) &&
                  rp::decode(p0.bytes, rp::kNamed, rp::kMax).bytes == generated_source &&
                  o::unrank_bytes(q0.bytes, rp::kNamed, rp::kMax).bytes == generated_source);
            const auto cap = (std::min)(extent, std::size_t{44U});
            check(!f::encode(generated_source, cap, full) && !o::encode(generated_source, cap, full));
            ++generated;
        }
        check(generated == 12U && !control_wire.empty());
        controls_count = controls(control_wire, control_source);
        auto changed = control_source;
        changed[0] ^= std::byte{1};
        const auto changed_frame = f::encode(changed, changed.size(), full);
        const auto changed_oracle = o::encode(changed, changed.size(), full);
        check(changed_frame && changed_oracle && changed_frame->body == changed_oracle->body &&
              f::decode(changed_frame->body, rp::kNamed, rp::kMax).bytes == changed &&
              o::decode(changed_frame->body, rp::kNamed, rp::kMax).bytes == changed && changed != control_source);
        check(logical == 638976U && old_total == 277271U && new_total == 248962U && wins == 9U && eligible == 7U &&
              ties == 9U);
        std::printf("RAM_BYTE_RANK_R1 PASS synthetic=12 logical=%zu direct_old=%zu strict_selected=%zu wins=%zu "
                    "eligible2pct=%zu ties=%zu paired_refused=%zu generated=%zu collision=YES valid_altered=YES "
                    "cold=YES independent=YES full_old_plan=NO natural=NO device=NO\n",
                    logical, old_total, new_total, wins, eligible, ties, controls_count, generated);
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "RAM_BYTE_RANK_R1 HOLD %s\n", e.what());
        return 2;
    }
}
