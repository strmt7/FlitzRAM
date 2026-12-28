// Original standalone directed clean primitive tests. Only fixed invented math.
#include "owned_phrase_primitives.hpp"
#include "owned_wire_primitives.hpp"
#include "owned_v2_sha256.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace p = flitz::research::owned_phrase;
namespace w = flitz::research::owned_wire;
namespace d = flitz::research::app_owned_v2::digest;
using p::Byte;
using p::Bytes;
using p::View;
std::size_t checks = 0U, refused = 0U;
void check(bool good) {
    ++checks;
    if (!good)
        throw std::runtime_error("clean phrase directed fixture mismatch");
}
// Test-only larger source-role digest; same previously qualified owner-original
// SHA round primitive; no change to the bounded product digest contract.
std::string hash(View input) {
    check(input.size() <= 8U * p::kMaxWindow);
    d::detail::Hash state{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                          0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    std::size_t pos = 0U;
    while (input.size() - pos >= 64U) {
        d::detail::sha_block(state, std::span<const Byte, 64U>{input.data() + pos, 64U});
        pos += 64U;
    }
    std::array<Byte, 128U> last{};
    const auto remain = input.size() - pos;
    std::ranges::copy(input.subspan(pos), last.begin());
    last[remain] = Byte{0x80U};
    const auto extent = remain <= 55U ? 64U : 128U;
    const auto bits = static_cast<std::uint64_t>(input.size()) * 8U;
    for (unsigned j = 0U; j < 8U; ++j)
        last[extent - 1U - j] = static_cast<Byte>((bits >> (8U * j)) & 255U);
    d::detail::sha_block(state, std::span<const Byte, 64U>{last.data(), 64U});
    if (extent == 128U)
        d::detail::sha_block(state, std::span<const Byte, 64U>{last.data() + 64U, 64U});
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result;
    result.reserve(64U);
    for (auto x : state)
        for (unsigned j = 8U; j != 0U; --j)
            result.push_back(digits[(x >> (4U * (j - 1U))) & 15U]);
    return result;
}
void append16(Bytes& b, std::uint16_t x) {
    b.push_back(static_cast<Byte>(x & 255U));
    b.push_back(static_cast<Byte>(x >> 8U));
}
void append32(Bytes& b, std::uint32_t x) {
    for (unsigned j = 0U; j < 4U; ++j)
        b.push_back(static_cast<Byte>((x >> (8U * j)) & 255U));
}
Bytes graph_wire(std::span<const p::Match> rows) {
    Bytes out;
    out.reserve(8U * rows.size());
    for (const auto& row : rows) {
        append16(out, row.distance);
        append16(out, row.length);
        append16(out, row.candidates_examined);
        append16(out, row.bytes_compared);
    }
    return out;
}
Bytes plan_wire(const p::Plan& plan) {
    Bytes out;
    out.reserve(12U * plan.phrases.size());
    for (const auto& row : plan.phrases) {
        append32(out, row.start);
        append32(out, row.distance);
        append32(out, row.length);
    }
    return out;
}
struct Fixture {
    std::size_t n;
    unsigned kind;
    std::uint32_t seed;
    unsigned graph;
    std::size_t start, length;
    std::uint64_t candidates, comparisons, verified;
    std::size_t price, phrases;
    std::string_view source_sha, graph_sha, plan_sha;
    std::array<std::string_view, 4U> lane_sha;
};
constexpr std::array<Fixture, 22U> fixtures{{{1U,
                                              0U,
                                              1U,
                                              0U,
                                              0U,
                                              0U,
                                              0ULL,
                                              0ULL,
                                              0ULL,
                                              2U,
                                              0U,
                                              "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
                                              "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc",
                                              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                              {"4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"}},
                                             {4U,
                                              0U,
                                              2U,
                                              0U,
                                              0U,
                                              0U,
                                              0ULL,
                                              0ULL,
                                              0ULL,
                                              5U,
                                              0U,
                                              "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
                                              "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925",
                                              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                              {"e52d9c508c502347344d8c07ad91cbd6068afc75ff6292f062a09ca381c89e71",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"}},
                                             {6U,
                                              0U,
                                              3U,
                                              0U,
                                              0U,
                                              0U,
                                              2ULL,
                                              1ULL,
                                              9ULL,
                                              7U,
                                              0U,
                                              "b0f66adc83641586656866813fd9dd0b8ebb63796075661ba45d1aa8089e1d44",
                                              "54dec3ab5533394217da49dc9b3d19788038dda019a1fd9ab5828e8e733d987e",
                                              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                              {"67586e98fad27da0b9968bc039a1ef34c939b9b8e523a8bef89d478608c5ecf6",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "b0f66adc83641586656866813fd9dd0b8ebb63796075661ba45d1aa8089e1d44"}},
                                             {7U,
                                              0U,
                                              4U,
                                              0U,
                                              0U,
                                              0U,
                                              3ULL,
                                              3ULL,
                                              15ULL,
                                              7U,
                                              1U,
                                              "837885c8f8091aeaeb9ec3c3f85a6ff470a415e610b8ba3e49f9b33c9cf9d619",
                                              "a7447896a7dc466781554aecb8de69459a7e9b6b76cc8caac04f91b28953b859",
                                              "e8f134283812477c84225d40b471238cd39e36e9b397cab71db0f190537976a1",
                                              {"47dc540c94ceb704a23875c11273e16bb0b8a87aed84de911f2133568115f254",
                                               "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
                                               "99be5efb88ca2013bd8e4eb035fd42d5245468fe9afa70d8ba9c1c419a48c4e8",
                                               "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"}},
                                             {17U,
                                              1U,
                                              5U,
                                              0U,
                                              0U,
                                              0U,
                                              9ULL,
                                              36ULL,
                                              72ULL,
                                              11U,
                                              1U,
                                              "5436f2a4000f4a942ccb696e608fa38ba3196294ade280d831dfd6ca4b633bb8",
                                              "dbe55ad9a24c068d2d58995318485ca7935fc098446c4434057afe1a5be5e78a",
                                              "e92653e0213187678fab7a347c5eea06bb4e6bb8e42af110aca3a304f919c4a9",
                                              {"2921a11f25dadaa24aa79a548e4e81508c2e5e56af2d833d65e2bcce448ce2f5",
                                               "c0ba8a33ac67f44abff5984dfbb6f56c46b880ac2b86e1f23e7fa9c402c53ae7",
                                               "e545d395bb3fd971f91bf9a2b6722831df704efae6c1aa9da0989ed0970b77bb",
                                               "28aa56c727b3999910cff5ec38aba45294c48a45c678d8bf70be09dce933f224"}},
                                             {31U,
                                              3U,
                                              6U,
                                              0U,
                                              0U,
                                              0U,
                                              0ULL,
                                              0ULL,
                                              0ULL,
                                              32U,
                                              0U,
                                              "01a7cffc9910196be3703076926497c9440a43f32433a805c812881c2e5e9ce8",
                                              "b3ab6982980fddf460a2f47adb428475ce9afa89092fd034499d017a35993f05",
                                              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                              {"ffe679bb831c95b67dc17819c63c5090d221aac6f4c7bf530f594ab43d21fa1e",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "01a7cffc9910196be3703076926497c9440a43f32433a805c812881c2e5e9ce8"}},
                                             {64U,
                                              2U,
                                              7U,
                                              0U,
                                              0U,
                                              0U,
                                              0ULL,
                                              0ULL,
                                              0ULL,
                                              65U,
                                              0U,
                                              "970db945c3f04339ac7ea12a4acb5405cdc7b5dd676053ae250aef16d5c206bc",
                                              "076a27c79e5ace2a3d47f9dd2e83e4ff6ea8872b3c2218f66c92b89b55f36560",
                                              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                              {"c3641f8544d7c02f3580b07c0f9887f0c6a27ff5ab1d4a3e29caf197cfc299ae",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "970db945c3f04339ac7ea12a4acb5405cdc7b5dd676053ae250aef16d5c206bc"}},
                                             {129U,
                                              1U,
                                              8U,
                                              0U,
                                              0U,
                                              0U,
                                              121ULL,
                                              7260ULL,
                                              7744ULL,
                                              11U,
                                              1U,
                                              "4c7b3b8cadc87cdf2549377330217840ccce6c6acf73c3f0789bd31b3fc0032e",
                                              "3e1d47870643737cc9a1cef8afe9ee2eeb5f55dfeef35d9f44fca15aeb1c8e9d",
                                              "2612eaada35dcd0276ec8966c91c0aac0312127ef8b7a73f03bc6fc8e9aea7fe",
                                              {"2921a11f25dadaa24aa79a548e4e81508c2e5e56af2d833d65e2bcce448ce2f5",
                                               "c0ba8a33ac67f44abff5984dfbb6f56c46b880ac2b86e1f23e7fa9c402c53ae7",
                                               "14f825b2bbc32dd8d196367fa8776873069c12a8954d8da7513aa7704ddd09eb",
                                               "28aa56c727b3999910cff5ec38aba45294c48a45c678d8bf70be09dce933f224"}},
                                             {257U,
                                              3U,
                                              9U,
                                              0U,
                                              0U,
                                              0U,
                                              563ULL,
                                              3668ULL,
                                              3630ULL,
                                              79U,
                                              7U,
                                              "c4d263e9d30982cdf2372a4b21ec46b6fcfe1a18dc3af28a9074fead9ff158c9",
                                              "4a04b53b3b501623e56a786ba63bf66df503178410e26c676506afad1b20b700",
                                              "2e1382b52f1c3f261d963ff6e3004336e574f0e349c7172e273b1362bb17a3cf",
                                              {"7fdb68368d25d4def125b25af53a8700ca34dea935da04326fa44741054c0049",
                                               "6a90c3f4b40ebfbdd207e274c3cb2e15ddb46b4409cc494c46f5950aaf3bec94",
                                               "003e17bfa6063a60cfb248bbde2bf8a209c065809fee361a5dabcdb0c070a991",
                                               "15576488be374870818a55c9cc6916420a2abd143c63b2021d7060cc40dd8396"}},
                                             {1024U,
                                              3U,
                                              3430008U,
                                              0U,
                                              0U,
                                              0U,
                                              6692ULL,
                                              258028ULL,
                                              244360ULL,
                                              96U,
                                              10U,
                                              "3aaeebc99066cc88bc8ee1f3dd7023a462372f2846f1ee7582cbdbab08f894ea",
                                              "286394760fe4bc8eff0aa98bbd974ee3ce8a6cbbaf3ba7f6f6e823b6bb91fe32",
                                              "7a5109b01dcd8d898befd94fe8a42989e52780bf35ebd6c5698cf44cd8edc296",
                                              {"db92e27be085d463c509fab4206684e72665a24eaeb16e0ff5831ed262c8855e",
                                               "adcd57e0c2668a487e42f4584c2955f0fde45a9a6bd59f7d12afdf64e606198a",
                                               "539b5b8e5900a5b74767cf2a4bb6b669c235ac4081f16fff8ce1c01d30fc71d6",
                                               "f626ad875b3d0a7a2bebceee15875f8509799cbc08fa16b3bb12de2a8bdbd420"}},
                                             {4097U,
                                              3U,
                                              11259375U,
                                              0U,
                                              0U,
                                              0U,
                                              31677ULL,
                                              7165088ULL,
                                              7091004ULL,
                                              96U,
                                              10U,
                                              "b3f6c3bf76fa854fd8ab33c6182a8061c01eea984c3ebcc3d83d10d2ff771d1f",
                                              "1d330f18c9d03268f2b7f8471888f46a6d3ac70a648906f519c58cf954a973e7",
                                              "0f68e051e258de78e4674b69ae958eca2b1205713b8eb9c793196c5a1a08de8b",
                                              {"db92e27be085d463c509fab4206684e72665a24eaeb16e0ff5831ed262c8855e",
                                               "adcd57e0c2668a487e42f4584c2955f0fde45a9a6bd59f7d12afdf64e606198a",
                                               "aa5ec6e948a9a11b59908dadd85e422794c5c6b07f6607a3657f9c1052d44fa7",
                                               "77cc3a84167a01a4ec263e0f43416da666a8c6629115ca163cf094530947288c"}},
                                             {127U,
                                              4U,
                                              1U,
                                              1U,
                                              0U,
                                              0U,
                                              0ULL,
                                              0ULL,
                                              0ULL,
                                              128U,
                                              0U,
                                              "e72900ef77a9950306e473769d066e78dfde3c6c8e30c05444edf96f711ad3db",
                                              "5817bc65840cf706e658b883fc8a08c91551deb915ac9f5844e0cf807cf0b705",
                                              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                              {"620bfdaa346b088fb49998d92f19a7eaf6bfc2fb0aee015753966da1028cb731",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "e72900ef77a9950306e473769d066e78dfde3c6c8e30c05444edf96f711ad3db"}},
                                             {128U,
                                              4U,
                                              1U,
                                              1U,
                                              0U,
                                              0U,
                                              0ULL,
                                              0ULL,
                                              0ULL,
                                              130U,
                                              0U,
                                              "3cea7f04e525a3de0cef6f29fa28ad0fcee47158d97b2d30b68d93dee3f2597d",
                                              "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef",
                                              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                              {"4f2e968b543c835e6648ddcc49faeb6987b4c293d8cd50a2db5d109741007579",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "3cea7f04e525a3de0cef6f29fa28ad0fcee47158d97b2d30b68d93dee3f2597d"}},
                                             {16383U,
                                              4U,
                                              1U,
                                              1U,
                                              0U,
                                              0U,
                                              0ULL,
                                              0ULL,
                                              0ULL,
                                              16385U,
                                              0U,
                                              "9e793003c854a43913634c82f60bc21463d9e6a65e686aa250b8a879199ab3b5",
                                              "a833701773ecb90b32692cb90fe69893d815d854144c89788c41f2d19eaafb2b",
                                              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                              {"8f96c15501bef61baf5bd943201979595736b66b6a7e3b35c353729ab8d9a561",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "9e793003c854a43913634c82f60bc21463d9e6a65e686aa250b8a879199ab3b5"}},
                                             {16384U,
                                              4U,
                                              1U,
                                              1U,
                                              0U,
                                              0U,
                                              0ULL,
                                              0ULL,
                                              0ULL,
                                              16387U,
                                              0U,
                                              "09dba300e606b236872ea294fc3dfb5692662150f1732c035e29cc767c32da3d",
                                              "fa43239bcee7b97ca62f007cc68487560a39e19f74f3dde7486db3f98df8e471",
                                              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                              {"893f4b7cac0109bc10726e833dbff4747decd8bf08d141bda3b237aaa60bc0bc",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "09dba300e606b236872ea294fc3dfb5692662150f1732c035e29cc767c32da3d"}},
                                             {65536U,
                                              4U,
                                              1U,
                                              1U,
                                              0U,
                                              0U,
                                              0ULL,
                                              0ULL,
                                              0ULL,
                                              65539U,
                                              0U,
                                              "b8d2543cb5061ac23b5a939480f1955749d9885b42f7b1eb364a32cdec982410",
                                              "07854d2fef297a06ba81685e660c332de36d5d18d546927d30daad6d7fda1541",
                                              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                              {"a196ac8f73a0972283c92fd2ca163bdbb85e26fd7d4dea9c1b2dbc719d30db63",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "b8d2543cb5061ac23b5a939480f1955749d9885b42f7b1eb364a32cdec982410"}},
                                             {6U,
                                              0U,
                                              1U,
                                              2U,
                                              1U,
                                              5U,
                                              0ULL,
                                              0ULL,
                                              5ULL,
                                              7U,
                                              0U,
                                              "b0f66adc83641586656866813fd9dd0b8ebb63796075661ba45d1aa8089e1d44",
                                              "851ffd46aea220abf8f7042435b606d554ed85851056f75b81514ff8ca5bd5e5",
                                              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                              {"67586e98fad27da0b9968bc039a1ef34c939b9b8e523a8bef89d478608c5ecf6",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                               "b0f66adc83641586656866813fd9dd0b8ebb63796075661ba45d1aa8089e1d44"}},
                                             {7U,
                                              0U,
                                              1U,
                                              2U,
                                              1U,
                                              6U,
                                              0ULL,
                                              0ULL,
                                              6ULL,
                                              7U,
                                              1U,
                                              "837885c8f8091aeaeb9ec3c3f85a6ff470a415e610b8ba3e49f9b33c9cf9d619",
                                              "1ae401f31ae9bb431e243169f49a579ecc0fe0c70c1b589dbbf8333df5a16280",
                                              "e8f134283812477c84225d40b471238cd39e36e9b397cab71db0f190537976a1",
                                              {"47dc540c94ceb704a23875c11273e16bb0b8a87aed84de911f2133568115f254",
                                               "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
                                               "99be5efb88ca2013bd8e4eb035fd42d5245468fe9afa70d8ba9c1c419a48c4e8",
                                               "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"}},
                                             {135U,
                                              0U,
                                              1U,
                                              2U,
                                              127U,
                                              8U,
                                              0ULL,
                                              0ULL,
                                              8ULL,
                                              133U,
                                              1U,
                                              "41a9a42d8072d429502781344a47e9c041ccfcd5455d014064c9227ae54e0187",
                                              "4cd8fef70f62059e4159f1c92e4a03dd11812b083b6809700f538712d9da6073",
                                              "a74dbae9ca6c6242050971c833c800c9a515c8af1e102ea9fce909acfef83b99",
                                              {"9f3a060c00e96dbd2bf5cb77506048f22667fb11cd4d5e3c20993685fc805646",
                                               "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
                                               "c0ba8a33ac67f44abff5984dfbb6f56c46b880ac2b86e1f23e7fa9c402c53ae7",
                                               "15dae5979058bfbf4f9166029b6e340ea3ca374fef578a11dc9e6e923860d7ae"}},
                                             {136U,
                                              0U,
                                              1U,
                                              2U,
                                              128U,
                                              8U,
                                              0ULL,
                                              0ULL,
                                              8ULL,
                                              135U,
                                              1U,
                                              "b707241545a346265aab1ffb32ff64b55bf8f8dc1b56a46ef33ce3d15db11d33",
                                              "924ad4e5b4338d9a9aebe76453fbb3035f2276155b3fac4a18ab146768f2e5c7",
                                              "3dca9e29ad98ab481bc6ee8203586c73234be92b4165a9b82f0118d074d6b33f",
                                              {"0a635ac8c2ad27f595e9687005e35896de952f3df549b892e66fabaf1c724c3e",
                                               "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
                                               "c0ba8a33ac67f44abff5984dfbb6f56c46b880ac2b86e1f23e7fa9c402c53ae7",
                                               "38723a2e5e8a17aa7950dc008209944e898f69a7bd10a23c839d341e935fd5ca"}},
                                             {16392U,
                                              0U,
                                              1U,
                                              2U,
                                              16384U,
                                              8U,
                                              0ULL,
                                              0ULL,
                                              8ULL,
                                              16392U,
                                              1U,
                                              "f3e70dac36eb1b853d669f00f457c97c2f37cb5d8ae245305d05d661439365a7",
                                              "39061f85a60f0f7d9884cc4d9eefd65deefd651a0b490a4413b31a5493cde577",
                                              "859600fb62a4683a8114004489bd040133c172196fcace704c37ea7c907a428b",
                                              {"da5ba66a4562072946ccc112c317c0c3485f60e52ae41dcea0f24d6d4292a4b5",
                                               "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
                                               "c0ba8a33ac67f44abff5984dfbb6f56c46b880ac2b86e1f23e7fa9c402c53ae7",
                                               "4fe7b59af6de3b665b67788cc2f99892ab827efae3a467342b3bb4e3bc8e5bfe"}},
                                             {65536U,
                                              0U,
                                              1U,
                                              2U,
                                              1U,
                                              65535U,
                                              0ULL,
                                              0ULL,
                                              65535ULL,
                                              7U,
                                              1U,
                                              "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31",
                                              "751cda0d3767654ad1c2815b078e331edd488338f616e15766adddb5e06d8830",
                                              "acc3035f3f44d55702b6ed79ba323304677464158eb0062c612c8e3ac9c45525",
                                              {"47dc540c94ceb704a23875c11273e16bb0b8a87aed84de911f2133568115f254",
                                               "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
                                               "db8fed54159afe40ace5b49d702259fd88c9c4009307181824487baab5c6bdea",
                                               "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"}}}};
std::uint32_t next(std::uint32_t& x) {
    x ^= x << 13U;
    x ^= x >> 17U;
    x ^= x << 5U;
    return x;
}
Bytes source(const Fixture& f) {
    auto seed = f.seed;
    std::array<Byte, 37U> motif{};
    for (auto& b : motif)
        b = static_cast<Byte>(next(seed) & 255U);
    Bytes out(f.n);
    for (std::size_t i = 0U; i < f.n; ++i) {
        std::size_t v = 0U;
        switch (f.kind) {
        case 0U:
            break;
        case 1U:
            v = (i % 5U) * 31U;
            break;
        case 2U:
            v = next(seed) & 255U;
            break;
        case 3U:
            v = std::to_integer<std::size_t>(motif[i % 37U]) + ((i % 37U == 11U) ? (i / 37U) % 9U : 0U);
            break;
        case 4U:
            v = i * 29U + 17U;
            break;
        default:
            throw std::runtime_error("fixed fixture kind");
        }
        out[i] = static_cast<Byte>(v & 255U);
    }
    return out;
}
p::MatchAdmission graph_limits(std::size_t n) {
    return {p::graph_named_max, static_cast<std::uint64_t>(n) * 256U, static_cast<std::uint64_t>(n) * 12288U};
}
constexpr p::ParseAdmission plan_limits{p::plan_named_max, p::verify_max};
p::LaneAdmission lane_limits(std::size_t n) {
    return {p::kLaneRawMaximum + sizeof(p::Lanes), n};
}
std::size_t width(std::size_t n) {
    return n < 128U ? 1U : (n < 16384U ? 2U : 3U);
}
struct Brute {
    p::Plan plan;
    std::size_t terminal{}, start{}, suffix{};
};
// Independent direct recurrence (no hierarchical minima) for fixed small rows.
Brute brute(std::size_t n, std::span<const p::Match> rows) {
    std::vector<std::size_t> price(n + 1U), start(n, n), length(n);
    price[n] = 1U;
    Brute out{};
    for (std::size_t i = n; i != 0U;) {
        --i;
        price[i] = n - i + width(n - i);
        for (std::size_t j = i; j < n; ++j) {
            if (rows[j].length == 0U)
                continue;
            std::size_t best = (std::numeric_limits<std::size_t>::max)(), end = 0U;
            for (std::size_t k = j + 4U; k <= j + rows[j].length; ++k) {
                if (price[k] < best) {
                    best = price[k];
                    end = k;
                } else if (price[k] == best) {
                    ++out.suffix;
                    end = k;
                }
            }
            const auto v = j - i + width(j - i) + 4U + best;
            if (v == price[i]) {
                if (start[i] == n)
                    ++out.terminal;
                else
                    ++out.start;
            }
            if (v < price[i]) {
                price[i] = v;
                start[i] = j;
                length[j] = end - j;
            }
        }
    }
    out.plan.raw_lane_price = price[0U];
    for (auto x : rows)
        out.plan.graph_verified_bytes += x.length;
    std::size_t pos = 0U;
    while (pos < n && start[pos] != n) {
        const auto j = start[pos], l = length[j];
        out.plan.phrases.push_back({static_cast<std::uint32_t>(j), rows[j].distance, static_cast<std::uint32_t>(l)});
        pos = j + l;
    }
    return out;
}
bool same_plan(const p::Plan& a, const p::Plan& b) {
    return a.phrases == b.phrases && a.raw_lane_price == b.raw_lane_price &&
           a.graph_verified_bytes == b.graph_verified_bytes;
}
std::size_t named_formula(std::size_t n) {
    std::size_t cells = 0U, k = n + 1U;
    for (;;) {
        cells += k;
        if (k == 1U)
            break;
        k = (k + 15U) / 16U;
    }
    return 16U * cells + 8U * n + 12U * (n / 4U) + 8192U;
}
struct Totals {
    std::size_t logical{}, phrases{}, price{};
    std::uint64_t candidates{}, comparisons{}, verified{};
    std::array<std::size_t, 4U> lanes{};
};
void fixed_case(const Fixture& f, Totals& totals) {
    const auto data = source(f);
    check(hash(data) == f.source_sha);
    p::Graph graph{};
    if (f.graph == 0U)
        graph = p::discover(data, p::ordinary_effort, graph_limits(f.n));
    else {
        graph.rows.resize(f.n);
        if (f.graph == 2U)
            graph.rows[f.start] = {1U, static_cast<std::uint16_t>(f.length), 0U, 0U};
    }
    check(graph.rows.size() == f.n && graph.rows.capacity() == f.n && hash(graph_wire(graph.rows)) == f.graph_sha &&
          graph.work.candidates == f.candidates && graph.work.comparisons == f.comparisons);
    const auto plan = p::minimum_raw_lane_plan(data, graph.rows, plan_limits);
    check(plan.raw_lane_price == f.price && plan.phrases.size() == f.phrases &&
          plan.graph_verified_bytes == f.verified && plan.named_bytes == named_formula(f.n) &&
          plan.named_bytes <= p::plan_named_max && hash(plan_wire(plan)) == f.plan_sha);
    if (f.n <= 129U)
        check(same_plan(plan, brute(f.n, graph.rows).plan));
    const auto lanes = p::pack_raw_lanes(data, plan, lane_limits(f.n));
    for (std::size_t i = 0U; i < lanes.size(); ++i) {
        check(lanes[i].capacity() == lanes[i].size() && hash(lanes[i]) == f.lane_sha[i]);
        totals.lanes[i] += lanes[i].size();
    }
    check(p::decode_raw_lanes(f.n, plan.phrases.size(), lanes, f.n) == data);
    totals.logical += f.n;
    totals.phrases += plan.phrases.size();
    totals.price += plan.raw_lane_price;
    totals.candidates += graph.work.candidates;
    totals.comparisons += graph.work.comparisons;
    totals.verified += plan.graph_verified_bytes;
}
struct Exhaustive {
    std::size_t cases{}, terminal{}, start{}, suffix{};
    Bytes journal;
};
void append_small(Bytes& out, std::size_t v) {
    check(v <= 255U);
    out.push_back(static_cast<Byte>(v));
}
void enumerate(std::size_t n, std::size_t at, std::vector<p::Match>& rows, View data, Exhaustive& out) {
    if (at < n) {
        rows[at] = {};
        enumerate(n, at + 1U, rows, data, out);
        for (std::size_t l = 4U; l <= n - at; ++l) {
            rows[at] = {1U, static_cast<std::uint16_t>(l), 0U, 0U};
            enumerate(n, at + 1U, rows, data, out);
        }
        return;
    }
    const auto a = p::minimum_raw_lane_plan(data, rows, plan_limits);
    const auto b = brute(n, rows);
    check(same_plan(a, b.plan));
    const auto lanes = p::pack_raw_lanes(data, a, lane_limits(n));
    check(std::ranges::equal(p::decode_raw_lanes(n, a.phrases.size(), lanes, n), data));
    ++out.cases;
    out.terminal += b.terminal;
    out.start += b.start;
    out.suffix += b.suffix;
    append_small(out.journal, n);
    for (auto r : rows)
        append_small(out.journal, r.length);
    append_small(out.journal, a.raw_lane_price);
    append_small(out.journal, a.phrases.size());
    for (auto r : a.phrases) {
        append_small(out.journal, r.start);
        append_small(out.journal, r.distance);
        append_small(out.journal, r.length);
    }
}
void exhaustive() {
    Exhaustive out{};
    for (std::size_t n = 1U; n <= 10U; ++n) {
        const Bytes data(n);
        std::vector<p::Match> rows(n);
        enumerate(n, 1U, rows, data, out);
    }
    check(out.cases == 5916U && out.terminal == 13876U && out.start == 3042U && out.suffix == 0U &&
          out.journal.size() == 91364U &&
          hash(out.journal) == "88d2fdd3d931ea7140513c00cb8b093998a9406c0c5c91ef107e5f4a0a8ef600");
}
void suffix_corner() {
    const Bytes data(17U);
    std::vector<p::Match> rows(17U);
    rows[1U] = {1U, 7U, 0U, 0U};
    rows[6U] = {1U, 11U, 0U, 0U};
    rows[7U] = {1U, 10U, 0U, 0U};
    rows[8U] = {1U, 9U, 0U, 0U};
    const auto a = p::minimum_raw_lane_plan(data, rows, plan_limits);
    const auto b = brute(17U, rows);
    const std::vector<p::Phrase> want{{1U, 1U, 7U}, {8U, 1U, 9U}};
    check(same_plan(a, b.plan) && a.phrases == want && a.raw_lane_price == 12U && a.graph_verified_bytes == 37U &&
          b.terminal == 0U && b.start == 2U && b.suffix == 4U);
    const auto lanes = p::pack_raw_lanes(data, a, lane_limits(17U));
    check(lanes[0U] == Bytes{Byte{1U}, Byte{0U}, Byte{0U}} && lanes[1U] == Bytes(4U) &&
          lanes[2U] == Bytes{Byte{3U}, Byte{5U}, Byte{0U}, Byte{0U}} && lanes[3U] == Bytes(1U) &&
          p::decode_raw_lanes(17U, 2U, lanes, 17U) == data);
}
template <class F> void reject(p::Fault reason, F action) {
    bool seen = false;
    try {
        action();
    } catch (const p::Refusal& e) {
        seen = e.why() == reason;
    }
    check(seen);
    ++refused;
}
template <class F> void reject_wire(w::Fault reason, F action) {
    bool seen = false;
    try {
        action();
    } catch (const w::Refusal& e) {
        seen = e.why() == reason;
    }
    check(seen);
    ++refused;
}
void graph_controls(const Bytes& data, const std::vector<p::Match>& rows) {
    reject(p::Fault::graph_extent, [&] { (void)p::minimum_raw_lane_plan({}, {}, plan_limits); });
    reject(p::Fault::graph_extent,
           [&] { (void)p::minimum_raw_lane_plan(data, std::span<const p::Match>{rows}.first(6U), plan_limits); });
    auto bad = rows;
    auto row = [&](p::Match x, p::Fault fault) {
        bad = rows;
        bad[1U] = x;
        reject(fault, [&] { (void)p::minimum_raw_lane_plan(data, bad, plan_limits); });
    };
    row({1U, 0U, 0U, 0U}, p::Fault::graph_unmatched);
    row({0U, 6U, 0U, 0U}, p::Fault::graph_shape);
    row({2U, 6U, 0U, 0U}, p::Fault::graph_shape);
    row({1U, 3U, 0U, 0U}, p::Fault::graph_shape);
    row({1U, 7U, 0U, 0U}, p::Fault::graph_shape);
    auto changed = data;
    changed[5U] = Byte{1U};
    reject(p::Fault::graph_source, [&] { (void)p::minimum_raw_lane_plan(changed, rows, plan_limits); });
    reject(p::Fault::graph_budget, [&] { (void)p::minimum_raw_lane_plan(data, rows, {p::plan_named_max, 5U}); });
    reject(p::Fault::graph_effort, [&] { (void)p::discover(data, {255U, 12288U}, graph_limits(7U)); });
    auto cap = graph_limits(7U);
    cap.named_bytes = 1U;
    reject(p::Fault::graph_budget, [&] { (void)p::discover(data, p::ordinary_effort, cap); });
    cap = graph_limits(7U);
    cap.max_candidates = 0U;
    reject(p::Fault::graph_budget, [&] { (void)p::discover(data, p::ordinary_effort, cap); });
    cap = graph_limits(7U);
    cap.max_comparisons = 0U;
    reject(p::Fault::graph_budget, [&] { (void)p::discover(data, p::ordinary_effort, cap); });
    reject(p::Fault::plan_budget, [&] { (void)p::minimum_raw_lane_plan(data, rows, {1U, p::verify_max}); });
    reject(p::Fault::graph_budget,
           [&] { (void)p::minimum_raw_lane_plan(data, rows, {p::plan_named_max, p::verify_max + 1U}); });
}
void lane_controls(const Bytes& data, const p::Plan& plan, const p::Lanes& lanes) {
    auto alter = [&](std::size_t lane, Bytes bytes, p::Fault fault) {
        auto bad = lanes;
        bad[lane] = std::move(bytes);
        reject(fault, [&] { (void)p::decode_raw_lanes(7U, 1U, bad, 7U); });
    };
    alter(0U, {Byte{129U}, Byte{0U}, Byte{0U}}, p::Fault::control_canonical);
    alter(0U, {Byte{129U}, Byte{128U}}, p::Fault::control_truncated);
    alter(0U, {Byte{129U}, Byte{128U}, Byte{128U}, Byte{0U}}, p::Fault::control_extent);
    alter(0U, {Byte{1U}, Byte{0U}, Byte{0U}}, p::Fault::lane_terminal);
    alter(1U, {Byte{0U}}, p::Fault::lane_geometry);
    alter(1U, {Byte{1U}, Byte{0U}}, p::Fault::lane_match);
    alter(2U, {Byte{3U}, Byte{0U}}, p::Fault::lane_match);
    alter(3U, {}, p::Fault::lane_literal);
    alter(3U, {Byte{0U}, Byte{0U}}, p::Fault::lane_terminal);
    reject(p::Fault::lane_geometry, [&] { (void)p::decode_raw_lanes(7U, 1U, lanes, 6U); });
    reject(p::Fault::lane_geometry, [&] { (void)p::decode_raw_lanes(7U, 2U, lanes, 7U); });
    reject(p::Fault::lane_geometry, [&] { (void)p::decode_raw_lanes(7U, 1U, lanes, p::kMaxWindow + 1U); });
    auto bad = plan;
    bad.phrases[0U].distance = 2U;
    reject(p::Fault::lane_plan, [&] { (void)p::pack_raw_lanes(data, bad, lane_limits(7U)); });
    bad = plan;
    ++bad.raw_lane_price;
    reject(p::Fault::lane_price, [&] { (void)p::pack_raw_lanes(data, bad, lane_limits(7U)); });
    auto cap = lane_limits(7U);
    cap.max_verify_bytes = 5U;
    reject(p::Fault::lane_budget, [&] { (void)p::pack_raw_lanes(data, plan, cap); });
    cap = lane_limits(7U);
    cap.named_bytes = 1U;
    reject(p::Fault::lane_budget, [&] { (void)p::pack_raw_lanes(data, plan, cap); });
    auto changed = data;
    changed[5U] = Byte{1U};
    reject(p::Fault::lane_source, [&] { (void)p::pack_raw_lanes(changed, plan, lane_limits(7U)); });
}
void wire_controls() {
    Bytes b;
    w::put(b, 0x12345678U, 4U);
    check(b == Bytes{Byte{0x78U}, Byte{0x56U}, Byte{0x34U}, Byte{0x12U}} && w::get(b, 0U, 4U) == 0x12345678U);
    const auto before = b;
    reject_wire(w::Fault::width, [&] { w::put(b, 1U, 2U); });
    check(b == before);
    reject_wire(w::Fault::width, [&] { (void)w::get(b, 0U, 2U); });
    reject_wire(w::Fault::extent, [&] { (void)w::get(b, 1U, 4U); });
    reject_wire(w::Fault::extent, [&] { (void)w::get(b, 5U, 4U); });
    const std::array<Byte, 9U> digits{Byte{'1'}, Byte{'2'}, Byte{'3'}, Byte{'4'}, Byte{'5'},
                                      Byte{'6'}, Byte{'7'}, Byte{'8'}, Byte{'9'}};
    check(w::crc(digits) == 0xe3069283U && w::crc({}) == 0U);
}
}  // namespace
int main() {
    check(named_formula(p::kMaxWindow) == 1847664U &&
          hash({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    Totals totals{};
    for (const auto& f : fixtures)
        fixed_case(f, totals);
    check(totals.logical == 186407U && totals.phrases == 35U && totals.candidates == 39067ULL &&
          totals.comparisons == 7434084ULL && totals.verified == 7412404ULL && totals.price == 115661U &&
          totals.lanes == std::array<std::size_t, 4U>{66U, 70U, 70U, 115455U});
    exhaustive();
    suffix_corner();
    const Bytes data(7U);
    std::vector<p::Match> rows(7U);
    rows[1U] = {1U, 6U, 0U, 0U};
    const auto plan = p::minimum_raw_lane_plan(data, rows, plan_limits);
    const auto lanes = p::pack_raw_lanes(data, plan, lane_limits(7U));
    graph_controls(data, rows);
    lane_controls(data, plan, lanes);
    wire_controls();
    std::cout << "FLITZRAM_OWNED_CLEAN_PHRASE_PRIMITIVES_DIRECTED PASS fixed=22 logical=" << totals.logical
              << " phrases=" << totals.phrases << " graph_candidates=" << totals.candidates
              << " graph_comparisons=" << totals.comparisons << " verified=" << totals.verified
              << " raw=" << totals.price << " exhaustive=5916 terminal_ties=13876 earliest_ties=3042"
              << " suffix_corner=4 refused=" << refused << " checks=" << checks << " plan_named=" << p::plan_named_max
              << " independent=YES original_only=YES codec=NO owner=NO corpus=NO device=NO metric=NO\n";
}
