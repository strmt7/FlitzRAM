// Original full-frame stripe controls on fixed synthetic owned data.
// Prospective full KAT literals from neutral independent integer model.
#include "distance_tail_stripe_frame.hpp"
#include "distance_tail_stripe_frame_oracle.hpp"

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
namespace f = flitz::research::distance_tail_stripe_frame;
namespace o = flitz::research::distance_tail_stripe_frame_oracle;
namespace d = flitz::research::distance_class_frame;
namespace od = flitz::research::distance_class_frame_oracle;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
using f::Bytes;
using f::View;
void require(bool ok) {
    if (!ok)
        throw std::runtime_error("private P frame test failed");
}
unsigned nibble(char c) {
    require((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    return c <= '9' ? static_cast<unsigned>(c - '0') : static_cast<unsigned>(c - 'a') + 10U;
}
Bytes hex(std::string_view s) {
    require(s.size() % 2U == 0U);
    Bytes b(s.size() / 2U);
    for (std::size_t i = 0U; i < b.size(); ++i)
        b[i] = static_cast<std::byte>(16U * nibble(s[2U * i]) + nibble(s[2U * i + 1U]));
    return b;
}
struct Kat {
    std::size_t n, start, count;
    bool cycle;
    std::size_t raw, sites;
    std::string_view d, p;
};
const std::array<Kat, 4U> kKats{
    {Kat{512U, 1U, 16U, false, 530U, 0U,
         "465a44543030303100020000100000000500000000000000120000000c0000005900000001000000100000000a000000"
         "4a0000000100000000000000000000000000000000000000200000000a0000004c00000001000000c00100000e000000"
         "6c00000001000000010000000296e6800000000004000000004000000000000000000010000000000000000000000000"
         "001000000000473ad102",
         "465a44503030303100020000100000000500000000000000120000000c0000005900000001000000100000000a000000"
         "4a0000000100000000000000000000000000000000000000200000000a0000004c00000001000000c00100000e000000"
         "6c00000001000000010000000296e6800000000004000000004000000000000000000010000000000000000000000000"
         "00100000000095357750"},
     Kat{65536U, 32773U, 128U, true, 65669U, 1920U,
         "465a4454303030310000010080000000050000000000000085000000130000009500000001000000800000000c000000"
         "5c00000001000000f0000000680000003d03000001000000000100000d000000650000000100000000fe000098000000"
         "c004000001000000855552ce65eb800000000f5e6df47800000000142649b49520cca000000000000033d3d557bdb572"
         "e783e2deb060187ecf2cbcf2e7173d9d7310123881ea5b6b0759a43fb48144c2e7f2704b660e6f1d15cf3e9a49230818"
         "591063d37bc2d6b0d45325da3b7cd156c432315ed4e5ca49502de92017dd020c81b7861501eeed48c979180000000000"
         "000000000000000800000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "0000000000000000000000000000000100000000c2e8e13e",
         "465a4450303030310000010080000000050000000000000085000000130000009500000001000000800000000c000000"
         "5c00000001000000f000000037000000b301000001000000000100000d000000650000000100000000fe000098000000"
         "c004000001000000855552ce65eb800000000f5e6df47800000000142649b49520cca00000000052b875512936e8d2a7"
         "71ddb2722d053a33bcfb19930edae815704f421f7359e370662ab4748ef3883939a00000000000000020000000000000"
         "000000000000080000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "000000000000000000000000000001000000003178eea6"},
     Kat{65536U, 32773U, 2048U, true, 67589U, 30720U,
         "465a44543030303100000100000800000500000000000000050800001a000000cb000000010000000008000011000000"
         "8600000001000000000f00006f030000751b0000010000000010000016000000ab0000000100000000e0000088000000"
         "3d04000001000000855552ce65eb80000000000000000000d59a693f14c000000000142649b49520cca096b63e0bb800"
         "000000000033d3d557bdb572e783e2deb060187ecf2cbcf2e7173d9d7310123881ea5b6b0759a43fb48144c2e7f2704b"
         "660e6f1d15cf3e9a49230818591063d37bc2d6b0d45325da3b7cd156c432315ed4e5ca49502de92017dd020c81b78615"
         "01eeed48c9791901c120be7f890a758e1be7ee7c3ab7793ff55446c84cdcb197e05acb9c42a3d941694d563972633661"
         "7f96669481ffaa78fc4eb122833a72df3eb39d853972dc3f704975fc95afc40f1dd0f75c7011ccc487866bc6c07a663a"
         "a506066cf604fa885001b01086d153fdda23c9c1d07ea85ea9bb9b2f7f71c22b70cbf5a9c1368981b8b448958630fd0b"
         "d2c768b32f6d94157f484121f6fc15bd39f32e1582a8d38134a968467c094d65a7d0f8c6303c5cb9525c6bd8586aae5e"
         "c40a8295cc4ee5e28bc42b162eda6937161ba90d1c103ef41ae667244ab50cdffb9d3aed59fe6563537586d3ecc46064"
         "0699276adc6e59bc1ebde5acba7715f75fa4701020ff82a6a2ba5a789aceabec35cb8b9961c18eeaf31a1abfb9e1c051"
         "840b8ed88bb02e2f9fdfd20daf6ff86e0990a6c29be2bf9fedb5448f964aa6a36027ece2265047f05b26cbfafd59ae5c"
         "27b74206e532a9bef2e2c7ca75dfa2ae27db8fe937eb7cb627d5e7c4b2fff2ec0c1ee5ccd2389425492d8bd15f333dd0"
         "86455456dbb6e70bb7cd9c8c095773ac873ad522510b17796ef7f4a0cca4bf342bdd3d18e20137ce2bf69cd89ea4d23c"
         "306e9458b4f0cfc324435f17593eaeb2b7afbd7fd4d622f946359baae38437878e51aaa4593407583353e94275b32aab"
         "f1d1388c6f64dadbf6ec4b75271d651d59ec980898a93f34c27a6df1ddd8fbfa9295c77c3e16e1cb5e2ab26de8a38088"
         "73b8ee759599cad374c4f6f650b05611d4bca58523d7feac54924db0294663e5adf3a38ec03a2726bacd310d172a750a"
         "d1c43191acb2f793d7f463db17fd29ea124b4766dae6d2b7af83e14dd5e13ecc3aab699b55c286205e3c6b0ec7da6f32"
         "622e1b264172a145b27ce4715107aadd659145cb81e0d438f252e482664402aaf0e4282b085355a4692e5f6ab3d12150"
         "b4a970d44fead32ebb239e5b128f88d010d20f850fd88c85862dac88509be04570aaf677d141bcecbb978f6df06b93c3"
         "4d94dbec94c4c09bbe37b369cd217dd102ca7c9c662eed3f700589c1f6e5a478b0aeb024e5bd5c2ac6f01e30b3c56d1d"
         "e0ea9f339f4a4265ea0438fddc8800000000000000000000000000000000000000000020000000000000000000000000"
         "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "000000000000000000000000000000000000000000000000000000080000000059eced8e",
         "465a44503030303100000100000800000500000000000000050800001a000000cb000000010000000008000011000000"
         "8600000001000000000f0000ba000000cf050000010000000010000016000000ab0000000100000000e0000088000000"
         "3d04000001000000855552ce65eb80000000000000000000d59a693f14c000000000142649b49520cca096b63e0bb800"
         "00000052b875512936e8d2a771ddb3e47c624d280e075240fb333a4aaf059f6b321699b01033c36f4026afee690c378e"
         "46352b45f2b7eb0d7b46fa8ee063eed527a81e3afaa99fd93e8e7a9cac8c6d93093b42ad7d45a172ba3f837f8f6be55e"
         "2225a6646315ba1cd9e358905314c0a24d07fc2a62737cbb44c8d8ba58213224e106c6dafcbfc7cb94bc0c2364bb8549"
         "c5b3d549a0abee0000000000000000000000000000000000000000000000000000000000000000000200000000000000"
         "000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000000"
         "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "000000000000080000000056dcf048"},
     Kat{65536U, 32773U, 8190U, true, 73729U, 122850U,
         "465a44543030303100000100fe1f0000050000000000000001200000230000001501000001000000fe1f00001e000000"
         "eb00000001000000fd3b0000130b00009758000001000000fc3f0000300000007e010000010000000880000053000000"
         "9702000001000000855552ce65eb80000000000000000000000000000000000000000000004e7800000000142649b495"
         "20cca096b63e0bb6a0e5bd745721fb8858e3f929e000000000000033d3d557bdb572e783e2deb060187ecf2cbcf2e717"
         "3d9d7310123881ea5b6b0759a43fb48144c2e7f2704b660e6f1d15cf3e9a49230818591063d37bc2d6b0d45325da3b7c"
         "d156c432315ed4e5ca49502de92017dd020c81b7861501eeed48c9791901c120be7f890a758e1be7ee7c3ab7793ff554"
         "46c84cdcb197e05acb9c42a3d941694d5639726336617f96669481ffaa78fc4eb122833a72df3eb39d853972dc3f7049"
         "75fc95afc40f1dd0f75c7011ccc487866bc6c07a663aa506066cf604fa885001b01086d153fdda23c9c1d07ea85ea9bb"
         "9b2f7f71c22b70cbf5a9c1368981b8b448958630fd0bd2c768b32f6d94157f484121f6fc15bd39f32e1582a8d38134a9"
         "68467c094d65a7d0f8c6303c5cb9525c6bd8586aae5ec40a8295cc4ee5e28bc42b162eda6937161ba90d1c103ef41ae6"
         "67244ab50cdffb9d3aed59fe6563537586d3ecc460640699276adc6e59bc1ebde5acba7715f75fa4701020ff82a6a2ba"
         "5a789aceabec35cb8b9961c18eeaf31a1abfb9e1c051840b8ed88bb02e2f9fdfd20daf6ff86e0990a6c29be2bf9fedb5"
         "448f964aa6a36027ece2265047f05b26cbfafd59ae5c27b74206e532a9bef2e2c7ca75dfa2ae27db8fe937eb7cb627d5"
         "e7c4b2fff2ec0c1ee5ccd2389425492d8bd15f333dd086455456dbb6e70bb7cd9c8c095773ac873ad522510b17796ef7"
         "f4a0cca4bf342bdd3d18e20137ce2bf69cd89ea4d23c306e9458b4f0cfc324435f17593eaeb2b7afbd7fd4d622f94635"
         "9baae38437878e51aaa4593407583353e94275b32aabf1d1388c6f64dadbf6ec4b75271d651d59ec980898a93f34c27a"
         "6df1ddd8fbfa9295c77c3e16e1cb5e2ab26de8a3808873b8ee759599cad374c4f6f650b05611d4bca58523d7feac5492"
         "4db0294663e5adf3a38ec03a2726bacd310d172a750ad1c43191acb2f793d7f463db17fd29ea124b4766dae6d2b7af83"
         "e14dd5e13ecc3aab699b55c286205e3c6b0ec7da6f32622e1b264172a145b27ce4715107aadd659145cb81e0d438f252"
         "e482664402aaf0e4282b085355a4692e5f6ab3d12150b4a970d44fead32ebb239e5b128f88d010d20f850fd88c85862d"
         "ac88509be04570aaf677d141bcecbb978f6df06b93c34d94dbec94c4c09bbe37b369cd217dd102ca7c9c662eed3f7005"
         "89c1f6e5a478b0aeb024e5bd5c2ac6f01e30b3c56d1de0ea9f339f4a4265ea0438fddc8a5e99dc9032ebfc6c9b4ab149"
         "40c4fd1084695e313501f0ee9b21674327fe2a17b84c94a3bfe09702fda4bc78d4908eaef8b3b73d069384c9e37b868f"
         "d2b832aa784d06119cfa43d1ac0145448689f5f985a330940eb9657eccb402d618d33fb97ef89caa6aed086c8dd40b84"
         "68efc818edf05c170b18aad5b76a1e0ec583f263e0c71e473361e324b749b64e7f09aa46f991b47511d7dc2975241fb5"
         "6cd9a3448b79afef89d46c941b3f821375a70094bbf68e88b1f17c90ed65fdc1d94ade8d7b1d173949dbc00226069da5"
         "54519928d9fc0af88c96f0f09bf5963be479b370cb4de21a0c1f9cac1467fea6a287fb2d4572506b3ff58d9a43b7384b"
         "43bce9b0cefbfdcd50876991c31dae76faf19b963e37400a6a433abf9704da1230542d2827a35df9f308792d04255708"
         "3425419d9006bebb8179c2f41034e036e77bcd6487b3b70dee7d92d4907ee7ccf6261be310e9bd8d702379e0001fba30"
         "e116367f07fa5867ebb968641049a1d223d6b840d4110f85cbbe96cfb37066b477e6f6f1323340c2a82bf6da92ba8b9f"
         "b1a1afe00cbb3585143afc8b50343be9c1a24e7671a8a953a66c6ade49d18b1c1cccf988f2d2e1bce067620e9526297b"
         "c50638e41c5c025ac4f0eb92fec65a3f493c164ab63e03df40fb75fbf6eebf8317492c530628a0072c4068611aa75ea7"
         "8b5dfe61984657e6564127b5af6e2de76728d1cc7622082532d4d11c6641677353d184cadd9bfcb2d47348360a2d57dd"
         "38c660a33383c3a152d9f4452fdc16db779c252cbafc1f96e6a89b004f35208e80d218252005bb3e824c83d6484d1d00"
         "5ad624b91473a8335e2a25723f40ef61e261eee9afa605fd5cc23be1a89c5bdc53c5de31393b31023ccf6d4ac4802d15"
         "51bb75d6a106ad7a7060d419749779fe20a2aac6c77202fe696a7f230a092b75b6d3253bee2e930297efa54d6409a34b"
         "18576ecc009af792b7da04f873b687ab0dd38bb58bec31b56f6a97be0afe5228f934142d7eac65035b897926541a0bac"
         "977a1825c8aa23acb5c186eb4875d2e122348b81b321941aaf69c7301d6b8038ee8c3019cdf4d962f88a64060921edc0"
         "a8ebf1c57d5aed655eb9904b61c169f0966a3e1449223739f216b2c3c27e1e38fda5116d40597e825ed55592e30c2969"
         "86e23ea078197f70f2697c2613dd602661d35eeb6b0f1a6451a876b1f225e2a987d48132c6b6ddac67e2ff124b876cfc"
         "17399127bae95b68536834c12cdfe012d028abc23b4fa4b51e350a098ba4730446e104c3a5680cf5e0171b2b93f4ea74"
         "397e7c1e4a41589dda16b71f7e742ec30e237786997edf9c4f78892bf9a541546415a8b198a271dffd87d987156d58d4"
         "e1da50a2319549385dbb46fbdb791f43f831bc25d478f3723669ddcfd11e6a47bf7e387a95034794bea4a4eb1644df23"
         "b902b46cfa9e2f292aaea05f04d7f34c970f3cd40ccba84ec9313b471e00b6cd0b0f331d064ddb16d86910f3e64a96ce"
         "8aa3a95c5138f9a5353561fc32c79894763ab1c785e257ffafbb395f6f88cdd0dee79f9cf32af7f7535a044fcb9c903a"
         "17dc88bbe87e616cfce12fb63cc8743cc27b7dd48847aa848e88d86b2796b2f8208e3f5aa602c70cb95a6df796515959"
         "85b986e7177626b4910d2f50d5684330bfb2fdb73c5d8d86ec055d7ed133c0db5ec41167d3d0ae6246868291525e944e"
         "e757a5c64dea37ff743bfa7ee0ded7718f5b079eb8cef1b58959e8aec3c29e35e6ac22013f866316a29eb7b785d60bb5"
         "48876f0dcc1636ed29c67f01c5c26e6cf8224c561e339eec9d479a937a64bb875dc4b0d2ace43a0959c030cf8e569dcf"
         "66c3a3409ed4f78173df9a8703d5d7261ea08490832ff3959aff4b740363c11c20bc952463f5557b03569b5cd335a3ce"
         "9dc9435d4c72623c7f59293c737cae852f19f3a3d097e2b16fc5cbe7f324a3234aca723f840fa13786c53021315ddc44"
         "272ddc9ce32c5206272b8c5a341d89a066629c272c5d6cac7c6365334f1ef11eb02a079983697b1156a492f07181c767"
         "fd3f0cfa6c455a9a3b5db5ac50b3e8dd5396bdbfa56d12e9143bbb8f8358a183ff055e18f83c175864c7634bde21c7b0"
         "b50bb9cbe3b7d364f834aacdb91d12342c6fc381189139d7b0dbc6d3db2b27337107e5dfc613c3428e9f49e9b6486166"
         "563d56a993c9c1dedb7d3ba339d9f941bcec3f2cdd9cec7925bbc5fd713d3f06ec38c5493d9027732e69d2395d99fc07"
         "99d111a9d139c9774757c150590808a0afdfb7717949601fc8a58e0288c8eb9f2a534ad871b259f1fe765c113ece7515"
         "139f8942dd460a444a1800e909641945b3f3ae885a1e0542414b7419e35a69cef08f52dc8eddac6e65c38cfd5a1d26c0"
         "357866b212c25d22c156bf9ca4b1d732bc4ab388685ed9ab1930ac507732f5e70ecfd6bb3f7df0d9754b2fa1f78e719d"
         "45577bf4d792db834988dd5e4ae5a5732d63fc5a3d311b89fcd2194b4b6db0f463fcb6d241a98810d487efa010e77b11"
         "a92968b8e9caed453bc0f03de0209fd8f340e1872dc87c98ad452319cec01919f16cd683eb957cb70855544586426dd6"
         "3fca398f2f6a2c5fae9051e1acb29a3258208b013cf61f072ec84d57a5fbf82e4e6a1d45e573afddb850be8a70340e21"
         "cad554aee583c74f7a15510e64023097b0c393e7d124050ced83c765c6def4578106a7ea21d2e753d2e318d823344ac2"
         "aab421ce60eae12a92ccacce5effb17e86a9eb7b05868fc8000000000000000000000000000000000000000000000000"
         "000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000"
         "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "000000000000000000000200000000cc715dfb",
         "465a44503030303100000100fe1f0000050000000000000001200000230000001501000001000000fe1f00001e000000"
         "eb00000001000000fd3b0000320100008a09000001000000fc3f0000300000007e010000010000000880000053000000"
         "9702000001000000855552ce65eb80000000000000000000000000000000000000000000004e7800000000142649b495"
         "20cca096b63e0bb6a0e5bd745721fb8858e3f929e00000000052b875512936e8d2a771ddb3e47c624d280e075240fb33"
         "3a4aaf059f6b321699b01033c36f4027251e025d736be0d5002aa6f62b2a26bbdf9a4401055eecfce1952a3c91027668"
         "913daba63676c8f80cc81e5996638bf0b78689e00010587e1cdfb0f701e47c9d51e9dac2a50769999cd1329977d3ebe1"
         "86f8bf22fab2d009241649c4f3b6dcaffd67289eb075e535332a8d797eb60c78255b69fb855ae5cc2f1ebd126f1b1b99"
         "147fbbcd23f7017118acc2dd70ff68c0e1e92e925c0bbd4acd50dd0e8faff66dc2e48d866bc2548429b008615c30efbb"
         "d24564342665cd2060317f124d1a5513b1f838a604bf646c800000000000000000000000000000000000000000000000"
         "000000000000000000000000000000000000000000000000000000000000000000000000000040000000000000000000"
         "000000000000000000000000000000000000000000000000000000000000000000000000000004000000000000000000"
         "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
         "000000000000000000000000000000000000000000000000000200000000a7ea9e4d"}}};
[[nodiscard]] std::size_t test_run_width(std::size_t value) {
#if defined(FLITZ_RAM_CLEAN_PHRASE_PROFILE)
    require(value <= 65536U);
    return value < 128U ? 1U : (value < 16384U ? 2U : 3U);
#else
    return sp::varint_size(value);
#endif
}
sp::Plan plan(const Kat& k) {
    sp::Plan out{};
    out.phrases.reserve(k.count);
    require(out.phrases.capacity() <= k.count);
    for (std::size_t i = 0U; i < k.count; ++i) {
        const auto at = k.start + 4U * i, dist = k.cycle ? 32769U + i % 5U : 1U;
        require(at >= dist && at + 4U <= k.n && dist <= 65535U);
        out.phrases.push_back({static_cast<std::uint32_t>(at), static_cast<std::uint32_t>(dist), 4U});
    }
    std::size_t rp = 0U, pos = 0U;
    for (const auto& row : out.phrases) {
        rp += row.start - pos + test_run_width(row.start - pos) + 4U;
        pos = static_cast<std::size_t>(row.start) + row.length;
    }
    rp += k.n - pos + test_run_width(k.n - pos);
    require(rp == k.raw);
    out.raw_lane_price = rp;
    out.graph_verified_bytes = 4U * k.count;
    return out;
}
std::uint32_t get(View s, std::size_t at) {
    require(at <= s.size() && 4U <= s.size() - at);
    auto v = std::uint32_t{0U};
    for (unsigned i = 0U; i < 4U; ++i)
        v |= std::to_integer<std::uint32_t>(s[at + i]) << (8U * i);
    return v;
}
void put(Bytes& b, std::size_t at, std::uint32_t x) {
    require(at <= b.size() && 4U <= b.size() - at);
    for (unsigned i = 0U; i < 4U; ++i)
        b[at + i] = static_cast<std::byte>((x >> (8U * i)) & 255U);
}
std::uint32_t crc(View b) {
    auto r = 0xffffffffU;
    for (auto x : b) {
        r ^= std::to_integer<std::uint32_t>(x);
        for (unsigned i = 0U; i < 8U; ++i)
            r = (r & 1U) ? (r >> 1U) ^ 0x82f63b78U : r >> 1U;
    }
    return r ^ 0xffffffffU;
}
void repair(Bytes& b) {
    require(b.size() >= 4U);
    put(b, b.size() - 4U, crc(View{b}.first(b.size() - 4U)));
}
std::size_t row_offset(View b, std::size_t row) {
    require(row < 5U);
    auto offset = std::size_t{104U};
    for (std::size_t i = 0U; i < row; ++i)
        offset += get(b, 28U + 16U * i);
    return offset;
}
void same_other_four(View a, View b) {
    for (auto i : std::array<std::size_t, 4U>{0U, 1U, 3U, 4U}) {
        const auto at = 24U + 16U * i;
        const auto len = get(a, at + 4U);
        require(std::ranges::equal(a.subspan(at, 16U), b.subspan(at, 16U)) &&
                std::ranges::equal(a.subspan(row_offset(a, i), len), b.subspan(row_offset(b, i), len)));
    }
}
template <class Fn> void held_ref(Fn&& fn) {
    bool ok = false;
    try {
        fn();
    } catch (const flitz::research::adaptive_context::Hold&) {
        ok = true;
    } catch (const flitz::research::distance_class::Hold&) {
        ok = true;
    }
    require(ok);
}
template <class Fn> void held_oracle(Fn&& fn) {
    bool ok = false;
    try {
        fn();
    } catch (const flitz::research::adaptive_oracle::Refused&) {
        ok = true;
    } catch (const flitz::research::distance_class_oracle::Refusal&) {
        ok = true;
    }
    require(ok);
}
void controls() {
    std::size_t offered = 0U, ties = 0U;
    for (const auto& k : kKats) {
        const Bytes source(k.n);
        const auto pp = plan(k);
        const f::Admission cap{f::kNamed, k.n, k.n};
        const auto old = d::encode_phrase(source, pp, k.n, cap), old_oracle = od::phrase(source, pp, k.n, cap);
        require(old && old_oracle && old->body == hex(k.d) && old->body == old_oracle->body &&
                old->work == old_oracle->work);
        const auto a = f::encode_phrase(source, pp, k.n, cap), b = o::phrase(source, pp, k.n, cap);
        require(a && b && a->body == hex(k.p) && a->body == b->body && a->work == b->work);
        require(a->work.distance.tail_bits == k.sites && a->work.lane_count == 5U &&
                a->body.size() == 108U + a->work.stored);
        same_other_four(old->body, a->body);
        const auto ar = f::decode(a->body, cap.named_bytes), br = o::decode(a->body, cap.named_bytes);
        require(ar.bytes == source && br.bytes == source && ar.work == a->work && br.work == a->work);
        const auto strict = f::encode_phrase(source, pp, old->body.size(), cap),
                   strict_o = o::phrase(source, pp, old->body.size(), cap);
        if (k.sites == 0U) {
            ++ties;
            require(a->body.size() == old->body.size() && !strict && !strict_o);
        } else {
            ++offered;
            require(a->body.size() < old->body.size() && strict && strict_o && strict->body == a->body &&
                    strict_o->body == a->body);
        }
        require(!f::encode_phrase(source, pp, a->body.size(), cap) && !o::phrase(source, pp, a->body.size(), cap));
        require(!f::encode_phrase(source, pp, 108U, cap) && !o::phrase(source, pp, 108U, cap));
        held_ref([&] { (void)d::decode(a->body, cap.named_bytes); });
        held_oracle([&] { (void)od::decode(a->body, cap.named_bytes); });
        held_ref([&] { (void)f::decode(old->body, cap.named_bytes); });
        held_oracle([&] { (void)o::decode(old->body, cap.named_bytes); });
    }
    require(offered == 3U && ties == 1U);
}
void directed() {
    const auto base = hex(kKats[1U].p);
    std::size_t count = 0U;
    const auto bad = [&](Bytes b, bool update = true) {
        if (update)
            repair(b);
        held_ref([&] { (void)f::decode(b, f::kNamed); });
        held_oracle([&] { (void)o::decode(b, f::kNamed); });
        ++count;
    };
    auto b = base;
    b[0U] ^= std::byte{1U};
    bad(b);
    b = base;
    put(b, 8U, 0U);
    bad(b);
    b = base;
    put(b, 8U, 65537U);
    bad(b);
    b = base;
    put(b, 12U, 16385U);
    bad(b);
    b = base;
    put(b, 16U, 4U);
    bad(b);
    b = base;
    put(b, 20U, 1U);
    bad(b);
    b = base;
    put(b, 24U, 0U);
    bad(b);
    b = base;
    put(b, 28U, 65536U);
    bad(b);
    b = base;
    put(b, 36U, 2U);
    bad(b);
    b = base;
    put(b, 32U, 0U);
    bad(b);
    b = base;
    put(b, 56U, 30721U);
    bad(b);
    b = base;
    b.back() ^= std::byte{1U};
    bad(b, false);
    b = base;
    b.insert(b.end() - 4, std::byte{0U});
    bad(b);
    b = base;
    b.erase(b.end() - 5);
    bad(b);
    // Replace coded length plane with valid raw bytes and correct descriptor,
    // full CRC and coverage: canonical row selection must still refuse it.
    b = base;
    const auto off = row_offset(b, 3U);
    const auto stored = get(b, 76U), raw = get(b, 72U);
    require(stored < raw && get(b, 84U) == 1U);
    b.erase(b.begin() + static_cast<std::ptrdiff_t>(off), b.begin() + static_cast<std::ptrdiff_t>(off + stored));
    b.insert(b.begin() + static_cast<std::ptrdiff_t>(off), raw, std::byte{0U});
    put(b, 76U, raw);
    put(b, 80U, 0U);
    put(b, 84U, 0U);
    bad(b);
    require(count == 15U);
    held_ref([&] { (void)f::decode(base, f::kNamed - 1U); });
    held_oracle([&] { (void)o::decode(base, f::kNamed - 1U); });
    const auto pp = plan(kKats[1U]);
    const Bytes src(kKats[1U].n);
    held_ref(
        [&] { (void)f::encode_phrase(src, pp, src.size(), f::Admission{f::kNamed - 1U, src.size(), src.size()}); });
    held_oracle([&] { (void)o::phrase(src, pp, src.size(), f::Admission{f::kNamed - 1U, src.size(), src.size()}); });
    held_ref(
        [&] { (void)f::encode_phrase(src, pp, src.size(), f::Admission{f::kNamed, src.size() - 1U, src.size()}); });
    held_oracle([&] { (void)o::phrase(src, pp, src.size(), f::Admission{f::kNamed, src.size() - 1U, src.size()}); });
}
}  // namespace
int main() {
    try {
        controls();
        directed();
        std::cout << "FLITZ_T21_P_STRIPE_FRAME_R1 full_kat=4 strict=3 tie=1 nooffer=8 old_reader=16 frame_refused=15 "
                     "paired=30 admission_refused=6 corpus=NO device=NO\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "private P stripe frame control failure\n";
        return 1;
    }
}
