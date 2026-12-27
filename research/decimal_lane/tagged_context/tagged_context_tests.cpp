#include "tagged_context_reference.hpp"
#include "tagged_context_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace tc = flitz::research::tagged_context;
namespace to = flitz::research::tagged_oracle;
namespace ac = flitz::research::adaptive_context;
using tc::Bytes;
void check(bool good) {
    if (!good)
        throw std::runtime_error("TH private fixture mismatch");
}
unsigned digit(char c) {
    if (c >= '0' && c <= '9')
        return static_cast<unsigned>(c - '0');
    if (c >= 'a' && c <= 'f')
        return 10U + static_cast<unsigned>(c - 'a');
    throw std::runtime_error("TH fixture hex");
}
Bytes bytes(std::string_view hex) {
    check(hex.size() % 2U == 0U);
    Bytes out(hex.size() / 2U);
    for (std::size_t i = 0U; i < out.size(); ++i)
        out[i] = static_cast<std::byte>(16U * digit(hex[2U * i]) + digit(hex[2U * i + 1U]));
    return out;
}
struct Kat {
    unsigned recipe;
    std::size_t extent;
    std::uint32_t bits;
    bool strict;
    tc::Work work;
    std::string_view wire;
};
constexpr std::array<Kat, 12U> kKats{
    {{0U, 0U, 34U, false, {{0U, 0U, 0U, 0U, 0U}, {0U, 0U, 0U, 0U, 0U}, {0U, 0U}, {0U, 0U}, {0U, 0U}}, "4000000000"},
     {1U, 1U, 42U, false, {{8U, 8U, 0U, 0U, 0U}, {0U, 0U, 0U, 0U, 0U}, {0U, 0U}, {8U, 8U}, {0U, 0U}}, "004000000000"},
     {2U, 1U, 42U, false, {{8U, 8U, 0U, 0U, 0U}, {0U, 0U, 0U, 0U, 0U}, {0U, 0U}, {8U, 8U}, {0U, 0U}}, "ff4000000000"},
     {3U,
      8U,
      63U,
      false,
      {{64U, 29U, 1U, 0U, 1U}, {0U, 0U, 0U, 0U, 0U}, {32U, 16U}, {32U, 47U}, {0U, 1U}},
      "0000001800000000"},
     {4U,
      17U,
      94U,
      true,
      {{136U, 60U, 29U, 0U, 5U}, {0U, 0U, 0U, 0U, 0U}, {96U, 80U}, {40U, 56U}, {0U, 0U}},
      "00ff5a1eade340fc00000000"},
     {5U,
      128U,
      327U,
      true,
      {{1024U, 293U, 130U, 0U, 7U}, {0U, 0U, 0U, 0U, 0U}, {936U, 920U}, {88U, 103U}, {0U, 1U}},
      "4133e91fa1458a8146de805d3e29cc129234a9c56941193d63c6ae7becdca2bfa67d107ac400000000"},
     {6U,
      2048U,
      137U,
      true,
      {{16384U, 103U, 56U, 112U, 6U}, {24U, 24U, 24U, 24U, 16U}, {16352U, 16336U}, {32U, 48U}, {0U, 0U}},
      "41404c47b417436f6720616def8000000000"},
     {7U,
      257U,
      2201U,
      false,
      {{2056U, 2167U, 1083U, 0U, 9U}, {0U, 0U, 0U, 0U, 0U}, {0U, 0U}, {2029U, 2007U}, {27U, 49U}},
      "1f60a17da83bdaffe3c0f637f79276695d491f257b0ada425009ef9262e5143e8dd839f2cb243ebf585e19f4a8d49138"
      "c7c636a0f8a2112364484d362864ee0fc0e07d0b7f759e25e86d8e8639524082d6be9ced66a596cb4bec460cf7bc4828"
      "843abbbbce50c74b7c34be6f5ec4d4b569f86369b579d32d1f1c945b0725ffb7068f239aab51f8c0243a41faadc57cee"
      "51a9881f5e46c08c51a5644c10ec0eeda54bdbfa3c512407cb2124c13b2a2dfa9a0083ac5901958f8d533d8a729d5d6f"
      "f991bdcab39ee0f1130f5e7b19d8250f06f03011814351bfe4b2af0cb4dc9bfc5dffbcc83daa4d281726279caa3b99c2"
      "2cf7fc675df18de7062ee8c2a2c5e1e465db46a15bced1e9481515dc3e2fc88000000000"},
     {8U,
      512U,
      4112U,
      false,
      {{4096U, 4078U, 1748U, 0U, 13U}, {0U, 0U, 0U, 0U, 0U}, {1963U, 1887U}, {2037U, 2022U}, {96U, 187U}},
      "000aa95d2b290733f256751f2b337283429a7bced00199caa34e4d388431e8871dd648ec7a434757a6dc8647ef18b8fc"
      "233b25f908f59bc45ec075e3ded6c68903711971999ebfd1962be024c067bb415c2f9765a5eaa839af56db2dcba1bb40"
      "7706b7c7b6677d186beeeb964abc628f70ec4a92c248681e808ca48c4735c367b0158496b8e6bc3bf20fb8733b25b41e"
      "6273e242d4b861752d64ef0d42ce97aed1aafcda8ce317a26ba4a095493247603e03b37ed4ddacb536ecc1825c342607"
      "c63829681bf7ab5ab4536b284423016d716e25208907ab61c1d8d979798647f6c4ddb9d265834dfae1d6b3a5fb35eeb6"
      "29d82f0e3be018a49daa2eb98947cc9bd13e558472759d23afb546f5f6f59d2ebaf9a8e45f14c3f4fa83085e8a2bbd20"
      "424203d3f233f2347ffe68baf551fe81aaf698216f656208890682f119cf02409e8da07b42f28a0236c97ad6f91a14cb"
      "d24222eee8b0d1ae3eb205148ee9e0a405ffbd662636f55303ace18ab05780ff5c7676f670e2a54baf9543a9ebf58d3a"
      "6d82d48ba532cdf89e96e572928d12701ca02262576805bf74524055ecb86bf9df6cc52f5718b6193730b64e5d1558eb"
      "bc1aa3669b13743cebca072bf5792e9398a2137f7d30fd7ac95500452e730b09dc57d4048ab0806430f54afe62e70602"
      "d73b7e8f78f1334ce73918736beae83fbb45ea5d2c808af3dcef0c32e6c500000000"},
     {9U,
      65536U,
      1181U,
      true,
      {{524288U, 1147U, 581U, 5080U, 10U},
       {1016U, 1016U, 1016U, 1016U, 1016U},
       {524256U, 524240U},
       {32U, 48U},
       {0U, 0U}},
      "41404c47b417436f6720616defcf44aeed719c063ba35be311dcdd60390efdf388231010473fc33865984454781b27f2"
      "5e680991e63d6dbcba6fa58f02da360ba04124767451fa2462c83005bbeb20293125d507a16af803e2e7e2d506afdda3"
      "ae9c7230cec8f6767667b898d0309cb867c7216e83892839ce30aa8b0bce00f59792f92c591c0e7ff0bd30621d094370"
      "00000000"},
     {10U,
      65536U,
      1988U,
      true,
      {{524288U, 1954U, 957U, 5041U, 10U},
       {1009U, 1008U, 1008U, 1008U, 1008U},
       {524248U, 524232U},
       {40U, 56U},
       {0U, 0U}},
      "00ff5a1eade341002eb43a9a1ad090f1ff1a15e874ccd1684ff7181a2979e9e8bb36147782029aa407ddf4c05f8f26d0"
      "fae5188a54064c53502833450161634f41550da9b3ed2bdf4e6f4a4aab3462f0db682d10a695178fa8492ec8a63072c0"
      "c07db6ba353019f7adb5ceade42a8f24408dc9d6bdc135481465b7962a72b63422aec2a6514c61af83b9137947d783e7"
      "0f3aeb080bf374f7a40ded96847b0042d850e5b042b5eadee8fbfd8a6a79f18a47d1c34e41beab3730b53d7280edffdc"
      "899541e24e45838ca5a8c9be7a9d0979b861af15006a9c286928b1b17e071fd9ad75679c6c44d68279ee8013fee0473f"
      "1577b1153000000000"},
     {11U,
      4097U,
      33397U,
      false,
      {{32776U, 33363U, 16478U, 14U, 17U}, {14U, 0U, 0U, 0U, 0U}, {0U, 0U}, {25881U, 20649U}, {6895U, 12127U}},
      "bf5c1f5e2cd1f50a29e77c90bcb954bee9323c5a18e7427f8ff7e53eba6b86812a63727493e0b4f71eb25bf61388a121"
      "c3ff823017fb9d467fb8175ad040afaef4bb9bf10a49a16f78c5c64018fdd325134f27ca13e4460a49464f7e09068c82"
      "8200a7a56948676d43da9b45fb48277e790662ced1e8d8d5a27befbc29f7aad7ac4f9d86b35fb002a51ed8db281763e7"
      "cb62868821099a84dc98f1616f29eb5297803074c5253d2ef2b0d3525986279e132f493db417e88a97e1f3be37289052"
      "ccaf1a79d390197b3f6041c3bee866436b1c92937ce4e8b28c19728de3aafc3e420743df9bce8fca1089107c3a25e0e8"
      "55e2a0d5063ce5dc6ef15927089b5b83ae7d53b7e7ee73ab2a375387680493f5c73703c44275fef1a42f2d9a18dd0409"
      "553e7b897389f3f70195590970b7b96936484bdc14a51e10055004c70d886e80b41fb1d406325b5d2c03f3ce711e8e4a"
      "a458cfd3571a3ddc69c7383f9a2854b7b77c85e6852bf8029a6764aaa79990da6e24194ab75f308a9085abd509b17d5b"
      "969f814bf70f81ac9b0b7ae84f1725fbde4029364719f7c819cadcd19485fd0a461305c88e7f39c03a2f01e2a96c87c5"
      "9489c145faa6179e04b154644294a581eeecb1a914b26e4164f4fdaa217a9575e8977f9a532acc9aa0e808e5e277e064"
      "6736c0e98555fb2c255e97998dc54f77ba151283a1399cf7dd438b765c301588d16f0f036d293608cc88887a335983e3"
      "5a26166559046467646b355625d792e5b86e152cc304005815881da9bb6da10b7851aaaab597a038c1da4465760e593e"
      "1eb3b30dafcc4cdda13469da47dd6c18930566c93a8376e09612937f467b4176183d62fa7aa10123eb844b858715773a"
      "f808ba1d3f263254ec116dfdb940ec5dc09fb4e867d1aaea7d126d3edb33e3eb1012552e64d602ad7f52bce3065a3128"
      "26d8407bded68c4d907f71a54c52fb76120ca5a30b437c905d3f68a71b285a6c8bf166e49f2203cb022bea94fbb10dfc"
      "1816ff1ad92c16d2b5c6e5efba26b924b34ebe77b75cce11bedf00b82cdc2250b2e65fba95b264cf7b23f12da2ed5634"
      "e78120f954872a111cc1b0337e52520dc91917a72cf159e1a4601277e097ee6773f1ace340e789e50a085c5747a748df"
      "5b4af3d3dc729d75a1a05f23b19c67c8c38331b64599cf34fffd0765c64eefc2871442a88287cfa4404ef4cc58cad6f3"
      "ca6ceca6661bde274fc866b1d38a37cdde70e4865eb669eb8fe20de2d1b492c6b73f3adf88683a91fdba7b35f0bc835c"
      "df2902e6acdb5c6a692981d4493b37cc5b72a323875f36e898fef4cbe0caa5d14ea2e9e93c74c5e30fd7019971a1098f"
      "d8c987af1d9214ce4b5676d1a6ebc3c57c30183eb4f45cc4de8861f1f80d2b8c5447786e977e566e56d411cbb7adeb14"
      "c4e890bb8e978854342c532339bfe916d542c01bf660b48ccbd7d5a4f746253bc36e6baf3af9264e2e1ae516b22e9338"
      "b36c3fbc3fe0c310381ae6ebae6f1feca91948da4b0a15f82afb81fb5cdb1325825f23b524bac8247b738fec88237d4f"
      "55ee6fc3356f3d5fef35627c51426c6246f6d5f5d7a984c3d8006f72912944cc528b2ebbbe16c2c4e9bf011e8128adec"
      "4959a6b5688fd3006526929a119b3d01985337be8a94c6f2c3ec7f4aeab31b7a3870994dd4a2e9f2cef337f17ed92d51"
      "077ba839281be1402150555b611eb7e611919b39c350f7e8de071b3092305f6a18aa33ee2f9f72fc6829262bdc848f4a"
      "741ffeeab72a26774a116c57e00dc39b0f1a8d8d8bc4f0e3dc69f937d4232273ec71920e3ae1cb5569b6cd7fb6f7beab"
      "c05ff7effab33755b1116d3d8b2fc1c09e5c67081fde6e305e80472cf777e3a8177711798a4fc51a4a895037ae2696f6"
      "90ba093ce6bc6eac7ead57508a05191f8be18042d2393417483f76791fa923385f447409653da30e2c10784478341f01"
      "b67ce7bfebb723ebe9b087c4b8d8147d1034ec469bb2da5ca151760061fdfde7092e4b829db2a1ce385e080626e4a1b3"
      "e8ce3ced074a2416eaf4fbcb605945f502f99066b03eea5ad892fb41b6d698e2e43b943cfcc67d0a7d6cbd6a5137b263"
      "f80baa003592539176a0d461a292abcb7b444a945b930f67a4f4ccd6e9bd5f5ea60b8832daf2fb2538c3fbfe8e87c3c0"
      "7c8e568aa5091ee3d717d737708b3064f859e4ffd330e1d3a6dde81f0fc224a96af3f8782d2a22547b80e9f6acab88b1"
      "18b0d7dd605cea897656fdacbd0e12703e9cef7384f8617e0f39f4956a1bad82c66ca3a27c63de0868e2b6665775326d"
      "e734fb2b9732c5ee5d2c3d7606433383ef911a598b88bde25bb1d506968e240529e3b9524bbcdbbe2aac403fe1f5a076"
      "eafda6867844cd8196a65110652d509f8afc93c89d0e9746020ca03b814b70ca85226c5b11bcd0190e90117d57001e2a"
      "d7d9cf49f053530c9dd45bd0c2a231df0b3bc13608e795ed9fb7750e5bba462cf6bec61d97d1c669c864dc75a3e92a75"
      "0e10c73a3f47995f545d20c622623881d513bd1afbf997865c554466f67fd76f5c14f3f21db0037adb4e3ba61aa6beb5"
      "190f8ce495e1c5a828d28d76cc7ef0d26331c98f3221fd22f7bd87761a60737aa9ef90c87d6609e3c443bb3f1b8781d4"
      "3b44ffdae7a4b2ff7c28aa659000a02f9f8a317af54833de40d6cc5374ca536e1993aa150145fad4dbf75c21efd6f088"
      "b2ec2e6cbe5d84617129272de9299205591632de608b6c9f52aeb299763d438fe50944e6bb2d4b333e06c4b9c955caaf"
      "6aa4900d63f42de98607e88f8bdc496a3a6d22ce9131ae6249a26e50d963d483de1c74425d230a69726097ce7cb9277d"
      "8e73e69ad9e074310ce350117cd4adf29f50fbd79c693980e60c7cfe6b2ccf6e033c6273b3f81220c2dac1ab31197d87"
      "e9e51e9af7b6b61696b5edec75efab41e2f91f574e8fca7e34b7fa3aff9617ce95bbd80bf93981aef70639a10f996111"
      "b87f3c4a83c07f8ced0715508e70debe775f40c06133bc99b271a15300e3ab202bed5c2c02fcf835c0b77a9b5ce36215"
      "9197818c73664f6b04369a152e11d4d5b8ff077f4e521a68c7968646ffc4d13452e61c1849c26731913dfdd319b275c3"
      "ab5e4506308995c36833d07704d4039a0dddc35e273c4fd52e945954d64e12269dc8c2e20e766cc9e68a906870781a82"
      "04d56cc8f6ee3c34cc7477821f97927d58e307a6f02d1952f442f444275ecb7e70db748d233d7bbfe7bf7927334c0f8f"
      "c83e6aa0a68f3685b672f7511c68c6cd116b07034ad9413d6ddcaef1964697a740f88ae0aea57d22b1a1b397ecccb185"
      "b0a3ab37705e30387079b2a37048524177eb0308ed43d805ed9ea3497accc2181682f16cab7d6b364c0f4b8bb165042d"
      "773a27d6b5975c0e7eb0c11bf2089a5a0a62eea55cadc54ec2b0687fda2ffb60803fa77d767c62ecd82b163041755504"
      "fba1e2a3fb829ed267b6b57df6e0536a9189f90a215ec71d7ec3a61ca0af5297f3fd21e97a3dda432d35b6e584bd9cbd"
      "c49b3a6a9144657752298a1f42f0843cb54b459907aa116c327ae12d3ea1a3df2365b3860042fab1f5f7946d8ec3cd88"
      "bc9f965a14638cfe6c9d06782e39349c27c37333d2720922dac24467e80b9f3fd6f51c82c66aa4376ca13bdc51d35097"
      "5be0c239e5af9b7cec74cd2a6fd3895086bf9e7ffab15f10020772afbea71d4dbdfe57af6b77cc7c5cabda5851882fb9"
      "9421307fb1b67514941104be945a70cdb1affbdeace0c0f64ddbbfef59dd0031dd7cbbf2c235635eecccb6bc54dc647e"
      "d2d3359657ede2a3ccc4b1319fc6795d04cb3bd405b4ffb0e54fd543fabb240b0b4e47850b1e99034b05c7cfd1bf6a1d"
      "d32a2c66a2d4b6ebba6652b5bc5dff1a07aa3bd1e9b27dccea68f493592bf9b3c4d8c5ebbc0f001d88f159d0cbcd46f2"
      "c3961d435b48579758a237df1504152161b3a55f2d9675634acefc6acbce38428360830b58ecf91ceefc4a22647e261d"
      "1a7a3e7df1c08893f10eca5e01f33a2d2b29cee9d3e3570ea15c4157103c3479533997ba9066e91ea3b73f32f0209ded"
      "31b6a1d2e2f61b0fe0eeb90c09f1566c3e649d1c01b061925a1c9f5d26ce381106deb948a385fdb1f9090930244e045b"
      "74a5d256516237034db7247588f75edc89f7b56461dca90a3eab15421b46fc6bb214dc72770e7f38044fdd31038807f6"
      "9365dd7f68ba8f53e4a20d463b82a49b125cbd7518094e7a0ae83ea3c4dff98782ddd910f21df43277fb5c0bd1b88204"
      "d15306a62ef82311c12ea7b9c9fd6e341b774fc5e17a7b1d1b9e6e89c902cf9641cceb02f095d5929ea1431438345c8d"
      "94ffca6749af7f75db4c75e45d86c3516ecb1e9850e16817320211a7f5134e99b83f561552e04b1114ac2efc300cde5b"
      "504096b5211567efea0af016c762111a93bc6011e554b30540b75a7dd3f1beb4b3df0077fa9f9e083ac14256c7d22a77"
      "0734c4a37e2635dbf9ce416270637568f78f00247e8110e2716683eae2274191843520592374514d2e6f08124fac9f18"
      "12581406edead549d1f68b5ce1a5b287f8bc4acf770ba187046083da569416bc5895b71b55249ae4d84f91425d837bf7"
      "cd85be61fd306a8c892ddb28116f2ea7f83be3494546ef67acb204469c546ffe63c69db18413bdb925e39b342854ffc9"
      "f4f1884c85f5bb9cb7eabd18713da425ffae3971880c42a7b291ab45b9b88569e225aee608bafa3a13a608fb9ab27565"
      "db2faed3bbf5826fa1415dcc2356ef2d5ed10f45323645cfa208d771d0d178b1cb09cda9ea149d0e10991ac6ee77f479"
      "ffc33b53214a30dfd727e968128aaf604e60d70086d7029bd713adc8d1b68af6193d86010c2892784a8b6532ba80e1a5"
      "69fda90fef0b6ea72e9af2193cb792ba57df1a1078e2a0d76be72a4fefd61f5ff75f41856437dd740fcdfdae344c4be4"
      "4a2390a725470385b903dc27bb6ba23736f4222a51472f308eebc45747aa8c59bff01a969b9a97deb09f177fffe1f611"
      "8a71cd8c67b41ff6fe78a1f7e07e3904eb967f8098b39e6a4f0cfc57933d6b4ffcda49313abd6f377c43faf91197242a"
      "7521afa6cc4b3c88464174ef9f2faaee5ea150864a7be314a4e8c8feaef320008ad74dde6b8fcfaf2e135966cef5f567"
      "0d38afe193e2dfa9919525349b3129c14510b8876212c50ec44969e46e23cebd34d95919eb26172f0f55b523c4361244"
      "16be1b11533109929269e296b64280f41e195590fc965361256df85a4c90d975b7549fdd530ad4bd21c2a295310dbaa4"
      "317e5b0348d4a77adf28598518f2623813ea8a9741e0479db97639b7e2ce1b382a7ecb058a4fbdea49d47c4ea6721168"
      "fa5aa57eb94021792f8f0c9df18c8def460a431526a8e2e3f9042abb613c9b74480e0fb8851daff4e88f26dbc940ee83"
      "b9fe1426090fa3c73804c71385bbfed8383e4fb33cc4aa467195732797f3c0452840e0653873ec4273ba150a37c9ff88"
      "3f16c8a234e550e1ab3c7384ff5ea58f5d4281fccff4c83092c1df6bf849a3288915d679ac8e0ccae6269aff4f0e5092"
      "e69a691ffee1ae59f38a4f6c33c02cc0c4e2625affdfa86913cfbc06d85e3b48e7c046bf901dde38bec4eabf4c8a254d"
      "07aad3406d0c867acd13757645860da54ffe72b4cacf9fca43ddce69886d0d8282b1b0bbc75d378f67b9505901d3f3ae"
      "8de3d44a7c377e1f802b0818f1545b97b20a33a3eb005d6a54599bea96b2dd4b0bc1b7d786683f38d7b0827b0a61d69b"
      "d3a27812d247ca22ce1e6b8b4a2ec15896ca1e14550842585c8152463ab296b32ca055e185dadd9579fab365df306916"
      "a657d466e43165e8b575c430aa0a3a6639be0ff7d6ef1707824f8e9c0448770e77f42be3034cddffdc95d000000000"}}};
Bytes make(unsigned recipe, std::size_t extent) {
    Bytes out(extent);
    constexpr std::array<unsigned, 8U> symbols{65U, 58U, 66U, 61U, 48U, 49U, 59U, 10U};
    std::uint32_t state = 0x243f6a88U;
    for (std::size_t i = 0U; i < out.size(); ++i) {
        const auto at = static_cast<std::uint32_t>(i);
        unsigned value = 0U;
        switch (recipe) {
        case 0U:
        case 1U:
            break;
        case 2U:
            value = 255U;
            break;
        case 3U:
            value = i == 7U ? 1U : 0U;
            break;
        case 4U:
        case 10U:
            value = (i & 1U) != 0U ? 255U : 0U;
            break;
        case 5U:
            value = symbols[i % 8U];
            break;
        case 6U:
        case 9U:
            value = 65U;
            break;
        case 7U:
            value = (at * at + 17U * at + 31U) & 255U;
            break;
        case 8U:
            value = at & 255U;
            break;
        case 11U:
            state = 1664525U * state + 1013904223U;
            value = state >> 24U;
            break;
        default:
            throw std::runtime_error("TH fixture recipe");
        }
        out[i] = static_cast<std::byte>(value);
    }
    return out;
}
void paired_decode(const Bytes& data, std::uint32_t bit_count, const Bytes& plain, const tc::Work& work) {
    const auto left = tc::decode(data, bit_count, plain.size());
    const auto right = to::decode(data, bit_count, plain.size());
    check(left.bytes == plain && right.bytes == plain && left.work == work && right.work == work);
}
template <class F> void primary_refused(F&& f) {
    bool refused = false;
    try {
        std::forward<F>(f)();
    } catch (const ac::Hold&) {
        refused = true;
    }
    check(refused);
}
template <class F> void oracle_refused(F&& f) {
    bool refused = false;
    try {
        std::forward<F>(f)();
    } catch (const flitz::research::adaptive_oracle::Refused&) {
        refused = true;
    }
    check(refused);
}
void reject(const Bytes& wire, std::uint32_t bits, std::size_t n) {
    primary_refused([&] { (void)tc::decode(wire, bits, n); });
    oracle_refused([&] { (void)to::decode(wire, bits, n); });
}
void collision_tests() {
    constexpr std::array<std::uint32_t, 2U> hi{769U, 328192U}, lo0{343U, 169U}, lo1{395U, 481U};
    constexpr std::array<std::size_t, 2U> slot{43683U, 30712U};
    constexpr std::array<unsigned, 4U> expected_q{2048U, 2730U, 2048U, 2048U};
    constexpr std::array<unsigned, 4U> expected_w{0U, 1U, 0U, 0U}, observed{0U, 1U, 1U, 0U};
    constexpr std::array<std::array<unsigned, 2U>, 4U> post{{{2U, 1U}, {2U, 2U}, {1U, 2U}, {2U, 1U}}};
    for (std::size_t bank = 0U; bank < 2U; ++bank) {
        const tc::detail::Tag k0{lo0[bank], hi[bank]}, k1{lo1[bank], hi[bank]};
        check(tc::detail::slot(k0, bank) == slot[bank] && tc::detail::slot(k1, bank) == slot[bank]);
        const auto seed = bank == 0U ? 0x54483331U : 0x54483531U;
        const auto divisor = bank == 0U ? 65536U : 131072U;
        const auto offset = bank == 0U ? slot[bank] : 65536U + slot[bank];
        check(to::detail::mix(k0.lo, k0.hi, seed) / divisor == slot[bank] &&
              to::detail::mix(k1.lo, k1.hi, seed) / divisor == slot[bank]);
        tc::detail::Cell cell{};
        auto table = std::make_unique<to::detail::Table>();
        tc::Work p{}, q{};
        for (std::size_t i = 0U; i < 4U; ++i) {
            const auto tag = i == 2U ? k1 : k0;
            const to::detail::Key other{tag.lo, tag.hi, offset};
            const auto pair = tc::detail::lookup(cell, tag);
            const auto packed = to::detail::virtual_pair(*table, other);
            const auto z = packed % 65536U, o = packed / 65536U;
            check(pair.probability() == expected_q[i] && pair.sum() - 2U == expected_w[i] &&
                  4096U * z / (z + o) == expected_q[i] && z + o - 2U == expected_w[i]);
            tc::detail::update_cell(cell, tag, observed[i] != 0U, p, bank);
            to::detail::update_key(*table, other, observed[i], q, bank);
            check(cell.counts.zero == post[i][0] && cell.counts.one == post[i][1] &&
                  table->high[offset] == post[i][1] * 65536U + post[i][0] && p == q);
        }
        check(p.hits[bank] == 1U && p.cold[bank] == 1U && p.evictions[bank] == 2U);
    }
    tc::detail::History history{};
    to::detail::Context context{};
    auto old_tag = history.tags(1U);
    auto old_other = context.locate(1U).keys;
    for (unsigned i = 0U; i < 5U; ++i) {
        history.advance(0U);
        context.advance(0U);
        const auto tag = history.tags(1U);
        const auto other = context.locate(1U).keys;
        check(tag[0].lo == 0U && tag[1].lo == 0U && tag[1].hi != old_tag[1].hi && tag[0].hi == other[0].hi &&
              tag[1].hi == other[1].hi && other[1].hi != old_other[1].hi);
        check((tag[0].hi == old_tag[0].hi) == (i >= 3U));
        old_tag = tag;
        old_other = other;
    }
    tc::detail::Count c{1022U, 1U};
    tc::Work p{}, q{};
    tc::detail::count(c, false, p, 0U);
    const auto packed = to::detail::next_pair(65536U + 1022U, 0U, q, 0U);
    check(c.zero == 512U && c.one == 1U && packed == 65536U + 512U && p == q && p.rescales[0] == 1U);
    primary_refused([&] { (void)history.tags(0U); });
    oracle_refused([&] { (void)context.locate(0U); });
    primary_refused([&] { (void)history.tags(256U); });
    oracle_refused([&] { (void)context.locate(256U); });
    primary_refused([&] { (void)tc::detail::slot({0U, 0U}, 0U); });
    primary_refused([&] { (void)tc::detail::slot({0U, 1U}, 2U); });
    oracle_refused([&] {
        auto t = std::make_unique<to::detail::Table>();
        (void)to::detail::virtual_pair(*t, {0U, 0U, 0U});
    });
    oracle_refused([&] {
        auto t = std::make_unique<to::detail::Table>();
        (void)to::detail::virtual_pair(*t, {0U, 1U, 98304U});
    });
}
void mutations() {
    const auto p = make(4U, 17U);
    const auto f = tc::encode(p, ac::kMaxWireBytes);
    check(f.has_value() && f->bits == 94U);
    const auto wire = f->bytes;
    reject(wire, 33U, p.size());
    reject(wire, 95U, p.size());
    reject(wire, ac::kMaxBits + 1U, p.size());
    reject(wire, f->bits, 65537U);
    auto short_wire = wire;
    short_wire.pop_back();
    reject(short_wire, f->bits, p.size());
    auto extra = wire;
    extra.push_back(std::byte{0U});
    reject(extra, f->bits, p.size());
    auto pad = wire;
    pad.back() |= std::byte{1U};
    reject(pad, f->bits, p.size());
    auto suffix = wire;
    suffix.back() |= std::byte{4U};
    reject(suffix, f->bits, p.size());
    const auto empty = tc::encode({}, ac::kMaxWireBytes);
    check(empty.has_value());
    auto noncanonical = empty->bytes;
    noncanonical[0] ^= std::byte{128U};
    reject(noncanonical, empty->bits, 0U);
    reject(empty->bytes, 35U, 0U);
    Bytes too_big(65537U);
    primary_refused([&] { (void)tc::encode(too_big, 1U); });
    oracle_refused([&] { (void)to::encode(too_big, 1U); });
    primary_refused([&] { (void)tc::encode({}, ac::kMaxWireBytes + 1U); });
    oracle_refused([&] { (void)to::encode({}, ac::kMaxWireBytes + 1U); });
}
}  // namespace
int main() {
    std::size_t strict = 0U, raw = 0U;
    for (const auto& kat : kKats) {
        const auto plain = make(kat.recipe, kat.extent), wire = bytes(kat.wire);
        const auto left = tc::encode(plain, wire.size());
        const auto right = to::encode(plain, wire.size());
        check(left.has_value() && right.has_value() && left->bytes == wire && right->bytes == wire &&
              left->bits == kat.bits && right->bits == kat.bits && left->work == kat.work && right->work == kat.work);
        paired_decode(wire, kat.bits, plain, kat.work);
        check(!tc::encode(plain, wire.size() - 1U).has_value() && !to::encode(plain, wire.size() - 1U).has_value());
        const auto a = tc::strict_row(plain);
        const auto b = to::strict_row(plain);
        check(a.has_value() == kat.strict && b.has_value() == kat.strict);
        if (kat.strict) {
            check(a->bytes == wire && b->bytes == wire && a->bits == kat.bits && b->bits == kat.bits &&
                  a->work == kat.work && b->work == kat.work);
            ++strict;
        } else
            ++raw;
    }
    check(strict == 5U && raw == 7U);
    collision_tests();
    mutations();
    for (unsigned j = 0U; j < 12U; ++j) {
        Bytes plain(13U + 17U * j);
        for (std::size_t i = 0U; i < plain.size(); ++i)
            plain[i] = static_cast<std::byte>((i * i + static_cast<std::size_t>(j) * i + 7U) & 255U);
        const auto a = tc::encode(plain, ac::kMaxWireBytes);
        const auto b = to::encode(plain, ac::kMaxWireBytes);
        check(a.has_value() && b.has_value() && a->bytes == b->bytes && a->bits == b->bits && a->work == b->work);
        paired_decode(a->bytes, a->bits, plain, a->work);
    }
    std::cout << "FLITZ_T21_TH_TAGGED_CONTEXT_R1 PASS kat=12 cap=12 strict=5 raw=7 collision_steps=8 startup=5 "
                 "rescale=1 model_refused=8 paired_refused=12 generated=12 model_bytes=1704952 cold=YES "
                 "independent=YES corpus=NO device=NO\n";
}
