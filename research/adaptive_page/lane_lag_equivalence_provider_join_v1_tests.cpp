// Original separate real-provider equivalence correctness join.
// Old first-party word and compact-owner paths only; all data invented.
// No production selection, physical residency, timing, native or GPU.
#include "lane_lag_equivalence_v1.hpp"
#include "lane_lag_fixture_owner.hpp"
#include "word_page.hpp"
#include "../private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <limits>
#include <span>
#include <string_view>

namespace flitzram::experimental::adaptive_page {
struct PrivateLaneLagFixtureAccess {
    [[nodiscard]] static View current(const OwnedAdaptivePage& o) noexcept {
        return View{o.record_};
    }
};
}

namespace e=flitzram::experimental::lane_lag_equivalence;
namespace lp=e::lp;namespace wp=flitzram::experimental::word_page;
namespace ap=flitzram::experimental::adaptive_page;
namespace digest=flitz::research::app_owned_v2::digest;
namespace {
using Page=lp::Page;using View=lp::View;using Output=lp::Output;using Packet=lp::Packet;
using Owner=ap::OwnedAdaptivePage;using Charge=Owner::Charge;using Octet=lp::Octet;
inline constexpr std::size_t owner_exclusive=sizeof(Owner)+4U*lp::inner_max+1U;
inline constexpr std::size_t word_exclusive=wp::frame_bytes+1U,packet_exclusive=lp::packet_max+1U;
inline constexpr wp::U frame_guard=0xa5a5a5a5U;
inline constexpr Octet byte_guard=0xc3U;
static_assert(e::n==wp::page&&lp::inner_max==wp::frame_bytes&&lp::packet_max==4128U);
static_assert(sizeof(Packet)<=lp::packet_max+64U);
std::size_t checks{};
void need(bool good,const char* where){
    ++checks;if(!good){std::fprintf(stderr,"LANE_LAG_PROVIDER_HOLD %zu %s\n",checks,where);std::exit(78);}
}
struct Case {
    std::string_view kind;std::uint32_t seed;std::string_view raw;
    std::array<std::string_view,24U> transformed;
    std::array<std::uint8_t,24U> representative,unique;
    std::size_t unique_count;
};
constexpr Case cases[]{
    {"zero",0U,"ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7",{"ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7","ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7"},{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},{0U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U},1U},
    {"constant_93",0U,"5beb28fd5ec9695d32216ec18eae2e5adb801fb07476829a493e7eb63dd74cc6",{"f63d1a5d289e20656f71e7d94894fcbbf84d926019ac6031d78135514535174c","f63d1a5d289e20656f71e7d94894fcbbf84d926019ac6031d78135514535174c","f770bf623fb2eaff276a0e9d14624393939970e414f994792b62ab482785b952","f770bf623fb2eaff276a0e9d14624393939970e414f994792b62ab482785b952","77f843e8675815f1d1f0a14bcb6e4aaa90adf161d5d90003df447b4e7435144a","77f843e8675815f1d1f0a14bcb6e4aaa90adf161d5d90003df447b4e7435144a","9b4727839e6ab4d45615fc1294ba3a8443e326d2a1a81278ca1fa47dfe515e3a","9b4727839e6ab4d45615fc1294ba3a8443e326d2a1a81278ca1fa47dfe515e3a","21182808775502acff51f40108fea573a8cf7ebc13bda0136330160c058c845a","21182808775502acff51f40108fea573a8cf7ebc13bda0136330160c058c845a","0329a7d4e5927b8396ea8f2afb1ac52c85ba9a3789e78a9b6f79ceaa8cf44665","0329a7d4e5927b8396ea8f2afb1ac52c85ba9a3789e78a9b6f79ceaa8cf44665","d9a503ed0f1c303aadb55df3687e8f9ff49be5b64d3e97e16ac466f83a3b35da","d9a503ed0f1c303aadb55df3687e8f9ff49be5b64d3e97e16ac466f83a3b35da","0faeb51c0843e2d1c2b3e1482af240cb50dcec00f0bd182f03709ba3cb982b89","0faeb51c0843e2d1c2b3e1482af240cb50dcec00f0bd182f03709ba3cb982b89","0010fb8eb35af0419211a348c6c526d62d23f92fde1495bd2a1f9aebc3b40b7e","0010fb8eb35af0419211a348c6c526d62d23f92fde1495bd2a1f9aebc3b40b7e","8a1cc4c933dd95c2608b092eb96e5f1b3ee96295339ef4af8901d212329ff57f","8a1cc4c933dd95c2608b092eb96e5f1b3ee96295339ef4af8901d212329ff57f","fea309fd2562273d11e8d35a1757137d7418a0a25b7926f70d01c863c393f65f","fea309fd2562273d11e8d35a1757137d7418a0a25b7926f70d01c863c393f65f","4be28c855c03c4dd4051fcc1bafd26584375d3415f235683bb317cf021d79185","4be28c855c03c4dd4051fcc1bafd26584375d3415f235683bb317cf021d79185"},{0U,0U,2U,2U,4U,4U,6U,6U,8U,8U,10U,10U,12U,12U,14U,14U,16U,16U,18U,18U,20U,20U,22U,22U},{0U,2U,4U,6U,8U,10U,12U,14U,16U,18U,20U,22U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U},12U},
    {"alternating_19_226",0U,"c1ebf5eadb4ba09fb4233676060c8133a8f30d71389bb7ef26b2435bc72b5b4a",{"a28057a97a2c6538eaf39645b048838a0a72655422d9d0eee9f9de803c25e7d6","a28057a97a2c6538eaf39645b048838a0a72655422d9d0eee9f9de803c25e7d6","03e86df41e964615f75a27aba92a556a1acb4145f11568fda72021eef5678d29","03e86df41e964615f75a27aba92a556a1acb4145f11568fda72021eef5678d29","45a122a3892915544f2acabac88f05340a58227f2f60ce48bf33b9fbf167996a","45a122a3892915544f2acabac88f05340a58227f2f60ce48bf33b9fbf167996a","ec89a53fd88282dc5eb6f85527a16e48a53aaec86b5c2dadd435b8f45648d427","ec89a53fd88282dc5eb6f85527a16e48a53aaec86b5c2dadd435b8f45648d427","c0a38ba7ddb63d3be7a5d893a94178f7c19c3b4b118382c8a92763079d4a5c9d","c0a38ba7ddb63d3be7a5d893a94178f7c19c3b4b118382c8a92763079d4a5c9d","8860a81dcbf96470c9c830b48da342a9e826d28db366f36c93b8cfd35b4dce30","8860a81dcbf96470c9c830b48da342a9e826d28db366f36c93b8cfd35b4dce30","bd74f6d291e7ac4cbb7c6063c7295e455417a56e9440b85adff720b0379e211f","bd74f6d291e7ac4cbb7c6063c7295e455417a56e9440b85adff720b0379e211f","6a0e1327a9b1e34eb69c3a4314e364dd0e93eaa8b4644aa2bec89fb2ceaca135","6a0e1327a9b1e34eb69c3a4314e364dd0e93eaa8b4644aa2bec89fb2ceaca135","1936f597f2807d78ca479afc208825d247b294edf15c8bf046cd64f9e1a3241a","1936f597f2807d78ca479afc208825d247b294edf15c8bf046cd64f9e1a3241a","46e0b458a03035351ff96a687c78f9e2383b523243a6f03658ae8c0cec012310","46e0b458a03035351ff96a687c78f9e2383b523243a6f03658ae8c0cec012310","90b66e9148f5d660f52f9b5bbb13acc6ac343d3db80a5ed04822bf366f8fc108","90b66e9148f5d660f52f9b5bbb13acc6ac343d3db80a5ed04822bf366f8fc108","3011c45c514709d6905192bbc04d3460fc24dc8c70bd193c62185dedc44fcc63","3011c45c514709d6905192bbc04d3460fc24dc8c70bd193c62185dedc44fcc63"},{0U,0U,2U,2U,4U,4U,6U,6U,8U,8U,10U,10U,12U,12U,14U,14U,16U,16U,18U,18U,20U,20U,22U,22U},{0U,2U,4U,6U,8U,10U,12U,14U,16U,18U,20U,22U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U},12U},
    {"row4_period7",0U,"aa18abf8f1ab86a94e93bf44d1306283f15fc94e4eeee256ee73675c431a9787",{"93c39a367e5c210dc9fbc3e746b6a45d7daf3d84d7d5bf23cf0e7521ca81cb8e","c52f86a1d0a2486afcfaafd6947c35f6e05038c56aecb09b994363498b9fbc37","1d262c2f00caef19ca563e38806d0263df5ce40b6d8abbf2bfdfd77e6d679181","ec755524b0e626e3eba94c41ea31e9e36387c15124b02590370051baa92cda17","6d3c778e895a12aa079fbfa733532a424a3c786828db93e6b176e40b5c6b5a6c","37a77fe7df1c664747915e759e2185cda35850f29d97063f49687b7636880f11","f1ac08ae76b57dc0f0c1b3858606c105e23d101d13566344237a143b7d90809d","704d6cc3c3aae1a89ab04cf8ec3fc03c35c79a0fbcad65ec21b2fe8724444eaa","d2512edfb3b20e00a57dfe15f48446993c02b243b1b971fbfaab4152e956cd21","5cddaf150be46962ca2c05718f2625e2c9bcd4722f6d694fdc4a17de3ef75b84","2bff3c91af8f3571a5dbd0fc395afc25ba88ce9d22fa52c7c9fa6c4c505222fd","0e195d6297ca10dc8a002899a027264ec58d0567791cf65d6d1d99a0d69b5c9b","4ebf1b1dc33ba324dae38ab105097e3c3594aad22db55be280d7bab46ddd61d6","8d910d786a07d77bbb19c5202ef511f2768a51a4fcbec263bd72db9774cecc3b","f38c03019cae6b0fb3d81e8175cab4643e1c8fcd6457dca5cca803a982c567d4","ac6327d1cab5e3747b6b2726eba5dc37b7f290f830f63b75bcaad73963745f64","aff3404d2215fe4a704b7a701bca21d9d825733c2472d57090619417334b122b","b5fd439a591100eeb97936b96723034bf169777c1e56397da90fd0cf63ccdab5","fe237026c81f24ff0e72ace2a7b81f4d07ecfb3ccf4360c55b32707580e9baf6","74dca279f2a0b72fdb4c034b15233231b83cc7e71ec8a189d4307def55041bbd","e10206728e5b1621dbc5039bc70d7de8da564e6e0df7bf7b00116a1d1d0710de","7097d73cf83055bf9f454de3f116f8e1c22e8d7b32a315423eec0a1f589ec2f0","0c03bf5ad5848cdb582b2eb4601fd0c92821f1e73e9586fc27c3526aba46b710","6e51ed6debb81bf9ed759373f2e7990e7cc70126ec1998fc0b6ae7c170c25c3b"},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},24U},
    {"row8_mixed",0U,"c10ad5775fae514187fd9271c9b088945df542e7e27fb4197287fad1c52ec49b",{"255c0db1d0f16c8f5fb7de55338c77ae1218e5b7652de17311b80ab6349d69e3","b50abbe432a13096b8540379f0e7c858e29f39f44cdf842175a61ada1294a7b2","1679e2a6c507ddf12f1935644f03883439ddd0600e8237f746d8861aa4975df6","e9b3da11d2a865ede2e27e76e4fae9b21ab6a33696ec1ea2505fd829ce92560f","3e478cd1c36f32c5be5e6a981588450678bda60d5a00d036a1dbb8bfc0b0b485","d2e193822e10fd46b33a3018e744be93cb632975f69096645cfabc24b5558a66","af45d469b99ad9d701d8101f3956c74730728d0c5085f52ffe2ee1cb99e89766","2fbbf23e28b989faac91c889b18853e216cd4838dd593236b6612237f39ce331","0dc6be3fefb7387f651db54cac755db76f75932d3189e6631174263c85b25976","cf5f75f35a3fb3eab2754152dc6da7e5a8775858fbc354757e55a192c88bde38","f6b3b845334a1973b5a781a87800995377f4783a680f9cb1a536bd22b8142043","e6c81182aad85f76614232bf72537ee0f671d89d54040bddb7307ddf341afbb9","7b61ac44f9b145231e49448633c9ef2f06a411c40a31ab6d076545366938a0bc","22f494a1c2f16ec75fca9241f89109e4f9b56d25e7eaa4caac55aad98f20f62a","a556a268f1c0003410fae2ae3088a545a6b70dba3f4e612802cc76882faef0ba","410f5eec5c8a2a8153997156e4c5d85840e847137c90328601cead98bc603d2a","a8d1bb84f67f2cc0f80c4e51d2cff0ca6b301874487fc1e8c643050059e79a15","d655d0c14f2e2dbe56553af65a7d00f38d45a98342832a93fd5ee9f760e17311","3e9b6502559a38b175d41322f639c8d5c7588b30c806f15f0b5d26274465d0bf","902b81c35e0c1e843dad87adefc3510fc8511b5f5acfc21a8f040fc1eda990cc","4720d543c9b6e6fa67bf9062ca3dd4dd4e7812ecdb241ad615c25dcfb1436a85","d0170ce1677966953f477f7753abbd12e6f0dbdf3bdb1d20b9936497ce9f8a51","84272cac4702dbcbe1afb0d20f4463c1001b6e40b25862d47d1bec27a5f3a04d","5736c14cf94b026150a9f9b8729c43fb711d0c1fa27263d43aa527388f385b09"},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},24U},
    {"sparse_prime",0U,"e6dba22d6d65ed0e4de67ec3c9d6146cbb48dc6036926fb79604281327578da1",{"fec31e5e9273cc9df2fa430680e3b207ad00337eb9c04c8ace2c6d62f67a1239","39d632ddf2fd453eb88f8e4aeb52a19e08fe0f17519126937c6a6511f356fdbf","bf405ffb5e91d67e2fba462d1dc221afdf18b0bd847c15c9386cc58157d7e5b1","372a983e507f9c7c1442b443cd090e7e593c6cf20fbe802aebec2f88a85cfd54","4cf98e04740b29f25df277b4950b3bcd598846696de74e6ca97e881ce7b35701","f5635852bd2fab00a94a6381dd9845af3581b35c18941cbfe63933a3526c72fc","7002920015c223fb58dfdc28ffd615e81aaea3d4d50bc833ee5fd6bfd77dda51","f29567b8591f53062d9d029f64d1311ff1d2fe4537bc68bf85c9da7dc5d313a8","97f662c34641c511a60bd2d987f369c77e1e22bf3906641bd4de96debcdee82d","5b3e939d8e0174df6d486d50dd70d6bfa8b7512d8256e1b7c34508a9fb73dc59","b1df3777d98825d26c38724976b4503b6a336800c7121f0bfeec7937da356c64","77950ec7fd2d5fe0c6aa6e7dead55be42c212246549e12603b0e8b1014216a71","704d56e33378376519c9d9763283fa5bf6009e9e41ce2561af43e1d6cab33837","bf192d10c4bb010dce6bd57f1452be0690576ab22d80e0c400fabeff5aa643b5","5d526963869b365a9b067cc92a8856b8a91a9019b66858e8de82c5fd64511c21","d5781ec5b493d62edc59364b05c98971644eac74ab66a9520fff798c96d98d91","5036f47c02308bda683e8017128e20206d907410c4a90b9a69753e4edf6d4977","d8567e89803228b4b6a003233ce1822bd81beb81d4bd8f101b6fb4b512fe7471","5eb967d24253bb0b520efce1e309c2e2fb4526c0427fc35bf319c2a9e7048084","fec731c0daf1141f4d8f6fe044ecf61a15f8bb66b6fa01f9ad04c424b119385f","ca64c48a932a11eb4faed362f1f3a3191576ca24e217feceb4c7865019f15b68","5bbe4ea9ea4adf687fa7f6453fbc820ae4e4de456c3999c644e5110b000b2ed6","d3ccf0d30587c5da3ec70a49167f6fe8da926d08dd9e746965f4700280ba844f","042c7d6e79352b321a1d025255fd063bae081b5845448536b687870c67dffff9"},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},24U},
    {"u16_ramp",0U,"25d0ba9718848694258c0b345449eddd2435111c6a36e21ab4e6311eb498e2a1",{"1664c0c76e08c63faf42e5e802dca928b9e2ce2cc367c99d182d0340c11370db","dbf83a68934d881ae5973a515663d40c33f553ac63b2a0f34029b911d27222b4","4b6cf481afb22f3f877009418df959166af5fe14b5159deea6bd12fc536d71bd","5090b94b3cfde95b31087133ab8cffc090b3b92a1a66509541b3b82e1fe37d6d","dd64d90634803aa8f85ae68ae4b667184a35eabe3ae2e62ea5f2c29b67c8af8f","168107bd37bdbf025d2e59a6d9e0562f33f2f7b3b888d40e7d0cc5e975ae2950","e882dd36c6726ba48a0fdd212b13e1a0a4234e64a05c148a544508a3093fabd1","e28d1b03f7c58be868b721b99e69fcc785fce83b6db97d1242ea9fab7cdb3521","bf031252a2de5f95f5aa4bfd7e7db3fdbb8a18205db811d3b5471335d0e18c82","8a89580b99f6173e7622c8446c184ed2548bf2ad7e13e53cafa6c9fa2a90c046","ef821063679113ab1ba91f14f11c7c356394f880e95b13aa8d5d904631ebe720","48a9a7f7e1d6c60493ec12db6f56e1c3eef425fcde979fcab81ef39173dba18c","95a6bad3530f41043ecc68d2ff8b6ef750e4f34b947b69990d26dd8734ca7d4d","85311b7ae765f94f320949c276ce770e9239d8fd1274e74c2dd21b74948bbc9e","9b257d91a05eceacadad77be5e52bd1b60e2a86128ff02a97d4aab022cf995d7","45def876ef3ea637cafab4c1efb6955acf73112bc996b2d238f96a26968a8279","d2741cc9ba7562e9ae30885310b66b482a7fc84489e071c477053b7581ec296b","055c51921442c8796b90c03e599ddd99f885b223e239a13ef5a3b90cff89dd47","20be9a7d7dd4c7ed9844754fdaf8b8437d713aec79b0634b3f86ad02bcf41b69","339af6e8e8ccd67d4586c682573c074f2c2b7170d3f57f122bb57ab154967896","aea1d8e2c7ab5759482f666f296c835731223f5094aa8eca425e7ff86bc8d392","bb519eec6e0ca5298417a0ffdf84b647ff95ab3092f4761a7380968f825977cb","276485ee3e3e9250bd307ac6275bb81628d909e5f622ca7d7e3c45096ac07beb","87e650cf20ddd5f47ae142168b10863e550800705c28a6072067a4848ceda040"},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},24U},
    {"u32_counter",0U,"3840e41e0e9fa2663f64b612e11f34d68b6604d001cb0442d8d4f854a26020f8",{"d01d77918f59d239beab371467ce5e2532edd27b97a50d1fe14c72c02459293a","b4db07ee5da973228d1b2906e02a02896b9a364dc0683edf66e704be90a2aaec","a156a7c89b4d23ccd9cf69c53db658e363157c4f11c4fe1f6b1c509bc2994a96","881ca23270ed29ec6d48f287eeea743b123efa29fe343c63a8869d7cf04ff20c","fbbca227a3ef7572aaa5609146dde91ea7a6122d48c9bda0b275c5074490e100","1641b35ad35d71369f1af6d0f645c6a9f5f0104dc03a0b1e1bdf15925debc3d9","3b203a367bfb824a38624728eae509780d942baf1a33fe72b6221c537d4c0014","d7fdef0c82c71193e7d793055d68d64f1db034aec7b4637585998fd7d475b84a","a61eb3c4e1328e74c87c1aa0c48781d2029d27cdb40405161e538ef4dddf378f","18d8620a70e8e467049f1eb3fccd4f551727cb2b8617df020484be6b0ef88e6e","b0c62bdaafb10e952e42a8ba3921b478cc92b16284e65900c10fde90559f8c46","4bc07506a27ce5e1130a9d08f529b8a86ea681611f237626d38d6d50a6399996","9d7c4f95f11852d788d9f93b7c4befce2ddeea200688857287706bcecd7482bb","8db28b58ddf03cd2f33d9cb892634d6649c4f5ab86793ef2540a77072ab6bdee","e1acec8c4d1ca087dfc9f0b0dacac4776b1034ff3e2f28cd0cf952eaa3de2590","de74c13a92b5340dbdf3890584a6ada456692021cddab97a92d7ac0c80be21ae","8a223c8f48e39d97edb35f33cba01ff00ddddbce2b8c7e8286bb643bba1ebc68","79262c4fa6fcc3a4caec010b73e6a05af3fa3adc386ccd8467bd74ec5af92435","8326393cf160dd9b3af0a45b42103e21c4bbf5c1737167e90fa44cadfc04884d","e8aa2433f1e7fe91ca6e1e9dcc9ed4c0f025987c8afe5ea41f285d6c79836183","274b00ce7ce8bc1a916cc53fd601e7634ad1f38f2abed8087c2ff0b6d5c747c5","f1307d93331b788ca1512239f59c15a61a592f06029f851c2d2a10ae6f62d7fb","bec1bb42ae444695a9c87e7d3dee07b75aca35080d1c77b8732d823256a0bdf4","04cdb379749e0d72b1f36a92d33e286635576642cdaf9209afb73d5b404d8ff2"},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},24U},
    {"last_one",0U,"6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255",{"6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255","6c5de134c73c3dfd32c35ca90acc9ab4e4808a3af7db0f82637050b8c4510255"},{0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U},{0U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U},1U},
    {"first_last",0U,"96f8a598d5532a5b17b225ba9af72f44eaa1a392e243f7e043d8e5e1db8c167a",{"60772ef601602dd655ff4f27780c1fcb757707287f4f33ca95204c673ceaef06","0efdb8746e992de4423cd8e26edb981c492d9ed2bc761e730d652ca71d40dbc4","c169f926475f1afc327f259b3e2dd803f9e1ad759b0e226104a3c24fcd5c913f","f8577116f9d833dff15264a90945d18dc05e2163ac3e10d8b63a8e74dcc97ffb","ab441ffff6211b4b0e768709b642fca08fdb0deff1d5cec4d1d93dca6b10295b","1df6c94ef22a81251d01b03cc9afd9afcdd284a99bdc2ff24f107b00eb362a4a","4f56536fb633501933ff765296631750eac614df2de3e01ab676cc2599129e5c","199a5e1ba2b407d1a7818e087fa775fc22eef387311c0cc614fc3d37da9e6607","60772ef601602dd655ff4f27780c1fcb757707287f4f33ca95204c673ceaef06","0efdb8746e992de4423cd8e26edb981c492d9ed2bc761e730d652ca71d40dbc4","c169f926475f1afc327f259b3e2dd803f9e1ad759b0e226104a3c24fcd5c913f","f8577116f9d833dff15264a90945d18dc05e2163ac3e10d8b63a8e74dcc97ffb","ab441ffff6211b4b0e768709b642fca08fdb0deff1d5cec4d1d93dca6b10295b","1df6c94ef22a81251d01b03cc9afd9afcdd284a99bdc2ff24f107b00eb362a4a","4f56536fb633501933ff765296631750eac614df2de3e01ab676cc2599129e5c","199a5e1ba2b407d1a7818e087fa775fc22eef387311c0cc614fc3d37da9e6607","60772ef601602dd655ff4f27780c1fcb757707287f4f33ca95204c673ceaef06","0efdb8746e992de4423cd8e26edb981c492d9ed2bc761e730d652ca71d40dbc4","c169f926475f1afc327f259b3e2dd803f9e1ad759b0e226104a3c24fcd5c913f","f8577116f9d833dff15264a90945d18dc05e2163ac3e10d8b63a8e74dcc97ffb","ab441ffff6211b4b0e768709b642fca08fdb0deff1d5cec4d1d93dca6b10295b","1df6c94ef22a81251d01b03cc9afd9afcdd284a99bdc2ff24f107b00eb362a4a","4f56536fb633501933ff765296631750eac614df2de3e01ab676cc2599129e5c","199a5e1ba2b407d1a7818e087fa775fc22eef387311c0cc614fc3d37da9e6607"},{0U,1U,2U,3U,4U,5U,6U,7U,0U,1U,2U,3U,4U,5U,6U,7U,0U,1U,2U,3U,4U,5U,6U,7U},{0U,1U,2U,3U,4U,5U,6U,7U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U,255U},8U},
    {"blocks_33",0U,"4dd837f91d2d98966622ad3dc4762b29b2c5ab5547be430f3082d557d05cf67f",{"d22b0106e2515f99d895f4f064343502b8e75dad06bde9f7a943f2c9a10dfdb9","23943983137f094a2b7c4f6b29fba369622136e3d2e3cb93a302a02202ca714b","21b0bb7a127ab6e2dc37c2654c9fe6d6ad20db2948771890039e6982a3d8cbb0","a062f24b175a758382cf01ae6a246467428076a9a4e2fac7f931a5dd541ddd5f","59df0027cfb63db9062c02d5addbd4047d61b30293a0d678ffde9fec47068aca","64e59705d86750be0a3900229e7378c10da100db0548964e12a785def9a19650","f624e1e0a94c5e3cca7d1af70c7f62498372e4d6cef1ec0b5c1e02fbd7ff3b16","89dcfb3518141af7315d6178a751ddf689a3db4f18f39bf76d809830f6f77ef1","5dd4cbb718a389962d2b1bc4cd12fc303c447e3e04c1657280b62eeb00fb2d70","5fce69d0d0b13720c3fe8610da6ad093cd394534b7f67d9b0b01236c63cdcb50","a1b75378ba953a0753949b0cd1110638ab46dde9976aa198bb496cf5023171c2","d703655d86eed2d20cdae2828ba3cbc0aca77e746617b566fb4bf3f476e8d099","27697f15ba41db07d1de3ffb26d99a4fbb56a4d59c45d37e333deb1f9c331a5e","7c836321e2d748a98790316a61882120861037cf0363f1873f4a97592644e15d","8fca01e7ec77820cfbe1fd0deceed61d0d717ad019b30968e56398f5ff70e2e9","c64a1559992c71be1f7cf646290bf406ead5f77b1d7b9af9331dd2800dc19270","3d22690d68ef41cbff151f51b72e799e483df7586d3725e0f616817e1008d460","e080627b1fe8960934137350ec8e7e8d6ec0d2693142f076a197d9810f219914","0d8ecdd96d1c8316a034a5c9d36cb140c54bb95a0efc83243a96a5ba24074902","44bb5af0d82eb45dc1df7459301cec8689cbc28b020a5946e4ecb4f8a652a529","37c08ca114816ec3afa99214d5f91d256b5ffa5d8f9b397d441ba93dc2ae58a8","d5f854bba618ad307eea1ea2e930980a922837d5209e883bcd27250f6e55fd30","f546da0914c90a2ceb7f59a924d5813b5cb01c55d32a1f9e28d9e6f44416d37f","c3d0ede138ef3c2f7554d169768ba9d3f1f5b80222996e9f336130987808fb9c"},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},24U},
    {"lcg",1804730845U,"9eafc9fe3e3c33702fd4c085e44797780d601d7b0fb44868b5573bea734de803",{"c246c779a7b503a91f81bf37a6efa50b36cd0311e5dffcac6d4aa35083754db8","7872b0a72fd5f6765996b8c7c715a08fae2ee30c467f416de9a78639388c057d","d07a24aa520b619acf9db435b06e6d58821d6a08090259284a4cd3502f716cc3","90277f6af4abad19298948913eecd9681e75cfaa4cd1a57cc5cd96a85e7dfa0f","dba15d2ed9902c673be3c1a429112ac87b3a1e572e7b37f6163afb581e65a9b1","b3703e99ce6fa11a71960c938794077f05113234b08f6f23538b6173d949c21e","770db3be48f2593f9288ce7925be5ecb00487b1aea39699bfc35c30d40ea17be","27694cd244297d2a66bc324c666156d0376723eb9c8abd4bbe1b08516dc72c9a","563448531ee8dad8fd633bad8b8aa6a69067648a8f6c322d9aff0f36f79ccfab","f622a9a8fa939572cf35e4fb68b855c62b25bc41804a54a6cddfaffd14cfb5b3","e13562fa9f41df64c3994ff70434c0e08977f7e2176d7e1d9f0c4b4aeb277d48","36a43e21cf98e8e80fe2d9db9d31259e1d2ce5a9f73742cc588ded4722a1ecdf","b7b701eeeb5e3e42ffbba07ad23076889cfde0fecf9a41005b2e498e21d60e2e","f991d5b4dd276c8fcd1eda3e6d1aa40acbbc4b5458bd138f43b01ac51050dd24","de8c8ea76807937207ba9672a97c33a4df27a620f93375dfbc1040b5746ab348","72fd2f8333b791035f24092bfd1072d2479abb135604df4b245407de455ef0d8","6b42a5fc940dbf823fe9ab7ab69f379ec6008231b9b3f4685eebe0b0ca67d40d","d550ab5139a2dde8ed7c09c0fd139f9cf25f570b9c50a0ba9eeda7ceb578287b","0d24304f03cb370b520aeb0fd3d1b38bd988e8c76bb44bfff5e850d82cce33d8","c3874a9dfa81175ffbbab226e111a05de62a2a6c3485b74ea2184fd624aa4b13","f0311550fa718668b2211e7a700395ad34dcd43584ba14d13f58d6fb2785b8f6","b740e26826c3cb5e687a140386ed6013acdc29c7fc4417bbbd2ce79c32a412ef","6f8023830d76bd73d26cb88733ff8aacf48add3734514b946fbf3a784810a634","e63885b9f9ca7eee28bbec08c8ab59fe51285521adfaf8ee428bd3ce5b3ee62f"},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},24U},
    {"lcg",2350358229U,"bc65f5df2db2a3c9b0ea71c960c4c628774ab8ba293155d27183737ff7863c9a",{"79b8838248876c5d9d67d201ae11746259109131e714b5ef2d7d96be364ce679","eb8006d9b0bc33f07691c71a60629bb3b5f3b7f14270096c8840c1ffa3b0de19","e68749a0954b9d44e7b53dadaa18bf5936d93a850a76a049b621a66543711a06","9b18af3d023df422f8132518a06e4afa784431c4e78c77741231070885a61dcd","d1de10a8ff3ab9ed6eaba1bbf267f004c37914d9eb594a3065937482056a0345","8649d896960e3dac88b70558ba52205e87839471a609f8bf7b1ec2d272656240","8877841295c8850c329fd91f17fb517ac5f580a50b5abaeb0c479ad6e6378ca4","47ebd23615f1b0ab7fd9daa1527c6662cbdc12546370720471901e29b72c23a1","0f5788dba4a8d24ec1d904190b1f4a32e2238ed0ae182d8ed3d7485da0401d1b","6d84f47e9ea4a513e8efab669c550d1fa513a47d3d88d723d53e2449526df22d","be905fc4ba3afa2445d73f4f416a4eaa8f62cf8663b10cde0d1c387f227f3d1e","ef490cdc9018031979c2910ad963333eefa3a7b43d98a9cd96ff5a24cf308e70","3f3823f4f293c2b87ffd02bd677b2738f9cb0834c375d5deda97df48b297c228","dea6056c6f2b349c30f408f1938691b23010dedef8cabc33ce403d029b7e7cd3","63a507dff904a643d6ba4742cddbaf38fffced11befd64f6a8650f2bd6cbc82d","424a2330c1db87e4cca6075c7c243c3e0c9a42b3ea813ac5b7f1782ba5bff9c4","e078b279f55147be0fbfb345ed1a53fc70090854563f2adcd5585eef593932b2","5118c52c99fe7164a1b31a1fcb5886dc9d5a088909401cf2d2a0deadc04c8933","1d535963a86a12078fe38960720b1279591847ab21554389e57cc51a5287ea87","f55e3f3a05994d5133b075bb023339e60908ea52e4bad2f4b9991a98e47a01d9","de505524bf1e5aec524138f75569d531313a517af569d98ab8350b0b28e172de","ea36e236e5a97472a83fdb380b9111c8be17d14fd63e8cf5f25cf5ac1b1aee72","6ffeb05207f8b46a58acad6a19ea5fceec9efeba50e8b541de9f983bf2e67efc","49d2563a41289f64ae607c9596db62ebe9eb485267231598ea880a1b9ce197ce"},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},{0U,1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U,17U,18U,19U,20U,21U,22U,23U},24U},
};
[[nodiscard]] Page make(std::string_view kind,std::uint32_t seed) {
    Page out{};std::uint32_t x=seed;
    for(std::size_t i=0U;i<out.size();++i){
        std::uint32_t v=0U;
        const auto j=static_cast<std::uint32_t>(i);
        if(kind=="zero")v=0U;else if(kind=="constant_93")v=93U;
        else if(kind=="alternating_19_226")v=j%2U?226U:19U;
        else if(kind=="row4_period7")v=(j/4U%7U)*13U+(j%4U)*69U;
        else if(kind=="row8_mixed")v=(j%8U)*31U+(j/8U%19U)*3U+(j%13U==0U?17U:0U);
        else if(kind=="sparse_prime")v=j%97U==0U?(j/97U)*17U+31U:0U;
        else if(kind=="u16_ramp")v=(((j/2U)*29U+4091U)&65535U)>>(8U*(j%2U));
        else if(kind=="u32_counter")v=((j/4U)*2654435761U+0x731a1b29U)>>(8U*(j%4U));
        else if(kind=="last_one")v=j==4095U?1U:0U;
        else if(kind=="first_last")v=j==0U?137U:j==4095U?99U:0U;
        else if(kind=="blocks_33")v=(j/33U)%2U?187U:6U;
        else if(kind=="lcg"){x=x*1664525U+1013904223U;v=x>>24U;}
        else need(false,"kind");
        out[i]=static_cast<e::Octet>(v&255U);
    }
    return out;
}

[[nodiscard]] bool sha(Page const& v,std::string_view expected) noexcept {
    const auto d=digest::sha256(std::as_bytes(std::span<const e::Octet>{v}));
    if(!d||expected.size()!=64U)return false;
    constexpr char digits[]="0123456789abcdef";
    for(std::size_t i=0U;i<d->size();++i){
        const auto x=std::to_integer<unsigned>((*d)[i]);
        if(expected[2U*i]!=digits[x>>4U]||expected[2U*i+1U]!=digits[x&15U])return false;
    }
    return true;
}

[[nodiscard]] bool same(View a,View b) noexcept {
    return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin());
}
struct Totals {
    std::size_t pages{},plans{},planner_primary{},planner_recomputed{},planner_representatives{},
        exhaustive_transforms{},dedup_transforms{},word_baselines{},tier_baselines{},compact_baselines{},
        w_full{},w_reps{},c_full{},c_reps{},w_cuts{},owner_cold{},packet_cold{},quota{},
        winner_joins{},duplicate_inner_joins{},representative_packet_joins{};
    std::size_t old_fit{},new_fit{},old_c_update{},new_c_update{};
};
struct Workspace {
    Page transformed{},inverse{},representative_page{};
    wp::Page words{};wp::Work word_work{};wp::Frame full{},narrow{};
    std::array<Octet,wp::frame_bytes> word_bytes{};
    ap::EncodeScratch encode{};ap::HistoryExtra history{};ap::CompactParseScratch parse{};
    lp::DecodeScratch decoder{};
    std::array<Octet,e::n+2U> codec_guard{},plain_guard{};
    Packet w_offer{},c_offer{},quota{};
};
struct Records {
    std::array<Packet,24U> w{},c{};
    std::array<bool,24U> admitted{};
};
struct Branch {
    Packet w0{},c0{},w{},c{};
    std::size_t wo{24U},co{24U},w_updates{},c_updates{};
};
[[nodiscard]] bool zero_tail(const Packet& p) noexcept {
    return p.used<=p.bytes.size()&&std::all_of(p.bytes.begin()+static_cast<std::ptrdiff_t>(p.used),
        p.bytes.end(),[](Octet b) noexcept{return b==0U;});
}
void cold_packet(const Packet& p,View expected,Workspace& ws,Totals& totals) {
    ws.plain_guard.fill(byte_guard);auto out=Output{ws.plain_guard}.subspan(1U,e::n);
    need(lp::restore(p.view(),ws.decoder,out)==lp::Status::okay&&same(out,expected)&&
        ws.plain_guard.front()==byte_guard&&ws.plain_guard.back()==byte_guard&&zero_tail(p),"packet cold exact guards");
    ++totals.packet_cold;
}
[[nodiscard]] bool charge_equal(Charge a,Charge b) noexcept {
    return a.object_bytes==b.object_bytes&&a.payload_bytes==b.payload_bytes&&a.envelope_bytes==b.envelope_bytes&&
        a.stripe_pad==b.stripe_pad&&a.spare==b.spare&&a.actual_capacity==b.actual_capacity;
}
[[nodiscard]] Charge owner_charge(const Owner& o,View bytes) {
    const auto c=o.charge();
    need(bytes.size()>=32U&&bytes.size()<=lp::inner_max&&c.object_bytes==sizeof(Owner)&&
        c.envelope_bytes==lp::inner_header&&c.payload_bytes>0U&&c.payload_bytes<=e::n&&c.stripe_pad<16U&&
        bytes.size()==c.envelope_bytes+c.payload_bytes+c.stripe_pad,"owner wire charge");
    need(c.actual_capacity>=bytes.size()&&c.spare==c.actual_capacity-bytes.size()&&
        c.actual_capacity<owner_exclusive-sizeof(Owner)&&c.retained()==c.object_bytes+c.actual_capacity,
        "owner exclusive actual capacity");
    return c;
}
void cold_owner(const Owner& o,View expected,Workspace& ws,Totals& totals) {
    ws.codec_guard.fill(byte_guard);ws.plain_guard.fill(byte_guard);
    auto codec=Output{ws.codec_guard}.subspan(1U,e::n);auto plain=Output{ws.plain_guard}.subspan(1U,e::n);
    need(o.copy_page_into(codec,plain)==ap::Result::restored&&same(plain,expected)&&
        ws.codec_guard.front()==byte_guard&&ws.codec_guard.back()==byte_guard&&
        ws.plain_guard.front()==byte_guard&&ws.plain_guard.back()==byte_guard,"owner full cold guards");
    ++totals.owner_cold;
}
void word_input(View raw,wp::Page& out) {
    need(raw.size()==e::n,"word extent");
    std::fill(std::begin(out.word),std::end(out.word),wp::U{0});
    for(wp::U i=0U;i<wp::page;++i)wp::or_byte(out.word,i,raw[i]);
    for(wp::U i=0U;i<wp::page;++i)need(wp::get_byte(out.word,i)==raw[i],"word byte projection");
}
[[nodiscard]] View full_word(View raw,Workspace& ws) {
    word_input(raw,ws.words);std::fill(std::begin(ws.full.word),std::end(ws.full.word),frame_guard);
    const auto result=wp::evaluate(ws.words,3U,static_cast<wp::U>(word_exclusive),ws.word_work,ws.full);
    need(result.status==wp::Status::stored&&result.wire>=32U&&result.wire<=wp::frame_bytes,"word full stored");
    ws.word_bytes.fill(0U);
    for(wp::U i=0U;i<result.wire;++i)ws.word_bytes[i]=static_cast<Octet>(wp::get_byte(ws.full.word,i));
    for(wp::U i=result.wire;i<wp::frame_bytes;++i)need(wp::get_byte(ws.full.word,i)==0U,"word full canonical tail");
    return View{ws.word_bytes}.first(result.wire);
}
void check_wrapper(lp::Spec spec,View inner,const Packet& p) {
    need(p.used==lp::wrapper_header+inner.size()&&p.used<=lp::packet_max,"wrapper extent");
    Packet expected{};expected.used=lp::wrapper_header+inner.size();
    expected.bytes[0]=0x4cU;expected.bytes[1]=0x47U;expected.bytes[2]=0x50U;expected.bytes[3]=0x31U;
    expected.bytes[4]=1U;expected.bytes[5]=static_cast<Octet>(spec.width);expected.bytes[6]=static_cast<Octet>(spec.lag);
    expected.bytes[7]=static_cast<Octet>(spec.operation);
    expected.bytes[8]=static_cast<Octet>(inner.size()&255U);expected.bytes[9]=static_cast<Octet>(inner.size()>>8U);
    expected.bytes[10]=0U;expected.bytes[11]=16U;
    std::copy(inner.begin(),inner.end(),expected.bytes.begin()+static_cast<std::ptrdiff_t>(lp::wrapper_header));
    need(expected==p,"full wrapper exact independent header, payload, tail");
}
[[nodiscard]] bool word_cut(View full,const Packet& offered,const Packet& incumbent,Workspace& ws,Totals& totals) {
    const auto room=lp::word_room(incumbent.used,packet_exclusive);
    need(room<=(std::numeric_limits<wp::U>::max)()&&offered.used==lp::wrapper_header+full.size(),"translated word room");
    const bool fit=lp::strictly_below(offered.used,incumbent.used,packet_exclusive);
    std::fill(std::begin(ws.narrow.word),std::end(ws.narrow.word),frame_guard);
    const auto result=wp::evaluate(ws.words,3U,static_cast<wp::U>(room),ws.word_work,ws.narrow);
    ++totals.w_cuts;
    if(!fit){
        need(result.status==wp::Status::quota&&std::all_of(std::begin(ws.narrow.word),std::end(ws.narrow.word),
            [](wp::U v){return v==frame_guard;}),"word strict refusal unchanged");
        return false;
    }
    need(result.status==wp::Status::stored&&result.wire==full.size()&&result.wire<room,"word strict actual fit");
    for(wp::U i=0U;i<result.wire;++i)need(wp::get_byte(ws.narrow.word,i)==full[i],"word strict inner parity");
    for(wp::U i=result.wire;i<wp::frame_bytes;++i)need(wp::get_byte(ws.narrow.word,i)==0U,"word strict canonical tail");
    return true;
}
void quota_winner(const Packet& winner,View raw,Workspace& ws,Totals& totals) {
    ws.quota.bytes.fill(byte_guard);ws.quota.used=777U;const auto before=ws.quota;
    need(lp::admit_capture(winner.view(),ws.decoder,ws.quota,winner.used)==lp::Status::quota&&ws.quota==before,
        "complete equal quota unchanged");
    ++totals.quota;
    need(lp::admit_capture(winner.view(),ws.decoder,ws.quota,winner.used+1U)==lp::Status::okay&&ws.quota==winner,
        "complete one-inside quota");
    ++totals.quota;cold_packet(ws.quota,raw,ws,totals);
}
[[nodiscard]] Branch branch(const Case& c,const Page& raw,const e::Plan& plan,bool quotient,
                            Records& records,Workspace& ws,Totals& totals) {
    Branch out{};
    const auto wi=full_word(raw,ws);
    need(lp::baseline(wi,ws.decoder,out.w0,packet_exclusive)==lp::Status::okay&&same(out.w0.view(),wi),
        "actual W0 baseline");
    ++totals.word_baselines;cold_packet(out.w0,raw,ws,totals);
    {
        Owner tier;
        need(tier.put_tier_below(raw,ap::Quality::deep,ws.encode,owner_exclusive)==ap::Retain::stored,"tier owner baseline");
        const auto record=ap::PrivateLaneLagFixtureAccess::current(tier);const auto charge=owner_charge(tier,record);
        need(same(record,wi),"W0 tier exact inner");
        cold_owner(tier,raw,ws,totals);
        need(charge_equal(charge,tier.charge())&&same(ap::PrivateLaneLagFixtureAccess::current(tier),out.w0.view()),
            "tier baseline unchanged");
        ++totals.tier_baselines;
    }
    Owner compact;
    need(compact.put_compact_surrogate_deep_below(raw,ws.encode,ws.history,ws.parse,owner_exclusive)==ap::Retain::stored,
        "actual C0 baseline");
    const auto base=ap::PrivateLaneLagFixtureAccess::current(compact);const auto bc=owner_charge(compact,base);
    need(base.size()<=out.w0.used&&lp::baseline(base,ws.decoder,out.c0,packet_exclusive)==lp::Status::okay&&
        same(out.c0.view(),base),"C0 incumbent exact stronger");
    ++totals.compact_baselines;cold_owner(compact,raw,ws,totals);cold_packet(out.c0,raw,ws,totals);
    out.w=out.w0;out.c=out.c0;
    const auto count=quotient?plan.unique_count:lp::choice_count;
    for(std::size_t q=0U;q<count;++q){
        const auto i=quotient?static_cast<std::size_t>(plan.unique[q]):q;
        need(i<lp::choice_count,"provider ordinal");
        const auto rep=static_cast<std::size_t>(plan.representative[i]);const auto spec=lp::choices[i];
        need(rep<=i&&(!quotient||rep==i),"canonical representative");
        need(lp::forward(raw,spec,ws.transformed)==lp::Status::okay&&sha(ws.transformed,c.transformed[i])&&
            lp::inverse(ws.transformed,spec,ws.inverse)==lp::Status::okay&&ws.inverse==raw,"provider transform inverse exact");
        if(quotient)++totals.dedup_transforms;else ++totals.exhaustive_transforms;
        if(!quotient&&rep!=i){
            need(records.admitted[rep]&&lp::forward(raw,lp::choices[rep],ws.representative_page)==lp::Status::okay&&
                ws.representative_page==ws.transformed,"actual duplicate full transformed bytes");
        }
        const auto inner=full_word(ws.transformed,ws);
        need(lp::wrap(spec,inner,ws.decoder,ws.w_offer,packet_exclusive)==lp::Status::okay,"word wrapper");
        check_wrapper(spec,inner,ws.w_offer);cold_packet(ws.w_offer,raw,ws,totals);
        const bool fit=word_cut(inner,ws.w_offer,out.w,ws,totals);
        if(quotient){
            ++totals.w_reps;need(records.admitted[i]&&ws.w_offer==records.w[i],"representative actual W full exact");
            ++totals.representative_packet_joins;
        }else{
            ++totals.w_full;
            if(rep==i)records.w[i]=ws.w_offer;
            else{
                need(!fit&&records.w[rep].used==ws.w_offer.used&&
                    same(records.w[rep].view().subspan(lp::wrapper_header),inner),"duplicate W actual inner/strict tie");
                ++totals.duplicate_inner_joins;
            }
        }
        if(fit){out.w=ws.w_offer;out.wo=i;++out.w_updates;}
        {
            Owner candidate;
            need(candidate.put_compact_surrogate_deep_below(ws.transformed,ws.encode,ws.history,ws.parse,owner_exclusive)
                ==ap::Retain::stored,"actual compact candidate stored");
            const auto ci=ap::PrivateLaneLagFixtureAccess::current(candidate);const auto charge=owner_charge(candidate,ci);
            cold_owner(candidate,ws.transformed,ws,totals);
            need(lp::wrap(spec,ci,ws.decoder,ws.c_offer,packet_exclusive)==lp::Status::okay,"compact wrapper");
            check_wrapper(spec,ci,ws.c_offer);cold_packet(ws.c_offer,raw,ws,totals);
            need(charge_equal(charge,candidate.charge())&&
                same(ap::PrivateLaneLagFixtureAccess::current(candidate),ws.c_offer.view().subspan(lp::wrapper_header)),
                "compact candidate unchanged");
            const bool cfit=lp::strictly_below(ws.c_offer.used,out.c.used,packet_exclusive);
            if(quotient){
                ++totals.c_reps;need(records.admitted[i]&&ws.c_offer==records.c[i],"representative actual C full exact");
                ++totals.representative_packet_joins;
            }else{
                ++totals.c_full;
                if(rep==i){records.c[i]=ws.c_offer;records.admitted[i]=true;}
                else{
                    need(!cfit&&records.c[rep].used==ws.c_offer.used&&
                        same(records.c[rep].view().subspan(lp::wrapper_header),ci),"duplicate C actual inner/strict tie");
                    ++totals.duplicate_inner_joins;
                }
            }
            if(cfit){out.c=ws.c_offer;out.co=i;++out.c_updates;}
        }
        need(charge_equal(bc,compact.charge())&&same(ap::PrivateLaneLagFixtureAccess::current(compact),out.c0.view()),
            "held compact baseline unchanged");
        need(sha(raw,c.raw),"immutable source");
    }
    need(out.w.used<=out.w0.used&&out.c.used<=out.c0.used&&((out.wo==24U)==(out.w==out.w0))&&
        ((out.co==24U)==(out.c==out.c0)),"strict branch winners");
    quota_winner(out.w,raw,ws,totals);quota_winner(out.c,raw,ws,totals);
    if(quotient){totals.new_fit+=out.w_updates;totals.new_c_update+=out.c_updates;}
    else{totals.old_fit+=out.w_updates;totals.old_c_update+=out.c_updates;}
    return out;
}
void print_digest(const Packet& p){
    const auto d=digest::sha256(std::as_bytes(p.view()));need(d.has_value(),"packet digest");
    constexpr char digits[]="0123456789abcdef";std::array<char,65U> text{};
    for(std::size_t i=0U;i<d->size();++i){const auto v=std::to_integer<unsigned>((*d)[i]);text[2U*i]=digits[v>>4U];text[2U*i+1U]=digits[v&15U];}
    std::printf("%s",text.data());
}
}
int main(){
    static Workspace ws{};static Records records{};Totals totals{};
    for(const auto& c:cases){
        const auto raw=make(c.kind,c.seed);need(sha(raw,c.raw),"fixed source SHA");
        e::Plan plan{};need(e::plan(raw,plan)==e::Status::okay&&plan.representative==c.representative&&
            plan.unique==c.unique&&plan.unique_count==c.unique_count,"exact fixed plan");
        ++totals.pages;++totals.plans;totals.planner_primary+=plan.work.fingerprints;
        totals.planner_recomputed+=plan.work.recomputed;totals.planner_representatives+=plan.unique_count;
        records.admitted.fill(false); // Never read stale unadmitted records; no second packet array.
        const auto old=branch(c,raw,plan,false,records,ws,totals);
        const auto next=branch(c,raw,plan,true,records,ws,totals);
        need(old.w0==next.w0&&old.c0==next.c0&&old.w==next.w&&old.c==next.c&&old.wo==next.wo&&old.co==next.co&&
            old.w_updates==next.w_updates&&old.c_updates==next.c_updates,"exact actual baseline/winner bytes ordinal updates");
        totals.winner_joins+=2U;
        std::printf("PAGE %zu reps=%zu W0=%zu C0=%zu W=%zu C=%zu wo=%zu co=%zu wfit=%zu cfit=%zu Wsha=",
            totals.pages,plan.unique_count,old.w0.used,old.c0.used,old.w.used,old.c.used,old.wo,old.co,old.w_updates,old.c_updates);
        print_digest(old.w);std::printf(" Csha=");print_digest(old.c);std::printf("\n");
    }
    need(totals.pages==13U&&totals.plans==13U&&totals.planner_primary==312U&&totals.planner_recomputed==86U&&
        totals.planner_representatives==226U&&totals.exhaustive_transforms==312U&&totals.dedup_transforms==226U&&
        totals.word_baselines==26U&&totals.tier_baselines==26U&&totals.compact_baselines==26U&&
        totals.w_full==312U&&totals.w_reps==226U&&totals.c_full==312U&&totals.c_reps==226U&&totals.w_cuts==538U&&
        totals.owner_cold==590U&&totals.packet_cold==1180U&&totals.quota==104U&&totals.winner_joins==26U&&
        totals.duplicate_inner_joins==172U&&totals.representative_packet_joins==452U&&
        totals.old_fit==totals.new_fit&&totals.old_c_update==totals.new_c_update,"frozen actual provider census");
    std::printf("FLITZ_RAM_LANE_LAG_PROVIDER_JOIN_R1 pages=13 planner=312/86 reps=226 W=312/226 C=312/226 inferred=86/86 cuts=538 owner_cold=590 packet_cold=1180 quota=104 winners=26 duplicate=172 representatives=452 wfit=%zu cfit=%zu workspace=%zu records=%zu packet=%zu owner=%zu named_nested=%zu exact_bytes=YES timing=NO natural=NO GPU=NO physical=NO\n",
        totals.old_fit,totals.old_c_update,sizeof(Workspace),sizeof(Records),sizeof(Packet),sizeof(Owner),
        ap::AdaptivePagePool::named_compact_candidate_request_bytes());
}
