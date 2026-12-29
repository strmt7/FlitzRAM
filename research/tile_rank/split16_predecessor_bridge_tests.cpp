// Original split16 stable rank bridge tests. Fixed invented source rows only.
// Compare exact frozen intermediate frame identities and cold predecessor
// semantics against the earlier independent CPU stable-byte-radix path.
#include "split16_predecessor_bridge.hpp"
#include "../common_cpu_block/owned_stable_radix_predecessor.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <map>
#include <numeric>
#include <span>
#include <string_view>
#include <vector>

namespace {
namespace b=flitz::research::split16_rank_bridge;
namespace old=flitz::research::stable_radix_predecessor;
using b::Bytes;
using b::Fault;
using b::Half;
using b::Role;
using b::U32;
using b::U64;
using b::Words;
using std::string_view;
std::size_t checks=0U,refusals=0U;
void check(bool good) {
    ++checks;
    if(!good){std::cerr<<"rank bridge check "<<checks<<" failed\n";std::exit(1);}
}
template<class F> void refuse(F&& f,Fault why) {
    bool got=false;
    try{f();}catch(const b::Hold& e){got=e.why()==why;}
    check(got);++refusals;
}
enum class Mode {period,constant,mixed,lcg};
struct Expect {U64 bytes{};string_view sha{};};
struct Case {
    string_view id;
    std::size_t n;
    Mode mode;
    U32 seed,width;
    std::size_t k,tiles,table;
    string_view raw_sha;
    U64 host_pass,host_final,ledger_named,named;
    bool plus1;
    U64 full_dup,low_collision,high_collision;
    Expect previous;
    std::array<Expect,8U> passes;
};
constexpr std::array<U32,32U> mixed{
    16U,32U,170U,187U,48U,64U,170U,187U,16U,32U,204U,221U,16U,32U,170U,187U,0U,0U,255U,255U,255U,255U,0U,0U,16U,32U,170U,187U,49U,64U,204U,221U
};
constexpr std::array<Case,38U> cases{{
    {"tiny1",1U,Mode::period,1U,128U,0U,0U,0U,
     "e7cf46a078fed4fafd0b5e3aff144802b853f8ae459a4f0c14add3314b7cc3a6",0U,8197U,0U,8197U,true,
     0U,0U,0U,
     {8U,"b15348c8f462384c01e83b6d499c6faf3f96808f5aa07c6bab4b65b36b4445d4"},
     {{{}}}},
    {"tiny1",1U,Mode::period,1U,256U,0U,0U,0U,
     "e7cf46a078fed4fafd0b5e3aff144802b853f8ae459a4f0c14add3314b7cc3a6",0U,8197U,0U,8197U,true,
     0U,0U,0U,
     {8U,"b15348c8f462384c01e83b6d499c6faf3f96808f5aa07c6bab4b65b36b4445d4"},
     {{{}}}},
    {"tiny2",2U,Mode::period,2U,128U,0U,0U,0U,
     "cdc63a6325d5fa92515578c0b418e6eeec1c6d085937a24fc43c2126ea517457",0U,8202U,0U,8202U,true,
     0U,0U,0U,
     {12U,"6a238c5e8ce269d5fa536e5c074d9af5c49b20a99a412482cb27a9c047df36b3"},
     {{{}}}},
    {"tiny2",2U,Mode::period,2U,256U,0U,0U,0U,
     "cdc63a6325d5fa92515578c0b418e6eeec1c6d085937a24fc43c2126ea517457",0U,8202U,0U,8202U,true,
     0U,0U,0U,
     {12U,"6a238c5e8ce269d5fa536e5c074d9af5c49b20a99a412482cb27a9c047df36b3"},
     {{{}}}},
    {"tiny3",3U,Mode::period,3U,128U,0U,0U,0U,
     "b39fad1a1075f64570b3226d339ea818f9c66ecd2f1c59fd8b9c5a32b54c513f",0U,8207U,0U,8207U,true,
     0U,0U,0U,
     {16U,"2be549617c4e155554542afcf0923e78fc6fcbfb7b449b01833c00c5eb3997e1"},
     {{{}}}},
    {"tiny3",3U,Mode::period,3U,256U,0U,0U,0U,
     "b39fad1a1075f64570b3226d339ea818f9c66ecd2f1c59fd8b9c5a32b54c513f",0U,8207U,0U,8207U,true,
     0U,0U,0U,
     {16U,"2be549617c4e155554542afcf0923e78fc6fcbfb7b449b01833c00c5eb3997e1"},
     {{{}}}},
    {"single4",4U,Mode::lcg,19U,128U,1U,1U,16U,
     "4e7d0f38533832aa021ec6736ee44993a5b4ba42e976262f2ebcfec748e64332",8212U,8216U,816U,9028U,true,
     0U,0U,0U,
     {20U,"4b7e6f023f560d01538078db3b1ad02d6218b6096c6f75444a3a5f68f303503f"},
     {{
       {448U,"5182af1ac253ab206d901dca2e1ea0e29b2abb522ffd2206c0236aaa6b3ba86f"},
       {448U,"6e5595623a9f2dbab42cf4bc209ecab8c84f786e5c777b69cbccfb85a6397daf"},
       {448U,"217c25e80898925d7d35633a8e8cc3bf22d398a286667bcabf7b5dd3eff4ba57"},
       {448U,"b81d3ef4192c4ea4aa37050774a38a4bab8d8e2dca628560810d3480d07b5f50"},
       {448U,"a8238b6161bc3d5540725da33fd3a88b4d6ab4ec6906da0cc387032afec40c9c"},
       {448U,"6a84a2001a93707ebf3883613fc784aee62542648a87f289c7aae56fef6c8540"},
       {448U,"9727f2f41946b0cebec539b0cb3941410f3f786bb6d865adc8a3f29e736ceea3"},
       {448U,"74f39b9023c863e3ada9b467469c5b31ab729b51ff6a73c3cde3bcb80570f02d"}
     }}},
    {"single4",4U,Mode::lcg,19U,256U,1U,1U,16U,
     "4e7d0f38533832aa021ec6736ee44993a5b4ba42e976262f2ebcfec748e64332",8212U,8216U,816U,9028U,true,
     0U,0U,0U,
     {20U,"4b7e6f023f560d01538078db3b1ad02d6218b6096c6f75444a3a5f68f303503f"},
     {{
       {448U,"ae9b2dee0f1ec7b71b1c3750740d05a7a36e7556974fb312a07b63737f8a7619"},
       {448U,"7a3e5c1cf714515dc6045f825ee298dcd6c8e19cc69915fc9515cec955d6e31f"},
       {448U,"5649da37b7a5278db0447fa2558da705db44912504d55ad7988243e65cb8f9c4"},
       {448U,"fd400e7111783f634a711bdf6a8d88fe6287c72a8fbb18295a87d54e1ff89198"},
       {448U,"fc90808ddcf842bdf435c00e76b8fb4a35821dcbeec06bd07aec5f6f8af06cfe"},
       {448U,"cd22c77b4e56e6adfa5a20f5f2ea050ea6edd60f8b36781b161f973e50ec1c1b"},
       {448U,"239db2d61c85a5351d493ca1cc1ecfa971bcc6bbe7b487ee47bb612f74e23c39"},
       {448U,"9171659f2aa116beafd1273482b3c918efc2d77ce66904ecbfc8529a674ce65b"}
     }}},
    {"two5",5U,Mode::lcg,23U,128U,2U,1U,16U,
     "031bc5c734d2d1f774a89c14bb6e2c829c0bcfad1d99f868258427bbadd12d11",8229U,8225U,872U,9101U,true,
     0U,0U,0U,
     {24U,"00c1f60e056d57c546dfd8013985cd1d212da97f468c843ae5b888ee329b659d"},
     {{
       {472U,"b53786f706eb09baa8f36ebb222fbd75f281942200b0075e9d44e5bd1b07cb58"},
       {472U,"cc5f3ad3bf69ba65ab54f9300dddc15a57d7abbbb942519870150c14865a04dd"},
       {472U,"31b9cb5f963367958fc0f5f46773b0485b195d52f6aa53d0839effef889ec752"},
       {472U,"d514afafe9348410ab9f6ec8198d89fef05aa942752b9e6dcf70b9103e55b17a"},
       {472U,"fe86b10f51582b4ec6bf8890da8eefa36c8ff38241d4f187b6bf508df0c55eb2"},
       {472U,"187cc50af14c8fc130de98b4973901da03d20777303c0b3c78ca6bc3e42f4cd5"},
       {472U,"62f9acfff8fbd37f3e7011448df6d1ca36afb0f8633f6374900723aebc9c9771"},
       {472U,"b6bd24d061a484b485516372409db21f504c7fcec01fbf5478efc729f8411108"}
     }}},
    {"two5",5U,Mode::lcg,23U,256U,2U,1U,16U,
     "031bc5c734d2d1f774a89c14bb6e2c829c0bcfad1d99f868258427bbadd12d11",8229U,8225U,872U,9101U,true,
     0U,0U,0U,
     {24U,"00c1f60e056d57c546dfd8013985cd1d212da97f468c843ae5b888ee329b659d"},
     {{
       {472U,"77ea168e0aa1ad94d6621540b978a388031542f16b95a48b415fcb1eb2b9c283"},
       {472U,"72814183fa181714aab947d0d0d55aec42f2133fe068395c06747fbacdfd6807"},
       {472U,"a4c04a92a31e4bda9af442d970be6674e00b7e048895c52dcb16daa50ec9d4cd"},
       {472U,"dd0f5d8b6dac041c02a7736021ad3d63355de7e326eb1a9b5504e7af42e138a9"},
       {472U,"d552d4092ce189d0c85f7afa31c728c86b954ae6283723e2fa1172493d23b749"},
       {472U,"d006c9316ffd9739321d03973dbfe94251a04478fd130dbe99b45165d4b4ccf8"},
       {472U,"7407eb20ecae617bb1761894362a7aacc82cf8d2fe2a87826174fb68810700e1"},
       {472U,"3b27ee3f2f3d34b09c57728776e67edee52d8ea7e9eb1dd7d4155d71f6b037f6"}
     }}},
    {"mixed-half-collisions",48U,Mode::mixed,0U,128U,45U,1U,16U,
     "bea41b7075ecea8d8c29174c2807241eb4580e950e0a270dbfb867ae18bad82e",8960U,8612U,3396U,12356U,true,
     17U,12U,11U,
     {196U,"d331d0bcea4d96ced90eaf026c46869f74bfdceebf3c81ad4f98b91371eb3fec"},
     {{
       {1504U,"ea5beef9070315531e1cb48953e63c433b4243b7435235ac9659e8d0b57f1212"},
       {1504U,"8b78c14825e600de40a9882e13a557532932c0a096f92c1ca54fbff52ff13a67"},
       {1504U,"e72041148dd089da82ef64d8951b5fe7e16b306f5614b9343ed382951f86a6f6"},
       {1504U,"35d490dbcf1c81dc09e4d357fa6ac2692fb7f802b9ca3705c852f082909fdd21"},
       {1504U,"ef6297be1d0ccc4eb01c1fc55d0c61138eed388dcfae48a9c7e30fd5bd978153"},
       {1504U,"beb812f02e7d59103bc70f9c36aede7cc898d7b25b65a05c951381b4d6b1300f"},
       {1504U,"3c6aa0a9f40a4e7f5eea6f1170eae4b391a0e9817557e621d891e3bd422b26dd"},
       {1504U,"0ce88314859f2b35bb90e1fd08569baf7d6d622ceafb5c2531d52b87ac376b9f"}
     }}},
    {"mixed-half-collisions",48U,Mode::mixed,0U,256U,45U,1U,16U,
     "bea41b7075ecea8d8c29174c2807241eb4580e950e0a270dbfb867ae18bad82e",8960U,8612U,3396U,12356U,true,
     17U,12U,11U,
     {196U,"d331d0bcea4d96ced90eaf026c46869f74bfdceebf3c81ad4f98b91371eb3fec"},
     {{
       {1504U,"12e739ef1ef4cc7333e29aa752fd620ff564df0e118d37d389c53e4931ef366f"},
       {1504U,"bda1449473c3f44bf33261efb7cd62645f4be6a599b0ab775cc0473bfc4e72ca"},
       {1504U,"236df3af3b852a2f04f01ee14b37cf4ca82ead59fbc50cc0d95b446e0ede3902"},
       {1504U,"2c589584774dc60abb9439fd5bf7a1a26080a8c888fc518788a33bbe54a66ac2"},
       {1504U,"c714affbb7ac0de06e94d1b9eb1b6578442b8f9f442d4b0f24ca8a1388d4b52c"},
       {1504U,"9760f49fe3289cb3be0149817f1fd8b0778a104a5bf021a77d4947a8660f2906"},
       {1504U,"63088da447fa526bbb0518d0f045ddcd593a8cfd01c4e6c6c918aa1d4f9fc895"},
       {1504U,"6d7a7063932fc1b571de08858422ef805be0fd811c9e9406005646aba15e4ac4"}
     }}},
    {"tile127",130U,Mode::period,5U,128U,127U,1U,16U,
     "f755b2a409155b6c0eb0cfbc1ea32e730d7505f7b05c433f1b9e46c9154bb935",10354U,9350U,8316U,18670U,true,
     122U,0U,0U,
     {524U,"3c23997cb6684103b259c08b1efde7be4db1fa91c97b46edf3a9faf29887a119"},
     {{
       {3472U,"b2c974989eb598edaf6cea3611d2c5331f8d7eec456942f4c403093b25d77a01"},
       {3472U,"d90324aaf326fb6a611c5c7215e67059182cbebc389d0156dfab42b7ed2ae143"},
       {3472U,"6f54ffad3a39a6adc35142b2b44dbda9a5e6d6464aea0249177a788fd300b424"},
       {3472U,"de1655ac42071794182206f3802ebe6ceec1b1e909a1af1e526aa2cddabf0c1f"},
       {3472U,"10ad54727dac4858a4fcdd49950cc8c4e3db14e11debbd9619f2ad54f28431c6"},
       {3472U,"64017c963dfd5084870af42b1e8477002e7c60a6f135141b58488ff8f363b61c"},
       {3472U,"19ff05543e3e0362ddee5b7d51aff0bc3c7c5e7b533841cc66b334499e3f5e39"},
       {3472U,"34bdd58bfaf84d001572b9e72f3bd7f576bb292c79a06ab48e847171584c12ce"}
     }}},
    {"tile127",130U,Mode::period,5U,256U,127U,1U,16U,
     "f755b2a409155b6c0eb0cfbc1ea32e730d7505f7b05c433f1b9e46c9154bb935",10354U,9350U,8316U,18670U,true,
     122U,0U,0U,
     {524U,"3c23997cb6684103b259c08b1efde7be4db1fa91c97b46edf3a9faf29887a119"},
     {{
       {3472U,"326f43f7cc1887b8e735d337687ee2718e5086124f44bc46f10e2fd4016263a7"},
       {3472U,"cfd37336b1dca2dc7c6a85bafbcb746ca82ed9d27f7a3fe28b99f1a0e435a207"},
       {3472U,"92fbc284bda9245964221d51bb7de2fcc51a6eaa2e4bf806e5e8cbb3e266dc9c"},
       {3472U,"00aec57b3e539fd82369fe4466acf2e3f42d8f599de96d453b0e02c3d06f5989"},
       {3472U,"284ba0d65efcf6cd18035ff75ef25dc6837a430608f0efc0e586194672cbab3a"},
       {3472U,"23df92684f8363b40fffcb6d9cba819cc3791e41b72e35f450d3bbbf5140a544"},
       {3472U,"62256e56bd94c11eaead6ab80d184890f9caec6723770515cbdd5ecbd8f49b62"},
       {3472U,"a0bad6566e7c56de2d53bf3bf82bb2f02cbea785166b8b95f627b60399239b01"}
     }}},
    {"tile128",131U,Mode::lcg,31U,128U,128U,1U,16U,
     "a2743c1de6735aa1a55a7d0d2813b0377e9abc9c1bfa62948b04387050a3a83f",10371U,9359U,8376U,18747U,true,
     0U,0U,0U,
     {528U,"ffcc5d52363fac26006dcf173994b04109bd65a45cee3945a262d4b7391cd30a"},
     {{
       {3496U,"6399d958e5d7b0df2c1d2a8cdce192dac985b21e3252f70cd339a6eb60ccbd04"},
       {3496U,"e3e1c5800166fc310b707fc2a9d2f4071c6665c129b6a77f38ba4e73244ffa10"},
       {3496U,"d0e1e24127d74ef9a0a48db5c8bfc832c311717b202ff661abb459449543b246"},
       {3496U,"b9d356a147fec8a6f20ad9c70efa84c839f3a7127f54605f398df67114955a25"},
       {3496U,"4446ca6c90b580292c5855a3597c7d643cc060a6aeb8c30320a131b59d0bb57e"},
       {3496U,"782c6122385a54740b864dd6a860f1df3afb54b4affe9c3dd31297a4fd5eb0d6"},
       {3496U,"63354e7a693bc05b49653acca290b6cc04d41a8ba6a15dd3824bb8fbb0c56eae"},
       {3496U,"3eaebceab2064ba7ded2f4ca2547f0f9a8f248e0cd9251691518b57d00d2f877"}
     }}},
    {"tile128",131U,Mode::lcg,31U,256U,128U,1U,16U,
     "a2743c1de6735aa1a55a7d0d2813b0377e9abc9c1bfa62948b04387050a3a83f",10371U,9359U,8376U,18747U,true,
     0U,0U,0U,
     {528U,"ffcc5d52363fac26006dcf173994b04109bd65a45cee3945a262d4b7391cd30a"},
     {{
       {3496U,"f6006b97f25c569d078977f32b889f8b36a99ac474a8e536cf08683021dcc33d"},
       {3496U,"0594f40eb23227400fcde9f307fd048a025a25504ec57b388df3b472e0ae3c07"},
       {3496U,"2f2ce6719fda343a869144e3f5fbca08314590f368c7d2888005219c9d20a922"},
       {3496U,"faeb26199e508f151ec8add1aaed09ce334ef550e1042f4fc63af2f280119565"},
       {3496U,"ec459d67c70e380e8cad6e76537b760b0a8a7e21b03cd0887dff24f89c90b9aa"},
       {3496U,"6111e53f014ce19f7612588d9654800628d886e94d3a397076071a39f5b503ff"},
       {3496U,"749e22348e217c2e107c6ea92942be449f9bd1713cd1974349fe2452a9e31070"},
       {3496U,"012e78dee214ed13001c6374c74b7456daa7b789e309f528ae4a5bb15caa7c59"}
     }}},
    {"tile129",132U,Mode::mixed,0U,128U,129U,2U,32U,
     "199f143c33587398908b361c26233b4e2734f8434e3d91bb776ede965794b9cc",10388U,9368U,8708U,19096U,true,
     101U,40U,36U,
     {532U,"ead1047c2a34f1c7bcd7a0bfcd44033e06d569c86625eb898111800d7f4d02dd"},
     {{
       {3656U,"84cd1d32342ab8d31d43cfb8c31d09fcef0d4bc8add32368c8e5aff563cbaec6"},
       {3656U,"2a3d4c0f00f10f553798fbfdd7708c7dd2b6ab5b7a181424688c4b91125eb0e4"},
       {3656U,"fcf7b95f55d8fc694c96c8aa31425e27c6cfb939aa87808a910f316b7c3b6104"},
       {3656U,"3ebdbbfe9b3517d5012433f8e9d559402b27593c6d0f2df4123953d691b76a9e"},
       {3656U,"a724eebef68e086120dd8c686e1652a90af6f84eac95cf7070fae39453f2c746"},
       {3656U,"64a986f9a9a69f1eb9cdfb64626edf13ba1ee2c3c1d4fff39635f982a5df1cf2"},
       {3656U,"445d0e8fad00100717fa5b2d73e053ac02caa515b7785a5164b0a9e7ba8509d6"},
       {3656U,"73373e944182e76234472428ed5b1e84f271b80afb1050357d0407d6e4834e95"}
     }}},
    {"tile129",132U,Mode::mixed,0U,256U,129U,1U,16U,
     "199f143c33587398908b361c26233b4e2734f8434e3d91bb776ede965794b9cc",10388U,9368U,8436U,18824U,true,
     101U,40U,36U,
     {532U,"ead1047c2a34f1c7bcd7a0bfcd44033e06d569c86625eb898111800d7f4d02dd"},
     {{
       {3520U,"2c19ca2abfd18f56f2d73f0bfe4fef9204b467fb7bcea3ab83f4b5bea06c2abb"},
       {3520U,"b1c99dc3e216f50c849997dfe817b4adb37d7dee04d29482e03d46fdec85af1e"},
       {3520U,"5fd5ae8b29e4f059b53a8579c7a8a87b10a1a222dbedf7b74c21890993e791dc"},
       {3520U,"e4fefa8fc7100bd36778fca12348b1dd0d58ba444dd726529ebce78cc38d3612"},
       {3520U,"d72c5385665a008c0742de3830c671940a2f450e246b842cd909a7d8dd4cd4a5"},
       {3520U,"f3eeb841c2d671aa3e0ba76302127f2976bc7e8988c24e0899ce81d55943c763"},
       {3520U,"58df6e6cff4d7356212998762e71fa9a276d1254715845c91f0b7f7f7ecb9886"},
       {3520U,"40394d9bb6d60d97dd46cafaf9c3c344a979e08ad6cd062ee2e0c338d8d9a5a3"}
     }}},
    {"tile255",258U,Mode::period,13U,128U,255U,2U,32U,
     "809f9fe6e775cf8ac4a98c6098c934e7052a5e8fa0381cfdbf3524318a672f2a",12530U,10502U,16268U,28798U,true,
     242U,0U,0U,
     {1036U,"8709d2c05f59d713c733caea1fefb7d4b01091d28f88c6f1ca561a011a125450"},
     {{
       {6680U,"1372109a72587ddd15eec2089cd399570c8536bb089246736818fe1f0db16752"},
       {6680U,"8cc8bc000f771fd40eeaae2f1fe1f01722319608cc69116899bbdf5bef776aec"},
       {6680U,"314098e09ec0224dc91bb9284f46c8bc035e94be0bbdbdd33d396e12b99beec8"},
       {6680U,"b2c8f0c32499db9c7a064afe981d6fe3ed6a9bc9121cc0d76e8ed621963d5242"},
       {6680U,"504a97e9dd042db5f4f3b46840a893cb3a16e88bf0185de58d954fefaf77457e"},
       {6680U,"736e9b5b79ad496e959b58c4cd60255bb6f70a38aa90f12da8a64655ef639ca0"},
       {6680U,"88b7e592cd4d82d4172ceec9c2511e8cd5d78234d927ddbc9864942314ac7bdb"},
       {6680U,"f05a65d2d5a24f7016f5e9a890dc33d15e5307be9ecd1b6eb41fc737f302e59e"}
     }}},
    {"tile255",258U,Mode::period,13U,256U,255U,1U,16U,
     "809f9fe6e775cf8ac4a98c6098c934e7052a5e8fa0381cfdbf3524318a672f2a",12530U,10502U,15996U,28526U,true,
     242U,0U,0U,
     {1036U,"8709d2c05f59d713c733caea1fefb7d4b01091d28f88c6f1ca561a011a125450"},
     {{
       {6544U,"6574ca58d5e3f330fdb7f7aa1a286879aa2b96b3d2bc086f7712f8027635bc0e"},
       {6544U,"ddfa6a8c600fdf03daa5032a74aad0c2f883233ffa1853b1636da0fc3edc0e3e"},
       {6544U,"3ce2445e1cf6ec8bf12c2f858fcf90fce8c7f7d654e1a0b1dedc5282fc17b44a"},
       {6544U,"f67a001235bda7796798fcb12ecae82acfd2ce416d7a34b5ad13db7e5d450e3f"},
       {6544U,"51198b236ac829f6d36abd0118524a1faab118af2fd5ab8f7a58792847db9cc9"},
       {6544U,"3d798b53ded3fa93f09f5c9094a45d09fe18a15e6ffc4fb1cfba5c44cf04d5c6"},
       {6544U,"7eff3427b045804a72b811b4f06df413951b7b7297bb8a62e0ef8c747594375c"},
       {6544U,"9b42d9f2d2d0f0efbd82d0235431bc7f3fa7ef521eb011168e1976393dd769e6"}
     }}},
    {"tile256",259U,Mode::lcg,71U,128U,256U,2U,32U,
     "be78f063cc9fc7cd202dfaeb5fdf222ea1c261b309518ca252e646b86fb15937",12547U,10511U,16328U,28875U,true,
     0U,1U,1U,
     {1040U,"a29a385da201f22641756c9a3137c1f7dfd966fd1197a85cc5790bcb5f01619a"},
     {{
       {6704U,"838c38d504958fad02c9f9e931480764ad4b48bd5303e65e7f274915f5fc614e"},
       {6704U,"e4f5fbfc4d419a33336b8da2145ae33772c1d748a0450be40de589f2a53cee4f"},
       {6704U,"030e9a0bb20a40a1318a3fb2149ce71fadab6e4bf6556fb7456d4e8e77387381"},
       {6704U,"aa146d5182826fc21e6bc0f3c9015a11aab05a79d8de956bbfeab5af4145f3d2"},
       {6704U,"224b6c5903720744174d91839980ba8b23ed617db495eb98389cde1b647774bb"},
       {6704U,"a793c11b0706c6845b7d8f3ec7539b51379953155dceb66109505c5de2250fbc"},
       {6704U,"d8ce5857c192c00b2e7ffcbc8005d88c54f6eda646c10b8797ffdfb4eb6122a4"},
       {6704U,"fa072703af2a741f7ebe340ef174bade6ff9e8143bcd530f0d6871d4eafb53ed"}
     }}},
    {"tile256",259U,Mode::lcg,71U,256U,256U,1U,16U,
     "be78f063cc9fc7cd202dfaeb5fdf222ea1c261b309518ca252e646b86fb15937",12547U,10511U,16056U,28603U,true,
     0U,1U,1U,
     {1040U,"a29a385da201f22641756c9a3137c1f7dfd966fd1197a85cc5790bcb5f01619a"},
     {{
       {6568U,"dbfdf8dfc43eff61cabae152df00f30c6892af506f7280b87af540460daeb0b8"},
       {6568U,"d2d434ab5d896f4f12a1541b0e7b38bc17c9a9f417ecbdd4b8d5193321c2ddcd"},
       {6568U,"062c045cd25216d35733fca40f0255f0ea4f12b9183623e458e3881e4e6dc037"},
       {6568U,"b9353950a19f92ab9bf6ba1125aef1058ea7f1eb02fc818a9f7c758de146cfa6"},
       {6568U,"555c2288f6623bc124e83c64e0dafd9df198d19f078bda0fddca47a6872daa11"},
       {6568U,"bc6b4af2939aed0a45552864b0341a163663c98f4e41a97beac8e9e3ccf287f5"},
       {6568U,"ddda166f6fceebfc99ec795ee829f9fa978dc627274a556c2be69df82450fc06"},
       {6568U,"fd96b29d222379fdaf35fcad0fe0a4c38d01bb9cb9ee3981b0b063fdceed66bf"}
     }}},
    {"tile257",260U,Mode::mixed,0U,128U,257U,3U,48U,
     "125ae39cb1961a01cadaa7c6f291261b449ce1ac7438f638b1a416ced8c725ad",12564U,10520U,16660U,29224U,true,
     229U,80U,72U,
     {1044U,"0501be229e6a8f85777325c162cb339223f2df9d7c6ba8b1ab0581570727b8ce"},
     {{
       {6864U,"6cf6b31c5cdbf12a365fd21314d915f0f5fe587eec28a666eace6a2aedb00a36"},
       {6864U,"e5b54ff8047e7c1a4306dc4ede56a49f8307234099ed812109e4e61c6907044b"},
       {6864U,"49e0414be1d78df1986cfc0f25a278addc1d2df9e97d73da9209611744b0cfc8"},
       {6864U,"133ab43b0fcad86b70c6ecaa4836c0fd6d05bc64c944c23a9feb92a11b861117"},
       {6864U,"227a22ba658c6ec22ed5adbbc77e47559c7401a5657f11d6c1487d943d472f40"},
       {6864U,"c6e368d967be575e49e918461e8616bc50f602970c945b31118efac09904c2f1"},
       {6864U,"02dade76947b032edc97ef87f54c4e43bb0654c7fb57bc59b5a3c70281dad62a"},
       {6864U,"1b23f58b064ff0df22a014f5bcc6acc60db6fa47f84e06ed1ccb4ade1c8dc31a"}
     }}},
    {"tile257",260U,Mode::mixed,0U,256U,257U,2U,32U,
     "125ae39cb1961a01cadaa7c6f291261b449ce1ac7438f638b1a416ced8c725ad",12564U,10520U,16388U,28952U,true,
     229U,80U,72U,
     {1044U,"0501be229e6a8f85777325c162cb339223f2df9d7c6ba8b1ab0581570727b8ce"},
     {{
       {6728U,"521c0e74dc8cb7b05949a725f15827b8d1a7aa3588ba68b5423b763e2f375207"},
       {6728U,"e5f7842235a08e6f8a1914b54ae55f91edefb3a488fc2f51b39d964e69c9b97b"},
       {6728U,"610627753240962b146bf04b402b420f82a99c05a349e57cbfb2b5d4a5ff6f87"},
       {6728U,"5a0bfc287c8e19f0798b1246b14dbffc36f4c726a8a3b32bd4deab8489481940"},
       {6728U,"e4cb0a8a498ecb85496eef529172f5fcad198a0291d5abd1ec5cd8b5e117f317"},
       {6728U,"dd93db8d95639760aa1ee98aac92394654c250251a36c9f1afcfa06ad2faa4ea"},
       {6728U,"8ac2fb66369b77fdda8fb653a7f9a93ea5d2ff612716b62751cc6cbe29abad34"},
       {6728U,"a2483e556e1b989aa77ef5d40c43e85e37c94c6863817cc6b99978d5e0daaf3b"}
     }}},
    {"tile511",514U,Mode::period,17U,128U,511U,4U,64U,
     "c4423ea03961318400e70e496408e42c903f731a123832099d5f20c1b708ca4a",16882U,12806U,32172U,49054U,true,
     494U,0U,0U,
     {2060U,"af25fabb682a3c3f728a8a94f13e3a467b0ad826e7f97b7130ef009eb54e63a0"},
     {{
       {13096U,"274e9e27e32edd39b03de8d6055e9f850ddeece4cee89961ed9edc8e10a9d034"},
       {13096U,"2cbe022aee7fa5999859ca14a400ab2c76a5b61695d7cac8882fc42cd0118f6c"},
       {13096U,"d023778f9cdc392046288e0fbc605a466c10456efca264a0f7a152a0d599653a"},
       {13096U,"986e3e970444088d65617b4f925e7c1fac14772aff4c37e79be1baa3583ba3c2"},
       {13096U,"3f38fc4ea3690430dccfbb83ea1aef4b41524eea131529f6049d8d0ecef0f517"},
       {13096U,"aeae24c51808cc4966157bf6054b9643211522102a0a8c023c4290b57435e449"},
       {13096U,"0cda270c8734baeb64ebbe4989f3977017277837d61e9f7be244f19f859acbae"},
       {13096U,"7e5c3fc1323c53c786863f04b8f7b25320f5400523d4e9cc70311e5cfc61100c"}
     }}},
    {"tile511",514U,Mode::period,17U,256U,511U,2U,32U,
     "c4423ea03961318400e70e496408e42c903f731a123832099d5f20c1b708ca4a",16882U,12806U,31628U,48510U,true,
     494U,0U,0U,
     {2060U,"af25fabb682a3c3f728a8a94f13e3a467b0ad826e7f97b7130ef009eb54e63a0"},
     {{
       {12824U,"0170a8efacc3d96f229b9d46729995796b2fa261c411a4df65c4f9c2712579a3"},
       {12824U,"ac75b863525bbdd62d359d12c60578db77067b742838156c7dba8c77b90e87a3"},
       {12824U,"c813ba2c807a3058c9e4e3864ab68126993ddd5bcf168ae2925f5c55ca5d970a"},
       {12824U,"2e4dd45b0a23ed4fc2f712cb4729766994b7bc476084dc75c03fef009f87532b"},
       {12824U,"b7551709cb1fa762ad46d63acfed02ff325641329c1dedfde91c3d737529c78b"},
       {12824U,"f6922fba0df39ba07930a5d5da375da0bf2e10d4e9dfcd1ddb4258957ba9f638"},
       {12824U,"47ef5b8b9cd96385b053a1916a98cece53e20a233400e463032725e00e54680c"},
       {12824U,"2f64872bc4b29feca1eab1048ecb5d047e6ac211fa5a731bf0949e00d6bc81e8"}
     }}},
    {"tile512",515U,Mode::lcg,991U,128U,512U,4U,64U,
     "c5278f059c29b65b805a08e02ced3476fa4101df8501eca7090cfc76c7b0d9f6",16899U,12815U,32232U,49131U,true,
     0U,2U,2U,
     {2064U,"551d6286b0f563c82c295e6da1659b0d608b267a361b966f0a83480596532dc5"},
     {{
       {13120U,"7d6953a70a6c21fecb33278e9541f6cab7d11e811dd94db1cb2d5ce1bb36a7e1"},
       {13120U,"ba3191caa93d2c45db5cc48c99973b1b5471478a28cebd2a5f06db84797157fd"},
       {13120U,"cfb8e315eab7f03a612180d9688e0a0bae98e935ae457599c0cd0aad75882f59"},
       {13120U,"c6f47fd4fd6fe1e79b00b6a4379f5b178fa4c8dfd4d9d5230227846448380cde"},
       {13120U,"082a14c1121168deb327ee82bba615837616606a2131ab9dbe886201251a3c5c"},
       {13120U,"36fa28bbff832f49951b55d9b33976716875fa1893de49ed67d874f962e08996"},
       {13120U,"3f4e76b44ca77acd42401bbab0dd3c0b43416d2ac9db476132f940ea6a25a735"},
       {13120U,"110648da8e6270ffb13058361b9fa14d0e5da07bd6bbc76504b52c3d583b130d"}
     }}},
    {"tile512",515U,Mode::lcg,991U,256U,512U,2U,32U,
     "c5278f059c29b65b805a08e02ced3476fa4101df8501eca7090cfc76c7b0d9f6",16899U,12815U,31688U,48587U,true,
     0U,2U,2U,
     {2064U,"551d6286b0f563c82c295e6da1659b0d608b267a361b966f0a83480596532dc5"},
     {{
       {12848U,"e7b42342aca5f7de9659cc3663a6cf1640e1e8bdd1217b7c1efda125ab6c5401"},
       {12848U,"78a53423f30f7f51f558b8821696f5bcc838f68869370ba775b83411c459c776"},
       {12848U,"7171a5a16fe4a94c1816c2e6bd5cca8d9dc5b6e5ead4507358b928b8055940ff"},
       {12848U,"74e078c7671c81c3243c50c792aae2af1b30fc29fb49a7a3e4ac2aab3a205491"},
       {12848U,"dd32842066b4dda78ee3784758d09ebca702184979ca53a4d8a37f6725711887"},
       {12848U,"4f2271fe356ef211e384e361fa3233cf6ad6e93a770609021411578d331cad47"},
       {12848U,"20af7175b2a02b0d99900136a36d9e07a90bd10f664708ada3001a2aaf659a84"},
       {12848U,"8622efda6f64d079e6a8b88080f746fdc7669ff06eb6b26f02d33495ef8651a8"}
     }}},
    {"tile513",516U,Mode::mixed,0U,128U,513U,5U,80U,
     "2ac5222601a346267df8f4760b007deda1ea9b8c29430a348eab391483a0a9ac",16916U,12824U,32564U,49480U,true,
     485U,160U,144U,
     {2068U,"b76e64665736ae87ecb594c3919f301d18ad9a74586d59cbac2f2e3b79ca8a52"},
     {{
       {13280U,"183d1ada72d444467ab06c2c49590e35b5df596b978cb3c431668c3c9a89fcd3"},
       {13280U,"4593bf2c3b36564d1ebb1bb035f152bdf4ae6c06982d19ff8fd571c9dd5f8451"},
       {13280U,"c5c0adba1abf29a7747d48adb476e12f29c74e663f6df515b5220f1040cb36a6"},
       {13280U,"aa4ed3aa3a65d33e675c24f1f6e611d2e4e5871120003219e63f84ef274a712f"},
       {13280U,"92d33bae009d78f23f6f9e68b6b75bd6f7ab866d1f63f08fd149a0694d9531bd"},
       {13280U,"7c29849d26591f5fce9b3bc613464f1f79106b73ce1c681cdb5454bef1ea58bb"},
       {13280U,"e7d2e7ee87b879d8ecdb424b227adb3d145a3b9366080b61a5d23392e9c3e467"},
       {13280U,"5a569635cf11cdb129e59f032ed74fcb6f9e9e1da806026107cf0b2285cf5372"}
     }}},
    {"tile513",516U,Mode::mixed,0U,256U,513U,3U,48U,
     "2ac5222601a346267df8f4760b007deda1ea9b8c29430a348eab391483a0a9ac",16916U,12824U,32020U,48936U,true,
     485U,160U,144U,
     {2068U,"b76e64665736ae87ecb594c3919f301d18ad9a74586d59cbac2f2e3b79ca8a52"},
     {{
       {13008U,"d6c49a318332504d71752ce1d7012aa5180e41b4b41cd2d52ae142f7e54565ca"},
       {13008U,"b5bbb707889a791e6725630539ccb533e560155f966b01199d5ccc492a6077e1"},
       {13008U,"ba1bc2c78a73da50ea58920833ee3c07dfc11692970272f53e04e6b6407a33f7"},
       {13008U,"6a929184e5f5318904d38eb9d9e8957c6b2a9886c0358a10670dacf199226968"},
       {13008U,"c5a9b2e04d505ee2144c5b5685e67f2f8a4536fadc3b3dc627aaaf4e736dee34"},
       {13008U,"f912fa41f692ff879a496e3750c14cb9e1b029e11ecdbca53642080b4e9513bd"},
       {13008U,"dc6998caa68addaa6fc0c55d386517c6cbac9f9c0ea2aba96dfed2bfffeaf301"},
       {13008U,"76415f9faf3152ad6221931cfb6a3321f29c76689b1b8a0c5f283f90b230d597"}
     }}},
    {"page4096-period",4096U,Mode::period,7U,128U,4093U,32U,512U,
     "5320a2755d90fe21d6b133a754375f9ace25df3a829a3b2f9028b253d75e5759",77776U,45044U,254708U,332484U,true,
     4086U,0U,0U,
     {16388U,"8cd3d400fa10114cd5f8884ed41829cb5274cebe251f199d80186aaae1ad7d2f"},
     {{
       {102872U,"28c9073da5d73557bfd03f73fecb68adc4b58fcd62ddae16569a9ff2dd9cf0c7"},
       {102872U,"85c2f89d352ddd4db41315c15f2735ff0c475352b85f50d037c08fe35448b9cf"},
       {102872U,"b7ed733fde86771e92401f63b9cfec3baadc52c12791449acb8157e70c4d1366"},
       {102872U,"b6c1826d9e703b04b608f996a28847735d14ce8fcd652df33d5f928dc1cf97cf"},
       {102872U,"85405f52b8338c5ecaa7ce7057295cff9b9de7a79ea6cf892d1eaeb5a5c99a10"},
       {102872U,"176d8333f83954688ccfd212570dd3e7382507953d0c3966019c1d6aedff6da8"},
       {102872U,"44aabccd568f7aa7e0b3e3c42e2a93ca4d65256cfe6a58f81840dcc23793a5a3"},
       {102872U,"dabc9ad4831427a6b16035a820283e7ff39e9be528c7d29ca0534408dc0fc660"}
     }}},
    {"page4096-period",4096U,Mode::period,7U,256U,4093U,16U,256U,
     "5320a2755d90fe21d6b133a754375f9ace25df3a829a3b2f9028b253d75e5759",77776U,45044U,250356U,328132U,true,
     4086U,0U,0U,
     {16388U,"8cd3d400fa10114cd5f8884ed41829cb5274cebe251f199d80186aaae1ad7d2f"},
     {{
       {100696U,"27f9016ec8e726408fa05c88a5358cf8b0d64d6c152990536414dcf8787c1211"},
       {100696U,"27a2f842fcdf1f068c61f361569ac30b8242f888b0608e45460adceba520bb58"},
       {100696U,"cc0f4bc22b010e753b93b8c9320902c5b00bcf9873cf4ced7cc9120928287fe6"},
       {100696U,"3362c7af502c82b0fa7004fea898acaf9809f18009b653896b9cedfe0f3c0c97"},
       {100696U,"7bcdbf289b65f95f3c27b863e8972f2aa9810900b2b603bf75ff7da09018072e"},
       {100696U,"c9ae6597ba53d8def84f00e61e099e6b35c5d429942ceeaa378ef270e5ec9f2f"},
       {100696U,"9a8f9573d176a87c1a6b14b8cd4f0d627b201e9b626f830c57ec48e47f9cba71"},
       {100696U,"d3c26284736bfcee69028eb77e828844570362d2dd1a666d43b79fcca5eb709d"}
     }}},
    {"page4096-lcg",4096U,Mode::lcg,1234567U,128U,4093U,32U,512U,
     "9fe4872c05c5efa9cb3e63d2b4e536620b71aeb432bc3c86d450fb0cf5efb283",77776U,45044U,254708U,332484U,true,
     0U,108U,108U,
     {16388U,"834f183d4704349902d5de560b5ff4d2ff166f8ea2cb8068393b3c0e46e45454"},
     {{
       {102872U,"9669e20b2e82a0c6887146329aa351fd00242a240e2e00ed57a618f3852a1b4a"},
       {102872U,"8c6fc2d3a732fffac402e1f3a2202c97aaae4bf2a2bf39e70e64e64f8ed92468"},
       {102872U,"8519387166007d18e7eadb8c23237467cd0c0fac01acdc6ce449a51a9b3596bc"},
       {102872U,"4bb1d532661680bf7062150995134a53000b6326c25cd603ce4e55f306a6b2e0"},
       {102872U,"2b07999f62061750bcd90b004d7a35f4c5670a65d66b2df1d898151f48969d08"},
       {102872U,"3e231227146b678255a707d83a314935c4342d96cc45d77a1c3f9fecaecc4480"},
       {102872U,"7a2ce3762b420271b7770c2814851900639ffb782bcc25d092d5cdffc3683507"},
       {102872U,"dfc3dd433558803a501b031e707b5f28bdd00522f6cc5785ccfe4b7b15ae3652"}
     }}},
    {"page4096-lcg",4096U,Mode::lcg,1234567U,256U,4093U,16U,256U,
     "9fe4872c05c5efa9cb3e63d2b4e536620b71aeb432bc3c86d450fb0cf5efb283",77776U,45044U,250356U,328132U,true,
     0U,108U,108U,
     {16388U,"834f183d4704349902d5de560b5ff4d2ff166f8ea2cb8068393b3c0e46e45454"},
     {{
       {100696U,"f17348f05ce3262810ed3868ddd00843131c58b66ec35d4c51d62a3cc6bec179"},
       {100696U,"a0eec201790b0bae71a799c53ea5e38e152d18f750cd1b336e4668bd03d68b37"},
       {100696U,"44fcea73fd7983b59c97c680da9b50528d9ec486c341bbbe42114a5fc2d3bc11"},
       {100696U,"bb5508f3beddd677f48e0e9e05018eab5305b74ad0c7f907743416fbc7fe92b6"},
       {100696U,"e9657b7dfba629b1398730a8355613e09942668542804fa4b003d30a5fb5a8f8"},
       {100696U,"dea669879d48400da44c7caafafbef1144463d0a54967aaa9f35f9c69ed326a2"},
       {100696U,"22aa8ab1137bdaf17be849ea820dca6a82d0dac46e56fc38134f49d9987159af"},
       {100696U,"425ce2db9ac46e3d4a0edae717b98d388410a96426a4fa232a370f1a09b27254"}
     }}},
    {"max65536-constant",65536U,Mode::constant,165U,128U,65533U,512U,8192U,
     "77007cd74a06dc54e5114d01a41d2721679d5668a0c20022fe102c87ad4d65b8",1122256U,598004U,4071668U,5193924U,false,
     65532U,0U,0U,
     {262148U,"7cee93020767b717e8a23602b1ae0b21ff2caff5926218bc02c9287a0235cc95"},
     {{
       {1642712U,"617daa26fec4021d0afe562381ece7fda0cebfb0dad8b001d8a8383884921927"},
       {1642712U,"a8c8650521dba36e66ec427f5e018da848c2e4e496001cd26250e1df605641f5"},
       {1642712U,"82d5e3c81e9045ce3e50f7b767b0b78bcdcdfb4e325ce2c3bcbac8377c6a3002"},
       {1642712U,"b2788c358d203ecdb26278c8c1160478897df3dde5a4f66b852d668ddcc3af50"},
       {1642712U,"617daa26fec4021d0afe562381ece7fda0cebfb0dad8b001d8a8383884921927"},
       {1642712U,"a8c8650521dba36e66ec427f5e018da848c2e4e496001cd26250e1df605641f5"},
       {1642712U,"82d5e3c81e9045ce3e50f7b767b0b78bcdcdfb4e325ce2c3bcbac8377c6a3002"},
       {1642712U,"b2788c358d203ecdb26278c8c1160478897df3dde5a4f66b852d668ddcc3af50"}
     }}},
    {"max65536-constant",65536U,Mode::constant,165U,256U,65533U,256U,4096U,
     "77007cd74a06dc54e5114d01a41d2721679d5668a0c20022fe102c87ad4d65b8",1122256U,598004U,4002036U,5124292U,true,
     65532U,0U,0U,
     {262148U,"7cee93020767b717e8a23602b1ae0b21ff2caff5926218bc02c9287a0235cc95"},
     {{
       {1607896U,"11dba1de92008774a97ed7c4afb4bae0cbdf9fcb25508318e4985ecedeb142e5"},
       {1607896U,"12782dbe0dd60d5015dbc66dca60db8e5a460f09cdc4ecdec8ff5ea18136bac4"},
       {1607896U,"93079f4d7f6b04806509adb89c3c8f8525eb0afdd8d08cace73da276d22d3b13"},
       {1607896U,"4046428f38e26e62df6063d06d64b2624a81fdad4c1d7a4c18819224d05c68da"},
       {1607896U,"11dba1de92008774a97ed7c4afb4bae0cbdf9fcb25508318e4985ecedeb142e5"},
       {1607896U,"12782dbe0dd60d5015dbc66dca60db8e5a460f09cdc4ecdec8ff5ea18136bac4"},
       {1607896U,"93079f4d7f6b04806509adb89c3c8f8525eb0afdd8d08cace73da276d22d3b13"},
       {1607896U,"4046428f38e26e62df6063d06d64b2624a81fdad4c1d7a4c18819224d05c68da"}
     }}},
    {"max65536-lcg",65536U,Mode::lcg,305419896U,128U,65533U,512U,8192U,
     "c2a5573babda6b9a38134974257fb6ade0983fecb577bce513d2263b04d12874",1122256U,598004U,4071668U,5193924U,false,
     1U,23999U,23999U,
     {262148U,"cd865af7009aec577d89b768b40adc24da6e663a2757cabf47a109125734f13c"},
     {{
       {1642712U,"bd60ac8405b9b922ff34e316fe7046274975fda14a715d21b6f77013b3762ec9"},
       {1642712U,"e438add7ff6a6e8d1483396d98d5e5bbd349d908935b471ae05aa2c5eeef4f9e"},
       {1642712U,"55c82ee8ebe0641bdce54a15efa11bbbec37d4f59e45d9cb65ebce34be683899"},
       {1642712U,"2db23f606ae57f9fb155e38713272253bfa8518ef9f16144f2be7b7a23ba55be"},
       {1642712U,"40231f0a96d73d9e6ef61d4e12214fee5abb96c531d36ae0fd6af6cd998b19b6"},
       {1642712U,"7050ae51312237782803dd8789414ed1000f20f8f8239ef12dfb0432466eff1a"},
       {1642712U,"7fe6715c9fe783416c2d663f0d4f43673874d9ec90707f65f66455dd9b82d187"},
       {1642712U,"b6204f29e2473a99e7ad19bb2f9009b88bee785fbfb461377f1495648fbe8aa6"}
     }}},
    {"max65536-lcg",65536U,Mode::lcg,305419896U,256U,65533U,256U,4096U,
     "c2a5573babda6b9a38134974257fb6ade0983fecb577bce513d2263b04d12874",1122256U,598004U,4002036U,5124292U,true,
     1U,23999U,23999U,
     {262148U,"cd865af7009aec577d89b768b40adc24da6e663a2757cabf47a109125734f13c"},
     {{
       {1607896U,"8d89872520f4fff3fb634286149a39ebbbe767de88987c6ea2c8b6d8f17d36c9"},
       {1607896U,"27e848fd3a658d6ac4b41956b5c40237dea4bc4a00322eb248ac31eddb41ab90"},
       {1607896U,"6eb8ec89525d6a260b3fb7c17d483ea885a0edfabceac8e57c117b528891fe5e"},
       {1607896U,"bfadb87c35702998585ac7237c85b19eed20d45482c51a3c7f8075599e58ca10"},
       {1607896U,"532709b2cc8c68df8bb8dd9ebadb3e86c64324e71176ee42bd5f6b396140a76d"},
       {1607896U,"c03fcdd3824a58bccb81ee858744f71f7201b8d699dee8f96bb09c3c074f05be"},
       {1607896U,"6a6898835c9b6c1563c26f8b290c72d7934bd5059c49a0d012feed0ea01d14b0"},
       {1607896U,"9cccd990e606b76e6bccde16c934bae7849a730c76f26da039e0a76be5eecb83"}
     }}},
}};
[[nodiscard]] std::vector<std::byte> source(const Case& c) {
    std::vector<std::byte> out(c.n);U32 state=c.seed;
    for(std::size_t i=0U;i<c.n;++i){
        U32 value=0U;
        switch(c.mode){
        case Mode::constant:value=c.seed;break;
        case Mode::period:value=static_cast<U32>((i%c.seed)*37U+11U)&255U;break;
        case Mode::mixed:value=mixed[i%mixed.size()];break;
        case Mode::lcg:state=1664525U*state+1013904223U;value=(state>>24U)^(static_cast<U32>(i)&255U);break;
        }
        check(value<=255U);out[i]=static_cast<std::byte>(value);
    }
    return out;
}
[[nodiscard]] bool hex_equal(const b::digest::Digest& digest,string_view sha) {
    constexpr string_view digits="0123456789abcdef";
    if(sha.size()!=2U*digest.size())return false;
    for(std::size_t i=0U;i<digest.size();++i){
        const auto v=std::to_integer<std::size_t>(digest[i]);
        if(sha[2U*i]!=digits[v>>4U]||sha[2U*i+1U]!=digits[v&15U])return false;
    }
    return true;
}
void identity(const b::FrameIdentity& actual,const Expect& expected) {
    check(actual.bytes==expected.bytes&&hex_equal(actual.sha,expected.sha));
}
struct Count {
    U64 profiles{},zero{},passes{},positions{},frame_bytes{},duplicates{},low{},high{},maximum{},source_bytes{};
};
void profile(const Case& c,Count& totals) {
    const auto raw=source(c);
    check(hex_equal(b::detail::source_hash(raw),c.raw_sha));
    const auto plan=b::admit(c.n,c.width,c.named,c.ledger_named);
    check(plan.keys==c.k&&plan.pass.tiles==c.tiles&&plan.pass.table_entries==c.table&&
          plan.host_pass==c.host_pass&&plan.host_final==c.host_final&&plan.pass.named_bytes==c.ledger_named&&plan.named==c.named);
    refuse([&]{(void)b::admit(c.n,c.width,c.named-1U,c.ledger_named);},Fault::budget);
    if(c.plus1)check(b::admit(c.n,c.width,c.named+1U,c.ledger_named)==plan);
    else refuse([&]{(void)b::admit(c.n,c.width,c.named+1U,c.ledger_named);},Fault::budget);
    const auto result=b::chain(raw,c.width,c.named,c.ledger_named);
    check(result.work.named==c.named&&result.work.passes==(c.k?8U:0U)&&
        result.work.positions==8U*c.k&&result.work.duplicates==c.full_dup);
    identity(result.previous_identity,c.previous);
    U64 frame_bytes=0U;
    for(std::size_t i=0U;i<b::pass_count;++i){
        if(c.k){identity(result.frames[i],c.passes[i]);frame_bytes+=result.frames[i].bytes;}
        else check(result.frames[i]==b::FrameIdentity{});
    }
    check(result.work.role_frame_bytes==frame_bytes);
    const auto reference=old::chain(raw,{old::named(c.n),4U*c.k,4U*c.k,8U*c.k,old::prefix_steps});
    check(result.previous==reference.previous&&reference.work.duplicates==c.full_dup&&
          reference.work.count==c.k&&reference.work.logical==c.n&&reference.work.passes==4U&&
          reference.work.histogram==4U*c.k&&reference.work.scatter==4U*c.k&&
          reference.work.source_reads==8U*c.k&&reference.work.prefixes==old::prefix_steps);
    // Fixture-only independent chronological maps. These are not charged to
    // bridge's named algorithm memory and never influence the bridge.
    std::map<U32,U32> full,lower,upper;
    U64 dup=0U,low=0U,high=0U;
    for(std::size_t i=0U;i<c.k;++i){
        U32 key=0U;
        for(std::size_t j=0U;j<4U;++j)key=key*256U+std::to_integer<U32>(raw[i+j]);
        const auto prior=full.find(key);
        if(prior!=full.end()){check(result.previous[i]==prior->second);++dup;}
        else check(result.previous[i]==b::unavailable);
        full[key]=static_cast<U32>(i);
        const auto lo=key&65535U,hi=key>>16U;
        const auto l=lower.emplace(lo,hi);
        const auto h=upper.emplace(hi,lo);
        if(!l.second&&l.first->second!=hi)++low;
        if(!h.second&&h.first->second!=lo)++high;
    }
    for(std::size_t i=c.k;i<c.n;++i)check(result.previous[i]==b::unavailable);
    check(dup==c.full_dup&&low==c.low_collision&&high==c.high_collision);
    ++totals.profiles;if(!c.k)++totals.zero;
    totals.passes+=result.work.passes;totals.positions+=result.work.positions;
    totals.frame_bytes+=frame_bytes;totals.duplicates+=dup;totals.low+=low;totals.high+=high;
    totals.maximum=(std::max)(totals.maximum,c.named);totals.source_bytes+=c.n;
}
#ifdef FLITZ_RAM_SPLIT16_RANK_BRIDGE_TEST_PROBE
struct Base {
    std::vector<std::byte> raw;
    b::Plan plan;
    b::digest::Digest sha;
    std::vector<U32> expected,input,rank,output,inverse;
    b::detail::PassScratch scratch;
    explicit Base(const Case& c):raw(source(c)),plan(b::admit(c.n,c.width,c.named,c.ledger_named)),
        sha(b::detail::source_hash(raw)),expected(plan.keys),input(plan.keys),rank(plan.keys),
        output(plan.keys),inverse(plan.keys),scratch(plan) {
        std::iota(input.begin(),input.end(),0U);expected=input;
        b::detail::build_pass(raw,plan,0U,input,rank,output,inverse,scratch,nullptr);
    }
    [[nodiscard]] b::PassView view() const {
        return scratch.view(input,rank,output,inverse,b::ledger::constants(plan.pass,0U,0U).words);
    }
    void verify(const std::atomic_bool* stop=nullptr) const {
        b::verify_pass(raw,plan,0U,Half::low,0U,0U,expected,view(),sha,stop);
    }
};
template<class F> void mutate(const Case& c,F&& m,Fault why) {
    Base z(c);z.verify();m(z);refuse([&]{z.verify();},why);
}
void directed() {
    const auto& c=cases[10U];
    check(c.id=="mixed-half-collisions"&&c.width==128U);
    refuse([]{(void)b::admit(0U,128U);},Fault::extent);
    refuse([]{(void)b::admit(65537U,128U);},Fault::extent);
    refuse([&]{(void)b::admit(c.n,127U);},Fault::width);
    refuse([&]{(void)b::admit(c.n,129U);},Fault::width);
    refuse([&]{(void)b::admit(c.n,c.width,c.named-1U,c.ledger_named);},Fault::budget);
    refuse([&]{(void)b::admit(c.n,c.width,b::named_cap+1U,c.ledger_named);},Fault::budget);
    {
        Base z(c);const std::atomic_bool cancelled{true};
        refuse([&]{z.verify(&cancelled);},Fault::cancel);
        refuse([&]{b::verify_pass(z.raw,z.plan,0U,Half::high,0U,0U,z.expected,z.view(),z.sha);},Fault::half);
        refuse([&]{b::verify_pass(z.raw,z.plan,0U,Half::low,4U,0U,z.expected,z.view(),z.sha);},Fault::shift);
        refuse([&]{b::verify_pass(z.raw,z.plan,0U,Half::low,0U,1U,z.expected,z.view(),z.sha);},Fault::offset);
    }
    mutate(c,[](Base& z){z.rank[0]=65536U;},Fault::rank);
    mutate(c,[](Base& z){z.rank[0]^=1U;},Fault::rank);
    mutate(c,[](Base& z){z.input[1]=z.input[0];},Fault::input);
    mutate(c,[](Base& z){z.output[1]=z.output[0];},Fault::output);
    mutate(c,[](Base& z){z.inverse[0]^=1U;},Fault::inverse);
    mutate(c,[](Base& z){z.scratch.digit[0]^=1U;},Fault::digit);
    mutate(c,[](Base& z){++z.scratch.local[0];},Fault::prefix);
    mutate(c,[](Base& z){++z.scratch.hist[0];},Fault::histogram);
    mutate(c,[](Base& z){++z.scratch.before[0];},Fault::column);
    mutate(c,[](Base& z){++z.scratch.totals[0];},Fault::bin_total);
    mutate(c,[](Base& z){++z.scratch.base[0];},Fault::base);
    mutate(c,[](Base& z){z.scratch.scatter_status[0]=1U;},Fault::status);
    {
        Base z(c);auto view=z.view();view.roles[b::ix(Role::destination_by_input)]=Words{z.inverse}.first(z.inverse.size()-1U);
        refuse([&]{b::verify_pass(z.raw,z.plan,0U,Half::low,0U,0U,z.expected,view,z.sha);},Fault::role_extent);
    }
    mutate(c,[](Base& z){z.raw[0]^=std::byte{1};},Fault::source);
    {
        Base z(c);auto view=z.view();view.roles[b::ix(Role::rank_values)]=view.get(Role::input_order);
        refuse([&]{b::verify_pass(z.raw,z.plan,0U,Half::low,0U,0U,z.expected,view,z.sha);},Fault::alias);
    }
    mutate(c,[](Base& z){
        const auto a=z.output[0],d=z.output[1];
        check((z.rank[a]&15U)==(z.rank[d]&15U)&&a<d);
        std::swap(z.output[0],z.output[1]);z.inverse[a]=1U;z.inverse[d]=0U;
    },Fault::output);
    {
        Base z(c);std::vector<U32> order(z.plan.keys);
        std::iota(order.begin(),order.end(),0U);
        std::ranges::sort(order,[&](U32 a,U32 d){
            const auto ak=b::key_at(z.raw,a),dk=b::key_at(z.raw,d);
            return ak<dk||(ak==dk&&a<d);
        });
        auto previous=b::chain(z.raw,c.width,c.named,c.ledger_named).previous;
        check(previous[4]==b::unavailable&&previous[6]==b::unavailable);
        b::verify_previous(z.raw,order,previous,z.sha);
        previous[4]=0U;
        refuse([&]{b::verify_previous(z.raw,order,previous,z.sha);},Fault::previous);
        previous[4]=b::unavailable;previous[6]=2U;
        refuse([&]{b::verify_previous(z.raw,order,previous,z.sha);},Fault::previous);
        previous[6]=b::unavailable;
        const std::atomic_bool cancelled{true};
        // Final cancellation control is evaluated after exact shape/alias;
        // it does not modify any caller previous vector.
        refuse([&]{b::verify_previous(z.raw,order,previous,z.sha,&cancelled);},Fault::cancel);
        b::verify_previous(z.raw,order,previous,z.sha);
    }
    mutate(c,[](Base& z){z.scratch.tile_status[0]=1U;},Fault::status);
    mutate(c,[](Base& z){z.scratch.bin_status[0]=1U;},Fault::status);
    mutate(c,[](Base& z){z.scratch.base_status[0]=1U;},Fault::status);
    refuse([&]{(void)b::admit(c.n,c.width,c.named,c.ledger_named-1U);},Fault::budget);
    {
        Base z(c);const auto raw=source(cases[0]);const auto plan=b::admit(raw.size(),128U);
        const auto sha=b::detail::source_hash(raw);
        refuse([&]{b::verify_pass(raw,plan,0U,Half::low,0U,0U,{},z.view(),sha);},Fault::role_extent);
    }
}
#endif
}
int main() {
    Count totals{};
    for(const auto& c:cases)profile(c,totals);
    check(totals.profiles==38U&&totals.zero==6U&&totals.passes==256U&&totals.positions==2271808U&&
          totals.frame_bytes==56420608U&&totals.duplicates==142618U&&totals.low==48804U&&
          totals.high==48746U&&totals.maximum==5193924U&&totals.source_bytes==284084U);
    const auto budget_refusals=refusals;
    check(budget_refusals==40U);
    #ifdef FLITZ_RAM_SPLIT16_RANK_BRIDGE_TEST_PROBE
    directed();
    check(refusals-budget_refusals==34U);
    #endif
    std::cout<<"FLITZ_RAM_SPLIT16_RANK_BRIDGE_CPU PASS profiles="<<totals.profiles<<" zero="<<totals.zero
             <<" passes="<<totals.passes<<" positions="<<totals.positions<<" frame_bytes="<<totals.frame_bytes
             <<" duplicates="<<totals.duplicates<<" low_collision="<<totals.low<<" high_collision="<<totals.high
             <<" max_named="<<totals.maximum<<" budget_refusals="<<budget_refusals
             <<" malformed="<<(refusals-budget_refusals)<<" checks="<<checks
             <<" prior_chain=EXACT device=NO\n";
}
