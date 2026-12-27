#include "semantic_literal_reference.hpp"
#include "semantic_literal_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
namespace ref = flitz::research::semantic_literal;
namespace ora = flitz::research::semantic_literal_oracle;
namespace ac = flitz::research::adaptive_context;
namespace ao = flitz::research::adaptive_oracle;
using ref::Bytes;
using ref::View;
struct Step {
    std::size_t run{}, distance{}, length{};
};
void check(bool good) {
    if (!good)
        throw std::runtime_error("semantic literal fixture mismatch");
}
struct Fixture {
    Bytes source, raw, control, distance, length;
    std::size_t matches{};
    [[nodiscard]] ref::Schedule schedule() const {
        return {source.size(), matches, raw.size(), control, distance, length};
    }
};
void append_uleb(Bytes& b, std::size_t n) {
    while (n >= 128U) {
        b.push_back(static_cast<std::byte>((n % 128U) + 128U));
        n /= 128U;
    }
    b.push_back(static_cast<std::byte>(n));
}
void put(Bytes& b, std::size_t count, std::size_t i, std::size_t n) {
    check(i < count && n <= 65535U);
    b[i] = static_cast<std::byte>(n % 256U);
    b[count + i] = static_cast<std::byte>(n / 256U);
}
[[nodiscard]] Fixture fixture(std::size_t n, const std::vector<Step>& steps, std::size_t tail, std::string_view kind) {
    Fixture f;
    f.matches = steps.size();
    f.distance.resize(2U * f.matches);
    f.length.resize(2U * f.matches);
    auto literals = [&](std::size_t count) {
        append_uleb(f.control, count);
        for (std::size_t i = 0U; i < count; ++i) {
            auto x = std::byte{0U};
            if (kind == "ramp" || kind == "ramp256")
                x = static_cast<std::byte>(f.raw.size() % 256U);
            else if (kind != "zero") {
                check(f.raw.size() < kind.size());
                x = static_cast<std::byte>(static_cast<unsigned char>(kind[f.raw.size()]));
            }
            f.raw.push_back(x);
            f.source.push_back(x);
        }
    };
    for (std::size_t i = 0U; i < steps.size(); ++i) {
        const auto& t = steps[i];
        literals(t.run);
        check(t.distance >= 1U && t.distance <= f.source.size() && t.length >= 4U);
        put(f.distance, f.matches, i, t.distance - 1U);
        put(f.length, f.matches, i, t.length - 4U);
        for (std::size_t j = 0U; j < t.length; ++j) {
            const auto prior = f.source[f.source.size() - t.distance];
            f.source.push_back(prior);
        }
    }
    literals(tail);
    check(f.source.size() == n);
    if (kind != "ramp" && kind != "ramp256" && kind != "zero")
        check(f.raw.size() == kind.size());
    return f;
}
[[nodiscard]] Bytes unhex(std::string_view hex) {
    check(hex.size() % 2U == 0U);
    Bytes b;
    b.reserve(hex.size() / 2U);
    auto val = [](char c) {
        check((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
        return static_cast<unsigned>(c <= '9' ? c - '0' : c - 'a' + 10);
    };
    for (std::size_t i = 0U; i < hex.size(); i += 2U)
        b.push_back(static_cast<std::byte>(16U * val(hex[i]) + val(hex[i + 1U])));
    return b;
}
std::size_t kat_count = 0U, cap_count = 0U, raw_count = 0U, semantic_count = 0U, generated_count = 0U,
            refusal_count = 0U;
void test_case(std::size_t n, const std::vector<Step>& steps, std::size_t tail, std::string_view kind,
               std::string_view wire_hex, std::uint32_t bits, ref::Work work, std::size_t stored, std::size_t generic) {
    const auto f = fixture(n, steps, tail, kind);
    const auto s = f.schedule();
    const auto wire = unhex(wire_hex);
    const auto p = ref::detail::full_encode(s, f.source, wire.size());
    const auto q = ora::detail::full_encode(s, f.source, wire.size());
    check(p.has_value() && q.has_value() && p->bytes == wire && q->bytes == wire && p->bits == bits &&
          q->bits == bits && p->work == work && q->work == work);
    const auto pd = ref::detail::full_decode(s, wire, bits);
    const auto qd = ora::detail::full_decode(s, wire, bits);
    check(pd.bytes == f.source && qd.bytes == f.source && pd.work == work && qd.work == work);
    check(!ref::detail::full_encode(s, f.source, wire.size() - 1U) &&
          !ora::detail::full_encode(s, f.source, wire.size() - 1U));
    cap_count += 2U;
    const auto row = ref::encode(s, f.source, ref::kNamedBytes), o = ora::encode(s, f.source, ref::kNamedBytes);
    check(row.bytes == o.bytes && row.bits == o.bits && row.mode == o.mode && row.bytes.size() == stored);
    if (stored == f.raw.size()) {
        check(row.mode == ref::Mode::raw && row.bits == 0U && row.bytes == f.raw);
        ++raw_count;
    } else {
        check(stored < f.raw.size() && row.mode == ref::Mode::semantic && row.bits == bits && row.bytes == wire);
        ++semantic_count;
    }
    check(ref::decode(s, row.mode, row.bytes, row.bits, ref::kNamedBytes, n) == f.source &&
          ora::decode(s, row.mode, row.bytes, row.bits, ref::kNamedBytes, n) == f.source);
    const auto gp = ac::encode(f.raw, generic);
    const auto gq = ao::encode(f.raw, generic);
    check(gp.has_value() && gq.has_value() && gp->bytes == gq->bytes && gp->bytes.size() == generic &&
          gp->bits == gq->bits && gp->work == gq->work);
    ++kat_count;
}
template <class F, class G> void refused(F f, G g) {
    bool p = false, q = false;
    try {
        f();
    } catch (const ref::Hold&) {
        p = true;
    } catch (const ac::Hold&) {
        p = true;
    }
    try {
        g();
    } catch (const ao::Refused&) {
        q = true;
    }
    check(p && q);
    ++refusal_count;
}
void run_kats() {
    test_case(8U, {}, 8U, "ramp", "000aa95d2b2600000000", 79U, ref::Work{{64U, 45U, 15U, 0U, 2U}, 64U, 0U}, 8U, 10U);
    test_case(24U, {{3U, 3U, 21U}}, 0U, "abc", "616f9000000000", 52U, ref::Work{{192U, 18U, 5U, 0U, 3U}, 24U, 168U}, 3U,
              7U);
    test_case(24U, {{3U, 3U, 6U}, {2U, 2U, 4U}, {1U, 1U, 7U}}, 1U, "abcxy!?", "616f9dcc34825000000000", 84U,
              ref::Work{{192U, 50U, 18U, 0U, 5U}, 56U, 136U}, 7U, 11U);
    test_case(256U,
              {{8U, 1U, 16U},
               {8U, 1U, 16U},
               {8U, 1U, 16U},
               {8U, 1U, 16U},
               {8U, 1U, 16U},
               {8U, 1U, 16U},
               {8U, 1U, 16U},
               {8U, 1U, 16U}},
              64U, "zero", "00000000008000000000", 73U, ref::Work{{2048U, 39U, 0U, 0U, 0U}, 1024U, 1024U}, 10U, 12U);
    test_case(65536U, {{1U, 1U, 32767U}}, 32768U, "zero",
              "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "00000000000000000000000000000000000000000000001000000000",
              604U, ref::Work{{524288U, 570U, 0U, 3048U, 0U}, 262152U, 262136U}, 76U, 83U);
    test_case(65536U, {}, 65536U, "ramp256",
              "000aa95d2b290733f256751f2b337283429a7bced00199caa34e4d388431e8871dd648ec7a434757a6dc8647ef18b8fc"
              "233b25f908f59bc45ec075e3ded6c68903711971999ebfd1962be024c067bb415c2f9765a5eaa839af56db2dcba1bb40"
              "7706b7c7b6677d186beeeb964abc628f70ec4a92c248681e808ca48c4735c367b0158496b8e6bc3bf20fb8733b25b41e"
              "6273e242d4b861752d64ef0d42ce97aed1aafcda8ce317a26ba4a095493247603e03b37ed4ddacb536ecc1825c342607"
              "c63829681bf7ab5ab4536b284423016d716e25208907ab61c1d8d979798647f6c4ddb9d265834dfae1d6b3a5fb35eeb6"
              "29d82f0e3be018a49daa2eb98947cc9bd13e558472759d23afb546f5f6f59d2ebaf9a8e45f14c3f4fa83085e8a2bbd20"
              "4240657b3cad22ae88ac38d65922bb355621894905bd418d75d2ed1a8248a2ad5d40fe6d89d1010573d276355111a624"
              "778d089e198c894a61073b6521e4bdce5877c0b5acafa53e3cc9d4e6fa4c9eb90750dcb058655bc18c61939fdcb46b98"
              "5d7a6c6775e2ee5cbfb7fabf15611a2ce1587b63e6d9e0e869a31ed317bc5b5df4de6448cff28b929ca5635b09b65f2a"
              "71cd9eafcbec1fef5f29b7b7fe3d8c3264a087aa19c56643da5e01ba3170d6db8425ef70c9eb4024c088700aac701c70"
              "b6189a79e8c2c7dc7ed5162f0f370023038d7b1030d3e0510a3427e9f100bfd19119ea4733de8dbc432daa4904e50fdf"
              "c86610524dd72c35be1e415628a707bb21dd5ed9c2d2680ca6bb2b8533c9048a2b3d944d2ed6041a835842d55098d2fe"
              "486324fca1ea6bae2948d8a2dc4c97330c58fea54e57250b44d775ac6e9da8deeffa4a828d66ddf3be8632e21e3749c4"
              "cc532759bb692fbe6d2fb75589ec960edff227604da404d8ac622ce0cce9c4df829ad3b60001389156899a8747c00dcd"
              "45908609639f793dc6587a0632b4f17c7f2c14aabcfd387d0c0c8b9b2fce8e55bc3d4c8e261f151df78bcbebe6022c7d"
              "fc94120da822d89430c991e8ae945146c3f797580f023ba0b19408c06cd8c50eff7185cfb410ba3967a9712c49fa8cba"
              "0e17d60a18ed0f8956f6ec0584f94fb332872c544a3bc4dcaa12b13248ab44a1326a6d6899663d4096a2416e2c57fc58"
              "8531ba2767ef491892314f1c58112ccf7b0cf20b372352e603e60b554e70ffcb742374bfdc6b77000c656bffd3e53f1b"
              "e489c61a8c7728ed7820999f9aa880a416529bfbbfe32bb8076cc39629ef2df4b24bed50fc8f465238d84b121c117341"
              "ee613ec205b7629ee67afddc85b1417e4142fddb4382544022458d6aa295951f81633a196f1d5aeacc008bffb4f4e0c5"
              "90dbda1d60511ead69ded1c481c8d8a58e5625c3cf32417a4cbc443feb6b034f2120b1c37ea54e6564a5b5c68611341b"
              "ea05e987ae53ccf6c159b0cfafa9b66c0c22cd7dcc02efb12f0d9e1358cf2e6a72f544afc194ba65793ad177ffc7c0d3"
              "3614fab2282f84d58e0f155ab3cd53c22701d807d9b7ce187348182740b159bc1d67228324fadba319ea84eb3dff39b3"
              "899e0f0255af33a092a10fa731d97429c2f2a7222e2773ae291ae99a5f1f160580e3ea7258b68ca07775b5e0b4f3f9e8"
              "dbd028e9ce36d02249ff4f23c7964a913aedeece9b9e4794d7244c3adcb7deac554e85d22084258754aca6919f70d4ea"
              "d18efc1248ab1adfc9fc38f5928c8e5dfed117379b3472315c925fba3b1e399a19513648acfbc17d906951d5b9c650b4"
              "b56f970b8b9b07f8abfe512e5eee50cb23e6eeab206ecd7349c2827c112dc08a4537a66f0bf1f2d0455aba380d3fac0f"
              "59b036ee3e0c4e3c4203c316ac67471201e2c8dc7ecb6678e0000a23be18694ad54c35a9f72c0fdcf695f1dbd10ead25"
              "6c2687a9be09f5a7b56291c586bfd8a399765be24595099eb5482d315210ca390f6efefeba9406d3e66624107f62ae1a"
              "5aa9bac5d37a94d0a2b687a49f3f05814381b0fad2c94eb15019851c1cdb38f6b91f5b33d336ea6a867dad85fd4ebe6a"
              "6802688e9915d197281173e819af6cfaa55762b9859c4830d6e9e1fe03aef651c41a891e88ae957e0c46d37d8946fd8b"
              "e4ade4421e3d429105a6ac9372ccdc769e3d4f9c76a1221e810226c4bff54ea378afa3e4ebc017d1d0e4b74c34e3e1b3"
              "6180a13efc9bf396d1af9bc758ca2c24e62702e47b2eabe6a4f6ad5d34061110824de988f8b194ffcabb2b667f24ce8e"
              "85066efa993970a9003ea43b378b7aaa0dbe50437d7e2e33236963910b2f79f365dd0e9adefad23081a4389989714862"
              "88f491596285e8ec74e06a1504eaf0bba188c6adeceb201cb1c90fc07469e18bd3e49e628eea1f75f751be01fba835fb"
              "696b5b5275822dd9602f1ed82e6f88fdade3b97f6276ffe8b1d56295fe1b0ad2de19ff331b5b6f3ab7b3f98bba6cd0d9"
              "16f41d323735958834441697d95d8e26de5d66be2e39e0ab51e0c0a18240062b8deb8cac84c4c6f0054b1ab47d66ab6f"
              "203337fc2dd5650e33537d594e8aabcdb41f30222bca17d6b7bdede05fbfb2500dee68ff51755dc72b6620c9579d853a"
              "de550856d57b8dddb15fe9d2ec90af4cf28b109776a491f344ee159d5fd20f44975a1b102a1ae92da3c5b5cd5e73947b"
              "ee3c915ae02b177af995e077a5e9710a3d1a68acff875955f680e3f876a3ab6c4d8714777c50f6af08600c1fafb112bc"
              "23f1e31147a67cba95c4f8f3a1c7ff419a6ed48b783abcd0861053d56ce22ea56dfb451bd0b9552f4d1294cbd0f3440c"
              "4912d74d7603a11bc34b914448b9543c8d65676d5a45a839da4fc11059f200f48d843c665f743da8e6c124fbdfc6e817"
              "df30fed08d4ef5908051410ed6b8936036338be655def15a853bcb31215e0b894dcc91d9c0a1b82ee0fd988a96706088"
              "7a02197a0b3de28e4888073e46c4c6f09ccc467c9f2d9076ba8c011ed97a9f6df3eb820eb85f7ef82e7d55b6689b94e4"
              "6dbd42a66642eb7042786e925ce5d61d22b5eaf7a341fc1c1ac73ca2efd06863b7c63fd0062c75917285bc75f5ffc098"
              "8b555d48417b9b5cd705b00413c897029257d4f322e0a418144081f3e0fd62bb18e66ae6e18c27d86fd6cd08d0c59ed1"
              "8e1dd1484a5a05cc241389a48983634aaa8f680a45743b584099f8943632a84f4eec05e654479fd27dd29e76df6a534d"
              "4eb003eb51fe3e405aff920361dcaf808f2f0cc2882ec6151cfe40e2c99053211ec30bc27658f750bb3587002d9eddc5"
              "081dc0e6c0de8bcbc4525d9d9d20c9602026f695800767a40de576f341b3ad6f6e031c15469eb5aa075fae3bdeea536a"
              "a0c084cb85dc6a20a2b9d6450e122d9d8ffa40c3cce936ae6621a314b5ee40d9f6cebad920bd337b904eb888054a7395"
              "0be18dd1454cd49c5e73e1a455ed6fbff8263efefb485199862a3319ce3db858c3324dc262d50cb3a74c16f36ed2ec26"
              "f7da1e606be067abd13f245d38aa8211b208e809e0c1313a242d4fec0df93b7382e676d04cdf777ff0090d6cb668b6c7"
              "b3fb544d1256c1e08789fa7bce79e5b0af3586b7d24a1f03e56f6b9e25b5365392e9364bbaba154d1e76af896c271ab1"
              "4f41ab268270d04a4811c146afdda6cb41ec0936a61ad3654ccd018a41c6b09ab9441449165819287106dc0c1a35ff51"
              "dd77462f983340d2104b35cfdf6b1dcdf029ffd6241497289248b736431b015c0aad1724e7eaf2af87a8d052211abf18"
              "d5fc6808cb235261bad17af63b0c0e233dddd224d2034a1bd5ae9edee09d52c89295a550dfb8d8249d291c30b8734a48"
              "ccf812f47e0067983397e277efbf3d039170a08fb69d25a63a8340c5c41f724e373d436ddfb320d14cbbb0349a2e35da"
              "8b6fc8ad9c5fb8090a08fc5b77aa38230dbecb2af58d139a80c5ca4090e534170c06dab080127c0cce9668914fbf4feb"
              "867745706d2e22c106b8dc96deae85df465db2a5af70207876fe1f3b472ee7853be692ac0179b73aa5a036201f8e0ae6"
              "e671730aab62b8b2011dcef38fc58f1d5174f3c17b69d9b1a700ea397182958d6554fa1a42909b2b5c8334f44372616e"
              "b3e05d65b81a43889d32e72e866bbd38faccad28cba6202061d5a234843b978fda06d2306e3e2bca30144a1050b7cb9a"
              "4a4387bcaac8f324fee4aa4e3c15aa3ff5606074b23e0a827b29b807774f6bd9b5688b9b0eefc126dfe0b8f8195d6b96"
              "86dbf9436582c76c6803b90f761ad37f2c90bd8109002c16c75aa62ba1ef818de1ef83b8878956e26c18ae180b2d7cc3"
              "93dc50179d5e9b467173f58c18fd279387c920fb53c7c92ddf9d3e6b6f0ac5250c3ea64db106d6e23313f71c175e5319"
              "c2b760ce5b07f4829b6d06b42f6d13e31af022ed8e84b88c6c6165a54d7ef269aedb7273c5e27fe1d9d5d2f0ee5b1736"
              "11bf93bfb01503b25207693ddce0b162427e22984f4f2d1532348b26bd551b4bfd0593fe4813ac6d460690b573e576c4"
              "1f8fc76e21951361ee1749eaafaddbd71b9469944bd43221fdd80fedad13f135f3f0ef14fccf79ebc8e1a959f8551db1"
              "39f3e3c5d5c9bfef6e9dd2677d9a6cd0c16fc3e523033539b31cf7e1beda19036e9d87ae3a600bc59c13b76357844907"
              "73e87d52cfeba6805a233920b7dc8180082c0d344107d38d9138cabfc03103ea85603400a7d9bc5875cee8b01a1a3d2c"
              "ed4fae50c83e224de8c3251f4f52ff9d826ac6caee0e2b568c871c9c73fb93ab0765ab65e316ce7902ede40ba27692b3"
              "35cfd43e3011e89161c8b14bcdce953f98c2e1da6bda4d24233a561b9f8dd78f65ac899cea6dd5f6f531b3490b9c5862"
              "0bf7f94e2a82632fb097d637c661802849d90e742d9e2cfa89faa8712c04e2c035c20f2113cfd180310b5e3b544bef7c"
              "d425f0f3b1d7ca5a0d4c1793f4506a5c49c3ba6cffd6dcb7c63fae7a18dbdcee44e8f20781772fa7e4be6b8f0f9b8aeb"
              "45ec211c7bbd59ddf0ce5ff6f8b5eed53fce19077aa09bd049f8d9ec4f63511ff3db20e9c421a1e75ca1f8a93817f265"
              "a41664598e0469d6e672032f46304ae04c61d0bd12220d3e2c8cd3f8108c575d83f32effca46237e4ba2859a50361d84"
              "36d965c6211ab21c7236dc1bd4c1882dee389cc7ddb0124cf91a0c25dffff3c1e6e7325faaa99f0c610c48aa11dc6b6e"
              "3b83c3874f6a250bca269a93f8e24e675873a6b543b6b74fea02d4bdea6db3055672fde78e52ad944372a0bf5de6ecaa"
              "ac4164facd2ab84943467e977e84609377d1fa85acda4d68b5ab2697a0f63bf175e6a4b1feeb8cf1d92ee03f360048e9"
              "e2382b7723dafbcd7887c6afc67a12ce14f5c1583beac010597f9792589d179ed6e44a89c98b0ed164d720e22271750f"
              "088a159a47fe1614a228735590ae092e447d0f999a064cca8933121acd70ac90f3b3de1cfc67183e15e185628d91b9c4"
              "4122500cdd37dfc6ba6857005007ae8cfefb96bd8f22749cf328d9ab2862d509399e9753a499b00950002011aeca9a51"
              "baa0fcb59f61dbd8f8e04dfd7ad21656bea29dc180efabac3a0ac7fd3f6ad8bcae5541c82da9f8badabd9a99970d5c64"
              "d8e0054c539a1831295c8d85c7e470d39e7b866359176730884c22f321cf0ff8f4abe78dd11e3f52fedf4d6c186becf0"
              "c110440a5506ffccdae769f25c606fae3f75eeaed4409c7d64e495279af025e211adc5eb99cf411109bd2da9a9e905c7"
              "38670f4aaad4cd35fdcd6efeeda17fe2baf2a958d2d4c97cc3d5bc13b7cbe2acc47e63cd4f1eb550dba1e1b2237d9ac4"
              "4e525e27e6a36afb8a05dd16d9b817b9e2d1c077e42ac84e5eced4b17bbad9ad56d9298710193963ada86b087cf73a75"
              "1d9ba46e85336308848689aded4cacbcefc62c045aad64c22410e25894c27fe4f0927c28637ffc230613e61795274d81"
              "9ba5ec219043e8ee7c0f0f73f0a1b0d7d6cb3aa6b2065b8182792729112c13011a0eea38e95f62d596e2745e1165f9d4"
              "8ee2582b2d30eba2633573c85a980888368ba7d82538e6361475b2d87be50da911304f3f79e0e7689945da276b86d1ed"
              "a2d9f14e5ac979ca78441e61447355a4528c9471b6a9b2bce0be6a5b012df0bb7f929eeeb1fb4433cfd0994903565332"
              "ef6a4707477da481ae8c52e3355aa16bf754d1fbb257c6e5b821e3dbd02abe8eb298d631016fe6971af72c79fa1a1499"
              "d2cd69160c2b63255d77ba3238bddb73fcdedb333e664920af941764e175914ee30fb6d7e0e661b5279c31edc980b386"
              "16e116313dfb9994a4dd23404dc433dac58fa9c05cef282746681b5f856c9c7fbeb8aa3e33d0ed683a290c901eba3b49"
              "849cb80fe990aabf43db445f1e2cfb415247bb38851d8de6b121bf3c68b67cf617ad9496f7a0fe969756bedb5ea05afa"
              "a5ac3985a659128cfe1461a34d8d4725259499509c065ef9a0a856d0d7cbfbe7d5184edc7aaefea58e76b8fc71e7a00e"
              "da8c157b7455cacf94b49775760f77d68b586eb19b2328ad7d04e696b327ada31d1c12c02ef351537b66b8ee464c76b5"
              "dc2fcf2d3508d5be309ec6dd38c84553207ab1d4ee29e5ab7c78aaa6c5069a2a9efc50dcfc672cb88e04dbc5273a06a0"
              "797eb03e691e0a2a70e5019bce1876efac35aecafea84de1339547dd5e07e84cfb977c9037b20eb262b1658bb7a77da7"
              "5e6cde82efeaba51d1e839456a4f58dd7896ef507fee3e7f31220f9b3c38b900cd6b6a9478a797594994a6368e289d6a"
              "5943cc544d80171b14616c701b25970fd8e208c24f05f03004df9a2df2093170234ba3bceb1ee01033df3e6114e28070"
              "a98c9f27d9544e9cb4990e904a6edf53befa904b4f0e8c18cabd9ed9026741881b407a7396792613f9841b17a23b9f1a"
              "c34ae57e1372a42dc9824dfe5a91b62a51df77cd5af18b42d02d6694e0d2aa7c6026ea4f2dc7f59351b0766f84ce7423"
              "35c3ec9111dddce383aa375e3999f477b9824f1c5afdee020bc584180dc7566c28e5391d5ac38a053bf5efd2a2ab2d33"
              "db24ac2db664ef5c12618c95b1337dddb2630ab89daa4439ae66124768a34411c04f9ca2a0a7854a70a206648b3828b2"
              "0ea6f40d1fd0ac20018f4deccb73d746b22ea470b8a861d4ba05bb8e53e0361bf79932bb011f36d08964b3d73c4fa4a1"
              "ac59dce0b87cde6c6daac27970df173d50ceacd161089fe56c6204550b7e4ba14105789b9440c82d2cafe89902cf312f"
              "8dacb875b20ba93c41923139655cd83e57f8cad44143c044ab86ddbaf676949b7c8f13600747c45189c833df4a93cf65"
              "8c2c1079b159ed47fbe0c3a3659ec1a2b8e794e6a0aa429c1b296088fa4b27b7d40eaab8fcdea4d00e7e252aab15874b"
              "2b1f3eb29933eb4fac4c23e233bcb90f2d9409a49eb7007fffab113e0bddc4c43f2968e612de45fbc60654dc36309cb2"
              "1a958a02b6f2519e09c9dc9a45f14fc536f4d8b1c48fe813cbe455c436ab8396268e75890c3f7447d3dc3ecf2bf5c779"
              "491130d1c750217d2028c43515fd39d3d4c2d386b17ab99c3dd567a21def5c6f4b4658e24fd0943963220d3de78e4dc6"
              "2313ff4b108da98d8b807363b708c431143d0dcd9c4675e0c4339d0380d6d36e9ab95033faea09f41bcdb3463303dcc4"
              "8f55570ce27ed067a76c43b1c729ba44a0aa5bda27c0f17985f3271c6e0f046f72e18e5ce51517ddf00d12287cc94239"
              "24def412c067df3743056a5c8581c28030efe964fea5f9a7003b3eac657920feb14c82872cd2b2ce594a8347c614a330"
              "41e0fe60f62e20f50324d32c8a7a8aafe47807a0c6890a14c6b98546a1af0632ba35feac15c10102607c783496a889fb"
              "f84410ff5c883e7671a8fd61793c222396aac0a1224f437a5c20f2e794c080f8f37af23b097cce36abdbb9d2ec936c86"
              "87b463df3e8f35841986b855e34a19c56c32c6f8f17e19c3b45eec0fadb59e38faf345cf85093c8ae0d25ea4ff5ee8cc"
              "336dee8a5c73d3880633c59bd13d00422ffb97cb12f72e2e97b03042ab7d94196ae9be65f1e8ce720941e47aaa96b77e"
              "745f975edc963b1cc77e3140797271bec2d4e60702f0ef2c27dd87588356ae5d35d0ec79fad181a97cca8ab8656237ee"
              "0712ecfed9cd95dd7b3a5fb9b4ba82a621ee0ec651908d3a39eaf70283ecc64be470bafdb2faf4851a5c03979a2f8463"
              "6894dc05e4d4be387f2f08b72b7c88662104066086e472a7a757a54f8b5638bde6c390d3762aa10ebd4fc347889cf81a"
              "ad4b1d9086d91592816210c02c0e74feb05f025b41b39a980182aa3dbce2578c72107dcb1af17920de96822160182d19"
              "7d640c20765ca8188b7a28b7abf64b197920e26916e4dd184eadaf5207cc871937f521bbc127e9c0a5bc970498bd7176"
              "f14c233e8e71938b5a407a1e7dec8315ef64d1a6b85af5211a1beb2e2c2e92150ce2cc8a8375f740482edce06f33d623"
              "921c2d0d7b06d085fd4f94da4cb14032145e759b7614584ec3beb3e7605d227fc2fd4ae15db1e1b059482a2b22a0c02f"
              "4ce9f2ee12d7d8ac5eab9060403e02f4f791e66a002819f7fcca0c09364698b14fc5eaca2c359b3098011a0bbde50dfa"
              "c5768fefc0b3f7994452f17d7ba7db4d0bb2a06a7fd3f44cabc4fcf8630948dd03c0a1411df474a541b3c91004a02893"
              "ccae52c182c59e8213f4fe590e72d16fd4663def1c869d015b02981a1435981d2b5f14806c0e4626f4ae1fe6644f5c18"
              "a9c546626a7435dc8f2a5f72d7aee61fd46d3e6619d8b5f8dd4ee3e11c68d58b18b3f51177478771c365326238d79252"
              "ea243d147a264b62aa9051da2ef854b70f7b2041fc42d66221d4692f0b838838edba963bef7f52c5f2f59ae5e556710c"
              "245e860d789e6d83749a25233da1efc8a8aa7ce1197d070cbc0a1ad7de1259c999e4db7022c5cb42fe8a4d0951a35bae"
              "594e44c5e7394e5e5f9151e1ad92ff85c907a4011d550dc988949e286aa3596f877f3dd041fc2a0ee74551f421d8d3f6"
              "dd4470ebf9a7e5e9e2cb90395be1270e37c5879d305d7830e426b593000d928125a6b1fb94548222a232b957cf6caf32"
              "7722b748719f7c75a54d40bd397fa4d329fd1f0992811d110f0dcbd9d474cc6fa8547ced0fe1a9e55a5a121c40143476"
              "d2449febc0ff65f6bbd408001412d19c9031fdcd796f883648db18038a85773d2de12d1b290a050712b4824e7232f62e"
              "2b9a648cef7b23106923dde7257ebf02c5e21c447a4edfc27e5d60590882d7baadec5f3101a80697c27deba741c2a790"
              "3f5e2e1cce0988e670b1009b297c7477d07fa6871509c77f911ccf656066057ae7eea44f82cff9b5a8117bddfc990f11"
              "378a6f6fa01ccbfa11ac509a92fc0bf764a88b37ea9786149f34518286d82d5bd9c9fa1319e6ca61ff57a5aed56f791b"
              "b7ff2754df959af288b9edfdd1fc8b0c0996c1f2b8859247937dccf715cff1da66ce9a5d2f0674de8cb443d175638955"
              "5e9c4d9cb142b9559be9e85be7d2b79291feb26d052c62b846bb2d0d4453ff0b066c8f95709ef384bc4cf68993255e3e"
              "3615f9a6a63bedb74f7373defd89a8f77c9f5800ce7a93900a4f7c6a7a1a6acaf4e01061d15a2ff6c4aa667326ca785c"
              "eca1c258b1a43aec86bd7252812dd50dc68ecc3f36d67badb99a6b2a769703927473eaadb214b7ce24885462804d3dd4"
              "4dfd88717cf938c601f06b8566820019e0add5174d637bc45356e80bebe148b45cf9db1b52646dd42c78ab9be658875f"
              "3abe58804c927f46693f715ae4add75f447055b8cbb4cf6bd4b91ad3b4b5e61744df7bada2f9ad4398b57b6d21344cdd"
              "bbbeafa1d91a3bb92f62956d259fff79990ae50d3de10a1c2fe3495e6126b097e8707ea6e635ee876e4a8afa99f9828d"
              "e8ea227a62399ca0a93612a86fb878c6a8c76049d889ceae14bb99d54c792ca4b6d6261ae6173b2e847c601d58437f71"
              "8a80ffe58bae25d92effd63ceb81c9c500ae445de0c6209acc4a002772fc67ea303fbffff7c0e1d896faab43f883a2fa"
              "a873b87df3d915751736f4550678c603e2bb0981e6fe8fa877ba43ea255c002b0794a9c2acde605cda71ca60b61f68cf"
              "690944eadd1c420249572e522a449aebdc00000000",
              56998U, ref::Work{{524288U, 56964U, 28302U, 769U, 18U}, 524288U, 0U}, 7125U, 7125U);
}
void strict_tie() {
    const auto f = fixture(8U, {}, 8U, "zero");
    const auto s = f.schedule();
    const auto p = ref::detail::full_encode(s, f.source, 8U), q = ora::detail::full_encode(s, f.source, 8U);
    check(p && q && p->bytes == q->bytes && p->bytes.size() == 8U && p->bits == 60U && q->bits == 60U);
    const auto a = ref::encode(s, f.source, ref::kNamedBytes), b = ora::encode(s, f.source, ref::kNamedBytes);
    check(a.mode == ref::Mode::raw && b.mode == ref::Mode::raw && a.bytes == f.raw && b.bytes == f.raw &&
          a.bits == 0U && b.bits == 0U);
    check(ref::decode(s, a.mode, a.bytes, a.bits, ref::kNamedBytes, s.logical) == f.source &&
          ora::decode(s, b.mode, b.bytes, b.bits, ref::kNamedBytes, s.logical) == f.source);
}
void generated() {
    for (std::size_t d = 1U; d <= 12U; ++d) {
        const auto f = fixture(d + 2U * (d + 4U) + 3U, {{d, d, d + 4U}, {0U, d, d + 4U}}, 3U, "ramp");
        const auto s = f.schedule();
        const auto cap = (112U * s.literals + 41U) / 8U;
        const auto p = ref::detail::full_encode(s, f.source, cap), q = ora::detail::full_encode(s, f.source, cap);
        check(p && q && p->bytes == q->bytes && p->bits == q->bits && p->work == q->work);
        check(ref::detail::full_decode(s, p->bytes, p->bits).bytes == f.source &&
              ora::detail::full_decode(s, q->bytes, q->bits).bytes == f.source);
        const auto a = ref::encode(s, f.source, ref::kNamedBytes), b = ora::encode(s, f.source, ref::kNamedBytes);
        check(a.bytes == b.bytes && a.bits == b.bits && a.mode == b.mode);
        check(ref::decode(s, b.mode, b.bytes, b.bits, ref::kNamedBytes, s.logical) == f.source &&
              ora::decode(s, a.mode, a.bytes, a.bits, ref::kNamedBytes, s.logical) == f.source);
        ++generated_count;
    }
}
void negatives() {
    const auto f = fixture(256U,
                           {{8U, 1U, 16U},
                            {8U, 1U, 16U},
                            {8U, 1U, 16U},
                            {8U, 1U, 16U},
                            {8U, 1U, 16U},
                            {8U, 1U, 16U},
                            {8U, 1U, 16U},
                            {8U, 1U, 16U}},
                           64U, "zero");
    const auto s = f.schedule();
    auto source_refusal = [&](const ref::Schedule& bad, View source) {
        refused([&] { (void)ref::encode(bad, source, ref::kNamedBytes); },
                [&] { (void)ora::encode(bad, source, ref::kNamedBytes); });
    };
    auto bad = s;
    bad.logical = 0U;
    source_refusal(bad, f.source);
    bad = s;
    bad.logical = 65537U;
    source_refusal(bad, f.source);
    bad = s;
    bad.matches = s.logical / 4U + 1U;
    source_refusal(bad, f.source);
    bad = s;
    bad.literals = 0U;
    source_refusal(bad, f.source);
    bad = s;
    bad.literals = s.literals + 1U;
    source_refusal(bad, f.source);
    bad = s;
    bad.control = bad.control.first(bad.control.size() - 1U);
    source_refusal(bad, f.source);
    Bytes nonminimal = f.control;
    nonminimal.front() |= std::byte{128U};
    nonminimal.insert(nonminimal.begin() + 1, std::byte{0U});
    bad = s;
    bad.control = nonminimal;
    source_refusal(bad, f.source);
    Bytes trailing = f.control;
    trailing.push_back(std::byte{0U});
    bad = s;
    bad.control = trailing;
    source_refusal(bad, f.source);
    Bytes unterminated = f.control;
    unterminated.back() |= std::byte{128U};
    bad = s;
    bad.control = unterminated;
    source_refusal(bad, f.source);
    bad = s;
    bad.distance = bad.distance.first(bad.distance.size() - 1U);
    source_refusal(bad, f.source);
    Bytes too_far = f.distance;
    too_far.front() = std::byte{8U};
    bad = s;
    bad.distance = too_far;
    source_refusal(bad, f.source);
    bad = s;
    bad.length = bad.length.first(bad.length.size() - 1U);
    source_refusal(bad, f.source);
    Bytes too_long = f.length;
    too_long.front() = std::byte{255U};
    too_long[s.matches] = std::byte{255U};
    bad = s;
    bad.length = too_long;
    source_refusal(bad, f.source);
    Bytes wrong = f.source;
    wrong[8U] = std::byte{1U};
    source_refusal(s, wrong);
    source_refusal(s, View(f.source).first(s.logical - 1U));
    refused([&] { (void)ref::encode(s, f.source, ref::kNamedBytes - 1U); },
            [&] { (void)ora::encode(s, f.source, ref::kNamedBytes - 1U); });
    const auto row = ref::encode(s, f.source, ref::kNamedBytes);
    check(row.mode == ref::Mode::semantic);
    auto decode_refusal = [&](ref::Mode m, View wire, std::uint32_t b, std::size_t budget, std::size_t n) {
        refused([&] { (void)ref::decode(s, m, wire, b, budget, n); },
                [&] { (void)ora::decode(s, m, wire, b, budget, n); });
    };
    decode_refusal(row.mode, row.bytes, row.bits, ref::kNamedBytes, s.logical - 1U);
    decode_refusal(row.mode, row.bytes, row.bits, ref::kNamedBytes - 1U, s.logical);
    decode_refusal(static_cast<ref::Mode>(2U), row.bytes, row.bits, ref::kNamedBytes, s.logical);
    decode_refusal(row.mode, row.bytes, 33U, ref::kNamedBytes, s.logical);
    decode_refusal(row.mode, row.bytes, row.bits + 1U, ref::kNamedBytes, s.logical);
    decode_refusal(row.mode, row.bytes, 112U * static_cast<std::uint32_t>(s.literals) + 35U, ref::kNamedBytes,
                   s.logical);
    decode_refusal(row.mode, View(row.bytes).first(row.bytes.size() - 1U), row.bits, ref::kNamedBytes, s.logical);
    auto suffix = row.bytes;
    suffix.back() |= std::byte{128U};
    decode_refusal(row.mode, suffix, row.bits, ref::kNamedBytes, s.logical);
    auto pad = row.bytes;
    pad.back() |= std::byte{1U};
    check(row.bits % 8U != 0U);
    decode_refusal(row.mode, pad, row.bits, ref::kNamedBytes, s.logical);
    decode_refusal(ref::Mode::raw, f.raw, 1U, ref::kNamedBytes, s.logical);
    decode_refusal(ref::Mode::raw, View(f.raw).first(f.raw.size() - 1U), 0U, ref::kNamedBytes, s.logical);
    decode_refusal(ref::Mode::raw, f.raw, 0U, ref::kNamedBytes, s.logical);
    decode_refusal(ref::Mode::semantic, f.raw, row.bits, ref::kNamedBytes, s.logical);
    check(ref::detail::raw_decode(s, f.raw) == f.source && ora::detail::raw_decode(s, f.raw) == f.source);
}
}  // namespace
int main() {
    run_kats();
    strict_tie();
    generated();
    negatives();
    check(kat_count == 6U && cap_count == 12U && raw_count == 3U && semantic_count == 3U && generated_count == 12U &&
          refusal_count == 29U);
    std::cout << "T21_SL_SEMANTIC_LITERAL_R1 state=PASS kat=6 cap_refusals=12 raw=3 semantic=3 strict_tie=1 "
                 "generated=12 paired_refusals=29 cold=YES independent=YES corpus=NO device=NO\n";
}
