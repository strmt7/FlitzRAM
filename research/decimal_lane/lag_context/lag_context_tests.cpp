// Original fixture; exact directed neutral identities, not the held12 corpus.
#include "lag_context_oracle.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>
#include <type_traits>

namespace lc = flitz::research::lag_context;
namespace oc = lc::oracle;
namespace {
unsigned checks{};
void require(bool v) {
    ++checks;
    if (!v) {
        std::cerr << "LC_HOLD check=" << checks << '\n';
        std::abort();
    }
}
using lc::Bytes;
using lc::View;
using lc::Work;

// Independent fixture-only standard SHA-256 (FIPS 180-4 constants).
std::string sha(View bytes) {
    constexpr std::array<std::uint32_t, 64> K{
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
    const auto padded = ((bytes.size() + 9U + 63U) / 64U) * 64U;
    const auto length = static_cast<std::uint64_t>(bytes.size()) * 8U;
    auto byte = [&](std::size_t p) -> std::uint8_t {
        if (p < bytes.size())
            return bytes[p];
        if (p == bytes.size())
            return 128U;
        if (p >= padded - 8U)
            return static_cast<std::uint8_t>(length >> (8U * (padded - 1U - p)));
        return 0U;
    };
    for (std::size_t base = 0U; base < padded; base += 64U) {
        std::array<std::uint32_t, 64> w{};
        for (std::size_t i = 0U; i < 16U; ++i)
            for (unsigned j = 0U; j < 4U; ++j)
                w[i] = (w[i] << 8U) | byte(base + 4U * i + j);
        for (std::size_t i = 16U; i < 64U; ++i) {
            auto a = w[i - 15U], b = w[i - 2U];
            w[i] = w[i - 16U] + (std::rotr(a, 7) ^ std::rotr(a, 18) ^ (a >> 3U)) + w[i - 7U] +
                   (std::rotr(b, 17) ^ std::rotr(b, 19) ^ (b >> 10U));
        }
        auto a = state[0], b = state[1], c = state[2], d = state[3], e = state[4], f = state[5], g = state[6],
             h = state[7];
        for (std::size_t i = 0U; i < 64U; ++i) {
            auto t1 = h + (std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
            auto t2 = (std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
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
    std::string out;
    out.reserve(64U);
    for (auto v : state)
        for (unsigned j = 8U; j > 0U; --j)
            out += hex[(v >> (4U * (j - 1U))) & 15U];
    return out;
}
std::uint32_t step(std::uint32_t& x) {
    x ^= x << 13U;
    x ^= x >> 17U;
    x ^= x << 5U;
    return x;
}
Bytes iid(std::size_t n, std::uint32_t seed) {
    Bytes out(n);
    for (auto& x : out)
        x = static_cast<std::uint8_t>(step(seed));
    return out;
}
Bytes alt(std::size_t n) {
    Bytes out(n);
    for (std::size_t p = 0U; p < n; ++p)
        out[p] = p % 2U == 0U ? 0x13U : 0xefU;
    return out;
}
Bytes complement(std::size_t n) {
    std::uint32_t seed = 0x592f3ac7U;
    Bytes out(n);
    for (std::size_t p = 0U; p < n; ++p) {
        const auto v = step(seed);
        out[p] = p < 24U ? static_cast<std::uint8_t>(v) : static_cast<std::uint8_t>(out[p - 24U] ^ 0x9dU ^ (v & 1U));
    }
    return out;
}
Bytes phase(std::size_t n, std::uint32_t seed) {
    Bytes out(n);
    for (std::size_t p = 0U; p < n; ++p)
        out[p] = p < 4096U ? static_cast<std::uint8_t>((p % 5U) * 47U + (p / 5U & 3U))
                           : static_cast<std::uint8_t>(step(seed));
    return out;
}
Bytes raw_source(std::size_t i) {
    switch (i) {
    case 0U:
        return {0};
    case 1U:
        return {0xaa, 0x55, 0xaa};
    case 2U: {
        Bytes out(16U);
        for (std::size_t p = 0U; p < out.size(); ++p)
            out[p] = static_cast<std::uint8_t>((p % 4U) * 61U + (p >> 2U));
        return out;
    }
    case 3U:
        return alt(128U);
    case 4U:
        return Bytes(1024U, 0x6eU);
    case 5U:
        return iid(4096U, 0xc1b84957U);
    case 6U:
        return Bytes(65536U, 0x7dU);
    case 7U:
        return iid(65536U, 0x2d98c6f1U);
    default:
        std::abort();
    }
}
Bytes probe_source(std::size_t i) {
    switch (i) {
    case 0U:
        return Bytes(256U, 0U);
    case 1U:
        return Bytes(4096U, 0x31U);
    case 2U:
        return alt(1024U);
    case 3U:
        return complement(1536U);
    case 4U:
        return iid(4096U, 0xf5c2187bU);
    case 5U: {
        Bytes out(4096U);
        for (std::size_t p = 0U; p < out.size(); ++p)
            out[p] = static_cast<std::uint8_t>((p % 16U) ^ ((p / 16U) & 7U));
        return out;
    }
    case 6U:
        return phase(8192U, 0x3c5a91d7U);
    case 7U:
        return phase(8192U, 0x7d3e2ab9U);
    case 8U:
        return alt(257U);
    default:
        std::abort();
    }
}
struct RawKat {
    std::string_view id;
    std::uint32_t lag, n, bits, bytes, read;
    std::string_view source, payload;
    Work work;
};
constexpr std::array<RawKat, 8> raw_kats{{{"RAW_ONE",
                                           1U,
                                           1U,
                                           42U,
                                           6U,
                                           40U,
                                           "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
                                           "442784d8d73a0986ecef8b550cfef00d2aba6cc0f4f14d7ff7d233952501003f",
                                           {8U,
                                            {8U, 0U, 0U, 8U},
                                            {8U, 0U, 0U, 8U},
                                            {8U, 0U, 0U, 8U},
                                            {0U, 0U, 0U, 0U},
                                            {8U, 0U, 0U},
                                            1U,
                                            8U,
                                            1024U,
                                            128U,
                                            128U}},
                                          {"RAW_START_L2",
                                           2U,
                                           3U,
                                           54U,
                                           7U,
                                           52U,
                                           "df4c9a4b04d1b492529d099ef5c71552145ff1a39301fb8899e29afd8c9486ef",
                                           "e28c6174efa03b9e3d0a0b2833613658ee0df80ac2973fe47c92658cd0fb9bdc",
                                           {24U,
                                            {24U, 16U, 8U, 24U},
                                            {24U, 16U, 8U, 24U},
                                            {15U, 16U, 8U, 16U},
                                            {0U, 0U, 0U, 0U},
                                            {7U, 7U, 6U},
                                            2U,
                                            9U,
                                            1530U,
                                            85U,
                                            170U}},
                                          {"RAW_PHASE_L4",
                                           4U,
                                           16U,
                                           147U,
                                           19U,
                                           145U,
                                           "f3b56bd35b43759408f32bb8a50389c22d379195f5bcc64bbc4867dde88e2fe3",
                                           "d024bf566315e21ea3e0d58d9f7bc1560d67e9f520d03f5e534c2960280cb0a5",
                                           {128U,
                                            {128U, 120U, 96U, 128U},
                                            {128U, 120U, 96U, 128U},
                                            {39U, 120U, 96U, 46U},
                                            {0U, 0U, 0U, 0U},
                                            {30U, 33U, 50U},
                                            5U,
                                            11U,
                                            2244U,
                                            51U,
                                            204U}},
                                          {"RAW_ALT_L24",
                                           24U,
                                           128U,
                                           184U,
                                           23U,
                                           182U,
                                           "196441b3f876a3ca3879a71a5dd05a4100b3e736f3953e8ef792e3a739f095e9",
                                           "6891a7f24373309e4c3548254e1aa2889dbca9257f2f870ec11e8883b7b33130",
                                           {1024U,
                                            {1024U, 1016U, 832U, 1024U},
                                            {1024U, 1016U, 832U, 1024U},
                                            {15U, 16U, 16U, 192U},
                                            {0U, 0U, 0U, 0U},
                                            {37U, 52U, 61U},
                                            5U,
                                            53U,
                                            13159U,
                                            7U,
                                            248U}},
                                          {"RAW_RESCALE_L1",
                                           1U,
                                           1024U,
                                           147U,
                                           19U,
                                           145U,
                                           "3de86bf06f2b582df37e00296e87144bd2ef7e6d76660fa2fb3ba88c25200983",
                                           "9ca805b81bc5d2a09b1de3c1843effef339ddf92439474633cea52f393a57fbc",
                                           {8192U,
                                            {8192U, 8184U, 8184U, 8192U},
                                            {8192U, 8184U, 8184U, 8192U},
                                            {8U, 8U, 8U, 8U},
                                            {56U, 56U, 56U, 56U},
                                            {28U, 32U, 53U},
                                            9U,
                                            56U,
                                            14224U,
                                            1U,
                                            254U}},
                                          {"RAW_LONG_START",
                                           1024U,
                                           4096U,
                                           33411U,
                                           4177U,
                                           33409U,
                                           "4e4bc9786c73f7b704fb3fb4193ff3542f87f9e5d860fce0f39c38e248aa63e9",
                                           "67c906a3eff684c3fbeb735f59ba4e675ca4c37a8cb3e19e8a942f5baff4b82d",
                                           {32768U,
                                            {32768U, 32760U, 24576U, 32768U},
                                            {32768U, 32760U, 24576U, 32768U},
                                            {255U, 16811U, 13750U, 24784U},
                                            {118U, 0U, 0U, 0U},
                                            {8513U, 8384U, 16480U},
                                            17U,
                                            51U,
                                            8611U,
                                            25U,
                                            234U}},
                                          {"RAW_MAX_CONSTANT",
                                           1024U,
                                           65536U,
                                           7424U,
                                           928U,
                                           7422U,
                                           "b048619c3d5782b87989a77bd51d818f3854e6730d66902047b00694a63268c5",
                                           "8746919ee89a6294b9cd7fc6aded756465f7e26a7b967011383d9c92e0c7ca90",
                                           {524288U,
                                            {524288U, 524280U, 516096U, 524288U},
                                            {524288U, 524280U, 516096U, 524288U},
                                            {8U, 8U, 8U, 8192U},
                                            {4152U, 4152U, 4080U, 0U},
                                            {1217U, 2513U, 3660U},
                                            12U,
                                            56U,
                                            14208U,
                                            1U,
                                            254U}},
                                          {"RAW_MAX_IID",
                                           1U,
                                           65536U,
                                           530339U,
                                           66293U,
                                           530337U,
                                           "7d6f711826624ebad8b3170ebeeeefebd93517b3e894e3d04969c3a61e3d5f1c",
                                           "d9c62951a4a0d3d98981df907b506204c02a95d9b42e3f12bd7feea0267eb35e",
                                           {524288U,
                                            {524288U, 524280U, 524280U, 524288U},
                                            {524288U, 524280U, 524280U, 524288U},
                                            {255U, 60603U, 60603U, 255U},
                                            {3773U, 154U, 154U, 3773U},
                                            {134338U, 133796U, 262171U},
                                            16U,
                                            56U,
                                            11040U,
                                            19U,
                                            232U}}}};
struct ProbeKat {
    std::string_view id;
    std::uint32_t n;
    std::string_view source;
    std::uint32_t m, iterations;
    lc::Selection selected;
    std::array<lc::Score, 11> rows;
};
constexpr std::array<ProbeKat, 9> probe_kats{
    {{"P_SHORT_256",
      256U,
      "5341e6b2646979a70e57653007a1f310169421ec9bdd9f1a5648f75ade005af1",
      256U,
      0U,
      {{0U, 0U}, 0U},
      {{{1U, 255U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {2U, 254U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {4U, 252U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {8U, 248U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {16U, 240U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {24U, 232U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {32U, 224U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {64U, 192U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {128U, 128U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {256U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {1024U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false}}}},
     {"P_CONSTANT_4096",
      4096U,
      "4fdd600892f7d61608383a6f94b6b68a8630b65c0976dea3f5e410d4c4ff0bbd",
      4096U,
      43497U,
      {{0U, 0U}, 0U},
      {{{1U, 4095U, 16764930U, 16764930U, 16764930U, 16764930U, 65536U, 65536U, 0, false, false, true},
        {2U, 4094U, 16756742U, 16756742U, 16756742U, 16756742U, 65536U, 65536U, 0, false, false, true},
        {4U, 4092U, 16740372U, 16740372U, 16740372U, 16740372U, 65536U, 65536U, 0, false, false, true},
        {8U, 4088U, 16707656U, 16707656U, 16707656U, 16707656U, 65536U, 65536U, 0, false, false, true},
        {16U, 4080U, 16642320U, 16642320U, 16642320U, 16642320U, 65536U, 65536U, 0, false, false, true},
        {24U, 4072U, 16577112U, 16577112U, 16577112U, 16577112U, 65536U, 65536U, 0, false, false, true},
        {32U, 4064U, 16512032U, 16512032U, 16512032U, 16512032U, 65536U, 65536U, 0, false, false, true},
        {64U, 4032U, 16252992U, 16252992U, 16252992U, 16252992U, 65536U, 65536U, 0, false, false, true},
        {128U, 3968U, 15741056U, 15741056U, 15741056U, 15741056U, 65536U, 65536U, 0, false, false, true},
        {256U, 3840U, 14741760U, 14741760U, 14741760U, 14741760U, 65536U, 65536U, 0, false, false, true},
        {1024U, 3072U, 9434112U, 9434112U, 9434112U, 9434112U, 65536U, 65536U, 0, false, false, true}}}},
     {"P_ALT_1024",
      1024U,
      "ad8a94b041456a41ac3bce70fd416aef1980df6568dda8a782b234b518caf72a",
      1024U,
      9705U,
      {{256U, 128U}, 2U},
      {{{1U, 1023U, 522242U, 522242U, 522242U, 1045506U, 65536U, 32735U, 32801, true, false, true},
        {2U, 1022U, 521220U, 521220U, 521220U, 1043462U, 65536U, 32735U, 32801, true, false, true},
        {4U, 1020U, 519180U, 519180U, 519180U, 1039380U, 65536U, 32735U, 32801, true, false, true},
        {8U, 1016U, 515112U, 515112U, 515112U, 1031240U, 65536U, 32735U, 32801, true, false, true},
        {16U, 1008U, 507024U, 507024U, 507024U, 1015056U, 65536U, 32735U, 32801, true, false, true},
        {24U, 1000U, 499000U, 499000U, 499000U, 999000U, 65536U, 32735U, 32801, true, false, true},
        {32U, 992U, 491040U, 491040U, 491040U, 983072U, 65536U, 32734U, 32802, true, false, true},
        {64U, 960U, 459840U, 459840U, 459840U, 920640U, 65536U, 32733U, 32803, true, false, true},
        {128U, 896U, 400512U, 400512U, 400512U, 801920U, 65536U, 32731U, 32805, true, false, true},
        {256U, 768U, 294144U, 294144U, 294144U, 589056U, 65536U, 32725U, 32811, true, false, true},
        {1024U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false}}}},
     {"P_COMPLEMENT_1536",
      1536U,
      "77dafeb81f20e6eed946be9a68efffc0d9f3f1cecf1bf9cc59d127c8980e08a7",
      1536U,
      15337U,
      {{24U, 64U}, 2U},
      {{{1U, 1535U, 11650U, 29650U, 29644U, 2354690U, 25750U, 825U, 24925, true, false, true},
        {2U, 1534U, 11818U, 29626U, 29612U, 2351622U, 26142U, 825U, 25317, true, false, true},
        {4U, 1532U, 11680U, 29568U, 29532U, 2345492U, 25888U, 825U, 25063, true, false, true},
        {8U, 1528U, 11592U, 29448U, 29366U, 2333256U, 25797U, 824U, 24973, true, false, true},
        {16U, 1520U, 11406U, 29106U, 28982U, 2308880U, 25682U, 822U, 24860, true, false, true},
        {24U, 1512U, 14240U, 28784U, 28738U, 2284632U, 32421U, 824U, 31597, true, false, true},
        {32U, 1504U, 11250U, 28536U, 28426U, 2260512U, 25836U, 824U, 25012, true, false, true},
        {64U, 1472U, 10880U, 27202U, 27194U, 2165312U, 26212U, 823U, 25389, true, false, true},
        {128U, 1408U, 9854U, 24968U, 24986U, 1981056U, 25864U, 826U, 25038, true, false, true},
        {256U, 1280U, 8134U, 20610U, 20552U, 1637120U, 25864U, 822U, 25042, true, false, true},
        {1024U, 512U, 1174U, 3088U, 3092U, 261632U, 24915U, 774U, 24141, true, false, true}}}},
     {"P_IID_4096",
      4096U,
      "b25168be09211528f6813e295b6a1f9ba12738f747df0e807fa45a7887126a2c",
      4096U,
      43497U,
      {{0U, 0U}, 0U},
      {{{1U, 4095U, 252U, 65206U, 65204U, 16764930U, 253U, 254U, -1, false, false, true},
        {2U, 4094U, 288U, 65180U, 65162U, 16756742U, 289U, 254U, 35, false, false, true},
        {4U, 4092U, 242U, 65122U, 65094U, 16740372U, 243U, 254U, -11, false, false, true},
        {8U, 4088U, 274U, 64984U, 64984U, 16707656U, 276U, 254U, 22, false, false, true},
        {16U, 4080U, 248U, 64714U, 64774U, 16642320U, 251U, 255U, -4, false, false, true},
        {24U, 4072U, 234U, 64420U, 64524U, 16577112U, 238U, 255U, -17, false, false, true},
        {32U, 4064U, 230U, 64180U, 64264U, 16512032U, 234U, 255U, -21, false, false, true},
        {64U, 4032U, 242U, 63132U, 63268U, 16252992U, 251U, 255U, -4, false, false, true},
        {128U, 3968U, 274U, 61194U, 61238U, 15741056U, 293U, 254U, 39, false, false, true},
        {256U, 3840U, 244U, 57256U, 57556U, 14741760U, 279U, 255U, 24, false, false, true},
        {1024U, 3072U, 144U, 36326U, 36764U, 9434112U, 259U, 255U, 4, false, false, true}}}},
     {"P_DENSE_4096",
      4096U,
      "968d6357ae9bac2d1c75c05da212c3552a2a3932e82e4e2f76103f681d876a39",
      4096U,
      43497U,
      {{1024U, 256U}, 2U},
      {{{1U, 4095U, 356290U, 1043970U, 1043970U, 16764930U, 22366U, 4080U, 18286, true, false, true},
        {2U, 4094U, 372612U, 1043460U, 1043460U, 16756742U, 23402U, 4080U, 19322, true, false, true},
        {4U, 4092U, 438024U, 1042440U, 1042440U, 16740372U, 27537U, 4080U, 23457, true, false, true},
        {8U, 4088U, 715792U, 1040400U, 1040400U, 16707656U, 45088U, 4080U, 41008, true, false, true},
        {16U, 4080U, 387104U, 1036320U, 1036320U, 16642320U, 24480U, 4080U, 20400, true, false, true},
        {24U, 4072U, 449600U, 1032256U, 1032256U, 16577112U, 28544U, 4080U, 24464, true, false, true},
        {32U, 4064U, 512096U, 1028192U, 1028192U, 16512032U, 32640U, 4080U, 28560, true, false, true},
        {64U, 4032U, 1012032U, 1012032U, 1012032U, 16252992U, 65536U, 4080U, 61456, true, false, true},
        {128U, 3968U, 980096U, 980096U, 980096U, 15741056U, 65536U, 4080U, 61456, true, false, true},
        {256U, 3840U, 917760U, 917760U, 917760U, 14741760U, 65536U, 4079U, 61457, true, false, true},
        {1024U, 3072U, 586752U, 586752U, 586752U, 9434112U, 65536U, 4075U, 61461, true, false, true}}}},
     {"P_PHASE_8192_A",
      8192U,
      "5f92c3cd7c21611e186ec2fdc4e9d7166ee8b11d00467bb3df0317380f67bca9",
      4096U,
      43497U,
      {{1024U, 256U}, 2U},
      {{{1U, 4095U, 834360U, 834360U, 834360U, 16764930U, 65536U, 3261U, 62275, true, false, true},
        {2U, 4094U, 833952U, 833952U, 833952U, 16756742U, 65536U, 3261U, 62275, true, false, true},
        {4U, 4092U, 833136U, 833136U, 833136U, 16740372U, 65536U, 3261U, 62275, true, false, true},
        {8U, 4088U, 831504U, 831504U, 831504U, 16707656U, 65536U, 3261U, 62275, true, false, true},
        {16U, 4080U, 828240U, 828240U, 828240U, 16642320U, 65536U, 3261U, 62275, true, false, true},
        {24U, 4072U, 824992U, 824992U, 824992U, 16577112U, 65536U, 3261U, 62275, true, false, true},
        {32U, 4064U, 821744U, 821744U, 821744U, 16512032U, 65536U, 3261U, 62275, true, false, true},
        {64U, 4032U, 808824U, 808824U, 808824U, 16252992U, 65536U, 3261U, 62275, true, false, true},
        {128U, 3968U, 783288U, 783288U, 783288U, 15741056U, 65536U, 3261U, 62275, true, false, true},
        {256U, 3840U, 733440U, 733440U, 733440U, 14741760U, 65536U, 3260U, 62276, true, false, true},
        {1024U, 3072U, 468792U, 468792U, 468792U, 9434112U, 65536U, 3256U, 62280, true, false, true}}}},
     {"P_PHASE_8192_B",
      8192U,
      "6d6f85ac9da229d02fdb8aeb696e81c415e553c0e98f875a9c2c0faea9705b52",
      4096U,
      43497U,
      {{1024U, 256U}, 2U},
      {{{1U, 4095U, 834360U, 834360U, 834360U, 16764930U, 65536U, 3261U, 62275, true, false, true},
        {2U, 4094U, 833952U, 833952U, 833952U, 16756742U, 65536U, 3261U, 62275, true, false, true},
        {4U, 4092U, 833136U, 833136U, 833136U, 16740372U, 65536U, 3261U, 62275, true, false, true},
        {8U, 4088U, 831504U, 831504U, 831504U, 16707656U, 65536U, 3261U, 62275, true, false, true},
        {16U, 4080U, 828240U, 828240U, 828240U, 16642320U, 65536U, 3261U, 62275, true, false, true},
        {24U, 4072U, 824992U, 824992U, 824992U, 16577112U, 65536U, 3261U, 62275, true, false, true},
        {32U, 4064U, 821744U, 821744U, 821744U, 16512032U, 65536U, 3261U, 62275, true, false, true},
        {64U, 4032U, 808824U, 808824U, 808824U, 16252992U, 65536U, 3261U, 62275, true, false, true},
        {128U, 3968U, 783288U, 783288U, 783288U, 15741056U, 65536U, 3261U, 62275, true, false, true},
        {256U, 3840U, 733440U, 733440U, 733440U, 14741760U, 65536U, 3260U, 62276, true, false, true},
        {1024U, 3072U, 468792U, 468792U, 468792U, 9434112U, 65536U, 3256U, 62280, true, false, true}}}},
     {"P_MIN_BOUNDARY_257",
      257U,
      "b798e6ec50e561949f33f7f281da746bb5c71deae004891249c5f5be8b93f978",
      257U,
      256U,
      {{1U, 0U}, 1U},
      {{{1U, 256U, 32512U, 32512U, 32512U, 65280U, 65536U, 32639U, 32897, true, false, true},
        {2U, 255U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {4U, 253U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {8U, 249U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {16U, 241U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {24U, 233U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {32U, 225U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {64U, 193U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {128U, 129U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {256U, 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false},
        {1024U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0, false, true, false}}}}}};
struct ModeKat {
    lc::PriceRow row;
    std::string_view payload, wire;
};
struct OfferKat {
    std::uint32_t old, selected;
    std::size_t count;
    std::string_view wire;
    std::array<ModeKat, 2> modes;
};
constexpr std::array<OfferKat, 9> offer_kats{
    {{320U, 320U, 0U, "", {{{}, {}}}},
     {4160U, 4160U, 0U, "", {{{}, {}}}},
     {1088U,
      171U,
      2U,
      "93710b992978c07fb13b0c7b0c71285b966ee8f3e7fa0f4c7946736b66bdc1cc",
      {{{{256U,
          518U,
          65U,
          109U,
          173U,
          true,
          {8192U,
           {8192U, 8184U, 6144U, 8192U},
           {8192U, 8184U, 6144U, 8192U},
           {15U, 16U, 16U, 2048U},
           {49U, 48U, 32U, 0U},
           {110U, 138U, 236U},
           9U,
           51U,
           12804U,
           1U,
           254U}},
         "765c6a14a9ca84438438e9c053cb07f13149fe53bf05ee909033f6a5cac1e8c9",
         "5f6dea6e38a9f69af8c88d353ce33d66913bfb35b8a0ea6157f77424a6e4f6fe"},
        {{128U,
          501U,
          63U,
          107U,
          171U,
          true,
          {8192U,
           {8192U, 8184U, 7168U, 8192U},
           {8192U, 8184U, 7168U, 8192U},
           {15U, 16U, 16U, 1024U},
           {49U, 48U, 32U, 0U},
           {107U, 142U, 218U},
           8U,
           55U,
           13781U,
           3U,
           252U}},
         "49ce60d8598588246f8bae62a337f8a295e98ea5f4801793ba430e6aedb13e88",
         "93710b992978c07fb13b0c7b0c71285b966ee8f3e7fa0f4c7946736b66bdc1cc"}}}},
     {1600U,
      773U,
      2U,
      "c22d00f8b79eb831d0f893515087dc4140dd58a095ad6cf6e47429e3d3fc64c3",
      {{{{24U,
          5315U,
          665U,
          709U,
          773U,
          true,
          {12288U,
           {12288U, 12280U, 12096U, 12288U},
           {12288U, 12280U, 12096U, 12288U},
           {135U, 752U, 672U, 360U},
           {31U, 0U, 0U, 0U},
           {1372U, 1320U, 2589U},
           11U,
           56U,
           13920U,
           8U,
           249U}},
         "dc66c771d3119b30519ba1ff1f9354b1d590454f59f457a3c9730ca6a4a43c5c",
         "c22d00f8b79eb831d0f893515087dc4140dd58a095ad6cf6e47429e3d3fc64c3"},
        {{64U,
          6157U,
          770U,
          814U,
          878U,
          true,
          {12288U,
           {12288U, 12280U, 11776U, 12288U},
           {12288U, 12280U, 11776U, 12288U},
           {135U, 752U, 748U, 1240U},
           {31U, 0U, 0U, 0U},
           {1639U, 1515U, 2969U},
           11U,
           56U,
           13592U,
           13U,
           243U}},
         "f65e31a04e9b46c8b08d8fd21b57865308d29527e1794c947b9665154cde406a",
         "8072cbac68e3b97e03edfe7f494b956199b769a730eb8498a87ea1f3f4e35db8"}}}},
     {4160U, 4160U, 0U, "", {{{}, {}}}},
     {4160U,
      717U,
      2U,
      "7d48ad2e4160d076bed5d2e451a179393735ae818379f54682d0ab36cf8613f7",
      {{{{1024U,
          6556U,
          820U,
          864U,
          928U,
          true,
          {32768U,
           {32768U, 32760U, 24576U, 32768U},
           {32768U, 32760U, 24576U, 32768U},
           {19U, 224U, 128U, 8192U},
           {237U, 80U, 0U, 0U},
           {1832U, 1470U, 3220U},
           12U,
           51U,
           12804U,
           24U,
           253U}},
         "895900c1d75b68701a57c5e63b5d14436b82d0cbeae126fe11cbfe1a0086af00",
         "1a1ef24978d894a6b7b502630d41db8fd68b5612cec5673e6bfcc384e015ed6d"},
        {{256U,
          4868U,
          609U,
          653U,
          717U,
          true,
          {32768U,
           {32768U, 32760U, 30720U, 32768U},
           {32768U, 32760U, 30720U, 32768U},
           {19U, 224U, 128U, 2048U},
           {237U, 80U, 0U, 0U},
           {1392U, 1043U, 2399U},
           10U,
           56U,
           14112U,
           21U,
           252U}},
         "02d67eff850daf52fd137b26b809582b06a9cf6a43de3390e756fdcde05c2a71",
         "7d48ad2e4160d076bed5d2e451a179393735ae818379f54682d0ab36cf8613f7"}}}},
     {8256U,
      5165U,
      2U,
      "74a7c985f2cdd8fa37f0169f50d5e3bf491d5edbbedd8dbaa2ffd588ffae4924",
      {{{{1024U,
          41209U,
          5152U,
          5196U,
          5260U,
          true,
          {65536U,
           {65536U, 65528U, 57344U, 65536U},
           {65536U, 65528U, 57344U, 65536U},
           {255U, 16849U, 15739U, 42873U},
           {348U, 0U, 0U, 0U},
           {11120U, 11285U, 18770U},
           15U,
           55U,
           12362U,
           1U,
           254U}},
         "733b94056cf70b54dc32e187f24d439cf47ab370c0b996f6f7a3411a1c0027ed",
         "51364731f02c8d3bc90dbfa902c16e5f610cb7f8740530b05da5e21cee6fbd19"},
        {{256U,
          40454U,
          5057U,
          5101U,
          5165U,
          true,
          {65536U,
           {65536U, 65528U, 63488U, 65536U},
           {65536U, 65528U, 63488U, 65536U},
           {255U, 16849U, 16825U, 20581U},
           {348U, 0U, 0U, 0U},
           {10713U, 11171U, 18536U},
           14U,
           56U,
           13536U,
           1U,
           254U}},
         "d06b99968fc1e6955291434b797c2a3dabdb95d003d9a45736f1be38f8ec15d1",
         "74a7c985f2cdd8fa37f0169f50d5e3bf491d5edbbedd8dbaa2ffd588ffae4924"}}}},
     {8256U,
      5168U,
      2U,
      "d754b7d273d8c08f1f67f71fb0ce859f26e1aa4d270e4cebb84b4993e876f014",
      {{{{1024U,
          41221U,
          5153U,
          5197U,
          5261U,
          true,
          {65536U,
           {65536U, 65528U, 57344U, 65536U},
           {65536U, 65528U, 57344U, 65536U},
           {255U, 16849U, 15690U, 42782U},
           {348U, 0U, 0U, 0U},
           {10937U, 11267U, 18983U},
           14U,
           55U,
           12362U,
           1U,
           254U}},
         "364fa44bf7f00516585648230fbb931af90919e961a23b8833c2184fb7f3a7f5",
         "a05ef4c130a54fd32b68887e7aaaf326c76ecab94e688e560a228d9fbea9df5d"},
        {{256U,
          40479U,
          5060U,
          5104U,
          5168U,
          true,
          {65536U,
           {65536U, 65528U, 63488U, 65536U},
           {65536U, 65528U, 63488U, 65536U},
           {255U, 16849U, 16859U, 20535U},
           {348U, 0U, 0U, 0U},
           {10571U, 11106U, 18768U},
           13U,
           56U,
           13536U,
           1U,
           254U}},
         "339c5f2b13506c2c22a452eaecf5b935ab038074e05314e3161e34459b422705",
         "d754b7d273d8c08f1f67f71fb0ce859f26e1aa4d270e4cebb84b4993e876f014"}}}},
     {321U,
      134U,
      1U,
      "247fc4a352fbc6a4d9af644207167ff16b9d9489687a6f6e35769f55c6a5d7ed",
      {{{{1U,
          207U,
          26U,
          70U,
          134U,
          true,
          {2056U,
           {2056U, 2048U, 2048U, 2056U},
           {2056U, 2048U, 2048U, 2056U},
           {15U, 16U, 16U, 15U},
           {1U, 0U, 0U, 1U},
           {39U, 53U, 81U},
           7U,
           56U,
           14224U,
           1U,
           254U}},
         "43335b6d97dd9db3fd1939beaf078d4ba63ad048cebf917d44df7867af71b7b7",
         "247fc4a352fbc6a4d9af644207167ff16b9d9489687a6f6e35769f55c6a5d7ed"},
        {}}}}}};
template <class Fn> void refuses(Fn f, std::string_view expected) {
    bool got = false;
    try {
        f();
    } catch (const lc::Refusal& e) {
        got = std::string_view{e.what()} == expected;
    }
    require(got);
}
void paired(View wire, std::string_view expected) {
    refuses([&] { (void)lc::cold_frame(wire, lc::operation_budget); }, expected);
    refuses([&] { (void)oc::cold_frame(wire, lc::operation_budget); }, expected);
}
void repair(Bytes& w) {
    lc::put32(w, w.size() - 4U, lc::crc32c(View{w}.first(w.size() - 4U)));
}
Bytes change(View wire, std::size_t field, std::uint32_t value) {
    Bytes out(wire.begin(), wire.end());
    lc::put32(out, field, value);
    repair(out);
    return out;
}
void score_controls() {
    auto entry = [](std::uint32_t lag, std::uint32_t d, std::int32_t s) {
        lc::Score r{};
        r.lag = lag;
        r.D = d;
        r.score = s;
        return r;
    };
    auto verify = [](std::span<const lc::Score> rows, lc::Selection expected) {
        require(lc::select_scores(rows) == expected && oc::select(rows) == expected);
    };
    verify(std::array{entry(1U, 255U, 9999), entry(2U, 256U, 511)}, {{0U, 0U}, 0U});
    verify(std::array{entry(1U, 256U, 512), entry(2U, 256U, 511), entry(4U, 255U, 800)}, {{1U, 0U}, 1U});
    verify(std::array{entry(32U, 300U, 1024), entry(4U, 300U, 1024), entry(16U, 300U, 1024)}, {{4U, 16U}, 2U});
    verify(std::array{entry(1U, 256U, 511), entry(24U, 800U, 513), entry(8U, 800U, 900), entry(2U, 800U, 900)},
           {{2U, 8U}, 2U});
    verify(std::array{entry(1024U, 262U, -1), entry(256U, 300U, 0)}, {{0U, 0U}, 0U});
    auto bad = [](std::span<const lc::Score> rows) {
        refuses([&] { (void)lc::select_scores(rows); }, "SCORE_GEOMETRY");
        refuses([&] { (void)oc::select(rows); }, "SCORE_GEOMETRY");
    };
    bad(std::array{entry(1U, 256U, 512), entry(1U, 256U, 513)});
    bad(std::array{entry(17U, 256U, 512)});
    bad(std::array{entry(0U, 256U, 512)});
    bad(std::array{entry(1U, 16773121U, 512)});
    bad(std::array{entry(1U, 256U, 65537)});
    bad(std::array<lc::Score, 12>{});
    // Fractional lag/D/score is not representable in this typed C++ interface.
    static_assert(std::is_integral_v<decltype(lc::Score::lag)> && std::is_integral_v<decltype(lc::Score::D)> &&
                  std::is_integral_v<decltype(lc::Score::score)>);
}
}  // namespace

int main() {
    const std::array<std::uint8_t, 9> crc_kat{49, 50, 51, 52, 53, 54, 55, 56, 57};
    const std::array<std::uint8_t, 3> abc{97, 98, 99};
    require(sha({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    require(sha(abc) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    require(lc::crc32c(crc_kat) == 0xe3069283U && oc::detail::crc(crc_kat) == 0xe3069283U);
    std::uint64_t raw_bytes = 0U;
    for (std::size_t i = 0U; i < raw_kats.size(); ++i) {
        const auto& k = raw_kats[i];
        const auto x = raw_source(i);
        raw_bytes += x.size();
        require(x.size() == k.n && sha(x) == k.source);
        auto a = lc::encode_raw(x, k.lag, k.bytes);
        auto b = oc::encode_raw(x, k.lag, k.bytes);
        require(a.retained && b.retained && a.bits == k.bits && b.bits == k.bits && a.bytes == k.bytes &&
                b.bytes == k.bytes);
        require(a.work == k.work && b.work == k.work && a.payload == b.payload && sha(a.payload) == k.payload);
        const auto d = lc::decode_raw(b.payload, b.bits, k.n, k.lag);
        const auto e = oc::decode_raw(a.payload, a.bits, k.n, k.lag);
        require(d.source == x && e.source == x && d.work == k.work && e.work == k.work && d.read == k.read &&
                e.read == k.read);
        const auto count = lc::encode_raw(x, k.lag, 0U);
        require(!count.retained && count.payload.empty() && count.bits == k.bits && count.work == k.work);
        const auto short_count = oc::encode_raw(x, k.lag, k.bytes - 1U);
        require(!short_count.retained && short_count.payload.empty() && short_count.bits == k.bits &&
                short_count.work == k.work);
    }
    score_controls();
    unsigned offered = 0U, wins = 0U;
    std::uint64_t directed_bytes = 0U;
    Bytes first, padded;
    lc::Scan phase_scan{};
    for (std::size_t i = 0U; i < probe_kats.size(); ++i) {
        const auto& p = probe_kats[i];
        const auto& k = offer_kats[i];
        const auto x = probe_source(i);
        directed_bytes += x.size();
        require(x.size() == p.n && sha(x) == p.source);
        const auto scan = lc::probe(x), independent = oc::probe(x);
        require(scan == independent && scan.m == p.m && scan.iterations == p.iterations &&
                scan.selected == p.selected && scan.rows == p.rows);
        if (i == 6U)
            phase_scan = scan;
        if (i == 7U)
            require(scan == phase_scan);
        const auto a = lc::compare(x, k.old, lc::operation_budget);
        const auto b = oc::compare(x, k.old, lc::operation_budget);
        require(a.screen == scan && b.screen == scan && a.count == k.count && b.count == k.count && a.rows == b.rows &&
                a.selectedComplete == k.selected && b.selectedComplete == k.selected && a.wire == b.wire);
        if (k.wire.empty())
            require(a.wire.empty());
        else {
            ++wins;
            require(sha(a.wire) == k.wire);
            auto decoded = oc::cold_frame(a.wire, lc::operation_budget);
            require(decoded.source == x && lc::cold_frame(b.wire, lc::operation_budget).source == x);
            if (first.empty())
                first = a.wire;
            if (padded.empty() && lc::read32(a.wire, 24U) % 8U != 0U)
                padded = a.wire;
        }
        for (std::size_t j = 0U; j < k.count; ++j) {
            const auto& m = k.modes[j];
            require(a.rows[j] == m.row);
            if (!m.row.offered)
                continue;
            ++offered;
            const auto a_raw = lc::encode_raw(x, m.row.lag, m.row.payloadBytes);
            const auto b_raw = oc::encode_raw(x, m.row.lag, m.row.payloadBytes);
            const auto wa = lc::pack(x, a_raw), wb = oc::pack(x, b_raw);
            require(a_raw.payload == b_raw.payload && sha(a_raw.payload) == m.payload && wa == wb && sha(wa) == m.wire);
            require(lc::cold_frame(wb, lc::operation_budget).source == x &&
                    oc::cold_frame(wa, lc::operation_budget).source == x);
        }
    }
    require(wins == 6U && offered == 11U && first.size() == 107U && !padded.empty());
    const auto source = probe_source(2U);
    // Forged public Raw metadata must refuse before any body allocation or
    // unbounded copy. All vectors below are tiny, never a giant payload.
    const auto canonical = lc::encode_raw(source, 128U, 63U);
    require(canonical.retained && canonical.bits == 501U);
    auto pack_refuses = [&](View input, const lc::Raw& raw, std::string_view label) {
        refuses([&] { (void)lc::pack(input, raw); }, label);
        refuses([&] { (void)oc::pack(input, raw); }, label);
    };
    pack_refuses({}, canonical, "FRAME_GEOMETRY");
    const Bytes oversize(65537U, 0U);
    pack_refuses(oversize, canonical, "FRAME_GEOMETRY");
    auto forged = canonical;
    forged.lag = 17U;
    pack_refuses(source, forged, "FRAME_PROFILE");
    forged = canonical;
    forged.lag = 1024U;
    pack_refuses(source, forged, "FRAME_GEOMETRY");
    forged = canonical;
    forged.bits = 33U;
    pack_refuses(source, forged, "FRAME_GEOMETRY");
    forged = canonical;
    forged.bits = 80U * static_cast<std::uint32_t>(source.size()) + 35U;
    pack_refuses(source, forged, "FRAME_GEOMETRY");
    forged = canonical;
    forged.bytes = UINT32_MAX;
    pack_refuses(source, forged, "FRAME_GEOMETRY");
    forged = canonical;
    ++forged.bytes;
    pack_refuses(source, forged, "FRAME_GEOMETRY");
    forged = canonical;
    forged.payload.pop_back();
    pack_refuses(source, forged, "FRAME_GEOMETRY");
    forged = canonical;
    forged.retained = false;
    pack_refuses(source, forged, "FRAME_STRICT");
    forged = canonical;
    forged.lag = 1U;
    forged.bytes = 213U;
    forged.bits = 1704U;
    forged.payload.assign(213U, 0U);
    pack_refuses(View{source}.first(257U), forged, "FRAME_STRICT");
    forged = canonical;
    auto bad_bit = forged.bits - 1U;
    forged.payload[bad_bit / 8U] ^= static_cast<std::uint8_t>(1U << (7U - bad_bit % 8U));
    pack_refuses(source, forged, "FRAME_SUFFIX");
    forged = canonical;
    bad_bit = forged.bits;
    forged.payload[bad_bit / 8U] ^= static_cast<std::uint8_t>(1U << (7U - bad_bit % 8U));
    pack_refuses(source, forged, "FRAME_PAD");
    for (std::uint32_t old : {170U, 171U, 172U}) {
        auto a = lc::compare(source, old, lc::operation_budget), b = oc::compare(source, old, lc::operation_budget);
        require(a.wire == b.wire && a.rows == b.rows && a.selectedComplete == (old == 172U ? 171U : old));
        require(old == 172U ? a.wire == first : a.wire.empty());
    }
    auto bad = first;
    bad[0] ^= 1U;
    paired(bad, "FRAME_MARKER");
    paired(change(first, 8U, 2U), "FRAME_PROFILE");
    paired(change(first, 12U, 17U), "FRAME_PROFILE");
    paired(change(first, 32U, 2U), "FRAME_PROFILE");
    paired(change(first, 36U, 1U), "FRAME_PROFILE");
    paired(change(first, 16U, 0U), "FRAME_GEOMETRY");
    paired(change(first, 16U, 65537U), "FRAME_GEOMETRY");
    paired(change(first, 20U, lc::read32(first, 20U) + 1U), "FRAME_GEOMETRY");
    paired(change(first, 24U, 33U), "FRAME_GEOMETRY");
    paired(change(first, 24U, 80U * static_cast<std::uint32_t>(source.size()) + 35U), "FRAME_GEOMETRY");
    bad = first;
    bad.back() ^= 1U;
    paired(bad, "FRAME_CRC");
    paired(change(first, 28U, lc::read32(first, 28U) ^ 1U), "SOURCE_CRC");
    bad = first;
    auto pos = lc::read32(first, 24U) - 1U;
    bad[40U + pos / 8U] ^= static_cast<std::uint8_t>(1U << (7U - pos % 8U));
    repair(bad);
    paired(bad, "FRAME_SUFFIX");
    bad = padded;
    pos = lc::read32(bad, 24U);
    bad[40U + pos / 8U] ^= static_cast<std::uint8_t>(1U << (7U - pos % 8U));
    repair(bad);
    paired(bad, "FRAME_PAD");
    bad = first;
    bad.push_back(0U);
    paired(bad, "FRAME_GEOMETRY");
    paired(View{first}.first(first.size() - 1U), "FRAME_GEOMETRY");
    const auto wrong = lc::encode_raw(source, 1U, static_cast<std::uint32_t>(source.size() - 45U));
    paired(lc::pack(source, wrong), "FRAME_PROBE");
    for (std::uint32_t old : {64U, static_cast<std::uint32_t>(source.size() + 65U)}) {
        refuses([&] { (void)lc::compare(source, old, lc::operation_budget); }, "INCUMBENT");
        refuses([&] { (void)oc::compare(source, old, lc::operation_budget); }, "INCUMBENT");
    }
    auto other = source;
    other.back() ^= 1U;
    const auto alt = lc::compare(other, static_cast<std::uint32_t>(other.size() + 64U), lc::operation_budget);
    require(!alt.wire.empty() && oc::cold_frame(alt.wire, lc::operation_budget).source == other && other != source);
    require(sha(other) == "c889101a204aaab5b35b9d57d073247caf8b36c8a719831df0c85f562872e36e" &&
            sha(alt.wire) == "18546b5c7e6df2d60c4d89ae8cf801fba4208f6cff33ff180b7a047ab350ddda");
    lc::Offer destination{};
    // Only a valid sized object representation is offered. The destination
    // remains untouched and no source byte is read before alias rejection.
    static_assert(std::is_same_v<std::uint8_t, unsigned char>);
    static_assert(sizeof(lc::Offer) <= lc::max_n);
    const auto offer_repr = std::as_bytes(std::span<lc::Offer, 1>{&destination, 1U});
    const View offer_alias{reinterpret_cast<const std::uint8_t*>(offer_repr.data()), offer_repr.size()};
    refuses([&] { lc::publish_offer(offer_alias, 65U, lc::operation_budget, destination); }, "ALIAS");
    require(destination.wire.empty() && destination.count == 0U && destination.selectedComplete == 0U);
    Bytes alias_restore{};
    const auto restore_repr = std::as_bytes(std::span<Bytes, 1>{&alias_restore, 1U});
    const View restore_alias{reinterpret_cast<const std::uint8_t*>(restore_repr.data()), restore_repr.size()};
    refuses([&] { lc::publish_restore(restore_alias, lc::operation_budget, alias_restore); }, "ALIAS");
    require(alias_restore.empty() && alias_restore.capacity() == 0U);
    std::atomic_bool cancelled{true};
    refuses([&] { lc::publish_offer(source, 1088U, lc::operation_budget, destination, &cancelled); }, "CANCELLED");
    require(destination.wire.empty() && destination.count == 0U && destination.selectedComplete == 0U);
    refuses([&] { lc::publish_offer(source, 1088U, lc::operation_budget - 1U, destination); }, "QUOTA");
    require(destination.wire.empty() && destination.count == 0U);
    destination.selectedComplete = 7U;
    refuses([&] { lc::publish_offer(source, 1088U, lc::operation_budget, destination); }, "DIRTY");
    require(destination.selectedComplete == 7U && destination.wire.empty());
    destination = {};
    lc::publish_offer(source, 1088U, lc::operation_budget, destination);
    require(destination.wire == first);
    Bytes restored{7U, 8U, 9U};
    refuses([&] { lc::publish_restore(restored, lc::operation_budget, restored); }, "DIRTY");
    require(restored == Bytes({7U, 8U, 9U}));
    restored = {};
    Bytes{}.swap(restored);
    refuses([&] { lc::publish_restore(first, lc::operation_budget - 1U, restored); }, "QUOTA");
    refuses([&] { lc::publish_restore(first, lc::operation_budget, restored, &cancelled); }, "CANCELLED");
    require(restored.empty());
    lc::publish_restore(first, lc::operation_budget, restored);
    require(restored == source);
    std::cout
        << "RAM_T21_LC_DIRECTED_OK raw=8 raw_bytes=" << raw_bytes << " probe=9 probe_bytes=" << directed_bytes
        << " score=5 score_refused=6 strict=" << wins << " nooffer=3 offered=" << offered
        << " frame_refused=17 pack_refused=13 incumbent_refused=2 price=3 dirty_quota_cancel=6 object_alias=2 checks="
        << checks << " model=783870 budget=1247742 held12=NO full_old=NO corpus=NO device=NO\n";
}
