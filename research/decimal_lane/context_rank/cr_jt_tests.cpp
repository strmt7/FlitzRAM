#include "cr_jt_reference.hpp"
#include "cr_jt_oracle.hpp"
#include <bit>
#include <cstdio>
#include <iostream>
#include <source_location>
#include <string>
#include <string_view>

namespace {
namespace jt = flitz::research::cr_joint_tail;
namespace jo = jt::oracle;
using jt::Bytes;
using jt::View;
std::uint32_t checks = 0U, phase = 0U, ordinal = 0U, refusal = 0U;
void check(bool good, const std::source_location where = std::source_location::current()) {
    ++checks;
    if (!good) {
        (void)std::fprintf(stderr, "CR_JT_DIAGNOSTIC phase=%u ordinal=%u refusal=%u line=%u checks=%u\n",
                           static_cast<unsigned>(phase), static_cast<unsigned>(ordinal), static_cast<unsigned>(refusal),
                           static_cast<unsigned>(where.line()), static_cast<unsigned>(checks));
        throw std::runtime_error("CR-JT directed fixture mismatch");
    }
}
// Exact test SHA donor from already maintained original CR-JL fixture, no new model dependency.
// Test-only compact SHA-256 using the standard fixed constants and big-endian
// message schedule; no model code or external backend dependency.
[[nodiscard]] std::string sha256(View input) {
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
struct Spec {
    std::uint32_t c, kind, seed, n, m, tail_bits, bytes, bits;
    jt::Work work;
    std::array<std::string_view, 5U> identity;
    std::string_view sha;
};
constexpr std::array<Spec, 10U> specs{{{1U,
                                        0U,
                                        0U,
                                        5U,
                                        1U,
                                        0U,
                                        6U,
                                        41U,
                                        {0U,
                                         0U,
                                         1U,
                                         7U,
                                         0U,
                                         {{7U, 7U, 7U, 5U, 0U, 0U, 0U, 0U}},
                                         {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                         7U,
                                         1U,
                                         2048U,
                                         2048U},
                                        {{"47dc540c94ceb704a23875c11273e16bb0b8a87aed84de911f2133568115f254",
                                          "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
                                          "ef6cbd2161eaea7943ce8693b9824d23d1793ffb1c0fca05b600d3899b44c977",
                                          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                          "26e932d7918278fb621172cc61dee1659b87da039613f6212f4959d013f243cd"}},
                                        "195a1fe3f7f0eee51cbd202a89a57e260b83eaa551498cbad76cb86ef0e4b401"},
                                       {29U,
                                        1U,
                                        0U,
                                        264U,
                                        64U,
                                        120U,
                                        39U,
                                        312U,
                                        {4U,
                                         8U,
                                         17U,
                                         171U,
                                         120U,
                                         {{171U, 171U, 171U, 85U, 120U, 120U, 120U, 120U}},
                                         {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                         278U,
                                         6U,
                                         432U,
                                         3680U},
                                        {{"6f58a262fd86fa5f46135c3e10b2215bd89b9657d7d318518efe3f6190b4af82",
                                          "c7f3f0da0dbc901cabbed6dd3a4b60c88dfc9d0cfaa168bcc3072bff173eb902",
                                          "d09bea65dff48928a14b79741de3274b646f55ac898b71a66fa3eae2d9facd77",
                                          "532e16f76dd3bd5eeb0a3b468f65dfa4dada1a7677b83bf6c9d514e62ac2c95a",
                                          "6dc515c3d7fb11782ddd4dbf82e31dba6d32d09425a478ef5ede391030d620a2"}},
                                        "fa682897d0fc4ef114e4c9e933fc377b075a8c4659856bdf0d697b6fc303c0e7"},
                                       {1024U,
                                        2U,
                                        0U,
                                        29960U,
                                        6408U,
                                        0U,
                                        342U,
                                        2736U,
                                        {344U,
                                         680U,
                                         0U,
                                         4432U,
                                         0U,
                                         {{4432U, 4432U, 4432U, 0U, 0U, 0U, 0U, 0U}},
                                         {{1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                         2702U,
                                         10U,
                                         350U,
                                         4050U},
                                        {{"4a09d9df7f36c4f3071b9ab9d8c79a4c25bb7abe184d87d88d6ad26ebfc6cc9a",
                                          "877dc42e5fc5c17d1934dd55b9039143412a0e190fec75f817386228587d48f0",
                                          "573fd0f90e6b512ec0ebc7af475626e4cdf1519137f5e8ce9b588c751037cf53",
                                          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                          "ce625817bf79d97c9fde289a90480e40566634325aec6f5a6770858ad6bf9a99"}},
                                        "2d3a0c3190c3bfa853cd96573f31734c0d804e4d2de108ed8b072460734a4749"},
                                       {1024U,
                                        3U,
                                        0U,
                                        11272U,
                                        3592U,
                                        6944U,
                                        1119U,
                                        8950U,
                                        {0U,
                                         0U,
                                         1024U,
                                         7168U,
                                         6944U,
                                         {{7168U, 7168U, 7168U, 5120U, 6944U, 6944U, 6944U, 6944U}},
                                         {{3U, 3U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                         8916U,
                                         11U,
                                         5U,
                                         4003U},
                                        {{"1368e6cfb1fa2c2ffec9ff2543a1702e163547be0438ee30c985a8e4d2cbbf91",
                                          "6343ef09fc51eb9b677e33a370bb353be8f2b9e8ed570aa137cd6505f268cbf5",
                                          "1d2594352cd6c3c7394226e6a1bf4d0ed1d2dd8f6904daa25bb278820c5f590d",
                                          "ab1f7ebb73b398aa896054c23a6792b0f91b9bfc1e894b91453eb0c184b31473",
                                          "e32d3476cd295e736b2e041667d5280cb4d1b1617fce4000d81f25571ff73cd9"}},
                                        "c4c8c0b838c93a7a2a072f67edcf2e32f16dcdb26ed35a21596652f6048d6342"},
                                       {768U,
                                        4U,
                                        0U,
                                        27464U,
                                        6152U,
                                        4200U,
                                        927U,
                                        7414U,
                                        {86U,
                                         86U,
                                         596U,
                                         4860U,
                                         4200U,
                                         {{4860U, 4860U, 4860U, 2980U, 4200U, 4200U, 4200U, 4200U}},
                                         {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                         7380U,
                                         10U,
                                         214U,
                                         3916U},
                                        {{"9f40c70215081ff435109a90247a6fb5a7f568456a1ea005c9311c1deb1aef27",
                                          "ba7cad579b913872e11eb9d4bd2e22627a846b29d4f7bc926a1a8cfc4b18f3d9",
                                          "d14a971932670d6a575e7c771833cb53208caa0dcc7345ee1ad8688f1ff1f4df",
                                          "9c9b1ce56e4cf5e934ff162dcc3b73057c31e0d3ea4805ff18fe4e3a730fd860",
                                          "bc9790cb182b94c0810e26802e610240d6f81ceca2635282c29b13d6644f5a61"}},
                                        "095158f08f00e633ef7b3de9df59efabcd1f7da08f3509fd3cd2ccba4e2f51a8"},
                                       {2048U,
                                        5U,
                                        2772376727U,
                                        18523U,
                                        3164U,
                                        8245U,
                                        2325U,
                                        18600U,
                                        {287U,
                                         568U,
                                         1193U,
                                         12052U,
                                         8245U,
                                         {{12052U, 12052U, 12052U, 5965U, 8245U, 8245U, 8245U, 8245U}},
                                         {{7U, 2U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                         18566U,
                                         12U,
                                         308U,
                                         3944U},
                                        {{"d47b1313c9774795868c9b89775ac478cd6ac1ca308774e74eec853fae836513",
                                          "af29db0e6e1961292dd7f90eddbed09fa8e9ed82bdc2465e497a93f3b24199c5",
                                          "ab261cc2b5078acd60a690f3b22fda666f764f7a307fb280fe95656e8be77169",
                                          "51453e8e4721f85475bc9e717a9774b0086616933e07f70621ae103fc4352116",
                                          "18cd86d7337717d2a4633a814a060a0551d0667c0cbbbc5331d5d17a943c33fe"}},
                                        "49c98803bbd6de01b7b0b7b0f025706e05cbaf67554554fa520694321a9f8e31"},
                                       {16383U,
                                        6U,
                                        0U,
                                        65536U,
                                        4U,
                                        245745U,
                                        25037U,
                                        200296U,
                                        {0U,
                                         0U,
                                         16383U,
                                         114681U,
                                         245745U,
                                         {{114681U, 114681U, 114681U, 81915U, 245745U, 245745U, 245745U, 245745U}},
                                         {{217U, 217U, 217U, 155U, 465U, 451U, 450U, 465U}},
                                         200262U,
                                         15U,
                                         4U,
                                         4091U},
                                        {{"7ed8e238ae1265b3dc9902587fc0e6286a9507c4e3a74258a3d0743a2705b302",
                                          "769701cab3315c81d4c0c68c0f9822a363a1a7b30d73d222ee038170482befc9",
                                          "be0b0612803532dec0cc931c98cb261d07136512a88d30bf83d4d3c35de469b6",
                                          "7f3a72e36312da073721cb6ef34bc991b1d3bdbd6eadf7c2642c0533ea09594d",
                                          "bd7ea6447fa2c550009cb6567f0fdfc8a49bf5648539da13aa2aed706d8b8dd1"}},
                                        "212e0d4abc7b6d23c1cb127d1666b6609ed444b7ce5deca212f48c527f14b8f8"},
                                       {16383U,
                                        7U,
                                        0U,
                                        65536U,
                                        4U,
                                        0U,
                                        6278U,
                                        50222U,
                                        {5463U,
                                         10920U,
                                         0U,
                                         70989U,
                                         0U,
                                         {{70989U, 70989U, 70989U, 0U, 0U, 0U, 0U, 0U}},
                                         {{122U, 110U, 122U, 0U, 0U, 0U, 0U, 0U}},
                                         50188U,
                                         17U,
                                         969U,
                                         4091U},
                                        {{"7ed8e238ae1265b3dc9902587fc0e6286a9507c4e3a74258a3d0743a2705b302",
                                          "769701cab3315c81d4c0c68c0f9822a363a1a7b30d73d222ee038170482befc9",
                                          "3b909e6da78e28eef6b6e0be421137c97f0de92aea94bb75622634480d89e99e",
                                          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                          "bd7ea6447fa2c550009cb6567f0fdfc8a49bf5648539da13aa2aed706d8b8dd1"}},
                                        "dbc5f5792b95f1a056fcefe8faf9d7ac37c7f6c2256e48ce0b385d4c8c020909"},
                                       {512U,
                                        8U,
                                        0U,
                                        2561U,
                                        513U,
                                        3079U,
                                        676U,
                                        5405U,
                                        {25U,
                                         49U,
                                         438U,
                                         3386U,
                                         3079U,
                                         {{3386U, 3386U, 3386U, 2190U, 3079U, 3079U, 3079U, 3079U}},
                                         {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                         5371U,
                                         10U,
                                         150U,
                                         3982U},
                                        {{"d76036ad13c8a84b7614234d455f5f66b29cd8d8780c75256f2e8a50799838e8",
                                          "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef",
                                          "fd32a3db24d91ed93377c1ffb497b3f53c47639b317a6aabed547d0bf8959512",
                                          "6762a4ebacff97d9f9474e3479ecaace569477cf366bb55ee8f896985ec0dae2",
                                          "e09a7a7b33d3f9bbb39700e4968134793de13ed2011a4ac2e6437963164cbfc4"}},
                                        "3ee94b142803a8f3a0037ae2c798b1d143f85eb1c0ba12be0526c6ece4786a18"},
                                       {512U,
                                        9U,
                                        0U,
                                        15609U,
                                        3846U,
                                        3079U,
                                        653U,
                                        5223U,
                                        {25U,
                                         49U,
                                         438U,
                                         3386U,
                                         3079U,
                                         {{3386U, 3386U, 3386U, 2190U, 3079U, 3079U, 3079U, 3079U}},
                                         {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                         5189U,
                                         11U,
                                         126U,
                                         3958U},
                                        {{"71e517c44f039e8063a14c10599a911fdb5937d3fd56855b58f04a8b914fc1fd",
                                          "99a4a36d4dbe073fefdf6696b9a7e0a9e977f9779d195f8f549dff4b444a5e58",
                                          "fd32a3db24d91ed93377c1ffb497b3f53c47639b317a6aabed547d0bf8959512",
                                          "6762a4ebacff97d9f9474e3479ecaace569477cf366bb55ee8f896985ec0dae2",
                                          "a090a2c213fc8aa7caccda4ff501cc496ac0e480b707cae37f5d97981616a587"}},
                                        "6060a2c031e3b87bffd5df7d6890680c081e15e50166e9ccd4391e4e8ced035d"}}};
struct Fixture {
    std::size_t n{}, m{};
    Bytes control, length, tags, tail, schedule;
    std::uint32_t bits{};
    [[nodiscard]] jt::Shape geometry() const {
        return {n, tags.size(), m, control, length};
    }
    [[nodiscard]] jt::Raw raw() const {
        return {tags, tail, bits};
    }
};
void little(Bytes& out, std::uint32_t v) {
    for (unsigned j = 0U; j < 4U; ++j)
        out.push_back(static_cast<std::uint8_t>(v >> (8U * j)));
}
void varint(Bytes& out, std::uint32_t v) {
    while (v >= 128U) {
        out.push_back(static_cast<std::uint8_t>((v & 127U) | 128U));
        v >>= 7U;
    }
    out.push_back(static_cast<std::uint8_t>(v));
}
Fixture generate(Spec s) {
    Fixture f;
    f.length.resize(2U * s.c);
    std::uint32_t state = s.seed;
    const auto rnd = [&]() {
        state ^= state << 13U;
        state ^= state >> 17U;
        state ^= state << 5U;
        return state;
    };
    constexpr std::array<std::uint32_t, 4U> r2{0U, 1U, 7U, 17U}, l2{4U, 8U, 16U, 64U}, r4{0U, 2U, 9U, 21U},
        l4{4U, 9U, 31U, 67U};
    for (std::uint32_t i = 0U; i < s.c; ++i) {
        std::uint32_t r = 0U, l = 4U, t = 12U, v = 0U;
        const auto low = [&](std::uint32_t x) {
            const auto w = t >= 12U ? t - 12U : 0U;
            return w > 1U ? x & ((1U << (w - 1U)) - 1U) : 0U;
        };
        switch (s.kind) {
        case 0U:
            r = 1U;
            break;
        case 1U:
            r = i == 0U ? 1U : i % 5U;
            l = 4U + i % 7U;
            t = i;
            v = low(((i + 3U) * 0x9e37U) ^ 0x5a5aU);
            break;
        case 2U:
            r = i == 0U ? 1U : r2[i % 4U];
            l = l2[(i / 4U) % 4U];
            t = i % 12U;
            break;
        case 3U:
            r = i == 0U ? 1U : i % 8U;
            l = 4U + i % 8U;
            t = 12U + (i / 8U) % 17U;
            v = low(((i / 4U + 1U) * 17U) ^ ((i % 4U) * 3U));
            break;
        case 4U:
            r = i == 0U ? 1U : r4[i % 4U];
            l = l4[(i / 4U) % 4U];
            t = i % 9U == 0U ? i % 4U : i % 9U == 1U ? 4U + i % 8U : 12U + (i * 7U + 3U) % 17U;
            v = low(((i + 1U) * 0x45d9U) ^ ((i % 3U) * 31U));
            break;
        case 5U:
            r = i == 0U ? 1U : rnd() % 4U;
            l = 4U + rnd() % 8U;
            t = rnd() % 29U;
            v = t >= 14U ? low(rnd()) : 0U;
            break;
        case 6U:
        case 7U:
            r = i == 0U ? 1U : 0U;
            t = s.kind == 6U ? 28U : i % 12U;
            v = s.kind == 6U ? ((i + 1U) * 0x9e37U) & 32767U : 0U;
            break;
        case 8U:
        case 9U:
            t = i % 7U == 0U ? i % 12U : 12U + (i / 5U) % 17U;
            v = low(((i + 1U) * 0x9e37U) ^ (i >> 3U));
            if (s.kind == 8U) {
                r = 1U;
                l = 4U;
            } else {
                r = i == 0U ? 1U : r4[(t + i) % 4U];
                l = l4[(t + i / 7U) % 4U];
            }
            break;
        default:
            check(false);
        }
        check(i != 0U || r > 0U);
        f.n += r + l;
        f.m += r;
        f.tags.push_back(static_cast<std::uint8_t>(t));
        varint(f.control, r);
        f.length[i] = static_cast<std::uint8_t>((l - 4U) & 255U);
        f.length[s.c + i] = static_cast<std::uint8_t>((l - 4U) >> 8U);
        little(f.schedule, r);
        little(f.schedule, l);
        const auto q = t >= 14U ? t - 13U : 0U;
        check(t <= 28U && v < (1U << q));
        for (auto j = q; j > 0U; --j) {
            if (f.bits % 8U == 0U)
                f.tail.push_back(0U);
            f.tail.back() = static_cast<std::uint8_t>(f.tail.back() | (((v >> (j - 1U)) & 1U) << (7U - f.bits % 8U)));
            ++f.bits;
        }
    }
    const std::uint32_t final = s.kind == 0U                   ? 0U
                                : s.kind == 6U || s.kind == 7U ? 3U
                                : s.kind == 8U || s.kind == 9U ? 1U
                                                               : 7U;
    varint(f.control, final);
    little(f.schedule, final);
    f.n += final;
    f.m += final;
    return f;
}
void core() {
    phase = 1U;
    std::uint64_t total_logical = 0U, total_phrases = 0U, total_payload = 0U, total_decisions = 0U, total_tail = 0U,
                  total_renorm = 0U;
    Bytes prior;
    for (const auto& s : specs) {
        ++ordinal;
        const auto f = generate(s);
        check(f.n == s.n && f.m == s.m && f.bits == s.tail_bits);
        const std::array<View, 5U> inputs{f.control, f.length, f.tags, f.tail, f.schedule};
        for (std::size_t j = 0U; j < inputs.size(); ++j)
            check(sha256(inputs[j]) == s.identity[j]);
        const auto a = jt::encode(f.geometry(), f.raw(), jt::kMaxWire),
                   b = jo::encode(f.geometry(), f.raw(), jt::kMaxWire);
        check(a && b && a->payload == b->payload && a->bits == b->bits && a->work == b->work);
        check(a->payload.size() == s.bytes && a->bits == s.bits && a->work == s.work && sha256(a->payload) == s.sha);
        const auto x = jt::decode(f.geometry(), a->payload, a->bits), y = jo::decode(f.geometry(), b->payload, b->bits);
        for (const auto* d : {&x, &y})
            check(d->tags == f.tags && d->tail == f.tail && d->tail_bits == f.bits && d->read_bits == a->bits - 2U &&
                  d->work == s.work);
        check(!jt::encode(f.geometry(), f.raw(), s.bytes - 1U) && !jo::encode(f.geometry(), f.raw(), s.bytes - 1U));
        for (auto cap : {s.bytes, s.bytes + 1U}) {
            const auto u = jt::encode(f.geometry(), f.raw(), cap), v = jo::encode(f.geometry(), f.raw(), cap);
            check(u && v && u->payload == a->payload && v->payload == a->payload && u->bits == a->bits &&
                  v->bits == a->bits);
        }
        for (auto incumbent : {s.bytes - 1U, s.bytes, s.bytes + 1U})
            check((s.bytes < incumbent) == (incumbent == s.bytes + 1U));
        if (ordinal == 9U)
            prior = a->payload;
        if (ordinal == 10U)
            check(prior != a->payload);
        total_logical += s.n;
        total_phrases += s.c;
        total_payload += s.bytes;
        total_decisions += s.work.tag_decisions;
        total_tail += s.work.tail_decisions;
        total_renorm += s.work.renorm;
    }
    check(total_logical == 236730U && total_phrases == 38684U && total_payload == 37402U &&
          total_decisions == 221132U && total_tail == 271412U && total_renorm == 298859U);
}

template <class A, class B> void both(jt::Fault expect, A&& a, B&& b) {
    ++refusal;
    bool x = false, y = false;
    try {
        a();
    } catch (const jt::Hold& e) {
        x = e.why() == expect;
    }
    try {
        b();
    } catch (const jt::Hold& e) {
        y = e.why() == expect;
    }
    check(x && y);
}
void malformed() {
    phase = 2U;
    ordinal = 0U;
    refusal = 0U;
    const auto base = generate(specs[0]), pad = generate(specs[1]);
    const auto shape = base.geometry();
    const auto packet = jt::encode(shape, base.raw(), jt::kMaxWire);
    check(packet.has_value());
    auto shape_control = [&](jt::Shape g, jt::Fault f) {
        both(
            f, [&] { (void)jt::encode(g, base.raw(), jt::kMaxWire); },
            [&] { (void)jo::encode(g, base.raw(), jt::kMaxWire); });
        both(
            f, [&] { (void)jt::decode(g, packet->payload, packet->bits); },
            [&] { (void)jo::decode(g, packet->payload, packet->bits); });
    };
    for (auto n : {4U, 65537U}) {
        auto g = shape;
        g.logical = n;
        shape_control(g, jt::Fault::geometry);
    }
    for (auto n : {0U, 16384U}) {
        auto g = shape;
        g.phrases = n;
        shape_control(g, jt::Fault::geometry);
    }
    for (auto n : {0U, 2U}) {
        auto g = shape;
        g.literals = n;
        shape_control(g, jt::Fault::geometry);
    }
    auto control = [&](Bytes x, jt::Fault f) {
        auto g = shape;
        g.control = x;
        shape_control(g, f);
    };
    auto length = [&](Bytes x, jt::Fault f) {
        auto g = shape;
        g.length = x;
        shape_control(g, f);
    };
    control({1U}, jt::Fault::shape_extent);
    control({1U, 0U, 0U, 0U, 0U, 0U, 0U}, jt::Fault::shape_extent);
    length({0U}, jt::Fault::shape_extent);
    length({0U, 0U, 0U}, jt::Fault::shape_extent);
    control({1U, 128U}, jt::Fault::control);
    control({129U, 128U, 128U, 0U, 0U}, jt::Fault::control);
    control({129U, 0U, 0U}, jt::Fault::control_canonical);
    control({0U, 1U}, jt::Fault::prefix);
    control({2U, 0U}, jt::Fault::coverage);
    length({1U, 0U}, jt::Fault::coverage);
    control({1U, 0U, 0U}, jt::Fault::control_trailing);
    {
        auto g = shape;
        g.logical = 6U;
        shape_control(g, jt::Fault::coverage);
    }
    auto raw_control = [&](jt::Shape g, jt::Raw v, jt::Fault f) {
        both(f, [&] { (void)jt::encode(g, v, jt::kMaxWire); }, [&] { (void)jo::encode(g, v, jt::kMaxWire); });
    };
    auto tags = [&](Bytes x, jt::Fault f) {
        auto v = base.raw();
        v.tags = x;
        raw_control(shape, v, f);
    };
    tags({}, jt::Fault::tag_extent);
    tags({12U, 12U}, jt::Fault::tag_extent);
    tags({29U}, jt::Fault::tag_range);
    {
        auto v = base.raw();
        v.tail_bits = 1U;
        raw_control(shape, v, jt::Fault::tail_extent);
    }
    {
        auto v = pad.raw();
        v.tail = v.tail.first(v.tail.size() - 1U);
        raw_control(pad.geometry(), v, jt::Fault::tail_extent);
    }
    {
        auto v = base.raw();
        const Bytes x{0U};
        v.tail = x;
        raw_control(shape, v, jt::Fault::tail_extent);
    }
    {
        const Bytes t{14U}, x{1U};
        raw_control(shape, {t, x, 1U}, jt::Fault::tail_pad);
    }
    auto wire = [&](Bytes x, std::uint32_t k, jt::Fault f) {
        both(f, [&] { (void)jt::decode(shape, x, k); }, [&] { (void)jo::decode(shape, x, k); });
    };
    auto flip = [&](std::uint32_t at) {
        auto x = packet->payload;
        x[at / 8U] = static_cast<std::uint8_t>(x[at / 8U] ^ (1U << (7U - at % 8U)));
        return x;
    };
    wire(packet->payload, 33U, jt::Fault::wire_extent);
    wire(packet->payload, 343U, jt::Fault::wire_extent);
    {
        auto x = packet->payload;
        x.pop_back();
        wire(x, packet->bits, jt::Fault::wire_extent);
    }
    {
        auto x = packet->payload;
        x.push_back(0U);
        wire(x, packet->bits, jt::Fault::wire_extent);
    }
    wire(flip(packet->bits - 1U), packet->bits, jt::Fault::wire_suffix);
    wire(flip(packet->bits), packet->bits, jt::Fault::wire_pad);
    wire(flip(7U), packet->bits, jt::Fault::canonical);
    wire(packet->payload, packet->bits + 1U, jt::Fault::read_exact);
    wire({0xe2U, 0x80U, 0U, 0U, 0U, 0U}, 41U, jt::Fault::width);
    check(refusal == 52U);
    const Bytes changed{13U};
    const jt::Raw v{changed, {}, 0U};
    const auto a = jt::encode(shape, v, jt::kMaxWire), b = jo::encode(shape, v, jt::kMaxWire);
    check(a && b && a->payload == b->payload && a->payload != packet->payload &&
          sha256(a->payload) == "87ddc96f6eb6371504449a6e885bb31dd19a00be686eba6a779c4b6b747f82b0");
    check(jt::decode(shape, a->payload, a->bits).tags == changed &&
          jo::decode(shape, b->payload, b->bits).tags == changed);
}
}  // namespace
int main() {
    check(sha256({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    core();
    malformed();
    std::cout << "CR_JT_STANDALONE PASS cases=10 logical=236730 phrases=38684 payload=37402 tag=221132 tail=271412 "
                 "renorm=298859 refused=52 neutral_noninteger=7 model=10644 named=903530 checks="
              << checks << " canonical=YES independent=YES frame=NO corpus=NO device=NO default=NO\n";
}
