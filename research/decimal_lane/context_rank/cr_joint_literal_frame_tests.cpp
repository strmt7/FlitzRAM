// Frozen synthetic CR-JL complete-frame KATs. No historical corpus.
#include "cr_joint_literal_frame_oracle.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <source_location>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace f = flitz::research::cr_joint_literal_frame;
namespace x = flitz::research::cr_joint_literal_frame_oracle;
namespace jl = flitz::research::cr_joint_literal;
namespace jo = flitz::research::cr_joint_literal::oracle;
namespace old = flitz::research::cr_joint_schedule_frame;
namespace oldx = flitz::research::cr_joint_schedule_frame_oracle;
namespace cr = flitz::research::context_rank;
namespace ox = flitz::research::context_rank_frame_oracle;
namespace js = flitz::research::cr_joint_schedule;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
using f::Bytes;
using f::View;
inline constexpr f::Admission full{f::named, 65536U, 65536U, 65536U};
std::size_t checks = 0U, phase = 0U, case_ordinal = 0U, refusal_ordinal = 0U;
void check(bool good, const std::source_location where = std::source_location::current()) {
    ++checks;
    if (!good) {
        (void)std::fprintf(stderr, "CR_JL_FRAME_FIXTURE_HOLD phase=%zu case=%zu refusal=%zu line=%u checks=%zu\n",
                           phase, case_ordinal, refusal_ordinal, static_cast<unsigned>(where.line()), checks);
        throw std::runtime_error("CR-JL frame fixture mismatch");
    }
}
// Test-only compact SHA-256 using the standard fixed constants and big-endian
// message schedule; no model code or external backend dependency.
[[nodiscard]] std::string sha256(jl::View input) {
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

inline jl::View octets(View b) {
    return {reinterpret_cast<const unsigned char*>(b.data()), b.size()};
}
std::string hash(View b) {
    return sha256(octets(b));
}
struct Case {
    std::string_view id;
    std::size_t n, period;
    std::uint32_t seed;
    std::size_t first_copy;
    unsigned kind;
    std::size_t phrases, literals, old_body, old_literal, jl_bytes;
    std::uint32_t jl_bits;
    std::size_t new_body, direct, linked;
    std::string_view source_sha, literal_sha, plan_sha, old_sha, jl_sha, new_sha;
    jl::Work literal_work;
    js::Work schedule_work;
    cr::Work distance_work;
    std::size_t schedule_stored;
    std::uint32_t schedule_bits;
    std::size_t tags_stored, tail_stored;
};
constexpr std::array<Case, 7U> cases{
    {{"MOTIF256",
      32768U,
      256U,
      496300195U,
      4096U,
      0U,
      57U,
      758U,
      889U,
      677U,
      374U,
      2988U,
      586U,
      0U,
      0U,
      "41d82dde6b16f2d1deb463fe2fed22af008acb1dc02a3cc567f75c46e820e872",
      "9c553badfc13b2bc8faa859bf115d5077f9b17e7f4dd57a7b1db56823ee8063a",
      "39c0852656d37dec539165fb50461de5631193c60f57d830b1b4e9af8dcae41f",
      "dd8c7bb606cf8211818275f8dd15494eb827daee906628456e3e65655a70aef0",
      "441f42b6009bf0645116438408f02a7f54c3fc6eefc81300b249d89a97dbb95f",
      "d6e3d61919b67e52f0b7bf840d82e3fd059b664f317c5990915f32f8e3f7db2c",
      {758U, 32010U, 6064U, 256080U, {6064U, 6064U, 6064U, 262144U}, {0U, 0U, 0U, 0U}, 2954U, 8U},
      {115U, 1435U, 775U, 660U, {174U, 248U, 396U}, {0U, 0U, 0U, 0U}, 13U, 4U, 250U},
      {56U, 0U, 1U, 56U, 1U, 0U, 32766U, 7U},
      107U,
      852U,
      12U,
      1U},
     {"MOTIF64_SPARSE",
      16384U,
      64U,
      1118226457U,
      2048U,
      1U,
      114U,
      289U,
      499U,
      245U,
      108U,
      860U,
      362U,
      0U,
      0U,
      "d99f9f8a0f2650a9d665655b2df772cf42f7f98f0e53e7023f2c4545bb89207d",
      "8ec5221f9723495fea165b3b4cd6c85c240ce80553580c82818d4c6b886454d3",
      "81fab16099578e6b1c6f5e60a9df151ae514bede908a005e0d122a3db25a2dd2",
      "fac4d65cb94c3a8b80a82b33f2e0eaf405c167edbf55f0a8dd12e8329f619e6d",
      "ade1790eab667313f0f4697c0af76b4828e54a23cae1af7eb5f395c4ee3b21be",
      "bd683aa1a03d156224d431ad887134cc2390ce531c0799b5213d71fcae4ff7a2",
      {289U, 16095U, 2312U, 128760U, {2312U, 2312U, 2312U, 131072U}, {0U, 0U, 0U, 0U}, 826U, 10U},
      {229U, 1969U, 1099U, 870U, {294U, 334U, 521U}, {0U, 0U, 0U, 0U}, 9U, 4U, 247U},
      {113U, 0U, 1U, 113U, 1U, 0U, 16382U, 5U},
      148U,
      1183U,
      13U,
      1U},
     {"MOTIF1024",
      65536U,
      1024U,
      2480398773U,
      4096U,
      2U,
      79U,
      2737U,
      2732U,
      2460U,
      1688U,
      13497U,
      1960U,
      0U,
      0U,
      "291bfbacf18b5533de77cbe1600d13efef6effe0f4edad7aab6a8b9a19e38e16",
      "8530e2bf8d9900f4ac525f0221aebb41ee58a2f6de0d938c6171e10bdf84d20e",
      "9f74f745f8b52bc9884f0d85ccb12f19a838256a69efbea40bd124acbb1c63ac",
      "bb9e28294f02fbc92919978f44425c420b7966da7d6fa8e72b4eb6835f084391",
      "d40f268d807862c0aa8cd2174c58c95f65afe2e218fdbe69522f660993cd20c9",
      "40e646c0992765a36aed21e2ac077296dc7e6b616c9a5e93ab08bc55520f74c3",
      {2737U, 62799U, 21896U, 502392U, {21896U, 21896U, 21896U, 524288U}, {6U, 0U, 0U, 0U}, 13463U, 14U},
      {159U, 2221U, 1190U, 1031U, {296U, 426U, 571U}, {0U, 0U, 0U, 0U}, 11U, 3U, 251U},
      {78U, 0U, 1U, 78U, 1U, 0U, 65533U, 9U},
      166U,
      1327U,
      12U,
      2U},
     {"CONSTANT",
      65536U,
      1U,
      0U,
      65535U,
      3U,
      1U,
      1U,
      103U,
      1U,
      6U,
      42U,
      0U,
      0U,
      0U,
      "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31",
      "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
      "acc3035f3f44d55702b6ed79ba323304677464158eb0062c612c8e3ac9c45525",
      "32fbaecf9b397ec8414ae543494e4a27e6009ef206ee29feb25f495735f275fa",
      "442784d8d73a0986ecef8b550cfef00d2aba6cc0f4f14d7ff7d233952501003f",
      "",
      {1U, 65535U, 8U, 524280U, {8U, 8U, 8U, 524288U}, {0U, 0U, 0U, 1016U}, 8U, 0U},
      {3U, 35U, 19U, 16U, {6U, 29U, 0U}, {0U, 0U, 0U, 0U}, 1U, 85U, 128U},
      {0U, 0U, 1U, 0U, 0U, 0U, 65533U, 0U},
      9U,
      69U,
      1U,
      0U},
     {"IID_COPIES",
      16384U,
      0U,
      2836858323U,
      0U,
      4U,
      455U,
      14564U,
      14752U,
      14564U,
      14768U,
      118144U,
      0U,
      0U,
      0U,
      "232f9314604d819bb68f17ab91b03c900acb454b072ad59b34bad28f89100914",
      "2c553d8a7502fbfa9e4ac172012de8af5a731f6c89a3717ce7908d87b639bc9c",
      "070b55877b8d71a583d339d628d1f26f3fbe1af50ec3cefa49a7f0a8f154d7bf",
      "06bdf48830bd4aa612657b6c3a8c8f877e76009c7c8b23850e411df21b92acbb",
      "8fff7bb71fcf4d6ae665064af89d7716d47d2bfb4956f9ed5663a553161bd1dd",
      "",
      {14564U, 1820U, 116512U, 14560U, {116512U, 116512U, 116512U, 131072U}, {93U, 0U, 0U, 0U}, 118110U, 19U},
      {911U, 5467U, 3189U, 2278U, {39U, 34U, 59U}, {0U, 0U, 0U, 0U}, 5U, 1U, 255U},
      {0U, 0U, 455U, 1810U, 455U, 58U, 16382U, 520U},
      21U,
      166U,
      64U,
      11U},
     {"MOTIF128",
      20480U,
      128U,
      3542707279U,
      1024U,
      5U,
      127U,
      1953U,
      1287U,
      1006U,
      460U,
      3673U,
      741U,
      0U,
      0U,
      "296f79ab5765577423f4bd9c985a92a142cf61e847eeed78b0dd516d3a28858d",
      "33f635ab6ea6ac3cb568e6db4a653713f4e03fc8dbea1505a67873fb72b5b6ee",
      "4d33e3bb7d543e58cea0854225dd3ec1d6f02f73f987a607615b89411a9b4d3a",
      "9e7d693bc9b8b0d755ed486c07bc6e2f4a2da346530dc1d4c797fa6f958487a4",
      "34cf437d72cbec2ab8e8d4b7e6a1b8071151d15b5c123c67685fd0bd9871826b",
      "3f6a4fea74ae77bc30827b4e9230ee2c09474eb7fe1130a93c16a319bc3f8ae3",
      {1953U, 18527U, 15624U, 148216U, {15624U, 15624U, 15624U, 163840U}, {3U, 0U, 0U, 0U}, 3639U, 13U},
      {255U, 2805U, 1530U, 1275U, {348U, 385U, 628U}, {0U, 0U, 0U, 0U}, 8U, 2U, 248U},
      {126U, 0U, 1U, 126U, 1U, 0U, 20478U, 6U},
      175U,
      1395U,
      13U,
      1U},
     {"RANKED_PERIOD17",
      16384U,
      17U,
      0U,
      4096U,
      6U,
      111U,
      236U,
      447U,
      146U,
      47U,
      376U,
      348U,
      70U,
      294U,
      "46f1e0d7a089f68809af8b5928742ef31ed55f2a3b63928be1806bb2b1db9f7b",
      "16d16a0c0ab28f821a24d08ff8ba1712580623bbd847d57b7d0b99a81228eee8",
      "ddb5cd719d9c6506135209837e380fd04c212a68029e38197a432d402f5032e1",
      "f82cc521cb4ce5f06bf8b4ae33645bb32013e45057b485eb75e1b060ad0721c3",
      "ecf96856073641c8fda8a2637c70e6ac3d166d1cf31b5cc429b8a95a0e211992",
      "1d7f1413d1a5741fb56af776a1d64142b94126e54fbce31b872091f6ddd3339a",
      {236U, 16148U, 1888U, 129184U, {1888U, 1888U, 1888U, 131072U}, {0U, 0U, 0U, 0U}, 342U, 8U},
      {223U, 1879U, 1051U, 828U, {275U, 280U, 507U}, {0U, 0U, 0U, 0U}, 11U, 5U, 245U},
      {19U, 70U, 22U, 410U, 92U, 462U, 16382U, 151U},
      137U,
      1096U,
      53U,
      19U}}};
struct Extra {
    std::string_view id;
    std::size_t n, c, m, old_body, old_literal, jl_bytes, new_body;
    std::string_view source_sha, literal_sha, plan_sha, new_sha;
};
constexpr std::array<Extra, 4U> extras{{{"PRICE_ENDCOPY_1", 4096U, 1U, 4092U, 122U, 21U, 21U, 0U,
                                         "6896d9ea3f73a4434f5832bc65714e7d066f177373f36f34dc8a6f735daa41b1",
                                         "5fb0417bd396903a799e32b50b626cf2ed520fae7fa3d4e8f71ea2fe0c553800",
                                         "7d0fa8698700b7e7ecfa2ad8e255ba474a9ee0053c6f738dc84350057563e4f0", ""},
                                        {"PRICE_ENDCOPY_2", 4096U, 1U, 4092U, 160U, 59U, 52U, 153U,
                                         "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
                                         "ef1867751ca4403d6b2caa4c6ddc084dab73e09da008fe8eb0d02a81403312ee",
                                         "26828befe0a60546998deec7e8823312613735315ad18ab3d19b362eacd8e989",
                                         "99f9308450dbaa1a95588867e2dee16f557a2ac245dc0d86cddeb2ee1a628a50"},
                                        {"PRICE_ENDCOPY_17", 4096U, 1U, 4092U, 391U, 290U, 253U, 354U,
                                         "86715bfc3b04f5507f20de6d2e21ad7960e59626d7ee60d32bc48330f2e46c32",
                                         "1bbd77b2a0ad9976ea9eff4c3b652a6980ae84a890cc1e42e8893ade0f92b6bf",
                                         "c52102918ef4ccfda4a826dfb39a41f5f6a38f1b5d946b82cb583471e3cbce22",
                                         "6c9f5b283c8e7812845a156a34b71b3434e2d4085e2bc3a9d4af2dbfcee6d85f"},
                                        {"MOTIF256_ALTERED_VALID", 32768U, 57U, 758U, 890U, 678U, 374U, 586U,
                                         "3eaa324822e0849003bd39801b4dd54fdeffdd73e67226799e890adefb4ef46a",
                                         "e1b2edb602e96041b7b540f43e3eadf03a3922dfd0f2978d211cea8d4f0695ab",
                                         "39c0852656d37dec539165fb50461de5631193c60f57d830b1b4e9af8dcae41f",
                                         "36fb12609f6b828bc5c98d378b9e124541e197ebf0acdf77e2dbbc1fa194b925"}}};
struct Input {
    Bytes source, literal, plan_wire;
    std::vector<jl::Phrase> plan;
    sp::Plan prior;
};
unsigned varint(std::size_t n) {
    return n < 128U ? 1U : n < 16384U ? 2U : 3U;
}
void finish(Input& in) {
    const auto n = in.source.size();
    std::size_t p = 0U, price = 0U;
    for (const auto& row : in.plan) {
        check(row.run <= n - p);
        for (std::size_t j = 0U; j < row.run; ++j)
            in.literal.push_back(in.source[p++]);
        check(row.distance > 0U && row.distance <= p && row.length >= 4U && row.length <= n - p);
        in.prior.phrases.push_back({static_cast<std::uint32_t>(p), row.distance, row.length});
        for (std::size_t j = 0U; j < row.length; ++j) {
            check(in.source[p] == in.source[p - row.distance]);
            ++p;
        }
        price += row.run + varint(row.run) + 4U;
        for (const auto word : {row.run, row.distance, row.length})
            for (unsigned j = 0U; j < 4U; ++j)
                in.plan_wire.push_back(static_cast<std::byte>((word >> (8U * j)) & 255U));
    }
    price += n - p + varint(n - p);
    while (p < n)
        in.literal.push_back(in.source[p++]);
    in.prior.raw_lane_price = price;
}
Input make(const Case& c) {
    Input in;
    in.source.resize(c.n);
    auto state = c.seed;
    auto random = [&]() {
        state ^= state << 13U;
        state ^= state >> 17U;
        state ^= state << 5U;
        return static_cast<std::byte>(state & 255U);
    };
    Bytes motif(c.period);
    for (std::size_t i = 0U; i < motif.size(); ++i)
        motif[i] = c.kind == 3U ? std::byte{0U} : c.kind == 6U ? static_cast<std::byte>(i * 11U + 3U) : random();
    std::size_t p = 0U, i = 0U;
    auto add = [&](std::size_t run, std::size_t distance, std::size_t length) {
        check(run <= c.n - p && distance > 0U && distance <= p + run && length >= 4U && length <= c.n - p - run);
        in.plan.push_back({static_cast<std::uint32_t>(run), static_cast<std::uint32_t>(distance),
                           static_cast<std::uint32_t>(length)});
        p += run + length;
    };
    if (c.kind != 4U) {
        add(c.period, c.period, c.first_copy);
        while (p < c.n) {
            std::size_t run = 0U, len = 0U, dist = c.period;
            switch (c.kind) {
            case 0U:
                run = 7U + i % 5U;
                len = 251U + (i * 37U) % 509U;
                break;
            case 1U:
                run = 1U + i % 3U;
                len = 31U + (i * 29U) % 193U;
                break;
            case 2U:
                run = 19U + i % 7U;
                len = 257U + (i * 13U) % 1009U;
                break;
            case 5U:
                run = 13U + i % 4U;
                len = 63U + (i * 17U) % 157U;
                break;
            case 6U: {
                constexpr std::array<std::size_t, 16U> ds{17U,  34U,  51U,  68U, 85U, 102U, 119U, 136U,
                                                          153U, 170U, 187U, 34U, 17U, 68U,  51U,  17U};
                run = 1U + i % 3U;
                len = 23U + (i * 19U) % 173U;
                dist = ds[i % ds.size()];
                break;
            }
            default:
                break;
            }
            if (len == 0U || c.n - p < run + 4U)
                break;
            add(run, dist, std::min(len, c.n - p - run));
            ++i;
        }
    } else {
        while (c.n - p >= (p == 0U ? 16U : 32U) + 4U) {
            const auto run = p == 0U ? 16U : 32U;
            add(run, 1U + i % 7U, 4U);
            ++i;
        }
    }
    p = 0U;
    auto literal = [&]() {
        in.source[p] = c.kind == 4U ? random() : motif[p % c.period];
        ++p;
    };
    for (const auto& row : in.plan) {
        for (std::size_t j = 0U; j < row.run; ++j)
            literal();
        for (std::size_t j = 0U; j < row.length; ++j) {
            const auto value = in.source[p - row.distance];
            if (c.kind != 4U)
                check(value == motif[p % c.period]);
            in.source[p++] = value;
        }
    }
    while (p < c.n)
        literal();
    finish(in);
    check(in.plan.size() == c.phrases && in.literal.size() == c.literals && in.plan_wire.size() == 12U * c.phrases &&
          hash(in.source) == c.source_sha && hash(in.literal) == c.literal_sha && hash(in.plan_wire) == c.plan_sha);
    return in;
}
Input extra(std::size_t i, const Input& original) {
    Input in;
    if (i < 3U) {
        const std::array<std::size_t, 3U> period{1U, 2U, 17U};
        const auto k = period[i];
        in.source.resize(4096U);
        for (std::size_t p = 0U; p < in.source.size(); ++p)
            in.source[p] = static_cast<std::byte>(k == 1U ? 65U : (p % k) * 11U + 3U);
        in.plan.push_back({4092U, static_cast<std::uint32_t>(k), 4U});
    } else {
        in.source = original.source;
        in.plan = original.plan;
        for (std::size_t p = 0U; p < in.source.size(); p += 256U)
            in.source[p] ^= std::byte{1U};
    }
    finish(in);
    const auto& c = extras[i];
    check(in.source.size() == c.n && in.plan.size() == c.c && in.literal.size() == c.m &&
          hash(in.source) == c.source_sha && hash(in.literal) == c.literal_sha && hash(in.plan_wire) == c.plan_sha);
    return in;
}
struct PriorBody {
    std::size_t size{}, generic{};
    Bytes packet;
    cr::Work distance;
    js::Work schedule;
};
PriorBody prior(const Input& in, std::size_t expected, std::size_t g, std::string_view sha) {
    constexpr old::Admission limits{old::named, 65536U, 65536U, 65536U};
    const auto a = old::encode_phrase(in.source, in.prior, in.source.size(), limits);
    const auto b = oldx::phrase(in.source, in.prior, in.source.size(), limits);
    check(a && b && a->body == b->body && a->work == b->work && a->body.size() == expected);
    if (!sha.empty())
        check(hash(a->body) == sha);
    const auto generic = static_cast<std::size_t>(ox::detail::load(a->body, 76U));
    check(generic == g);
    const auto cold = old::decode(b->body, old::named, in.source.size());
    const auto oracle = oldx::decode(a->body, old::named, in.source.size());
    check(cold.bytes == in.source && oracle.bytes == in.source && cold.work == oracle.work && cold.work == a->work);
    return {expected, g, a->body, a->work.distance, a->work.schedule};
}
Bytes selected(const Input& in, const PriorBody& prev, std::size_t expected, std::string_view sha, std::size_t direct,
               std::size_t linked, const Case* frozen) {
    const auto a = f::encode_phrase(in.source, in.prior, prev.size, full);
    const auto b = x::phrase(in.source, in.prior, prev.size, full);
    check(a.has_value() == b.has_value() && a.has_value() == (expected != 0U));
    if (!a)
        return {};
    check(a->body == b->body && a->work == b->work && a->body.size() == expected && hash(a->body) == sha &&
          a->body.size() + f::outer < prev.size + f::outer && a->work.generic_literal == prev.generic &&
          a->work.literal_stored < prev.generic && a->work.prior_rows.distance == prev.distance &&
          a->work.prior_rows.schedule == prev.schedule);
    const auto oldraw =
        sp::pack_raw_lanes(in.source, in.prior, {sp::kLaneRawMaximum + sizeof(sp::Lanes), in.source.size()});
    const auto tags = cr::encode(in.source, {oldraw[0], oldraw[1], oldraw[2], oldraw[3]}, in.plan.size(),
                                 {cr::kNamed, in.source.size()});
    std::size_t q = 0U, z = 0U;
    for (const auto tag : tags.tags) {
        const auto t = std::to_integer<unsigned>(tag);
        if (t >= 4U && t < 12U) {
            ++q;
            z += t - 3U;
        }
    }
    if (frozen)
        check(q == direct && z == linked);
    check(a->rank_resolution_probes == q && b->rank_resolution_probes == z);
    const auto cold = f::decode(b->body, f::named, in.source.size());
    const auto oracle = x::decode(a->body, f::named, in.source.size());
    check(cold.bytes == in.source && oracle.bytes == in.source && cold.distance_plane == oldraw[1] &&
          oracle.distance_plane == oldraw[1] && cold.work == a->work && oracle.work == a->work &&
          cold.rank_resolution_probes == q && oracle.rank_resolution_probes == z);
    if (frozen) {
        check(a->work.literal == frozen->literal_work && a->work.literal_stored == frozen->jl_bytes &&
              a->work.literal_bits == frozen->jl_bits && a->work.read_bits == frozen->jl_bits - 2U &&
              a->work.prior_rows.schedule_stored == frozen->schedule_stored &&
              a->work.prior_rows.schedule_bits == frozen->schedule_bits &&
              a->work.prior_rows.byte_stored == frozen->tags_stored + frozen->tail_stored);
    }
    return a->body;
}
void component(const Input& in, const Case& c) {
    const auto cap = (112U * c.literals + 34U + 7U) / 8U;
    const auto a = jl::encode(octets(in.source), in.plan, cap);
    const auto b = jo::encode(octets(in.source), in.plan, cap);
    check(a && b && a->payload == b->payload && a->payload.size() == c.jl_bytes && a->bits == c.jl_bits &&
          b->bits == c.jl_bits && a->work == c.literal_work && b->work == c.literal_work &&
          sha256(a->payload) == c.jl_sha);
    const auto v = jl::decode(b->payload, b->bits, in.source.size(), in.plan);
    const auto w = jo::decode(a->payload, a->bits, in.source.size(), in.plan);
    check(std::ranges::equal(v.output, octets(in.source)) && std::ranges::equal(w.output, octets(in.source)) &&
          v.work == c.literal_work && w.work == c.literal_work && v.read_bits == c.jl_bits - 2U &&
          w.read_bits == c.jl_bits - 2U);
}
template <class F> void refuse(F fn) {
    ++refusal_ordinal;
    bool held = false;
    try {
        fn();
    } catch (const std::runtime_error&) {
        held = true;
    }
    check(held);
}
void reject(View body, std::size_t budget = f::named, std::size_t cap = 65536U) {
    refuse([&] { (void)f::decode(body, budget, cap); });
    refuse([&] { (void)x::decode(body, budget, cap); });
}
void repair(Bytes& b) {
    ox::detail::save(b, b.size() - 4U, ox::detail::crc32(View(b).first(b.size() - 4U)));
}
struct Mutation {
    unsigned operation;
    std::size_t at;
    std::uint32_t value;
    bool crc;
    std::string_view sha;
};
constexpr std::array<Mutation, 27U> mutations{
    {{0U, 0U, 0U, true, "982d77850224c572683de021c5bf738215d0fe46d11eff23214598d96ecadd57"},
     {0U, 585U, 177U, false, "1fcecedbed0dc782f6e03c70fde5ad1b6b8ca1ae92112fc575600bbaa37edffd"},
     {1U, 20U, 1U, true, "9294bc83ee75fa122d50c7301c7b8792fb13a19a823485467c261a17b292332d"},
     {1U, 16U, 3U, true, "914dc1935b9e97371c2a55abe7787e42f068401fb200992c972970891bd578b9"},
     {1U, 8U, 0U, true, "292b570ba398fd0fcced874f601d2778b7184633446088316dae90cac4e07b6c"},
     {1U, 12U, 16384U, true, "570a84c120344d7b8fdb0852a44682bc1d11c7e4be5a8bb4d8a5f60e60957290"},
     {1U, 36U, 3U, true, "cc0da1d487c5be95d931a95e45d6b4cb72905db70ab6b33c92853a32d579a2c9"},
     {1U, 24U, 1U, true, "1e9f2cc432feb73889a0ac1fc0e29e00e8726c0357c902f49fa2f57fc1d65e58"},
     {1U, 32U, 33U, true, "99f4f6bda766d9f76e2df07137e46a0dd0376d3a4fb42e9877942996d822174a"},
     {1U, 28U, 65536U, true, "5a682e1bc3b389ebb6169b77988339737fffe06448505f4ed01d6ec167f1987d"},
     {1U, 52U, 3U, true, "ea690915d81441290dcce195077148daed00db34be7041817715bc26b3e038d0"},
     {1U, 40U, 0U, true, "6e0b8efb742222ee257af896925933179f5bbe0a1afd0dea6b7bb4aa5ac36d25"},
     {1U, 68U, 3U, true, "69dba020bae8ef3d91ef5162dc5e261fb3d452821e03c633bbafd214b23c5227"},
     {1U, 56U, 65536U, true, "80741cadead93630c5a31519bb7f0ad9e8c518cd5fa8ac3004ffdb916a96a21e"},
     {1U, 84U, 0U, true, "84ee7f7f298b70d6cb82b97179006b555f73aad3ff7405f4112ecabb56a11c5f"},
     {1U, 84U, 1U, true, "c7bcbc774a7b72acddc52e39132c5e48280e47e97b339b91155bfec6f45024da"},
     {1U, 72U, 0U, true, "924c3e55a02e453ab7e7d4c7d07943814d3713ab4080bf5345db966850e16be0"},
     {1U, 72U, 65536U, true, "5e07ddc92de5e235a2bcf7fdc60d525b153c0bffb6b33312adea53174f4e75ed"},
     {1U, 76U, 0U, true, "bc08c45f270164d186d9a72538f99a2a4b6fa4285b9835d97b2e27c5d35c23df"},
     {1U, 80U, 33U, true, "18b26140de114e1d790f186e8241c0f6fa46bb66e405ac7b4fb77fdd4273b9f8"},
     {1U, 80U, 84931U, true, "1a46bb9a33f228d4c310d6f497b5a0cd31c678038cba4c986fbe8a0a95c1a8ec"},
     {1U, 80U, 34U, true, "9c3a5c368efde06006477a7a8e2f4e7344e1f438e331f3b92f5ef32005a6260d"},
     {2U, 4620U, 0U, true, "64acf778d12da2489781fe0f05e651e5e9b116396a954ac285fe6d7c6fd7373a"},
     {2U, 4655U, 0U, true, "14b7b3f577aa5274d90b360cc71137a52f533097c512ede49a64de8b023c3b7b"},
     {3U, 0U, 0U, true, "de9da704d0b88722d4ca2e486561f005d6ddd3bf6841dbc32c12db8332e0562d"},
     {4U, 0U, 0U, false, "44b9f9896d5d6eb230878f24aaf1d46b433574df1222d4406be0abda9bb9ce10"},
     {2U, 1663U, 0U, true, "f24c2a820688d052c67450adc180d7f168357368bdbeb5b4ef04a33adfef8f21"}}};
Bytes hex(std::string_view text) {
    check(text.size() % 2U == 0U);
    Bytes out;
    out.reserve(text.size() / 2U);
    auto val = [](char c) {
        check((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
        return static_cast<unsigned>(c <= '9' ? c - '0' : c - 'a' + 10);
    };
    for (std::size_t i = 0U; i < text.size(); i += 2U)
        out.push_back(static_cast<std::byte>(val(text[i]) * 16U + val(text[i + 1U])));
    return out;
}
void simple_mutations(const Bytes& base) {
    for (const auto& m : mutations) {
        auto wire = base;
        switch (m.operation) {
        case 0U:
            wire[m.at] = static_cast<std::byte>(m.value);
            break;
        case 1U:
            ox::detail::save(wire, m.at, m.value);
            break;
        case 2U:
            wire[m.at / 8U] ^= static_cast<std::byte>(1U << (7U - m.at % 8U));
            break;
        case 3U:
            wire.insert(wire.end() - 4, static_cast<std::byte>(m.value));
            break;
        case 4U:
            wire.pop_back();
            break;
        default:
            throw std::runtime_error("fixed mutation roster");
        }
        if (m.crc)
            repair(wire);
        check(hash(wire) == m.sha);
        reject(wire);
    }
    for (std::size_t i = 0U; i < 2U; ++i) {
        auto w = base;
        const auto start =
            88U + ox::detail::load(base, 28U) + ox::detail::load(base, 44U) + ox::detail::load(base, 60U);
        const auto at = 2954U + i;
        w[start + at / 8U] ^= static_cast<std::byte>(1U << (7U - at % 8U));
        repair(w);
        constexpr std::array<std::string_view, 2U> shas{
            "16b007ecc30e5c0eeef01eed91148820f44c2c52bf808089901a2533a9a333ef",
            "db19d67b54c0c17c91b1e0f526a18ab6340091578114916599ad4c99e928048e"};
        check(hash(w) == shas[i]);
        reject(w);
    }
}
Bytes repack(const Bytes& body, Bytes tags, Bytes tail) {
    const auto t = ox::detail::row(std::move(tags)), u = ox::detail::row(std::move(tail));
    const auto sched = static_cast<std::size_t>(ox::detail::load(body, 28U));
    const auto lit = static_cast<std::size_t>(ox::detail::load(body, 76U));
    const auto lit_at = body.size() - 4U - lit;
    Bytes result(body.begin(), body.begin() + 88);
    auto put = [&](std::size_t at, std::size_t v) { ox::detail::save(result, at, v); };
    put(40U, t.logical);
    put(44U, t.payload.size());
    put(48U, t.bits);
    put(52U, t.mode);
    put(56U, u.logical);
    put(60U, u.payload.size());
    put(64U, u.bits);
    put(68U, u.mode);
    result.insert(result.end(), body.begin() + 88, body.begin() + static_cast<std::ptrdiff_t>(88U + sched));
    result.insert(result.end(), t.payload.begin(), t.payload.end());
    result.insert(result.end(), u.payload.begin(), u.payload.end());
    result.insert(result.end(), body.begin() + static_cast<std::ptrdiff_t>(lit_at), body.end() - 4);
    result.resize(result.size() + 4U);
    repair(result);
    return result;
}
void special_mutations(const Input& base, const Bytes& wire, const Input& ranked, const Bytes& ranked_wire) {
    const auto raw =
        sp::pack_raw_lanes(base.source, base.prior, {sp::kLaneRawMaximum + sizeof(sp::Lanes), base.source.size()});
    auto dist =
        cr::encode(base.source, {raw[0], raw[1], raw[2], raw[3]}, base.plan.size(), {cr::kNamed, base.source.size()});
    dist.tags[0] = std::byte{0U};
    auto a = repack(wire, dist.tags, dist.tail);
    check(hash(a) == "d061bb479eab952ffb049fc354d8415827e5fbdd80447ae9f96468116b717886");
    reject(a);
    a = repack(wire, dist.tags, {});
    check(hash(a) == "26186cdc9408e1261e56823d170e799b7c0908978a0f5799780c3f4f3e9224c9");
    reject(a);
    const auto rr = sp::pack_raw_lanes(ranked.source, ranked.prior,
                                       {sp::kLaneRawMaximum + sizeof(sp::Lanes), ranked.source.size()});
    auto rd =
        cr::encode(ranked.source, {rr[0], rr[1], rr[2], rr[3]}, ranked.plan.size(), {cr::kNamed, ranked.source.size()});
    std::size_t i = 0U;
    for (; i < rd.tags.size(); ++i) {
        const auto t = std::to_integer<unsigned>(rd.tags[i]);
        if (t >= 4U && t < 12U)
            break;
    }
    check(i < rd.tags.size());
    rd.tags[i] = static_cast<std::byte>(12U + cr::detail::width(ranked.plan[i].distance - 1U));
    Bytes tail;
    std::size_t position = 0U;
    for (std::size_t j = 0U; j < rd.tags.size(); ++j) {
        const auto t = std::to_integer<unsigned>(rd.tags[j]);
        if (t < 12U)
            continue;
        const auto u = static_cast<std::size_t>(ranked.plan[j].distance) - 1U;
        const auto w = cr::detail::width(u);
        check(t == 12U + w);
        for (auto k = cr::detail::tail_width(w); k != 0U;) {
            --k;
            if (position % 8U == 0U)
                tail.push_back(std::byte{0U});
            if (((u >> k) & 1U) != 0U)
                tail.back() |= static_cast<std::byte>(1U << (7U - position % 8U));
            ++position;
        }
    }
    a = repack(ranked_wire, rd.tags, tail);
    check(hash(a) == "a1c0b95853f61fc5f1d3c4a9be9e517eff5d9c04b8d5d8cdf45d608bf706be6a");
    reject(a);
}
}  // namespace
int main() {
    check(sha256({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    Input base, ranked;
    Bytes base_wire, ranked_wire;
    std::size_t offers = 0U, nooffer = 0U;
    for (const auto& c : cases) {
        ++case_ordinal;
        phase = 1U;
        auto in = make(c);
        phase = 2U;
        component(in, c);
        phase = 3U;
        const auto oldbody = prior(in, c.old_body, c.old_literal, c.old_sha);
        check(oldbody.distance == c.distance_work && oldbody.schedule == c.schedule_work);
        phase = 4U;
        auto body = selected(in, oldbody, c.new_body, c.new_sha, c.direct, c.linked, &c);
        if (body.empty())
            ++nooffer;
        else
            ++offers;
        if (c.kind == 0U) {
            base = std::move(in);
            base_wire = std::move(body);
        }
        if (c.kind == 6U) {
            ranked = std::move(in);
            ranked_wire = std::move(body);
        }
    }
    check(offers == 5U && nooffer == 2U && base_wire.size() == 586U && ranked_wire.size() == 348U);
    phase = 5U;
    case_ordinal = 0U;
    for (std::size_t i = 0U; i < extras.size(); ++i) {
        ++case_ordinal;
        const auto in = extra(i, base);
        const auto& c = extras[i];
        const auto prev = prior(in, c.old_body, c.old_literal, {});
        const auto cap = (112U * c.m + 34U + 7U) / 8U;
        const auto a = jl::encode(octets(in.source), in.plan, cap), b = jo::encode(octets(in.source), in.plan, cap);
        check(a && b && a->payload == b->payload && a->payload.size() == c.jl_bytes && a->work == b->work);
        const auto body = selected(in, prev, c.new_body, c.new_sha, 0U, 0U, nullptr);
        if (i == 0U) {
            auto tied = hex("465a43524a4c30310010000001000000040000000000000003000000080000003b000000020000000100000001"
                            "000000000000000000000000000000000000000000000000000000fc0f000015000000a800000003000000ffef"
                            "fa20000000000441404c6e2f686754a879a40e10a9e29f6d0000000048fd199f");
            check(hash(tied) == "04c6a23c7a88f1ce2cd878af6bac6b3243d1277a712f4e9ee3353cd35826a5e5" &&
                  a->payload.size() == prev.generic);
            reject(tied);
        } else
            check(!body.empty());
        if (i == 3U)
            check(in.source != base.source && body != base_wire);
    }
    phase = 6U;
    case_ordinal = 0U;
    simple_mutations(base_wire);
    special_mutations(base, base_wire, ranked, ranked_wire);
    check(refusal_ordinal == 66U);  // 30 frozen malformed, two finish, one strict literal tie; two paths each.
    phase = 7U;
    for (auto bound : {585U, 586U}) {
        check(!f::encode_phrase(base.source, base.prior, bound, full) &&
              !x::phrase(base.source, base.prior, bound, full));
    }
    const auto plus = f::encode_phrase(base.source, base.prior, 587U, full);
    const auto plusx = x::phrase(base.source, base.prior, 587U, full);
    check(plus && plusx && plus->body == base_wire && plusx->body == base_wire);
    reject(base_wire, f::named - 1U);
    reject(base_wire, f::named, base.source.size() - 1U);
    const std::atomic_bool stop{true};
    refuse([&] { (void)f::decode(base_wire, f::named, 65536U, &stop); });
    refuse([&] { (void)x::decode(base_wire, f::named, 65536U, &stop); });
    refuse([&] { (void)f::encode_phrase(base.source, base.prior, 889U, full, &stop); });
    refuse([&] { (void)x::phrase(base.source, base.prior, 889U, full, &stop); });
    check(refusal_ordinal == 74U);
    std::cout << "CR_JL_FRAME PASS fixed=7 extra=4 offers=5 extra_offers=3 nooffer=2 literal_tie=1 ranked_direct=70 "
                 "ranked_linked=294 malformed=30 finish=2 typed_refused="
              << refusal_ordinal << " named=" << f::named << " checks=" << checks
              << " old_same_plan=YES canonical=YES independent=YES corpus=NO device=NO default=NO\n";
}
