// Original directed CR-JR synthetic schedule proof, no corpus or product.
#include "cr_joint_residual_oracle.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <limits>
#include <source_location>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace jr = flitz::research::cr_joint_residual;
namespace jo = jr::oracle;
namespace js = flitz::research::cr_joint_schedule;
using jr::Bytes;
using jr::Fault;
using jr::Geometry;
using jr::View;
std::size_t checks = 0U, phase = 0U, case_ordinal = 0U, refused = 0U;
void check(bool good, const std::source_location where = std::source_location::current()) {
    ++checks;
    if (!good) {
        (void)std::fprintf(stderr, "CR_JR_FIXTURE_HOLD phase=%zu case=%zu refusal=%zu line=%u checks=%zu\n", phase,
                           case_ordinal, refused, static_cast<unsigned>(where.line()), checks);
        throw std::runtime_error("CR-JR directed synthetic fixture mismatch");
    }
}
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
                byte = std::to_integer<std::uint32_t>(input[p]);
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

unsigned nibble(char v) {
    if (v >= '0' && v <= '9')
        return static_cast<unsigned>(v - '0');
    if (v >= 'a' && v <= 'f')
        return 10U + static_cast<unsigned>(v - 'a');
    throw std::runtime_error("CR-JR fixed hex");
}
Bytes bytes(std::string_view text) {
    check(text.size() % 2U == 0U);
    Bytes out;
    out.reserve(text.size() / 2U);
    for (std::size_t i = 0U; i < text.size(); i += 2U)
        out.push_back(static_cast<std::byte>(16U * nibble(text[i]) + nibble(text[i + 1U])));
    return out;
}
struct Spec {
    std::string_view id;
    Geometry g;
    std::uint32_t excess;
    std::string_view runSha, qSha, controlSha, lengthSha;
    std::uint32_t oldBits;
    std::string_view oldHex;
    js::Work oldWork;
    std::uint32_t bits;
    std::string_view hex;
    jr::Work work;
};
constexpr std::array<Spec, 15U> specs{
    {{"all-forced",
      {5U, 1U, 1U},
      0U,
      "7c9fa136d4413fa6173637e883b6998d32e1d675f88cddff9dcbcf331820f4b8",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "47dc540c94ceb704a23875c11273e16bb0b8a87aed84de911f2133568115f254",
      "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
      39U,
      "8200000000",
      {3U, 5U, 4U, 1U, {4U, 1U, 0U}, {0U, 0U, 0U, 0U}, 1U, 85U, 128U},
      34U,
      "4000000000",
      {{3U, 0U, 0U, 0U, {0U, 0U, 0U}, {0U, 0U, 0U, 0U}, 1U, 256U, 0U},
       0U,
       3U,
       2U,
       {{{2U, 0U, 0U}, {1U, 0U, 0U}}},
       {{{0U, 1U, 0U}, {0U, 0U, 0U}}},
       {{{2U, 2U, 2U}, {1U, 1U, 1U}}}}},
     {"single-choice",
      {18U, 1U, 10U},
      4U,
      "849fe3a3ba24eefa45046ed6472b16b12ef1d707703c63c0d68e13b79dcc578a",
      "fb5e512425fc9449316ec95969ebe71e2d576dbab833d61e2a5b9330fd70ee02",
      "ac9e61d54eb6967e212c06aab15408292f8558c48f06f9d705150063c68753b0",
      "c0ba8a33ac67f44abff5984dfbb6f56c46b880ac2b86e1f23e7fa9c402c53ae7",
      48U,
      "99e700000000",
      {3U, 15U, 9U, 6U, {5U, 7U, 2U}, {0U, 0U, 0U, 0U}, 3U, 85U, 170U},
      35U,
      "2000000000",
      {{3U, 1U, 1U, 0U, {1U, 0U, 0U}, {0U, 0U, 0U, 0U}, 1U, 128U, 128U},
       1U,
       2U,
       2U,
       {{{2U, 0U, 0U}, {1U, 0U, 0U}}},
       {{{9U, 1U, 0U}, {4U, 0U, 0U}}},
       {{{2U, 2U, 2U}, {1U, 1U, 1U}}}}},
     {"max-literal-tail",
      {65536U, 1U, 65532U},
      0U,
      "512788b9f27d648dc2a56da39e97ce5b62abf676f076528412cdd24778f686f8",
      "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
      "d84276ca3e2dbb239d5ff146c1faa0140365a12e4eb8c8c4398dd0c2af25ab02",
      "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
      68U,
      "8ffff1a31000000000",
      {3U, 35U, 19U, 16U, {4U, 22U, 8U}, {0U, 0U, 0U, 0U}, 3U, 85U, 170U},
      35U,
      "2000000000",
      {{3U, 1U, 1U, 0U, {1U, 0U, 0U}, {0U, 0U, 0U, 0U}, 1U, 128U, 128U},
       1U,
       2U,
       2U,
       {{{2U, 0U, 0U}, {1U, 0U, 0U}}},
       {{{65531U, 1U, 0U}, {0U, 0U, 0U}}},
       {{{2U, 2U, 2U}, {1U, 1U, 1U}}}}},
     {"max-match",
      {65536U, 1U, 1U},
      65531U,
      "7c9fa136d4413fa6173637e883b6998d32e1d675f88cddff9dcbcf331820f4b8",
      "748dcab34d9370d7d6f243b5847362702273b21f872d5ddad6f140996e7ae1e5",
      "47dc540c94ceb704a23875c11273e16bb0b8a87aed84de911f2133568115f254",
      "db8fed54159afe40ace5b49d702259fd88c9c4009307181824487baab5c6bdea",
      69U,
      "9fffdfff0800000000",
      {3U, 35U, 19U, 16U, {6U, 29U, 0U}, {0U, 0U, 0U, 0U}, 1U, 85U, 128U},
      34U,
      "4000000000",
      {{3U, 0U, 0U, 0U, {0U, 0U, 0U}, {0U, 0U, 0U, 0U}, 1U, 256U, 0U},
       0U,
       3U,
       2U,
       {{{2U, 0U, 0U}, {1U, 0U, 0U}}},
       {{{0U, 1U, 0U}, {65531U, 0U, 0U}}},
       {{{2U, 2U, 2U}, {1U, 1U, 1U}}}}},
     {"zero-run",
      {20U, 2U, 5U},
      7U,
      "26c14907169e1b4254a18f299afa6aec6a06655b76d6d6067ab1938e964e4485",
      "4e65285e650a360f443a4924e7caee49f419179d9613682c162ab6c5ee39046e",
      "1d9b023eb0fffb1b54329ef89e0fd31348d5cd1c79ed747468f433f206c40e49",
      "5d8fc333ec5a5b1540f7327ee488023e6e83c7c0b2eb4ef19ba1711c455d1730",
      52U,
      "a4e3c000000000",
      {5U, 17U, 11U, 6U, {5U, 4U, 9U}, {0U, 0U, 0U, 0U}, 3U, 85U, 170U},
      39U,
      "8200000000",
      {{5U, 5U, 4U, 1U, {4U, 1U, 0U}, {0U, 0U, 0U, 0U}, 1U, 85U, 128U},
       3U,
       2U,
       9U,
       {{{3U, 0U, 0U}, {2U, 0U, 0U}}},
       {{{3U, 0U, 2U}, {7U, 0U, 0U}}},
       {{{5U, 9U, 5U}, {2U, 2U, 2U}}}}},
     {"max-count",
      {65536U, 16383U, 4U},
      0U,
      "cede5dd476e08466bac89c3c423a5f98e6d64d013a9209d004e6980e7e2b820b",
      "68dece1005f31bc996ee21811c9befdf44df046222c859ca4e53b96ceca04d03",
      "7ed8e238ae1265b3dc9902587fc0e6286a9507c4e3a74258a3d0743a2705b302",
      "769701cab3315c81d4c0c68c0f9822a363a1a7b30d73d222ee038170482befc9",
      254U,
      "8000000000000000000000000000000000000000000000000000fbe400000000",
      {32767U, 32773U, 32770U, 3U, {209U, 6U, 5U}, {62U, 62U, 62U, 62U}, 5U, 85U, 255U},
      134U,
      "0000000000000000000000000400000000",
      {{32767U, 16383U, 16383U, 0U, {100U, 0U, 0U}, {31U, 31U, 31U, 31U}, 1U, 128U, 255U},
       16383U,
       16384U,
       16U,
       {{{16384U, 0U, 0U}, {16383U, 0U, 0U}}},
       {{{3U, 0U, 0U}, {0U, 0U, 0U}}},
       {{{16U, 16U, 16U}, {16U, 16U, 16U}}}}},
     {"literal-exhausted",
      {33U, 5U, 3U},
      10U,
      "59a6c3af3a6e8617e6c2d6ea144678e03a1c8a2f8ffd5c21ac372b4ce42211b5",
      "2c749102af8952fbbed5fe95192883a4153e80448eb125c01a8b2961c0b266e9",
      "287a3387a6a65e0b5483d02992ed2649ef4a9f48d79c7c1d3484acfaec7367d3",
      "b4c6c51bff11c6daca2ab8d549d7b3282eda6a3036a430ad4f4d03b1e38526b6",
      60U,
      "c43a8fd000000000",
      {11U, 27U, 19U, 8U, {9U, 8U, 9U}, {0U, 0U, 0U, 0U}, 4U, 50U, 188U},
      48U,
      "e5fb00000000",
      {{11U, 16U, 10U, 6U, {3U, 5U, 6U}, {0U, 0U, 0U, 0U}, 5U, 53U, 186U},
       5U,
       6U,
       16U,
       {{{6U, 0U, 0U}, {3U, 2U, 0U}}},
       {{{0U, 0U, 0U}, {0U, 4U, 3U}}},
       {{{8U, 8U, 8U}, {16U, 13U, 16U}}}}},
     {"excess-exhausted",
      {183U, 5U, 63U},
      100U,
      "210e104a95762a48ab0f5b8aeabae9cdb9ec1d441681f1a941f9fe4631c6adc5",
      "29c346c35956ca6fbee07bd3a3c27d9865922429563f4b72d07f868da009edfc",
      "825ed60b2a9f15b2093646cd383368fb031394b5662803554de8b297b7e6c22e",
      "05b2456fcfd6b268775628f868f44d44ced26543e5ea33ebb55d4d4b486ff336",
      87U,
      "9fa5ab0efc614000000000",
      {11U, 55U, 33U, 22U, {16U, 19U, 18U}, {0U, 0U, 0U, 0U}, 5U, 40U, 189U},
      71U,
      "7f2e91fe8800000000",
      {{11U, 37U, 21U, 16U, {9U, 17U, 11U}, {0U, 0U, 0U, 0U}, 5U, 80U, 170U},
       6U,
       5U,
       24U,
       {{{6U, 0U, 0U}, {5U, 0U, 0U}}},
       {{{32U, 16U, 8U}, {0U, 0U, 0U}}},
       {{{24U, 24U, 24U}, {16U, 16U, 16U}}}}},
     {"ranked-predictor",
      {2053U, 128U, 133U},
      1408U,
      "94871ff8901943e5d03639ded5537d58e4772235e7f831e7c5a4fa8d2e289e47",
      "b71dedec76b047bd193464737ef73f229fe0b03707d0bdb06f96e5915d289efe",
      "53b23e4d27aef7ebe346f750b5fb81f13fa34631da31d0bd025e88698b79f428",
      "422186ee5381e5ef4d50d1b55b7e30200da956d6e4606903c8ded507cd5eac7f",
      115U,
      "9d2454d3b3c683efb9e56000000000",
      {257U, 1285U, 771U, 514U, {26U, 22U, 33U}, {0U, 0U, 0U, 0U}, 5U, 1U, 254U},
      72U,
      "74ba814cae00000000",
      {{257U, 269U, 262U, 7U, {20U, 7U, 11U}, {0U, 0U, 0U, 0U}, 2U, 68U, 252U},
       255U,
       2U,
       112U,
       {{{2U, 127U, 0U}, {2U, 126U, 0U}}},
       {{{5U, 1U, 1U}, {11U, 11U, 11U}}},
       {{{46U, 16U, 16U}, {106U, 16U, 16U}}}}},
     {"decay-shift",
      {4743U, 128U, 2119U},
      2112U,
      "8abc7ada66348bfdd32a5c568c901eda42d5979d95c08af78a8219c61eb4bf78",
      "d57beeeafe21fe06118ac8eb8999005796ba46b8067ad582aa60cf89ab3d8033",
      "c63f882e0b13ff0d8fbad1a521009ffd3244ca62e4025e26040f2b573174613c",
      "24c169227ef5a123509b3c29444e818543c9b03c1fe01aac79e9424a3f130170",
      259U,
      "f83384688d81f7618b2b2bc69286b752b54ae4ff22b71b8b8bcfd16b4000000000",
      {257U, 1799U, 1028U, 771U, {70U, 61U, 94U}, {0U, 0U, 0U, 0U}, 7U, 2U, 252U},
      113U,
      "f8138577fd3ec2bda8508000000000",
      {{257U, 299U, 277U, 22U, {29U, 24U, 26U}, {0U, 0U, 0U, 0U}, 9U, 64U, 252U},
       255U,
       2U,
       176U,
       {{{2U, 127U, 0U}, {2U, 126U, 0U}}},
       {{{7U, 1U, 1U}, {32U, 32U, 32U}}},
       {{{61U, 26U, 31U}, {166U, 26U, 31U}}}}},
     {"step-clamp",
      {12507U, 6U, 12290U},
      193U,
      "5db132991bffdd5c654b8614d8c4630012ef92b6e42bdcf5cd87c4ddaada63e1",
      "51d06f48a1ade4aa984fe19bb0b40f0b9932e1e680d7ccca5a57caad94a7161f",
      "bdd4fc095f807573635db116c4b44436fd08d8717e4b4c8a835068b205f6a45d",
      "75791180855efeb71952769dd599927cf1ec21ebdfc0b77b2574151db2a824bf",
      129U,
      "fff000fe07f7fa15374bb2b28000000000",
      {13U, 127U, 70U, 57U, {35U, 36U, 24U}, {0U, 0U, 0U, 0U}, 6U, 41U, 188U},
      103U,
      "fff0007e07f7fa780a00000000",
      {{13U, 82U, 45U, 37U, {24U, 29U, 16U}, {0U, 0U, 0U, 0U}, 6U, 66U, 170U},
       9U,
       4U,
       71U,
       {{{2U, 5U, 0U}, {2U, 4U, 0U}}},
       {{{0U, 0U, 1U}, {0U, 0U, 1U}}},
       {{{63U, 27U, 44U}, {37U, 16U, 26U}}}}},
     {"alternating",
      {24551U, 256U, 7271U},
      16256U,
      "d6bdbe4e0e5052aedbf8cde877dba6a64c800f41ba734ee207f90f1eab015aae",
      "e2a2361c74f362930ee8af56f0a89a0adce8cab6ad63d6b09aeca034550069d4",
      "cfa0702d796d789b7c42c98281fc0510b2c0d899ae7419c36c77a078cf165e2d",
      "eeefea7a22e90b0dce4da8df84a7378694e7e5ce6e5741256fad18089fc33fcf",
      3239U,
      "c14cf799eef0e981495278f0bcc2282a44a7c3c47420cc6a3d9325debf701213c28247dac7f9f53cd85c8d1ccc22c36843f220389c8e1ef2"
      "1755be3c803430a7b823182df810dc614d5a50ea977f00ed9e35dab0edb5ecd40e57ae3406c95fdf8cf04ad42392a7f21c5748e38e41a805"
      "a5e172837c9d248233d23a4c8b31f05a8c663d0496db463db1e4d48f8ea39cc64b5941902a50b0bd3b4b9f4e58defbee571b0138fdd486c0"
      "dd6d7991fbd6b8dde1f8158c72547a010be7c48d8dd23c139f082d0cbbcb3df1400e99157167c2ef12cb58b1ad871066b1dc20d5b48d0edd"
      "5ed4d38f2bce4615395f3f407bbc8d20298c94819f38a9a5e222506bb0527f3a37361344955a5b76d96dee19028d5b08c229cd7b5b776f65"
      "c2cff3b59a884b5566ee456cbbbb1f2aab2dbe90d06ae51fda42c58d7f874fe211a630eca0485dec57d92152bddbafee179953de80e6386a"
      "aee080d6fe2ef9183f104e8718c499734524e73fbc3e10f14b5a5d134218859de71519ba0921b96f4b55a915869015455a28c8f7cced2a9e"
      "433fd9530cf91d7c5000000000",
      {513U, 5023U, 2768U, 2255U, {909U, 850U, 1446U}, {0U, 0U, 0U, 0U}, 8U, 5U, 247U},
      3256U,
      "a533dfddf9d9561aac2dfd84b9c0ec568e3c00b7c78db08c6fd5529a6b12e706a4c7714c1e8402530b0f0ad3947e7c25835adc57b46cc80c"
      "c84fc1b3e5223a657df866b719b29a6676cf69d4768205d07e7ad664987e2801dcbb106328e30041c4fbd59b6bc32d91ebf0960bbad97423"
      "a0275ace26ccc02653330e5513a9c9ead50823b6ee16ef4c36db9afda1089e154bdee099a1fe4fede6f6455fc71713ab8150c15fde9b0449"
      "40937365eb4e67d64d888d7c55bed037babea62e6d968a0ea7b9ca77d57258d44934baae1b96c9f37fe59ed367286ba9e7629ac66982c174"
      "ac144c4f35f0c2c5ff6529f18e2bf9bf593600479206821464c7b7af33d971676bf01a677326a96d10674b50faa545100fc86d11e9c87e92"
      "365b530afdfcae2b5b75851f8be93659c06f4eebad6b7e8886e389fbeb01e16e64f85383554e479779f4078e93226296c8b5618d8354b79e"
      "ca0de88045ac145be4538302a6952c1da68fb341f4fc00c151cf6318f60b7e95b3a72abd195cb48a3e12c53f57af72609c57c9345259cb3d"
      "17f543af86a6a7e6dbfcc500000000",
      {{513U, 5075U, 2793U, 2282U, {854U, 853U, 1515U}, {0U, 0U, 0U, 0U}, 10U, 5U, 247U},
       511U,
       2U,
       210U,
       {{{257U, 0U, 0U}, {243U, 13U, 0U}}},
       {{{47U, 30U, 0U}, {97U, 66U, 35U}}},
       {{{134U, 166U, 166U}, {177U, 182U, 196U}}}}},
     {"powers",
      {8223U, 13U, 4086U},
      4085U,
      "0c412ace587eb267ef575438bbb6ad21ba075cc4b513ecbc8f71e255b160925c",
      "4a3b88a20f6facbdf8a108c896fefbc2d274f1364a04a3eb8ccb7ad7c95b12ba",
      "51aa522ce29dc865ba38979886acf77a688121e6d44111abdfe0e304d18233f6",
      "e3d1de6c7c85483e6653e4510d5c513eb63cec1df082ce7cb7087da8b14b0ac4",
      298U,
      "83d4dc8541b3995fa4fed0973f729c5201eb9c9e8bae5c8f6d527fd5449c7718b64000000000",
      {27U, 297U, 162U, 135U, {70U, 51U, 143U}, {0U, 0U, 0U, 0U}, 9U, 41U, 200U},
      261U,
      "1f0c479e5ee06567903e436ffb3e8ab1eb844af5f66c37f2b08bc5311800000000",
      {{27U, 249U, 137U, 112U, {72U, 44U, 111U}, {0U, 0U, 0U, 0U}, 9U, 46U, 189U},
       25U,
       2U,
       106U,
       {{{14U, 0U, 0U}, {4U, 9U, 0U}}},
       {{{2047U, 1023U, 511U}, {2047U, 1023U, 511U}}},
       {{{101U, 101U, 101U}, {100U, 99U, 100U}}}}},
     {"rescale-repeated",
      {24578U, 4096U, 4098U},
      4096U,
      "ce755adc942815f149670dcc755bb2c305e4a9cef04859a539c4aa0c947e27ef",
      "ea6bed229e52e1b8a6b4529a458abc8ad644c1502bd2389b2b99278bf1b22134",
      "4d39181812f5f7fc07db3e09d5a1d20cc2dc92130b980197effe154216d4b09c",
      "0bc940b96dd1e465f86d0a757d6a732aae260f29b45f5f9db4bc0776fb85f19e",
      223U,
      "91de94b85dc21090e2a31dd03a79e3ca06569784c8a3066400000000",
      {8193U, 24579U, 16386U, 8193U, {68U, 40U, 81U}, {42U, 42U, 42U, 42U}, 4U, 1U, 255U},
      118U,
      "4b1238000000000000000400000000",
      {{8193U, 8197U, 8194U, 3U, {75U, 4U, 5U}, {14U, 14U, 14U, 14U}, 3U, 68U, 255U},
       8191U,
       2U,
       48U,
       {{{2U, 4095U, 0U}, {2U, 4094U, 0U}}},
       {{{2U, 1U, 1U}, {1U, 1U, 1U}}},
       {{{46U, 16U, 16U}, {46U, 16U, 16U}}}}},
     {"fixed-xorshift",
      {12337U, 257U, 3677U},
      7632U,
      "d61b555d82d9dbf1da95f885d4a3c9150e065762ae97154c721a377ea751638e",
      "33639e32b2a53380112c35d3fa20066fc6dd7ee6ff4b6a6478a9cdf3531e5e99",
      "cf9044b2f491ed5937806ab7820ce28af99506950be0410d14ddbbbcb495e0df",
      "0b7df0cd9b86b99570244caf5cf58e1548f6801730ac819f0887bf951e8177ae",
      3034U,
      "9d3da41924327b6d285355969d89806d61eda3ae86157986caff9ae28b877c7b000863ac1ff809cc90e6d11fb2edf50b731278d9a17e23fc"
      "88acab45c8a57de60074524396428d1bb8dfdd02f2e0b655227934ba207d77efffa8489124f43447b3244da6e8712c01fcd091533c5888ea"
      "c5f6c9139c8513c3363308c55b8bdc3c16aa9b9d8268766a845bba0cd9a2728bad7b4e3f27511eb6ff9c1320f5ddc9a18137f37a743221a6"
      "ac6467d16cea9c351af9dff55590166aacdb5a7645b7d7eb715909b58a054b47dde9cdef02c4e2494b62f407578d2045ec83daf8c1eabe32"
      "8a68c4bbb471c9cae874e3ab4b45b97a816e2135ae041b980268f2ff58eabe99e47532a4d3b44410a12b355ffda750f8a4471b2163e05f67"
      "c428cd40a31a74798acc77a598112eaa4ec4fd7db9ccdb04e38d21ab58aefc40020a6fda12d695b6d7c63692c5df3fdd656a1faf0fb56597"
      "0381a0be5e7d02b0d327acf551fdcc65a09652522da10f8c65dd5a8c1d3f155e47d46137256d3f4000000000",
      {515U, 4167U, 2341U, 1826U, {831U, 830U, 1339U}, {0U, 0U, 0U, 0U}, 12U, 5U, 247U},
      3083U,
      "74f8efd41ad1a9d348153e1a90f0b657ca1bb6dd3fe2daad5d7eed70cb068d626124f6c8da0403bfe5814bc107f0598f2be29b18ad26bf7c"
      "2e2d044f03a811e9584a2a770f1440dc76eacaf54ebfc000719a67bb93b8bdcf352c3152283a521b2c75dc01f4b47efe07be94b27783777a"
      "51838c37767a1c814fe34c8afe9799b37a7b1092b392571a3c12c346c4f3c21e2a1d892d03901d7194f79053ef96dad660c32780d6017c50"
      "79ba93bb1fd5089a98af3fab64a304c82be90fbe6e21f07fe9c47e5ba20e3333714ac8cd2e4916c3d9362447726587dc2439eb455339ec6c"
      "a272f9460ab0f2bca1f3ba4071f8029ec3f44e78f338097f57e1143ef94beb3bf3c3a741e05db30a1c13f9f430ab56b21ff55d638107d2c2"
      "d075836d7581e0e411523db900e70ffa7555cbe3e7313bb33f86c4e5335f56993bc76c625ea6eefda44ea819b10fa10a308da382c73e7169"
      "44a8d34bebe555b06fb10134f7ed14e1e14271077dc4eebdd71dd72b7aa63df28822212666ad7dca3f8ecad90dc000000000",
      {{515U, 4257U, 2385U, 1872U, {835U, 791U, 1423U}, {0U, 0U, 0U, 0U}, 13U, 3U, 233U},
       513U,
       2U,
       174U,
       {{{195U, 20U, 43U}, {149U, 37U, 71U}}},
       {{{20U, 5U, 27U}, {29U, 39U, 45U}}},
       {{{117U, 137U, 125U}, {157U, 142U, 147U}}}}}}};
using Values = std::vector<std::uint32_t>;
struct Fixture {
    Values runs, qs;
};
std::vector<Fixture> fixtures() {
    std::vector<Fixture> out{
        {{1U, 0U}, {0U}}, {{1U, 9U}, {4U}}, {{1U, 65531U}, {0U}}, {{1U, 0U}, {65531U}}, {{2U, 0U, 3U}, {0U, 7U}}};
    Fixture max{Values(16384U, 0U), Values(16383U, 0U)};
    max.runs.front() = 1U;
    max.runs.back() = 3U;
    out.push_back(std::move(max));
    out.push_back({{3U, 0U, 0U, 0U, 0U, 0U}, {1U, 2U, 3U, 4U, 0U}});
    out.push_back({{1U, 2U, 4U, 8U, 16U, 32U}, {100U, 0U, 0U, 0U, 0U}});
    Fixture ranked{Values(129U, 1U), Values(128U, 11U)};
    ranked.runs.back() = 5U;
    out.push_back(std::move(ranked));
    Fixture decay{Values(129U, 1U), Values(128U, 32U)};
    std::fill_n(decay.runs.begin(), 64U, 32U);
    std::fill_n(decay.qs.begin(), 64U, 1U);
    decay.runs.back() = 7U;
    out.push_back(std::move(decay));
    out.push_back({{4096U, 4096U, 4096U, 1U, 1U, 0U, 0U}, {64U, 64U, 64U, 1U, 0U, 0U}});
    Fixture alternating{{3U}, {}};
    for (std::uint32_t i = 0U; i < 256U; ++i) {
        alternating.runs.push_back(i % 11U == 0U ? 0U : (i * 17U) % 64U);
        alternating.qs.push_back(i * 31U % 128U);
    }
    out.push_back(std::move(alternating));
    out.push_back({{1U, 0U, 1U, 2U, 3U, 7U, 15U, 31U, 63U, 127U, 255U, 511U, 1023U, 2047U},
                   {0U, 1U, 2U, 3U, 7U, 15U, 31U, 63U, 127U, 255U, 511U, 1023U, 2047U}});
    Fixture repeated{Values(4097U, 1U), Values(4096U, 1U)};
    repeated.runs.back() = 2U;
    out.push_back(std::move(repeated));
    Fixture random{{1U}, {}};
    std::uint32_t state = 0x5c71d3a9U;
    auto next = [&]() {
        state ^= state << 13U;
        state ^= state >> 17U;
        state ^= state << 5U;
        return state;
    };
    for (std::uint32_t i = 0U; i < 257U; ++i) {
        random.qs.push_back(next() % 64U);
        random.runs.push_back(next() % 32U);
    }
    out.push_back(std::move(random));
    return out;
}
Bytes le32(const Values& input) {
    Bytes out;
    out.reserve(4U * input.size());
    for (auto v : input)
        for (unsigned j = 0U; j < 4U; ++j)
            out.push_back(static_cast<std::byte>((v >> (8U * j)) & 255U));
    return out;
}
std::pair<Bytes, Bytes> control_length(const Fixture& input) {
    check(input.runs.size() == input.qs.size() + 1U);
    Bytes control, length(2U * input.qs.size());
    const auto cap = 3U * input.runs.size();
    control.reserve(cap);
    for (auto v : input.runs)
        js::detail::push_run(control, v, cap);
    for (std::size_t j = 0U; j < input.qs.size(); ++j) {
        auto v = input.qs[j];
        check(v <= 65535U);
        length[j] = static_cast<std::byte>(v & 255U);
        length[input.qs.size() + j] = static_cast<std::byte>(v >> 8U);
    }
    return {std::move(control), std::move(length)};
}
template <class F> void refusal(Fault expected, F run) {
    ++refused;
    bool got = false;
    try {
        run();
    } catch (const js::Refusal& error) {
        got = true;
        check(error.why() == expected);
    }
    check(got);
}
void paired_decode(Fault expected, Geometry g, View b, std::uint32_t bits) {
    refusal(expected, [&]() { (void)jr::decode(g, b, bits, jr::named_bytes); });
    refusal(expected, [&]() { (void)jo::decode(g, b, bits, jr::named_bytes); });
}
void paired_encode(Fault expected, Geometry g, View c, View l, std::size_t cap = jr::max_payload,
                   std::size_t budget = jr::named_bytes, const std::atomic_bool* stop = nullptr) {
    refusal(expected, [&]() { (void)jr::encode(g, c, l, cap, budget, stop); });
    refusal(expected, [&]() { (void)jo::encode(g, c, l, cap, budget, stop); });
}
std::uint64_t rank_control() {
    std::uint64_t count = 0U;
    auto one = [&](std::uint32_t upper, std::uint32_t p, std::uint32_t x) {
        const auto rank = jr::rank(x, p, upper);
        check(rank == jo::rank(x, p, upper) && jr::unrank(rank, p, upper) == x && jo::unrank(rank, p, upper) == x);
        ++count;
    };
    for (std::uint32_t u = 0U; u <= 64U; ++u)
        for (std::uint32_t p = 0U; p <= u; ++p) {
            std::array<bool, 65U> seen{};
            for (std::uint32_t x = 0U; x <= u; ++x) {
                one(u, p, x);
                const auto r = jr::rank(x, p, u);
                check(!seen[r]);
                seen[r] = true;
            }
            check(std::all_of(seen.begin(), seen.begin() + static_cast<std::ptrdiff_t>(u + 1U),
                              [](bool x) { return x; }));
        }
    for (std::uint32_t u : {255U, 256U, 257U, 32767U, 32768U, 65535U, 65536U}) {
        const std::array<std::uint32_t, 5U> centers{0U, 1U, u / 2U, u - 1U, u};
        for (auto p : centers)
            for (std::uint32_t x = 0U; x <= u; ++x)
                one(u, p, x);
    }
    check(count == 1080570U && jr::rank(65536U, 0U, 65536U) == 65536U && jo::unrank(65536U, 0U, 65536U) == 65536U);
    return count;
}
using Bits = std::vector<bool>;
Bits primitive(std::uint32_t rank, std::uint32_t upper, bool oracle) {
    Bits out;
    auto emit = [&](bool, unsigned, unsigned, bool bit) { out.push_back(bit); };
    if (oracle)
        (void)jo::independent::pack(rank, upper, emit);
    else
        (void)jr::detail::pack_rank(rank, upper, emit);
    return out;
}
std::uint32_t primitive_cold(const Bits& wire, std::uint32_t upper, bool oracle) {
    std::size_t cursor = 0U;
    auto take = [&](bool, unsigned, unsigned) {
        jr::need(cursor < wire.size(), Fault::bits);
        return wire[cursor++];
    };
    // vector<bool>::reference is converted before crossing the callback.
    auto read = [&](bool a, unsigned b, unsigned c) { return static_cast<bool>(take(a, b, c)); };
    const auto rank = oracle ? jo::independent::take(upper, read).first : jr::detail::take_rank(upper, read).first;
    jr::need(cursor == wire.size(), Fault::canonical);
    return rank;
}
std::uint64_t width_control() {
    std::uint64_t count = 0U;
    for (std::uint32_t u : {0U, 1U, 2U, 3U, 7U, 8U, 255U, 256U, 257U, 32767U, 32768U, 65535U, 65536U})
        for (std::uint32_t r = 0U; r <= u; ++r) {
            const auto a = primitive(r, u, false), b = primitive(r, u, true);
            check(a == b && primitive_cold(a, u, false) == r && primitive_cold(b, u, true) == r);
            ++count;
        }
    const auto max = primitive(65536U, 65536U, false);
    check(max.size() == 32U && std::all_of(max.begin(), max.begin() + 16, [](bool b) { return b; }) &&
          std::none_of(max.begin() + 16, max.end() - 1, [](bool b) { return b; }) && max.back() && count == 197408U);
    return count;
}
void primitive_refusals() {
    for (bool oracle : {false, true}) {
        auto ranker = oracle ? jo::rank : jr::rank;
        auto inverse = oracle ? jo::unrank : jr::unrank;
        constexpr auto large = std::numeric_limits<std::uint32_t>::max();
        refusal(Fault::geometry, [&]() { (void)ranker(large, 0U, 65536U); });
        refusal(Fault::geometry, [&]() { (void)inverse(65537U, 0U, 65536U); });
        refusal(Fault::geometry, [&]() { (void)ranker(0U, 65537U, 65536U); });
        refusal(Fault::geometry, [&]() { (void)ranker(0U, 0U, 65537U); });
        refusal(Fault::geometry, [&]() { (void)inverse(large, 0U, 1U); });
        refusal(Fault::canonical, [&]() { (void)primitive_cold({false}, 0U, oracle); });
        refusal(Fault::bits, [&]() { (void)primitive_cold({}, 1U, oracle); });
        refusal(Fault::bits, [&]() { (void)primitive_cold({true}, 1U, oracle); });
        refusal(Fault::coverage, [&]() { (void)primitive_cold({true, true, true, true}, 5U, oracle); });
        refusal(Fault::canonical, [&]() { (void)primitive_cold({false, false}, 1U, oracle); });
        refusal(Fault::bits, [&]() { (void)primitive_cold(Bits(16U, true), 65536U, oracle); });
        Bits overflow(32U, true);
        overflow.back() = false;
        refusal(Fault::coverage, [&]() { (void)primitive_cold(overflow, 65536U, oracle); });
    }
}
struct Totals {
    std::uint64_t logical{}, phrases{}, oldBytes{}, newBytes{}, selected{}, offers{}, ties{}, losses{};
    std::uint64_t decisions{}, renorm{}, coded{}, forced{};
};
bool cap_controls(const Spec& spec, View ctrl, View len, const Bytes& expected_old, const Bytes& expected) {
    const auto short_a = jr::encode(spec.g, ctrl, len, expected.size() - 1U, jr::named_bytes);
    const auto short_b = jo::encode(spec.g, ctrl, len, expected.size() - 1U, jr::named_bytes);
    check(!short_a.retained && !short_b.retained && short_a.payload.empty() && short_b.payload.empty() &&
          short_a.payload.capacity() == 0U && short_b.payload.capacity() == 0U && short_a.bits == spec.bits &&
          short_b.bits == spec.bits && short_a.work == spec.work && short_b.work == spec.work);
    const auto strict_a = jr::encode(spec.g, ctrl, len, expected_old.size() - 1U, jr::named_bytes);
    const auto strict_b = jo::encode(spec.g, ctrl, len, expected_old.size() - 1U, jr::named_bytes);
    const bool win = expected.size() < expected_old.size();
    check(strict_a.retained == win && strict_b.retained == win && strict_a.work == spec.work &&
          strict_b.work == spec.work && strict_a.bits == spec.bits && strict_b.bits == spec.bits &&
          (win ? (strict_a.payload == expected && strict_b.payload == expected)
               : strict_a.payload.empty() && strict_b.payload.empty()));
    return win;
}
void run_case(std::size_t i, const Fixture& input, Totals& totals) {
    case_ordinal = i + 1U;
    const auto& spec = specs[i];
    check(spec.g.count == input.qs.size() && input.runs.size() == input.qs.size() + 1U);
    std::uint32_t m = 0U, q = 0U;
    for (auto v : input.runs)
        m += v;
    for (auto v : input.qs)
        q += v;
    check(m == spec.g.literals && q == spec.excess && m + q + 4U * spec.g.count == spec.g.n);
    check(sha256(le32(input.runs)) == spec.runSha && sha256(le32(input.qs)) == spec.qSha);
    const auto [ctrl, len] = control_length(input);
    check(sha256(ctrl) == spec.controlSha && sha256(len) == spec.lengthSha);
    const auto old = js::encode(spec.g, ctrl, len, js::max_n, js::named_bytes);
    const auto old_oracle = js::oracle::encode(spec.g, ctrl, len, js::max_n, js::named_bytes);
    const auto expected_old = bytes(spec.oldHex), expected = bytes(spec.hex);
    check(old.retained && old_oracle.retained && old.payload == expected_old && old_oracle.payload == expected_old &&
          old.bits == spec.oldBits && old_oracle.bits == spec.oldBits && old.work == spec.oldWork &&
          old_oracle.work == spec.oldWork);
    const auto a = jr::encode(spec.g, ctrl, len, expected.size(), jr::named_bytes);
    const auto b = jo::encode(spec.g, ctrl, len, expected.size(), jr::named_bytes);
    check(a.retained && b.retained && a.payload == expected && b.payload == expected && a.bits == spec.bits &&
          b.bits == spec.bits && a.work == spec.work && b.work == spec.work);
    const auto da = jr::decode(spec.g, b.payload, b.bits, jr::named_bytes);
    const auto db = jo::decode(spec.g, a.payload, a.bits, jr::named_bytes);
    check(da.control == ctrl && da.length == len && db.control == ctrl && db.length == len && da.work == spec.work &&
          db.work == spec.work);
    const bool win = cap_controls(spec, ctrl, len, expected_old, expected);
    auto bad = expected;
    bad[(spec.bits - 1U) / 8U] |= static_cast<std::byte>(128U >> ((spec.bits - 1U) % 8U));
    paired_decode(Fault::bits, spec.g, bad, spec.bits);
    paired_decode(Fault::bits, spec.g, View(expected).first(expected.size() - 1U), spec.bits);
    totals.logical += spec.g.n;
    totals.phrases += spec.g.count;
    totals.oldBytes += expected_old.size();
    totals.newBytes += expected.size();
    totals.selected += std::min(expected_old.size(), expected.size());
    totals.offers += win ? 1U : 0U;
    totals.ties += expected.size() == expected_old.size() ? 1U : 0U;
    totals.losses += expected.size() > expected_old.size() ? 1U : 0U;
    totals.decisions += a.work.coding.decisions;
    totals.renorm += jr::detail::renorm(a.work);
    totals.coded += a.work.coded;
    totals.forced += a.work.forced;
}
void negative_controls() {
    phase = 3U;
    case_ordinal = 0U;
    const auto ctrl = bytes("0100"), len = bytes("0000"), fixed = bytes("4000000000");
    paired_encode(Fault::geometry, {5U, 0U, 1U}, ctrl, len);
    paired_encode(Fault::geometry, {4U, 1U, 1U}, ctrl, len);
    paired_encode(Fault::geometry, {5U, 1U, 0U}, ctrl, len);
    paired_encode(Fault::geometry, {5U, 1U, 2U}, ctrl, len);
    paired_encode(Fault::geometry, {65536U, 16384U, 1U}, ctrl, len);
    paired_encode(Fault::geometry, {65537U, 1U, 1U}, ctrl, len);
    paired_encode(Fault::geometry, {5U, 1U, 1U}, View(ctrl).first(1U), len);
    paired_encode(Fault::geometry, {5U, 1U, 1U}, ctrl, View(len).first(1U));
    paired_encode(Fault::coverage, {5U, 1U, 1U}, bytes("0001"), len);
    paired_encode(Fault::coverage, {5U, 1U, 1U}, ctrl, bytes("ffff"));
    paired_encode(Fault::coverage, {5U, 1U, 1U}, bytes("010000"), len);
    paired_encode(Fault::control, {5U, 1U, 1U}, bytes("810000"), len);
    paired_encode(Fault::budget, {5U, 1U, 1U}, ctrl, len, jr::max_payload + 1U);
    paired_encode(Fault::budget, {5U, 1U, 1U}, ctrl, len, 5U, jr::named_bytes - 1U);
    const std::atomic_bool stopped{true};
    paired_encode(Fault::cancelled, {5U, 1U, 1U}, ctrl, len, 5U, jr::named_bytes, &stopped);
    paired_decode(Fault::geometry, {5U, 1U, 0U}, fixed, 34U);
    paired_decode(Fault::geometry, {4U, 1U, 1U}, fixed, 34U);
    paired_decode(Fault::geometry, {5U, 1U, 2U}, fixed, 34U);
    paired_decode(Fault::bits, {5U, 1U, 1U}, fixed, 33U);
    paired_decode(Fault::bits, {5U, 1U, 1U}, fixed, 14678755U);
    paired_decode(Fault::coverage, {10U, 1U, 6U}, bytes("f400000000"), 38U);
    paired_decode(Fault::canonical, {5U, 1U, 1U}, bytes("c000000000"), 34U);
    paired_decode(Fault::canonical, {5U, 1U, 1U}, bytes("0000000000"), 34U);
    paired_decode(Fault::bits, {5U, 1U, 1U}, bytes("4000000001"), 34U);
    for (bool oracle : {false, true}) {
        refusal(Fault::budget, [&]() {
            if (oracle)
                (void)jo::decode({5U, 1U, 1U}, fixed, 34U, jr::named_bytes - 1U);
            else
                (void)jr::decode({5U, 1U, 1U}, fixed, 34U, jr::named_bytes - 1U);
        });
        refusal(Fault::cancelled, [&]() {
            if (oracle)
                (void)jo::decode({5U, 1U, 1U}, fixed, 34U, jr::named_bytes, &stopped);
            else
                (void)jr::decode({5U, 1U, 1U}, fixed, 34U, jr::named_bytes, &stopped);
        });
    }
    const auto altered = jr::encode({10U, 1U, 6U}, bytes("0204"), len, 8U, jr::named_bytes);
    const auto alt = jo::decode({10U, 1U, 6U}, altered.payload, altered.bits, jr::named_bytes);
    check(alt.control == bytes("0204") && alt.length == len);
}
}  // namespace
int main() {
    check(sha256({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check(sha256(bytes("616263")) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    phase = 1U;
    const auto ranks = rank_control(), widths = width_control();
    primitive_refusals();
    phase = 2U;
    const auto all = fixtures();
    check(all.size() == specs.size());
    Totals totals{};
    for (std::size_t i = 0U; i < specs.size(); ++i)
        run_case(i, all[i], totals);
    negative_controls();
    check(totals.logical == 285859U && totals.phrases == 21283U && totals.oldBytes == 1003U &&
          totals.newBytes == 935U && totals.selected == 927U && totals.offers == 12U && totals.ties == 1U &&
          totals.losses == 2U && totals.decisions == 34871U && totals.renorm == 6926U && totals.coded == 26158U &&
          totals.forced == 16423U);
    check(refused == 136U);
    std::cout << "FLITZ_RAM_CR_JR_DIRECTED_PASS cases=15 logical=" << totals.logical << " phrases=" << totals.phrases
              << " old=" << totals.oldBytes << " new=" << totals.newBytes << " strict_selected=" << totals.selected
              << " offers=" << totals.offers << " ties=" << totals.ties << " losses=" << totals.losses
              << " ranks=" << ranks << " widths=" << widths << " decisions=" << totals.decisions
              << " renorm=" << totals.renorm << " coded=" << totals.coded << " forced=" << totals.forced
              << " refused=" << refused << " checks=" << checks << " model=" << jr::model_bytes
              << " named=" << jr::named_bytes << " frame=NO corpus=NO device=NO product=NO\n";
}
