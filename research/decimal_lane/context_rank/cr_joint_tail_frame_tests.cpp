// Original CR-JT complete carrier directed synthetic fixture, no corpus.
#include "cr_joint_tail_frame_oracle.hpp"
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
namespace f = flitz::research::cr_joint_tail_frame;
namespace fo = f::oracle;
namespace old = flitz::research::cr_joint_literal_frame;
namespace oldx = flitz::research::cr_joint_literal_frame_oracle;
namespace jl = flitz::research::cr_joint_literal;
namespace jt = flitz::research::cr_joint_tail;
namespace jo = jt::oracle;
namespace js = flitz::research::cr_joint_schedule;
namespace cr = flitz::research::context_rank;
namespace ox = flitz::research::context_rank_frame_oracle;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
using f::Bytes;
using f::View;
inline constexpr f::Admission full{f::named, 65536U, 65536U, 65536U};
inline constexpr old::Admission prior_full{old::named, 65536U, 65536U, 65536U};
std::size_t checks = 0U, phase = 0U, case_ordinal = 0U, refusal_ordinal = 0U;
void check(bool good, const std::source_location where = std::source_location::current()) {
    ++checks;
    if (!good) {
        (void)std::fprintf(stderr, "CR_JT_FRAME_FIXTURE_HOLD phase=%zu case=%zu refusal=%zu line=%u checks=%zu\n",
                           phase, case_ordinal, refusal_ordinal, static_cast<unsigned>(where.line()), checks);
        throw std::runtime_error("CR-JT directed complete fixture mismatch");
    }
}
// Exact original test SHA and prior fixture builders retained from CR-JL.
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
    std::size_t n, period;
    std::uint32_t seed;
    std::size_t first_copy;
    unsigned kind;
    std::size_t phrases, literals;
    std::string_view source_sha, literal_sha, plan_sha;
};
constexpr std::array<Case, 7U> cases{
    {{32768U, 256U, 496300195U, 4096U, 0U, 57U, 758U,
      "41d82dde6b16f2d1deb463fe2fed22af008acb1dc02a3cc567f75c46e820e872",
      "9c553badfc13b2bc8faa859bf115d5077f9b17e7f4dd57a7b1db56823ee8063a",
      "39c0852656d37dec539165fb50461de5631193c60f57d830b1b4e9af8dcae41f"},
     {16384U, 64U, 1118226457U, 2048U, 1U, 114U, 289U,
      "d99f9f8a0f2650a9d665655b2df772cf42f7f98f0e53e7023f2c4545bb89207d",
      "8ec5221f9723495fea165b3b4cd6c85c240ce80553580c82818d4c6b886454d3",
      "81fab16099578e6b1c6f5e60a9df151ae514bede908a005e0d122a3db25a2dd2"},
     {65536U, 1024U, 2480398773U, 4096U, 2U, 79U, 2737U,
      "291bfbacf18b5533de77cbe1600d13efef6effe0f4edad7aab6a8b9a19e38e16",
      "8530e2bf8d9900f4ac525f0221aebb41ee58a2f6de0d938c6171e10bdf84d20e",
      "9f74f745f8b52bc9884f0d85ccb12f19a838256a69efbea40bd124acbb1c63ac"},
     {65536U, 1U, 0U, 65535U, 3U, 1U, 1U, "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31",
      "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
      "acc3035f3f44d55702b6ed79ba323304677464158eb0062c612c8e3ac9c45525"},
     {16384U, 0U, 2836858323U, 0U, 4U, 455U, 14564U, "232f9314604d819bb68f17ab91b03c900acb454b072ad59b34bad28f89100914",
      "2c553d8a7502fbfa9e4ac172012de8af5a731f6c89a3717ce7908d87b639bc9c",
      "070b55877b8d71a583d339d628d1f26f3fbe1af50ec3cefa49a7f0a8f154d7bf"},
     {20480U, 128U, 3542707279U, 1024U, 5U, 127U, 1953U,
      "296f79ab5765577423f4bd9c985a92a142cf61e847eeed78b0dd516d3a28858d",
      "33f635ab6ea6ac3cb568e6db4a653713f4e03fc8dbea1505a67873fb72b5b6ee",
      "4d33e3bb7d543e58cea0854225dd3ec1d6f02f73f987a607615b89411a9b4d3a"},
     {16384U, 17U, 0U, 4096U, 6U, 111U, 236U, "46f1e0d7a089f68809af8b5928742ef31ed55f2a3b63928be1806bb2b1db9f7b",
      "16d16a0c0ab28f821a24d08ff8ba1712580623bbd847d57b7d0b99a81228eee8",
      "ddb5cd719d9c6506135209837e380fd04c212a68029e38197a432d402f5032e1"}}};
struct Extra {
    std::size_t n, c, m;
    std::string_view source_sha, literal_sha, plan_sha;
};
constexpr std::array<Extra, 4U> extras{
    {{4096U, 1U, 4092U, "6896d9ea3f73a4434f5832bc65714e7d066f177373f36f34dc8a6f735daa41b1",
      "5fb0417bd396903a799e32b50b626cf2ed520fae7fa3d4e8f71ea2fe0c553800",
      "7d0fa8698700b7e7ecfa2ad8e255ba474a9ee0053c6f738dc84350057563e4f0"},
     {4096U, 1U, 4092U, "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
      "ef1867751ca4403d6b2caa4c6ddc084dab73e09da008fe8eb0d02a81403312ee",
      "26828befe0a60546998deec7e8823312613735315ad18ab3d19b362eacd8e989"},
     {4096U, 1U, 4092U, "86715bfc3b04f5507f20de6d2e21ad7960e59626d7ee60d32bc48330f2e46c32",
      "1bbd77b2a0ad9976ea9eff4c3b652a6980ae84a890cc1e42e8893ade0f92b6bf",
      "c52102918ef4ccfda4a826dfb39a41f5f6a38f1b5d946b82cb583471e3cbce22"},
     {32768U, 57U, 758U, "3eaa324822e0849003bd39801b4dd54fdeffdd73e67226799e890adefb4ef46a",
      "e1b2edb602e96041b7b540f43e3eadf03a3922dfd0f2978d211cea8d4f0695ab",
      "39c0852656d37dec539165fb50461de5631193c60f57d830b1b4e9af8dcae41f"}}};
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

struct Expected {
    std::size_t n, c, m, old_body, new_body, G, P;
    std::uint32_t joint_bits;
    std::size_t direct, linked;
    std::string_view source_sha, literal_sha, plan_sha, old_sha, new_sha, joint_sha, schedule_sha, jl_sha;
    jt::Work joint_work;
};
constexpr std::array<Expected, 14U> expected{{{32768U,
                                               57U,
                                               758U,
                                               586U,
                                               566U,
                                               13U,
                                               9U,
                                               67U,
                                               0U,
                                               0U,
                                               "41d82dde6b16f2d1deb463fe2fed22af008acb1dc02a3cc567f75c46e820e872",
                                               "9c553badfc13b2bc8faa859bf115d5077f9b17e7f4dd57a7b1db56823ee8063a",
                                               "39c0852656d37dec539165fb50461de5631193c60f57d830b1b4e9af8dcae41f",
                                               "d6e3d61919b67e52f0b7bf840d82e3fd059b664f317c5990915f32f8e3f7db2c",
                                               "8cab384bc6841f265674f575f779eb95256b031f727faffa5ace6e09d2598a65",
                                               "4370398ed9957efb1ef3c94664cf12c0069fde91ea2865e2f49561106b065865",
                                               "0d673013cb7bb5c0013ae9a0081615cdfa782f1e50e1a4fc74fb049634be8760",
                                               "441f42b6009bf0645116438408f02a7f54c3fc6eefc81300b249d89a97dbb95f",
                                               {56U,
                                                0U,
                                                1U,
                                                175U,
                                                7U,
                                                {{175U, 175U, 175U, 5U, 7U, 7U, 7U, 7U}},
                                                {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                                33U,
                                                1U,
                                                1592U,
                                                4023U}},
                                              {16384U,
                                               114U,
                                               289U,
                                               362U,
                                               341U,
                                               14U,
                                               9U,
                                               72U,
                                               0U,
                                               0U,
                                               "d99f9f8a0f2650a9d665655b2df772cf42f7f98f0e53e7023f2c4545bb89207d",
                                               "8ec5221f9723495fea165b3b4cd6c85c240ce80553580c82818d4c6b886454d3",
                                               "81fab16099578e6b1c6f5e60a9df151ae514bede908a005e0d122a3db25a2dd2",
                                               "bd683aa1a03d156224d431ad887134cc2390ce531c0799b5213d71fcae4ff7a2",
                                               "7f8bfe92f21dc72c0b9af590c9ac937972d0c18d06659233243d2b8fee4cf02b",
                                               "5b1848bb8e32101f12f00d9e77734a5ab839e8c5685f37b0cf21fb4075f0c2d9",
                                               "97df4e995f7450fcba3d75b55f99c477440408481718cd10f100374d83a349cb",
                                               "ade1790eab667313f0f4697c0af76b4828e54a23cae1af7eb5f395c4ee3b21be",
                                               {113U,
                                                0U,
                                                1U,
                                                346U,
                                                5U,
                                                {{346U, 346U, 346U, 5U, 5U, 5U, 5U, 5U}},
                                                {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                                38U,
                                                1U,
                                                1592U,
                                                4055U}},
                                              {65536U,
                                               79U,
                                               2737U,
                                               1960U,
                                               1940U,
                                               14U,
                                               10U,
                                               73U,
                                               0U,
                                               0U,
                                               "291bfbacf18b5533de77cbe1600d13efef6effe0f4edad7aab6a8b9a19e38e16",
                                               "8530e2bf8d9900f4ac525f0221aebb41ee58a2f6de0d938c6171e10bdf84d20e",
                                               "9f74f745f8b52bc9884f0d85ccb12f19a838256a69efbea40bd124acbb1c63ac",
                                               "40e646c0992765a36aed21e2ac077296dc7e6b616c9a5e93ab08bc55520f74c3",
                                               "5a1244ec34e6b4c2441fa48caadf00c3193b450a3976c58cbf3a6be036bff016",
                                               "2a749313dcd257a95e6ca82ead76bfab0e64735f5c7bc3ccc0dde011ff21ba23",
                                               "5bc1cacd57b8e63223e498ef588e0e0e757975309dc307be90a35ba15478bb8b",
                                               "d40f268d807862c0aa8cd2174c58c95f65afe2e218fdbe69522f660993cd20c9",
                                               {78U,
                                                0U,
                                                1U,
                                                241U,
                                                9U,
                                                {{241U, 241U, 241U, 5U, 9U, 9U, 9U, 9U}},
                                                {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                                39U,
                                                1U,
                                                1470U,
                                                4043U}},
                                              {65536U,
                                               1U,
                                               1U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31",
                                               "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
                                               "acc3035f3f44d55702b6ed79ba323304677464158eb0062c612c8e3ac9c45525",
                                               "",
                                               "",
                                               "",
                                               "",
                                               "",
                                               {}},
                                              {16384U,
                                               455U,
                                               14564U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               "232f9314604d819bb68f17ab91b03c900acb454b072ad59b34bad28f89100914",
                                               "2c553d8a7502fbfa9e4ac172012de8af5a731f6c89a3717ce7908d87b639bc9c",
                                               "070b55877b8d71a583d339d628d1f26f3fbe1af50ec3cefa49a7f0a8f154d7bf",
                                               "",
                                               "",
                                               "",
                                               "",
                                               "",
                                               {}},
                                              {20480U,
                                               127U,
                                               1953U,
                                               741U,
                                               721U,
                                               14U,
                                               10U,
                                               75U,
                                               0U,
                                               0U,
                                               "296f79ab5765577423f4bd9c985a92a142cf61e847eeed78b0dd516d3a28858d",
                                               "33f635ab6ea6ac3cb568e6db4a653713f4e03fc8dbea1505a67873fb72b5b6ee",
                                               "4d33e3bb7d543e58cea0854225dd3ec1d6f02f73f987a607615b89411a9b4d3a",
                                               "3f6a4fea74ae77bc30827b4e9230ee2c09474eb7fe1130a93c16a319bc3f8ae3",
                                               "6bbe4c1941e3e967aba1d103905bc46a0df41ab5f1187687df95f99bbf29cad9",
                                               "b1799f7e412087460354525110067bae805d3f41b079daef8ffa177fc0880b48",
                                               "c152d1d5f8dd11b7e83ff29681241229dba0a117c43d5fc9845c4a8f20924125",
                                               "34cf437d72cbec2ab8e8d4b7e6a1b8071151d15b5c123c67685fd0bd9871826b",
                                               {126U,
                                                0U,
                                                1U,
                                                385U,
                                                6U,
                                                {{385U, 385U, 385U, 5U, 6U, 6U, 6U, 6U}},
                                                {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                                41U,
                                                1U,
                                                1592U,
                                                4058U}},
                                              {16384U,
                                               111U,
                                               236U,
                                               348U,
                                               330U,
                                               72U,
                                               70U,
                                               555U,
                                               70U,
                                               294U,
                                               "46f1e0d7a089f68809af8b5928742ef31ed55f2a3b63928be1806bb2b1db9f7b",
                                               "16d16a0c0ab28f821a24d08ff8ba1712580623bbd847d57b7d0b99a81228eee8",
                                               "ddb5cd719d9c6506135209837e380fd04c212a68029e38197a432d402f5032e1",
                                               "1d7f1413d1a5741fb56af776a1d64142b94126e54fbce31b872091f6ddd3339a",
                                               "c7922a3648d13589c5e825d1f81d46cdd5f0e1340e841ee0cbd519b79a30c75c",
                                               "b59d370dd1cb547e8fe2d5478087b9bc2f380df07d91c85c156bdeea7b4f9700",
                                               "049be904dc422205b4a0fbe195106f6a39f8bc9ba5e516e67a62289ed1bba82b",
                                               "ecf96856073641c8fda8a2637c70e6ac3d166d1cf31b5cc429b8a95a0e211992",
                                               {19U,
                                                70U,
                                                22U,
                                                561U,
                                                151U,
                                                {{561U, 561U, 561U, 110U, 151U, 151U, 151U, 151U}},
                                                {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                                521U,
                                                10U,
                                                222U,
                                                3895U}},
                                              {4096U,
                                               1U,
                                               4092U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               "6896d9ea3f73a4434f5832bc65714e7d066f177373f36f34dc8a6f735daa41b1",
                                               "5fb0417bd396903a799e32b50b626cf2ed520fae7fa3d4e8f71ea2fe0c553800",
                                               "7d0fa8698700b7e7ecfa2ad8e255ba474a9ee0053c6f738dc84350057563e4f0",
                                               "",
                                               "",
                                               "",
                                               "",
                                               "",
                                               {}},
                                              {4096U,
                                               1U,
                                               4092U,
                                               153U,
                                               0U,
                                               1U,
                                               5U,
                                               39U,
                                               1U,
                                               1U,
                                               "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
                                               "ef1867751ca4403d6b2caa4c6ddc084dab73e09da008fe8eb0d02a81403312ee",
                                               "26828befe0a60546998deec7e8823312613735315ad18ab3d19b362eacd8e989",
                                               "99f9308450dbaa1a95588867e2dee16f557a2ac245dc0d86cddeb2ee1a628a50",
                                               "",
                                               "25eaa5b7aacc34e4fcc9c351dfce1c1ad663cd10a664d06f3156a093436b8ca4",
                                               "775d2973f2d90cbc9a0e3544095c94e65d85502df001f1fc04312159f18d72ce",
                                               "1d7348c6f3eb8db27c8589d7dd58ce66b93d8182754c9b01696d079f189532e6",
                                               {0U,
                                                1U,
                                                0U,
                                                5U,
                                                0U,
                                                {{5U, 5U, 5U, 0U, 0U, 0U, 0U, 0U}},
                                                {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                                5U,
                                                1U,
                                                2048U,
                                                2048U}},
                                              {4096U,
                                               1U,
                                               4092U,
                                               354U,
                                               0U,
                                               1U,
                                               5U,
                                               39U,
                                               1U,
                                               1U,
                                               "86715bfc3b04f5507f20de6d2e21ad7960e59626d7ee60d32bc48330f2e46c32",
                                               "1bbd77b2a0ad9976ea9eff4c3b652a6980ae84a890cc1e42e8893ade0f92b6bf",
                                               "c52102918ef4ccfda4a826dfb39a41f5f6a38f1b5d946b82cb583471e3cbce22",
                                               "6c9f5b283c8e7812845a156a34b71b3434e2d4085e2bc3a9d4af2dbfcee6d85f",
                                               "",
                                               "25eaa5b7aacc34e4fcc9c351dfce1c1ad663cd10a664d06f3156a093436b8ca4",
                                               "775d2973f2d90cbc9a0e3544095c94e65d85502df001f1fc04312159f18d72ce",
                                               "bdcc84541e2d7c3a40341446fc89e9d2eed8d58184e2fa9b2a57d1b774fa0fab",
                                               {0U,
                                                1U,
                                                0U,
                                                5U,
                                                0U,
                                                {{5U, 5U, 5U, 0U, 0U, 0U, 0U, 0U}},
                                                {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                                5U,
                                                1U,
                                                2048U,
                                                2048U}},
                                              {32768U,
                                               57U,
                                               758U,
                                               586U,
                                               566U,
                                               13U,
                                               9U,
                                               67U,
                                               0U,
                                               0U,
                                               "3eaa324822e0849003bd39801b4dd54fdeffdd73e67226799e890adefb4ef46a",
                                               "e1b2edb602e96041b7b540f43e3eadf03a3922dfd0f2978d211cea8d4f0695ab",
                                               "39c0852656d37dec539165fb50461de5631193c60f57d830b1b4e9af8dcae41f",
                                               "36fb12609f6b828bc5c98d378b9e124541e197ebf0acdf77e2dbbc1fa194b925",
                                               "f75a75fadbf58a146199717279d4b8f186c6c9973e4e03080e3728d61a641af1",
                                               "4370398ed9957efb1ef3c94664cf12c0069fde91ea2865e2f49561106b065865",
                                               "0d673013cb7bb5c0013ae9a0081615cdfa782f1e50e1a4fc74fb049634be8760",
                                               "8f5fee951e1d41674d3c088ced83833d6acd1385625ea716492372ef23b1d049",
                                               {56U,
                                                0U,
                                                1U,
                                                175U,
                                                7U,
                                                {{175U, 175U, 175U, 5U, 7U, 7U, 7U, 7U}},
                                                {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                                33U,
                                                1U,
                                                1592U,
                                                4023U}},
                                              {6642U,
                                               192U,
                                               720U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               "91b8aa6d8ebd9097be9a75bf2429683665b5c8b0dd0ac38ccbb2e3aae015f9ba",
                                               "d22541fe1f42eac3e675aa9d85af401a1715d0b6cf5e44f3f4ae5e295a11420d",
                                               "62015fbd886da1b66ce4d9c8fa8ffe67d37f07e1431ddba85f31f3c8768e84ea",
                                               "",
                                               "",
                                               "",
                                               "",
                                               "",
                                               {}},
                                              {31739U,
                                               511U,
                                               88U,
                                               285U,
                                               0U,
                                               71U,
                                               206U,
                                               1643U,
                                               509U,
                                               2293U,
                                               "56967e713e3655d5dbdbf8b84142ecae4db9df660880e63dddd077c544893b3d",
                                               "a0a9caddb7821a85197e9f6a3bc0a018bd37757714da1b5128eb303e5fc99700",
                                               "702ce214fd42b36ca3f9b58a17e6c3c0df33dbe9f0ea25c054f201ef18f01ac4",
                                               "83aa6fd7129cadb4829d0a834c75005d769f873b5d346711693d5a8bbf859fcf",
                                               "",
                                               "ef1a280f6c4cb978d30db629910552461f0abb028d3a6c2abc7b0eab08282c82",
                                               "56df07b6b0411b83d34261db0142f2c018fee41d1ab8a44dd359bf9d27392a1d",
                                               "fbdc347ca512c7839429aa26e1fc6216a39c3bca4574fd17e80cf828d33ff307",
                                               {0U,
                                                509U,
                                                2U,
                                                2559U,
                                                9U,
                                                {{2559U, 2559U, 2559U, 10U, 9U, 9U, 9U, 9U}},
                                                {{0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U}},
                                                1609U,
                                                8U,
                                                9U,
                                                4077U}},
                                              {9963U,
                                               255U,
                                               1139U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               0U,
                                               "068b53ee9df983f714d28605b2a072c91731a5a7896a121b6a3b4f7752575721",
                                               "bee9f8f8868da997b84a8653a1caf710d20f1b500ff741e4a9b8dfa5c09dc44b",
                                               "b8680ad54af16d2918adfc3833d8b2c3139f28c96294f7bd2b7595bc4e3b276d",
                                               "",
                                               "",
                                               "",
                                               "",
                                               "",
                                               {}}}};
struct Boundary {
    std::size_t c, m, old_body, new_body, G, P;
    std::string_view source_sha, literal_sha, plan_sha, old_sha, new_sha;
};
constexpr std::array<Boundary, 11U> boundaries{
    {{2U, 4088U, 154U, 0U, 2U, 6U, "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
      "b2af53c925c7fa8def0669ef13279905e48d1df59da2e99b0869ef25571b0f53",
      "bfed43ba0ece3fcddf2689eb01aeff80a551ad0a695dd1a51ccaa5c3c7fe69bd",
      "c5d2b404b8ddb24a31e81dcdf5521939b92281fa81c4bc0334af7fa3a081625c", ""},
     {3U, 4084U, 155U, 0U, 3U, 6U, "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
      "aa523d654cc496dcfb1c6b2eaa2f0212b62fd9996e84d05b891d508f6b7af01c",
      "c3e3ac667b0e69791d590e90117aa92374fbbd54dee0b2f1862f240e0d8c7959",
      "b90e11173a105da00ac6f8c1b3020d13fd0d891ad8829ef5d843f95b235089ff", ""},
     {4U, 4080U, 156U, 0U, 4U, 6U, "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
      "7f5add130b411763710550d96967d2f9c4d9f3369f0b8e71e89fcea683397dd1",
      "46aca2fee76eb690209ffe8ba224b7bdcfcd60a8ae2a0f11cc82081f1382b84c",
      "c34f4dcf98483698e0c947a933d5d35b9463f38b266981a90f24cf488a82ec60", ""},
     {5U, 4076U, 156U, 0U, 5U, 6U, "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
      "fea408bdd6d9746120e2d9366e720d52124b97277a25f2dd1fd5f97bc49f65ff",
      "594024221b5d0dc73bec2e7d597a4f0ee3ae56698d08c966f43edadf438fb973",
      "15d9d9f8161e7d3c922e35104ac50c939e3db2de0a99c78171c66dd60ba80995", ""},
     {6U, 4072U, 157U, 0U, 6U, 6U, "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
      "6656dfd452d3cd84c7c662255b325fc06484aad1ff8c86b5f909f7aa6925252b",
      "f4bd15cc3a62763e10377b7b8894db72fe4fa0b1824be3db2657442fc87d2ed0",
      "9ca411b81cc5cc0279971e80e74934d768265b2d914534693476cdd28d3c9c63", ""},
     {7U, 4068U, 158U, 141U, 7U, 6U, "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
      "ec78cdaed02a4dca566770cee4bb7e14803adc25ff9c528c9be1b1e9f7c8bf1c",
      "bd484dfd0ee54037b1b289ba3c78c28f6d4159324d6705d9a3643917d34a044f",
      "eb6dca2f453c62601f0327c0c2c0f070095cad0e4a2989e7624c701963af3283",
      "1cb21da162e6c8fd87433ad23f7150390deb43d7dec3ac04f8b6116c2449ca4d"},
     {8U, 4064U, 160U, 143U, 8U, 7U, "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
      "ee679f63fc81360ba4d10c945fc188f42c4876c8d03b6d8bd8230777b2911c87",
      "f16e0ee36d03b8056581d7064ebf4bc6dfa414deb57ce91386f7193f444c5de0",
      "17eb487d70efe6d31ddc817da64eb9dadc6c45e11425db11dad8b1a0853bf708",
      "dae21cc9a20d95c3983c824716014e1a6b32036a880f661f2637684ecfcf455d"},
     {9U, 4060U, 161U, 143U, 9U, 7U, "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
      "03be49e178567c855530ffdd0813e821906e6b1cccfca50a59dc0d358b46300a",
      "f11d824eb5bfe069f4259d0411b7cc2de0ee2674f8c206ea47a6e89f5cf7c9ba",
      "297ab26bcc5997fefb550b9bcb5a0336fd17bd2bd24aea082d4a2f927f4ee07b",
      "e6f890fd40f787aadc2a61c247625bceb261470e939e045aa7a5bd530a88d448"},
     {10U, 4056U, 161U, 143U, 9U, 7U, "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
      "f482095ef7eebb4fb7cd8167c9949939b1577e7e22240bc908060f5b5af255a3",
      "d25e83ea67aa15018186c8f2232bb3f431b7fb47b8a0276f7bac6028295cbae7",
      "648a4c4c65c407ce82d34afdfe86e238bf0898f2402956836564fe3bf0eb6c91",
      "bb11b8b2fc3638f753a9f09846eb7d281419afcbf923a8e69dd941f860ce31f1"},
     {11U, 4052U, 161U, 143U, 9U, 7U, "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
      "b4412725e9276b15b6ba1f7b80e220b3a0c5f3d1d113225788a08b0caa5ddbea",
      "e4aaac8aba15ff44f7c6ab186aae0953f2e6f9b267ba510994c12ad12b929a78",
      "2dab698d54154ef904354f1883e892595cf6df98a6f0229fed7a635e8a0672e2",
      "4d44079c2d0cc5e6333e57aac3adc140960b74e114aedab7284906bc31368fa1"},
     {12U, 4048U, 161U, 143U, 9U, 7U, "da0ede0a22a95b251a1b8b7c19ecea67de0cf109cfc906df10df2692849b5d72",
      "e01085cb12929e5038f6116e6fb689fd3cb6d54ef2f63d77830e77f3105498d6",
      "1d73a4e68ff10b76da310fde86020855d0ef58d1dd14fcbbd566d7f63fb47460",
      "e938a7f6fc92351c2718b77d92455506caad25590338ff200f03623bf4f2b12f",
      "4e9eade32bf799b8c641045ada437d623ef63c1506ed5e01355ce76e1997e2c1"}}};
Input fresh(std::size_t kind) {
    Input in;
    std::size_t run = 0U;
    std::uint32_t state = kind == 0U ? 0x9e3779b9U : kind == 1U ? 0U : 0x6d2b79f5U;
    const auto random = [&]() {
        state ^= state << 13U;
        state ^= state >> 17U;
        state ^= state << 5U;
        return state;
    };
    const auto literal = [&](std::size_t v) {
        in.source.push_back(static_cast<std::byte>(v & 255U));
        ++run;
    };
    const auto copy = [&](std::size_t d, std::size_t l) {
        check(d >= 1U && d <= in.source.size() && l >= 4U && l <= 65536U - in.source.size());
        in.plan.push_back(
            {static_cast<std::uint32_t>(run), static_cast<std::uint32_t>(d), static_cast<std::uint32_t>(l)});
        run = 0U;
        for (std::size_t i = 0U; i < l; ++i) {
            const auto b = in.source[in.source.size() - d];
            in.source.push_back(b);
        }
    };
    if (kind == 0U) {
        for (std::size_t i = 0U; i < 512U; ++i)
            literal(65U + (13U * i + i / 7U) % 23U);
        constexpr std::array<std::size_t, 8U> distances{3U, 7U, 17U, 31U, 63U, 127U, 255U, 511U};
        for (std::size_t i = 0U; i < 192U; ++i) {
            if (i != 0U)
                for (std::size_t j = 0U; j < i % 3U; ++j)
                    literal(65U + (std::to_integer<std::size_t>(in.source[in.source.size() - 1U - j]) + i + j) % 23U);
            copy(distances[(i / 3U) % distances.size()], 23U + i % 17U);
        }
        for (std::size_t i = 0U; i < 16U; ++i)
            literal(65U + (3U * i + 5U) % 23U);
    } else if (kind == 1U) {
        for (std::size_t i = 0U; i < 31U; ++i)
            literal(33U + i);
        for (std::size_t i = 0U; i < 511U; ++i) {
            if (i != 0U && i % 19U == 0U)
                literal(33U + in.source.size() % 31U);
            const auto possible = (std::min)(std::size_t{8U}, in.source.size() / 31U);
            copy(31U * (1U + i % possible), 31U + (i % 3U) * 31U);
        }
        for (std::size_t i = 0U; i < 31U; ++i)
            literal(33U + in.source.size() % 31U);
    } else {
        check(kind == 2U);
        for (std::size_t i = 0U; i < 1024U; ++i)
            literal(48U + random() % 19U);
        constexpr std::array<std::size_t, 15U> distances{1U,   2U,   4U,    8U,  16U,  32U,  64U, 128U,
                                                         256U, 512U, 1024U, 73U, 137U, 261U, 509U};
        for (std::size_t i = 0U; i < 255U; ++i) {
            if (i != 0U && i % 3U == 0U)
                literal(48U + random() % 19U);
            copy(distances[(7U * i + i / 11U) % distances.size()], 4U + random() % 65U);
        }
        for (std::size_t i = 0U; i < 31U; ++i)
            literal(48U + random() % 19U);
    }
    finish(in);
    return in;
}
Input boundary(std::size_t c) {
    Input in;
    in.source.resize(4096U);
    for (std::size_t i = 0U; i < in.source.size(); ++i)
        in.source[i] = static_cast<std::byte>((i % 2U) * 11U + 3U);
    const auto first = 4096U - 4U * c;
    for (std::size_t i = 0U; i < c; ++i)
        in.plan.push_back({static_cast<std::uint32_t>(i == 0U ? first : 0U), 2U, 4U});
    finish(in);
    return in;
}

void identities(const Input& in, std::size_t n, std::size_t c, std::size_t m, std::string_view a, std::string_view b,
                std::string_view d) {
    check(in.source.size() == n && in.plan.size() == c && in.literal.size() == m && hash(in.source) == a &&
          hash(in.literal) == b && hash(in.plan_wire) == d);
}
struct Trial {
    Bytes prior, body;
    std::size_t G{}, P{};
};
Trial trial(const Input& in, std::size_t old_body, std::size_t new_body, std::size_t G, std::size_t P,
            std::string_view old_sha, std::string_view new_sha, const Expected* exact) {
    const auto a = old::encode_phrase(in.source, in.prior, in.source.size(), prior_full);
    const auto b = oldx::phrase(in.source, in.prior, in.source.size(), prior_full);
    check(a.has_value() == b.has_value() && a.has_value() == (old_body != 0U));
    if (!a)
        return {};
    check(a->body == b->body && a->work == b->work && a->body.size() == old_body && hash(a->body) == old_sha &&
          a->work.prior_rows.byte_stored == G);
    const auto raw =
        sp::pack_raw_lanes(in.source, in.prior, {sp::kLaneRawMaximum + sizeof(sp::Lanes), in.source.size()});
    const auto tags =
        cr::encode(in.source, {raw[0], raw[1], raw[2], raw[3]}, in.plan.size(), {cr::kNamed, in.source.size()});
    const auto independent = flitz::research::context_rank_oracle::encode(
        in.source, {raw[0], raw[1], raw[2], raw[3]}, in.plan.size(), {cr::kNamed, in.source.size()});
    check(tags.tags == independent.tags && tags.tail == independent.tail && tags.work == independent.work);
    std::size_t direct = 0U, linked = 0U;
    for (const auto z : tags.tags) {
        const auto v = std::to_integer<unsigned>(z);
        if (v >= 4U && v < 12U) {
            ++direct;
            linked += v - 3U;
        }
    }
    if (exact)
        check(direct == exact->direct && linked == exact->linked);
    check(a->rank_resolution_probes == direct && b->rank_resolution_probes == linked);
    const jt::Shape geometry{in.source.size(), in.plan.size(), in.literal.size(), octets(raw[0]), octets(raw[2])};
    const jt::Raw lane{octets(tags.tags), octets(tags.tail), static_cast<std::uint32_t>(tags.work.tail_bits)};
    const auto u = jt::encode(geometry, lane, jt::kMaxWire), v = jo::encode(geometry, lane, jt::kMaxWire);
    check(u && v && u->payload == v->payload && u->bits == v->bits && u->work == v->work && u->payload.size() == P);
    if (exact)
        check(u->bits == exact->joint_bits && u->work == exact->joint_work && sha256(u->payload) == exact->joint_sha);
    const auto p = f::transcode(in.source, in.prior, a->body, a->body.size() + f::outer, full);
    const auto q = fo::transcode(in.source, in.prior, b->body, b->body.size() + f::outer, full);
    check(p.has_value() == q.has_value() && p.has_value() == (new_body != 0U));
    if (!p) {
        check(P >= G);
        return {a->body, {}, G, P};
    }
    check(P < G && p->body == q->body && p->work == q->work && p->body.size() == new_body && hash(p->body) == new_sha &&
          p->prior_complete == a->body.size() + 64U && q->prior_complete == p->prior_complete &&
          a->body.size() - p->body.size() == 16U + G - P && p->work.joint == u->work &&
          p->rank_resolution_probes == direct && q->rank_resolution_probes == linked);
    const auto c = f::decode(q->body, f::named, in.source.size()), d = fo::decode(p->body, f::named, in.source.size());
    check(c.bytes == in.source && d.bytes == in.source && c.distance_plane == raw[1] && d.distance_plane == raw[1] &&
          c.work == p->work && d.work == p->work && c.rank_resolution_probes == direct &&
          d.rank_resolution_probes == linked);
    const auto old_schedule = ox::detail::load(a->body, 28U), old_tag = ox::detail::load(a->body, 44U),
               old_tail = ox::detail::load(a->body, 60U), old_literal = ox::detail::load(a->body, 76U);
    const auto new_schedule = ox::detail::load(p->body, 28U), joint = ox::detail::load(p->body, 44U),
               literal = ox::detail::load(p->body, 60U);
    check(old_schedule == new_schedule && old_literal == literal && joint == P && old_tag + old_tail == G);
    const auto sc = View(a->body).subspan(88U, old_schedule),
               lc = View(a->body).subspan(88U + old_schedule + old_tag + old_tail, old_literal);
    check(std::ranges::equal(sc, View(p->body).subspan(72U, new_schedule)) &&
          std::ranges::equal(lc, View(p->body).subspan(72U + new_schedule + joint, literal)) &&
          ox::detail::load(a->body, 32U) == ox::detail::load(p->body, 32U) &&
          ox::detail::load(a->body, 80U) == ox::detail::load(p->body, 64U));
    if (exact)
        check(hash(sc) == exact->schedule_sha && hash(lc) == exact->jl_sha);
    return {a->body, p->body, G, P};
}
template <class A, class B> void both(f::Fault wanted, A&& a, B&& b) {
    ++refusal_ordinal;
    bool x = false, y = false;
    try {
        a();
    } catch (const f::Hold& e) {
        x = e.why() == wanted;
    }
    try {
        b();
    } catch (const f::Hold& e) {
        y = e.why() == wanted;
    }
    check(x && y);
}
void reject(View body, f::Fault why, std::size_t budget = f::named, std::size_t output = 65536U) {
    both(why, [&] { (void)f::decode(body, budget, output); }, [&] { (void)fo::decode(body, budget, output); });
}
void repair(Bytes& b) {
    ox::detail::save(b, b.size() - 4U, ox::detail::crc32(View(b).first(b.size() - 4U)));
}
Bytes hex(std::string_view text) {
    const auto digit = [](char c) {
        if (c >= '0' && c <= '9')
            return static_cast<unsigned>(c - '0');
        if (c >= 'a' && c <= 'f')
            return static_cast<unsigned>(c - 'a' + 10);
        throw std::runtime_error("fixed hex");
    };
    check(text.size() % 2U == 0U);
    Bytes result;
    result.reserve(text.size() / 2U);
    for (std::size_t i = 0U; i < text.size(); i += 2U)
        result.push_back(static_cast<std::byte>((digit(text[i]) << 4U) | digit(text[i + 1U])));
    return result;
}
struct Mutation {
    unsigned op;
    std::size_t at;
    std::uint32_t value;
    f::Fault why;
    std::string_view sha;
};
constexpr std::array<Mutation, 32U> mutations{
    {{1U, 5U, 76U, f::Fault::magic, "672e7307996e4d4beb2bc78d1bfebc4fb9a15a34c5a27a93567dbd5e09cfc291"},
     {0U, 8U, 0U, f::Fault::geometry, "42117396bedcef98f6b1e734b52c056d91d2f6b7ba04473dabc222be45d4a4db"},
     {0U, 8U, 65537U, f::Fault::geometry, "44794b1a8ed06b877db9e505f3511aad4678771a5623713b2d5e8e37051c8388"},
     {0U, 8U, 566U, f::Fault::geometry, "0bea73befae9ef0d551303eb6abd78698315dc5a1c4690eb806bfad20a439e63"},
     {0U, 12U, 0U, f::Fault::geometry, "df37464dc725686fc9caaedc2185aab9373d3f2e3837608d0ec66ca07a4b688b"},
     {0U, 12U, 16384U, f::Fault::geometry, "d91e8dd5e3ab3b341281969d1a304415ae55b67f33f3ab8fc0b42aa302946856"},
     {0U, 16U, 4U, f::Fault::geometry, "b412f85c030b728bddacf332d9e7f15ae4aa6a47985d2d23def0bacbfbba3867"},
     {0U, 20U, 1U, f::Fault::geometry, "2058b3d9ab289fbf97a58f08556718807032a9fdfb151d5c3cc4f1def18b6798"},
     {0U, 24U, 114U, f::Fault::row, "999c39f45279a21f50fa0ae5ec8bb3743c7ef2e4031599232e8154ce4f76fbd3"},
     {0U, 36U, 1U, f::Fault::row, "4d282c98ae651d28d024ac861e22b2a8fd367186f6f1675e7f451507d5e0e697"},
     {0U, 28U, 0U, f::Fault::row, "91aa46a4d1c3a73b5f86a1ea79491d71900b388cb51928d68e158bea239663a2"},
     {0U, 32U, 33U, f::Fault::row, "09b277877e3050f0b1199e710dfb3c0700d27ade00fc0616b9ddb7fc5d67e7d0"},
     {0U, 32U, 917553U, f::Fault::row, "34c703bab3bbdbc9d591e6581bd65abd3e1e0e98ed8663deb7ee06a30f490c28"},
     {0U, 40U, 58U, f::Fault::row, "e86075b9e022cc5ceed2128d4a49ca3e9e07ef0e2e22ec43fc05bfe65b2b0212"},
     {0U, 52U, 1U, f::Fault::row, "a21b661c27d3339a16ee819aa99479f5daad156923b5aa2004e7c83f30c9f0bd"},
     {0U, 44U, 0U, f::Fault::row, "36dcad6cb663e70d7550d598cb4425a8c9f89c49ea1b5399a4c7e7fab09569ff"},
     {0U, 48U, 33U, f::Fault::row, "d76bad6981098fd559bc256f5f9eb5f8b96e9c385ea1f0b661b7cb97de77fe14"},
     {0U, 48U, 17591U, f::Fault::row, "3a4ee117b52d8b4728556a02c0f05f00baf8ad0c91e8b80f52b287a2d53afd32"},
     {0U, 56U, 0U, f::Fault::row, "dba9fcbaf814441d2028bf0509edf2dee4ac002e69b869acf9b25e4c4eaee19a"},
     {0U, 68U, 1U, f::Fault::row, "41b0c2f61b9e8d6391c4b758e4accbbd257f83ce66a97cf25316bbea7f5da72c"},
     {0U, 60U, 0U, f::Fault::row, "dcd4900fdb4cce8cea6ada0bb6f8c4f6712bd3e9ce2d83dafb824cc0a9850c17"},
     {0U, 64U, 33U, f::Fault::row, "86345cedc3a31d18112cf5a9d5342efa0ccaa8cf2602983cc99a64a3670b3afa"},
     {0U, 60U, 4294967295U, f::Fault::partition, "b7ad23824423d0e45e7459dafde9b5c2d7ffa51fc91d963894a61e61dca40f97"},
     {2U, 1498U, 0U, f::Fault::joint_component, "d1e9230aece8afde5ac4c39f7fbef8f01aa29d2af7bfe720b70edbb533095ddf"},
     {2U, 1499U, 0U, f::Fault::joint_component, "ec6bc118de062e711a078bac2d03a0c682ac49b44e892d133c0843b88092c6ad"},
     {2U, 1427U, 0U, f::Fault::schedule_component, "52006e6fbde93cdc63652fce294e0637c4e7db459e85858b6769b83823c01d9a"},
     {2U, 1428U, 0U, f::Fault::schedule_component, "2556ccbfcba287f51376959538fe4619b07ef991ca3782608735faaec24c4163"},
     {2U, 4491U, 0U, f::Fault::literal_component, "640c9418dad817455b490131113ad20fc5bdf89c9cf3a042c54c4c840368fad8"},
     {2U, 4492U, 0U, f::Fault::literal_component, "71f8afec608d8c85f1969732df312e4157e7ca232f03c24e138f848f07d2df39"},
     {3U, 0U, 0U, f::Fault::crc, "18a5495c53d4ca181f9f1781d0e646ab2767d4a6df3fd4ebc7df51d9b745abdc"},
     {4U, 0U, 0U, f::Fault::partition, "6c9733635952a63dbaea89b9cb525d5f3cbe918d5d3ce931dd7040de87a1c1c0"},
     {5U, 0U, 0U, f::Fault::partition, "47df239268c4a68d5385622809ba246f4497faeefe3003d95527d419e4676141"}}};
void directed(const Input& in, const Trial& base) {
    phase = 3U;
    refusal_ordinal = 0U;
    check(!base.body.empty() && !base.prior.empty());
    for (const auto& m : mutations) {
        auto b = base.body;
        if (m.op == 0U)
            ox::detail::save(b, m.at, m.value);
        else if (m.op == 1U)
            b[m.at] = static_cast<std::byte>(m.value);
        else if (m.op == 2U)
            b[m.at / 8U] ^= static_cast<std::byte>(1U << static_cast<unsigned>(7U - m.at % 8U));
        else if (m.op == 3U)
            b.back() ^= std::byte{1U};
        else if (m.op == 4U) {
            Bytes x(b.size() + 1U);
            std::copy(b.begin(), b.end() - 4, x.begin());
            b = std::move(x);
        } else if (m.op == 5U) {
            Bytes x(b.size() - 1U);
            std::copy(b.begin(), b.end() - 5, x.begin());
            b = std::move(x);
        } else
            check(false);
        if (m.op != 3U)
            repair(b);
        check(hash(b) == m.sha);
        reject(b, m.why);
    }
    const auto header_only =
                   hex("465a43524a5430310010000001000000030000000000000003000000080000003b00000002000000010000000500000"
                       "02700000004000000fc0f0000340000009901000003000000ffeffa20000000008200000000032e75f19c98dad7b729"
                       "229d15a77d8843e0e5034ae17950b8c8df6d743b0cddf0bbad6e514f5e388cf0a865100bbf000000000060c2e9e3"),
               tie =
                   hex("465a43524a543031001000000600000003000000000000000d000000080000004000000002000000060000000600000"
                       "03000000004000000e80f0000330000009801000003000000ffefd20100000000800100000000032e75f19c98dad7b7"
                       "29229d15a77d8843e0e5034ae17950b8c8df6d743b0cddf0bbad6e514f5e388cf0a865100bbf000000006223b585");
    check(hash(header_only) == "bc387f2460156f1776db85ee6acbc96c6ecce81540f307981deeeb1200945f6d" &&
          hash(tie) == "7196ab1eb1bbfa50de923e07c3b30c6c2f3ceb292346d91479b24637d2806576");
    reject(header_only, f::Fault::joint_price);
    reject(tie, f::Fault::joint_price);
    check(refusal_ordinal == 34U);
    reject(base.body, f::Fault::budget, f::named - 1U);
    reject(base.body, f::Fault::budget, f::named, in.source.size() - 1U);
    const auto price = base.prior.size() + 64U;
    const auto attempt = [&](View source, const sp::Plan& plan, View old_body, std::size_t p, f::Admission admission,
                             f::Fault why, const std::atomic_bool* stop = nullptr) {
        both(
            why, [&] { (void)f::transcode(source, plan, old_body, p, admission, stop); },
            [&] { (void)fo::transcode(source, plan, old_body, p, admission, stop); });
    };
    attempt(in.source, in.prior, base.prior, price - 1U, full, f::Fault::geometry);
    attempt(in.source, in.prior, base.prior, price + 1U, full, f::Fault::geometry);
    auto admission = full;
    admission.named_bytes = f::named - 1U;
    attempt(in.source, in.prior, base.prior, price, admission, f::Fault::budget);
    admission = full;
    admission.body_cap = base.prior.size() - 1U;
    attempt(in.source, in.prior, base.prior, price, admission, f::Fault::budget);
    admission = full;
    admission.output_cap = in.source.size() - 1U;
    attempt(in.source, in.prior, base.prior, price, admission, f::Fault::budget);
    admission = full;
    admission.verify_bytes = in.source.size() - 1U;
    attempt(in.source, in.prior, base.prior, price, admission, f::Fault::budget);
    auto bad = base.prior;
    bad.back() ^= std::byte{1U};
    attempt(in.source, in.prior, bad, price, full, f::Fault::prior_frame);
    auto wrong = in.source;
    wrong[0] ^= std::byte{1U};
    attempt(wrong, in.prior, base.prior, price, full, f::Fault::prior_frame);
    auto plan = in.prior;
    ++plan.raw_lane_price;
    attempt(in.source, plan, base.prior, price, full, f::Fault::plan);
    plan = in.prior;
    check(plan.phrases.size() > 1U && plan.phrases[1].start >= 512U);
    plan.phrases[1].distance = 512U;
    attempt(in.source, plan, base.prior, price, full, f::Fault::plan);
    const std::atomic_bool stopped{true};
    attempt(in.source, in.prior, base.prior, price, full, f::Fault::cancelled, &stopped);
    both(
        f::Fault::cancelled, [&] { (void)f::decode(base.body, f::named, 65536U, &stopped); },
        [&] { (void)fo::decode(base.body, f::named, 65536U, &stopped); });
    check(refusal_ordinal == 48U);
}
}  // namespace
int main() {
    check(sha256({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    phase = 1U;
    Input first = make(cases[0]);
    Trial first_trial;
    Bytes changed;
    std::size_t previous_offers = 0U, offers = 0U, prior_total = 0U, selected_total = 0U, fresh_offers = 0U;
    for (std::size_t i = 0U; i < expected.size(); ++i) {
        case_ordinal = i + 1U;
        const auto in = i < 7U ? make(cases[i]) : i < 11U ? extra(i - 7U, first) : fresh(i - 11U);
        const auto& e = expected[i];
        identities(in, e.n, e.c, e.m, e.source_sha, e.literal_sha, e.plan_sha);
        const auto result = trial(in, e.old_body, e.new_body, e.G, e.P, e.old_sha, e.new_sha, &e);
        if (!result.prior.empty()) {
            ++previous_offers;
            prior_total += result.prior.size() + 64U;
            selected_total += (result.body.empty() ? result.prior.size() : result.body.size()) + 64U;
        }
        if (!result.body.empty()) {
            ++offers;
            if (i >= 11U)
                ++fresh_offers;
        }
        if (i == 0U)
            first_trial = result;
        if (i == 10U)
            changed = result.body;
    }
    check(previous_offers == 9U && offers == 6U && fresh_offers == 0U && prior_total == 5951U &&
          selected_total == 5832U && !changed.empty() && changed != first_trial.body);
    phase = 2U;
    std::size_t boundary_offers = 0U;
    for (const auto& e : boundaries) {
        ++case_ordinal;
        const auto in = boundary(e.c);
        identities(in, 4096U, e.c, e.m, e.source_sha, e.literal_sha, e.plan_sha);
        const auto r = trial(in, e.old_body, e.new_body, e.G, e.P, e.old_sha, e.new_sha, nullptr);
        if (!r.body.empty())
            ++boundary_offers;
    }
    check(boundary_offers == 6U);
    directed(first, first_trial);
    std::cout << "CR_JT_FRAME PASS fixed=14 prior_offers=9 offers=6 prior_nooffer=5 strict_nooffer=3 fresh_offers=0 "
                 "boundary=11 boundary_offers=6 row_tie=1 header_only=1 malformed=34 directed_refused=48 "
                 "prior_complete=5951 selected_complete=5832 named=6701922 checks="
              << checks << " canonical=YES independent=YES corpus=NO device=NO default=NO\n";
}
