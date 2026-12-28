// Original directed compact discovery/binary RMQ math and exact graph controls.
#include "owned_compact_discovery_test_helper.hpp"
#include "owned_v2_sha256.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace p = flitz::research::owned_phrase;
namespace c = p::compact_discovery;
namespace d = flitz::research::app_owned_v2::digest;
using c::Position;
using c::Positions;
using p::Byte;
using p::Bytes;
using p::View;
using Interval = std::pair<std::size_t, std::size_t>;
void check(bool good) {
    if (!good)
        throw std::runtime_error("compact discovery directed mismatch");
}
template <class Fn> void refuse(p::Fault expected, Fn fn) {
    bool got = false;
    try {
        fn();
    } catch (const p::Refusal& error) {
        got = error.why() == expected;
    }
    check(got);
}
// Test-only larger exact digest, same previously qualified original SHA
// recurrence. No change to public bounded digest or product ownership.
std::string hash(View input) {
    check(input.size() <= 8U * p::kMaxWindow);
    d::detail::Hash state{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                          0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    std::size_t pos = 0U;
    while (input.size() - pos >= 64U) {
        d::detail::sha_block(state, std::span<const Byte, 64U>{input.data() + pos, 64U});
        pos += 64U;
    }
    std::array<Byte, 128U> last{};
    const auto remain = input.size() - pos;
    std::ranges::copy(input.subspan(pos), last.begin());
    last[remain] = Byte{0x80U};
    const auto extent = remain <= 55U ? 64U : 128U;
    const auto bits = static_cast<std::uint64_t>(input.size()) * 8U;
    for (unsigned j = 0U; j < 8U; ++j)
        last[extent - 1U - j] = static_cast<Byte>((bits >> (8U * j)) & 255U);
    d::detail::sha_block(state, std::span<const Byte, 64U>{last.data(), 64U});
    if (extent == 128U)
        d::detail::sha_block(state, std::span<const Byte, 64U>{last.data() + 64U, 64U});
    constexpr std::string_view hex = "0123456789abcdef";
    std::string result;
    result.reserve(64U);
    for (auto x : state)
        for (unsigned j = 8U; j != 0U; --j)
            result.push_back(hex[(x >> (4U * (j - 1U))) & 15U]);
    return result;
}
void append16(Bytes& b, Position x) {
    b.push_back(static_cast<Byte>(x & 255U));
    b.push_back(static_cast<Byte>(x >> 8U));
}
std::uint32_t step(std::uint32_t& x) {
    x ^= x << 13U;
    x ^= x >> 17U;
    x ^= x << 5U;
    return x;
}
struct ExtensionCounts {
    std::uint64_t small{}, large{};
};
c::internals::Extension symbolic_old(std::size_t limit, c::Count budget, std::size_t common) {
    std::size_t length = 4U;
    c::Count charge = 0U;
    while (limit - length >= 4U && budget - charge >= 4U) {
        std::size_t unequal = 4U;
        for (std::size_t j = 0U; j < 4U; ++j)
            if (length + j == common && unequal == 4U)
                unequal = j;
        charge += 4U;
        length += unequal;
        if (unequal != 4U)
            return {length, charge};
    }
    while (length < limit && charge < budget) {
        ++charge;
        if (length == common)
            return {length, charge};
        ++length;
    }
    return {length, charge};
}
void extension_pair(std::size_t limit, c::Count budget, std::size_t common) {
    const auto a = symbolic_old(limit, budget, common), b = c::internals::extension(limit, budget, common);
    check(a.length == b.length && a.charge == b.charge);
}
ExtensionCounts arithmetic() {
    ExtensionCounts total{};
    for (std::size_t limit = 4U; limit <= 80U; ++limit)
        for (c::Count budget = 0U; budget <= 80U; ++budget)
            for (std::size_t common = 4U; common <= limit + 1U; ++common) {
                extension_pair(limit, budget, common);
                ++total.small;
            }
    constexpr std::array<std::size_t, 9U> limits{4U, 5U, 7U, 8U, 12291U, 12292U, 12293U, 65534U, 65535U};
    constexpr std::array<c::Count, 11U> budgets{0U, 1U, 2U, 3U, 4U, 5U, 12284U, 12285U, 12286U, 12287U, 12288U};
    for (auto limit : limits)
        for (auto budget : budgets) {
            std::array<std::size_t, 7U> values{4U,
                                               (std::min)(limit, std::size_t{5U}),
                                               (std::min)(limit, std::size_t{7U}),
                                               (std::min)(limit, std::size_t{8U}),
                                               (std::min)(limit, std::size_t{12291U}),
                                               (std::min)(limit, std::size_t{12292U}),
                                               limit};
            std::sort(values.begin(), values.end());
            const auto end = std::unique(values.begin(), values.end());
            for (auto it = values.begin(); it != end; ++it) {
                extension_pair(limit, budget, *it);
                ++total.large;
            }
        }
    const Bytes data{Byte{1U}, Byte{2U}, Byte{3U}, Byte{4U}, Byte{9U}, Byte{7U}, Byte{8U}, Byte{6U},
                     Byte{1U}, Byte{2U}, Byte{3U}, Byte{4U}, Byte{0U}, Byte{7U}, Byte{8U}, Byte{0U}};
    check(data[13U] == data[5U] && data[12U] != data[4U] && c::internals::extension(8U, 10U, 4U).length == 4U);
    return total;
}
struct Intervals {
    std::array<Interval, 6U> rows{};
    std::size_t count{};
    void add(std::size_t a, std::size_t b) {
        check(count < rows.size());
        rows[count++] = {a, b};
    }
};
Intervals fixed_intervals(std::size_t n) {
    Intervals out;
    out.add(0U, n);
    out.add(0U, 1U);
    out.add(n - 1U, n);
    out.add(n / 3U, (std::max)(n / 3U + 1U, (2U * n + 2U) / 3U));
    if (n > 1U)
        out.add(1U, n);
    const auto a = (n * 31U + 17U) % n, b = (std::min)(n, a + 1U + (n * 13U + 7U) % (std::max)(std::size_t{1U}, n - a));
    out.add(a, b);
    return out;
}
struct Coverage {
    std::uint64_t ranges{}, pieces{};
    std::size_t largest{};
};
void coverage(std::size_t n, std::size_t low, std::size_t high, Coverage& total) {
    std::array<Interval, 34U * 17U> pieces{};
    std::size_t count = 0U, nodes = 0U;
    const auto node = [&](std::size_t k) {
        ++nodes;
        for (std::size_t w = 1U; k * w < 2U * n; w *= 2U) {
            const auto a = (std::max)(k * w, n), b = (std::min)((k + 1U) * w, 2U * n);
            if (a < b) {
                check(count < pieces.size());
                pieces[count++] = {a - n, b - n};
            }
        }
    };
    auto l = n + low, r = n + high;
    while (l < r) {
        if (l % 2U != 0U)
            node(l++);
        if (r % 2U != 0U)
            node(--r);
        l /= 2U;
        r /= 2U;
    }
    const auto end = pieces.begin() + static_cast<std::ptrdiff_t>(count);
    std::sort(pieces.begin(), end);
    auto at = low;
    for (auto it = pieces.begin(); it != end; ++it) {
        check(it->first == at && it->second > at && it->second <= high);
        at = it->second;
    }
    check(at == high && nodes <= 34U);
    ++total.ranges;
    total.pieces += count;
    total.largest = (std::max)(total.largest, nodes);
}
constexpr std::uint32_t rmq_seed = 0x65b3d21fU;
Positions rmq_values(std::size_t n) {
    Positions a(n);
    std::uint32_t x = rmq_seed ^ static_cast<std::uint32_t>(n);
    for (auto& v : a)
        v = static_cast<Position>(step(x) & 65535U);
    a[0] = 65535U;
    a[n - 1U] = 0U;
    if (n > 2U)
        a[n / 2U] = 65535U;
    return a;
}
Position direct_min(std::span<const Position> a, std::size_t l, std::size_t r) {
    Position v = 65535U;
    for (auto i = l; i < r; ++i)
        v = (std::min)(v, a[i]);
    return v;
}
struct RmqFixture {
    std::size_t n;
    std::string_view sha;
    std::uint64_t build, queries, reads, iterations, max_reads;
};
constexpr std::array<RmqFixture, 135U> rmq_fixtures{{
    {1U, "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7", 0ULL, 1ULL, 1ULL, 1ULL, 1ULL},
    {2U, "08efea1c0957a5a1fe019e6edb21fdc9fbe5de2213487eab7a05e06eca1c9784", 2ULL, 3ULL, 3ULL, 4ULL, 1ULL},
    {3U, "87c7bd4e59cba730621564a241e5cbdaa01a55f5c65bb994d0e04e29f2d3aea8", 4ULL, 6ULL, 8ULL, 8ULL, 2ULL},
    {4U, "bc60c562c65970328bd44e99d565019828bc7f997f821bd4500309829ff601ed", 6ULL, 10ULL, 13ULL, 16ULL, 2ULL},
    {5U, "51130acfea0e74e2c155215f6b22cf045b0afea6fd6e7e9c00a2ae52c99c119a", 8ULL, 15ULL, 25ULL, 23ULL, 3ULL},
    {6U, "36af3df2c1566be707f887ca28a5fb67eb8b0bf6f99a28968af08d0562c04896", 10ULL, 21ULL, 34ULL, 37ULL, 3ULL},
    {7U, "250056b29fc47adcf9fe19b5e3ca0141f63dc04105c1e5ae4f68fed1e2a37530", 12ULL, 28ULL, 50ULL, 52ULL, 3ULL},
    {8U, "ef701e3432818f757903f149102e5243ed76d724f301f7864b5d581164a7a58b", 14ULL, 36ULL, 65ULL, 71ULL, 4ULL},
    {9U, "0c20be6c8c984c961b135460719dae697e4a03cf2ca64353d1f48f7ab248edf9", 16ULL, 45ULL, 93ULL, 89ULL, 4ULL},
    {10U, "f93aa09db0c62c8055f71a9c778c79e8f35f213d431e273ea4570e2baf0a63ee", 18ULL, 55ULL, 113ULL, 115ULL, 4ULL},
    {11U, "f161c84a2bea8db735084b9294939a4e02531150bce44ec2c7ca68c451fb09ad", 20ULL, 66ULL, 144ULL, 142ULL, 4ULL},
    {12U, "0e3084a4e9bd872a3a87ccdc4993be2d35a04d02a7e2a27ad69641b48b4fce48", 22ULL, 78ULL, 170ULL, 177ULL, 5ULL},
    {13U, "f2fde30ee853f7fa5f74e66b8327aa89ae0372ad8a5aa6d70ea5eeb1008dd818", 24ULL, 91ULL, 209ULL, 215ULL, 5ULL},
    {14U, "2ceac607c62c9440540e2eaddea4f894ee5265a7dc85fac28bc333e4b49a5f2d", 26ULL, 105ULL, 241ULL, 256ULL, 5ULL},
    {15U, "fdfb95ed0bf601ba23ef313d5829bd107f1bf94a412aff35ea20f6f88981790e", 28ULL, 120ULL, 292ULL, 294ULL, 5ULL},
    {16U, "b3f32573ed57212c15eef71dcc675c5063e70f19c5d0163bd1cf4091315579d8", 30ULL, 136ULL, 337ULL, 340ULL, 6ULL},
    {17U, "be47c90aa94e7212699c5b6bff42d25d5c766304895ce92a241f0b5cdceb24f4", 32ULL, 153ULL, 401ULL, 389ULL, 6ULL},
    {18U, "15ee4adda7dbb316ffc69bb4422a963baf664a38b0384cf579ad1e8993b59844", 34ULL, 171ULL, 444ULL, 450ULL, 5ULL},
    {19U, "b67caa1c05f62e66438d549b88f9303b0fc0b93c0461803d95f18e12fba6dcd5", 36ULL, 190ULL, 510ULL, 508ULL, 5ULL},
    {20U, "a89956d8bb70f603025502e18f6195f56c662e08910ec4bfa30b6fbacd6a360a", 38ULL, 210ULL, 567ULL, 573ULL, 6ULL},
    {21U, "453ce1d0c22a36b44b13d316470f82f4bdef0642fea1f9ec310b654160a7a04f", 40ULL, 231ULL, 641ULL, 643ULL, 6ULL},
    {22U, "a157e9cbdaaad54cbdededc12756eb37936ccd6da754f5e70c806e7df788fd4f", 42ULL, 253ULL, 704ULL, 716ULL, 6ULL},
    {23U, "17fdd6cdc243784390af7a0c88c744b693468b4e20a61c5613d455c226a57f34", 44ULL, 276ULL, 798ULL, 786ULL, 6ULL},
    {24U, "bf71c9be6d4f2f1a0d7af721428e4b36a332232438b3751c29d505f0feefb0ed", 46ULL, 300ULL, 874ULL, 872ULL, 7ULL},
    {25U, "94c913854edbdc84a7cedd07a54b527997fa066d9fc6071cafc4c81824c2e24c", 48ULL, 325ULL, 965ULL, 969ULL, 7ULL},
    {26U, "9823b554098181b5e115f2d8efa84343e2c0c9c202acdb1af54b0b64da64c220", 50ULL, 351ULL, 1028ULL, 1073ULL, 6ULL},
    {27U, "922428a957b490497cd0526c67b6aa58fde84f4116cf99006e985787167a5391", 52ULL, 378ULL, 1130ULL, 1170ULL, 6ULL},
    {28U, "92c47a5dbf1b6a082f5ac64926937aa8f62b998b3be1ceed1909bdae710993da", 54ULL, 406ULL, 1223ULL, 1270ULL, 7ULL},
    {29U, "35e662aac794e0acd644516cbc84f2be596dabe3e5ac7e3f8b59155c1425e1bf", 56ULL, 435ULL, 1341ULL, 1371ULL, 7ULL},
    {30U, "3b0f9828368fcbd0d16d82042f3054e0b96d5d2294d6ed07725dd3d00a4e97ca", 58ULL, 465ULL, 1448ULL, 1471ULL, 7ULL},
    {31U, "f706d7629e8522240f67d396958a726dce9137d45601d19ea22766178dc2fde3", 60ULL, 496ULL, 1602ULL, 1564ULL, 7ULL},
    {32U, "ebfcbf53f03e137319aba44bc7c2f7d4a03e5459f6c15b9f8a29ffbbd4dd57ee", 62ULL, 528ULL, 1729ULL, 1677ULL, 8ULL},
    {33U, "8c8b1dafb2713f6829ce9c0da53fc57158aed824501330dd5dd823831d9a2dbc", 64ULL, 561ULL, 1873ULL, 1805ULL, 8ULL},
    {34U, "58b511cd55c78c43e0e91f971d454c68dcbbbf9d423deacfe7fab39b3a3a79a4", 66ULL, 595ULL, 1959ULL, 1957ULL, 7ULL},
    {35U, "1297a5a6398d6dcd4b8b29c268859b8bebb651da4c9874c067e7b101eb893bf6", 68ULL, 630ULL, 2096ULL, 2102ULL, 7ULL},
    {36U, "040759dcea338989396c80583d833143a9cdc91e2274e91ec952d8cc12d3dd72", 70ULL, 666ULL, 2220ULL, 2250ULL, 7ULL},
    {37U, "2d4e822505959581230cc91364ceff7c8568d1b1d29490206d2aa8102434fa81", 72ULL, 703ULL, 2373ULL, 2399ULL, 7ULL},
    {38U, "8eeebd04a000f10365cbaa7e10bd3e2f3a658a37e4ae8d091a82406dee8f9969", 74ULL, 741ULL, 2511ULL, 2547ULL, 7ULL},
    {39U, "91e92ab1382ff91e8a78270e6b2506325f7fab3e9471224edddc52eab6044674", 76ULL, 780ULL, 2708ULL, 2688ULL, 7ULL},
    {40U, "046b16874a2520f4d774cb4a501674fda7e1e44294ed16876944f580b470542f", 78ULL, 820ULL, 2867ULL, 2848ULL, 8ULL},
    {41U, "d64e605292df20bd9c1904d81360b99725a90080d5d21df57ac16fbbe4059538", 80ULL, 861ULL, 3037ULL, 3025ULL, 8ULL},
    {42U, "c738936339c32e5cd6167f438e65de073e3874dc079899683a5f8c6f72d4d68e", 82ULL, 903ULL, 3159ULL, 3209ULL, 8ULL},
    {43U, "2b8e97cc3e65b89d0f5e739687e58f755c13f7094462e5037966ff791230fbf2", 84ULL, 946ULL, 3348ULL, 3386ULL, 8ULL},
    {44U, "1bc2309bc3f0578d187f617d7725b021e8a2d461828d7fda7b60c1c20fb81dc3", 86ULL, 990ULL, 3524ULL, 3566ULL, 8ULL},
    {45U, "b496bdfec578953dee513de2c3bd7da59341da04b4f71afd85f5c2fab1aae3d7", 88ULL, 1035ULL, 3737ULL, 3747ULL, 8ULL},
    {46U, "17714666d791603b015fc1eff6d9f35215aa636ca62cbac41ea7627a952b7b8b", 90ULL, 1081ULL, 3935ULL, 3927ULL, 8ULL},
    {47U, "b9785be4ac0d295d9803237f3c3aba09fc9d5c5d0b13b1735a81894e7823021e", 92ULL, 1128ULL, 4208ULL, 4100ULL, 8ULL},
    {48U, "76181d47bfcdc03bddcd415890d5bf659edc8532445fd6c6845e73d52b957021", 94ULL, 1176ULL, 4418ULL, 4309ULL, 9ULL},
    {49U, "5d8206936c030d5ffb819027e17b61b0f51e7908dc26cd22b80e5b76ad03dc3a", 96ULL, 1225ULL, 4625ULL, 4549ULL, 9ULL},
    {50U, "90f13b7d29538e5fc67b7ae52cab1a34c956fc482e76922e67a5297f3b972749", 98ULL, 1275ULL, 4743ULL, 4808ULL, 8ULL},
    {51U, "98b6e164e9b130e533e0a5c5b0b939a03ac4bfe4afd915f40b27c8070f1c57aa", 100ULL, 1326ULL, 4944ULL, 5056ULL, 8ULL},
    {52U, "c587d27bfd537514ff3dbabbdcb4b0b0e16615db0028029aca3a91dc53c17c97", 102ULL, 1378ULL, 5132ULL, 5303ULL, 8ULL},
    {53U, "b223704a27dda2dcd8cd5367f08d9def3c2d7fd711a08669d9283e1a8b032f3c", 104ULL, 1431ULL, 5365ULL, 5547ULL, 8ULL},
    {54U, "fab0faa83da9aa62a71fd4ceba5813268208e571cca993e022674467e44ff85d", 106ULL, 1485ULL, 5583ULL, 5786ULL, 8ULL},
    {55U, "d66af8526bf7793c749263f6961965195dd5e0dbe8d73f88eae577e13aa4cb58", 108ULL, 1540ULL, 5892ULL, 6014ULL, 8ULL},
    {56U, "cdecfac27674a683fee33d8ef4c6285f3453a4b7687e9ec69b28e52539d22d36", 110ULL, 1596ULL, 6147ULL, 6257ULL, 9ULL},
    {57U, "a67ef8a2168961af8ce4d7f86817f792a3bc37a34e97b4ccb2437a015e4841a8", 112ULL, 1653ULL, 6413ULL, 6513ULL, 9ULL},
    {58U, "69a3a6f81a8c7205ade8da52953ac851f8f129889d5a67a56df181a292c7ae91", 114ULL, 1711ULL, 6615ULL, 6772ULL, 9ULL},
    {59U, "3d05ee310912e22864f22b1be9378dfaaeb86390d0eafb8825c2eb079cf96deb", 116ULL, 1770ULL, 6916ULL, 7020ULL, 9ULL},
    {60U, "3cd760ec2943d1ec5b46fcf13410b578e107935c2aa954069da424d071c66d41", 118ULL, 1830ULL, 7204ULL, 7267ULL, 9ULL},
    {61U, "ccb11e40861e360c246cead2c2f07303c1f9974e6469dcc9c52d89e038e5f27e", 120ULL, 1891ULL, 7545ULL, 7511ULL, 9ULL},
    {62U, "ee58a7a96d8b29334d9ce3db6e6760f08f6044e9bf0495c40897b8083bbd74ff", 122ULL, 1953ULL, 7871ULL, 7750ULL, 9ULL},
    {63U, "91b5bab9a3f4fde2987cf76a555a397fab3c19f9026117c7ed5f517ea9df8559", 124ULL, 2016ULL, 8304ULL, 7978ULL, 9ULL},
    {64U, "ec25d4e6ca3230491640b94c7976f34fe6a529f6392f411dc769d3f0fefac0d4", 126ULL, 2080ULL, 8641ULL, 8254ULL, 10ULL},
    {65U, "4230197e89640bb5a3f7597aaf527a042504343d59d667ed3504f587c8783fc2", 128ULL, 2145ULL, 8961ULL, 8573ULL, 10ULL},
    {66U, "6488f74518a43e84920b1a41b8d349dbda74fd5351d7463827406ce9ab935653", 130ULL, 2211ULL, 9122ULL, 8944ULL, 9ULL},
    {67U, "8c7f3ad79c3131a94b9a881958be481ed427c5a19f6c1bd7e1a147b66e40669e", 132ULL, 2278ULL, 9394ULL, 9304ULL, 9ULL},
    {68U, "efe3f98fd78d326380f66d5d512cdc70be8fe86a518f257af216880e092033ba", 134ULL, 2346ULL, 9649ULL, 9663ULL, 9ULL},
    {69U, "a7b0dbf335423317c97526b95972a92a5a187af797d49b88471b18edd239a369", 136ULL, 2415ULL, 9961ULL, 10019ULL, 9ULL},
    {70U, "b1781618dcfdab299d2db97becd2e9be1fd8cea7d7a11b0caefaf323e5a97812", 138ULL, 2485ULL, 10254ULL, 10370ULL,
     9ULL},
    {71U, "01689c0d76ec169d0daa3d36c59c4db0d827bbde2ee47376123554f2b4397c36", 140ULL, 2556ULL, 10666ULL, 10710ULL,
     9ULL},
    {72U, "6e3a9f33fabf57a4cacb01f24496270d9644750447db1440f18fc982f4b13605", 142ULL, 2628ULL, 11004ULL, 11065ULL,
     9ULL},
    {73U, "6b1d9cb3b9937bb6b5250ff326994552c332a3ae8304ad8f615a0e8cdfb56dfe", 144ULL, 2701ULL, 11349ULL, 11433ULL,
     9ULL},
    {74U, "5a87f45dfbabd89e26c3e8d0aaabc9002a4a271379fb2501592b28d503ead917", 146ULL, 2775ULL, 11610ULL, 11804ULL,
     9ULL},
    {75U, "e542387bedb726a2fd0e033a6a6ba2f46ba3790d61583605bb90b575e2732ce0", 148ULL, 2850ULL, 11998ULL, 12164ULL,
     9ULL},
    {76U, "1b6242306d2cb3fa3ca6f84ef82d094f16e659196e05d1ac202e888f62676664", 150ULL, 2926ULL, 12369ULL, 12523ULL,
     9ULL},
    {77U, "85ab383e12bf764ab3393a390c82e25a86f01992f434ee732919c39ad645593f", 152ULL, 3003ULL, 12805ULL, 12879ULL,
     9ULL},
    {78U, "1e084ee66f6509bca97ae1d73cf675613da6300e34d9aced44d7ad98754e999e", 154ULL, 3081ULL, 13222ULL, 13230ULL,
     9ULL},
    {79U, "d5e53a93520c6733c11d95e49de2c4e2d78c93d177c0238726f279d1d875a940", 156ULL, 3160ULL, 13774ULL, 13570ULL,
     9ULL},
    {80U, "17c0376cc3e147b714b6bd622ae037e9b8c139879f4083d616b953d8d70c4f99", 158ULL, 3240ULL, 14195ULL, 13957ULL,
     10ULL},
    {81U, "51f55678cc85ae597c3c58360d33943035516a1ebf8ad1635e12d23126958b7e", 160ULL, 3321ULL, 14577ULL, 14389ULL,
     10ULL},
    {82U, "4a62cd4649c1a511940777eaa0d7986dad3288525923710d54b2c7104e00f330", 162ULL, 3403ULL, 14802ULL, 14840ULL,
     10ULL},
    {83U, "d4b1f2751eb90f509f73eda5f68b92b48331640a00053599220dc03b85c3b1aa", 164ULL, 3486ULL, 15170ULL, 15280ULL,
     10ULL},
    {84U, "4ee505bbb35f311d36bca0f3931ded54d9a3b1a3a390ee4d848d5735baee7ef4", 166ULL, 3570ULL, 15521ULL, 15719ULL,
     10ULL},
    {85U, "8264887ce42cb2d93197a86ce63e769446ca0777b1e3a92af8e635d1ec6600a5", 168ULL, 3655ULL, 15945ULL, 16155ULL,
     10ULL},
    {86U, "829e9ed85fad933b0dc4220c85849b6f6f00354c59415b6c4b22719fa74637be", 170ULL, 3741ULL, 16350ULL, 16586ULL,
     10ULL},
    {87U, "c59d6ddb4d504b59edf338b48e2cbf37c7fd59450b197eab36fd17af38f5624f", 172ULL, 3828ULL, 16906ULL, 17006ULL,
     10ULL},
    {88U, "65d68cea5a56b001cf10f11ed15233fc70506f8b5bcd38c308feeb5527ffeef6", 174ULL, 3916ULL, 17372ULL, 17441ULL,
     10ULL},
    {89U, "f61f1729f4435d232641b4b6f429056d2668bed2d5ae27416b5261cef539f2e2", 176ULL, 4005ULL, 17845ULL, 17889ULL,
     10ULL},
    {90U, "4d515e36c2fe868b146fd50381bb8462172a2f99405d9c9336fe207bd9452bfa", 178ULL, 4095ULL, 18218ULL, 18340ULL,
     10ULL},
    {91U, "8b333ab39fe2b705f44f7ea853aee0f849ce3451bad8b9fd4bd114521651046c", 180ULL, 4186ULL, 18750ULL, 18780ULL,
     10ULL},
    {92U, "a62ff3b08fb4b39e9430aaab291d6d66f0b35561941cc94eb1ff76f4ba080ca2", 182ULL, 4278ULL, 19265ULL, 19219ULL,
     10ULL},
    {93U, "b2fbc9c8ffd7f1eaba630c05da2870dd64ba4d7a92c0c9a5fb214a3ad37cadc0", 184ULL, 4371ULL, 19861ULL, 19655ULL,
     10ULL},
    {94U, "02b63139d5851a8dd65b54cc9d11e11600dc8e061ae708a9ba22c6823859f86b", 186ULL, 4465ULL, 20438ULL, 20086ULL,
     10ULL},
    {95U, "da37f5cfcbe19b6bd0e2acc1b04987a19fd88f04cc86508f1634e148e5db2f6e", 188ULL, 4560ULL, 21182ULL, 20506ULL,
     10ULL},
    {96U, "ce8a0aced51d66093a757c44d3a77de3d2d8e41b228bc90b7e6544ac4e20681b", 190ULL, 4656ULL, 21730ULL, 21006ULL,
     11ULL},
    {97U, "8583efe9ec0fbe4ad5ac10f7d8b9608a523c18f59318ddf567c41254cf4ddd1b", 192ULL, 4753ULL, 22193ULL, 21581ULL,
     11ULL},
    {98U, "4f8db3f5ffa047fe02ad5c0aff5de542ebbd669eadb08ab85b56964f7863a5e0", 194ULL, 4851ULL, 22402ULL, 22203ULL,
     10ULL},
    {99U, "c63cbd1f1d4b81ae500a06a6e30ab7387d830d55ae32d067cdcfa703d75673e4", 196ULL, 4950ULL, 22786ULL, 22810ULL,
     10ULL},
    {100U, "72b587df7cf79100b9648a5a1b9f0b0e2c8bde81f9370db5beae9d89a95cecc4", 198ULL, 5050ULL, 23153ULL, 23412ULL,
     10ULL},
    {101U, "d4200b83064f70b5145b5ea2b085606742eeb62e5eddc3c0fddbd3d941fc6a96", 200ULL, 5151ULL, 23609ULL, 24007ULL,
     10ULL},
    {102U, "efff60714c7af107d5efb1aee83b29d587427e5f50bfc9e1506bdfb8a6794c01", 202ULL, 5253ULL, 24046ULL, 24593ULL,
     10ULL},
    {103U, "1ab56e48d9a2123345d44362533691c42e98e040b8c5b770a0f7f9db447f767d", 204ULL, 5356ULL, 24666ULL, 25164ULL,
     10ULL},
    {104U, "83e9e188670bf204ad7ed6f9db580016f13917f72b952b2427d89570ca75ee60", 206ULL, 5460ULL, 25180ULL, 25746ULL,
     10ULL},
    {105U, "3ea81fecfcbe9e733e3c679f0eb5f065e6d0e8b1743d8ca346c0e16b148a87c7", 208ULL, 5565ULL, 25701ULL, 26337ULL,
     10ULL},
    {106U, "6d252c2527831ff36b626edc534a7f50f20eaf8f0117079961e6f6a7ba98f4d1", 210ULL, 5671ULL, 26106ULL, 26927ULL,
     10ULL},
    {107U, "66c51bfa7fabaaab8a3aaa2708db819658522f3baad99d21efd9e06d3a1d84a0", 212ULL, 5778ULL, 26702ULL, 27502ULL,
     10ULL},
    {108U, "cd167af39b7f7d9a58b85cdace1bda9e5a3676fc9b59d7ca3ccf1ba9ed087717", 214ULL, 5886ULL, 27281ULL, 28072ULL,
     10ULL},
    {109U, "5608a2cea315f7c1678ed812cbaa910ba47f844e6d7cbcc33b069acd817c857d", 216ULL, 5995ULL, 27957ULL, 28635ULL,
     10ULL},
    {110U, "d9796fe4d81a912fc06d00257afa247c55b69a649e6f3bae56653f9b28640a2f", 218ULL, 6105ULL, 28614ULL, 29189ULL,
     10ULL},
    {111U, "e3828fc136d8fa565fb6c77a3fa861bd4d0448e25a112ca830301cfc8a56d848", 220ULL, 6216ULL, 29470ULL, 29728ULL,
     10ULL},
    {112U, "5ae42c8fe556b1831132f41ddb3e2a14ae8ee5111e9e3127d784598ade9bfa96", 222ULL, 6328ULL, 30131ULL, 30310ULL,
     11ULL},
    {113U, "3b3d689346ac62292e6a9c33178b3d725378295ec116bf101fce238d62b22385", 224ULL, 6441ULL, 30721ULL, 30933ULL,
     11ULL},
    {114U, "89926d3b148162ea277e3bc0c0168526cb4a658acc7f3a2d58a227d11446d9ae", 226ULL, 6555ULL, 31090ULL, 31571ULL,
     11ULL},
    {115U, "7d781d322986bbe660e0bea7e065a99b99adeaf8ab2b53f517bbd5ae25d86dcb", 228ULL, 6670ULL, 31666ULL, 32194ULL,
     11ULL},
    {116U, "8b107cff0c13353035537383941c29159bc6a4c3524893aba56bdf7f5a9accd3", 230ULL, 6786ULL, 32225ULL, 32812ULL,
     11ULL},
    {117U, "65d067c2b48b7798817bd8c0de819f20caf17460f0b20b98eb9f3c1881bee367", 232ULL, 6903ULL, 32889ULL, 33423ULL,
     11ULL},
    {118U, "5d839f94075c740aec5e731a93041676ee884dbd29162d4418c24485a35cc0e9", 234ULL, 7021ULL, 33534ULL, 34025ULL,
     11ULL},
    {119U, "d8f642c2e6d19eb04fe696c6229a85146a149a139e3bf8fbf5fca69730048f9d", 236ULL, 7140ULL, 34394ULL, 34612ULL,
     11ULL},
    {120U, "b47b17f2fcb496bade432a8ef117105063dc33a259dbb233fcd955ff9c6549ec", 238ULL, 7260ULL, 35132ULL, 35210ULL,
     11ULL},
    {121U, "8bf7b8258f7c766c08d32a468a346c71238ae4fd9477aac651e62956396244b2", 240ULL, 7381ULL, 35877ULL, 35817ULL,
     11ULL},
    {122U, "faf1a8892cde635694fd8001004e0a117047fc8d3b896525bcd619a75c1ea0f4", 242ULL, 7503ULL, 36490ULL, 36423ULL,
     11ULL},
    {123U, "87e6eb922e0f85e8087a46aa821cb36460db497b1f187b1940bf4facd9df1e3b", 244ULL, 7626ULL, 37326ULL, 37014ULL,
     11ULL},
    {124U, "808889092594380180eb9f3b97f11235bc1410f0a2b699d54178ac74695c0c74", 246ULL, 7750ULL, 38145ULL, 37600ULL,
     11ULL},
    {125U, "35445d3d6badbce278f1ce011f59aa6d01c930e44fe282e36ef7e4c7bb1704b5", 248ULL, 7875ULL, 39077ULL, 38179ULL,
     11ULL},
    {126U, "4af78075efccb4c9ecf3736ef9eb753af08806d62e7c56d98e8f567263a12d08", 250ULL, 8001ULL, 39990ULL, 38749ULL,
     11ULL},
    {127U, "0a837edfb27b578e0eb80d915719cd13a66b202b8b156b81d1aab22c0dd7e80f", 252ULL, 8128ULL, 41134ULL, 39304ULL,
     11ULL},
    {128U, "0800e1d125fde1502b3b01e818f13e2bca76f42768a865fcb86250c359ff4124", 254ULL, 8256ULL, 41985ULL, 39967ULL,
     12ULL},
    {129U, "05de6e7026c4f5d78a859cefb0fa2dc2dbf340f2146d8aad97936d073ec1c932", 256ULL, 775ULL, 3098ULL, 3577ULL, 10ULL},
    {255U, "9ae7094718d6b1ad3b37eafdeecffbfffbaaca7d9cf6af824eb10c88529720b9", 508ULL, 901ULL, 4365ULL, 3876ULL, 12ULL},
    {256U, "415b3633c08b722742b4da541f5a31b35e8154b89d5fc65345d616431b15216c", 510ULL, 902ULL, 3492ULL, 4184ULL, 11ULL},
    {257U, "b5e707463bca942cd68a28ff61ea5f7960e350ca82909dfb21c45691875b4a78", 512ULL, 903ULL, 3815ULL, 4153ULL, 12ULL},
    {4097U, "0447c44b56b3d74f491123b8964c6d23288ddda2a2d797d0f93d3bdb1e852a47", 8192ULL, 4743ULL, 8730ULL, 8714ULL,
     18ULL},
    {65535U, "3b3c949311f2618960a7c660602dbfdb6833324a3155ce150d03eb8985824387", 131068ULL, 66181ULL, 70692ULL,
     70736ULL, 20ULL},
    {65536U, "c73eaa5937c74ca9ed4339a9eb4741bec10ed50f793008a22263a9c604e2d734", 131070ULL, 66182ULL, 70727ULL,
     70709ULL, 20ULL},
}};
struct RmqTotals {
    std::uint64_t small{}, large{};
};
void rmq_case(const RmqFixture& f, RmqTotals& total) {
    const auto a = rmq_values(f.n);
    Bytes bytes;
    bytes.reserve(2U * f.n);
    for (auto v : a)
        append16(bytes, v);
    check(hash(bytes) == f.sha);
    c::Work work{};
    const c::internals::Tree tree(a, work);
    if (f.n <= 128U) {
        for (std::size_t l = 0U; l < f.n; ++l) {
            Position v = 65535U;
            for (std::size_t r = l + 1U; r <= f.n; ++r) {
                v = (std::min)(v, a[r - 1U]);
                check(tree.range(l, r, work) == v);
                ++total.small;
            }
        }
    } else {
        const auto compare = [&](std::size_t l, std::size_t r) {
            check(tree.range(l, r, work) == direct_min(a, l, r));
            ++total.large;
        };
        for (std::size_t i = 0U; i < f.n; ++i)
            compare(i, i + 1U);
        const auto fixed = fixed_intervals(f.n);
        for (std::size_t i = 0U; i < fixed.count; ++i)
            compare(fixed.rows[i].first, fixed.rows[i].second);
        std::uint32_t x = rmq_seed ^ 0xa19c77e3U ^ static_cast<std::uint32_t>(f.n);
        for (std::size_t i = 0U; i < 128U; ++i) {
            const auto l = static_cast<std::size_t>(step(x)) % f.n, r = static_cast<std::size_t>(step(x)) % f.n;
            compare((std::min)(l, r), (std::max)(l, r) + 1U);
        }
        for (std::size_t i = 0U; i < 512U; ++i) {
            const auto l = static_cast<std::size_t>(step(x)) % f.n;
            compare(l, (std::min)(f.n, l + 1U + (static_cast<std::size_t>(step(x)) % 257U)));
        }
    }
    check(work.tree_build_reads == f.build && work.queries == f.queries && work.query_reads == f.reads &&
          work.query_iterations == f.iterations && work.max_query_reads == f.max_reads);
}
enum class Family { period23, zero, motif257, repeatedChunks, longRuns, period31Flips, halfRepeat, iid };
struct Physical {
    std::uint64_t passes, scatter, rank_pairs, count_work, lcp, build, queries, reads, iterations, max_reads, prefilter;
};
struct Fixture {
    std::size_t n;
    Family family;
    std::uint32_t seed;
    std::string_view source_sha, graph_sha;
    std::size_t period;
    std::uint64_t candidates, charge, matches, lengths;
    std::size_t named;
    Physical physical;
};
constexpr std::array<Fixture, 10U> fixtures{{
    {2047U,
     Family::period23,
     310473818U,
     "b6ddd726b783e91198b4e7b5889398c1ebce008ce46114ded1a69730bd9a82bf",
     "1b90ab80f086f02789b2434f46ea42b126a5d1f5daa814be967daa6b20d5c3d6",
     0U,
     2021ULL,
     2041210ULL,
     2021ULL,
     2049294ULL,
     0U,
     {0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL}},
    {2048U,
     Family::zero,
     1257308849U,
     "e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad",
     "9656468ed75c3e53d3d8a477358deabb6bdce52fe9dc0d4da493d2e110e8cabe",
     0U,
     2044ULL,
     2087946ULL,
     2044ULL,
     2096122ULL,
     40960U,
     {11ULL, 45056ULL, 22517ULL, 54308ULL, 2047ULL, 4094ULL, 2044ULL, 2044ULL, 2044ULL, 1ULL, 0ULL}},
    {2049U,
     Family::motif257,
     1859130537U,
     "7ec857cccebee1071d9f0df41abf10b54deb27f6ae3298f07481e48cbcecb993",
     "f854ab612150b08dbb7ff2515740e237bae54f85bed90b35dc0400e8ffc22b5f",
     0U,
     1789ULL,
     1599366ULL,
     1789ULL,
     1606522ULL,
     40978U,
     {11ULL, 45078ULL, 22528ULL, 64570ULL, 2141ULL, 4096ULL, 1789ULL, 1789ULL, 1789ULL, 1ULL, 0ULL}},
    {4095U,
     Family::repeatedChunks,
     4028359981U,
     "b5ca3db00a2efe059555a178bcd91c8893851883ad5c389781acff46ea830776",
     "622ba930277afe62d20887840f9fda8c075e8bbd36a4ec461e9d3bf31cb99c80",
     0U,
     24273ULL,
     467451ULL,
     2656ULL,
     337280ULL,
     77806U,
     {9ULL, 73710ULL, 36846ULL, 141282ULL, 7679ULL, 8188ULL, 4159ULL, 11263ULL, 11239ULL, 6ULL, 21617ULL}},
    {4096U,
     Family::longRuns,
     1554087473U,
     "d495495bfbfdac43712c8d68189bfe857ba5b32cab721d07987f5e62a9fa21c9",
     "9dd5705af6100fb07f551282792c43a7d433bfa809df9e1b2ec2844eacb12e8a",
     0U,
     753257ULL,
     5453218ULL,
     4073ULL,
     1053485ULL,
     77824U,
     {11ULL, 90112ULL, 45045ULL, 130184ULL, 6695ULL, 8190ULL, 58892ULL, 541808ULL, 504204ULL, 17ULL, 749184ULL}},
    {4097U,
     Family::period31Flips,
     3098057452U,
     "84e237f1f6f3838a89d6e7f86354f35b14ad401489fb978c2e9ba3f2c20649cd",
     "f2060d87ac3f047446795da61bafb5068cc6ac16055537b1d73ea8a6283c5dc1",
     0U,
     249371ULL,
     3253739ULL,
     4046ULL,
     1948635ULL,
     77842U,
     {10ULL, 81940ULL, 40960ULL, 102284ULL, 8049ULL, 8192ULL, 6697ULL, 25073ULL, 25156ULL, 11ULL, 245325ULL}},
    {8193U,
     Family::halfRepeat,
     815893204U,
     "da6e4d7b24d4516600ad90c8843ac93f23a843f914d61e578000f5336b0f4723",
     "c3f745ede0f0cbcefd8eb4bca198feb2d6f1fa7ee342869702188ab69806d8a3",
     0U,
     4094ULL,
     8378371ULL,
     4094ULL,
     8394747ULL,
     151570U,
     {13ULL, 213018ULL, 106496ULL, 442862ULL, 12032ULL, 16384ULL, 4094ULL, 4094ULL, 4094ULL, 1ULL, 0ULL}},
    {65536U,
     Family::zero,
     2130824248U,
     "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31",
     "d4db9283725bf34aa4e71baa26c26964ff1e7c8070169db6d68cee5cebbe6651",
     1U,
     65532ULL,
     729753600ULL,
     65532ULL,
     730015728ULL,
     1183744U,
     {16ULL, 2097152ULL, 1048560ULL, 2360376ULL, 65535ULL, 131070ULL, 65532ULL, 65532ULL, 65532ULL, 1ULL, 0ULL}},
    {65536U,
     Family::iid,
     3560800011U,
     "2c251e0eb871a7f643645cc18e5671fdda08328b863370b545f7d567948204e1",
     "07854d2fef297a06ba81685e660c332de36d5d18d546927d30daad6d7fda1541",
     0U,
     0ULL,
     0ULL,
     0ULL,
     0ULL,
     1183744U,
     {2ULL, 262144ULL, 131070ULL, 429172ULL, 130813ULL, 131070ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL}},
    {65536U,
     Family::motif257,
     474559976U,
     "a936c6724c03061f66dd5e73e58376ebe9c0cbdf8a329c685219b7ac4a9d4155",
     "095ddc07b868304224087dde61c815e210d3dfccc299c4e096bb4a23651acd8e",
     257U,
     65276ULL,
     726607872ULL,
     65276ULL,
     726868976ULL,
     1183744U,
     {16ULL, 2097152ULL, 1048560ULL, 2375732ULL, 65628ULL, 131070ULL, 65276ULL, 65276ULL, 65276ULL, 1ULL, 0ULL}},
}};
Bytes source(const Fixture& f) {
    Bytes a(f.n);
    std::uint32_t x = f.seed;
    Bytes motif(f.family == Family::motif257 ? 257U : f.family == Family::repeatedChunks ? 128U : 0U);
    for (auto& v : motif)
        v = static_cast<Byte>(step(x) & 255U);
    for (std::size_t i = 0U; i < f.n; ++i) {
        switch (f.family) {
        case Family::zero:
            a[i] = Byte{0U};
            break;
        case Family::period23:
            a[i] = static_cast<Byte>((i % 23U) * 7U);
            break;
        case Family::motif257:
            a[i] = motif[i % 257U];
            break;
        case Family::repeatedChunks: {
            const auto v = step(x);
            a[i] = (i / 128U) % 3U == 2U ? static_cast<Byte>(v & 255U) : motif[i % 128U];
            break;
        }
        case Family::longRuns:
            a[i] = static_cast<Byte>((i / 521U) % 5U);
            break;
        case Family::period31Flips:
            a[i] = static_cast<Byte>(((i % 31U) * 5U + (i % 997U == 0U ? 1U : 0U)) & 255U);
            break;
        case Family::halfRepeat:
            a[i] = i >= 4096U ? a[i - 4096U] : static_cast<Byte>(step(x) & 255U);
            break;
        case Family::iid:
            a[i] = static_cast<Byte>(step(x) & 255U);
            break;
        }
    }
    return a;
}
p::MatchAdmission limits(std::size_t n) {
    return {p::graph_named_max, static_cast<std::uint64_t>(n) * p::ordinary_effort.max_candidates,
            static_cast<std::uint64_t>(n) * p::ordinary_effort.max_byte_comparisons};
}
void periodic_proof(View data, std::size_t period, std::span<const p::Match> rows) {
    std::vector<std::uint32_t> keys;
    keys.reserve(period);
    for (std::size_t i = 0U; i < period; ++i)
        keys.push_back(p::detail::prefix(data, i));
    std::sort(keys.begin(), keys.end());
    check(std::adjacent_find(keys.begin(), keys.end()) == keys.end());
    for (std::size_t i = period; i < data.size(); ++i)
        check(data[i] == data[i - period]);
    for (std::size_t i = 0U; i < data.size(); ++i) {
        const auto limit = (std::min)(p::kMaxMatch, data.size() - i);
        p::Match old{};
        if (i >= period && limit >= p::kMinMatch) {
            const auto best = (std::min)(limit, p::kMinMatch + p::ordinary_effort.max_byte_comparisons);
            old = {static_cast<Position>(period), static_cast<Position>(best), 1U,
                   static_cast<Position>(best - p::kMinMatch)};
        }
        check(rows[i] == old);
    }
}
struct GraphTotals {
    std::uint64_t logical{}, candidates{}, charge{}, matches{};
};
void graph_case(const Fixture& f, GraphTotals& total) {
    const auto data = source(f);
    check(hash(data) == f.source_sha);
    const auto result = c::discover_exact_compact(data, p::ordinary_effort, limits(data.size()));
    const auto& g = result.graph;
    const auto& w = result.physical;
    const auto& e = f.physical;
    if (f.period != 0U)
        periodic_proof(data, f.period, g.rows);
    else {
        const auto old = p::discover(data, p::ordinary_effort, limits(data.size()));
        check(old.rows == g.rows && old.work.candidates == g.work.candidates &&
              old.work.comparisons == g.work.comparisons && old.work.named_bytes == g.work.named_bytes);
    }
    Bytes row_bytes;
    row_bytes.reserve(8U * data.size());
    std::uint64_t matches = 0U, lengths = 0U;
    for (const auto& row : g.rows) {
        append16(row_bytes, row.distance);
        append16(row_bytes, row.length);
        append16(row_bytes, row.candidates_examined);
        append16(row_bytes, row.bytes_compared);
        matches += row.length != 0U ? 1U : 0U;
        lengths += row.length;
    }
    check(hash(row_bytes) == f.graph_sha && matches == f.matches && lengths == f.lengths &&
          g.work.candidates == f.candidates && g.work.comparisons == f.charge);
    const auto old_named = data.size() * (sizeof(p::detail::Key) + sizeof(c::Count) + sizeof(p::Match)) +
                           sizeof(p::Graph) + sizeof(std::vector<p::detail::Key>) + sizeof(std::vector<c::Count>);
    check(g.work.named_bytes == old_named && w.named_peak == f.named && w.passes == e.passes &&
          w.scatter == e.scatter && w.rank_pairs == e.rank_pairs && w.count_work == e.count_work &&
          w.lcp_compared == e.lcp && w.tree_build_reads == e.build && w.queries == e.queries &&
          w.query_reads == e.reads && w.query_iterations == e.iterations && w.max_query_reads == e.max_reads &&
          w.prefilter == e.prefilter);
    total.logical += data.size();
    total.candidates += g.work.candidates;
    total.charge += g.work.comparisons;
    total.matches += matches;
}
void negative() {
    c::Work work{};
    refuse(p::Fault::graph_extent, [&] {
        const c::internals::Tree t({}, work);
        (void)t;
    });
    const Positions too_large(p::kMaxWindow + 1U);
    refuse(p::Fault::graph_extent, [&] {
        const c::internals::Tree t(too_large, work);
        (void)t;
    });
    check(work.tree_build_reads == 0U);
    const Positions values{7U, 65535U, 0U, 9U, 10U};
    const c::internals::Tree tree(values, work);
    for (const auto& v : std::array<Interval, 5U>{
             {{2U, 2U}, {3U, 2U}, {0U, 6U}, {(std::numeric_limits<std::size_t>::max)(), 3U}, {5U, 6U}}})
        refuse(p::Fault::graph_shape, [&] { (void)tree.range(v.first, v.second, work); });
    check(work.queries == 0U && work.query_reads == 0U);
    for (const auto& v :
         std::array<std::pair<std::size_t, std::size_t>, 4U>{{{3U, 4U}, {65536U, 4U}, {4U, 3U}, {4U, 65536U}}})
        refuse(p::Fault::graph_work, [&] { (void)c::internals::extension(v.first, 0U, v.second); });
    refuse(p::Fault::graph_work, [&] { (void)c::internals::extension(4U, 12289U, 4U); });
    const Bytes a(2048U, Byte{0U});
    refuse(p::Fault::graph_extent, [&] { (void)c::test_support::parity_graph({}, p::ordinary_effort, limits(0U)); });
    refuse(p::Fault::graph_effort, [&] { (void)c::test_support::parity_graph(a, {255U, 12288U}, limits(a.size())); });
    auto cap = limits(a.size());
    cap.named_bytes = 1U;
    refuse(p::Fault::graph_budget, [&] { (void)c::test_support::parity_graph(a, p::ordinary_effort, cap); });
    cap = limits(a.size());
    --cap.max_candidates;
    refuse(p::Fault::graph_budget, [&] { (void)c::test_support::parity_graph(a, p::ordinary_effort, cap); });
    cap = limits(a.size());
    --cap.max_comparisons;
    refuse(p::Fault::graph_budget, [&] { (void)c::test_support::parity_graph(a, p::ordinary_effort, cap); });
}
}  // namespace
int main() {
    const auto arithmetic_counts = arithmetic();
    Coverage cover{};
    for (std::size_t n = 1U; n <= p::kMaxWindow; ++n) {
        const auto fixed = fixed_intervals(n);
        for (std::size_t i = 0U; i < fixed.count; ++i)
            coverage(n, fixed.rows[i].first, fixed.rows[i].second, cover);
    }
    RmqTotals rmq{};
    for (const auto& f : rmq_fixtures)
        rmq_case(f, rmq);
    GraphTotals graph{};
    for (const auto& f : fixtures)
        graph_case(f, graph);
    negative();
    std::size_t max_named = 0U, slack = p::graph_named_max;
    for (std::size_t n = 1U; n <= p::kMaxWindow; ++n) {
        const auto named = c::compact_named(n);
        if (n < c::threshold)
            check(named == 0U);
        else {
            check(named <= 20U * n);
            max_named = (std::max)(max_named, named);
            slack = (std::min)(slack, 20U * n - named);
        }
    }
    check(arithmetic_counts.small == 249480U && arithmetic_counts.large == 462U && cover.ranges == 393215U &&
          cover.pieces == 3323523U && cover.largest == 21U && rmq.small == 357760U && rmq.large == 140587U &&
          graph.logical == 223233U && graph.candidates == 1167657U && graph.charge == 1479642773ULL &&
          graph.matches == 151531U && max_named == 1183744U && slack == 0U);
    std::cout << "FLITZRAM_OWNED_COMPACT_DISCOVERY_DIRECTED PASS arithmetic=" << arithmetic_counts.small
              << " boundary=" << arithmetic_counts.large << " structural=" << cover.ranges << " pieces=" << cover.pieces
              << " nodes=" << cover.largest << " rmq_small=" << rmq.small << " rmq_large=" << rmq.large
              << " fixed=10 logical=" << graph.logical << " candidates=" << graph.candidates
              << " logical_charge=" << graph.charge << " matches=" << graph.matches << " named=" << max_named
              << " slack=" << slack << " refused=17 synthetic=YES speed=NO corpus=NO device=NO default=NO\n";
}
