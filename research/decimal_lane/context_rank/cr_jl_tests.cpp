#include "cr_jl_reference.hpp"
#include "cr_jl_oracle.hpp"
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <source_location>
#include <limits>
#include <string>
#include <string_view>
#include <type_traits>

namespace {
namespace jl = flitz::research::cr_joint_literal;
namespace jo = flitz::research::cr_joint_literal::oracle;
using jl::Bytes;
using jl::Phrase;
using jl::Plan;
using jl::View;
std::uint32_t checks = 0U, phase = 0U, case_ordinal = 0U, refusal_ordinal = 0U;
void check(bool value, const std::source_location where = std::source_location::current()) {
    ++checks;
    if (!value) {
        (void)std::fprintf(stderr, "CR_JL_DIAGNOSTIC phase=%u case_ordinal=%u refusal_ordinal=%u line=%u checks=%u\n",
                           static_cast<unsigned>(phase), static_cast<unsigned>(case_ordinal),
                           static_cast<unsigned>(refusal_ordinal), static_cast<unsigned>(where.line()),
                           static_cast<unsigned>(checks));
        throw std::runtime_error("CR-JL standalone fixture mismatch");
    }
}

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
struct Case {
    std::string_view id;
    std::size_t n;
    std::uint32_t seed;
    unsigned kind;
    std::size_t phrases, literals;
    std::uint32_t bits;
    std::size_t bytes;
    std::string_view source_sha, literal_sha, plan_sha, wire_sha;
    jl::Work work;
};
constexpr std::array<Case, 9> cases{
    {{"ONE",
      1U,
      0U,
      0U,
      0U,
      1U,
      42U,
      6U,
      "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
      "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "442784d8d73a0986ecef8b550cfef00d2aba6cc0f4f14d7ff7d233952501003f",
      {1U, 0U, 8U, 0U, {8U, 8U, 8U, 8U}, {0U, 0U, 0U, 0U}, 8U, 0U}},
     {"RAMP257",
      257U,
      0U,
      1U,
      0U,
      257U,
      2210U,
      277U,
      "9069a9c94ed5328ff3908d4fe0836ae8fbcac848e08f9575b2c349a21d5fec79",
      "9069a9c94ed5328ff3908d4fe0836ae8fbcac848e08f9575b2c349a21d5fec79",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "c0b822ea93bbf96c693e9f7c595cf037558aef5f139102cf7d16b451fbdeb42d",
      {257U, 0U, 2056U, 0U, {2056U, 2056U, 2056U, 2056U}, {0U, 0U, 0U, 0U}, 2176U, 11U}},
     {"COPYMAX",
      65536U,
      0U,
      2U,
      1U,
      1U,
      42U,
      6U,
      "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31",
      "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
      "acc3035f3f44d55702b6ed79ba323304677464158eb0062c612c8e3ac9c45525",
      "442784d8d73a0986ecef8b550cfef00d2aba6cc0f4f14d7ff7d233952501003f",
      {1U, 65535U, 8U, 524280U, {8U, 8U, 8U, 524288U}, {0U, 0U, 0U, 1016U}, 8U, 0U}},
     {"MIX37",
      37U,
      0U,
      3U,
      3U,
      11U,
      125U,
      16U,
      "cdf53e823e1f1e58d49c8436e0c0ce39aaaf5686a7b7be3ebc27f18d29e5a7c0",
      "b4c2491da485213b572e03f2f87765e8d253c9cc73bdab1f1cb596ac93930cf1",
      "5e70e60f78dd26bb865ec6a4f0e6323841576a10788ba7753dac86a2b6249e7d",
      "62a2a509821d7b63035cc9eda1c8e5cad1ffb5b8d56d2c415a8f5a468aae437b",
      {11U, 26U, 88U, 208U, {88U, 88U, 88U, 296U}, {0U, 0U, 0U, 0U}, 91U, 3U}},
     {"TRAIN4096",
      4096U,
      0U,
      4U,
      64U,
      1024U,
      8613U,
      1077U,
      "581540160d92cf73412e36cdf1290c4e8a4ef6a437c52194b751df659ec12190",
      "32032f037b2b82bb9b2888b00645d907f4d693bf21ecee8a3c723611f092160a",
      "5afe6e7f0a24ac700d7608d6f1bf3ec280e89a1e2d30907774dcc82228d5f032",
      "1ac481a62d06afe2c4f22a1bd15f71985d1639f3c5cff703cabada1c5e7bf125",
      {1024U, 3072U, 8192U, 24576U, {8192U, 8192U, 8192U, 32768U}, {1U, 0U, 0U, 0U}, 8579U, 12U}},
     {"IIDMAX",
      65536U,
      2814595809U,
      5U,
      0U,
      65536U,
      531204U,
      66401U,
      "c180b61309ca5e3fefe6f3e9f4a3c4ec17e99c5aca6d1cf5a8cd166688cfbc89",
      "c180b61309ca5e3fefe6f3e9f4a3c4ec17e99c5aca6d1cf5a8cd166688cfbc89",
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "02efc6097bc032ecb4adf67916bab3c41a9dbad4ce5667ddb5649d3a472d30e5",
      {65536U, 0U, 524288U, 0U, {524288U, 524288U, 524288U, 524288U}, {712U, 0U, 0U, 0U}, 531170U, 21U}},
     {"SAME_LITERALS_A",
      80U,
      3761330991U,
      6U,
      2U,
      37U,
      342U,
      43U,
      "8807e939d3a6db0437351f99cdcdfe3d9b57b02041a75fd8472882a710d1918e",
      "824cd9e0c3abb9b76ad8082ad91436c3dcbb80c01b8a66ede757c58ef13de567",
      "458286b591f106cc3332378a6606dca5a0bb7e41c22d081066b9df51f231ec7d",
      "bebcf62d3576a01221d2549cbee1df8298b637ef5872f2805b9534b03f99351d",
      {37U, 43U, 296U, 344U, {296U, 296U, 296U, 640U}, {0U, 0U, 0U, 0U}, 308U, 6U}},
     {"SAME_LITERALS_B",
      80U,
      3761330991U,
      7U,
      2U,
      37U,
      342U,
      43U,
      "eaef597a52cf6811c04dcfb0c58c51b45a49d1b3de97a8d2a19355018e3d2469",
      "824cd9e0c3abb9b76ad8082ad91436c3dcbb80c01b8a66ede757c58ef13de567",
      "dfef3fce659cd06b9de03cce20e6ff478efdd1b6abc318d359a0c9edebdbad86",
      "0c971f2049676096a1b9e11fdaffbce2cd61c68c4232363950cdede9aab0187b",
      {37U, 43U, 296U, 344U, {296U, 296U, 296U, 640U}, {0U, 0U, 0U, 0U}, 308U, 9U}},
     {"COUNTMAX",
      65536U,
      0U,
      8U,
      16383U,
      4U,
      68U,
      9U,
      "f64bef2564e506ecfb01b5e5df62864502facb563c66be59b5ef1348747a666c",
      "3c30bd8f26ea07ebd9c047c3a044e562a4f5db7e31a2f93d3074adb8e64cfd1c",
      "b830eca1ac4a4b4b0bccc8ec1602065ad8e7d199ba2c8cc2c06ab652ca362fc8",
      "5cde20b75256a278d5fadacb4807c4f08c76caa315f98ddf6e7805bfe4b6e2db",
      {4U, 65532U, 32U, 524256U, {32U, 32U, 32U, 524288U}, {0U, 0U, 0U, 1016U}, 34U, 5U}}}};
struct Input {
    Bytes source, literals, plan_wire;
    std::vector<Phrase> plan;
};
[[nodiscard]] Input make_input(const Case& c) {
    Input result;
    result.source.resize(c.n);
    switch (c.kind) {
    case 0U:
    case 1U:
    case 5U:
        break;
    case 2U:
        result.plan.push_back({1U, 1U, 65535U});
        break;
    case 3U:
        result.plan = {{3U, 3U, 11U}, {2U, 5U, 8U}, {1U, 1U, 7U}};
        break;
    case 4U:
        result.plan.resize(64U, {16U, 8U, 48U});
        break;
    case 6U:
        result.plan = {{5U, 1U, 11U}, {4U, 7U, 32U}};
        break;
    case 7U:
        result.plan = {{5U, 5U, 11U}, {4U, 9U, 32U}};
        break;
    case 8U:
        result.plan.resize(16383U, {0U, 1U, 4U});
        result.plan[0].run = 1U;
        break;
    default:
        throw std::runtime_error("fixed fixture class");
    }
    std::size_t position = 0U;
    std::uint32_t ordinal = 0U, state = c.seed;
    auto literal = [&] {
        std::uint32_t value = 0U;
        if (c.kind == 1U || c.kind == 3U || c.kind == 4U)
            value = ((ordinal * 73U + 19U) ^ ((ordinal >> 3U) * 29U)) & 255U;
        else if (c.kind == 5U || c.kind == 6U || c.kind == 7U) {
            state ^= state << 13U;
            state ^= state >> 17U;
            state ^= state << 5U;
            value = state & 255U;
        } else if (c.kind == 8U) {
            constexpr std::array<std::uint8_t, 4> pattern{0x55U, 0x21U, 0xc3U, 0x7fU};
            check(ordinal < pattern.size());
            value = pattern[ordinal];
        }
        const auto octet = static_cast<std::uint8_t>(value);
        result.literals.push_back(octet);
        result.source[position++] = octet;
        ++ordinal;
    };
    for (const auto& row : result.plan) {
        check(row.run <= c.n - position);
        for (std::uint32_t j = 0U; j < row.run; ++j)
            literal();
        check(row.distance > 0U && row.distance <= position && row.length >= 4U && row.length <= c.n - position);
        for (std::uint32_t j = 0U; j < row.length; ++j) {
            result.source[position] = result.source[position - row.distance];
            ++position;
        }
        for (const auto value : {row.run, row.distance, row.length})
            for (unsigned j = 0U; j < 4U; ++j)
                result.plan_wire.push_back(static_cast<std::uint8_t>((value >> (8U * j)) & 255U));
    }
    while (position < c.n)
        literal();
    check(result.plan.size() == c.phrases && result.literals.size() == c.literals &&
          result.plan_wire.size() == 12U * c.phrases);
    check(sha256(result.source) == c.source_sha && sha256(result.literals) == c.literal_sha &&
          sha256(result.plan_wire) == c.plan_sha);
    return result;
}
template <class F> void refused(F&& fn, jl::Fault expected) {
    ++refusal_ordinal;
    bool seen = false;
    try {
        fn();
    } catch (const jl::Hold& e) {
        seen = e.why() == expected;
    }
    check(seen);
}
void bad_plan(std::size_t n, Plan plan) {
    const Bytes source(n);
    refused([&] { (void)jl::encode(source, plan, 0U); }, jl::Fault::geometry);
    refused([&] { (void)jo::encode(source, plan, 0U); }, jl::Fault::geometry);
}
void bad_wire(View wire, std::uint32_t bits, std::size_t n, Plan plan, jl::Fault fault) {
    refused([&] { (void)jl::decode(wire, bits, n, plan); }, fault);
    refused([&] { (void)jo::decode(wire, bits, n, plan); }, fault);
}
void controls() {
    bad_plan(0U, {});
    bad_plan(65537U, {});
    const std::vector<Phrase> excess(16384U, {1U, 1U, 4U});
    bad_plan(65536U, excess);
    const std::array<Phrase, 1> over_run{{{10U, 1U, 4U}}}, short_match{{{1U, 1U, 3U}}}, over_match{{{1U, 1U, 9U}}},
        zero_dist{{{1U, 0U, 4U}}}, future_dist{{{1U, 2U, 4U}}}, no_prefix{{{0U, 1U, 4U}}},
        max_run{{{std::numeric_limits<std::uint32_t>::max(), 1U, 4U}}};
    for (const auto& row : {over_run, short_match, over_match, zero_dist, future_dist, no_prefix, max_run})
        bad_plan(9U, row);
    auto mixed = make_input(cases[3]);
    mixed.source[3] = static_cast<std::uint8_t>(mixed.source[3] ^ 1U);
    refused([&] { (void)jl::encode(mixed.source, mixed.plan, 0U); }, jl::Fault::source);
    refused([&] { (void)jo::encode(mixed.source, mixed.plan, 0U); }, jl::Fault::source);
    const Bytes one{0U};
    refused([&] { (void)jl::encode(one, {}, 20U); }, jl::Fault::capacity);
    refused([&] { (void)jo::encode(one, {}, 20U); }, jl::Fault::capacity);
    auto base = jl::encode(one, {}, 6U);
    check(base.has_value() && base->payload.size() == 6U && base->bits == 42U);
    check(!jl::encode(one, {}, 5U).has_value() && !jo::encode(one, {}, 5U).has_value());
    const auto aa = jl::encode(one, {}, 7U), bb = jo::encode(one, {}, 7U);
    check(aa && bb && aa->payload == base->payload && bb->payload == base->payload);
    bad_wire(base->payload, 33U, 1U, {}, jl::Fault::bits);
    bad_wire(base->payload, 147U, 1U, {}, jl::Fault::bits);
    auto w = base->payload;
    w.pop_back();
    bad_wire(w, 42U, 1U, {}, jl::Fault::bits);
    w = base->payload;
    w.push_back(0U);
    bad_wire(w, 42U, 1U, {}, jl::Fault::bits);
    w = base->payload;
    w[1] = static_cast<std::uint8_t>(w[1] | 0x20U);
    bad_wire(w, 42U, 1U, {}, jl::Fault::suffix);
    w = base->payload;
    w.back() = static_cast<std::uint8_t>(w.back() | 1U);
    bad_wire(w, 42U, 1U, {}, jl::Fault::padding);
    bad_wire(base->payload, 42U, 1U, no_prefix, jl::Fault::geometry);
    w = base->payload;
    w[1] = static_cast<std::uint8_t>(w[1] ^ 0x80U);
    bad_wire(w, 42U, 1U, {}, jl::Fault::canonical);
    w = base->payload;
    w[0] = static_cast<std::uint8_t>(w[0] ^ 1U);
    check(jl::decode(w, 42U, 1U, {}).output == Bytes{1U} && jo::decode(w, 42U, 1U, {}).output == Bytes{1U});
    jl::Encoded dst;
    check(jl::publish_offer(one, {}, 5U, dst) == jl::Status::no_offer && dst.payload.empty() && dst.bits == 0U);
    check(jo::publish_offer(one, {}, 5U, dst) == jl::Status::no_offer && dst.payload.empty() && dst.bits == 0U);
    dst.payload.push_back(77U);
    check(jl::publish_offer(one, {}, 6U, dst) == jl::Status::dirty &&
          jo::publish_offer(one, {}, 6U, dst) == jl::Status::dirty && dst.payload == Bytes{77U});
    jl::Decoded dirty;
    dirty.read_bits = 1U;
    check(jl::publish_restore(base->payload, 42U, 1U, {}, dirty) == jl::Status::dirty &&
          jo::publish_restore(base->payload, 42U, 1U, {}, dirty) == jl::Status::dirty && dirty.read_bits == 1U);
    static_assert(std::is_same_v<std::uint8_t, unsigned char>);
    jl::Encoded alias;
    const View aliased{reinterpret_cast<const std::uint8_t*>(&alias), 1U};
    check(jl::publish_offer(aliased, {}, 6U, alias) == jl::Status::overlap &&
          jo::publish_offer(aliased, {}, 6U, alias) == jl::Status::overlap && alias.payload.empty());
    jl::Decoded alias_out;
    const View bad_alias{reinterpret_cast<const std::uint8_t*>(&alias_out), 1U};
    check(jl::publish_restore(bad_alias, 42U, 1U, {}, alias_out) == jl::Status::overlap &&
          jo::publish_restore(bad_alias, 42U, 1U, {}, alias_out) == jl::Status::overlap && alias_out.output.empty());
    jl::Encoded good;
    check(jl::publish_offer(one, {}, 6U, good) == jl::Status::success && good.payload == base->payload);
    jl::Decoded restored;
    check(jo::publish_restore(good.payload, good.bits, 1U, {}, restored) == jl::Status::success &&
          restored.output == one);
}
}  // namespace
int main() {
    phase = 0U;
    check(sha256({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    std::uint64_t logical = 0U, payload = 0U, decisions = 0U, training = 0U, renorm = 0U;
    std::array<std::uint64_t, 4> updates{}, rescales{};
    for (const auto& c : cases) {
        ++case_ordinal;
        phase = 1U;
        const auto in = make_input(c);
        phase = 2U;
        const auto a = jl::encode(in.source, in.plan, c.bytes), b = jo::encode(in.source, in.plan, c.bytes);
        phase = 3U;
        check(a && b && a->bits == c.bits && b->bits == c.bits && a->payload.size() == c.bytes &&
              b->payload == a->payload);
        check(a->work == c.work && b->work == c.work && sha256(a->payload) == c.wire_sha);
        phase = 4U;
        const auto x = jl::decode(b->payload, b->bits, c.n, in.plan);
        const auto y = jo::decode(a->payload, a->bits, c.n, in.plan);
        phase = 5U;
        check(x.output == in.source && y.output == in.source && x.work == c.work && y.work == c.work &&
              x.read_bits == c.bits - 2U && y.read_bits == c.bits - 2U);
        logical += c.n;
        payload += c.bytes;
        decisions += c.work.decisions;
        training += c.work.training;
        renorm += c.work.renorm;
        for (std::size_t j = 0U; j < 4U; ++j) {
            updates[j] += c.work.updates[j];
            rescales[j] += c.work.rescales[j];
        }
    }
    phase = 6U;
    check(cases[6].literal_sha == cases[7].literal_sha && cases[6].source_sha != cases[7].source_sha &&
          cases[6].wire_sha != cases[7].wire_sha);
    check(logical == 201159U && payload == 67878U && decisions == 535264U && training == 1074008U && renorm == 542682U);
    check(updates == std::array<std::uint64_t, 4>{535264U, 535264U, 535264U, 1609272U} &&
          rescales == std::array<std::uint64_t, 4>{713U, 0U, 0U, 2032U});
    phase = 7U;
    case_ordinal = 0U;
    controls();
    std::cout << "CR_JL_STANDALONE PASS cases=9 logical=" << logical << " payload=" << payload
              << " decisions=" << decisions << " copied_training=" << training << " renorm=" << renorm
              << " model=" << jl::kModelBytes << " named=" << jl::kNamedBytes << " checks=" << checks
              << " canonical=YES independent=YES frame=NO corpus=NO device=NO default=NO\n";
}
