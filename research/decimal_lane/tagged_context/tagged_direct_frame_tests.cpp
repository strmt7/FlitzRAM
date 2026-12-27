// Original synthetic complete-frame equality, price and refusal controls.
#include "tagged_direct_frame.hpp"
#include "tagged_direct_frame_oracle.hpp"
#include "../adaptive_context/adaptive_context_frame.hpp"
#include "../distance_class/distance_class_frame.hpp"
#include "../distance_tail_stripe/distance_tail_stripe_frame.hpp"
#include "../tail_significance/tail_significance_frame.hpp"
#include "../context_rank/context_rank_frame.hpp"
#include "../semantic_literal/semantic_literal_frame.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace tf = flitz::research::tagged_direct_frame;
namespace fo = flitz::research::tagged_direct_oracle;
namespace tc = flitz::research::tagged_context;
namespace to = flitz::research::tagged_oracle;
namespace ac = flitz::research::adaptive_context;
namespace ao = flitz::research::adaptive_oracle;
namespace af = flitz::research::adaptive_frame;
namespace df = flitz::research::distance_class_frame;
namespace pf = flitz::research::distance_tail_stripe_frame;
namespace qf = flitz::research::tail_significance_frame;
namespace cf = flitz::research::context_rank_frame;
namespace sf = flitz::research::semantic_literal_frame;
using tf::Bytes;
using tf::View;
void check(bool good) {
    if (!good)
        throw std::runtime_error("TH direct fixture mismatch");
}
template <typename F> void primary_refused(F&& fn) {
    bool seen = false;
    try {
        fn();
    } catch (const ac::Hold&) {
        seen = true;
    }
    check(seen);
}
template <typename F> void oracle_refused(F&& fn) {
    bool seen = false;
    try {
        fn();
    } catch (const ao::Refused&) {
        seen = true;
    }
    check(seen);
}
struct Kat {
    unsigned recipe;
    std::size_t n, stored;
    std::uint32_t bits;
    std::size_t inner;
    bool strict;
    std::string_view frame;
};
constexpr std::array<Kat, 8U> kKats{{
    {0U, 8U, 8U, 63U, 52U, false, ""},
    {1U, 17U, 12U, 94U, 56U, false, ""},
    {2U, 128U, 41U, 327U, 85U, true,
     "465a54323154483180000000000000000100000000000000800000002900000047010000010000004133e91fa1458a8146de805d3e29cc129"
     "234a9c56941193d63c6ae7becdca2bfa67d107ac4000000004460cdfd"},
    {3U, 2048U, 18U, 137U, 62U, true,
     "465a543231544831000800000000000001000000000000000008000012000000890000000100000041404c47b417436f6720616def8000000"
     "0004e9ad8e4"},
    {4U, 257U, 276U, 2201U, 320U, false, ""},
    {5U, 512U, 514U, 4112U, 558U, false, ""},
    {6U, 65536U, 148U, 1181U, 192U, true,
     "465a5432315448310000010000000000010000000000000000000100940000009d0400000100000041404c47b417436f6720616defcf44aee"
     "d719c063ba35be311dcdd60390efdf388231010473fc33865984454781b27f25e680991e63d6dbcba6fa58f02da360ba04124767451fa2462"
     "c83005bbeb20293125d507a16af803e2e7e2d506afdda3ae9c7230cec8f6767667b898d0309cb867c7216e83892839ce30aa8b0bce00f5979"
     "2f92c591c0e7ff0bd30621d09437000000000483a279e"},
    {7U, 65536U, 249U, 1988U, 293U, true,
     "465a5432315448310000010000000000010000000000000000000100f9000000c40700000100000000ff5a1eade341002eb43a9a1ad090f1f"
     "f1a15e874ccd1684ff7181a2979e9e8bb36147782029aa407ddf4c05f8f26d0fae5188a54064c53502833450161634f41550da9b3ed2bdf4e"
     "6f4a4aab3462f0db682d10a695178fa8492ec8a63072c0c07db6ba353019f7adb5ceade42a8f24408dc9d6bdc135481465b7962a72b63422a"
     "ec2a6514c61af83b9137947d783e70f3aeb080bf374f7a40ded96847b0042d850e5b042b5eadee8fbfd8a6a79f18a47d1c34e41beab3730b5"
     "3d7280edffdc899541e24e45838ca5a8c9be7a9d0979b861af15006a9c286928b1b17e071fd9ad75679c6c44d68279ee8013fee0473f1577b"
     "1153000000000b85b03e0"},
}};
[[nodiscard]] Bytes make(unsigned recipe, std::size_t n) {
    Bytes out(n);
    constexpr std::array<unsigned, 8U> record{65U, 58U, 66U, 61U, 48U, 49U, 59U, 10U};
    for (std::size_t i = 0U; i < n; ++i) {
        unsigned v = 0U;
        switch (recipe) {
        case 0U:
            v = i == 7U ? 1U : 0U;
            break;
        case 1U:
        case 7U:
            v = i % 2U != 0U ? 255U : 0U;
            break;
        case 2U:
            v = record[i % 8U];
            break;
        case 3U:
        case 6U:
            v = 65U;
            break;
        case 4U:
            v = static_cast<unsigned>((i * i + 17U * i + 31U) & 255U);
            break;
        case 5U:
            v = static_cast<unsigned>(i & 255U);
            break;
        default:
            throw std::runtime_error("unexpected synthetic TH recipe");
        }
        out[i] = static_cast<std::byte>(v);
    }
    return out;
}
[[nodiscard]] unsigned nibble(char ch) {
    if (ch >= '0' && ch <= '9')
        return static_cast<unsigned>(ch - '0');
    if (ch >= 'a' && ch <= 'f')
        return static_cast<unsigned>(ch - 'a') + 10U;
    throw std::runtime_error("invalid TH fixture hex");
}
[[nodiscard]] Bytes literal(std::string_view hex) {
    check(hex.size() % 2U == 0U);
    Bytes out(hex.size() / 2U);
    for (std::size_t i = 0U; i < out.size(); ++i)
        out[i] = static_cast<std::byte>(nibble(hex[2U * i]) * 16U + nibble(hex[2U * i + 1U]));
    return out;
}
[[nodiscard]] bool equal(const tf::Work& a, const fo::Observation& b) {
    return a.rows == b.rows && a.arithmetic == b.arithmetic && a.logical == b.logical && a.stored == b.stored &&
           a.bits == b.bits && a.predictor == b.predictor;
}
[[nodiscard]] auto encode_primary(View raw, std::size_t old) {
    return tf::encode(raw, old, {tf::kNamed, raw.size()});
}
[[nodiscard]] auto encode_oracle(View raw, std::size_t old) {
    return fo::encode(raw, old, fo::named, raw.size());
}
std::size_t old_refusals = 0U, reverse = 0U, envelope = 0U, admission = 0U;
void old_readers(View body) {
    primary_refused([&] { (void)af::decode(body, af::kNamedLogicalBound); });
    primary_refused([&] { (void)df::decode(body, df::kNamed); });
    primary_refused([&] { (void)pf::decode(body, pf::kNamed); });
    primary_refused([&] { (void)qf::decode(body, qf::kNamed); });
    primary_refused([&] { (void)cf::decode(body, cf::kNamed, ac::kMaxLogical); });
    primary_refused([&] { (void)sf::decode(body, sf::kNamed, ac::kMaxLogical); });
    old_refusals += 6U;
}
void restamp(Bytes& body) {
    check(body.size() >= 4U);
    auto tail = body.end() - 4;
    const auto crc = fo::detail::crc(View(body).first(body.size() - 4U));
    Bytes suffix;
    fo::detail::append(suffix, crc);
    std::ranges::copy(suffix, tail);
}
void reject(View body, std::size_t budget = tf::kNamed) {
    primary_refused([&] { (void)tf::decode(body, budget); });
    oracle_refused([&] { (void)fo::decode(body, budget); });
    ++envelope;
}
void mutate(const Bytes& original, std::size_t at, std::uint32_t value) {
    auto body = original;
    check(at <= body.size() && body.size() - at >= 4U);
    Bytes number;
    fo::detail::append(number, value);
    std::ranges::copy(number, body.begin() + static_cast<std::ptrdiff_t>(at));
    restamp(body);
    reject(body);
}
void reject_old_markers(const Bytes& original) {
    constexpr std::array markers{af::kMagic, df::kMagic, pf::kMagic, qf::kMagic, cf::kMagic, sf::kMagic};
    for (const auto& marker : markers) {
        auto body = original;
        std::ranges::copy(marker, body.begin());
        restamp(body);
        primary_refused([&] { (void)tf::decode(body, tf::kNamed); });
        oracle_refused([&] { (void)fo::decode(body, fo::named); });
        ++reverse;
    }
    const auto plain = make(3U, 2048U);
    const auto prior = af::encode_direct(plain, plain.size(), {af::kNamedLogicalBound, plain.size(), 0U});
    check(prior.has_value() && af::decode(prior->body, af::kNamedLogicalBound).bytes == plain);
    primary_refused([&] { (void)tf::decode(prior->body, tf::kNamed); });
    oracle_refused([&] { (void)fo::decode(prior->body, fo::named); });
    ++reverse;
}
void directed(const Bytes& original) {
    reject(original, tf::kNamed - 1U);
    reject({});
    reject(Bytes(44U));
    auto bad_magic = original;
    bad_magic[0] = std::byte{'X'};
    restamp(bad_magic);
    reject(bad_magic);
    mutate(original, 8U, 0U);
    mutate(original, 8U, 65537U);
    mutate(original, 12U, 1U);
    mutate(original, 16U, 0U);
    mutate(original, 16U, 2U);
    mutate(original, 20U, 1U);
    mutate(original, 24U, 127U);
    mutate(original, 28U, 0U);
    mutate(original, 28U, 128U);
    mutate(original, 28U, 42U);
    mutate(original, 36U, 0U);
    mutate(original, 36U, 2U);
    mutate(original, 32U, 33U);
    mutate(original, 32U, 112U * 128U + 35U);
    mutate(original, 32U, 335U);
    auto body_equal = original;
    tf::detail::put(body_equal, 8U, static_cast<std::uint32_t>(body_equal.size()));
    tf::detail::put(body_equal, 24U, static_cast<std::uint32_t>(body_equal.size()));
    restamp(body_equal);
    reject(body_equal);
    auto trailing = original;
    trailing.push_back(std::byte{0U});
    restamp(trailing);
    reject(trailing);
    auto short_body = original;
    short_body.pop_back();
    restamp(short_body);
    reject(short_body);
    auto crc = original;
    crc.back() ^= std::byte{1U};
    reject(crc);
    // 327 declared bits: final declared bit is bit 1, pad is bit 0 of payload byte 40.
    auto suffix = original;
    suffix[80U] |= std::byte{2U};
    restamp(suffix);
    reject(suffix);
    auto pad = original;
    pad[80U] |= std::byte{1U};
    restamp(pad);
    reject(pad);
    reject_old_markers(original);
    const Bytes small = make(2U, 128U), big(65537U);
    auto gate = [&](View raw, std::size_t old, std::size_t named_bytes, std::size_t cap) {
        primary_refused([&] { (void)tf::encode(raw, old, {named_bytes, cap}); });
        oracle_refused([&] { (void)fo::encode(raw, old, named_bytes, cap); });
        ++admission;
    };
    gate({}, 1U, tf::kNamed, 1U);
    gate(big, 1U, tf::kNamed, 65536U);
    gate(small, 0U, tf::kNamed, small.size());
    gate(small, small.size() + 1U, tf::kNamed, small.size() + 1U);
    gate(small, small.size(), tf::kNamed - 1U, small.size());
    gate(small, small.size(), tf::kNamed, small.size() - 1U);
    gate(small, small.size(), tf::kNamed, 65537U);
    for (auto bound : {44U, 45U})
        check(!encode_primary(small, bound) && !encode_oracle(small, bound));
}
}  // namespace
int main() {
    // Independent CRC32C known answer.
    const std::string_view crc_text = "123456789";
    const auto crc_bytes = std::as_bytes(std::span(crc_text));
    check(tf::detail::checksum(crc_bytes) == 0xe3069283U && fo::detail::crc(crc_bytes) == 0xe3069283U);
    std::size_t positive = 0U, nooffer = 0U, ties = 0U, strict_plus = 0U, cap_minus = 0U;
    Bytes selected;
    for (const auto& k : kKats) {
        const auto plain = make(k.recipe, k.n);
        const auto row = tc::encode(plain, ac::kMaxWireBytes);
        const auto independent = to::encode(plain, ac::kMaxWireBytes);
        check(row.has_value() && independent.has_value() && row->bytes.size() == k.stored && row->bits == k.bits &&
              independent->bytes == row->bytes && independent->bits == row->bits && independent->work == row->work &&
              k.inner == tf::kFixed + row->bytes.size());
        const auto a = encode_primary(plain, plain.size());
        const auto b = encode_oracle(plain, plain.size());
        check(a.has_value() == k.strict && b.has_value() == k.strict);
        if (!k.strict) {
            ++nooffer;
            continue;
        }
        ++positive;
        const auto expected = literal(k.frame);
        check(expected.size() == k.inner && a->body == expected && b->body == expected &&
              a->work.predictor == row->work && a->work.bits == row->bits && equal(a->work, b->work));
        const auto da = tf::decode(expected, tf::kNamed);
        const auto db = fo::decode(expected, fo::named);
        check(da.bytes == plain && db.bytes == plain && da.work == a->work && equal(da.work, db.work));
        check(!encode_primary(plain, k.inner) && !encode_oracle(plain, k.inner));
        ++ties;
        const auto plus = encode_primary(plain, k.inner + 1U);
        const auto plus_oracle = encode_oracle(plain, k.inner + 1U);
        check(plus.has_value() && plus_oracle.has_value() && plus->body == expected && plus_oracle->body == expected &&
              equal(plus->work, plus_oracle->work));
        ++strict_plus;
        check(!encode_primary(plain, k.inner - 1U) && !encode_oracle(plain, k.inner - 1U));
        ++cap_minus;
        old_readers(expected);
        if (k.recipe == 2U)
            selected = expected;
    }
    check(selected.size() == 85U);
    directed(selected);
    check(positive == 4U && nooffer == 4U && ties == 4U && strict_plus == 4U && cap_minus == 4U &&
          old_refusals == 24U && reverse == 7U && envelope == 25U && admission == 7U);
    std::cout << "FLITZ_T21_TH_DIRECT_FRAME_R1 PASS kat=8 strict=4 nooffer=4 tie=4 plus=4 minus=4 "
                 "old_reader=24 reverse=7 envelope=25 admission=7 named=1967096 cold=YES independent=YES corpus=NO "
                 "device=NO\n";
}
