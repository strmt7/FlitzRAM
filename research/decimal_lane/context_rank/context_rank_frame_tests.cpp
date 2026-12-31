#include "context_rank_frame.hpp"
#include "context_rank_frame_oracle.hpp"
#include "adaptive_context_frame_oracle.hpp"
#include "distance_class_frame_oracle.hpp"
#include "distance_tail_stripe_frame_oracle.hpp"
#include "tail_significance_frame_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace f = flitz::research::context_rank_frame;
namespace o = flitz::research::context_rank_frame_oracle;
namespace af = flitz::research::adaptive_frame;
namespace afo = flitz::research::adaptive_frame_oracle;
namespace df = flitz::research::distance_class_frame;
namespace dfo = flitz::research::distance_class_frame_oracle;
namespace pf = flitz::research::distance_tail_stripe_frame;
namespace pfo = flitz::research::distance_tail_stripe_frame_oracle;
namespace qf = flitz::research::tail_significance_frame;
namespace qfo = flitz::research::tail_significance_frame_oracle;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
namespace {
using f::Bytes;
using f::View;
constexpr f::Admission full{f::kNamed, 65536U, 65536U, 65536U};
void check(bool good) {
    if (!good)
        throw std::runtime_error("private context-ranked frame fixture");
}
struct Step {
    std::size_t run{}, distance{}, length{};
};
struct Fixture {
    Bytes source, literal;
    sp::Plan plan;
};
[[nodiscard]] Bytes ascii(std::string_view s) {
    Bytes out;
    out.reserve(s.size());
    for (const auto c : s)
        out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    return out;
}
[[nodiscard]] Bytes random_literals(std::size_t n) {
    std::uint32_t x = 0xc0ffeeU;
    Bytes out(n);
    for (auto& slot : out) {
        x ^= x << 13U;
        x ^= x >> 17U;
        x ^= x << 5U;
        slot = static_cast<std::byte>(x & 255U);
    }
    return out;
}
#if defined(FLITZ_RAM_CLEAN_PHRASE_PROFILE)
[[nodiscard]] constexpr std::size_t fixture_uleb128_width(std::size_t value) noexcept {
    std::size_t width = 1U;
    while (value >= 128U) {
        value >>= 7U;
        ++width;
    }
    return width;
}
static_assert(fixture_uleb128_width(0U) == 1U && fixture_uleb128_width(127U) == 1U &&
              fixture_uleb128_width(128U) == 2U && fixture_uleb128_width(16383U) == 2U &&
              fixture_uleb128_width(16384U) == 3U && fixture_uleb128_width(65536U) == 3U);
#endif
[[nodiscard]] Fixture fixture(std::size_t n, const std::vector<Step>& steps, Bytes literal, std::size_t tail) {
    Fixture out{};
    out.literal = std::move(literal);
    out.source.reserve(n);
    std::size_t lit = 0U;
    auto emit = [&](std::size_t count) {
        check(lit <= out.literal.size() && count <= out.literal.size() - lit && count <= n - out.source.size());
#if defined(FLITZ_RAM_CLEAN_PHRASE_PROFILE)
        out.plan.raw_lane_price += fixture_uleb128_width(count) + count;
#else
        out.plan.raw_lane_price += sp::varint_size(count) + count;
#endif
        for (std::size_t k = 0U; k < count; ++k)
            out.source.push_back(out.literal[lit++]);
    };
    for (const auto& step : steps) {
        emit(step.run);
        check(step.distance > 0U && step.distance <= out.source.size() && step.length >= 4U &&
              step.length <= n - out.source.size());
        out.plan.phrases.push_back({static_cast<std::uint32_t>(out.source.size()),
                                    static_cast<std::uint32_t>(step.distance),
                                    static_cast<std::uint32_t>(step.length)});
        out.plan.raw_lane_price += 4U;
        out.plan.graph_verified_bytes += step.length;
        for (std::size_t j = 0U; j < step.length; ++j) {
            const auto v = out.source[out.source.size() - step.distance];
            out.source.push_back(v);
        }
    }
    emit(tail);
    check(lit == out.literal.size() && out.source.size() == n);
    return out;
}
[[nodiscard]] Bytes unhex(std::string_view text) {
    check(text.size() % 2U == 0U);
    auto digit = [](char c) {
        check((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
        return static_cast<unsigned>(c <= '9' ? c - '0' : c - 'a' + 10);
    };
    Bytes bytes;
    bytes.reserve(text.size() / 2U);
    for (std::size_t i = 0U; i < text.size(); i += 2U)
        bytes.push_back(static_cast<std::byte>(16U * digit(text[i]) + digit(text[i + 1U])));
    return bytes;
}
struct KAT {
    Fixture data;
    Bytes wire;
    f::Work work;
    std::size_t inner{};
    bool offer{};
};
[[nodiscard]] std::array<KAT, 6U> vectors() {
    std::vector<Step> maximum(16383U, {0U, 1U, 4U});
    maximum[0].run = 4U;
    return {{{fixture(512U, {{9U, 7U, 503U}}, ascii("xyABCD!xy"), 0U),
              unhex("465a43523030303100020000010000000500000000000000020000000200000000000000000000000100000001000000"
                    "000000000000000000000000000000000000000000000000020000000200000000000000000000000900000009000000"
                    "0000000000000000090004f30178794142434421787981125a9d"),
              {5U, 0U, 5U, 14U, 14U, {0U, 1U, 0U, 0U, 1U, 1U, 510U, 0U}},
              122U,
              true},
             {fixture(512U, {{10U, 3U, 100U}, {0U, 5U, 100U}, {0U, 3U, 100U}, {0U, 3U, 100U}, {0U, 5U, 102U}},
                      ascii("abcdefghij"), 0U),
              unhex("465a43523030303100020000050000000500000000000000060000000600000000000000000000000500000005000000"
                    "0000000000000000010000000100000000000000000000000a0000000a00000000000000000000000a0000000a000000"
                    "00000000000000000a00000000000e0f01000200606060606200000000006162636465666768696af290bcc3"),
              {5U, 0U, 5U, 32U, 32U, {3U, 0U, 2U, 7U, 2U, 8U, 510U, 3U}},
              140U,
              true},
             {fixture(1024U, {{62U, 60U, 962U}},
                      ascii("xy0000xy1111xy2222xy3333xy4444xy5555xy6666xy7777xy8888xy9999xy"), 0U),
              unhex("465a43523030303100040000010000000500000000000000020000000200000000000000000000000100000001000000"
                    "000000000000000001000000010000000000000000000000020000000200000000000000000000003e00000026000000"
                    "2b010000010000003e0012d8be0378939807d6df36eb67463086d90aa344e779efec9b249cfb4b2bcbeffd3c39f08220"
                    "0000000058947a25"),
              {5U, 1U, 4U, 68U, 44U, {0U, 0U, 1U, 0U, 1U, 8U, 1022U, 5U}},
              152U,
              true},
             {fixture(65536U, maximum, ascii("aaaa"), 0U),
              unhex("465a43523030303100000100ff3f0000050000000000000000400000310000008501000001000000ff3f000031000000"
                    "850100000100000000000000000000000000000000000000fe7f00005300000097020000010000000400000004000000"
                    "000000000000000004000000000000000000000000000000000000000000000000000000000000000000000000000000"
                    "000000000800000000040000000000000000000000000000000000000000000000000000000000000000000000000000"
                    "000000000008000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                    "000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000616161"
                    "61bdd5e2c2"),
              {5U, 3U, 2U, 65537U, 185U, {16382U, 1U, 0U, 16382U, 1U, 1U, 65533U, 0U}},
              293U,
              true},
             {fixture(65536U, {{65532U, 65532U, 4U}}, random_literals(65532U), 0U),
              Bytes{},
              {5U, 0U, 5U, 65541U, 65541U, {0U, 0U, 1U, 0U, 1U, 1U, 65533U, 15U}},
              65649U,
              false},
             {fixture(13U, {{9U, 7U, 4U}}, ascii("xyABCD!xy"), 0U),
              unhex("465a4352303030310d000000010000000500000000000000020000000200000000000000000000000100000001000000"
                    "000000000000000000000000000000000000000000000000020000000200000000000000000000000900000009000000"
                    "00000000000000000900040000787941424344217879d0f11dde"),
              {5U, 0U, 5U, 14U, 14U, {0U, 1U, 0U, 0U, 1U, 1U, 11U, 0U}},
              122U,
              false}}};
}
template <class F> void refuse(F&& action, std::size_t& count) {
    bool failed = false;
    try {
        static_cast<void>(action());
    } catch (const std::runtime_error&) {
        failed = true;
    }
    check(failed);
    ++count;
}
template <class A, class B> void both_refuse(A&& left, B&& right, std::size_t& count) {
    std::size_t local = 0U;
    refuse(std::forward<A>(left), local);
    refuse(std::forward<B>(right), local);
    check(local == 2U);
    ++count;
}
void put32(Bytes& data, std::size_t at, std::uint32_t value) {
    check(at <= data.size() && 4U <= data.size() - at);
    for (std::size_t i = 0U; i < 4U; ++i) {
        data[at + i] = static_cast<std::byte>(value & 255U);
        value >>= 8U;
    }
}
void seal(Bytes& bytes) {
    check(bytes.size() >= 4U);
    put32(bytes, bytes.size() - 4U, o::detail::crc32(View(bytes).first(bytes.size() - 4U)));
}
[[nodiscard]] std::size_t payload_at(View wire, std::size_t row) {
    check(row < 5U && wire.size() >= f::kFixed);
    std::size_t next = 104U;
    for (std::size_t i = 0U; i < row; ++i)
        next += o::detail::load(wire, 24U + 16U * i + 4U);
    check(next <= wire.size() - 4U);
    return next;
}
[[nodiscard]] Bytes replace_raw(const Bytes& wire, std::size_t row, View raw) {
    const auto at = payload_at(wire, row);
    const auto desc = 24U + 16U * row;
    const auto stored = static_cast<std::size_t>(o::detail::load(wire, desc + 4U));
    check(stored <= wire.size() - 4U - at && raw.size() <= 65536U);
    auto out = wire;
    out.erase(out.begin() + static_cast<std::ptrdiff_t>(at), out.begin() + static_cast<std::ptrdiff_t>(at + stored));
    out.insert(out.begin() + static_cast<std::ptrdiff_t>(at), raw.begin(), raw.end());
    put32(out, desc, static_cast<std::uint32_t>(raw.size()));
    put32(out, desc + 4U, static_cast<std::uint32_t>(raw.size()));
    put32(out, desc + 8U, 0U);
    put32(out, desc + 12U, 0U);
    seal(out);
    return out;
}
void negative(const std::array<KAT, 6U>& cases, std::size_t& wire_refused, std::size_t& source_refused) {
    auto bad = [&](View packet, std::size_t budget = f::kNamed, std::size_t output = 65536U) {
        both_refuse([&] { return f::decode(packet, budget, output); },
                    [&] { return o::decode(packet, budget, output); }, wire_refused);
    };
    const auto& base = cases[0].wire;
    bad({});
    for (const auto& ed : std::array<std::array<std::uint32_t, 2U>, 15U>{{{{8U, 0U}},
                                                                          {{8U, 65537U}},
                                                                          {{12U, 0U}},
                                                                          {{12U, 129U}},
                                                                          {{16U, 4U}},
                                                                          {{20U, 1U}},
                                                                          {{24U, 65537U}},
                                                                          {{40U, 0U}},
                                                                          {{56U, 2U}},
                                                                          {{72U, 1U}},
                                                                          {{88U, 0U}},
                                                                          {{36U, 2U}},
                                                                          {{32U, 1U}},
                                                                          {{28U, 3U}},
                                                                          {{44U, 2U}}}}) {
        auto body = base;
        put32(body, ed[0], ed[1]);
        seal(body);
        bad(body);
    }
    {
        auto body = base;
        body[0] ^= std::byte{1U};
        seal(body);
        bad(body);
    }
    {
        auto body = base;
        body.back() ^= std::byte{1U};
        bad(body);
    }
    {
        auto body = base;
        body.pop_back();
        bad(body);
    }
    {
        auto body = base;
        body.insert(body.end() - 4, std::byte{0U});
        seal(body);
        bad(body);
    }
    {
        auto body = base;
        body[payload_at(body, 1U)] = std::byte{5U};
        seal(body);
        bad(body);
    }
    {
        auto body = base;
        body[payload_at(body, 1U)] = std::byte{29U};
        seal(body);
        bad(body);
    }
    {  // Same original distance 7 encoded as noncanonical fresh width 3.
        auto body = base;
        body[payload_at(body, 1U)] = std::byte{15U};
        const Bytes tail{std::byte{0x80U}};
        bad(replace_raw(body, 2U, tail));
    }
    {  // Last distance 3 has two equal recent positions; nearest alone is canonical.
        auto body = cases[1].wire;
        body[payload_at(body, 1U) + 3U] = std::byte{2U};
        seal(body);
        bad(body);
    }
    {
        auto body = cases[2].wire;
        body[payload_at(body, 2U)] |= std::byte{1U};
        seal(body);
        bad(body);
    }
    {
        auto body = cases[2].wire;
        put32(body, 96U, 33U);
        seal(body);
        bad(body);
    }
    {
        auto body = cases[2].wire;
        put32(body, 96U, 7000U);
        seal(body);
        bad(body);
    }
    {
        auto body = cases[3].wire;
        body[payload_at(body, 0U) + 48U] |= std::byte{1U};
        seal(body);
        bad(body);
    }
    {
        auto raw = replace_raw(cases[2].wire, 4U, cases[2].data.literal);
        check(raw.size() < 1024U);
        bad(raw);
    }
    bad(base, f::kNamed - 1U);
    bad(base, f::kNamed, 511U);
    bad(base, f::kNamed, 65537U);
    bad(cases[5].wire);
    const auto& good = cases[0].data;
    auto bad_source = [&](View bytes, const sp::Plan& plan, std::size_t incumbent, f::Admission admission = full) {
        both_refuse([&] { return f::encode_phrase(bytes, plan, incumbent, admission); },
                    [&] { return o::phrase(bytes, plan, incumbent, admission); }, source_refused);
    };
    {
        auto plan = good.plan;
        ++plan.raw_lane_price;
        bad_source(good.source, plan, 1U);
    }
    {
        auto plan = good.plan;
        plan.phrases[0].distance = 0U;
        bad_source(good.source, plan, 108U);
    }
    {
        auto source = good.source;
        source[9] ^= std::byte{1U};
        bad_source(source, good.plan, 108U);
    }
    bad_source({}, good.plan, 1U);
    bad_source(good.source, good.plan, 0U);
    bad_source(good.source, good.plan, 513U);
    bad_source(good.source, good.plan, 512U, {f::kNamed - 1U, 65536U, 65536U, 65536U});
    bad_source(good.source, good.plan, 512U, {f::kNamed, 511U, 65536U, 65536U});
    bad_source(good.source, good.plan, 512U, {f::kNamed, 65537U, 65536U, 65536U});
    bad_source(good.source, good.plan, 512U, {f::kNamed, 65536U, 511U, 65536U});
    bad_source(good.source, good.plan, 512U, {f::kNamed, 65536U, 65536U, 511U});
}
void old_readers(View wire, std::size_t& count) {
    refuse([&] { return af::decode(wire, af::kNamedLogicalBound); }, count);
    refuse([&] { return afo::decode(wire, afo::named); }, count);
    refuse([&] { return df::decode(wire, df::kNamed); }, count);
    refuse([&] { return dfo::decode(wire, dfo::named); }, count);
    refuse([&] { return pf::decode(wire, pf::kNamed); }, count);
    refuse([&] { return pfo::decode(wire, pfo::named); }, count);
    refuse([&] { return qf::decode(wire, qf::kNamed); }, count);
    refuse([&] { return qfo::decode(wire, qfo::named); }, count);
}
template <class A, class B> void old_packet(A left, B right, std::size_t& count) {
    check(left.has_value() && right.has_value() && left->body == right->body);
    both_refuse([&] { return f::decode(left->body, f::kNamed, 65536U); },
                [&] { return o::decode(right->body, f::kNamed, 65536U); }, count);
}
void old_carriers(const Fixture& sample, std::size_t& count) {
    const auto& data = sample.source;
    const auto& plan = sample.plan;
    const auto n = data.size();
    constexpr af::Admission aa{af::kNamedLogicalBound, 65536U, 65536U};
    constexpr df::Admission da{df::kNamed, 65536U, 65536U};
    constexpr pf::Admission pa{pf::kNamed, 65536U, 65536U};
    constexpr qf::Admission qa{qf::kNamed, 65536U, 65536U};
    old_packet(af::encode_direct(data, n, aa), afo::direct(data, n, aa), count);
    old_packet(af::encode_phrase(data, plan, n, aa), afo::phrase(data, plan, n, aa), count);
    old_packet(df::encode_phrase(data, plan, n, da), dfo::phrase(data, plan, n, da), count);
    old_packet(pf::encode_phrase(data, plan, n, pa), pfo::phrase(data, plan, n, pa), count);
    old_packet(qf::encode_phrase(data, plan, n, qa), qfo::phrase(data, plan, n, qa), count);
}
}  // namespace
int main() {
    try {
        const auto cases = vectors();
        std::size_t positive = 0U, ties = 0U, strict = 0U, nooffer = 0U, old = 0U, reverse = 0U, wire_refused = 0U,
                    source_refused = 0U;
        for (const auto& k : cases) {
            const auto& input = k.data.source;
            const auto& plan = k.data.plan;
            const auto n = input.size();
            auto left = f::encode_phrase(input, plan, n, full);
            auto right = o::phrase(input, plan, n, full);
            check(left.has_value() == k.offer && right.has_value() == k.offer);
            if (!k.offer) {
                ++nooffer;
                continue;
            }
            check(left->body == k.wire && right->body == k.wire && k.wire.size() == k.inner && left->work == k.work &&
                  right->work == k.work);
            const auto x = f::decode(k.wire, f::kNamed, n), y = o::decode(k.wire, f::kNamed, n);
            const auto old_lanes = sp::pack_raw_lanes(input, plan, {f::kOldRaw + sizeof(sp::Lanes), 65536U});
            check(x.bytes == input && y.bytes == input && x.distance_plane == old_lanes[1] &&
                  y.distance_plane == old_lanes[1] && x.work == k.work && y.work == k.work &&
                  x.rank_resolution_probes == k.work.distance.ranked &&
                  y.rank_resolution_probes >= x.rank_resolution_probes &&
                  y.rank_resolution_probes <= 8U * plan.phrases.size() &&
                  left->rank_resolution_probes == x.rank_resolution_probes &&
                  right->rank_resolution_probes == y.rank_resolution_probes);
            ++positive;
            check(!f::encode_phrase(input, plan, k.inner, full) && !o::phrase(input, plan, k.inner, full));
            ++ties;
            const auto a = f::encode_phrase(input, plan, k.inner + 1U, full);
            const auto b = o::phrase(input, plan, k.inner + 1U, full);
            check(a && b && a->body == k.wire && b->body == k.wire);
            ++strict;
            old_readers(k.wire, old);
        }
        const auto unmatched = fixture(512U, {}, Bytes(512U, std::byte{0x61U}), 512U);
        check(!f::encode_phrase(unmatched.source, unmatched.plan, 512U, full) &&
              !o::phrase(unmatched.source, unmatched.plan, 512U, full));
        ++nooffer;
        old_carriers(cases[3].data, reverse);
        negative(cases, wire_refused, source_refused);
        check(positive == 4U && ties == 4U && strict == 4U && nooffer == 3U && old == 32U && reverse == 5U &&
              wire_refused == 33U && source_refused == 11U);
        std::printf(
            "T21_CR_COMPLETE_FRAME_R1 PASS full_kat=%zu strict=%zu tie=%zu nooffer=%zu old_reader=%zu old_frames=%zu "
            "frame_refused=%zu source_refused=%zu named=2454532 cold=YES independent=YES corpus=NO device=NO\n",
            positive, strict, ties, nooffer, old, reverse, wire_refused, source_refused);
        return 0;
    } catch (const std::exception&) {
        std::fputs("T21_CR_COMPLETE_FRAME_R1 HOLD\n", stderr);
        return 1;
    }
}
