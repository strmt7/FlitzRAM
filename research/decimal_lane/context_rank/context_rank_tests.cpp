#include "context_rank_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace cr = flitz::research::context_rank;
namespace oracle = flitz::research::context_rank_oracle;
namespace {
using cr::Bytes;
using cr::RawLanes;
using cr::WireLanes;
using cr::Work;
constexpr cr::Admission full{cr::kNamed, cr::kMaxLogical};
void check(bool good) {
    if (!good)
        throw std::runtime_error("context rank standalone control");
}
[[nodiscard]] Bytes ascii(std::string_view text) {
    Bytes out;
    out.reserve(text.size());
    for (char c : text)
        out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    return out;
}
[[nodiscard]] Bytes octets(std::initializer_list<unsigned> in) {
    Bytes out;
    out.reserve(in.size());
    for (auto x : in) {
        check(x <= 255U);
        out.push_back(static_cast<std::byte>(x));
    }
    return out;
}
struct Step {
    Bytes literal;
    std::size_t distance{}, length{};
};
struct Fixture {
    Bytes source, control, dist, len, literal;
    std::size_t count{};
    [[nodiscard]] RawLanes raw() const {
        return {control, dist, len, literal};
    }
    [[nodiscard]] WireLanes wire(const cr::Packed& v) const {
        return {control, v.tags, v.tail, len, literal};
    }
};
void emit_run(Bytes& c, std::size_t n) {
    do {
        const auto digit = n % 128U;
        n /= 128U;
        c.push_back(static_cast<std::byte>(digit + (n != 0U ? 128U : 0U)));
    } while (n != 0U);
}
[[nodiscard]] Fixture build(const std::vector<Step>& steps, Bytes last = {}) {
    Fixture f{};
    f.count = steps.size();
    f.dist.resize(2U * f.count);
    f.len.resize(2U * f.count);
    for (std::size_t i = 0U; i < f.count; ++i) {
        const auto& s = steps[i];
        emit_run(f.control, s.literal.size());
        f.source.insert(f.source.end(), s.literal.begin(), s.literal.end());
        f.literal.insert(f.literal.end(), s.literal.begin(), s.literal.end());
        check(s.distance != 0U && s.distance <= f.source.size() && s.length >= 4U &&
              s.length <= cr::kMaxLogical - f.source.size());
        f.dist[i] = static_cast<std::byte>((s.distance - 1U) % 256U);
        f.dist[i + f.count] = static_cast<std::byte>((s.distance - 1U) / 256U);
        f.len[i] = static_cast<std::byte>((s.length - 4U) % 256U);
        f.len[i + f.count] = static_cast<std::byte>((s.length - 4U) / 256U);
        for (std::size_t j = 0U; j < s.length; ++j) {
            const auto value = f.source[f.source.size() - s.distance];
            f.source.push_back(value);
        }
    }
    emit_run(f.control, last.size());
    f.literal.insert(f.literal.end(), last.begin(), last.end());
    f.source.insert(f.source.end(), last.begin(), last.end());
    check(!f.source.empty() && f.source.size() <= cr::kMaxLogical);
    return f;
}
[[nodiscard]] std::uint32_t random(std::uint32_t& s) noexcept {
    s ^= s << 13U;
    s ^= s >> 17U;
    s ^= s << 5U;
    return s;
}
[[nodiscard]] Bytes noise(std::size_t n, std::uint32_t seed) {
    Bytes b(n);
    for (auto& c : b)
        c = static_cast<std::byte>(random(seed) & 255U);
    return b;
}
struct KAT {
    Fixture fixture;
    Bytes tags, tail;
    Work work;
    std::size_t raw_price{};
};
[[nodiscard]] std::vector<KAT> kats() {
    const auto long_context = ascii("xy0000xy1111xy2222xy3333xy4444xy5555xy6666xy7777xy8888xy9999xy");
    std::vector<KAT> v;
    v.push_back({build({}, ascii("letters")), {}, {}, {0U, 0U, 0U, 0U, 0U, 0U, 5U, 0U}, 8U});
    v.push_back({build({{ascii("a"), 1U, 17U}}), octets({12U}), {}, {0U, 0U, 1U, 0U, 0U, 0U, 16U, 0U}, 6U});
    v.push_back({build({{ascii("xyABCD!xy"), 7U, 4U}}), octets({4U}), {}, {0U, 1U, 0U, 0U, 1U, 1U, 11U, 0U}, 14U});
    v.push_back(
        {build({{ascii("xyABCD!xyEFGH?xy"), 14U, 4U}}), octets({5U}), {}, {0U, 1U, 0U, 0U, 1U, 2U, 18U, 0U}, 21U});
    v.push_back({build({{ascii("xyABCDxy"), 6U, 4U}, {ascii("xy"), 6U, 4U}}),
                 octets({4U, 0U}),
                 {},
                 {1U, 1U, 0U, 1U, 1U, 1U, 16U, 0U},
                 19U});
    v.push_back({build({{ascii("abcdefghij"), 3U, 4U}, {{}, 5U, 4U}, {{}, 3U, 4U}, {{}, 3U, 4U}, {{}, 5U, 4U}}),
                 octets({14U, 15U, 1U, 0U, 2U}),
                 octets({0U}),
                 {3U, 0U, 2U, 7U, 2U, 1U, 28U, 3U},
                 32U});
    v.push_back(
        {build({{long_context, 60U, 4U}}), octets({18U}), octets({216U}), {0U, 0U, 1U, 0U, 1U, 8U, 64U, 5U}, 68U});
    v.push_back({build({{long_context, 48U, 4U}}), octets({11U}), {}, {0U, 1U, 0U, 0U, 1U, 8U, 64U, 0U}, 67U});
    v.push_back({build({{ascii("ababab"), 2U, 25U}}), octets({4U}), {}, {0U, 1U, 0U, 0U, 1U, 1U, 29U, 0U}, 11U});
    std::vector<Step> maximum(16383U, Step{{}, 1U, 4U});
    maximum[0].literal = ascii("aaaa");
    Bytes mtags(16383U, std::byte{0U});
    mtags[0] = std::byte{4U};
    v.push_back({build(maximum), std::move(mtags), {}, {16382U, 1U, 0U, 16382U, 1U, 1U, 65533U, 0U}, 65537U});
    v.push_back({build({{noise(65532U, 0xc0ffeeU), 65532U, 4U}}),
                 octets({28U}),
                 octets({255U, 246U}),
                 {0U, 0U, 1U, 0U, 1U, 1U, 65533U, 15U},
                 65541U});
    return v;
}
void parity(const Fixture& f, const cr::Packed& a, const cr::Packed& b) {
    check(a.tags == b.tags && a.tail == b.tail && a.work == b.work);
    const auto n = f.source.size();
    auto x = cr::decode(n, f.count, f.wire(a), full);
    auto y = oracle::decode(n, f.count, f.wire(b), full);
    check(x.source == f.source && y.source == f.source && x.distance == f.dist && y.distance == f.dist &&
          x.work == a.work && y.work == a.work);
    std::size_t linked_probes = 0U;
    for (auto row : a.tags) {
        const auto t = std::to_integer<std::size_t>(row);
        if (t >= 4U && t < 12U)
            linked_probes += t - 3U;
    }
    check(x.rank_resolution_probes == a.work.ranked && y.rank_resolution_probes == linked_probes);
    const auto cold = cr::encode(x.source, {f.control, x.distance, f.len, f.literal}, f.count, full);
    const auto independent = oracle::encode(y.source, {f.control, y.distance, f.len, f.literal}, f.count, full);
    check(cold.tags == a.tags && cold.tail == a.tail && cold.work == a.work && independent.tags == a.tags &&
          independent.tail == a.tail && independent.work == a.work);
}
template <class A, class B> void both_refuse(A&& a, B&& b, std::size_t& total) {
    bool first = false, second = false;
    try {
        static_cast<void>(a());
    } catch (const cr::Refusal&) {
        first = true;
    }
    try {
        static_cast<void>(b());
    } catch (const oracle::Refusal&) {
        second = true;
    }
    check(first && second);
    ++total;
}
void negative(const std::vector<KAT>& v, std::size_t& enc, std::size_t& dec) {
    const auto encode_bad = [&](const Fixture& f, cr::Admission cap = full) {
        both_refuse([&] { return cr::encode(f.source, f.raw(), f.count, cap); },
                    [&] { return oracle::encode(f.source, f.raw(), f.count, cap); }, enc);
    };
    const auto decode_bad = [&](const Fixture& f, const cr::Packed& p, cr::Admission cap = full) {
        both_refuse([&] { return cr::decode(f.source.size(), f.count, f.wire(p), cap); },
                    [&] { return oracle::decode(f.source.size(), f.count, f.wire(p), cap); }, dec);
    };
    const auto fixture = v[2].fixture;
    const auto expected = cr::Packed{v[2].tags, v[2].tail, v[2].work};
    encode_bad(fixture, {cr::kNamed - 1U, cr::kMaxLogical});
    encode_bad(fixture, {cr::kNamed, fixture.source.size() - 1U});
    {
        auto f = fixture;
        f.source.clear();
        encode_bad(f);
    }
    {
        auto f = fixture;
        f.count = cr::kMaxCount + 1U;
        encode_bad(f);
    }
    {
        auto f = fixture;
        f.literal[0] ^= std::byte{1U};
        encode_bad(f);
    }
    {
        auto f = fixture;
        f.source.back() ^= std::byte{1U};
        encode_bad(f);
    }
    {
        auto f = fixture;
        f.control = octets({137U, 0U, 0U});
        encode_bad(f);
    }
    {
        auto f = fixture;
        f.control = octets({128U, 128U, 128U});
        encode_bad(f);
    }
    {
        auto f = fixture;
        f.control.pop_back();
        encode_bad(f);
    }
    {
        auto f = fixture;
        f.dist[0] = std::byte{255U};
        encode_bad(f);
    }
    {
        auto f = fixture;
        f.len[0] = std::byte{255U};
        encode_bad(f);
    }
    {
        auto f = fixture;
        f.dist.pop_back();
        encode_bad(f);
    }
    {
        auto f = fixture;
        f.literal.push_back(std::byte{7U});
        encode_bad(f);
    }
    decode_bad(fixture, expected, {cr::kNamed - 1U, cr::kMaxLogical});
    decode_bad(fixture, expected, {cr::kNamed, fixture.source.size() - 1U});
    for (auto bad : {29U, 255U, 0U, 11U}) {
        auto p = expected;
        p.tags[0] = static_cast<std::byte>(bad);
        decode_bad(fixture, p);
    }
    {
        auto p = expected;
        p.tags[0] = std::byte{15U};
        p.tail = octets({128U});
        decode_bad(fixture, p);
    }
    {
        auto p = cr::Packed{v[4].tags, v[4].tail, v[4].work};
        p.tags[1] = std::byte{4U};
        decode_bad(v[4].fixture, p);
    }
    {
        auto p = cr::Packed{v[4].tags, v[4].tail, v[4].work};
        p.tags[1] = std::byte{15U};
        p.tail = octets({64U});
        decode_bad(v[4].fixture, p);
    }
    {
        auto p = cr::Packed{v[5].tags, v[5].tail, v[5].work};
        p.tags[3] = std::byte{2U};
        decode_bad(v[5].fixture, p);
    }
    {
        auto p = cr::Packed{v[6].tags, v[6].tail, v[6].work};
        p.tail.clear();
        decode_bad(v[6].fixture, p);
    }
    {
        auto p = cr::Packed{v[6].tags, v[6].tail, v[6].work};
        p.tail.push_back(std::byte{0U});
        decode_bad(v[6].fixture, p);
    }
    {
        auto p = cr::Packed{v[5].tags, v[5].tail, v[5].work};
        p.tail.back() |= std::byte{1U};
        decode_bad(v[5].fixture, p);
    }
    {
        auto p = cr::Packed{v[1].tags, v[1].tail, v[1].work};
        p.tags[0] = std::byte{13U};
        decode_bad(v[1].fixture, p);
    }
    {
        auto p = expected;
        p.tags.clear();
        decode_bad(fixture, p);
    }
    {
        auto f = fixture;
        f.len[0] = std::byte{255U};
        decode_bad(f, expected);
    }
    {
        auto f = fixture;
        f.control = octets({137U, 0U, 0U});
        decode_bad(f, expected);
    }
    {
        auto f = fixture;
        f.control.push_back(std::byte{0U});
        decode_bad(f, expected);
    }
    {
        auto f = fixture;
        f.literal.pop_back();
        decode_bad(f, expected);
    }
    {
        auto f = fixture;
        f.literal.push_back(std::byte{0U});
        decode_bad(f, expected);
    }
    {
        auto f = fixture;
        f.source.push_back(std::byte{0U});
        decode_bad(f, expected);
    }
}
}  // namespace

int main() {
    const auto vectors = kats();
    std::size_t kat = 0U, generated = 0U, encode_refused = 0U, decode_refused = 0U;
    for (const auto& row : vectors) {
        const auto& f = row.fixture;
        auto a = cr::encode(f.source, f.raw(), f.count, full);
        auto b = oracle::encode(f.source, f.raw(), f.count, full);
        check(a.tags == row.tags && a.tail == row.tail && a.work == row.work &&
              f.control.size() + a.tags.size() + a.tail.size() + f.len.size() + f.literal.size() == row.raw_price);
        parity(f, a, b);
        ++kat;
    }
    for (std::size_t i = 0U; i < 12U; ++i) {
        std::uint32_t seed = static_cast<std::uint32_t>(i + 129U);
        std::vector<Step> steps;
        std::size_t offset = 0U;
        for (std::size_t j = 0U; j < 16U; ++j) {
            const auto run = j == 0U ? 5U + i : static_cast<std::size_t>(random(seed) % 9U);
            auto text = noise(run, random(seed));
            offset += run;
            const auto d = 1U + static_cast<std::size_t>(random(seed)) % offset;
            const auto len = 4U + static_cast<std::size_t>(random(seed) % 35U);
            steps.push_back({std::move(text), d, len});
            offset += len;
        }
        const auto f = build(steps, noise(i, random(seed)));
        const auto a = cr::encode(f.source, f.raw(), f.count, full),
                   b = oracle::encode(f.source, f.raw(), f.count, full);
        parity(f, a, b);
        ++generated;
    }
    negative(vectors, encode_refused, decode_refused);
    check(kat == 11U && generated == 12U && encode_refused == 13U && decode_refused == 21U);
    std::puts("T21_CR_STANDALONE_R1 PASS kat=11 generated=12 max=2 encode_refused=13 decode_refused=21 "
              "paired_refused=34 bank=1048576 linked=262144 named=2454532 cold=YES corpus=NO device=NO");
}
