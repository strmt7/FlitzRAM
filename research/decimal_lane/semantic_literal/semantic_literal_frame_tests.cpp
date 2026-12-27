#include "semantic_literal_frame.hpp"
#include "semantic_literal_frame_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace f = flitz::research::semantic_literal_frame;
namespace o = flitz::research::semantic_literal_frame_oracle;
namespace af = flitz::research::adaptive_frame;
namespace afo = flitz::research::adaptive_frame_oracle;
namespace sp = flitzzip::research::self_phrase;
namespace {
using f::Bytes;
using f::View;
constexpr f::Admission full{f::kNamed, 65536U, 65536U, 65536U};
void check(bool good) {
    if (!good)
        throw std::runtime_error("semantic literal frame control");
}
struct Step {
    std::size_t run{}, distance{}, length{};
};
struct Fixture {
    Bytes source, literal;
    sp::Plan plan;
};
[[nodiscard]] Fixture fixture(std::size_t n, const std::vector<Step>& steps, std::size_t tail, std::string_view kind) {
    Fixture out{};
    auto emit = [&](std::size_t count) {
        out.plan.raw_lane_price += sp::varint_size(count) + count;
        for (std::size_t k = 0U; k < count; ++k) {
            check(kind == "zero" || out.literal.size() < kind.size());
            const auto v = kind == "zero"
                               ? std::byte{0U}
                               : static_cast<std::byte>(static_cast<unsigned char>(kind[out.literal.size()]));
            out.literal.push_back(v);
            out.source.push_back(v);
        }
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
            const auto value = out.source[out.source.size() - step.distance];
            out.source.push_back(value);
        }
    }
    emit(tail);
    check(out.source.size() == n && (kind == "zero" || out.literal.size() == kind.size()));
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
    Fixture source;
    Bytes wire;
    f::Work work;
};
[[nodiscard]] std::array<KAT, 4U> kats() {
    return {{{fixture(512U, {{3U, 3U, 509U}}, 0U, "abc"),
              unhex("465a534c3030303100020000010000000400000000000000020000000200000000000000000000000200000002000000"
                    "0000000000000000020000000200000000000000000000000300000003000000000000000000000003000200f9016162"
                    "63d25188ef"),
              {4U, 0U, 0U, 9U, 9U}},
             {fixture(256U, std::vector<Step>(8U, {8U, 1U, 16U}), 64U, "zero"),
              unhex("465a534c3030303100010000080000000400000000000000090000000900000000000000000000001000000009000000"
                    "4400000001000000100000000b0000005700000001000000800000000a00000049000000020000000808080808080808"
                    "400000000010000000000c1d9166050ff20000000000000000008000000000023c7ae4"),
              {1U, 2U, 1U, 169U, 39U}},
             {fixture(65536U, {{1U, 1U, 32767U}}, 32768U, "zero"),
              unhex("465a534c3030303100000100010000000400000000000000040000000400000000000000000000000200000002000000"
                    "000000000000000002000000020000000000000000000000018000004c0000005c02000002000000018080020000fb7f"
                    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                    "00000000000000000000000000000000000000000000001000000000ef95fadc"),
              {3U, 0U, 1U, 32777U, 84U}},
             {fixture(24U, {{3U, 3U, 6U}, {2U, 2U, 4U}, {1U, 1U, 7U}}, 1U, "abcxy!?"),
              unhex("465a534c3030303118000000030000000400000000000000040000000400000000000000000000000600000006000000"
                    "000000000000000006000000060000000000000000000000070000000700000000000000000000000302010102010000"
                    "00000200030000006162637879213ff1eb0131"),
              {4U, 0U, 0U, 23U, 23U}}}};
}
template <class A, class B> void both_refuse(A&& left, B&& right, std::size_t& count) {
    bool first = false, second = false;
    try {
        static_cast<void>(left());
    } catch (const std::runtime_error&) {
        first = true;
    }
    try {
        static_cast<void>(right());
    } catch (const std::runtime_error&) {
        second = true;
    }
    check(first && second);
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
    put32(bytes, bytes.size() - 4U, afo::detail::checksum(View(bytes).first(bytes.size() - 4U)));
}
[[nodiscard]] Bytes replace_raw(const Bytes& wire, std::size_t ordinal, View raw) {
    check(ordinal < 4U && wire.size() >= f::kFixed && raw.size() <= 65536U);
    const auto at = 24U + 16U * ordinal;
    std::size_t p = 88U;
    for (std::size_t i = 0U; i < ordinal; ++i)
        p += afo::detail::get(wire, 24U + 16U * i + 4U);
    const auto stored = static_cast<std::size_t>(afo::detail::get(wire, at + 4U));
    check(afo::detail::get(wire, at) == raw.size() && p <= wire.size() - 4U && stored <= wire.size() - 4U - p);
    auto out = wire;
    out.erase(out.begin() + static_cast<std::ptrdiff_t>(p), out.begin() + static_cast<std::ptrdiff_t>(p + stored));
    out.insert(out.begin() + static_cast<std::ptrdiff_t>(p), raw.begin(), raw.end());
    put32(out, at + 4U, static_cast<std::uint32_t>(raw.size()));
    put32(out, at + 8U, 0U);
    put32(out, at + 12U, 0U);
    seal(out);
    return out;
}
void negative(const std::array<KAT, 4U>& cases, std::size_t& wire_refused, std::size_t& source_refused) {
    auto bad_wire = [&](View packet, std::size_t named = f::kNamed, std::size_t out = 65536U) {
        both_refuse([&] { return f::decode(packet, named, out); }, [&] { return o::decode(packet, named, out); },
                    wire_refused);
    };
    const auto& w = cases[1].wire;
    bad_wire({});
    for (const auto& edit : std::array<std::array<std::uint32_t, 2U>, 15U>{{{{8U, 0U}},
                                                                            {{8U, 65537U}},
                                                                            {{12U, 0U}},
                                                                            {{12U, 65U}},
                                                                            {{16U, 3U}},
                                                                            {{20U, 1U}},
                                                                            {{24U, 65537U}},
                                                                            {{40U, 15U}},
                                                                            {{52U, 2U}},
                                                                            {{84U, 1U}},
                                                                            {{80U, 33U}},
                                                                            {{80U, 14371U}},
                                                                            {{76U, 11U}},
                                                                            {{28U, 10U}},
                                                                            {{32U, 1U}}}}) {
        auto body = w;
        put32(body, edit[0], edit[1]);
        seal(body);
        bad_wire(body);
    }
    {
        auto body = w;
        body.back() ^= std::byte{1U};
        bad_wire(body);
    }
    {
        auto body = w;
        body.pop_back();
        bad_wire(body);
    }
    {
        auto body = w;
        body.insert(body.end() - 4, std::byte{0U});
        seal(body);
        bad_wire(body);
    }
    {
        auto body = cases[0].wire;
        body[88U] = std::byte{4U};
        seal(body);
        bad_wire(body);
    }
    {
        auto body = w;
        body[body.size() - 5U] |= std::byte{1U};
        seal(body);
        bad_wire(body);
    }
    {
        const Bytes raw(16U, std::byte{0U});
        bad_wire(replace_raw(w, 1U, raw));
    }
    {
        const Bytes raw(128U, std::byte{0U});
        const auto body = replace_raw(w, 3U, raw);
        check(body.size() < cases[1].source.source.size());
        bad_wire(body);
    }
    bad_wire(w, f::kNamed - 1U);
    bad_wire(w, f::kNamed, 255U);
    bad_wire(cases[3].wire);
    const auto& first = cases[0].source;
    auto bad_source = [&](View input, const sp::Plan& plan, std::size_t incumbent, f::Admission given) {
        both_refuse([&] { return f::encode_phrase(input, plan, incumbent, given); },
                    [&] { return o::phrase(input, plan, incumbent, given); }, source_refused);
    };
    {
        auto plan = first.plan;
        ++plan.raw_lane_price;
        bad_source(first.source, plan, 512U, full);
    }
    {
        auto plan = first.plan;
        plan.phrases[0].distance = 4U;
        bad_source(first.source, plan, 512U, full);
    }
    {
        auto plan = first.plan;
        plan.phrases[0].length = 510U;
        bad_source(first.source, plan, 512U, full);
    }
    {
        auto source = first.source;
        source.back() ^= std::byte{1U};
        bad_source(source, first.plan, 512U, full);
    }
    bad_source(first.source, first.plan, 512U, {f::kNamed - 1U, 65536U, 65536U, 65536U});
    bad_source(first.source, first.plan, 512U, {f::kNamed, 511U, 65536U, 65536U});
    bad_source(first.source, first.plan, 512U, {f::kNamed, 65536U, 508U, 65536U});
    bad_source(first.source, first.plan, 512U, {f::kNamed, 65536U, 65536U, 511U});
}
}  // namespace
int main() {
    const auto cases = kats();
    std::size_t positive = 0U, ties = 0U, edges = 0U, old = 0U, old_back = 0U, wire_refused = 0U, source_refused = 0U,
                nooffer = 0U;
    for (std::size_t i = 0U; i < 3U; ++i) {
        const auto& row = cases[i];
        const auto n = row.source.source.size(), m = row.wire.size();
        auto left = f::encode_phrase(row.source.source, row.source.plan, n, full);
        auto right = o::phrase(row.source.source, row.source.plan, n, full);
        check(left && right && left->body == row.wire && right->body == row.wire && left->work == row.work &&
              right->work == row.work);
        const auto a = f::decode(right->body, f::kNamed, n), b = o::decode(left->body, f::kNamed, n);
        check(a.bytes == row.source.source && b.bytes == row.source.source && a.work == row.work && b.work == row.work);
        ++positive;
        check(!f::encode_phrase(row.source.source, row.source.plan, m, full) &&
              !o::phrase(row.source.source, row.source.plan, m, full));
        ++ties;
        left = f::encode_phrase(row.source.source, row.source.plan, m + 1U, full);
        right = o::phrase(row.source.source, row.source.plan, m + 1U, full);
        check(left && right && left->body == row.wire && right->body == row.wire);
        ++edges;
        both_refuse([&] { return af::decode(row.wire, af::kNamedLogicalBound); },
                    [&] { return afo::decode(row.wire, af::kNamedLogicalBound); }, old);
        for (const auto magic :
             std::array<std::string_view, 5U>{"FZAC0001", "FZDT0001", "FZDP0001", "FZDQ0001", "FZCR0001"}) {
            auto altered = row.wire;
            for (std::size_t j = 0U; j < magic.size(); ++j)
                altered[j] = static_cast<std::byte>(static_cast<unsigned char>(magic[j]));
            seal(altered);
            both_refuse([&] { return f::decode(altered, f::kNamed, n); },
                        [&] { return o::decode(altered, f::kNamed, n); }, old_back);
        }
    }
    const auto& small = cases.back().source;
    check(!f::encode_phrase(small.source, small.plan, small.source.size(), full) &&
          !o::phrase(small.source, small.plan, small.source.size(), full));
    ++nooffer;
    const auto direct = fixture(512U, {}, 512U, "zero");
    check(!f::encode_phrase(direct.source, direct.plan, 512U, full) &&
          !o::phrase(direct.source, direct.plan, 512U, full));
    ++nooffer;
    negative(cases, wire_refused, source_refused);
    check(positive == 3U && ties == 3U && edges == 3U && old == 3U && old_back == 15U && wire_refused == 26U &&
          source_refused == 8U && nooffer == 2U);
    std::puts(
        "T21_SL_FRAME_R1 PASS full_kat=3 ties=3 strict_edge=3 nooffer=2 old_reader=6 old_marker=30 frame_refused=26 "
        "source_refused=8 paired_refused=34 named=1739765 cold=YES independent=YES corpus=NO device=NO");
}
