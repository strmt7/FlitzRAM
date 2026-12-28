// Original directed CR-JS complete carrier controls. Synthetic only.
#include "cr_joint_schedule_frame_oracle.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <source_location>
#include <string_view>
#include <utility>
#include <vector>

namespace {
namespace f = flitz::research::cr_joint_schedule_frame;
namespace x = flitz::research::cr_joint_schedule_frame_oracle;
namespace old = flitz::research::context_rank_frame;
namespace oldx = flitz::research::context_rank_frame_oracle;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
namespace rank = flitz::research::context_rank;
namespace linked = flitz::research::context_rank_oracle;
using f::Bytes;
using f::View;
inline constexpr f::Admission full{f::named, 65536U, 65536U, 65536U};
// Finite failure-only diagnostic. No raw file path, input or exception text.
unsigned fixture_phase = 0U, refusal_ordinal = 0U;
void check(bool good, const std::source_location at = std::source_location::current()) {
    if (!good) {
        (void)std::fprintf(stderr, "CR_JS_FRAME_FIXTURE_HOLD phase=%u check_line=%u refusal_ordinal=%u\n",
                           fixture_phase, static_cast<unsigned>(at.line()), refusal_ordinal);
        (void)std::fflush(stderr);
        throw std::runtime_error("CR-JS frame fixture mismatch");
    }
}
template <class Fn> void refuse(Fn call) {
    ++refusal_ordinal;
    bool no = false;
    try {
        call();
    } catch (const std::runtime_error&) {
        no = true;
    }
    check(no);
}
Bytes hex(std::string_view text) {
    check(text.size() % 2U == 0U);
    Bytes out;
    out.reserve(text.size() / 2U);
    auto nibble = [](char c) -> unsigned {
        if (c >= '0' && c <= '9')
            return static_cast<unsigned>(c - '0');
        check(c >= 'a' && c <= 'f');
        return 10U + static_cast<unsigned>(c - 'a');
    };
    for (std::size_t i = 0U; i < text.size(); i += 2U)
        out.push_back(static_cast<std::byte>(16U * nibble(text[i]) + nibble(text[i + 1U])));
    return out;
}
unsigned varint(std::size_t n) {
    return n < 128U ? 1U : n < 16384U ? 2U : 3U;
}
sp::Plan plan(std::size_t n, std::vector<sp::Phrase> phrases) {
    std::size_t pos = 0U, cost = 0U;
    for (const auto& p : phrases) {
        check(pos <= p.start && p.start <= n && p.length <= n - p.start);
        const auto run = p.start - pos;
        cost += run + varint(run) + 4U;
        pos = p.start + p.length;
    }
    cost += n - pos + varint(n - pos);
    return {std::move(phrases), cost, 0U, 0U};
}
Bytes pattern(std::size_t n, unsigned period) {
    Bytes out(n);
    for (std::size_t i = 0U; i < n; ++i)
        out[i] = static_cast<std::byte>(65U + i % period);
    return out;
}
// The existing primary bank resolves a rank by one direct indexed query.
// The existing independent oracle traverses rank+1 predecessor nodes.
// Both measure actual distinct work; neither counter is normalized away.
struct RankTrace {
    std::size_t direct_queries{}, linked_steps{};
};
RankTrace rank_trace(View source, const sp::Plan& p, const sp::Lanes& raw) {
    const auto count = p.phrases.size();
    const auto a = rank::encode(source, {raw[0], raw[1], raw[2], raw[3]}, count, {rank::kNamed, source.size()});
    const auto b = linked::encode(source, {raw[0], raw[1], raw[2], raw[3]}, count, {rank::kNamed, source.size()});
    check(a.tags == b.tags && a.tail == b.tail && a.work == b.work && a.tags.size() == count);
    RankTrace trace{};
    for (const auto raw_tag : a.tags) {
        const auto tag = std::to_integer<unsigned>(raw_tag);
        check(tag <= 28U);
        if (tag >= 4U && tag < 12U) {
            ++trace.direct_queries;
            trace.linked_steps += tag - 3U;
        }
    }
    check(trace.direct_queries == a.work.ranked && trace.linked_steps >= trace.direct_queries &&
          trace.linked_steps <= 8U * trace.direct_queries);
    return trace;
}
struct Selected {
    Bytes packet;
    std::size_t old_body{};
    std::size_t raw_rows{}, arithmetic_rows{}, tail_bits{};
    RankTrace rank{};
};
Selected test_offer(View src, const sp::Plan& p) {
    const auto a = f::encode_phrase(src, p, src.size(), full);
    const auto b = x::phrase(src, p, src.size(), full);
    check(a.has_value() && b.has_value() && a->body == b->body && a->work == b->work);
    const auto cold = f::decode(b->body, f::named, src.size());
    const auto oracle = x::decode(a->body, f::named, src.size());
    const auto prior = sp::pack_raw_lanes(src, p, {sp::kLaneRawMaximum + sizeof(sp::Lanes), src.size()});
    const auto trace = rank_trace(src, p, prior);
    check(a->work.distance.ranked == trace.direct_queries && a->rank_resolution_probes == trace.direct_queries &&
          b->rank_resolution_probes == trace.linked_steps);
    check(cold.bytes == oracle.bytes && std::ranges::equal(cold.bytes, src) && cold.distance_plane == prior[1] &&
          cold.distance_plane == oracle.distance_plane && cold.work == oracle.work && cold.work == a->work &&
          cold.rank_resolution_probes == trace.direct_queries && oracle.rank_resolution_probes == trace.linked_steps &&
          a->body.size() == f::fixed + a->work.schedule_stored + a->work.byte_stored &&
          a->work.schedule.integers == p.phrases.size() * 2U + 1U && a->work.arithmetic + a->work.raw == 3U);
    auto previous = old::encode_phrase(src, p, src.size(), {old::kNamed, 65536U, 65536U, 65536U});
    auto independent = oldx::phrase(src, p, src.size(), {old::kNamed, 65536U, 65536U, 65536U});
    check(previous.has_value() == independent.has_value());
    const auto old_size = previous ? previous->body.size() : src.size();
    if (previous)
        check(previous->body == independent->body && previous->work == independent->work &&
              previous->rank_resolution_probes == trace.direct_queries &&
              independent->rank_resolution_probes == trace.linked_steps);
    const auto selected = a->body.size() + f::outer < old_size + f::outer ? a->body.size() : old_size;
    check(selected <= old_size && selected <= src.size());
    const auto ceiling = a->body.size();
    check(!f::encode_phrase(src, p, ceiling, full) && !x::phrase(src, p, ceiling, full));
    check(!f::encode_phrase(src, p, ceiling - 1U, full) && !x::phrase(src, p, ceiling - 1U, full));
    const auto plus = f::encode_phrase(src, p, ceiling + 1U, full);
    const auto plus_x = x::phrase(src, p, ceiling + 1U, full);
    check(plus && plus_x && plus->body == a->body && plus_x->body == a->body &&
          plus->rank_resolution_probes == trace.direct_queries && plus_x->rank_resolution_probes == trace.linked_steps);
    return {a->body, old_size, a->work.raw, a->work.arithmetic, a->work.distance.tail_bits, trace};
}
void repair(Bytes& packet) {
    check(packet.size() >= 4U);
    oldx::detail::save(packet, packet.size() - 4U, oldx::detail::crc32(View(packet).first(packet.size() - 4U)));
}
void reject(View packet, std::size_t budget = f::named, std::size_t output = 65536U) {
    refuse([&] { (void)f::decode(packet, budget, output); });
    refuse([&] { (void)x::decode(packet, budget, output); });
}
}  // namespace
int main() {
    fixture_phase = 1U;
    const auto source = pattern(65536U, 1U);
    const auto p = plan(source.size(), {{1U, 1U, 65535U}});
    const auto exact = test_offer(source, p);
    const auto expected =
        hex("465a43524a533031000001000100000004000000000000000300000009000000450000000200000001000000010000000000000000"
            "00000000000000000000000000000000000000010000000100000000000000000000009fffdfff08000000000c41aa419ca5");
    check(exact.packet == expected && expected.size() == 103U && exact.raw_rows == 3U && exact.arithmetic_rows == 0U &&
          exact.tail_bits == 0U && exact.rank.direct_queries == 0U && exact.rank.linked_steps == 0U);
    fixture_phase = 2U;
    std::vector<sp::Phrase> rows;
    rows.reserve(16383U);
    for (std::uint32_t i = 0U; i < 16383U; ++i)
        rows.push_back({1U + 4U * i, 1U, 4U});
    const auto many = test_offer(source, plan(source.size(), std::move(rows)));
    check(many.arithmetic_rows >= 1U && many.rank.direct_queries == 0U && many.rank.linked_steps == 0U);
    fixture_phase = 3U;
    const auto mixed_source = pattern(4096U, 1U);
    const auto mixed = test_offer(
        mixed_source,
        plan(mixed_source.size(),
             {{64U, 1U, 128U}, {200U, 35U, 127U}, {500U, 297U, 1000U}, {1600U, 297U, 1000U}, {3000U, 1519U, 1000U}}));
    check(mixed.tail_bits > 0U);
    fixture_phase = 4U;
    const auto periodic = pattern(8192U, 17U);
    const auto complex = test_offer(
        periodic,
        plan(periodic.size(),
             {{64U, 17U, 256U}, {320U, 34U, 400U}, {768U, 51U, 512U}, {1408U, 17U, 2048U}, {4096U, 1700U, 3072U}}));
    check(complex.tail_bits == 10U && complex.rank.direct_queries == 3U && complex.rank.linked_steps == 6U);
    fixture_phase = 5U;
    const auto small = pattern(9U, 1U);
    const auto small_plan = plan(small.size(), {{1U, 1U, 8U}});
    check(!f::encode_phrase(small, small_plan, small.size(), full) &&
          !x::phrase(small, small_plan, small.size(), full));
    fixture_phase = 6U;
    const auto no_match = pattern(257U, 17U);
    const auto empty = plan(no_match.size(), {});
    check(!f::encode_phrase(no_match, empty, no_match.size(), full) &&
          !x::phrase(no_match, empty, no_match.size(), full));

    fixture_phase = 7U;
    std::size_t bad = 0U;
    for (const auto n : std::array<std::size_t, 4U>{0U, 7U, 91U, 102U}) {
        reject(View(expected).first(n));
        ++bad;
    }
    reject(expected, f::named - 1U);
    ++bad;
    reject(expected, f::named, 65535U);
    ++bad;
    {
        auto q = expected;
        q[0] = std::byte{0};
        repair(q);
        reject(q);
        ++bad;
    }
    {
        auto q = expected;
        q[88] ^= std::byte{1};
        reject(q);
        ++bad;
    }
    {
        auto q = expected;
        q.insert(q.end() - 4, std::byte{0});
        repair(q);
        reject(q);
        ++bad;
    }
    constexpr std::array<std::pair<std::size_t, std::uint32_t>, 24U> changes{
        {{8U, 0U},  {8U, 65537U},  {8U, 103U}, {12U, 0U},          {12U, 16385U}, {16U, 3U}, {20U, 1U}, {24U, 2U},
         {28U, 0U}, {28U, 65536U}, {32U, 33U}, {32U, 0xffffffffU}, {36U, 0U},     {36U, 3U}, {40U, 0U}, {44U, 0U},
         {48U, 1U}, {52U, 2U},     {56U, 1U},  {60U, 1U},          {68U, 3U},     {72U, 0U}, {76U, 0U}, {84U, 1U}}};
    for (const auto& [at, value] : changes) {
        auto q = expected;
        oldx::detail::save(q, at, value);
        repair(q);
        reject(q);
        ++bad;
    }
    {
        auto q = expected;
        q[96] |= std::byte{1};
        repair(q);
        reject(q);
        ++bad;
    }
    for (const auto t : std::array<unsigned, 3U>{29U, 0U, 4U}) {
        auto q = expected;
        q[97] = static_cast<std::byte>(t);
        repair(q);
        reject(q);
        ++bad;
    }
    // CRC is consistency, not authentication: a valid altered literal must
    // reconstruct different valid bytes under the exact same schedule.
    fixture_phase = 8U;
    auto altered = expected;
    altered[98] = std::byte{66};
    repair(altered);
    const auto alt = f::decode(altered, f::named, 65536U), altx = x::decode(altered, f::named, 65536U);
    check(alt.bytes == altx.bytes && alt.bytes == Bytes(65536U, std::byte{66}) && alt.bytes != source &&
          alt.distance_plane == altx.distance_plane);

    fixture_phase = 9U;
    std::size_t encode_bad = 0U;
    for (const auto incumbent : std::array<std::size_t, 2U>{0U, 65537U}) {
        refuse([&] { (void)f::encode_phrase(source, p, incumbent, full); });
        refuse([&] { (void)x::phrase(source, p, incumbent, full); });
        ++encode_bad;
    }
    for (const auto limits : std::array<f::Admission, 4U>{{{f::named - 1U, 65536U, 65536U, 65536U},
                                                           {f::named, 65535U, 65536U, 65536U},
                                                           {f::named, 65536U, 65535U, 65536U},
                                                           {f::named, 65536U, 65536U, 65535U}}}) {
        refuse([&] { (void)f::encode_phrase(source, p, source.size(), limits); });
        refuse([&] { (void)x::phrase(source, p, source.size(), limits); });
        ++encode_bad;
    }
    auto dirty = p;
    dirty.raw_lane_price += 1U;
    refuse([&] { (void)f::encode_phrase(source, dirty, source.size(), full); });
    refuse([&] { (void)x::phrase(source, dirty, source.size(), full); });
    ++encode_bad;
    fixture_phase = 10U;
    std::atomic_bool canceled{true};
    refuse([&] { (void)f::encode_phrase(source, p, source.size(), full, &canceled); });
    refuse([&] { (void)x::phrase(source, p, source.size(), full, &canceled); });
    ++encode_bad;
    refuse([&] { (void)f::decode(expected, f::named, 65536U, &canceled); });
    refuse([&] { (void)x::decode(expected, f::named, 65536U, &canceled); });
    fixture_phase = 11U;
    check(bad == 37U && encode_bad == 8U);
    std::printf("CR_JS_FRAME_OK offers=4 nooffer=2 exact_body=103 exact_complete=167 paired_refused=%zu "
                "encode_refused=%zu canceled_decode=1 ties=4 minus=4 plus=4 altered=1 max_count=16383 rank_direct=3 "
                "rank_linked=6 named=%zu cold=YES independent=YES development=NO natural=NO device=NO\n",
                bad, encode_bad, f::named);
}
