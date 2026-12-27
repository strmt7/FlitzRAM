#pragma once

// Original private causal full-output literal-rank carrier. Only the ordinary
// existing Plan is admitted. No product marker, default or device binding.
#include "../context_rank/context_rank_frame.hpp"
#include "../byte_rank_permutation/byte_rank_permutation.hpp"
#include "../tagged_context/tagged_context_reference.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::causal_literal_rank {
namespace ac = adaptive_context;
namespace af = adaptive_frame;
namespace cr = context_rank;
namespace cd = cr::detail;
namespace rp = byte_rank_permutation;
namespace th = tagged_context;
namespace sp = flitzzip::research::self_phrase;
namespace atom = flitzzip::research::direct_atom;
using ac::Bytes;
using ac::Fault;
using ac::need;
using ac::View;
using Admission = context_rank_frame::Admission;
inline constexpr std::size_t kMax = 65536U, kFixed = 108U, kPayload = 104U;
inline constexpr std::size_t kNamed = 5015554U;
inline constexpr std::array<std::byte, 8U> kMagic{std::byte{'F'}, std::byte{'Z'}, std::byte{'R'}, std::byte{'P'},
                                                  std::byte{'L'}, std::byte{'0'}, std::byte{'0'}, std::byte{'1'}};
static_assert(kNamed == cr::kNamed + rp::kBank + th::kModelBytes + 3U * kMax + 2U * cr::kRawMaximum + 4096U);

struct Work {
    cr::Work distance{};
    rp::Work permutation{};
    std::size_t literal{}, match{}, stored{}, generic_literal{};
    std::uint32_t mode{}, bits{};
    [[nodiscard]] bool same_state(const Work& rhs) const noexcept {
        return distance == rhs.distance && permutation.same_state(rhs.permutation) && literal == rhs.literal &&
               match == rhs.match && stored == rhs.stored && generic_literal == rhs.generic_literal &&
               mode == rhs.mode && bits == rhs.bits;
    }
};
struct Candidate {
    Bytes body;
    Work work{};
    std::size_t rank_resolution_probes{};
};
struct Restored {
    Bytes bytes, distance_plane;
    Work work{};
    std::size_t rank_resolution_probes{};
};

namespace detail {
using Lanes = std::array<Bytes, 5U>;
using Sizes = std::array<std::size_t, 5U>;
using Row = af::detail::Row;
struct RawRank {
    Bytes ranks;
    rp::Work work{};
};
struct Joint {
    Bytes bytes, distance, literals;
    cr::Work distance_work{};
    rp::Work rank_work{};
    std::size_t resolution{};
};
struct Spec {
    std::size_t logical{}, stored{};
    std::uint32_t bits{}, mode{};
    View payload{};
};
static_assert(sizeof(Work) + sizeof(Candidate) + sizeof(Restored) + sizeof(RawRank) + sizeof(Joint) + sizeof(Lanes) +
                  sizeof(sp::Lanes) + sizeof(std::array<Spec, 5U>) + sizeof(std::array<Row, 5U>) +
                  sizeof(rp::detail::Prepared) + sizeof(cd::Recent) <
              4096U);

inline void admission(View input, std::size_t incumbent, Admission limits) {
    need(!input.empty() && input.size() <= kMax && incumbent > 0U && incumbent <= input.size() &&
             limits.named_bytes >= kNamed && incumbent <= limits.body_cap && limits.body_cap <= kMax &&
             input.size() <= limits.output_cap && limits.output_cap <= kMax && input.size() <= limits.verify_bytes &&
             limits.verify_bytes <= kMax,
         Fault::extent);
}

inline void geometry(std::size_t n, std::size_t c, const Sizes& sizes) {
    context_rank_frame::detail::geometry(n, c, sizes);
}

// Read all schedule/length/tag/tail predicates using only the declared rank
// extent. Never allocate a dummy literal array or infer future byte ranks.
[[nodiscard]] inline std::size_t preflight(std::size_t n, std::size_t c, View control, View tags, View tail,
                                           View length, std::size_t literals) {
    need(n > 0U && n <= kMax && c <= n / 4U && control.size() >= c + 1U && control.size() <= 3U * (c + 1U) &&
             tags.size() == c && length.size() == 2U * c && literals <= n - 4U * c,
         Fault::frame);
    const auto bound = n + 2U * c + 3U + (15U * c + 7U) / 8U;
    const Sizes sizes{control.size(), tags.size(), tail.size(), length.size(), literals};
    (void)cd::sum_lanes(bound, sizes);
    std::size_t p = 0U, l = 0U, cur = 0U, bits = 0U;
    for (std::size_t i = 0U; i <= c; ++i) {
        const auto run = cd::take_run(control, cur);
        need(p <= n && l <= literals && run <= n - p && run <= literals - l, Fault::frame);
        p += run;
        l += run;
        if (i == c)
            break;
        const auto len = 4U + cd::raw_plane(length, c, i);
        const auto t = cd::octet(tags[i]);
        need(p > 0U && len <= n - p && t <= 28U, Fault::frame);
        p += len;
        if (t >= 12U)
            cd::add_bits(bits, t - 12U, c);
    }
    need(p == n && l == literals && cur == control.size(), Fault::frame);
    cd::pad(tail, bits);
    return bits;
}

[[nodiscard]] inline RawRank collect(View input, const sp::Lanes& raw, std::size_t c) {
    const auto n = input.size();
    const cr::RawLanes views{raw[0], raw[1], raw[2], raw[3]};
    cd::extent(n, c, raw[0], raw[2], raw[3], cr::Admission{kNamed, n});
    need(raw[1].size() == 2U * c, Fault::frame);
    cd::schedule(n, c, raw[0], raw[2], raw[3], &views, input);
    RawRank out{cd::exact_bytes(raw[3].size(), raw[3].size()), {}};
    rp::detail::Model model{};
    std::size_t p = 0U, l = 0U, cur = 0U;
    auto observe = [&](bool literal) {
        const auto obs = model.prepare(input.first(p), out.work);
        const auto x = std::to_integer<std::uint8_t>(input[p]);
        const auto r = rp::detail::rank(obs.list, x, out.work);
        if (literal)
            out.ranks[l++] = static_cast<std::byte>(r);
        model.update(obs, x, out.work);
        ++p;
    };
    for (std::size_t i = 0U; i <= c; ++i) {
        const auto run = cd::take_run(raw[0], cur);
        for (std::size_t j = 0U; j < run; ++j)
            observe(true);
        if (i == c)
            break;
        const auto len = 4U + cd::raw_plane(raw[2], c, i);
        for (std::size_t j = 0U; j < len; ++j)
            observe(false);
    }
    need(p == n && l == out.ranks.size() && cur == raw[0].size(), Fault::frame);
    rp::detail::finish(out.work, n);
    return out;
}

[[nodiscard]] inline Joint restore(std::size_t n, std::size_t c, View control, View tags, View tail, View length,
                                   View ranks) {
    const auto bits = preflight(n, c, control, tags, tail, length, ranks.size());
    Joint result{cd::exact_bytes(n, n),
                 cd::exact_bytes(2U * c, 2U * c),
                 cd::exact_bytes(ranks.size(), ranks.size()),
                 {},
                 {},
                 0U};
    {
        cd::Bank distances;
        cd::Recent recent{};
        rp::detail::Model model{};
        std::size_t p = 0U, l = 0U, cur = 0U, bit = 0U;
        auto produce = [&](bool literal, std::byte known) {
            need(p < n, Fault::frame);
            const auto prefix = View{result.bytes}.first(p);
            const auto obs = model.prepare(prefix, result.rank_work);
            auto value = known;
            if (literal) {
                need(l < ranks.size(), Fault::frame);
                value = static_cast<std::byte>(
                    rp::detail::unrank(obs.list, std::to_integer<std::uint8_t>(ranks[l]), result.rank_work));
                result.literals[l++] = value;
            } else {
                (void)rp::detail::rank(obs.list, std::to_integer<std::uint8_t>(value), result.rank_work);
            }
            model.update(obs, std::to_integer<std::uint8_t>(value), result.rank_work);
            distances.insert(prefix, p, result.distance_work);
            result.bytes[p++] = value;
        };
        for (std::size_t i = 0U; i <= c; ++i) {
            const auto run = cd::take_run(control, cur);
            for (std::size_t j = 0U; j < run; ++j)
                produce(true, std::byte{0U});
            if (i == c)
                break;
            const auto prefix = View{result.bytes}.first(p);
            const auto t = cd::octet(tags[i]);
            std::size_t d = 0U;
            if (t < 4U) {
                need(t < recent.used, Fault::canonical);
                d = recent.value[t];
            } else if (t < 12U) {
                d = distances.resolve(prefix, p, t - 4U);
                ++result.resolution;
            } else {
                const auto w = t - 12U;
                std::size_t u = w == 0U ? 0U : std::size_t{1U} << (w - 1U);
                for (auto k = cd::tail_width(w); k != 0U;) {
                    --k;
                    if (cd::read_bit(tail, bits, bit))
                        u |= std::size_t{1U} << k;
                }
                d = u + 1U;
            }
            const auto len = 4U + cd::raw_plane(length, c, i);
            need(d > 0U && d <= p && len <= n - p &&
                     cd::choose(distances, recent, prefix, p, d, result.distance_work) == t,
                 Fault::canonical);
            cd::put_plane(result.distance, c, i, d - 1U);
            recent.push(d);
            for (std::size_t j = 0U; j < len; ++j)
                produce(false, result.bytes[p - d]);
        }
        need(p == n && cur == control.size() && l == ranks.size() && bit == bits, Fault::frame);
    }  // Both causal banks retired before raw/entropy replay.
    result.distance_work.tail_bits = bits;
    cd::close_work(result.distance_work, n, c);
    rp::detail::finish(result.rank_work, n);
    need(result.resolution <= 8U * c, Fault::frame);
    return result;
}

// Unit selector: no raw rank row; strict against the old generic literal
// row, and rank-A precedes rank-TH on equal strictly reduced payload price.
[[nodiscard]] constexpr unsigned select_mode(std::size_t generic, std::optional<std::size_t> a,
                                             std::optional<std::size_t> t) noexcept {
    const bool aa = a && *a > 0U && *a < generic;
    const bool tt = t && *t > 0U && *t < generic;
    if (aa && (!tt || *a <= *t))
        return 2U;
    return tt ? 3U : 0U;
}
[[nodiscard]] inline std::optional<Row> rank_row(View ranks, std::size_t generic) {
    if (generic <= 1U)
        return std::nullopt;
    need(generic <= ranks.size(), Fault::frame);
    auto a = ac::encode(ranks, generic - 1U);
    auto t = th::encode(ranks, generic - 1U);
    const auto ap = a ? std::optional<std::size_t>{a->bytes.size()} : std::nullopt;
    const auto tp = t ? std::optional<std::size_t>{t->bytes.size()} : std::nullopt;
    const auto mode = select_mode(generic, ap, tp);
    if (mode == 2U)
        return Row{ranks.size(), a->bits, 2U, std::move(a->bytes)};
    if (mode == 3U)
        return Row{ranks.size(), t->bits, 3U, std::move(t->bytes)};
    return std::nullopt;
}
inline void word(Bytes& dest, std::size_t n) {
    need(n <= 0xffffffffULL, Fault::extent);
    atom::put(dest, static_cast<std::uint32_t>(n), 4U);
}
[[nodiscard]] inline std::optional<Candidate> build(View input, sp::Lanes old, std::size_t c, std::size_t incumbent,
                                                    Admission limits) {
    // All exact original raw lanes/cold bytes checked even when no new offer.
    for (const auto& row : old)
        need(row.capacity() <= row.size(), Fault::extent);
    {
        const auto prior = sp::decode_raw_lanes(input.size(), c, old, limits.output_cap);
        need(prior.capacity() <= input.size() && std::ranges::equal(prior, input), Fault::canonical);
    }
    if (c == 0U || old[3].empty() || incumbent <= kFixed)
        return std::nullopt;
    auto crwire =
        cr::encode(input, {old[0], old[1], old[2], old[3]}, c, cr::Admission{limits.named_bytes, limits.verify_bytes});
    auto ranked = collect(input, old, c);
    const Sizes sizes{old[0].size(), crwire.tags.size(), crwire.tail.size(), old[2].size(), old[3].size()};
    geometry(input.size(), c, sizes);
    (void)preflight(input.size(), c, old[0], crwire.tags, crwire.tail, old[2], old[3].size());
    const auto generic = af::detail::choose(std::move(old[3])).body.size();
    auto choice = rank_row(ranked.ranks, generic);
    if (!choice)
        return std::nullopt;
    std::array<Row, 5U> rows{af::detail::choose(std::move(old[0])), af::detail::choose(std::move(crwire.tags)),
                             af::detail::choose(std::move(crwire.tail)), af::detail::choose(std::move(old[2])),
                             std::move(*choice)};
    Work work{crwire.work, ranked.work, sizes[4], input.size() - sizes[4], 0U, generic, rows[4].mode, rows[4].bits};
    auto remaining = incumbent - kFixed - 1U;
    for (std::size_t i = 0U; i < rows.size(); ++i) {
        const auto& row = rows[i];
        need(row.logical == sizes[i] && row.body.size() <= row.logical && row.body.capacity() <= row.logical,
             Fault::extent);
        if (row.body.size() > remaining)
            return std::nullopt;
        remaining -= row.body.size();
        work.stored += row.body.size();
    }
    const auto total = kFixed + work.stored;
    need(total < incumbent && total < input.size(), Fault::frame);
    Bytes packet;
    packet.reserve(total);
    need(packet.capacity() <= total, Fault::extent);
    packet.insert(packet.end(), kMagic.begin(), kMagic.end());
    for (const auto n : std::array<std::size_t, 4U>{input.size(), c, 5U, 0U})
        word(packet, n);
    for (const auto& row : rows)
        for (const auto n : std::array<std::size_t, 4U>{row.logical, row.body.size(), row.bits, row.mode})
            word(packet, n);
    for (const auto& row : rows)
        packet.insert(packet.end(), row.body.begin(), row.body.end());
    word(packet, atom::crc(packet));
    need(packet.size() == total, Fault::frame);
    return Candidate{std::move(packet), work, 0U};
}
}  // namespace detail

[[nodiscard]] inline Restored decode(View wire, std::size_t budget, std::size_t output_cap) {
    need(budget >= kNamed && wire.size() > kFixed && wire.size() < kMax &&
             std::ranges::equal(wire.first(kMagic.size()), kMagic),
         Fault::frame);
    const auto n = static_cast<std::size_t>(atom::get(wire, 8U, 4U));
    const auto c = static_cast<std::size_t>(atom::get(wire, 12U, 4U));
    need(wire.size() < n && n <= output_cap && output_cap <= kMax && atom::get(wire, 16U, 4U) == 5U &&
             atom::get(wire, 20U, 4U) == 0U,
         Fault::frame);
    const auto end = wire.size() - 4U;
    need(atom::get(wire, end, 4U) == atom::crc(wire.first(end)), Fault::frame);
    std::array<detail::Spec, 5U> descriptors{};
    detail::Sizes sizes{};
    auto cursor = kPayload;
    for (std::size_t i = 0U; i < descriptors.size(); ++i) {
        const auto at = 24U + 16U * i;
        const auto raw = static_cast<std::size_t>(atom::get(wire, at, 4U));
        const auto stored = static_cast<std::size_t>(atom::get(wire, at + 4U, 4U));
        const auto bits = atom::get(wire, at + 8U, 4U);
        const auto mode = atom::get(wire, at + 12U, 4U);
        need(raw <= kMax && cursor <= end && stored <= end - cursor, Fault::frame);
        if (i < 4U && mode == 0U)
            need(stored == raw && bits == 0U, Fault::frame);
        else
            need((i < 4U ? mode == 1U : mode == 2U || mode == 3U) && raw > 0U && stored > 0U && stored < raw &&
                     bits >= 34U && bits <= 112U * raw + 34U && stored == (static_cast<std::size_t>(bits) + 7U) / 8U,
                 Fault::frame);
        descriptors[i] = {raw, stored, bits, mode, wire.subspan(cursor, stored)};
        sizes[i] = raw;
        cursor += stored;
    }
    need(cursor == end, Fault::frame);
    detail::geometry(n, c, sizes);
    detail::Lanes lanes{};
    for (std::size_t i = 0U; i < 4U; ++i) {
        const auto& row = descriptors[i];
        if (row.mode == 0U) {
            need(row.logical == 0U || !ac::encode(row.payload, row.logical - 1U), Fault::canonical);
            lanes[i].assign(row.payload.begin(), row.payload.end());
        } else {
            lanes[i] = ac::decode(row.payload, row.bits, row.logical).bytes;
        }
        need(lanes[i].size() == row.logical && lanes[i].capacity() <= row.logical, Fault::extent);
    }
    const auto& last = descriptors[4U];
    (void)detail::preflight(n, c, lanes[0], lanes[1], lanes[2], lanes[3], last.logical);
    lanes[4U] = last.mode == 2U ? ac::decode(last.payload, last.bits, last.logical).bytes
                                : th::decode(last.payload, last.bits, last.logical).bytes;
    need(lanes[4U].size() == last.logical && lanes[4U].capacity() <= last.logical, Fault::extent);
    auto joint = detail::restore(n, c, lanes[0], lanes[1], lanes[2], lanes[3], lanes[4U]);
    // Release ranks and distance tags before constructing the original lanes.
    sp::Lanes old{std::move(lanes[0]), joint.distance, std::move(lanes[3]), std::move(joint.literals)};
    for (auto& row : lanes)
        Bytes{}.swap(row);
    const auto canonical = detail::build(joint.bytes, std::move(old), c, n, Admission{budget, n, output_cap, n});
    need(canonical && std::ranges::equal(canonical->body, wire) && canonical->work.distance == joint.distance_work &&
             canonical->work.permutation.same_state(joint.rank_work),
         Fault::canonical);
    auto work = canonical->work;
    work.permutation = joint.rank_work;
    return {std::move(joint.bytes), std::move(joint.distance), work, joint.resolution};
}

[[nodiscard]] inline std::optional<Candidate> encode_phrase(View input, const sp::Plan& plan, std::size_t incumbent,
                                                            Admission limits) {
    detail::admission(input, incumbent, limits);
    const auto c = plan.phrases.size();
    auto packed = [&]() {
        auto old = sp::pack_raw_lanes(input, plan,
                                      sp::LaneAdmission{cr::kOldRawMaximum + sizeof(sp::Lanes), limits.verify_bytes});
        return detail::build(input, std::move(old), c, incumbent, limits);
    }();
    if (!packed)
        return std::nullopt;
    const auto cold = decode(packed->body, limits.named_bytes, limits.output_cap);
    need(cold.work.same_state(packed->work) && std::ranges::equal(cold.bytes, input) &&
             cold.distance_plane.size() == 2U * c,
         Fault::canonical);
    for (std::size_t i = 0U; i < c; ++i)
        need(1U + cd::raw_plane(cold.distance_plane, c, i) == plan.phrases[i].distance, Fault::canonical);
    packed->rank_resolution_probes = cold.rank_resolution_probes;
    return packed;
}
}  // namespace flitz::research::causal_literal_rank
