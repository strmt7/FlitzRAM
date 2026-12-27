#pragma once

// Independent original private joint causal decoder and envelope. Uses the
// existing linked predecessor and explicit 256-symbol permutation oracle,
// never primary rank, distance resolution, joint walk or envelope helpers.
#include "causal_literal_rank.hpp"
#include "../byte_rank_permutation/byte_rank_oracle.hpp"
#include "../context_rank/context_rank_oracle.hpp"
#include "../adaptive_context/adaptive_context_frame_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::causal_literal_rank_oracle {
namespace f = causal_literal_rank;
namespace cd = context_rank_oracle::detail;
namespace co = context_rank_oracle;
namespace rp = byte_rank_permutation;
namespace ro = byte_rank_oracle;
namespace rd = ro::detail;
namespace ao = adaptive_oracle;
namespace af = adaptive_frame_oracle;
namespace to = tagged_oracle;
namespace sp = flitzzip::research::self_phrase;
using co::ensure;
using f::Bytes;
using f::View;
inline constexpr std::array<unsigned, 8U> marker{70U, 90U, 82U, 80U, 76U, 48U, 48U, 49U};
inline constexpr std::size_t maximum = 65536U, named = 5015554U;
namespace detail {
using Column = af::detail::Row;
using Lanes = std::array<Bytes, 5U>;
struct Transformed {
    Bytes ranks;
    rp::Work work{};
};
struct Joint {
    Bytes data, distance, literal;
    context_rank::Work distances{};
    rp::Work rank{};
    std::size_t resolution{};
};
struct Descriptor {
    std::size_t logical{}, size{}, offset{};
    std::uint32_t bits{}, mode{};
};
static_assert(sizeof(Transformed) + sizeof(Joint) + sizeof(std::array<Descriptor, 5U>) +
                  sizeof(std::array<Column, 5U>) + sizeof(rd::Permutation) + sizeof(cd::History) + sizeof(Lanes) +
                  sizeof(sp::Lanes) <
              4096U);

inline void geometry(std::size_t n, std::size_t phrases, const std::array<std::size_t, 5U>& raw) {
    ensure(n > 0U && n <= maximum && phrases > 0U && phrases <= n / 4U && raw[0] >= phrases + 1U &&
           raw[0] <= 3U * (phrases + 1U) && raw[1] == phrases && raw[2] <= (15U * phrases + 7U) / 8U &&
           raw[3] == 2U * phrases && raw[4] > 0U && raw[4] <= n - 4U * phrases);
    const auto cap = n + 2U * phrases + 3U + (15U * phrases + 7U) / 8U;
    std::size_t total = 0U;
    for (auto v : raw) {
        ensure(v <= maximum && v <= cap - total);
        total += v;
    }
}
inline void admission(View in, std::size_t incumbent, f::Admission limits) {
    ensure(in.size() > 0U && in.size() <= maximum && incumbent > 0U && incumbent <= in.size() &&
           limits.named_bytes >= named && incumbent <= limits.body_cap && limits.body_cap <= maximum &&
           limits.output_cap >= in.size() && limits.output_cap <= maximum && limits.verify_bytes >= in.size() &&
           limits.verify_bytes <= maximum);
}
[[nodiscard]] inline std::size_t preflight(std::size_t n, std::size_t c, View control, View tags, View tail,
                                           View length, std::size_t literals) {
    ensure(
        n > 0U && n <= maximum && c <= n / 4U && control.size() >= c + 1U && control.size() <= 3U * (c + 1U) &&
        tags.size() == c && tail.size() <= (15U * c + 7U) / 8U && length.size() == 2U * c && literals <= n - 4U * c &&
        control.size() + tags.size() + tail.size() + length.size() + literals <= n + 2U * c + 3U + (15U * c + 7U) / 8U);
    cd::Controls runs{control};
    std::size_t left = n, lit = literals, tail_bits = 0U;
    for (std::size_t i = 0U; i <= c; ++i) {
        const auto count = runs.run();
        ensure(count <= left && count <= lit);
        left -= count;
        lit -= count;
        if (i == c)
            break;
        const auto copied = 4U + cd::word(length, i, c);
        ensure(left < n && copied <= left);
        left -= copied;
        tail_bits += cd::extra(cd::byte(tags, i));
        ensure(tail_bits <= 15U * c);
    }
    ensure(left == 0U && lit == 0U && runs.cursor == control.size());
    cd::tail_pad(tail, tail_bits);
    return tail_bits;
}
[[nodiscard]] inline std::size_t symbol_rank(const rd::Permutation& permutation, std::uint8_t x, rp::Work& work) {
    std::size_t r = 0U;
    while (r < permutation.alphabet.size() && permutation.alphabet[r] != x) {
        ++r;
        ++work.rank_checks;
    }
    ensure(r < permutation.alphabet.size());
    if (r < permutation.known)
        ++work.known;
    else
        ++work.unknown;
    return r;
}
[[nodiscard]] inline Transformed collect(View in, const sp::Lanes& raw, std::size_t c) {
    cd::preflight(in.size(), c, raw[0], raw[2], raw[3], raw[1], in, true, context_rank::Admission{named, in.size()});
    Transformed out{{}, {}};
    out.ranks.reserve(raw[3].size());
    ensure(out.ranks.capacity() <= raw[3].size());
    rd::Bank bank{};
    cd::Controls controls{raw[0]};
    std::size_t pos = 0U;
    auto span = [&](std::size_t count, bool lit) {
        const auto end = pos + count;
        while (pos < end) {
            const auto p = bank.observe(in.first(pos), out.work);
            const auto x = std::to_integer<std::uint8_t>(in[pos]);
            const auto r = symbol_rank(p, x, out.work);
            if (lit)
                out.ranks.push_back(static_cast<std::byte>(r));
            bank.update(p, x, out.work);
            ++pos;
        }
    };
    for (std::size_t i = 0U; i <= c; ++i) {
        span(controls.run(), true);
        if (i != c)
            span(4U + cd::word(raw[2], i, c), false);
    }
    ensure(pos == in.size() && out.ranks.size() == raw[3].size() && controls.cursor == raw[0].size());
    rd::work_check(out.work, in.size());
    return out;
}
[[nodiscard]] inline Joint restore(std::size_t n, std::size_t c, View control, View tags, View tail, View lengths,
                                   View ranks) {
    const auto limit = preflight(n, c, control, tags, tail, lengths, ranks.size());
    Joint result{{}, cd::fixed(2U * c, 2U * c), {}, {}, {}, 0U};
    result.data.reserve(n);
    result.literal.reserve(ranks.size());
    ensure(result.data.capacity() <= n && result.literal.capacity() <= ranks.size());
    {
        cd::Links links;
        cd::History history{};
        rd::Bank perm{};
        cd::Controls controls{control};
        std::size_t l = 0U, bit = 0U;
        auto produce = [&](std::optional<std::byte> copied) {
            const auto pos = result.data.size();
            ensure(pos < n);
            const auto alphabet = perm.observe(result.data, result.rank);
            std::uint8_t value{};
            if (copied) {
                value = std::to_integer<std::uint8_t>(*copied);
                (void)symbol_rank(alphabet, value, result.rank);
            } else {
                ensure(l < ranks.size());
                const auto r = cd::byte(ranks, l++);
                value = alphabet.alphabet[r];
                if (r < alphabet.known)
                    ++result.rank.known;
                else
                    ++result.rank.unknown;
                result.literal.push_back(static_cast<std::byte>(value));
            }
            links.add(result.data, pos, result.distances);
            perm.update(alphabet, value, result.rank);
            result.data.push_back(static_cast<std::byte>(value));
        };
        for (std::size_t i = 0U; i <= c; ++i) {
            auto run = controls.run();
            while (run != 0U) {
                --run;
                produce(std::nullopt);
            }
            if (i == c)
                break;
            const auto pos = result.data.size();
            const auto tag = cd::byte(tags, i);
            std::size_t distance = 0U;
            if (tag < 4U) {
                ensure(tag < history.size);
                distance = history.newest[tag];
            } else if (tag < 12U) {
                auto from = links.head(result.data, pos);
                for (std::size_t step = 0U; step <= tag - 4U; ++step) {
                    ensure(from != cd::empty_position && from < pos);
                    ++result.resolution;
                    if (step == tag - 4U) {
                        distance = pos - from;
                        break;
                    }
                    from = links.previous(from);
                }
            } else {
                std::size_t v = tag == 12U ? 0U : 1U;
                for (std::size_t j = 0U; j < cd::extra(tag); ++j) {
                    ensure(bit < limit);
                    v = 2U * v + cd::bit_at(tail, bit++);
                }
                distance = v + 1U;
            }
            const auto len = 4U + cd::word(lengths, i, c);
            ensure(distance > 0U && distance <= pos && len <= n - pos &&
                   cd::tag_for(links, history, result.data, pos, distance, result.distances) == tag);
            result.distance[i] = static_cast<std::byte>((distance - 1U) % 256U);
            result.distance[i + c] = static_cast<std::byte>((distance - 1U) / 256U);
            history.add(distance);
            for (std::size_t j = 0U; j < len; ++j)
                produce(result.data[result.data.size() - distance]);
        }
        ensure(result.data.size() == n && l == ranks.size() && result.literal.size() == l && bit == limit &&
               controls.cursor == control.size());
    }
    result.distances.tail_bits = limit;
    ensure(result.resolution <= 8U * c);
    cd::finish(result.distances, c, n);
    rd::work_check(result.rank, n);
    return result;
}
[[nodiscard]] inline std::optional<Column> rank_row(View ranks, std::size_t generic) {
    ensure(generic <= ranks.size());
    if (generic <= 1U)
        return std::nullopt;
    auto first = ao::encode(ranks, generic - 1U);
    auto second = to::encode(ranks, generic - 1U);
    if (first && (!second || first->bytes.size() <= second->bytes.size())) {
        ensure(first->bytes.size() > 0U && first->bytes.size() < generic);
        return Column{ranks.size(), first->bits, 2U, std::move(first->bytes)};
    }
    if (second) {
        ensure(second->bytes.size() > 0U && second->bytes.size() < generic);
        return Column{ranks.size(), second->bits, 3U, std::move(second->bytes)};
    }
    return std::nullopt;
}
[[nodiscard]] inline std::optional<f::Candidate> build(View in, sp::Lanes old, std::size_t c, std::size_t ceiling,
                                                       f::Admission limits) {
    for (const auto& row : old)
        ensure(row.capacity() <= row.size());
    {
        const auto old_plain = sp::decode_raw_lanes(in.size(), c, old, limits.output_cap);
        ensure(old_plain.capacity() <= in.size() && std::ranges::equal(old_plain, in));
    }
    if (c == 0U || old[3].empty() || ceiling <= 108U)
        return std::nullopt;
    auto distance =
        co::encode(in, {old[0], old[1], old[2], old[3]}, c, context_rank::Admission{named, limits.verify_bytes});
    auto ranked = collect(in, old, c);
    const std::array<std::size_t, 5U> sizes{old[0].size(), distance.tags.size(), distance.tail.size(), old[2].size(),
                                            old[3].size()};
    geometry(in.size(), c, sizes);
    (void)preflight(in.size(), c, old[0], distance.tags, distance.tail, old[2], old[3].size());
    const auto generic = af::detail::choose(std::move(old[3])).bytes.size();
    auto last = rank_row(ranked.ranks, generic);
    if (!last)
        return std::nullopt;
    std::array<Column, 5U> rows{af::detail::choose(std::move(old[0])), af::detail::choose(std::move(distance.tags)),
                                af::detail::choose(std::move(distance.tail)), af::detail::choose(std::move(old[2])),
                                std::move(*last)};
    f::Work work{distance.work, ranked.work,      sizes[4],        in.size() - sizes[4], 0U,
                 generic,       rows.back().mode, rows.back().bits};
    auto total = std::size_t{108U};
    for (std::size_t i = 0U; i < rows.size(); ++i) {
        const auto& row = rows[i];
        ensure(row.logical == sizes[i] && row.bytes.size() <= row.logical && row.bytes.capacity() <= row.logical);
        if (row.bytes.size() >= ceiling - total)
            return std::nullopt;
        total += row.bytes.size();
        work.stored += row.bytes.size();
    }
    ensure(total < ceiling && total < in.size());
    Bytes wire;
    wire.reserve(total);
    ensure(wire.capacity() <= total);
    for (auto v : marker)
        wire.push_back(static_cast<std::byte>(v));
    for (auto v : std::array<std::size_t, 4U>{in.size(), c, 5U, 0U})
        rd::write(wire, v);
    for (const auto& row : rows) {
        rd::write(wire, row.logical);
        rd::write(wire, row.bytes.size());
        rd::write(wire, row.bits);
        rd::write(wire, row.mode);
    }
    for (const auto& row : rows)
        wire.insert(wire.end(), row.bytes.begin(), row.bytes.end());
    rd::write(wire, rd::crc(wire));
    ensure(wire.size() == total);
    return f::Candidate{std::move(wire), work, 0U};
}
}  // namespace detail

[[nodiscard]] inline f::Restored decode(View wire, std::size_t budget, std::size_t cap) {
    ensure(budget >= named && wire.size() > 108U && wire.size() < maximum && cap <= maximum);
    for (std::size_t j = 0U; j < marker.size(); ++j)
        ensure(cd::byte(wire, j) == marker[j]);
    const auto n = static_cast<std::size_t>(rd::read(wire, 8U));
    const auto c = static_cast<std::size_t>(rd::read(wire, 12U));
    const auto end = wire.size() - 4U;
    ensure(n > wire.size() && n <= cap && rd::read(wire, 16U) == 5U && rd::read(wire, 20U) == 0U &&
           rd::read(wire, end) == rd::crc(wire.first(end)));
    std::array<detail::Descriptor, 5U> plan{};
    std::array<std::size_t, 5U> sizes{};
    std::size_t cursor = 104U;
    for (std::size_t j = 0U; j < plan.size(); ++j) {
        const auto at = 24U + 16U * j;
        auto& row = plan[j];
        row.logical = rd::read(wire, at);
        row.size = rd::read(wire, at + 4U);
        row.bits = rd::read(wire, at + 8U);
        row.mode = rd::read(wire, at + 12U);
        row.offset = cursor;
        ensure(row.logical <= maximum && cursor <= end && row.size <= end - cursor);
        if (j < 4U && row.mode == 0U) {
            ensure(row.size == row.logical && row.bits == 0U);
        } else {
            ensure((j < 4U ? row.mode == 1U : row.mode == 2U || row.mode == 3U) && row.logical > 0U && row.size > 0U &&
                   row.size < row.logical && row.bits >= 34U && row.bits <= 112U * row.logical + 34U &&
                   row.size == (static_cast<std::size_t>(row.bits) + 7U) / 8U);
        }
        sizes[j] = row.logical;
        cursor += row.size;
    }
    ensure(cursor == end);
    detail::geometry(n, c, sizes);
    detail::Lanes rows{};
    for (std::size_t j = 0U; j < 4U; ++j) {
        const auto& row = plan[j];
        const auto data = wire.subspan(row.offset, row.size);
        if (row.mode == 0U) {
            ensure(row.logical == 0U || !ao::encode(data, row.logical - 1U));
            rows[j] = Bytes(data.begin(), data.end());
        } else {
            rows[j] = ao::decode(data, row.bits, row.logical).bytes;
        }
        ensure(rows[j].size() == row.logical && rows[j].capacity() <= row.logical);
    }
    const auto& final = plan.back();
    (void)detail::preflight(n, c, rows[0], rows[1], rows[2], rows[3], final.logical);
    const auto ranks = wire.subspan(final.offset, final.size);
    rows.back() = final.mode == 2U ? ao::decode(ranks, final.bits, final.logical).bytes
                                   : to::decode(ranks, final.bits, final.logical).bytes;
    ensure(rows.back().size() == final.logical && rows.back().capacity() <= final.logical);
    auto joint = detail::restore(n, c, rows[0], rows[1], rows[2], rows[3], rows.back());
    sp::Lanes old{std::move(rows[0]), joint.distance, std::move(rows[3]), std::move(joint.literal)};
    for (auto& row : rows)
        Bytes{}.swap(row);
    const auto replay = detail::build(joint.data, std::move(old), c, n, f::Admission{budget, n, cap, n});
    ensure(replay && std::ranges::equal(replay->body, wire) && replay->work.distance == joint.distances &&
           replay->work.permutation.same_state(joint.rank));
    auto work = replay->work;
    work.permutation = joint.rank;
    return {std::move(joint.data), std::move(joint.distance), work, joint.resolution};
}
[[nodiscard]] inline std::optional<f::Candidate> encode_phrase(View in, const sp::Plan& plan, std::size_t incumbent,
                                                               f::Admission limits) {
    detail::admission(in, incumbent, limits);
    const auto c = plan.phrases.size();
    auto candidate = [&]() {
        auto old = sp::pack_raw_lanes(in, plan, sp::LaneAdmission{114691U + sizeof(sp::Lanes), limits.verify_bytes});
        return detail::build(in, std::move(old), c, incumbent, limits);
    }();
    if (candidate) {
        const auto cold = decode(candidate->body, limits.named_bytes, limits.output_cap);
        ensure(cold.work.same_state(candidate->work) && std::ranges::equal(cold.bytes, in) &&
               cold.distance_plane.size() == 2U * c);
        for (std::size_t j = 0U; j < c; ++j)
            ensure(cd::word(cold.distance_plane, j, c) + 1U == plan.phrases[j].distance);
        candidate->rank_resolution_probes = cold.rank_resolution_probes;
    }
    return candidate;
}
}  // namespace flitz::research::causal_literal_rank_oracle
