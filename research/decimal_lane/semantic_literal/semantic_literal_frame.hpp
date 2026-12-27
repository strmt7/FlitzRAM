#pragma once

// Original separate private semantic-literal complete candidate. The existing
// generic frame, ordinary distances and immutable Plan remain unchanged.
#include "../adaptive_context/adaptive_context_frame.hpp"
#include "semantic_literal_reference.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace flitz::research::semantic_literal_frame {
namespace a = adaptive_context;
namespace af = adaptive_frame;
namespace sl = semantic_literal;
namespace sp = flitzzip::research::self_phrase;
namespace atom = flitzzip::research::direct_atom;
using a::Bytes;
using a::Fault;
using a::need;
using a::View;
inline constexpr std::array<std::byte, 8U> kMagic{std::byte{'F'}, std::byte{'Z'}, std::byte{'S'}, std::byte{'L'},
                                                  std::byte{'0'}, std::byte{'0'}, std::byte{'0'}, std::byte{'1'}};
inline constexpr std::size_t kFixed = 24U + 4U * 16U + 4U;
inline constexpr std::size_t kNamed = af::kNamedLogicalBound + sl::kNamedBytes;
static_assert(kFixed == 92U && kNamed == 1739765U && sp::kLaneRawMaximum == 114691U);
struct Admission {
    std::size_t named_bytes{}, body_cap{};
    std::uint64_t verify_bytes{};
    std::size_t output_cap{};
};
struct Work {
    std::size_t raw{}, generic{}, semantic{}, logical{}, stored{};
    bool operator==(const Work&) const = default;
};
struct Candidate {
    Bytes body;
    Work work;
};
struct Restored {
    Bytes bytes;
    Work work;
};

namespace detail {
struct Row {
    std::size_t logical{};
    std::uint32_t bits{}, mode{};
    Bytes body;
};
struct Spec {
    std::size_t logical{}, stored{};
    std::uint32_t bits{}, mode{};
    View body;
};
inline void geometry(std::size_t n, std::size_t c, const std::array<std::size_t, 4U>& sizes) {
    need(n > 0U && n <= a::kMaxLogical && c > 0U && c <= n / 4U && sizes[0] >= c + 1U && sizes[0] <= 3U * (c + 1U) &&
             sizes[1] == 2U * c && sizes[2] == 2U * c && sizes[3] > 0U && sizes[3] <= n - 4U * c,
         Fault::frame);
    const auto bound = n + 3U * c + 3U;
    need(bound <= sp::kLaneRawMaximum, Fault::frame);
    std::size_t used = 0U;
    for (auto count : sizes) {
        need(count <= a::kMaxLogical && used <= bound && count <= bound - used, Fault::frame);
        used += count;
    }
}
inline void admission(View input, std::size_t incumbent, Admission limits) {
    need(!input.empty() && input.size() <= a::kMaxLogical && incumbent > 0U && incumbent <= input.size() &&
             limits.named_bytes >= kNamed && limits.body_cap >= incumbent && limits.body_cap <= a::kMaxLogical &&
             limits.verify_bytes <= a::kMaxLogical && limits.output_cap >= input.size(),
         Fault::extent);
}
inline void put(Bytes& packet, std::size_t value) {
    need(value <= 0xffffffffULL, Fault::extent);
    atom::put(packet, static_cast<std::uint32_t>(value), 4U);
}
inline void record(Work& work, std::size_t logical, std::size_t stored, std::uint32_t mode) {
    need(logical <= a::kMaxLogical && stored <= logical && mode <= 2U, Fault::frame);
    work.logical += logical;
    work.stored += stored;
    if (mode == 0U)
        ++work.raw;
    else if (mode == 1U)
        ++work.generic;
    else
        ++work.semantic;
}
[[nodiscard]] inline bool valid_row(const Spec& row, std::size_t ordinal) {
    if (row.mode == 0U)
        return row.bits == 0U && row.stored == row.logical;
    return row.mode == (ordinal == 3U ? 2U : 1U) && row.logical > 0U && row.stored > 0U && row.stored < row.logical &&
           row.bits >= 34U && row.bits <= 112U * row.logical + 34U && row.stored == (row.bits + 7U) / 8U;
}
}  // namespace detail

[[nodiscard]] inline Restored decode(View wire, std::size_t named, std::size_t output_cap) {
    using namespace detail;
    need(named >= kNamed && wire.size() >= kFixed && wire.size() < a::kMaxLogical &&
             std::ranges::equal(wire.first(kMagic.size()), kMagic),
         Fault::frame);
    const auto n = static_cast<std::size_t>(atom::get(wire, 8U, 4U));
    const auto c = static_cast<std::size_t>(atom::get(wire, 12U, 4U));
    need(n > 0U && n <= a::kMaxLogical && output_cap >= n && wire.size() < n && atom::get(wire, 16U, 4U) == 4U &&
             atom::get(wire, 20U, 4U) == 0U,
         Fault::frame);
    const auto end = wire.size() - 4U;
    need(atom::get(wire, end, 4U) == atom::crc(wire.first(end)), Fault::frame);
    std::array<Spec, 4U> specs{};
    std::array<std::size_t, 4U> sizes{};
    std::size_t cursor = 24U + 4U * 16U;
    for (std::size_t i = 0U; i < 4U; ++i) {
        const auto at = 24U + i * 16U;
        const auto logical = static_cast<std::size_t>(atom::get(wire, at, 4U));
        const auto stored = static_cast<std::size_t>(atom::get(wire, at + 4U, 4U));
        const auto bits = atom::get(wire, at + 8U, 4U), mode = atom::get(wire, at + 12U, 4U);
        need(logical <= a::kMaxLogical && cursor <= end && stored <= end - cursor, Fault::frame);
        const Spec row{logical, stored, bits, mode, wire.subspan(cursor, stored)};
        need(valid_row(row, i), Fault::frame);
        specs[i] = row;
        sizes[i] = logical;
        cursor += stored;
    }
    need(cursor == end, Fault::frame);
    geometry(n, c, sizes);
    std::array<Bytes, 3U> ordinary{};
    Work work{};
    // Exact ordinary schedule first. Each A row has its own sequential model;
    // no semantic model or logical output can exist before schedule validation.
    for (std::size_t i = 0U; i < 3U; ++i) {
        const auto& row = specs[i];
        if (row.mode == 0U) {
            need(row.logical != 0U && !a::encode(row.body, row.logical - 1U), Fault::canonical);
            ordinary[i].assign(row.body.begin(), row.body.end());
        } else {
            ordinary[i] = a::decode(row.body, row.bits, row.logical).bytes;
        }
        need(ordinary[i].size() == row.logical && ordinary[i].capacity() <= row.logical, Fault::extent);
        record(work, row.logical, row.stored, row.mode);
    }
    const auto& literal = specs[3U];
    const sl::Schedule schedule{n, c, literal.logical, ordinary[0], ordinary[1], ordinary[2]};
    const auto mode = literal.mode == 0U ? sl::Mode::raw : sl::Mode::semantic;
    auto restored = sl::decode(schedule, mode, literal.body, literal.bits, sl::kNamedBytes, output_cap);
    need(restored.size() == n && restored.capacity() <= n, Fault::extent);
    record(work, literal.logical, literal.stored, literal.mode);
    need(work.raw + work.generic + work.semantic == 4U && work.semantic <= 1U && work.stored == wire.size() - kFixed,
         Fault::frame);
    return {std::move(restored), work};
}

[[nodiscard]] inline std::optional<Candidate> encode_phrase(View input, const sp::Plan& plan, std::size_t incumbent,
                                                            Admission limits) {
    using namespace detail;
    admission(input, incumbent, limits);
    const auto n = input.size(), c = plan.phrases.size();
    auto result = [&]() -> std::optional<Candidate> {
        auto lanes = sp::pack_raw_lanes(
            input, plan, sp::LaneAdmission{sp::kLaneRawMaximum + sizeof(sp::Lanes), limits.verify_bytes});
        for (const auto& lane : lanes)
            need(lane.capacity() <= lane.size(), Fault::extent);
        if (c == 0U || kFixed >= incumbent)
            return std::nullopt;
        const std::array<std::size_t, 4U> sizes{lanes[0].size(), lanes[1].size(), lanes[2].size(), lanes[3].size()};
        geometry(n, c, sizes);
        const sl::Schedule schedule{n, c, sizes[3], lanes[0], lanes[1], lanes[2]};
        // Semantic row needs the still-intact ordinary raw schedule. Its model
        // retires before the three generic row models; never move lanes first.
        auto literal = sl::encode(schedule, input, sl::kNamedBytes);
        need(literal.mode == sl::Mode::raw || literal.mode == sl::Mode::semantic, Fault::canonical);
        std::array<Row, 4U> rows{};
        rows[3U] = {sizes[3], literal.bits, literal.mode == sl::Mode::raw ? 0U : 2U, std::move(literal.bytes)};
        if (rows[3U].mode == 0U)
            need(rows[3U].body == lanes[3U], Fault::canonical);
        for (std::size_t i = 0U; i < 3U; ++i) {
            auto picked = af::detail::choose(std::move(lanes[i]));
            rows[i] = {picked.logical, picked.bits, picked.mode, std::move(picked.body)};
        }
        std::size_t total = kFixed;
        Work work{};
        for (std::size_t i = 0U; i < 4U; ++i) {
            const auto& row = rows[i];
            need(row.logical == sizes[i] && row.body.size() <= row.logical && row.body.capacity() <= row.logical &&
                     valid_row({row.logical, row.body.size(), row.bits, row.mode, row.body}, i),
                 Fault::canonical);
            if (row.body.size() >= incumbent - total)
                return std::nullopt;
            total += row.body.size();
            record(work, row.logical, row.body.size(), row.mode);
        }
        need(total < incumbent && total < n && total <= limits.body_cap && work.stored == total - kFixed, Fault::frame);
        Bytes packet;
        packet.reserve(total);
        need(packet.capacity() <= total, Fault::extent);
        packet.insert(packet.end(), kMagic.begin(), kMagic.end());
        put(packet, n);
        put(packet, c);
        put(packet, 4U);
        put(packet, 0U);
        for (const auto& row : rows) {
            put(packet, row.logical);
            put(packet, row.body.size());
            put(packet, row.bits);
            put(packet, row.mode);
        }
        for (const auto& row : rows)
            packet.insert(packet.end(), row.body.begin(), row.body.end());
        put(packet, atom::crc(packet));
        need(packet.size() == total, Fault::frame);
        return Candidate{std::move(packet), work};
    }();  // All selected raw/stored row arrays retire before cold restore.
    if (result) {
        const auto cold = decode(result->body, limits.named_bytes, limits.output_cap);
        need(cold.work == result->work && std::ranges::equal(cold.bytes, input), Fault::canonical);
    }
    return result;
}
}  // namespace flitz::research::semantic_literal_frame
