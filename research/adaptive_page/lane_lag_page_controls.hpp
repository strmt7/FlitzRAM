#pragma once

// Independent authored structural controls. The historical formats/owners
// are not modified; this helper operates only on synthetic, bounded bytes.
#include "lane_lag_page.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>
#include <stdexcept>

namespace lane_lag_controls {

namespace lp = flitzram::experimental::lane_lag_page;
using lp::DecodeScratch;
using lp::Octet;
using lp::Output;
using lp::Packet;
using lp::Page;
using lp::Spec;
using lp::Status;
using lp::View;

inline constexpr Octet guard = 0xA5U;

inline void need(bool accepted, const char* message) {
    if (!accepted)
        throw std::runtime_error(message);
}

// The authored fixture builds headers without the new writer's helpers.
// Explicit bytes and extent calculations are a separate wire oracle.
inline void le16(Packet& packet, std::size_t offset, std::size_t value) noexcept {
    packet.bytes[offset] = static_cast<Octet>(value % 256U);
    packet.bytes[offset + 1U] = static_cast<Octet>(value / 256U);
}

[[nodiscard]] inline Packet inner(unsigned kind, View body, unsigned transform = 0U, unsigned profile = 0U) {
    need(!body.empty() && body.size() <= lp::page_bytes, "authored inner extent");
    Packet packet{};
    packet.bytes[0] = 0x4cU;
    packet.bytes[1] = 0x31U;
    packet.bytes[2] = 0x36U;
    packet.bytes[3] = 0x50U;
    packet.bytes[4] = 1U;
    packet.bytes[5] = static_cast<Octet>(kind);
    packet.bytes[6] = static_cast<Octet>(transform);
    packet.bytes[7] = static_cast<Octet>(profile);
    const auto padded = 16U * ((body.size() + 15U) / 16U);
    le16(packet, 8U, body.size());
    le16(packet, 10U, lp::page_bytes);
    le16(packet, 12U, padded);
    std::copy(body.begin(), body.end(), packet.bytes.begin() + 16U);
    packet.used = 16U + padded;
    return packet;
}

[[nodiscard]] inline Packet wrapper(Spec spec, View raw) {
    need(raw.size() >= 16U && raw.size() <= lp::inner_max, "authored wrapper extent");
    Packet packet{};
    packet.bytes[0] = 0x4cU;
    packet.bytes[1] = 0x47U;
    packet.bytes[2] = 0x50U;
    packet.bytes[3] = 0x31U;
    packet.bytes[4] = 1U;
    packet.bytes[5] = static_cast<Octet>(spec.width);
    packet.bytes[6] = static_cast<Octet>(spec.lag);
    packet.bytes[7] = static_cast<Octet>(spec.operation);
    le16(packet, 8U, raw.size());
    le16(packet, 10U, lp::page_bytes);
    std::copy(raw.begin(), raw.end(), packet.bytes.begin() + 16U);
    packet.used = 16U + raw.size();
    return packet;
}

[[nodiscard]] inline Packet sentinel_packet() noexcept {
    Packet packet{};
    packet.bytes.fill(guard);
    packet.used = 777U;
    return packet;
}

struct Counts {
    std::size_t transform_refusals{};
    std::size_t transform_positives{};
    std::size_t packet_refusals{};
    std::size_t packet_positives{};
    std::size_t quota_controls{};
    std::size_t overlap_refusals{};
    std::size_t writer_refusals{};
};

inline void require_bad_packet(View packet, DecodeScratch& work, Counts& counts) {
    std::array<Octet, lp::page_bytes + 2U> out{};
    out.fill(guard);
    const auto before = out;
    need(lp::restore(packet, work, Output{out}.subspan(1U, lp::page_bytes)) != Status::okay && out == before,
         "malformed packet changed outward");
    ++counts.packet_refusals;
}

inline void require_good_packet(View packet, DecodeScratch& work, View expected, Counts& counts) {
    std::array<Octet, lp::page_bytes + 2U> out{};
    out.fill(guard);
    need(expected.size() == lp::page_bytes &&
             lp::restore(packet, work, Output{out}.subspan(1U, lp::page_bytes)) == Status::okay &&
             out.front() == guard && out.back() == guard &&
             std::equal(expected.begin(), expected.end(), out.begin() + 1U),
         "positive complete cold packet");
    ++counts.packet_positives;
}

inline void require_bad_inner(const Packet& packet, DecodeScratch& work, Counts& counts) {
    require_bad_packet(packet.view(), work, counts);
    const auto wrapped = wrapper({2U, 1U, 0U}, packet.view());
    require_bad_packet(wrapped.view(), work, counts);
}

inline void transform_controls(Counts& counts) {
    const Spec good{2U, 1U, 0U};
    std::array<Octet, lp::page_bytes + 1U> source{}, target{};
    source.fill(0x71U);
    target.fill(guard);
    const auto initial = target;
    for (const std::size_t length : {0U, 1U, 4095U, 4097U}) {
        need(lp::forward(View{source}.first(length), good, Output{target}.first(lp::page_bytes)) == Status::extent &&
                 target == initial,
             "invalid forward source extent");
        ++counts.transform_refusals;
        need(lp::inverse(View{source}.first(length), good, Output{target}.first(lp::page_bytes)) == Status::extent &&
                 target == initial,
             "invalid inverse source extent");
        ++counts.transform_refusals;
        need(lp::forward(View{source}.first(lp::page_bytes), good, Output{target}.first(length)) == Status::extent &&
                 target == initial,
             "invalid forward destination extent");
        ++counts.transform_refusals;
        need(lp::inverse(View{source}.first(lp::page_bytes), good, Output{target}.first(length)) == Status::extent &&
                 target == initial,
             "invalid inverse destination extent");
        ++counts.transform_refusals;
    }
    const std::array<Spec, 11> profiles{{
        {0U, 1U, 0U},
        {1U, 1U, 0U},
        {3U, 1U, 0U},
        {16U, 1U, 0U},
        {255U, 1U, 0U},
        {2U, 0U, 0U},
        {2U, 3U, 0U},
        {2U, 16U, 0U},
        {2U, 255U, 0U},
        {2U, 1U, 2U},
        {2U, 1U, 255U},
    }};
    for (const auto spec : profiles) {
        need(lp::forward(View{source}.first(lp::page_bytes), spec, Output{target}.first(lp::page_bytes)) ==
                     Status::profile &&
                 target == initial,
             "invalid forward profile");
        ++counts.transform_refusals;
        need(lp::inverse(View{source}.first(lp::page_bytes), spec, Output{target}.first(lp::page_bytes)) ==
                     Status::profile &&
                 target == initial,
             "invalid inverse profile");
        ++counts.transform_refusals;
    }
    const auto source_before = source;
    for (const std::size_t offset : {0U, 1U}) {
        need(lp::forward(View{source}.first(lp::page_bytes), good, Output{source}.subspan(offset, lp::page_bytes)) ==
                     Status::overlap &&
                 source == source_before,
             "forward overlapping spans");
        ++counts.overlap_refusals;
        need(lp::inverse(View{source}.first(lp::page_bytes), good, Output{source}.subspan(offset, lp::page_bytes)) ==
                     Status::overlap &&
                 source == source_before,
             "inverse overlapping spans");
        ++counts.overlap_refusals;
        if (offset != 0U) {
            need(lp::forward(View{source}.subspan(offset, lp::page_bytes), good,
                             Output{source}.first(lp::page_bytes)) == Status::overlap &&
                     source == source_before,
                 "forward reverse overlap");
            ++counts.overlap_refusals;
            need(lp::inverse(View{source}.subspan(offset, lp::page_bytes), good,
                             Output{source}.first(lp::page_bytes)) == Status::overlap &&
                     source == source_before,
                 "inverse reverse overlap");
            ++counts.overlap_refusals;
        }
    }

    Page original{}, packed{}, recovered{};
    for (std::size_t row = 0; row < lp::page_bytes / 2U; ++row) {
        original[2U * row] = row % 2U == 0U ? 255U : 0U;
        original[2U * row + 1U] = row % 2U == 0U ? 0U : 255U;
    }
    for (unsigned operation : {0U, 1U}) {
        const Spec spec{2U, 1U, operation};
        need(lp::forward(original, spec, packed) == Status::okay, "authored modulo/XOR forward");
        const auto half = lp::page_bytes / 2U;
        need(packed[0] == 255U && packed[half] == 0U && packed[1] == (operation == 0U ? 1U : 255U) &&
                 packed[2] == 255U && packed[half + 1U] == 255U && packed[half + 2U] == (operation == 0U ? 1U : 255U),
             "explicit byte wrap and seed");
        ++counts.transform_positives;
        need(lp::inverse(packed, spec, recovered) == Status::okay && recovered == original,
             "authored modulo/XOR cold inverse");
        ++counts.transform_positives;
    }

    std::array<Octet, 2U * lp::page_bytes + 2U> adjacent{};
    adjacent.fill(guard);
    std::copy(original.begin(), original.end(), adjacent.begin() + 1U);
    auto raw = Output{adjacent}.subspan(1U, lp::page_bytes);
    auto lane = Output{adjacent}.subspan(1U + lp::page_bytes, lp::page_bytes);
    need(lp::forward(raw, good, lane) == Status::okay && adjacent.front() == guard && adjacent.back() == guard,
         "adjacent forward");
    ++counts.transform_positives;
    need(lp::inverse(lane, good, raw) == Status::okay && std::equal(raw.begin(), raw.end(), original.begin()) &&
             adjacent.front() == guard && adjacent.back() == guard,
         "adjacent inverse");
    ++counts.transform_positives;
}

inline void packet_controls(Counts& counts) {
    DecodeScratch work{};
    Page plain{}, cold{};
    plain.fill(0x5aU);
    std::array<Octet, 34> repeated{};
    for (std::size_t i = 0; i < repeated.size(); i += 2U) {
        repeated[i] = i + 2U == repeated.size() ? 16U : 255U;
        repeated[i + 1U] = 0x5aU;
    }
    const auto canonical_raw = inner(0U, plain);
    const auto canonical_runs = inner(1U, repeated);
    need(canonical_raw.used == 4112U && canonical_runs.used == 64U, "authored baseline geometry");
    require_good_packet(canonical_raw.view(), work, plain, counts);
    require_good_packet(canonical_runs.view(), work, plain, counts);
    const Spec spec{2U, 1U, 0U};
    const auto wrapped = wrapper(spec, canonical_runs.view());
    for (std::size_t row = 0; row < lp::page_bytes / 2U; ++row) {
        const auto value = static_cast<Octet>((90U * (row + 1U)) & 255U);
        cold[2U * row] = value;
        cold[2U * row + 1U] = value;
    }
    need(wrapped.used == 80U, "authored wrapper geometry");
    require_good_packet(wrapped.view(), work, cold, counts);

    for (std::size_t i = 0; i < 4U; ++i) {
        auto wrong = wrapped;
        wrong.bytes[i] ^= 1U;
        require_bad_packet(wrong.view(), work, counts);
    }
    for (const unsigned revision : {0U, 2U, 255U}) {
        auto wrong = wrapped;
        wrong.bytes[4] = static_cast<Octet>(revision);
        require_bad_packet(wrong.view(), work, counts);
    }
    for (const unsigned width : {0U, 1U, 3U, 16U, 255U}) {
        auto wrong = wrapped;
        wrong.bytes[5] = static_cast<Octet>(width);
        require_bad_packet(wrong.view(), work, counts);
    }
    for (const unsigned lag : {0U, 3U, 16U, 255U}) {
        auto wrong = wrapped;
        wrong.bytes[6] = static_cast<Octet>(lag);
        require_bad_packet(wrong.view(), work, counts);
    }
    for (const unsigned operation : {2U, 255U}) {
        auto wrong = wrapped;
        wrong.bytes[7] = static_cast<Octet>(operation);
        require_bad_packet(wrong.view(), work, counts);
    }
    for (std::size_t i = 12U; i < 16U; ++i) {
        auto wrong = wrapped;
        wrong.bytes[i] = 1U;
        require_bad_packet(wrong.view(), work, counts);
    }
    for (const std::size_t logical : {0U, 4095U, 4097U, 65535U}) {
        auto wrong = wrapped;
        le16(wrong, 10U, logical);
        require_bad_packet(wrong.view(), work, counts);
    }
    for (const std::size_t extent : {0U, 31U, 33U, 4113U, 65535U}) {
        auto wrong = wrapped;
        le16(wrong, 8U, extent);
        require_bad_packet(wrong.view(), work, counts);
    }
    require_bad_packet(wrapped.view().first(wrapped.used - 1U), work, counts);
    require_bad_packet(wrapped.view().first(16U), work, counts);
    require_bad_packet(wrapped.view().first(0U), work, counts);
    auto longer = wrapped;
    ++longer.used;
    require_bad_packet(longer.view(), work, counts);
    std::array<Octet, lp::packet_max + 1U> excess{};
    require_bad_packet(excess, work, counts);

    // Every malformed inner is challenged both directly and inside the
    // independent outer writer, with unchanged outward canaries.
    for (std::size_t i = 0; i < 4U; ++i) {
        auto wrong = canonical_runs;
        wrong.bytes[i] ^= 1U;
        require_bad_inner(wrong, work, counts);
    }
    for (const unsigned revision : {0U, 2U}) {
        auto wrong = canonical_runs;
        wrong.bytes[4] = static_cast<Octet>(revision);
        require_bad_inner(wrong, work, counts);
    }
    for (const unsigned kind : {2U, 3U}) {
        auto wrong = canonical_runs;
        wrong.bytes[5] = static_cast<Octet>(kind);
        require_bad_inner(wrong, work, counts);
    }
    for (const std::size_t at : {6U, 7U, 14U, 15U}) {
        auto wrong = canonical_runs;
        wrong.bytes[at] = 1U;
        require_bad_inner(wrong, work, counts);
    }
    auto wrong = canonical_runs;
    le16(wrong, 10U, 4095U);
    require_bad_inner(wrong, work, counts);
    for (const std::size_t used : {0U, 4097U}) {
        wrong = canonical_runs;
        le16(wrong, 8U, used);
        require_bad_inner(wrong, work, counts);
    }
    wrong = canonical_runs;
    le16(wrong, 12U, 32U);
    require_bad_inner(wrong, work, counts);
    wrong = canonical_runs;
    wrong.bytes[wrong.used - 1U] = 1U;
    require_bad_inner(wrong, work, counts);
    wrong = canonical_runs;
    wrong.bytes[16] = 0U;
    require_bad_inner(wrong, work, counts);
    wrong = canonical_runs;
    wrong.bytes[48] = 15U;
    require_bad_inner(wrong, work, counts);
    wrong = canonical_runs;
    wrong.bytes[48] = 17U;
    require_bad_inner(wrong, work, counts);
    wrong = canonical_runs;
    wrong.bytes[16] = 254U;
    wrong.bytes[48] = 17U;
    require_bad_inner(wrong, work, counts);
    require_bad_inner(inner(1U, View{repeated}.first(33U)), work, counts);
    require_bad_inner(inner(0U, View{plain}.first(lp::page_bytes - 1U)), work, counts);

    const std::array<Octet, 4> bad_lengths{};
    require_bad_inner(inner(18U, bad_lengths, 0U, 1U), work, counts);
    std::array<Octet, 8> bad_tail{1U, 0U, 24U, 0U, 1U, 0U, 0U, 0U};
    require_bad_inner(inner(18U, bad_tail, 0U, 1U), work, counts);
    require_bad_inner(inner(19U, bad_tail, 0U, 1U), work, counts);
    require_bad_inner(inner(18U, bad_tail, 255U, 1U), work, counts);
    require_bad_inner(inner(18U, bad_tail, 0U, 0U), work, counts);

    // Complete-wire quota arithmetic and transactional output controls.
    for (const std::size_t quota : {0U, 1U, 16U, 17U, 47U, 48U, 49U}) {
        need(lp::strictly_below(48U, 49U, quota) == (quota > 48U) &&
                 lp::word_room(49U, quota) == (quota > 16U ? quota - 16U : 0U),
             "complete wire exclusive cut");
        ++counts.quota_controls;
    }
    constexpr auto max_size = (std::numeric_limits<std::size_t>::max)();
    need(lp::word_room(max_size, max_size) == max_size - 16U && lp::strictly_below(48U, 49U, max_size),
         "checked maximum cutoff");
    ++counts.quota_controls;
    const auto other = wrapper({2U, 1U, 1U}, canonical_runs.view());
    need(other.used == wrapped.used && !lp::strictly_below(other.used, wrapped.used, max_size),
         "complete earlier equal-size tie");
    ++counts.quota_controls;

    auto out = sentinel_packet();
    const auto before = out;
    need(lp::admit_capture(wrapped.view(), work, out, wrapped.used) == Status::quota && out == before,
         "complete capture equal-bound refusal");
    ++counts.quota_controls;
    for (const std::size_t quota : {wrapped.used + 1U, max_size}) {
        out = before;
        need(lp::admit_capture(wrapped.view(), work, out, quota) == Status::okay && out == wrapped,
             "complete capture one-inside/max admission");
        ++counts.quota_controls;
    }
    out = before;
    need(lp::wrap(spec, canonical_runs.view(), work, out, wrapped.used) == Status::quota && out == before,
         "wrapper equal-bound refusal");
    ++counts.quota_controls;
    for (const std::size_t quota : {wrapped.used + 1U, max_size}) {
        out = before;
        need(lp::wrap(spec, canonical_runs.view(), work, out, quota) == Status::okay && out == wrapped,
             "wrapper one-inside/max admission");
        ++counts.quota_controls;
    }
    out = before;
    need(lp::baseline(canonical_runs.view(), work, out, canonical_runs.used) == Status::quota && out == before,
         "baseline equal-bound refusal");
    ++counts.quota_controls;
    need(lp::baseline(canonical_runs.view(), work, out, canonical_runs.used + 1U) == Status::okay &&
             out == canonical_runs,
         "baseline one-inside admission");
    ++counts.quota_controls;
    const auto wrapped_raw = wrapper(spec, canonical_raw.view());
    require_good_packet(wrapped_raw.view(), work, cold, counts);
    need(wrapped_raw.used == lp::packet_max && !lp::strictly_below(wrapped_raw.used, canonical_raw.used, max_size),
         "wrapped raw never beats unchanged raw");
    ++counts.quota_controls;

    wrong = canonical_runs;
    wrong.bytes[wrong.used - 1U] = 1U;
    out = before;
    need(lp::wrap(spec, wrong.view(), work, out, max_size) != Status::okay && out == before,
         "wrapper bad inner no outward");
    ++counts.writer_refusals;
    need(lp::baseline(wrong.view(), work, out, max_size) != Status::okay && out == before,
         "baseline bad inner no outward");
    ++counts.writer_refusals;
    const auto malformed = wrapper(spec, wrong.view());
    need(lp::admit_capture(malformed.view(), work, out, max_size) != Status::okay && out == before,
         "capture bad inner no outward");
    ++counts.writer_refusals;
    need(lp::wrap({0U, 1U, 0U}, canonical_runs.view(), work, out, max_size) == Status::profile && out == before,
         "bad wrapper writer profile");
    ++counts.writer_refusals;

    // Output aliasing with exact and partial spans is refused before a
    // single outward byte changes. The test only supplies legitimate live arrays.
    std::array<Octet, lp::page_bytes + lp::packet_max + 2U> region{};
    region.fill(guard);
    std::copy(wrapped.view().begin(), wrapped.view().end(), region.begin() + 1U);
    const auto region_before = region;
    const auto wire = View{region}.subspan(1U, wrapped.used);
    for (const std::size_t offset : {1U, 2U}) {
        need(lp::restore(wire, work, Output{region}.subspan(offset, lp::page_bytes)) == Status::overlap &&
                 region == region_before,
             "packet overlaps output");
        ++counts.overlap_refusals;
    }
    Page outside{};
    outside.fill(guard);
    const auto outside_before = outside;
    std::copy(wrapped.view().begin(), wrapped.view().end(), work.transformed.begin());
    need(lp::restore(View{work.transformed}.first(wrapped.used), work, outside) == Status::overlap &&
             outside == outside_before,
         "packet overlaps private decoder storage");
    ++counts.overlap_refusals;
    const auto prospective = work.plain;
    need(lp::restore(wrapped.view(), work, work.plain) == Status::overlap && work.plain == prospective,
         "output overlaps private decoder storage");
    ++counts.overlap_refusals;

    out = canonical_runs;
    const auto holder_before = out;
    need(lp::baseline(out.view(), work, out, max_size) == Status::overlap && out == holder_before,
         "baseline source overlaps destination packet");
    ++counts.overlap_refusals;
    need(lp::wrap(spec, out.view(), work, out, max_size) == Status::overlap && out == holder_before,
         "wrapper source overlaps destination packet");
    ++counts.overlap_refusals;
    need(lp::admit_capture(out.view(), work, out, max_size) == Status::overlap && out == holder_before,
         "capture source overlaps destination packet");
    ++counts.overlap_refusals;

    const auto adjacent = Output{region}.subspan(1U + wrapped.used, lp::page_bytes);
    need(lp::restore(wire, work, adjacent) == Status::okay && region.front() == guard && region.back() == guard &&
             region[1U + wrapped.used + lp::page_bytes] == guard &&
             std::equal(adjacent.begin(), adjacent.end(), cold.begin()) &&
             std::equal(wire.begin(), wire.end(), wrapped.view().begin()),
         "adjacent complete packet and output");
    ++counts.packet_positives;
}

[[nodiscard]] inline Counts run() {
    Counts counts{};
    transform_controls(counts);
    packet_controls(counts);
    // Exact census is part of the private oracle, not inferred from a
    // candidate's dynamic path or a skipped assertion.
    need(counts.transform_refusals == 38U && counts.transform_positives == 6U && counts.packet_refusals == 92U &&
             counts.packet_positives == 5U && counts.quota_controls == 18U && counts.overlap_refusals == 13U &&
             counts.writer_refusals == 4U,
         "directed census");
    return counts;
}

}  // namespace lane_lag_controls
