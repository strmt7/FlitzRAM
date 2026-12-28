#pragma once

// Original private P five-row stripe frame. Preserves prior D row and
// source-plan grammar and A generic row coding; distinct marker only.
// No product/default, corpus, native/device, timing or provider authority.
#include "distance_tail_stripe.hpp"
#include "../distance_class/distance_class_frame.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace flitz::research::distance_tail_stripe_frame {
namespace df = distance_class_frame;
namespace p = distance_tail_stripe;
namespace ac = adaptive_context;
namespace af = adaptive_frame;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
namespace atom = flitz::research::selected_phrase_dependencies::wire;
using df::Admission;
using df::Bytes;
using df::Candidate;
using df::Fault;
using df::Lanes;
using df::need;
using df::Restored;
using df::View;
using df::Work;
inline constexpr std::array<std::byte, 8U> kMagic{std::byte{'F'}, std::byte{'Z'}, std::byte{'D'}, std::byte{'P'},
                                                  std::byte{'0'}, std::byte{'0'}, std::byte{'0'}, std::byte{'1'}};
inline constexpr std::size_t kFixed = df::kFixed;
inline constexpr std::size_t kNamed = df::kNamed + 110952U;
static_assert(kFixed == 108U && kNamed == 1385836U);

namespace detail {
[[nodiscard]] inline std::optional<Candidate> assemble(Lanes lanes, p::Work distance, std::size_t n, std::size_t count,
                                                       std::size_t incumbent) {
    const auto shape = df::detail::sizes_of(lanes);
    df::detail::geometry(n, count, shape);
    need(distance.fresh + distance.repeated == count && distance.tail_bits <= 15U * count &&
             shape[2U] == (distance.tail_bits + 7U) / 8U,
         Fault::frame);
    if (kFixed >= incumbent)
        return std::nullopt;
    std::array<std::optional<af::detail::Row>, 5U> rows{};
    Work work{};
    work.lane_count = 5U;
    work.distance = distance;
    std::size_t size = kFixed;
    for (std::size_t i = 0U; i < rows.size(); ++i) {
        rows[i].emplace(af::detail::choose(std::move(lanes[i])));
        const auto& row = *rows[i];
        need(row.logical == shape[i] && row.body.size() <= row.logical, Fault::canonical);
        if (row.body.size() >= incumbent - size)
            return std::nullopt;
        size += row.body.size();
        work.logical += row.logical;
        work.stored += row.body.size();
        if (row.mode == 1U)
            ++work.arithmetic;
        else
            ++work.raw;
    }
    need(size == kFixed + work.stored && size < incumbent && size < n, Fault::frame);
    Bytes result;
    result.reserve(size);
    need(result.capacity() <= size, Fault::extent);
    result.insert(result.end(), kMagic.begin(), kMagic.end());
    df::detail::put_size(result, n);
    df::detail::put_size(result, count);
    df::detail::put_word(result, 5U);
    df::detail::put_word(result, 0U);
    for (const auto& row : rows) {
        df::detail::put_size(result, row->logical);
        df::detail::put_size(result, row->body.size());
        df::detail::put_word(result, row->bits);
        df::detail::put_word(result, row->mode);
    }
    for (const auto& row : rows)
        result.insert(result.end(), row->body.begin(), row->body.end());
    df::detail::put_word(result, atom::crc(result));
    need(result.size() == size, Fault::frame);
    return Candidate{std::move(result), work};
}
struct Spec {
    View payload;
    std::size_t logical{}, stored{};
    std::uint32_t bits{}, mode{};
};
}  // namespace detail

[[nodiscard]] inline Restored decode(View wire, std::size_t budget) {
    need(budget >= kNamed && wire.size() >= kFixed && wire.size() < ac::kMaxLogical &&
             std::ranges::equal(wire.first(kMagic.size()), kMagic),
         Fault::frame);
    const auto n = static_cast<std::size_t>(atom::get(wire, 8U, 4U));
    const auto count = static_cast<std::size_t>(atom::get(wire, 12U, 4U));
    need(n > 0U && n <= ac::kMaxLogical && wire.size() < n && atom::get(wire, 16U, 4U) == 5U &&
             atom::get(wire, 20U, 4U) == 0U,
         Fault::frame);
    const auto end = wire.size() - df::kTrailer;
    need(atom::crc(wire.first(end)) == atom::get(wire, end, 4U), Fault::frame);
    std::array<detail::Spec, 5U> specs{};
    std::array<std::size_t, 5U> shape{};
    std::size_t cursor = df::kHeader + 5U * df::kDescriptor;
    for (std::size_t i = 0U; i < specs.size(); ++i) {
        const auto at = df::kHeader + df::kDescriptor * i;
        const auto logical = static_cast<std::size_t>(atom::get(wire, at, 4U));
        const auto stored = static_cast<std::size_t>(atom::get(wire, at + 4U, 4U));
        const auto bits = atom::get(wire, at + 8U, 4U), mode = atom::get(wire, at + 12U, 4U);
        need(logical <= ac::kMaxLogical && cursor <= end && stored <= end - cursor, Fault::frame);
        if (mode == 0U) {
            need(stored == logical && bits == 0U, Fault::frame);
        } else {
            need(mode == 1U && logical > 0U && stored > 0U && stored < logical && bits >= 34U &&
                     bits <= 112U * logical + 34U && stored == (bits + 7U) / 8U,
                 Fault::frame);
        }
        specs[i] = {wire.subspan(cursor, stored), logical, stored, bits, mode};
        shape[i] = logical;
        cursor += stored;
    }
    need(cursor == end, Fault::frame);
    df::detail::geometry(n, count, shape);
    // All descriptors, CRC, aggregate and source geometry precede allocation.
    Lanes lanes{};
    Work work{};
    work.lane_count = 5U;
    for (std::size_t i = 0U; i < specs.size(); ++i) {
        const auto& row = specs[i];
        if (row.mode == 0U) {
            need(row.logical == 0U || !ac::encode(row.payload, row.logical - 1U), Fault::canonical);
            lanes[i].assign(row.payload.begin(), row.payload.end());
            ++work.raw;
        } else {
            lanes[i] = ac::decode(row.payload, row.bits, row.logical).bytes;
            ++work.arithmetic;
        }
        need(lanes[i].size() == row.logical && lanes[i].capacity() <= row.logical, Fault::extent);
        work.logical += row.logical;
        work.stored += row.stored;
    }
    auto distance = p::decode(lanes[1U], lanes[2U], count);
    work.distance = distance.work;
    sp::Lanes old{std::move(lanes[0U]), std::move(distance.plane), std::move(lanes[3U]), std::move(lanes[4U])};
    auto plain = sp::decode_raw_lanes(n, count, old, n);
    need(plain.size() == n && plain.capacity() <= n && wire.size() == kFixed + work.stored, Fault::extent);
    return Restored{std::move(plain), work};
}

[[nodiscard]] inline std::optional<Candidate> encode_phrase(View input, const sp::Plan& plan, std::size_t incumbent,
                                                            Admission admitted) {
    df::detail::admission(input, incumbent, admitted);
    need(admitted.named_bytes >= kNamed, Fault::extent);
    if (kFixed >= incumbent)
        return std::nullopt;
    auto result = [&] {
        auto old = sp::pack_raw_lanes(input, plan,
                                      sp::LaneAdmission{df::kOldRawMaximum + sizeof(sp::Lanes), admitted.verify_bytes});
        for (const auto& row : old)
            need(row.capacity() <= row.size(), Fault::extent);
        auto distance = p::encode(old[1U], plan.phrases.size());
        Lanes lanes{std::move(old[0U]), std::move(distance.tags), std::move(distance.tail), std::move(old[2U]),
                    std::move(old[3U])};
        return detail::assemble(std::move(lanes), distance.work, input.size(), plan.phrases.size(), incumbent);
    }();
    if (result) {
        const auto plain = decode(result->body, admitted.named_bytes);
        need(plain.work == result->work && std::ranges::equal(plain.bytes, input), Fault::canonical);
    }
    return result;
}
}  // namespace flitz::research::distance_tail_stripe_frame
