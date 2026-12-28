#pragma once

// Original private fixed distance-class five-row frame, deliberately
// separate from the previous adaptive direct/four-row carrier.
#include "adaptive_context_frame.hpp"
#include "distance_class_reference.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::distance_class_frame {
namespace ac = flitz::research::adaptive_context;
namespace af = flitz::research::adaptive_frame;
namespace dc = flitz::research::distance_class;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
namespace atom = flitz::research::selected_phrase_dependencies::wire;
using ac::Bytes;
using ac::Fault;
using ac::need;
using ac::View;
using Lanes = std::array<Bytes, 5U>;
inline constexpr std::array<std::byte, 8U> kMagic{std::byte{'F'}, std::byte{'Z'}, std::byte{'D'}, std::byte{'T'},
                                                  std::byte{'0'}, std::byte{'0'}, std::byte{'0'}, std::byte{'1'}};
inline constexpr std::size_t kHeader = 24U, kDescriptor = 16U, kTrailer = 4U;
inline constexpr std::size_t kFixed = kHeader + 5U * kDescriptor + kTrailer;
inline constexpr std::size_t kOldRawMaximum = 114691U;
inline constexpr std::size_t kRawMaximum = 129027U;
inline constexpr std::size_t kNamed = ac::kModelBytes + 2U * kRawMaximum + 2U * kOldRawMaximum + 4U * ac::kMaxLogical;
static_assert(kFixed == 108U && kOldRawMaximum == sp::kLaneRawMaximum && kNamed == 1274884U &&
              dc::kMaxCount == ac::kMaxLogical / 4U);

struct Admission {
    std::size_t named_bytes{}, body_cap{};
    std::uint64_t verify_bytes{};
};
struct Work {
    std::size_t lane_count{}, arithmetic{}, raw{}, logical{}, stored{};
    dc::Work distance{};
    bool operator==(const Work&) const = default;
};
struct Candidate {
    Bytes body;
    Work work{};
};
struct Restored {
    Bytes bytes;
    Work work{};
};

namespace detail {
[[nodiscard]] inline std::size_t tail_bound(std::size_t count) {
    need(count <= dc::kMaxCount, Fault::frame);
    return (15U * count + 7U) / 8U;
}
inline void geometry(std::size_t n, std::size_t count, const std::array<std::size_t, 5U>& sizes) {
    need(n > 0U && n <= ac::kMaxLogical && count <= n / sp::kMinMatch && count <= dc::kMaxCount, Fault::frame);
    const auto bound = n + 2U * count + 3U + tail_bound(count);
    need(bound <= kRawMaximum && sizes[0] >= count + 1U && sizes[0] <= 3U * (count + 1U) && sizes[1] == count &&
             sizes[2] <= tail_bound(count) && sizes[3] == 2U * count && sizes[4] <= n - sp::kMinMatch * count,
         Fault::frame);
    std::size_t aggregate = 0U;
    for (auto size : sizes) {
        need(size <= ac::kMaxLogical && size <= bound - aggregate, Fault::frame);
        aggregate += size;
    }
}
[[nodiscard]] inline std::array<std::size_t, 5U> sizes_of(const Lanes& lanes) {
    return {lanes[0].size(), lanes[1].size(), lanes[2].size(), lanes[3].size(), lanes[4].size()};
}
inline void admission(View input, std::size_t incumbent, Admission admitted) {
    need(!input.empty() && input.size() <= ac::kMaxLogical && incumbent > 0U && incumbent <= input.size() &&
             admitted.named_bytes >= kNamed && admitted.body_cap >= incumbent && admitted.body_cap <= ac::kMaxLogical &&
             admitted.verify_bytes <= ac::kMaxLogical,
         Fault::extent);
}
inline void put_size(Bytes& out, std::size_t n) {
    need(n <= kRawMaximum, Fault::extent);
    atom::put(out, static_cast<std::uint32_t>(n), 4U);
}
inline void put_word(Bytes& out, std::uint32_t value) {
    atom::put(out, value, 4U);
}
[[nodiscard]] inline std::optional<Candidate> make_frame(Lanes lanes, dc::Work distance, std::size_t n,
                                                         std::size_t count, std::size_t incumbent) {
    const auto sizes = sizes_of(lanes);
    geometry(n, count, sizes);
    need(distance.fresh + distance.repeated == count && distance.tail_bits <= 15U * count &&
             sizes[2] == (distance.tail_bits + 7U) / 8U,
         Fault::frame);
    if (kFixed >= incumbent) {
        return std::nullopt;
    }
    std::array<std::optional<af::detail::Row>, 5U> rows{};
    Work work{};
    work.lane_count = 5U;
    work.distance = distance;
    auto bytes = kFixed;
    for (std::size_t i = 0U; i < rows.size(); ++i) {
        rows[i].emplace(af::detail::choose(std::move(lanes[i])));
        const auto& row = *rows[i];
        need(row.logical == sizes[i] && row.body.size() <= row.logical, Fault::canonical);
        if (row.body.size() >= incumbent - bytes) {
            return std::nullopt;
        }
        bytes += row.body.size();
        work.logical += row.logical;
        work.stored += row.body.size();
        if (row.mode == 1U) {
            ++work.arithmetic;
        } else {
            ++work.raw;
        }
    }
    need(bytes == kFixed + work.stored && bytes < incumbent && bytes < n, Fault::frame);
    Bytes out;
    out.reserve(bytes);
    need(out.capacity() <= bytes, Fault::extent);
    out.insert(out.end(), kMagic.begin(), kMagic.end());
    put_size(out, n);
    put_size(out, count);
    put_word(out, 5U);
    put_word(out, 0U);
    for (const auto& opt : rows) {
        const auto& row = *opt;
        put_size(out, row.logical);
        put_size(out, row.body.size());
        put_word(out, row.bits);
        put_word(out, row.mode);
    }
    for (const auto& opt : rows) {
        out.insert(out.end(), opt->body.begin(), opt->body.end());
    }
    put_word(out, atom::crc(out));
    need(out.size() == bytes && out.size() < incumbent, Fault::frame);
    return Candidate{std::move(out), work};
}
struct Spec {
    std::size_t logical{}, stored{};
    std::uint32_t bits{}, mode{};
    View body{};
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
    const auto end = wire.size() - kTrailer;
    need(atom::get(wire, end, 4U) == atom::crc(wire.first(end)), Fault::frame);
    std::array<detail::Spec, 5U> spec{};
    std::array<std::size_t, 5U> sizes{};
    auto cursor = kHeader + 5U * kDescriptor;
    for (std::size_t i = 0U; i < spec.size(); ++i) {
        const auto at = kHeader + i * kDescriptor;
        const auto logical = static_cast<std::size_t>(atom::get(wire, at, 4U));
        const auto stored = static_cast<std::size_t>(atom::get(wire, at + 4U, 4U));
        const auto bits = atom::get(wire, at + 8U, 4U);
        const auto mode = atom::get(wire, at + 12U, 4U);
        need(logical <= ac::kMaxLogical && cursor <= end && stored <= end - cursor, Fault::frame);
        need((mode == 0U && stored == logical && bits == 0U) ||
                 (mode == 1U && logical > 0U && stored > 0U && stored < logical && bits >= 34U &&
                  bits <= 14U * 8U * logical + 34U && stored == (bits + 7U) / 8U),
             Fault::frame);
        spec[i] = {logical, stored, bits, mode, wire.subspan(cursor, stored)};
        sizes[i] = logical;
        cursor += stored;
    }
    need(cursor == end, Fault::frame);
    detail::geometry(n, count, sizes);
    // Header, descriptors, CRC, exact body coverage and all aggregate logical
    // geometry are admitted before any predictor, row or output allocation.
    Lanes lanes{};
    Work work{};
    work.lane_count = lanes.size();
    for (std::size_t i = 0U; i < spec.size(); ++i) {
        const auto& row = spec[i];
        if (row.mode == 0U) {
            if (row.logical > 0U) {
                need(!ac::encode(row.body, row.logical - 1U).has_value(), Fault::canonical);
            }
            lanes[i].assign(row.body.begin(), row.body.end());
            ++work.raw;
        } else {
            lanes[i] = ac::decode(row.body, row.bits, row.logical).bytes;
            ++work.arithmetic;
        }
        need(lanes[i].size() == row.logical && lanes[i].capacity() <= row.logical, Fault::extent);
        work.logical += row.logical;
        work.stored += row.stored;
    }
    auto distance = dc::decode(lanes[1], lanes[2], count);
    work.distance = distance.work;
    sp::Lanes original{std::move(lanes[0]), std::move(distance.plane), std::move(lanes[3]), std::move(lanes[4])};
    auto output = sp::decode_raw_lanes(n, count, original, n);
    need(output.size() == n && output.capacity() <= n && wire.size() == kFixed + work.stored, Fault::extent);
    return Restored{std::move(output), work};
}

[[nodiscard]] inline std::optional<Candidate> encode_phrase(View input, const sp::Plan& plan, std::size_t incumbent,
                                                            Admission admitted) {
    detail::admission(input, incumbent, admitted);
    if (kFixed >= incumbent) {
        return std::nullopt;
    }
    auto result = [&]() {
        auto original = sp::pack_raw_lanes(
            input, plan, sp::LaneAdmission{kOldRawMaximum + sizeof(sp::Lanes), admitted.verify_bytes});
        for (const auto& lane : original) {
            need(lane.capacity() <= lane.size(), Fault::extent);
        }
        auto distance = dc::encode(original[1], plan.phrases.size());
        Lanes lanes{std::move(original[0]), std::move(distance.tags), std::move(distance.tail), std::move(original[2]),
                    std::move(original[3])};
        return detail::make_frame(std::move(lanes), distance.work, input.size(), plan.phrases.size(), incumbent);
    }();
    if (result) {
        const auto cold = decode(result->body, admitted.named_bytes);
        need(cold.work == result->work && std::ranges::equal(cold.bytes, input), Fault::canonical);
    }
    return result;
}
}  // namespace flitz::research::distance_class_frame
