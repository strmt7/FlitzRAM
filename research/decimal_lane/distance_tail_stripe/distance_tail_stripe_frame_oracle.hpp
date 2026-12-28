#pragma once

// Independent private P stripe frame. Prior D oracle geometry/CRC/LE
// and half-open adaptive row coding remain exact; no new P scalar frame
// assembly, parser or stride inverse is invoked by this oracle.
#include "distance_tail_stripe_frame.hpp"
#include "distance_tail_stripe_oracle.hpp"
#include "../distance_class/distance_class_frame_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace flitz::research::distance_tail_stripe_frame_oracle {
namespace f = distance_tail_stripe_frame;
namespace old = distance_class_frame_oracle;
namespace ps = distance_tail_stripe_oracle;
namespace a = adaptive_oracle;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
using a::ensure;
using f::Bytes;
using f::View;
inline constexpr std::array<unsigned, 8U> kind{70U, 90U, 68U, 80U, 48U, 48U, 48U, 49U};
inline constexpr std::size_t fixed = 108U, named = 1385836U;
namespace detail {
struct RowSpec {
    std::size_t logical{}, stored{}, offset{};
    std::uint32_t bits{}, mode{};
};
[[nodiscard]] inline std::optional<f::Candidate> write(f::Lanes lanes, ps::Work dist, std::size_t n, std::size_t count,
                                                       std::size_t incumbent) {
    std::array<std::size_t, 5U> sizes{};
    for (std::size_t i = 0U; i < sizes.size(); ++i)
        sizes[i] = lanes[i].size();
    old::detail::geometry(n, count, sizes);
    ensure(dist.fresh + dist.repeated == count && dist.tail_bits <= 15U * count &&
           sizes[2U] == dist.tail_bits / 8U + static_cast<std::size_t>(dist.tail_bits % 8U != 0U));
    if (fixed >= incumbent)
        return std::nullopt;
    std::array<old::detail::Row, 5U> chosen{};
    f::Work work{};
    work.lane_count = chosen.size();
    work.distance = dist;
    for (std::size_t i = 0U; i < chosen.size(); ++i) {
        auto r = old::detail::choose(std::move(lanes[i]));
        ensure(r.logical == sizes[i] && r.bytes.size() <= r.logical && fixed + work.stored < incumbent);
        if (r.bytes.size() >= incumbent - (fixed + work.stored))
            return std::nullopt;
        work.logical += r.logical;
        work.stored += r.bytes.size();
        if (r.mode == 1U)
            ++work.arithmetic;
        else
            ++work.raw;
        chosen[i] = std::move(r);
    }
    const auto size = fixed + work.stored;
    ensure(size < incumbent && size < n);
    Bytes out;
    out.reserve(size);
    ensure(out.capacity() <= size);
    for (unsigned v : kind)
        out.push_back(static_cast<std::byte>(v));
    for (auto v : std::array<std::size_t, 4U>{n, count, 5U, 0U})
        old::detail::put(out, v);
    for (const auto& r : chosen) {
        for (auto v : std::array<std::size_t, 4U>{r.logical, r.bytes.size(), r.bits, r.mode})
            old::detail::put(out, v);
    }
    for (const auto& r : chosen)
        out.insert(out.end(), r.bytes.begin(), r.bytes.end());
    old::detail::put(out, old::detail::checksum(out));
    ensure(out.size() == size);
    return f::Candidate{std::move(out), work};
}
}  // namespace detail
[[nodiscard]] inline f::Restored decode(View wire, std::size_t budget) {
    ensure(budget >= named && wire.size() >= fixed && wire.size() < 65536U);
    for (std::size_t i = 0U; i < kind.size(); ++i)
        ensure(std::to_integer<unsigned>(wire[i]) == kind[i]);
    const auto n = static_cast<std::size_t>(old::detail::get(wire, 8U));
    const auto count = static_cast<std::size_t>(old::detail::get(wire, 12U));
    ensure(n > 0U && n <= 65536U && wire.size() < n && old::detail::get(wire, 16U) == 5U &&
           old::detail::get(wire, 20U) == 0U);
    const auto end = wire.size() - 4U;
    ensure(old::detail::get(wire, end) == old::detail::checksum(wire.first(end)));
    std::array<detail::RowSpec, 5U> rows{};
    std::array<std::size_t, 5U> sizes{};
    std::size_t next = 104U;
    for (std::size_t i = 0U; i < rows.size(); ++i) {
        const auto offset = 24U + 16U * i;
        const auto logical = static_cast<std::size_t>(old::detail::get(wire, offset));
        const auto stored = static_cast<std::size_t>(old::detail::get(wire, offset + 4U));
        const auto bits = old::detail::get(wire, offset + 8U);
        const auto mode = old::detail::get(wire, offset + 12U);
        ensure(logical <= 65536U && next <= end && stored <= end - next);
        ensure((mode == 0U && stored == logical && bits == 0U) ||
               (mode == 1U && logical > 0U && stored > 0U && stored < logical && bits >= 34U &&
                bits <= 112U * logical + 34U && stored == (bits + 7U) / 8U));
        sizes[i] = logical;
        rows[i] = {logical, stored, next, bits, mode};
        next += stored;
    }
    ensure(next == end);
    old::detail::geometry(n, count, sizes);
    f::Lanes lanes{};
    f::Work work{};
    work.lane_count = 5U;
    for (std::size_t i = 0U; i < rows.size(); ++i) {
        const auto& r = rows[i];
        const auto body = wire.subspan(r.offset, r.stored);
        if (r.mode == 1U) {
            lanes[i] = a::decode(body, r.bits, r.logical).bytes;
            ++work.arithmetic;
        } else {
            ensure(r.logical == 0U || !a::encode(body, r.logical - 1U));
            lanes[i].assign(body.begin(), body.end());
            ++work.raw;
        }
        ensure(lanes[i].size() == r.logical && lanes[i].capacity() <= r.logical);
        work.logical += r.logical;
        work.stored += r.stored;
    }
    auto dist = ps::decode(lanes[1U], lanes[2U], count);
    work.distance = dist.work;
    sp::Lanes original{std::move(lanes[0U]), std::move(dist.plane), std::move(lanes[3U]), std::move(lanes[4U])};
    auto plain = sp::decode_raw_lanes(n, count, original, n);
    ensure(plain.size() == n && plain.capacity() <= n && wire.size() == fixed + work.stored);
    return f::Restored{std::move(plain), work};
}
[[nodiscard]] inline std::optional<f::Candidate> phrase(View source, const sp::Plan& plan, std::size_t incumbent,
                                                        f::Admission admission) {
    old::detail::admission(source, incumbent, admission);
    ensure(admission.named_bytes >= named);
    if (fixed >= incumbent)
        return std::nullopt;
    auto result = [&] {
        auto original = sp::pack_raw_lanes(source, plan,
                                           sp::LaneAdmission{old::old_raw + sizeof(sp::Lanes), admission.verify_bytes});
        for (const auto& r : original)
            ensure(r.capacity() <= r.size());
        auto dist = ps::encode(original[1U], plan.phrases.size());
        f::Lanes lanes{std::move(original[0U]), std::move(dist.tags), std::move(dist.tail), std::move(original[2U]),
                       std::move(original[3U])};
        return detail::write(std::move(lanes), dist.work, source.size(), plan.phrases.size(), incumbent);
    }();
    if (result) {
        const auto plain = decode(result->body, admission.named_bytes);
        ensure(plain.work == result->work && std::ranges::equal(plain.bytes, source));
    }
    return result;
}
}  // namespace flitz::research::distance_tail_stripe_frame_oracle
