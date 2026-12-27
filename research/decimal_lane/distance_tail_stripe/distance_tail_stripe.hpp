#pragma once

// Original fixed absolute-LSB tail-plane permutation; no new phrase plan,
// product/default, device, timing or external format claim.
#include "../distance_class/distance_class_reference.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace flitz::research::distance_tail_stripe {
namespace d = distance_class;
using d::Bytes;
using d::Fault;
using d::Hold;
using d::need;
using d::View;
using d::Work;
inline constexpr std::size_t kPlanes = 15U;
using Counts = std::array<std::size_t, kPlanes>;
struct Packed {
    Bytes tags, tail;
    Work work{};
    Counts planes{};
};
struct Restored {
    Bytes plane;
    Work work{};
    Counts planes{};
};
namespace detail {
struct Geometry {
    Work work{};
    Counts counts{};
};
[[nodiscard]] inline Geometry geometry(View tags, std::size_t count) {
    need(count <= d::kMaxCount && tags.size() == count, Fault::extent);
    Geometry g{};
    // Count every eligible significance plane; no externally supplied offsets.
    for (std::size_t i = 0U; i < count; ++i) {
        const auto tag = std::to_integer<std::size_t>(tags[i]);
        need(tag <= 20U, Fault::tag);
        if (tag < 4U) {
            need(tag < i, Fault::history);
            ++g.work.repeated;
        } else {
            ++g.work.fresh;
            const auto width = tag - 4U;
            const auto low = width < 2U ? 0U : width - 1U;
            need(low <= kPlanes && low <= d::kMaxTailBits - g.work.tail_bits, Fault::tail);
            g.work.tail_bits += low;
            for (std::size_t p = 0U; p < low; ++p) {
                need(g.counts[p] < count, Fault::tail);
                ++g.counts[p];
            }
        }
    }
    std::size_t sum = 0U;
    for (const auto n : g.counts) {
        need(n <= count && n <= d::kMaxTailBits - sum, Fault::tail);
        sum += n;
    }
    need(g.work.fresh + g.work.repeated == count && sum == g.work.tail_bits && sum <= kPlanes * count, Fault::tail);
    return g;
}
[[nodiscard]] inline std::size_t extent(std::size_t bits) {
    need(bits <= d::kMaxTailBits, Fault::tail);
    return bits / 8U + static_cast<std::size_t>(bits % 8U != 0U);
}
inline void shape(View tail, std::size_t bits) {
    need(tail.size() == extent(bits) && tail.size() <= d::kMaxTail, Fault::tail);
    if (bits % 8U != 0U) {
        const auto pad = static_cast<unsigned>(8U - bits % 8U);
        const auto mask = (std::uint32_t{1U} << pad) - 1U;
        need((std::to_integer<std::uint32_t>(tail.back()) & mask) == 0U, Fault::padding);
    }
}
[[nodiscard]] inline bool bit(View tail, std::size_t bits, std::size_t pos) {
    need(pos < bits && tail.size() == extent(bits), Fault::tail);
    return (std::to_integer<std::uint32_t>(tail[pos / 8U]) &
            (std::uint32_t{1U} << static_cast<unsigned>(7U - pos % 8U))) != 0U;
}
inline void put(Bytes& tail, std::size_t bits, std::size_t pos, bool value) {
    need(pos < bits && tail.size() == extent(bits), Fault::tail);
    const auto mask = std::uint32_t{1U} << static_cast<unsigned>(7U - pos % 8U);
    need((std::to_integer<std::uint32_t>(tail[pos / 8U]) & mask) == 0U, Fault::tail);
    if (value) {
        tail[pos / 8U] |= static_cast<std::byte>(mask);
    }
}
[[nodiscard]] inline Bytes rearrange(View tags, View tail, const Geometry& g, bool inverse) {
    shape(tail, g.work.tail_bits);
    // Exactly one cursor and one end per plane; all bounds and source shape
    // are checked before allocating either direction's destination.
    Counts cursor{}, end{};
    std::size_t sum = 0U;
    for (std::size_t p = 0U; p < kPlanes; ++p) {
        cursor[p] = sum;
        need(g.counts[p] <= g.work.tail_bits - sum, Fault::tail);
        sum += g.counts[p];
        end[p] = sum;
    }
    need(sum == g.work.tail_bits, Fault::tail);
    Bytes result(extent(sum), std::byte{0U});
    need(result.capacity() <= result.size(), Fault::capacity);
    std::size_t seq = 0U;
    for (const auto b : tags) {
        const auto tag = std::to_integer<std::size_t>(b);
        if (tag < 6U) {
            continue;
        }
        const auto low = tag - 5U;
        need(low <= kPlanes, Fault::tag);
        for (auto k = low; k != 0U; --k) {
            const auto p = k - 1U;
            need(seq < sum && cursor[p] < end[p], Fault::tail);
            const auto stripe_pos = cursor[p]++;
            if (inverse) {
                put(result, sum, seq, bit(tail, sum, stripe_pos));
            } else {
                put(result, sum, stripe_pos, bit(tail, sum, seq));
            }
            ++seq;
        }
    }
    need(seq == sum && cursor == end, Fault::tail);
    shape(result, sum);
    return result;
}
}  // namespace detail

[[nodiscard]] inline Packed encode(View plane, std::size_t count) {
    // Existing distance grammar supplies exact canonical history and work.
    auto old = d::encode(plane, count);
    const auto g = detail::geometry(old.tags, count);
    need(g.work == old.work, Fault::canonical);
    auto stripe = detail::rearrange(old.tags, old.tail, g, false);
    return {std::move(old.tags), std::move(stripe), old.work, g.counts};
}
[[nodiscard]] inline Restored decode(View tags, View stripe, std::size_t count) {
    // No old tail or output plane allocated until exact geometry and padding.
    // Release the old-tail buffer and its geometry before the final reencode.
    d::Restored old{};
    {
        const auto g = detail::geometry(tags, count);
        auto tail = detail::rearrange(tags, stripe, g, true);
        old = d::decode(tags, tail, count);
        need(old.work == g.work, Fault::canonical);
    }
    auto canonical = encode(old.plane, count);
    {
        const auto g = detail::geometry(tags, count);
        need(g.work == canonical.work && canonical.planes == g.counts, Fault::canonical);
    }
    need(canonical.work == old.work && std::ranges::equal(canonical.tags, tags) &&
             std::ranges::equal(canonical.tail, stripe),
         Fault::canonical);
    return {std::move(old.plane), old.work, canonical.planes};
}
}  // namespace flitz::research::distance_tail_stripe
