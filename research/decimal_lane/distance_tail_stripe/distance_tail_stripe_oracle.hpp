#pragma once

// Independent significance-plane permutation oracle. Old semantic distance
// oracle and separate division/multiplication bit arithmetic, no call into
// the new reference encoder, geometry or inverse.
#include "distance_tail_stripe.hpp"
#include "../distance_class/distance_class_oracle.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>

namespace flitz::research::distance_tail_stripe_oracle {
namespace old = distance_class_oracle;
using distance_tail_stripe::Bytes;
using distance_tail_stripe::Counts;
using distance_tail_stripe::Packed;
using distance_tail_stripe::Restored;
using distance_tail_stripe::View;
using distance_tail_stripe::Work;
using old::ensure;
using old::Refusal;
namespace detail {
struct Info {
    Work work{};
    Counts count{};
};
[[nodiscard]] inline std::size_t extra(std::byte tag_value) {
    const auto tag = std::to_integer<std::size_t>(tag_value);
    ensure(tag <= 20U);
    return tag > 5U ? tag - 5U : 0U;
}
[[nodiscard]] inline Info info(View tags, std::size_t n) {
    ensure(n <= 16384U && tags.size() == n);
    Info v{};
    for (std::size_t i = 0U; i < n; ++i) {
        const auto tag = std::to_integer<std::size_t>(tags[i]);
        if (tag <= 3U) {
            ensure(tag + 1U <= i);
            ++v.work.repeated;
        } else {
            ++v.work.fresh;
            const auto count = extra(tags[i]);
            ensure(count <= 245760U - v.work.tail_bits);
            v.work.tail_bits += count;
        }
    }
    std::size_t sum = 0U;
    for (std::size_t p = 0U; p < v.count.size(); ++p) {
        for (const auto tag : tags) {
            if (extra(tag) > p) {
                ++v.count[p];
            }
        }
        ensure(v.count[p] <= n && v.count[p] <= 245760U - sum);
        sum += v.count[p];
    }
    ensure(v.work.fresh + v.work.repeated == n && sum == v.work.tail_bits && sum <= 15U * n);
    return v;
}
[[nodiscard]] inline std::size_t bytes(std::size_t bits) {
    ensure(bits <= 245760U);
    return (bits + 7U) / 8U;
}
[[nodiscard]] inline unsigned digit(View tail, std::size_t at) {
    ensure(at < tail.size() * 8U);
    auto v = std::to_integer<unsigned>(tail[at / 8U]);
    for (std::size_t shift = at % 8U; shift < 7U; ++shift) {
        v /= 2U;
    }
    return v % 2U;
}
inline void place(Bytes& tail, std::size_t at, unsigned value) {
    ensure(at < tail.size() * 8U && value < 2U && digit(tail, at) == 0U);
    unsigned weight = 1U;
    for (std::size_t shift = at % 8U; shift < 7U; ++shift) {
        weight *= 2U;
    }
    const auto sum = std::to_integer<unsigned>(tail[at / 8U]) + value * weight;
    ensure(sum < 256U);
    tail[at / 8U] = static_cast<std::byte>(sum);
}
inline void padding(View tail, std::size_t bits) {
    ensure(tail.size() == bytes(bits) && tail.size() <= 30720U);
    for (auto k = bits; k < tail.size() * 8U; ++k) {
        ensure(digit(tail, k) == 0U);
    }
}
[[nodiscard]] inline Bytes convert(View tags, View tail, const Info& v, bool inverse) {
    const auto bits = v.work.tail_bits;
    padding(tail, bits);
    Bytes result(bytes(bits));
    ensure(result.capacity() <= result.size());
    // Plane-major scan, independently deriving the sequential old bit prefix
    // from zero for each significance instead of using reference cursors.
    std::size_t packed = 0U;
    for (std::size_t p = 0U; p < v.count.size(); ++p) {
        std::size_t prior = 0U;
        const auto first = packed;
        for (const auto tag : tags) {
            const auto low = extra(tag);
            ensure(low <= bits - prior);
            if (low > p) {
                const auto seq = prior + low - 1U - p;
                ensure(seq < bits && packed < bits);
                if (inverse) {
                    place(result, seq, digit(tail, packed));
                } else {
                    place(result, packed, digit(tail, seq));
                }
                ++packed;
            }
            prior += low;
        }
        ensure(prior == bits && packed - first == v.count[p]);
    }
    ensure(packed == bits);
    padding(result, bits);
    return result;
}
}  // namespace detail

[[nodiscard]] inline Packed encode(View plane, std::size_t n) {
    auto packed = old::encode(plane, n);
    const auto v = detail::info(packed.tags, n);
    ensure(v.work == packed.work);
    auto striped = detail::convert(packed.tags, packed.tail, v, false);
    return {std::move(packed.tags), std::move(striped), packed.work, v.count};
}
[[nodiscard]] inline Restored decode(View tags, View striped, std::size_t n) {
    distance_class::Restored recovered{};
    {
        const auto v = detail::info(tags, n);
        auto tail = detail::convert(tags, striped, v, true);
        recovered = old::decode(tags, tail, n);
        ensure(v.work == recovered.work);
    }
    const auto again = encode(recovered.plane, n);
    {
        const auto v = detail::info(tags, n);
        ensure(v.count == again.planes && v.work == again.work);
    }
    ensure(again.work == recovered.work && std::ranges::equal(again.tags, tags) &&
           std::ranges::equal(again.tail, striped));
    return {std::move(recovered.plane), recovered.work, again.planes};
}
}  // namespace flitz::research::distance_tail_stripe_oracle
