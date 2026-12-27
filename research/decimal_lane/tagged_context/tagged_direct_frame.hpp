#pragma once

// Original distinct T21-TH bounded direct-only research carrier.
// No product/default, native device, or new row-model semantics.
#include "tagged_context_reference.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::tagged_direct_frame {
namespace tc = tagged_context;
namespace ac = adaptive_context;
using ac::Bytes;
using ac::Fault;
using ac::need;
using ac::View;
inline constexpr std::array<std::byte, 8U> kMagic{std::byte{'F'}, std::byte{'Z'}, std::byte{'T'}, std::byte{'2'},
                                                  std::byte{'1'}, std::byte{'T'}, std::byte{'H'}, std::byte{'1'}};
inline constexpr std::size_t kHeader = 24U, kDescriptor = 16U, kTrailer = 4U;
inline constexpr std::size_t kPayload = kHeader + kDescriptor, kFixed = kPayload + kTrailer;
inline constexpr std::size_t kNamed = tc::kModelBytes + 4U * ac::kMaxLogical;
static_assert(kFixed == 44U && kNamed == 1967096U);
struct Admission {
    std::size_t named_bytes{}, body_cap{};
};
struct Work {
    std::size_t rows{}, arithmetic{}, logical{}, stored{};
    std::uint32_t bits{};
    tc::Work predictor{};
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
[[nodiscard]] constexpr std::array<std::uint32_t, 16U> crc_table() noexcept {
    std::array<std::uint32_t, 16U> values{};
    for (std::size_t i = 0U; i < values.size(); ++i) {
        auto word = static_cast<std::uint32_t>(i);
        for (unsigned bit = 0U; bit < 4U; ++bit)
            word = (word >> 1U) ^ ((word & 1U) != 0U ? 0x82f63b78U : 0U);
        values[i] = word;
    }
    return values;
}
inline constexpr auto kCrcTable = crc_table();
[[nodiscard]] inline std::uint32_t checksum(View body) noexcept {
    auto state = std::uint32_t{0xffffffffU};
    for (auto item : body) {
        state ^= std::to_integer<std::uint32_t>(item);
        state = (state >> 4U) ^ kCrcTable[state & 15U];
        state = (state >> 4U) ^ kCrcTable[state & 15U];
    }
    return ~state;
}
[[nodiscard]] inline std::uint32_t get(View wire, std::size_t at) {
    need(at <= wire.size() && wire.size() - at >= 4U, Fault::frame);
    std::uint32_t value = 0U;
    for (unsigned i = 0U; i < 4U; ++i)
        value |= std::to_integer<std::uint32_t>(wire[at + i]) << (8U * i);
    return value;
}
inline void put(std::span<std::byte> wire, std::size_t at, std::uint32_t value) {
    need(at <= wire.size() && wire.size() - at >= 4U, Fault::frame);
    for (unsigned i = 0U; i < 4U; ++i)
        wire[at + i] = static_cast<std::byte>((value >> (8U * i)) & 255U);
}
inline void geometry(std::size_t n, std::size_t stored, std::uint32_t bits, std::size_t extent) {
    need(n > 0U && n <= ac::kMaxLogical && stored > 0U && stored < n, Fault::frame);
    need(bits >= 34U && bits <= 112U * n + 34U && (static_cast<std::size_t>(bits) + 7U) / 8U == stored &&
             extent == kFixed + stored && extent < n,
         Fault::frame);
}
[[nodiscard]] inline Work work(std::size_t n, std::size_t stored, std::uint32_t bits, const tc::Work& predictor) {
    return {1U, 1U, n, stored, bits, predictor};
}
}  // namespace detail
[[nodiscard]] inline Restored decode(View wire, std::size_t named) {
    // All envelope, CRC and extent checks precede any decoded/model allocation.
    need(named >= kNamed, Fault::extent);
    need(wire.size() > kFixed && wire.size() < ac::kMaxLogical && std::ranges::equal(wire.first(kMagic.size()), kMagic),
         Fault::frame);
    const auto n = detail::get(wire, 8U);
    need(detail::get(wire, 12U) == 0U && detail::get(wire, 16U) == 1U && detail::get(wire, 20U) == 0U &&
             detail::get(wire, 24U) == n && detail::get(wire, 36U) == 1U,
         Fault::frame);
    const auto stored = detail::get(wire, 28U), bits = detail::get(wire, 32U);
    detail::geometry(n, stored, bits, wire.size());
    need(detail::get(wire, wire.size() - kTrailer) == detail::checksum(wire.first(wire.size() - kTrailer)),
         Fault::frame);
    auto restored = tc::decode(wire.subspan(kPayload, stored), bits, n);
    need(restored.bytes.size() == n, Fault::canonical);
    return {std::move(restored.bytes), detail::work(n, stored, bits, restored.work)};
}
[[nodiscard]] inline std::optional<Candidate> encode(View input, std::size_t incumbent, Admission admitted) {
    need(input.size() > 0U && input.size() <= ac::kMaxLogical && incumbent > 0U && incumbent <= input.size() &&
             admitted.named_bytes >= kNamed && incumbent <= admitted.body_cap && admitted.body_cap <= ac::kMaxLogical,
         Fault::extent);
    if (incumbent <= kFixed)
        return std::nullopt;
    const auto row = tc::encode(input, incumbent - kFixed - 1U);
    if (!row)
        return std::nullopt;
    const auto extent = kFixed + row->bytes.size();
    detail::geometry(input.size(), row->bytes.size(), row->bits, extent);
    need(extent < incumbent, Fault::frame);
    Bytes body(extent, std::byte{0U});
    need(body.capacity() <= extent, Fault::extent);
    std::ranges::copy(kMagic, body.begin());
    detail::put(body, 8U, static_cast<std::uint32_t>(input.size()));
    detail::put(body, 12U, 0U);
    detail::put(body, 16U, 1U);
    detail::put(body, 20U, 0U);
    detail::put(body, 24U, static_cast<std::uint32_t>(input.size()));
    detail::put(body, 28U, static_cast<std::uint32_t>(row->bytes.size()));
    detail::put(body, 32U, row->bits);
    detail::put(body, 36U, 1U);
    std::ranges::copy(row->bytes, body.begin() + static_cast<std::ptrdiff_t>(kPayload));
    detail::put(body, extent - kTrailer, detail::checksum(View(body).first(extent - kTrailer)));
    const auto observed = detail::work(input.size(), row->bytes.size(), row->bits, row->work);
    const auto cold = decode(body, admitted.named_bytes);
    need(cold.work == observed && std::ranges::equal(cold.bytes, input), Fault::canonical);
    return Candidate{std::move(body), observed};
}
}  // namespace flitz::research::tagged_direct_frame
