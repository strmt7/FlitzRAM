#pragma once

// Original private fixed recent-distance/class transform. No product format,
// default, corpus, device, timing, third-party implementation or rights claim.
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace flitz::research::distance_class {
using Bytes = std::vector<std::byte>;
using View = std::span<const std::byte>;
inline constexpr std::size_t kMaxCount = 16384U;
inline constexpr std::size_t kMaxTailBits = 15U * kMaxCount;
inline constexpr std::size_t kMaxTail = kMaxTailBits / 8U;
inline constexpr std::size_t kMaxPlane = 2U * kMaxCount;
static_assert(kMaxTail == 30720U && kMaxPlane == 32768U);

enum class Fault : std::uint8_t { extent, history, tag, tail, padding, canonical, capacity };
class Hold final : public std::runtime_error {
 public:
  explicit Hold(Fault why) : std::runtime_error("private distance-class refusal"), why_(why) {}
  [[nodiscard]] Fault why() const noexcept { return why_; }
 private:
  Fault why_;
};
inline void need(bool good, Fault why) {
  if (!good) {
    throw Hold(why);
  }
}
struct Work {
  std::size_t fresh{}, repeated{}, tail_bits{};
  bool operator==(const Work&) const = default;
};
struct Packed {
  Bytes tags, tail;
  Work work{};
};
struct Restored {
  Bytes plane;
  Work work{};
};

namespace detail {
struct History {
  std::array<std::uint32_t, 4U> distance{};
  std::size_t available = 0U;

  // Return the nearest exact prior phrase position, not a distinct-value
  // cache. A value of four is the fresh sentinel and never a repeat tag.
  [[nodiscard]] std::size_t nearest(std::uint32_t d) const {
    need(d >= 1U && d <= 65536U && available <= distance.size(), Fault::history);
    for (std::size_t k = 0U; k < available; ++k) {
      if (distance[k] == d) {
        return k;
      }
    }
    return distance.size();
  }
  [[nodiscard]] std::uint32_t prior(std::size_t k) const {
    need(k < available && available <= distance.size(), Fault::history);
    const auto d = distance[k];
    need(d >= 1U && d <= 65536U, Fault::history);
    return d;
  }
  void advance(std::uint32_t d) {
    need(d >= 1U && d <= 65536U && available <= distance.size(), Fault::history);
    for (std::size_t j = distance.size() - 1U; j != 0U; --j) {
      distance[j] = distance[j - 1U];
    }
    distance[0] = d;
    available = std::min(distance.size(), available + 1U);
  }
};

[[nodiscard]] inline std::uint32_t distance_at(View plane, std::size_t count, std::size_t i) {
  need(count <= kMaxCount && plane.size() == 2U * count && i < count, Fault::extent);
  const auto lo = std::to_integer<std::uint32_t>(plane[i]);
  const auto hi = std::to_integer<std::uint32_t>(plane[i + count]);
  return 1U + lo + (hi << 8U);
}
inline void put_distance(Bytes& plane, std::size_t count, std::size_t i, std::uint32_t d) {
  need(count <= kMaxCount && plane.size() == 2U * count && i < count &&
           d >= 1U && d <= 65536U,
       Fault::extent);
  const auto u = d - 1U;
  plane[i] = static_cast<std::byte>(u & 255U);
  plane[i + count] = static_cast<std::byte>(u >> 8U);
}
[[nodiscard]] inline std::uint32_t width(std::uint32_t u) {
  need(u <= 65535U, Fault::extent);
  std::uint32_t w = 0U;
  while (u != 0U) {
    u >>= 1U;
    ++w;
  }
  need(w <= 16U, Fault::extent);
  return w;
}
[[nodiscard]] inline std::size_t tail_bytes(std::size_t bits) {
  need(bits <= kMaxTailBits, Fault::tail);
  return bits / 8U + static_cast<std::size_t>(bits % 8U != 0U);
}
inline void add_bits(std::size_t& total, std::uint32_t w) {
  need(w <= 16U && total <= kMaxTailBits, Fault::tail);
  const auto extra = static_cast<std::size_t>(w == 0U ? 0U : w - 1U);
  need(extra <= kMaxTailBits - total, Fault::tail);
  total += extra;
}
[[nodiscard]] inline Bytes exact_bytes(std::size_t count, std::size_t cap) {
  need(count <= cap, Fault::extent);
  Bytes result(count, std::byte{0U});
  need(result.capacity() <= count, Fault::capacity);
  return result;
}
inline void write_bit(Bytes& tail, std::size_t extent, std::size_t& bit_pos, bool value) {
  need(bit_pos < extent && extent <= kMaxTailBits &&
           tail.size() == tail_bytes(extent),
       Fault::tail);
  const auto byte_pos = bit_pos / 8U;
  const auto shift = static_cast<unsigned>(7U - bit_pos % 8U);
  need(byte_pos < tail.size(), Fault::tail);
  if (value) {
    tail[byte_pos] |= static_cast<std::byte>(std::uint32_t{1U} << shift);
  }
  ++bit_pos;
}
[[nodiscard]] inline bool read_bit(View tail, std::size_t extent, std::size_t& bit_pos) {
  need(bit_pos < extent && extent <= kMaxTailBits &&
           tail.size() == tail_bytes(extent),
       Fault::tail);
  const auto byte_pos = bit_pos / 8U;
  const auto shift = static_cast<unsigned>(7U - bit_pos % 8U);
  need(byte_pos < tail.size(), Fault::tail);
  const auto result =
      (std::to_integer<std::uint32_t>(tail[byte_pos]) & (std::uint32_t{1U} << shift)) != 0U;
  ++bit_pos;
  return result;
}
inline void check_padding(View tail, std::size_t bits) {
  need(tail.size() == tail_bytes(bits), Fault::tail);
  const auto remainder = bits % 8U;
  if (remainder != 0U) {
    need(!tail.empty(), Fault::tail);
    const auto pad = static_cast<unsigned>(8U - remainder);
    const auto mask = (std::uint32_t{1U} << pad) - 1U;
    need((std::to_integer<std::uint32_t>(tail.back()) & mask) == 0U, Fault::padding);
  }
}
}  // namespace detail

[[nodiscard]] inline Packed encode(View plane, std::size_t count) {
  need(count <= kMaxCount && plane.size() == 2U * count, Fault::extent);
  auto tags = detail::exact_bytes(count, kMaxCount);
  Work work{};
  detail::History history{};
  for (std::size_t i = 0U; i < count; ++i) {
    const auto d = detail::distance_at(plane, count, i);
    const auto near = history.nearest(d);
    if (near != history.distance.size()) {
      tags[i] = static_cast<std::byte>(near);
      ++work.repeated;
    } else {
      const auto w = detail::width(d - 1U);
      tags[i] = static_cast<std::byte>(4U + w);
      detail::add_bits(work.tail_bits, w);
      ++work.fresh;
    }
    history.advance(d);
  }
  need(work.fresh + work.repeated == count &&
           work.tail_bits <= 15U * count,
       Fault::canonical);
  auto tail = detail::exact_bytes(detail::tail_bytes(work.tail_bits), kMaxTail);
  // Materialize the exact priced tail only after all tags and bit extent
  // are known. Recheck the history/width before each bit write.
  detail::History second{};
  std::size_t pos = 0U;
  for (std::size_t i = 0U; i < count; ++i) {
    const auto d = detail::distance_at(plane, count, i);
    const auto u = d - 1U;
    const auto near = second.nearest(d);
    const auto tag = std::to_integer<std::uint32_t>(tags[i]);
    if (near != second.distance.size()) {
      need(tag == near, Fault::canonical);
    } else {
      const auto w = detail::width(u);
      need(tag == 4U + w, Fault::canonical);
      for (std::uint32_t remaining = w == 0U ? 0U : w - 1U;
           remaining != 0U; --remaining) {
        const auto shift = remaining - 1U;
        detail::write_bit(tail, work.tail_bits, pos, ((u >> shift) & 1U) != 0U);
      }
    }
    second.advance(d);
  }
  need(pos == work.tail_bits, Fault::tail);
  detail::check_padding(tail, work.tail_bits);
  return Packed{std::move(tags), std::move(tail), work};
}

[[nodiscard]] inline Restored decode(View tags, View tail, std::size_t count) {
  need(count <= kMaxCount && tags.size() == count && tail.size() <= kMaxTail, Fault::extent);
  Work work{};
  // No distance-plane output allocation until complete tag and tail
  // geometry, history-position bounds and zero padding have been checked.
  for (std::size_t i = 0U; i < count; ++i) {
    const auto tag = std::to_integer<std::uint32_t>(tags[i]);
    need(tag <= 20U, Fault::tag);
    if (tag < 4U) {
      need(tag < i, Fault::history);
      ++work.repeated;
    } else {
      detail::add_bits(work.tail_bits, tag - 4U);
      ++work.fresh;
    }
  }
  need(work.fresh + work.repeated == count && work.tail_bits <= 15U * count, Fault::tail);
  detail::check_padding(tail, work.tail_bits);
  auto plane = detail::exact_bytes(2U * count, kMaxPlane);
  detail::History history{};
  std::size_t pos = 0U;
  for (std::size_t i = 0U; i < count; ++i) {
    const auto tag = std::to_integer<std::uint32_t>(tags[i]);
    std::uint32_t d = 0U;
    if (tag < 4U) {
      d = history.prior(tag);
      need(history.nearest(d) == tag, Fault::canonical);
    } else {
      const auto w = tag - 4U;
      need(w <= 16U, Fault::tag);
      auto u = w == 0U ? 0U : (std::uint32_t{1U} << (w - 1U));
      for (std::uint32_t remaining = w == 0U ? 0U : w - 1U;
           remaining != 0U; --remaining) {
        const auto shift = remaining - 1U;
        if (detail::read_bit(tail, work.tail_bits, pos)) {
          u |= std::uint32_t{1U} << shift;
        }
      }
      need(detail::width(u) == w, Fault::canonical);
      d = u + 1U;
      need(history.nearest(d) == history.distance.size(), Fault::canonical);
    }
    detail::put_distance(plane, count, i, d);
    history.advance(d);
  }
  need(pos == work.tail_bits, Fault::tail);
  const auto reproduced = encode(plane, count);
  need(reproduced.work == work &&
           std::ranges::equal(reproduced.tags, tags) && std::ranges::equal(reproduced.tail, tail),
       Fault::canonical);
  return Restored{std::move(plane), work};
}
}  // namespace flitz::research::distance_class
