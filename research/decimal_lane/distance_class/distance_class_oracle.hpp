#pragma once

// Independent private distance-plane oracle. It uses direct prior ordinal
// access, integer width thresholds and separate byte/bit arithmetic. No
// function from the reference transform is invoked here.
#include "distance_class_reference.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>

namespace flitz::research::distance_class_oracle {
using distance_class::Bytes;
using distance_class::View;
using distance_class::Packed;
using distance_class::Restored;
using distance_class::Work;
class Refusal final : public std::runtime_error {
 public:
  Refusal() : std::runtime_error("independent distance-class refusal") {}
};
inline void ensure(bool good) {
  if (!good) {
    throw Refusal{};
  }
}
namespace detail {
inline constexpr std::size_t limit = 16384U;
inline constexpr std::size_t max_tail = 30720U;

[[nodiscard]] inline std::uint32_t raw_value(View p, std::size_t c, std::size_t i) {
  ensure(c <= limit && p.size() == c * 2U && i < c);
  return std::to_integer<std::uint32_t>(p[i]) +
         256U * std::to_integer<std::uint32_t>(p[c + i]);
}
[[nodiscard]] inline std::size_t nearest(View p, std::size_t c, std::size_t i, std::uint32_t u) {
  ensure(i < c && u < 65536U);
  for (std::size_t back = 1U; back <= 4U && back <= i; ++back) {
    if (raw_value(p, c, i - back) == u) {
      return back - 1U;
    }
  }
  return 4U;
}
[[nodiscard]] inline std::uint32_t rank(std::uint32_t u) {
  ensure(u < 65536U);
  std::uint32_t w = 0U;
  std::uint32_t bound = 1U;
  while (u >= bound) {
    bound *= 2U;
    ++w;
  }
  ensure(w <= 16U);
  return w;
}
[[nodiscard]] inline std::size_t ceiling(std::size_t bits) {
  ensure(bits <= 245760U);
  return (bits + 7U) / 8U;
}
[[nodiscard]] inline Bytes exact(std::size_t size, std::size_t cap) {
  ensure(size <= cap);
  Bytes b(size);
  ensure(b.size() == size && b.capacity() <= size);
  return b;
}
[[nodiscard]] inline std::uint32_t leading(std::uint32_t w) {
  ensure(w <= 16U);
  if (w == 0U) {
    return 0U;
  }
  std::uint32_t u = 1U;
  for (std::uint32_t k = 1U; k < w; ++k) {
    u *= 2U;
  }
  return u;
}
[[nodiscard]] inline std::uint32_t digit(View b, std::size_t pos) {
  ensure(pos < b.size() * 8U);
  auto value = std::to_integer<std::uint32_t>(b[pos / 8U]);
  for (std::size_t i = pos % 8U; i < 7U; ++i) {
    value /= 2U;
  }
  return value % 2U;
}
inline void set_digit(Bytes& b, std::size_t pos, std::uint32_t value) {
  ensure(pos < b.size() * 8U && value <= 1U && digit(b, pos) == 0U);
  std::uint32_t multiplier = 1U;
  for (std::size_t i = pos % 8U; i < 7U; ++i) {
    multiplier *= 2U;
  }
  auto next = std::to_integer<std::uint32_t>(b[pos / 8U]) + multiplier * value;
  ensure(next < 256U);
  b[pos / 8U] = static_cast<std::byte>(next);
}
inline void pad(View t, std::size_t bits) {
  ensure(t.size() == ceiling(bits));
  for (auto k = bits; k < 8U * t.size(); ++k) {
    ensure(digit(t, k) == 0U);
  }
}
}  // namespace detail

[[nodiscard]] inline Packed encode(View p, std::size_t c) {
  ensure(c <= detail::limit && p.size() == c * 2U);
  Packed out{detail::exact(c, detail::limit), {}, {}};
  for (std::size_t i = 0U; i < c; ++i) {
    const auto u = detail::raw_value(p, c, i);
    const auto recent = detail::nearest(p, c, i, u);
    if (recent < 4U) {
      out.tags[i] = static_cast<std::byte>(recent);
      ++out.work.repeated;
    } else {
      const auto w = detail::rank(u);
      out.tags[i] = static_cast<std::byte>(w + 4U);
      const auto extra = static_cast<std::size_t>(w > 0U ? w - 1U : 0U);
      ensure(out.work.tail_bits <= 245760U - extra);
      out.work.tail_bits += extra;
      ++out.work.fresh;
    }
  }
  ensure(out.work.fresh + out.work.repeated == c &&
         out.work.tail_bits <= c * 15U);
  out.tail = detail::exact(detail::ceiling(out.work.tail_bits), detail::max_tail);
  std::size_t at = 0U;
  for (std::size_t i = 0U; i < c; ++i) {
    const auto tag = std::to_integer<std::uint32_t>(out.tags[i]);
    if (tag < 4U) {
      continue;
    }
    const auto w = tag - 4U;
    if (w < 2U) {
      continue;
    }
    const auto u = detail::raw_value(p, c, i);
    const auto base = detail::leading(w);
    ensure(u >= base && u < 2U * base);
    auto tail_value = u - base;
    for (auto divisor = base / 2U; divisor > 0U; divisor /= 2U) {
      ensure(at < out.work.tail_bits);
      detail::set_digit(out.tail, at, tail_value / divisor);
      ++at;
      tail_value %= divisor;
    }
    ensure(tail_value == 0U);
  }
  ensure(at == out.work.tail_bits);
  detail::pad(out.tail, at);
  return out;
}

[[nodiscard]] inline Restored decode(View tags, View tail, std::size_t c) {
  ensure(c <= detail::limit && tags.size() == c && tail.size() <= detail::max_tail);
  Work work{};
  for (std::size_t i = 0U; i < c; ++i) {
    const auto tag = std::to_integer<std::uint32_t>(tags[i]);
    if (tag <= 3U) {
      ensure(static_cast<std::size_t>(tag) + 1U <= i);
      ++work.repeated;
    } else {
      ensure(tag <= 20U);
      const auto w = tag - 4U;
      const auto extra = static_cast<std::size_t>(w > 0U ? w - 1U : 0U);
      ensure(work.tail_bits <= 245760U - extra);
      work.tail_bits += extra;
      ++work.fresh;
    }
  }
  ensure(work.fresh + work.repeated == c && work.tail_bits <= c * 15U);
  detail::pad(tail, work.tail_bits);
  auto p = detail::exact(2U * c, 32768U);
  std::size_t at = 0U;
  for (std::size_t i = 0U; i < c; ++i) {
    const auto tag = std::to_integer<std::uint32_t>(tags[i]);
    std::uint32_t u = 0U;
    if (tag < 4U) {
      u = detail::raw_value(p, c, i - (static_cast<std::size_t>(tag) + 1U));
      ensure(detail::nearest(p, c, i, u) == tag);
    } else {
      const auto w = tag - 4U;
      if (w != 0U) {
        u = 1U;
        for (std::uint32_t k = 1U; k < w; ++k) {
          ensure(at < work.tail_bits);
          u = 2U * u + detail::digit(tail, at);
          ++at;
        }
      }
      ensure(u < 65536U && detail::rank(u) == w &&
             detail::nearest(p, c, i, u) == 4U);
    }
    p[i] = static_cast<std::byte>(u % 256U);
    p[c + i] = static_cast<std::byte>(u / 256U);
  }
  ensure(at == work.tail_bits);
  const auto canonical = encode(p, c);
  ensure(canonical.work == work &&
         std::ranges::equal(canonical.tags, tags) && std::ranges::equal(canonical.tail, tail));
  return Restored{std::move(p), work};
}
}  // namespace flitz::research::distance_class_oracle
