#include "distance_class_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
namespace d = flitz::research::distance_class;
namespace o = flitz::research::distance_class_oracle;
using d::Bytes;
using d::View;
using Values = std::vector<std::uint32_t>;

void check(bool good) {
  if (!good) {
    throw std::logic_error("fixed distance-class fixture refusal");
  }
}

[[nodiscard]] Bytes make_plane(const Values& input) {
  check(input.size() <= d::kMaxCount);
  Bytes p(input.size() * 2U);
  check(p.capacity() <= p.size());
  for (std::size_t i = 0U; i < input.size(); ++i) {
    check(input[i] >= 1U && input[i] <= 65536U);
    const auto u = input[i] - 1U;
    p[i] = static_cast<std::byte>(u % 256U);
    p[input.size() + i] = static_cast<std::byte>(u / 256U);
  }
  return p;
}
[[nodiscard]] Bytes tags(std::initializer_list<unsigned> in) {
  Bytes b;
  b.reserve(in.size());
  check(b.capacity() <= in.size());
  for (auto v : in) {
    check(v <= 255U);
    b.push_back(static_cast<std::byte>(v));
  }
  return b;
}
[[nodiscard]] unsigned nibble(char ch) {
  if (ch >= '0' && ch <= '9') {
    return static_cast<unsigned>(ch - '0');
  }
  check(ch >= 'a' && ch <= 'f');
  return static_cast<unsigned>(ch - 'a') + 10U;
}
[[nodiscard]] Bytes tail(std::string_view hex) {
  check(hex.size() % 2U == 0U);
  Bytes out(hex.size() / 2U);
  check(out.capacity() <= out.size());
  for (std::size_t i = 0U; i < out.size(); ++i) {
    out[i] = static_cast<std::byte>(16U * nibble(hex[2U * i]) + nibble(hex[2U * i + 1U]));
  }
  return out;
}

void parity(const Values& values) {
  const auto plane = make_plane(values);
  const auto a = d::encode(plane, values.size());
  const auto b = o::encode(plane, values.size());
  check(a.tags == b.tags && a.tail == b.tail && a.work == b.work &&
        a.work.fresh + a.work.repeated == values.size());
  const auto cold_a = d::decode(b.tags, b.tail, values.size());
  const auto cold_b = o::decode(a.tags, a.tail, values.size());
  check(cold_a.plane == plane && cold_b.plane == plane &&
        cold_a.work == a.work && cold_b.work == b.work);
}
void kat(const Values& values, const Bytes& expected_tags, const Bytes& expected_tail,
         std::size_t bits) {
  const auto plane = make_plane(values);
  const auto a = d::encode(plane, values.size());
  const auto b = o::encode(plane, values.size());
  const auto fresh = static_cast<std::size_t>(
      std::ranges::count_if(expected_tags, [](std::byte v) {
        return std::to_integer<unsigned>(v) >= 4U;
      }));
  check(expected_tags.size() == values.size() && fresh <= values.size());
  const d::Work expected{fresh, values.size() - fresh, bits};
  check(a.tags == expected_tags && b.tags == expected_tags &&
        a.tail == expected_tail && b.tail == expected_tail &&
        a.work == expected && b.work == expected);
  check(d::decode(expected_tags, expected_tail, values.size()).plane == plane &&
        o::decode(expected_tags, expected_tail, values.size()).plane == plane);
  parity(values);
}
void golden() {
  kat({}, {}, {}, 0U);
  kat({1U}, tags({4U}), {}, 0U);
  kat({2U, 3U, 4U, 5U, 8U, 9U, 16U, 17U, 255U, 256U, 257U, 32768U,
       32769U, 65535U, 65536U},
      tags({5U, 6U, 6U, 7U, 7U, 8U, 8U, 9U, 12U, 12U, 13U, 19U, 20U, 20U, 20U}),
      tail("4c70fdfc03fff0001fffbfff80"), 97U);
  kat({1U, 2U, 1U, 1U, 65536U, 2U, 65536U, 65535U},
      tags({4U, 5U, 1U, 0U, 20U, 3U, 1U, 20U}), tail("fffffff8"), 30U);
  kat({7U, 7U, 7U, 7U, 7U, 7U, 7U}, tags({7U, 0U, 0U, 0U, 0U, 0U, 0U}),
      tail("80"), 2U);
  kat({1U, 2U, 3U, 4U, 5U, 1U, 2U, 3U, 4U, 5U},
      tags({4U, 5U, 6U, 6U, 7U, 4U, 5U, 6U, 6U, 7U}), tail("44"), 8U);
  kat({1U, 2U, 1U, 3U, 1U, 2U, 3U, 1U},
      tags({4U, 5U, 1U, 6U, 1U, 3U, 2U, 2U}), tail("00"), 1U);
}

void generated() {
  constexpr std::array<std::size_t, 11U> counts{0U, 1U, 2U, 3U, 4U, 5U,
                                               7U, 16U, 63U, 1024U, 8192U};
  for (auto count : counts) {
    Values v(count);
    check(v.capacity() <= count);
    std::uint32_t state = 0x4ab6bc29U;
    for (std::size_t i = 0U; i < count; ++i) {
      // Fixed deterministic synthetic values; no model fit or corpus.
      state ^= state << 13U;
      state ^= state >> 17U;
      state ^= state << 5U;
      if (i > 0U && i % 4U == 0U) {
        v[i] = v[i - 1U];
      } else {
        v[i] = 1U + state % 65536U;
      }
    }
    parity(v);
  }
}
void maximum() {
  Values v(d::kMaxCount);
  check(v.capacity() <= d::kMaxCount);
  for (std::size_t i = 0U; i < v.size(); ++i) {
    // All fresh: the cycle has five distinct positions, outside the prior
    // four-position window. Every u has width16, so all 15 tail bits charge.
    v[i] = 32769U + static_cast<std::uint32_t>(i % 5U);
  }
  const auto plane = make_plane(v);
  const auto a = d::encode(plane, v.size());
  const auto b = o::encode(plane, v.size());
  check(a.tags == b.tags && a.tail == b.tail && a.work == b.work &&
        a.tags.size() == d::kMaxCount && a.tail.size() == d::kMaxTail &&
        a.work == d::Work{d::kMaxCount, 0U, d::kMaxTailBits} &&
        std::ranges::all_of(a.tags, [](std::byte value) {
          return value == std::byte{20U};
        }));
  check(d::decode(a.tags, a.tail, v.size()).plane == plane &&
        o::decode(a.tags, a.tail, v.size()).plane == plane);
}

void refuse_decode(View t, View x, std::size_t c, d::Fault fault) {
  bool a = false, b = false;
  try {
    (void)d::decode(t, x, c);
  } catch (const d::Hold& e) {
    a = e.why() == fault;
  }
  try {
    (void)o::decode(t, x, c);
  } catch (const o::Refusal&) {
    b = true;
  }
  check(a && b);
}
void refuse_encode(View plane, std::size_t c) {
  bool a = false, b = false;
  try {
    (void)d::encode(plane, c);
  } catch (const d::Hold& e) {
    a = e.why() == d::Fault::extent;
  }
  try {
    (void)o::encode(plane, c);
  } catch (const o::Refusal&) {
    b = true;
  }
  check(a && b);
}
void directed() {
  using F = d::Fault;
  refuse_decode(tags({21U}), {}, 1U, F::tag);
  refuse_decode(tags({0U}), {}, 1U, F::history);
  refuse_decode(tags({3U}), {}, 1U, F::history);
  refuse_decode(tags({7U, 0U, 1U}), tail("80"), 3U, F::canonical);
  refuse_decode(tags({7U, 7U}), tail("a0"), 2U, F::canonical);
  refuse_decode(tags({20U}), {}, 1U, F::tail);
  refuse_decode(tags({4U}), tail("00"), 1U, F::tail);
  refuse_decode(tags({6U}), tail("01"), 1U, F::padding);
  refuse_decode(tags({4U}), {}, 2U, F::extent);
  refuse_encode(tags({0U}), 1U);
  refuse_encode({}, d::kMaxCount + 1U);
  const Bytes too_large(d::kMaxTail + 1U, std::byte{0U});
  const Bytes maximum_tags(d::kMaxCount, std::byte{20U});
  refuse_decode(maximum_tags, too_large, d::kMaxCount, F::extent);
  refuse_decode(tags({4U, 5U, 3U}), {}, 3U, F::history);
  refuse_decode(tags({}), {}, d::kMaxCount + 1U, F::extent);
  refuse_decode(tags({4U}), {}, 0U, F::extent);
}
}  // namespace

int main() {
  unsigned phase = 1U;
  try {
    golden();
    phase = 2U;
    generated();
    phase = 3U;
    maximum();
    phase = 4U;
    directed();
    std::cout << "FLITZ_T21_D_DISTANCE_R1 golden=7 generated=11 maximum=1 "
                 "directed=15 nearest=YES canonical=YES oracle=YES tail_cap=30720 "
                 "source=NO device=NO\n";
    return 0;
  } catch (const std::exception&) {
    std::cerr << "FLITZ_T21_D_DISTANCE_R1 HOLD phase=" << phase << '\n';
    return 78;
  }
}
