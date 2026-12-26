#pragma once

// Original private GPU-shaped adaptive probability CPU model. Reuses the
// exact prior stable tile sorter and ordered arithmetic emitter; no device,
// throughput, native allocation, product format/default or rights claim.
#include "adaptive_context_reference.hpp"
#include "tile_rank_order.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace flitz::research::adaptive_predictor_shape {
namespace ac = flitz::research::adaptive_context;
namespace tile = flitzzip::research::tile_rank_order;
using ac::View;
using Word = std::uint32_t;
using Words = std::vector<Word>;
using WordView = std::span<const Word>;

inline constexpr std::size_t kSlab = 8192U;
inline constexpr std::size_t kMaxSites = 8U * ac::kMaxLogical;
inline constexpr std::size_t kMaxSlabs = kMaxSites / kSlab;
inline constexpr std::size_t kNamed128 = 1139900U;
inline constexpr std::size_t kNamed256 = 1135804U;
inline constexpr Word kAbsent = std::numeric_limits<Word>::max();
static_assert(kMaxSites == 524288U && kMaxSlabs == 64U);

enum class Fault : std::uint8_t { geometry, key, permutation, counts, word, ledger, capacity };
class Hold final : public std::runtime_error {
 public:
  explicit Hold(Fault why) : std::runtime_error("private shaped predictor refusal"), why_(why) {}
  [[nodiscard]] Fault why() const noexcept { return why_; }
 private:
  Fault why_;
};
inline void need(bool good, Fault why) {
  if (!good) {
    throw Hold(why);
  }
}

struct Geometry {
  std::size_t logical{}, sites{}, width{}, slabs{}, maximum_slab{}, sorter_named{}, named{};
  bool operator==(const Geometry&) const = default;
};
[[nodiscard]] inline Geometry geometry(std::size_t n, std::size_t width,
                                       std::size_t budget = kNamed128) {
  need(n <= ac::kMaxLogical && (width == 128U || width == 256U), Fault::geometry);
  const auto sites = 8U * n;
  const auto slabs = sites / kSlab + static_cast<std::size_t>(sites % kSlab != 0U);
  const auto s = (std::min)(sites, kSlab);
  std::size_t sorter = 0U;
  if (s != 0U) {
    const auto t = s / width + static_cast<std::size_t>(s % width != 0U);
    const auto k = 16U * t;
    sorter = 22U * s + 8U * k + 192U;
    need(tile::geometry(s, width).named_bytes == sorter, Fault::geometry);
  }
  // Named device-shaped elements only: input uint per byte, packed model,
  // prior sorter, q0/q1/q2 and joined frequency, owner table, sticky status.
  const auto named = 4U * n + ac::kModelBytes + sorter + 20U * s + 4U;
  need(s <= kSlab && slabs <= kMaxSlabs && named <= budget &&
           named <= (width == 128U ? kNamed128 : kNamed256),
       Fault::geometry);
  return {n, sites, width, slabs, s, sorter, named};
}

enum class Order : std::uint8_t { zero, one, two };
struct KeySite {
  std::array<Word, 3U> key{};
  bool bit{};
};
[[nodiscard]] inline KeySite key_site(View input, std::size_t ordinal) {
  need(input.size() <= ac::kMaxLogical && ordinal < input.size() * 8U, Fault::key);
  const auto i = ordinal / 8U;
  const auto j = static_cast<unsigned>(ordinal % 8U);
  const auto x = std::to_integer<Word>(input[i]);
  const auto a = i >= 2U ? std::to_integer<Word>(input[i - 2U]) : 256U;
  const auto b = i >= 1U ? std::to_integer<Word>(input[i - 1U]) : 256U;
  const auto prefix = (Word{1U} << j) | (x >> (8U - j));
  need(prefix >= 1U && prefix <= 255U && a <= 256U && b <= 256U, Fault::key);
  const auto k0 = prefix - 1U;
  const auto k1 = b * 255U + k0;
  const auto full = (a * 257U + b) * 255U + k0;
  const auto mixed = static_cast<Word>(static_cast<std::uint64_t>(full) * 2654435761ULL);
  const auto k2 = mixed >> 16U;
  need(k0 < 255U && k1 < 65535U && full <= 16842494U && k2 < 65536U, Fault::key);
  return {{k0, k1, k2}, ((x >> (7U - j)) & 1U) != 0U};
}
[[nodiscard]] inline std::size_t order_index(Order order) {
  const auto v = static_cast<std::size_t>(order);
  need(v < 3U, Fault::key);
  return v;
}

namespace detail {
[[nodiscard]] inline Words exact_words(std::size_t n, Word initial = 0U) {
  need(n <= kSlab, Fault::geometry);
  Words out(n, initial);
  need(out.capacity() <= n, Fault::capacity);
  return out;
}
inline void slab_extent(View input, std::size_t begin, std::size_t n) {
  need(input.size() <= ac::kMaxLogical && begin % 8U == 0U &&
           n > 0U && n <= kSlab && n % 8U == 0U &&
           begin <= 8U * input.size() && n <= 8U * input.size() - begin,
       Fault::geometry);
}
[[nodiscard]] inline Word key_at(View input, std::size_t ordinal, Order order) {
  return key_site(input, ordinal).key[order_index(order)];
}
struct State {
  std::array<Word, 255U> zero{};
  std::array<Word, 65535U> one{};
  std::array<Word, 65536U> two{};
  State() {
    zero.fill(0x00010001U);
    one.fill(0x00010001U);
    two.fill(0x00010001U);
  }
  State(const State&) = delete;
  State& operator=(const State&) = delete;
  [[nodiscard]] std::span<Word> cells(Order order) {
    switch (order) {
      case Order::zero: return zero;
      case Order::one: return one;
      case Order::two: return two;
    }
    throw Hold(Fault::key);
  }
};
static_assert(sizeof(State) == ac::kModelBytes);

struct Pair {
  Word zero{}, one{};
  [[nodiscard]] Word sum() const noexcept { return zero + one; }
};
[[nodiscard]] inline Pair unpack(Word packed) {
  const Pair p{packed & 0xffffU, packed >> 16U};
  need(p.zero != 0U && p.one != 0U && p.sum() <= 1023U, Fault::counts);
  return p;
}
[[nodiscard]] inline Word pack(Pair p) {
  need(p.zero != 0U && p.one != 0U && p.sum() <= 1023U, Fault::counts);
  return p.zero | (p.one << 16U);
}
[[nodiscard]] inline Word weight(Pair p, Order order) {
  need(p.zero != 0U && p.one != 0U && p.sum() <= 1023U, Fault::counts);
  switch (order) {
    case Order::zero: return 8U;
    case Order::one: return (std::min)(32U, p.sum() - 2U);
    case Order::two: return (std::min)(64U, p.sum() - 2U);
  }
  throw Hold(Fault::key);
}
[[nodiscard]] inline Word make_word(Pair& p, bool bit, Order order) {
  need(p.zero != 0U && p.one != 0U && p.sum() <= 1023U, Fault::counts);
  const auto q = std::clamp(4096U * p.zero / p.sum(), 1U, 4095U);
  const auto w = weight(p, order);
  if (bit) {
    ++p.one;
  } else {
    ++p.zero;
  }
  bool rescaled = false;
  if (p.sum() == 1024U) {
    p.zero = (p.zero + 1U) / 2U;
    p.one = (p.one + 1U) / 2U;
    need(p.sum() <= 513U, Fault::counts);
    rescaled = true;
  }
  (void)pack(p);
  return q | (w << 12U) | (static_cast<Word>(rescaled) << 19U);
}

// This is a coarse source-model generation ledger, not proof of actual GPU
// event retirement. A known synchronous step is the only accepted successor;
// unknown, invalid or out-of-sequence state is permanently quarantined.
class SlabLedger final {
 public:
  explicit SlabLedger(std::size_t sites) : total_(sites) {
    need(sites <= kMaxSites && sites % 8U == 0U, Fault::geometry);
  }
  SlabLedger(const SlabLedger&) = delete;
  SlabLedger& operator=(const SlabLedger&) = delete;
  void start(std::size_t begin, std::size_t n, std::size_t generation) {
    gate(!active_ && next_ < total_ && begin == next_ &&
         n == (std::min)(kSlab, total_ - next_) && generation == generation_ + 1U &&
         generation <= kMaxSlabs);
    active_ = true;
    extent_ = n;
    generation_ = generation;
    step_ = 0U;
  }
  void mark(std::size_t generation, std::size_t step, bool known, bool passed) {
    gate(active_ && known && passed && generation == generation_ && step == step_ && step < 14U);
    ++step_;
    if (step_ == 14U) {
      next_ += extent_;
      extent_ = 0U;
      active_ = false;
    }
  }
  void complete() { gate(!active_ && next_ == total_); }
  [[nodiscard]] bool refused() const noexcept { return refused_; }
 private:
  void gate(bool ok) {
    if (!ok || refused_) {
      refused_ = true;
      throw Hold(Fault::ledger);
    }
  }
  std::size_t total_{}, next_{}, generation_{}, extent_{}, step_{};
  bool active_ = false, refused_ = false;
};

// Exact full permutation, key rederivation, stable same-key chronological
// ordinal and owner inverse. No state transition is allowed before this.
inline void validate_sorted(View input, std::size_t begin, Order order,
                            WordView key, WordView sorted) {
  const auto n = key.size();
  slab_extent(input, begin, n);
  need(sorted.size() == n, Fault::permutation);
  auto owners = exact_words(n, kAbsent);
  Word prior_key = 0U, prior_ordinal = 0U;
  for (std::size_t k = 0U; k < n; ++k) {
    const auto ordinal = sorted[k];
    need(ordinal < n && owners[ordinal] == kAbsent, Fault::permutation);
    const auto value = key[ordinal];
    need(value == key_at(input, begin + ordinal, order), Fault::key);
    if (k != 0U) {
      need(prior_key < value || (prior_key == value && prior_ordinal < ordinal),
           Fault::permutation);
    }
    owners[ordinal] = static_cast<Word>(k);
    prior_key = value;
    prior_ordinal = ordinal;
  }
  for (std::size_t k = 0U; k < n; ++k) {
    need(owners[k] < n && sorted[owners[k]] == k, Fault::permutation);
  }
}

[[nodiscard]] inline Words run_order(View input, std::size_t begin, std::size_t n,
                                     std::size_t width, Order order, State& state,
                                     SlabLedger& ledger, std::size_t generation) {
  slab_extent(input, begin, n);
  auto key = exact_words(n);
  auto sorted = exact_words(n);
  auto scratch = exact_words(n);
  const auto slot = 4U * order_index(order);
  for (std::size_t k = 0U; k < n; ++k) {
    key[k] = key_at(input, begin + k, order);
    sorted[k] = static_cast<Word>(k);
  }
  ledger.mark(generation, slot, true, true);
  {
    tile::Workspace workspace(n, width);
    workspace.stable_key(key, sorted, scratch, 0U);
  }
  ledger.mark(generation, slot + 1U, true, true);
  validate_sorted(input, begin, order, key, sorted);
  auto cells = state.cells(order);
  // All touched model cells admitted before any model write.
  for (std::size_t k = 0U; k < n; ++k) {
    const auto value = key[sorted[k]];
    need(value < cells.size(), Fault::counts);
    if (k == 0U || key[sorted[k - 1U]] != value) {
      (void)unpack(cells[value]);
    }
  }
  ledger.mark(generation, slot + 2U, true, true);
  auto words = exact_words(n);
  // One owner per sorted key run; other keys are independent. Local pair
  // is committed only at the end of its run. A failed lane is never reused.
  for (std::size_t start = 0U; start < n;) {
    const auto value = key[sorted[start]];
    auto pair = unpack(cells[value]);
    auto at = start;
    do {
      const auto ordinal = sorted[at];
      need(ordinal < n && words[ordinal] == 0U, Fault::permutation);
      words[ordinal] = make_word(pair, key_site(input, begin + ordinal).bit, order);
      ++at;
    } while (at < n && key[sorted[at]] == value);
    cells[value] = pack(pair);
    start = at;
  }
  need(std::ranges::all_of(words, [](Word x) { return x != 0U; }), Fault::permutation);
  ledger.mark(generation, slot + 3U, true, true);
  return words;
}

struct Join {
  Words frequency;
  std::uint32_t rescales{};
};
[[nodiscard]] inline Join join(const std::array<Words, 3U>& words) {
  const auto n = words[0].size();
  need(n > 0U && n <= kSlab && words[1].size() == n && words[2].size() == n, Fault::geometry);
  Join out{exact_words(n), 0U};
  for (std::size_t i = 0U; i < n; ++i) {
    std::array<Word, 3U> q{};
    std::array<Word, 3U> w{};
    for (std::size_t k = 0U; k < 3U; ++k) {
      const auto v = words[k][i];
      q[k] = v & 0xfffU;
      w[k] = (v >> 12U) & 127U;
      need((v >> 20U) == 0U && q[k] >= 1U && q[k] <= 4095U, Fault::word);
      out.rescales += (v >> 19U) & 1U;
    }
    need(w[0] == 8U && w[1] <= 32U && w[2] <= 64U, Fault::word);
    const auto numerator = 8U * q[0] + w[1] * q[1] + w[2] * q[2];
    const auto denominator = 8U + w[1] + w[2];
    need(numerator <= 425880U && denominator >= 8U && denominator <= 104U, Fault::word);
    out.frequency[i] = std::clamp(numerator / denominator, 1U, 4095U);
  }
  need(out.rescales <= 3U * n, Fault::word);
  return out;
}
}  // namespace detail

struct ShapeWork {
  std::size_t slabs{}, sorter_passes{}, logical_steps{}, observations{}, named{};
  bool operator==(const ShapeWork&) const = default;
};
struct Result {
  ac::Encoded stream;
  ShapeWork shape{};
};

// Closed synthetic CPU model. Observer is a test-only const view to compare
// each exact qWord, f0 and state generation with an independent scalar walk;
// nothing is returned until the complete bounded ordered stream terminates.
// Independent scalar/oracle and cold restoration are separate test gates.
template <class Observer>
[[nodiscard]] inline std::optional<Result> encode_checked(View input, std::size_t width,
                                                           std::size_t cap, Observer&& observer,
                                                           std::size_t budget = kNamed128) {
  const auto geom = geometry(input.size(), width, budget);
  need(cap <= ac::kMaxWireBytes, Fault::geometry);
  try {
    auto state = std::make_unique<detail::State>();
    detail::SlabLedger ledger(geom.sites);
    ac::detail::Interval interval{};
    ac::detail::BitWriter writer(cap);
    ac::Work work{};
    Word pending = 0U;
    ShapeWork shape{0U, 0U, 0U, 0U, geom.named};
    for (std::size_t begin = 0U; begin < geom.sites;) {
      const auto n = (std::min)(kSlab, geom.sites - begin);
      const auto generation = shape.slabs + 1U;
      ledger.start(begin, n, generation);
      std::array<Words, 3U> words{};
      for (std::size_t k = 0U; k < 3U; ++k) {
        words[k] = detail::run_order(input, begin, n, width,
                                     static_cast<Order>(k), *state, ledger, generation);
      }
      const auto joined = detail::join(words);
      ledger.mark(generation, 12U, true, true);
      observer(begin, std::as_const(words), std::as_const(joined), std::as_const(*state));
      need(work.rescales <= 3U * kMaxSites &&
               joined.rescales <= 3U * kMaxSites - work.rescales,
           Fault::counts);
      work.rescales += joined.rescales;
      for (std::size_t k = 0U; k < n; ++k) {
        const auto bit = key_site(input, begin + k).bit;
        interval.select(interval.cut(joined.frequency[k]), bit);
        unsigned steps = 0U;
        for (auto kind = interval.step(); kind != ac::detail::Interval::Step::done;
             kind = interval.step()) {
          ac::detail::advance_renorm(work, steps);
          if (kind == ac::detail::Interval::Step::pending) {
            ac::detail::defer(pending, work);
          } else {
            ac::detail::emit(writer, kind == ac::detail::Interval::Step::one, pending);
          }
          interval.double_interval(kind);
        }
        ac::need(interval.span() >= ac::kQuarter, ac::Fault::interval);
        ac::need(work.decisions < kMaxSites, ac::Fault::model);
        ++work.decisions;
      }
      ledger.mark(generation, 13U, true, true);
      ++shape.slabs;
      shape.sorter_passes += 15U;
      shape.logical_steps += 14U;
      shape.observations += 3U * n;
      begin += n;
    }
    ledger.complete();
    need(shape.slabs == geom.slabs && shape.observations == 3U * geom.sites &&
             work.decisions == geom.sites && shape.sorter_passes == 15U * geom.slabs &&
             shape.logical_steps == 14U * geom.slabs,
         Fault::ledger);
    ac::need(pending <= work.renorm && writer.bits() == work.renorm - pending, ac::Fault::bits);
    ++pending;
    ac::detail::emit(writer, interval.low >= ac::kQuarter, pending);
    for (unsigned j = 0U; j < 32U; ++j) {
      writer.write(false);
    }
    const auto count = writer.bits();
    ac::need(count == work.renorm + 34U, ac::Fault::bits);
    return Result{ac::Encoded{std::move(writer).take(), count, work}, shape};
  } catch (const ac::detail::Capacity&) {
    // All state is local and discarded. No partial stream or successor.
    return std::nullopt;
  }
}
}  // namespace flitz::research::adaptive_predictor_shape
