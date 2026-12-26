#include "adaptive_predictor_gpu_shape.hpp"
#include "adaptive_context_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {
namespace g = flitz::research::adaptive_predictor_shape;
namespace ac = flitz::research::adaptive_context;
namespace ao = flitz::research::adaptive_oracle;
namespace tile = flitzzip::research::tile_rank_order;
using ac::Bytes;
using ac::View;
using g::Word;
using g::Words;

void check(bool good) {
  if (!good) {
    throw std::logic_error("fixed shaped predictor control");
  }
}
template <class Fn>
void refused(Fn&& fn, g::Fault fault) {
  bool caught = false;
  try {
    fn();
  } catch (const g::Hold& e) {
    caught = e.why() == fault;
  }
  check(caught);
}

[[nodiscard]] Word scalar_word(const ac::detail::Counts& c, Word weight) {
  return c.probability() | (weight << 12U) |
         (static_cast<Word>(c.sum() == 1023U) << 19U);
}
template <class Scalar, class Packed>
void compare_cells(const Scalar& scalar, const Packed& packed) {
  check(scalar.size() == packed.size());
  for (std::size_t i = 0U; i < scalar.size(); ++i) {
    const auto value = static_cast<Word>(scalar[i].zero) |
                       (static_cast<Word>(scalar[i].one) << 16U);
    check(packed[i] == value);
  }
}

// Independent chronological scalar model. It uses the original old scalar
// history, per-site probability and observation functions, not the shaped
// key extraction or sorted-state recurrence. Check every qWord, f0 and all
// packed count cells at every retired slab, not just final encoded length.
class ScalarCheck final {
 public:
  explicit ScalarCheck(View input)
      : input_(input), model_(std::make_unique<ac::detail::Predictor>()) {}
  void operator()(std::size_t begin, const std::array<Words, 3U>& words,
                  const g::detail::Join& joined, const g::detail::State& state) {
    const auto n = joined.frequency.size();
    check(begin == next_ && next_ <= input_.size() * 8U && n > 0U && n <= g::kSlab &&
          n <= input_.size() * 8U - next_ &&
          words[0].size() == n && words[1].size() == n && words[2].size() == n);
    const auto old_rescales = model_work_.rescales;
    for (std::size_t k = 0U; k < n; ++k) {
      const auto i = next_ / 8U;
      const auto j = static_cast<unsigned>(next_ % 8U);
      const auto x = std::to_integer<Word>(input_[i]);
      const auto bit = ((x >> (7U - j)) & 1U) != 0U;
      const auto idx = ac::detail::indices(history_, prefix_);
      const auto& z = model_->order0[idx.zero];
      const auto& a = model_->order1[idx.one];
      const auto& b = model_->order2[idx.two];
      check(words[0][k] == scalar_word(z, 8U) &&
            words[1][k] == scalar_word(a, (std::min)(32U, a.sum() - 2U)) &&
            words[2][k] == scalar_word(b, (std::min)(64U, b.sum() - 2U)) &&
            joined.frequency[k] == ac::detail::frequency(*model_, idx));
      ac::detail::observe(*model_, idx, bit, model_work_);
      prefix_ = 2U * prefix_ + static_cast<Word>(bit);
      ++next_;
      if (j == 7U) {
        history_.advance(x);
        prefix_ = 1U;
      }
    }
    check(joined.rescales == model_work_.rescales - old_rescales);
    compare_cells(model_->order0, state.zero);
    compare_cells(model_->order1, state.one);
    compare_cells(model_->order2, state.two);
    ++slabs_;
  }
  void finish(const g::Result& result) const {
    check(next_ == input_.size() * 8U &&
          slabs_ == result.shape.slabs &&
          result.stream.work.decisions == model_work_.decisions &&
          result.stream.work.rescales == model_work_.rescales);
  }
 private:
  View input_;
  std::unique_ptr<ac::detail::Predictor> model_;
  ac::detail::History history_{};
  ac::Work model_work_{};
  Word prefix_ = 1U;
  std::size_t next_{}, slabs_{};
};

enum class Pattern : std::uint8_t { zeros, ones, alternating, mixed, collision };
[[nodiscard]] Bytes fixture(std::size_t n, Pattern kind) {
  check(n <= ac::kMaxLogical);
  Bytes b(n);
  check(b.capacity() <= n);
  Word state = 0x7f4a7c15U;
  constexpr std::array<Word, 6U> pair_collision{0U, 0U, 73U, 129U, 146U, 222U};
  for (std::size_t i = 0U; i < n; ++i) {
    state ^= state << 13U;
    state ^= state >> 17U;
    state ^= state << 5U;
    Word x = 0U;
    switch (kind) {
      case Pattern::zeros: break;
      case Pattern::ones: x = 255U; break;
      case Pattern::alternating: x = i % 2U == 0U ? 0x55U : 0xaaU; break;
      case Pattern::mixed: x = state & 255U; break;
      case Pattern::collision: x = pair_collision[i % pair_collision.size()]; break;
    }
    b[i] = static_cast<std::byte>(x);
  }
  return b;
}
void parity(View input, std::size_t width) {
  const auto scalar = ac::encode(input, ac::kMaxWireBytes);
  const auto oracle = ao::encode(input, ac::kMaxWireBytes);
  check(scalar.has_value() && oracle.has_value() &&
        scalar->bytes == oracle->bytes && scalar->bits == oracle->bits &&
        scalar->work == oracle->work);
  ScalarCheck verify(input);
  const auto shape = g::encode_checked(input, width, ac::kMaxWireBytes, verify);
  check(shape.has_value());
  verify.finish(*shape);
  const auto geom = g::geometry(input.size(), width);
  check(shape->stream.bytes == scalar->bytes && shape->stream.bits == scalar->bits &&
        shape->stream.work == scalar->work &&
        shape->shape == g::ShapeWork{geom.slabs, geom.slabs * 15U, geom.slabs * 14U,
                                    geom.sites * 3U, geom.named});
  const auto cold_a = ac::decode(shape->stream.bytes, shape->stream.bits, input.size());
  const auto cold_b = ao::decode(shape->stream.bytes, shape->stream.bits, input.size());
  check(std::ranges::equal(cold_a.bytes, input) &&
        std::ranges::equal(cold_b.bytes, input) &&
        cold_a.work == shape->stream.work && cold_b.work == shape->stream.work);
}

void positive() {
  const auto a = g::geometry(65536U, 128U);
  const auto b = g::geometry(65536U, 256U);
  const auto z = g::geometry(0U, 128U);
  check(a == g::Geometry{65536U, 524288U, 128U, 64U, 8192U, 188608U, 1139900U});
  check(b == g::Geometry{65536U, 524288U, 256U, 64U, 8192U, 184512U, 1135804U});
  check(z == g::Geometry{0U, 0U, 128U, 0U, 0U, 0U, 525308U});
  const auto colliding = fixture(6U, Pattern::collision);
  const auto first = g::key_site(colliding, 16U);
  const auto second = g::key_site(colliding, 40U);
  check(first.key[0] == 0U && second.key[0] == 0U &&
        first.key[1] != second.key[1] && first.key[2] == 0U && second.key[2] == 0U);

  for (const auto width : {128U, 256U}) {
    parity(fixture(0U, Pattern::zeros), width);
    parity(fixture(1U, Pattern::ones), width);
    parity(fixture(1023U, Pattern::zeros), width);
    parity(fixture(1024U, Pattern::ones), width);
    parity(fixture(1025U, Pattern::alternating), width);
    parity(fixture(2049U, Pattern::mixed), width);
    parity(fixture(4097U, Pattern::collision), width);
    parity(fixture(65536U, Pattern::zeros), width);
  }
  // Exact probability extremes and the rounding rescale boundary.
  std::array<Words, 3U> qmax{{Words{4095U | (8U << 12U) | (1U << 19U)},
                              Words{4095U | (32U << 12U) | (1U << 19U)},
                              Words{4095U | (64U << 12U) | (1U << 19U)}}};
  const auto joined_max = g::detail::join(qmax);
  check(joined_max.frequency == Words{4095U} && joined_max.rescales == 3U);
  std::array<Words, 3U> qmin{{Words{1U | (8U << 12U)}, Words{1U}, Words{1U}}};
  const auto joined_min = g::detail::join(qmin);
  check(joined_min.frequency == Words{1U} && joined_min.rescales == 0U);
  g::detail::Pair p{1022U, 1U};
  const auto word = g::detail::make_word(p, false, g::Order::zero);
  check(p.zero == 512U && p.one == 1U && ((word >> 19U) & 1U) == 1U &&
        (word & 0xfffU) == 4091U);
}

void directed_geometry() {
  using F = g::Fault;
  refused([] { (void)g::geometry(65537U, 128U); }, F::geometry);
  refused([] { (void)g::geometry(1U, 64U); }, F::geometry);
  refused([] { (void)g::geometry(65536U, 128U, g::kNamed128 - 1U); }, F::geometry);
  refused([] { (void)g::geometry(65536U, 256U, g::kNamed256 - 1U); }, F::geometry);
  refused([] { (void)g::geometry(0U, 128U, ac::kModelBytes); }, F::geometry);
  refused([] { (void)g::key_site({}, 0U); }, F::key);
  const auto input = fixture(2U, Pattern::zeros);
  refused([&] { (void)g::key_site(input, 16U); }, F::key);
  refused([&] { (void)g::detail::key_at(input, 0U, static_cast<g::Order>(3U)); }, F::key);
}
void directed_order() {
  using F = g::Fault;
  const auto input = fixture(2U, Pattern::zeros);
  Words keys(16U), sorted(16U);
  for (std::size_t i = 0U; i < keys.size(); ++i) {
    keys[i] = g::key_site(input, i).key[0];
    sorted[i] = static_cast<Word>(i);
  }
  std::ranges::sort(sorted, [&](Word a, Word b) {
    return keys[a] < keys[b] || (keys[a] == keys[b] && a < b);
  });
  const auto validate = [&](g::WordView key, g::WordView order) {
    g::detail::validate_sorted(input, 0U, g::Order::zero, key, order);
  };
  validate(keys, sorted);
  refused([&] { validate(keys, g::WordView{sorted}.first(15U)); }, F::permutation);
  auto bad = sorted;
  bad[1] = bad[0];
  refused([&] { validate(keys, bad); }, F::permutation);
  bad = sorted;
  bad[0] = 16U;
  refused([&] { validate(keys, bad); }, F::permutation);
  auto wrong_key = keys;
  wrong_key[sorted[0]] = 254U;
  refused([&] { validate(wrong_key, sorted); }, F::key);
  bad = sorted;
  check(keys[bad[0]] == keys[bad[1]]);
  std::swap(bad[0], bad[1]);
  refused([&] { validate(keys, bad); }, F::permutation);
  bad = sorted;
  std::swap(bad[1], bad[2]);
  refused([&] { validate(keys, bad); }, F::permutation);
  refused([&] { g::detail::validate_sorted(input, 1U, g::Order::zero, keys, sorted); }, F::geometry);
}
void directed_words() {
  using F = g::Fault;
  const std::array<Words, 3U> good{{Words{1U | (8U << 12U)}, Words{2U}, Words{3U}}};
  auto bad = good;
  bad[2].clear();
  refused([&] { (void)g::detail::join(bad); }, F::geometry);
  bad = good;
  bad[1][0] = 0U;
  refused([&] { (void)g::detail::join(bad); }, F::word);
  bad = good;
  bad[2][0] |= 1U << 20U;
  refused([&] { (void)g::detail::join(bad); }, F::word);
  bad = good;
  bad[0][0] = 1U | (7U << 12U);
  refused([&] { (void)g::detail::join(bad); }, F::word);
  bad = good;
  bad[1][0] = 1U | (33U << 12U);
  refused([&] { (void)g::detail::join(bad); }, F::word);
  bad = good;
  bad[2][0] = 1U | (65U << 12U);
  refused([&] { (void)g::detail::join(bad); }, F::word);
  refused([] { (void)g::detail::unpack(0U); }, F::counts);
  refused([] { (void)g::detail::unpack(0x000103ffU); }, F::counts);
}
void directed_ledger() {
  using F = g::Fault;
  {
    g::detail::SlabLedger l(16U);
    refused([&] { l.start(8U, 8U, 1U); }, F::ledger);
    check(l.refused());
    refused([&] { l.start(0U, 16U, 1U); }, F::ledger);
  }
  {
    g::detail::SlabLedger l(16U);
    refused([&] { l.start(0U, 16U, 2U); }, F::ledger);
  }
  {
    g::detail::SlabLedger l(16U);
    refused([&] { l.start(0U, 8U, 1U); }, F::ledger);
  }
  {
    g::detail::SlabLedger l(16U);
    l.start(0U, 16U, 1U);
    refused([&] { l.mark(1U, 0U, false, true); }, F::ledger);
    check(l.refused());
    refused([&] { l.mark(1U, 0U, true, true); }, F::ledger);
  }
  {
    g::detail::SlabLedger l(16U);
    l.start(0U, 16U, 1U);
    refused([&] { l.mark(1U, 0U, true, false); }, F::ledger);
  }
  {
    g::detail::SlabLedger l(16U);
    l.start(0U, 16U, 1U);
    refused([&] { l.mark(1U, 1U, true, true); }, F::ledger);
  }
  {
    g::detail::SlabLedger l(16U);
    l.start(0U, 16U, 1U);
    refused([&] { l.complete(); }, F::ledger);
  }
  {
    g::detail::SlabLedger l(8192U + 8U);
    l.start(0U, 8192U, 1U);
    for (std::size_t s = 0U; s < 14U; ++s) {
      l.mark(1U, s, true, true);
    }
    l.start(8192U, 8U, 2U);
    refused([&] { l.mark(1U, 0U, true, true); }, F::ledger);
  }
}
void capacity() {
  const auto no_observer = [](std::size_t, const std::array<Words, 3U>&,
                              const g::detail::Join&, const g::detail::State&) {};
  const auto bytes = fixture(31U, Pattern::collision);
  const auto baseline = ac::encode(bytes, ac::kMaxWireBytes);
  check(baseline.has_value() && !baseline->bytes.empty());
  const auto cap = baseline->bytes.size() - 1U;
  for (const auto width : {128U, 256U}) {
    check(!g::encode_checked(bytes, width, cap, no_observer).has_value() &&
          !ac::encode(bytes, cap).has_value() && !ao::encode(bytes, cap).has_value());
  }
  check(!g::encode_checked({}, 128U, 0U, no_observer).has_value());
}
}  // namespace

int main() {
  unsigned phase = 1U;
  try {
    positive();
    phase = 2U;
    directed_geometry();
    phase = 3U;
    directed_order();
    phase = 4U;
    directed_words();
    phase = 5U;
    directed_ledger();
    phase = 6U;
    capacity();
    std::cout << "FLITZ_T21_A_GPU_SHAPED_R1 cases=16 widths=2 geometry=3 collision=1 "
                 "join=2 rescale=1 directed=33 cap=3 full_qword_state=YES "
                 "scalar_oracle_cold=YES GPU=NO source=NO\n";
    return 0;
  } catch (const std::exception&) {
    std::cerr << "FLITZ_T21_A_GPU_SHAPED_R1 HOLD phase=" << phase << '\n';
    return 78;
  }
}
