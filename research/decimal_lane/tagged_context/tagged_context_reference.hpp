#pragma once

// Original bounded tagged higher-order T21-TH standalone reference.
// Reuses the original A interval and bit grammar, not its predictor state.
// No frame admission, product/default, physical device, or throughput claim.
#include "../adaptive_context/adaptive_context_reference.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::tagged_context {
namespace ac = adaptive_context;
using ac::Bytes;
using ac::Fault;
using ac::need;
using ac::View;
inline constexpr std::size_t kH3Slots = 65536U, kH5Slots = 32768U;
inline constexpr std::size_t kModelBytes = 1704952U;
struct Work {
    ac::Work coder{};
    std::array<std::uint32_t, 5U> rescales{};
    std::array<std::uint32_t, 2U> hits{}, cold{}, evictions{};
    bool operator==(const Work&) const = default;
};
struct Encoded {
    Bytes bytes;
    std::uint32_t bits{};
    Work work{};
};
struct Decoded {
    Bytes bytes;
    Work work{};
};
namespace detail {
using Count = ac::detail::Counts;
struct Tag {
    std::uint32_t lo{}, hi{};
    bool operator==(const Tag&) const = default;
};
struct Cell {
    Tag tag{};
    Count counts{};
};
static_assert(sizeof(Tag) == 8U && sizeof(Cell) == 12U);
struct Model {
    ac::detail::Predictor low{};
    std::array<Cell, kH3Slots> h3{};
    std::array<Cell, kH5Slots> h5{};
};
static_assert(sizeof(Model) == kModelBytes);
struct History {
    ac::detail::History low{};
    std::array<std::uint32_t, 5U> bytes{};
    std::uint32_t seen{};
    void advance(std::uint32_t octet) {
        need(octet <= 255U && seen <= 5U, Fault::model);
        for (std::size_t i = bytes.size() - 1U; i > 0U; --i)
            bytes[i] = bytes[i - 1U];
        bytes[0] = octet;
        seen = (std::min)(5U, seen + 1U);
        low.advance(octet);
    }
    [[nodiscard]] std::array<Tag, 2U> tags(std::uint32_t prefix) const {
        need(prefix > 0U && prefix <= 255U && seen <= 5U, Fault::model);
        const auto lo = bytes[0] | (bytes[1] << 8U) | (bytes[2] << 16U);
        return {{{lo, prefix | ((std::min)(seen, 3U) << 8U)},
                 {lo | (bytes[3] << 24U), bytes[4] | (prefix << 8U) | (seen << 16U)}}};
    }
};
[[nodiscard]] inline std::uint32_t hash(Tag tag, std::uint32_t seed) noexcept {
    auto x = tag.lo * std::uint32_t{2654435761U} + tag.hi * std::uint32_t{1597334677U} + seed;
    x ^= x >> 16U;
    x *= std::uint32_t{3812015801U};
    x ^= x >> 13U;
    return x;
}
[[nodiscard]] inline std::size_t slot(Tag tag, std::size_t bank) {
    need(bank <= 1U && tag.hi != 0U, Fault::model);
    return bank == 0U ? hash(tag, 0x54483331U) >> 16U : hash(tag, 0x54483531U) >> 17U;
}
[[nodiscard]] inline Count lookup(const Cell& cell, Tag tag) {
    need(tag.hi != 0U, Fault::model);
    return cell.tag == tag ? cell.counts : Count{};
}
inline void count(Count& c, bool bit, Work& w, std::size_t order) {
    need(order < w.rescales.size(), Fault::model);
    const auto before = w.coder.rescales;
    c.observe(bit, w.coder);
    need(w.coder.rescales >= before && w.coder.rescales - before <= 1U, Fault::model);
    w.rescales[order] += w.coder.rescales - before;
    need(w.rescales[order] <= 1026U, Fault::model);
}
inline void update_cell(Cell& c, Tag tag, bool bit, Work& w, std::size_t bank) {
    need(bank <= 1U && tag.hi != 0U, Fault::model);
    if (c.tag == tag) {
        ++w.hits[bank];
    } else {
        if (c.tag.hi == 0U)
            ++w.cold[bank];
        else
            ++w.evictions[bank];
        c.tag = tag;
        c.counts = Count{};
    }
    count(c.counts, bit, w, bank + 3U);
}
struct Observation {
    ac::detail::Indices base{};
    std::array<Tag, 2U> tags{};
    std::array<std::size_t, 2U> slots{};
    std::uint32_t f{};
};
[[nodiscard]] inline Observation predict(const Model& model, const History& home, std::uint32_t prefix) {
    Observation out{};
    out.base = ac::detail::indices(home.low, prefix);
    out.tags = home.tags(prefix);
    out.slots = {slot(out.tags[0], 0U), slot(out.tags[1], 1U)};
    need(out.slots[0] < kH3Slots && out.slots[1] < kH5Slots, Fault::model);
    const std::array<Count, 5U> c{model.low.order0[out.base.zero], model.low.order1[out.base.one],
                                  model.low.order2[out.base.two], lookup(model.h3[out.slots[0]], out.tags[0]),
                                  lookup(model.h5[out.slots[1]], out.tags[1])};
    constexpr std::array<std::uint32_t, 5U> caps{8U, 32U, 64U, 128U, 256U};
    std::uint32_t sum = 0U, weights = 0U;
    for (std::size_t j = 0; j < c.size(); ++j) {
        const auto q = c[j].probability();
        const auto weight = j == 0U ? 8U : (std::min)(caps[j], c[j].sum() - 2U);
        sum += weight * q;
        weights += weight;
    }
    need(weights >= 8U && weights <= 488U && sum >= weights && sum <= 1998360U, Fault::model);
    out.f = std::clamp(sum / weights, 1U, 4095U);
    return out;
}
inline void observe(Model& model, const Observation& o, bool bit, Work& w) {
    need(w.coder.decisions < 8U * ac::kMaxLogical && o.base.zero < 255U && o.base.one < 65535U && o.base.two < 65536U &&
             o.slots[0] < kH3Slots && o.slots[1] < kH5Slots,
         Fault::model);
    count(model.low.order0[o.base.zero], bit, w, 0U);
    count(model.low.order1[o.base.one], bit, w, 1U);
    count(model.low.order2[o.base.two], bit, w, 2U);
    update_cell(model.h3[o.slots[0]], o.tags[0], bit, w, 0U);
    update_cell(model.h5[o.slots[1]], o.tags[1], bit, w, 1U);
    ++w.coder.decisions;
}
inline void finish_work(const Work& w, std::size_t logical) {
    need(w.coder.decisions == 8U * logical && w.coder.renorm <= 14U * w.coder.decisions &&
             w.coder.deferred <= w.coder.renorm && w.coder.max_pending <= w.coder.deferred,
         Fault::model);
    std::uint32_t total = 0U;
    for (auto n : w.rescales) {
        need(n <= 1026U, Fault::model);
        total += n;
    }
    need(total <= 5130U && total == w.coder.rescales, Fault::model);
    for (std::size_t b = 0; b < 2U; ++b)
        need(w.hits[b] + w.cold[b] + w.evictions[b] == w.coder.decisions, Fault::model);
}
}  // namespace detail
[[nodiscard]] inline std::optional<Encoded> encode(View input, std::size_t cap) {
    need(input.size() <= ac::kMaxLogical && cap <= ac::kMaxWireBytes, Fault::extent);
    try {
        auto model = std::make_unique<detail::Model>();
        detail::History history{};
        ac::detail::Interval interval{};
        ac::detail::BitWriter writer(cap);
        Work work{};
        std::uint32_t pending = 0U;
        for (const auto item : input) {
            const auto octet = std::to_integer<std::uint32_t>(item);
            auto prefix = 1U;
            for (unsigned j = 0U; j < 8U; ++j) {
                const auto bit = ((octet >> (7U - j)) & 1U) != 0U;
                const auto o = detail::predict(*model, history, prefix);
                interval.select(interval.cut(o.f), bit);
                unsigned local = 0U;
                for (auto kind = interval.step(); kind != ac::detail::Interval::Step::done; kind = interval.step()) {
                    ac::detail::advance_renorm(work.coder, local);
                    if (kind == ac::detail::Interval::Step::pending)
                        ac::detail::defer(pending, work.coder);
                    else
                        ac::detail::emit(writer, kind == ac::detail::Interval::Step::one, pending);
                    interval.double_interval(kind);
                }
                need(interval.span() >= ac::kQuarter, Fault::interval);
                detail::observe(*model, o, bit, work);
                prefix = 2U * prefix + static_cast<std::uint32_t>(bit);
            }
            history.advance(octet);
        }
        need(pending <= work.coder.renorm && writer.bits() == work.coder.renorm - pending, Fault::bits);
        ++pending;
        ac::detail::emit(writer, interval.low >= ac::kQuarter, pending);
        for (unsigned j = 0U; j < 32U; ++j)
            writer.write(false);
        const auto bits = writer.bits();
        need(bits == work.coder.renorm + 34U, Fault::bits);
        detail::finish_work(work, input.size());
        return Encoded{std::move(writer).take(), bits, work};
    } catch (const ac::detail::Capacity&) {
        return std::nullopt;
    }
}
[[nodiscard]] inline std::optional<Encoded> strict_row(View input) {
    need(input.size() <= ac::kMaxLogical, Fault::extent);
    if (input.empty())
        return std::nullopt;
    return encode(input, input.size() - 1U);
}
[[nodiscard]] inline Decoded decode(View wire, std::uint32_t bits, std::size_t logical) {
    ac::detail::BitReader reader(wire, bits, logical);
    Bytes result(logical);
    need(result.capacity() <= logical, Fault::extent);
    Work work{};
    {
        auto model = std::make_unique<detail::Model>();
        detail::History history{};
        ac::detail::Interval interval{};
        std::uint32_t code = 0U, pending = 0U;
        for (unsigned j = 0U; j < 32U; ++j)
            code = 2U * code + static_cast<std::uint32_t>(reader.read());
        for (auto& octet : result) {
            auto prefix = 1U;
            for (unsigned j = 0U; j < 8U; ++j) {
                need(code >= interval.low && code <= interval.high, Fault::interval);
                const auto o = detail::predict(*model, history, prefix);
                const auto cut = interval.cut(o.f);
                const auto bit = code > cut;
                interval.select(cut, bit);
                unsigned local = 0U;
                for (auto kind = interval.step(); kind != ac::detail::Interval::Step::done; kind = interval.step()) {
                    ac::detail::advance_renorm(work.coder, local);
                    if (kind == ac::detail::Interval::Step::pending)
                        ac::detail::defer(pending, work.coder);
                    else
                        pending = 0U;
                    const auto bias = ac::detail::Interval::offset(kind);
                    need(code >= bias && code - bias < ac::kHalf, Fault::interval);
                    code = 2U * (code - bias) + static_cast<std::uint32_t>(reader.read());
                    interval.double_interval(kind);
                    need(code >= interval.low && code <= interval.high, Fault::interval);
                }
                need(interval.span() >= ac::kQuarter, Fault::interval);
                detail::observe(*model, o, bit, work);
                prefix = 2U * prefix + static_cast<std::uint32_t>(bit);
            }
            const auto value = prefix - 256U;
            need(value <= 255U, Fault::model);
            octet = static_cast<std::byte>(value);
            history.advance(value);
        }
        reader.finish(work.coder.renorm);
        detail::finish_work(work, logical);
    }
    const auto canonical = encode(result, wire.size());
    need(canonical.has_value() && canonical->bits == bits && canonical->work == work &&
             std::ranges::equal(canonical->bytes, wire),
         Fault::canonical);
    return {std::move(result), work};
}
}  // namespace flitz::research::tagged_context
