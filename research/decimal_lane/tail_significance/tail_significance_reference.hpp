#pragma once

// Original private significance-conditioned entropy lane over a fixed
// T21-P stripe. Geometry and bit exactness only; prior semantic distance
// validation and complete frame/cold source are separate. No format,
// default, corpus, product, GPU, timing or provider authority.
#include "../adaptive_context/adaptive_context_reference.hpp"
#include "../distance_tail_stripe/distance_tail_stripe.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <utility>

namespace flitz::research::tail_significance {
namespace ac = adaptive_context;
namespace stripe = distance_tail_stripe;
using ac::Bytes;
using ac::Fault;
using ac::Hold;
using ac::need;
using ac::View;
using ac::Work;
inline constexpr std::size_t kPlanes = 15U;
inline constexpr std::size_t kWidth = 17U;
inline constexpr std::size_t kContext = 3U;
inline constexpr std::size_t kCells = 2565U;
inline constexpr std::size_t kModelBytes = 10260U;
inline constexpr std::size_t kMaxSites = 245760U;
inline constexpr std::size_t kMaxTailBytes = 30720U;
inline constexpr std::uint32_t kMaxRenorm = 3440640U;
inline constexpr std::uint32_t kMaxBits = kMaxRenorm + 34U;
inline constexpr std::size_t kMaxWire = (kMaxBits + 7U) / 8U;
inline constexpr std::size_t kNoSite = kMaxSites;
static_assert(sizeof(std::size_t) <= 8U && kMaxWire == 430085U);
struct Joins {
    std::size_t lower{}, previous_only{};
    bool operator==(const Joins&) const = default;
};
struct Stream {
    Bytes bytes;
    std::uint32_t bits{};
    Work work{};
    Joins joins{};
};
struct Plain {
    Bytes bytes;
    Work work{};
    Joins joins{};
};
enum class RowMode : std::uint8_t { raw, conditioned };
struct Row {
    RowMode mode{};
    Bytes bytes;
    std::uint32_t bits{};
    Work work{};
    Joins joins{};
};

namespace detail {
using Counts = std::array<std::size_t, kPlanes>;
struct Schedule {
    Counts counts{};
    std::array<std::size_t, kPlanes + 1U> starts{};
    [[nodiscard]] std::size_t sites() const noexcept {
        return starts.back();
    }
};
static_assert(sizeof(Schedule) <= 248U);
[[nodiscard]] inline std::size_t low_width(std::size_t tag) {
    need(tag <= 20U, Fault::extent);
    return tag > 5U ? tag - 5U : 0U;
}
[[nodiscard]] inline Schedule schedule(View tags, std::size_t count) {
    need(count <= stripe::d::kMaxCount && tags.size() == count, Fault::extent);
    Schedule s{};
    for (std::size_t i = 0U; i < count; ++i) {
        const auto tag = std::to_integer<std::size_t>(tags[i]);
        need(tag <= 20U && (tag >= 4U || tag < i), Fault::extent);
        const auto low = low_width(tag);
        need(low <= kPlanes, Fault::extent);
        for (std::size_t p = 0U; p < low; ++p) {
            need(s.counts[p] < count, Fault::extent);
            ++s.counts[p];
        }
    }
    for (std::size_t p = 0U; p < kPlanes; ++p) {
        need(s.counts[p] <= kMaxSites - s.starts[p], Fault::extent);
        s.starts[p + 1U] = s.starts[p] + s.counts[p];
    }
    need(s.sites() <= kPlanes * count, Fault::extent);
    {
        // Prior exact P geometry is a separate source dependency. Compare the
        // newly derived schedule and release this temporary before returning.
        const auto old = stripe::detail::geometry(tags, count);
        need(old.counts == s.counts && old.work.tail_bits == s.sites(), Fault::canonical);
    }
    return s;
}
[[nodiscard]] inline std::size_t extent(std::size_t sites) {
    need(sites <= kMaxSites, Fault::extent);
    return (sites + 7U) / 8U;
}
inline void shape(View tail, std::size_t sites) {
    need(tail.size() == extent(sites) && tail.size() <= kMaxTailBytes, Fault::extent);
    for (auto k = sites; k < tail.size() * 8U; ++k) {
        need(!ac::detail::bit_at(tail, static_cast<std::uint32_t>(k)), Fault::padding);
    }
}
[[nodiscard]] inline bool bit_at(View tail, std::size_t sites, std::size_t at) {
    need(at < sites && tail.size() == extent(sites), Fault::bits);
    return ac::detail::bit_at(tail, static_cast<std::uint32_t>(at));
}
inline void write_bit(Bytes& tail, std::size_t sites, std::size_t at, bool bit) {
    need(at < sites && tail.size() == extent(sites) && !bit_at(tail, sites, at), Fault::bits);
    if (bit) {
        const auto mask = std::uint32_t{1U} << static_cast<unsigned>(7U - at % 8U);
        tail[at / 8U] |= static_cast<std::byte>(mask);
    }
}
template <class F> [[nodiscard]] inline Joins visit(View tags, const Schedule& s, F&& f) {
    Joins joins{};
    std::size_t total = 0U;
    for (std::size_t p = 0U; p < kPlanes; ++p) {
        std::size_t rank = 0U, prior = 0U, previous = 2U;
        for (const auto raw : tags) {
            const auto tag = std::to_integer<std::size_t>(raw);
            const auto low = low_width(tag);
            const bool earlier = p != 0U && low >= p;
            if (low > p) {
                const auto at = s.starts[p] + rank;
                need(rank < s.counts[p] && at == total && at < s.sites(), Fault::bits);
                auto lower = kNoSite;
                if (p != 0U) {
                    need(earlier && prior < s.counts[p - 1U], Fault::model);
                    lower = s.starts[p - 1U] + prior;
                    need(lower < s.starts[p] && lower < at, Fault::model);
                    ++joins.lower;
                }
                const auto bit = f(p, tag - 4U, previous, lower, at);
                previous = bit ? 1U : 0U;
                ++rank;
                ++total;
            } else if (earlier) {
                ++joins.previous_only;
            }
            if (earlier) {
                ++prior;
            }
        }
        need(rank == s.counts[p] && (p == 0U ? prior == 0U : prior == s.counts[p - 1U]), Fault::model);
    }
    need(total == s.sites() && joins.lower == s.sites() - s.counts[0U] &&
             joins.previous_only == s.counts[0U] - s.counts.back(),
         Fault::model);
    return joins;
}
struct Model {
    std::array<ac::detail::Counts, kPlanes> m0{};
    std::array<ac::detail::Counts, kPlanes * kWidth> m1{};
    std::array<ac::detail::Counts, kPlanes * kWidth * kContext * kContext> m2{};
};
static_assert(sizeof(Model) == kModelBytes &&
              kPlanes + kPlanes * kWidth + kPlanes * kWidth * kContext * kContext == kCells);
struct Index {
    std::size_t a, b, c;
};
[[nodiscard]] inline Index index(std::size_t p, std::size_t w, std::size_t previous, std::size_t lower) {
    need(p < kPlanes && w >= p + 2U && w <= 16U && previous < kContext && lower < kContext &&
             (p == 0U ? lower == 2U : lower < 2U),
         Fault::model);
    return {p, p * kWidth + w, ((p * kWidth + w) * kContext + previous) * kContext + lower};
}
[[nodiscard]] inline std::uint32_t frequency(const Model& m, Index i) {
    need(i.a < m.m0.size() && i.b < m.m1.size() && i.c < m.m2.size(), Fault::model);
    const auto& a = m.m0[i.a];
    const auto& b = m.m1[i.b];
    const auto& c = m.m2[i.c];
    const auto q0 = a.probability(), q1 = b.probability(), q2 = c.probability();
    const auto w1 = (std::min)(32U, b.sum() - 2U);
    const auto w2 = (std::min)(64U, c.sum() - 2U);
    const auto num = 8U * q0 + w1 * q1 + w2 * q2;
    need(num <= 425880U, Fault::model);
    return std::clamp(num / (8U + w1 + w2), 1U, 4095U);
}
inline void observe(Model& m, Index i, bool bit, Work& work, std::size_t sites) {
    need(i.a < m.m0.size() && i.b < m.m1.size() && i.c < m.m2.size() && work.decisions < sites, Fault::model);
    m.m0[i.a].observe(bit, work);
    m.m1[i.b].observe(bit, work);
    m.m2[i.c].observe(bit, work);
    ++work.decisions;
    need(work.rescales <= 1442U, Fault::model);
}
inline void work_exact(const Work& work, std::size_t sites) {
    need(work.decisions == sites && work.renorm <= 14U * sites && work.rescales <= 1442U, Fault::model);
}
}  // namespace detail

[[nodiscard]] inline std::optional<Stream> encode(View tags, View tail, std::size_t count, std::size_t cap) {
    const auto s = detail::schedule(tags, count);
    detail::shape(tail, s.sites());
    need(cap <= kMaxWire, Fault::extent);
    try {
        auto model = std::make_unique<detail::Model>();
        ac::detail::Interval interval{};
        ac::detail::BitWriter writer(cap);
        Work work{};
        std::uint32_t pending = 0U;
        const auto joins = detail::visit(
            tags, s, [&](std::size_t p, std::size_t w, std::size_t previous, std::size_t lower_pos, std::size_t at) {
                const auto lower =
                    lower_pos == kNoSite ? 2U : static_cast<std::size_t>(detail::bit_at(tail, s.sites(), lower_pos));
                const auto i = detail::index(p, w, previous, lower);
                const auto bit = detail::bit_at(tail, s.sites(), at);
                interval.select(interval.cut(detail::frequency(*model, i)), bit);
                unsigned steps = 0U;
                for (auto kind = interval.step(); kind != ac::detail::Interval::Step::done; kind = interval.step()) {
                    need(work.renorm < 14U * s.sites(), Fault::renorm);
                    ac::detail::advance_renorm(work, steps);
                    if (kind == ac::detail::Interval::Step::pending) {
                        ac::detail::defer(pending, work);
                    } else {
                        ac::detail::emit(writer, kind == ac::detail::Interval::Step::one, pending);
                    }
                    interval.double_interval(kind);
                }
                need(interval.span() >= ac::kQuarter, Fault::interval);
                detail::observe(*model, i, bit, work, s.sites());
                return bit;
            });
        detail::work_exact(work, s.sites());
        need(pending <= work.renorm && writer.bits() == work.renorm - pending, Fault::bits);
        ++pending;
        ac::detail::emit(writer, interval.low >= ac::kQuarter, pending);
        for (unsigned j = 0U; j < 32U; ++j) {
            writer.write(false);
        }
        const auto bits = writer.bits();
        need(bits == work.renorm + 34U && bits <= kMaxBits, Fault::bits);
        return Stream{std::move(writer).take(), bits, work, joins};
    } catch (const ac::detail::Capacity&) {
        return std::nullopt;
    }
}
[[nodiscard]] inline Plain decode(View tags, View wire, std::uint32_t bits, std::size_t count) {
    Plain result{};
    {
        const auto s = detail::schedule(tags, count);
        const auto extent = detail::extent(s.sites());
        need(bits >= 34U && bits <= 14U * s.sites() + 34U && wire.size() == (bits + 7U) / 8U && wire.size() <= kMaxWire,
             Fault::extent);
        ac::detail::BitReader reader(wire, bits, extent);
        result.bytes = Bytes(extent);
        need(result.bytes.capacity() <= extent, Fault::extent);
        auto model = std::make_unique<detail::Model>();
        ac::detail::Interval interval{};
        std::uint32_t code = 0U, pending = 0U;
        for (unsigned j = 0U; j < 32U; ++j) {
            code = 2U * code + static_cast<std::uint32_t>(reader.read());
        }
        result.joins = detail::visit(
            tags, s, [&](std::size_t p, std::size_t w, std::size_t previous, std::size_t lower_pos, std::size_t at) {
                need(code >= interval.low && code <= interval.high, Fault::interval);
                const auto lower = lower_pos == kNoSite
                                       ? 2U
                                       : static_cast<std::size_t>(detail::bit_at(result.bytes, s.sites(), lower_pos));
                const auto i = detail::index(p, w, previous, lower);
                const auto cut = interval.cut(detail::frequency(*model, i));
                const auto bit = code > cut;
                interval.select(cut, bit);
                unsigned steps = 0U;
                for (auto kind = interval.step(); kind != ac::detail::Interval::Step::done; kind = interval.step()) {
                    need(result.work.renorm < 14U * s.sites(), Fault::renorm);
                    ac::detail::advance_renorm(result.work, steps);
                    if (kind == ac::detail::Interval::Step::pending) {
                        ac::detail::defer(pending, result.work);
                    } else {
                        pending = 0U;
                    }
                    const auto bias = ac::detail::Interval::offset(kind);
                    need(code >= bias && code - bias < ac::kHalf, Fault::interval);
                    code = 2U * (code - bias) + static_cast<std::uint32_t>(reader.read());
                    interval.double_interval(kind);
                    need(code >= interval.low && code <= interval.high, Fault::interval);
                }
                need(interval.span() >= ac::kQuarter, Fault::interval);
                detail::observe(*model, i, bit, result.work, s.sites());
                detail::write_bit(result.bytes, s.sites(), at, bit);
                return bit;
            });
        detail::work_exact(result.work, s.sites());
        reader.finish(result.work.renorm);
        detail::shape(result.bytes, s.sites());
    }
    // Release schedule and model before allocating the canonical stream.
    const auto canonical = encode(tags, result.bytes, count, wire.size());
    need(canonical.has_value() && canonical->bits == bits && canonical->work == result.work &&
             canonical->joins == result.joins && std::ranges::equal(canonical->bytes, wire),
         Fault::canonical);
    return result;
}
[[nodiscard]] inline Row choose_row(View tags, View tail, std::size_t count) {
    const auto sites = detail::schedule(tags, count).sites();
    detail::shape(tail, sites);
    if (!tail.empty()) {
        auto candidate = encode(tags, tail, count, tail.size() - 1U);
        if (candidate.has_value()) {
            need(candidate->bytes.size() < tail.size(), Fault::canonical);
            return {RowMode::conditioned, std::move(candidate->bytes), candidate->bits, candidate->work,
                    candidate->joins};
        }
    }
    Bytes raw(tail.begin(), tail.end());
    need(raw.capacity() <= raw.size(), Fault::extent);
    return {RowMode::raw, std::move(raw), static_cast<std::uint32_t>(sites), {}, {}};
}
[[nodiscard]] inline Plain restore_row(View tags, View stored, std::size_t count, RowMode mode, std::uint32_t bits) {
    const auto sites = detail::schedule(tags, count).sites();
    if (mode == RowMode::raw) {
        need(bits == sites, Fault::extent);
        detail::shape(stored, sites);
        if (!stored.empty()) {
            need(!encode(tags, stored, count, stored.size() - 1U).has_value(), Fault::canonical);
        }
        Bytes raw(stored.begin(), stored.end());
        need(raw.capacity() <= raw.size(), Fault::extent);
        return {std::move(raw), {}, {}};
    }
    need(mode == RowMode::conditioned && stored.size() < detail::extent(sites), Fault::extent);
    return decode(tags, stored, bits, count);
}
}  // namespace flitz::research::tail_significance
