#pragma once

// Original private T21-SL semantic literal lane research. Existing A integer
// recurrence and ZIP lane grammar are exact reference dependencies. No product
// frame/default, corpus, GPU execution, device or third-party title claim.
#include "../adaptive_context/adaptive_context_reference.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace flitz::research::semantic_literal {
namespace a = adaptive_context;
using a::Bytes;
using a::View;
inline constexpr std::size_t kMaxLogical = 65536U;
inline constexpr std::size_t kMaxMatch = 65535U;
inline constexpr std::size_t kMinMatch = 4U;
inline constexpr std::size_t kNamedBytes = 722935U;

enum class Fault : std::uint8_t { geometry, control, match, source, admission, frame, canonical };
class Hold final : public std::runtime_error {
  public:
    explicit Hold(Fault why) : std::runtime_error("private semantic literal refusal"), why_(why) {}
    [[nodiscard]] Fault why() const noexcept {
        return why_;
    }

  private:
    Fault why_;
};
inline void need(bool good, Fault why) {
    if (!good)
        throw Hold(why);
}
struct Schedule {
    std::size_t logical{}, matches{}, literals{};
    View control{}, distance{}, length{};
};
struct Work {
    a::Work model{};
    std::uint32_t literal_decisions{}, matched_decisions{};
    bool operator==(const Work&) const = default;
};
struct Encoded {
    Bytes bytes;
    std::uint32_t bits{};
    Work work{};
};
enum class Mode : std::uint8_t { raw, semantic };
struct Row {
    Bytes bytes;
    std::uint32_t bits{};
    Mode mode{};
};
namespace detail {
[[nodiscard]] inline std::size_t varint(View data, std::size_t& at) {
    const auto start = at;
    auto value = std::size_t{0U};
    for (unsigned shift = 0U; shift <= 14U; shift += 7U) {
        need(at < data.size(), Fault::control);
        const auto b = std::to_integer<unsigned>(data[at++]);
        value |= static_cast<std::size_t>(b & 127U) << shift;
        if ((b & 128U) == 0U) {
            const auto width = value < 128U ? 1U : value < 16384U ? 2U : 3U;
            need(value <= kMaxLogical && at - start == width, Fault::control);
            return value;
        }
    }
    throw Hold(Fault::control);
}
[[nodiscard]] inline std::size_t plane(View data, std::size_t c, std::size_t i) {
    need(i < c && data.size() == 2U * c, Fault::geometry);
    return std::to_integer<std::size_t>(data[i]) | (std::to_integer<std::size_t>(data[i + c]) << 8U);
}
inline void geometry(const Schedule& s) {
    need(s.logical != 0U && s.logical <= kMaxLogical && s.matches <= s.logical / kMinMatch, Fault::geometry);
    need(s.literals != 0U && s.literals <= s.logical - kMinMatch * s.matches && s.control.size() >= s.matches + 1U &&
             s.control.size() <= 3U * (s.matches + 1U) && s.distance.size() == 2U * s.matches &&
             s.length.size() == 2U * s.matches,
         Fault::geometry);
    const auto bound = s.logical + 3U * s.matches + 3U;
    std::size_t total = 0U;
    for (auto extent : {s.control.size(), s.distance.size(), s.length.size(), s.literals}) {
        need(extent <= kMaxLogical && extent <= bound - total, Fault::geometry);
        total += extent;
    }
}
template <class Literal, class Match> inline void walk(const Schedule& s, Literal literal, Match match) {
    geometry(s);
    std::size_t cursor = 0U, output = 0U, raw = 0U;
    for (std::size_t i = 0U; i <= s.matches; ++i) {
        const auto run = varint(s.control, cursor);
        need(run <= s.logical - output && run <= s.literals - raw, Fault::control);
        for (std::size_t j = 0U; j < run; ++j)
            literal(output + j, raw + j);
        output += run;
        raw += run;
        if (i == s.matches)
            break;
        const auto distance = 1U + plane(s.distance, s.matches, i);
        const auto length = kMinMatch + plane(s.length, s.matches, i);
        need(distance <= (std::min)(output, kMaxMatch) && length <= (std::min)(s.logical - output, kMaxMatch),
             Fault::match);
        for (std::size_t j = 0U; j < length; ++j)
            match(output + j, output + j - distance);
        output += length;
    }
    need(output == s.logical && raw == s.literals && cursor == s.control.size(), Fault::control);
}
inline void validate(const Schedule& s) {
    walk(s, [](std::size_t, std::size_t) {}, [](std::size_t, std::size_t) {});
}
inline void validate_source(const Schedule& s, View source) {
    need(source.size() == s.logical, Fault::source);
    walk(
        s, [](std::size_t, std::size_t) {},
        [&](std::size_t out, std::size_t earlier) { need(source[out] == source[earlier], Fault::source); });
}
inline void finish_work(const Schedule& s, const Work& w) {
    need(w.model.decisions == 8U * s.logical && w.literal_decisions == 8U * s.literals &&
             w.matched_decisions == 8U * (s.logical - s.literals) && w.model.renorm <= 112U * s.literals &&
             w.model.deferred <= w.model.renorm && w.model.rescales <= 3U * w.model.decisions,
         Fault::frame);
}
[[nodiscard]] inline std::size_t full_cap(const Schedule& s) {
    return (112U * s.literals + 34U + 7U) / 8U;
}
// Full arithmetic stream is a bounded fixture/detail API. Production row
// selection requests at most literal count minus one, never full fixture cap.
[[nodiscard]] inline std::optional<Encoded> full_encode(const Schedule& s, View source, std::size_t cap) {
    validate_source(s, source);
    need(cap <= full_cap(s), Fault::admission);
    try {
        auto model = std::make_unique<a::detail::Predictor>();
        a::detail::History history{};
        a::detail::Interval interval{};
        a::detail::BitWriter writer(cap);
        Work work{};
        std::uint32_t pending = 0U;
        auto visit = [&](std::byte value, bool literal) {
            const auto octet = std::to_integer<std::uint32_t>(value);
            auto prefix = 1U;
            for (unsigned j = 0U; j < 8U; ++j) {
                const auto bit = ((octet >> (7U - j)) & 1U) != 0U;
                const auto i = a::detail::indices(history, prefix);
                if (literal) {
                    interval.select(interval.cut(a::detail::frequency(*model, i)), bit);
                    unsigned steps = 0U;
                    for (auto kind = interval.step(); kind != a::detail::Interval::Step::done; kind = interval.step()) {
                        a::detail::advance_renorm(work.model, steps);
                        if (kind == a::detail::Interval::Step::pending)
                            a::detail::defer(pending, work.model);
                        else
                            a::detail::emit(writer, kind == a::detail::Interval::Step::one, pending);
                        interval.double_interval(kind);
                    }
                    a::need(interval.span() >= a::kQuarter, a::Fault::interval);
                    ++work.literal_decisions;
                } else
                    ++work.matched_decisions;
                a::detail::observe(*model, i, bit, work.model);
                prefix = 2U * prefix + static_cast<std::uint32_t>(bit);
            }
            history.advance(octet);
        };
        walk(
            s, [&](std::size_t out, std::size_t) { visit(source[out], true); },
            [&](std::size_t out, std::size_t earlier) {
                need(source[out] == source[earlier], Fault::source);
                visit(source[out], false);
            });
        finish_work(s, work);
        a::need(pending <= work.model.renorm && writer.bits() == work.model.renorm - pending, a::Fault::bits);
        ++pending;
        a::detail::emit(writer, interval.low >= a::kQuarter, pending);
        for (unsigned j = 0U; j < 32U; ++j)
            writer.write(false);
        const auto count = writer.bits();
        a::need(count == work.model.renorm + 34U && count <= 112U * s.literals + 34U, a::Fault::bits);
        return Encoded{std::move(writer).take(), count, work};
    } catch (const a::detail::Capacity&) {
        return std::nullopt;
    }
}
struct Decoded {
    Bytes bytes;
    Work work;
};
[[nodiscard]] inline Decoded full_decode(const Schedule& s, View wire, std::uint32_t bits) {
    validate(s);
    a::detail::BitReader reader(wire, bits, s.literals);
    Bytes output(s.logical);
    need(output.capacity() <= s.logical, Fault::admission);
    Work work{};
    {
        auto model = std::make_unique<a::detail::Predictor>();
        a::detail::History history{};
        a::detail::Interval interval{};
        std::uint32_t value = 0U, pending = 0U;
        for (unsigned j = 0U; j < 32U; ++j)
            value = value * 2U + static_cast<std::uint32_t>(reader.read());
        auto visit = [&](bool literal, std::byte copied) {
            auto prefix = 1U;
            for (unsigned j = 0U; j < 8U; ++j) {
                const auto i = a::detail::indices(history, prefix);
                bool bit = false;
                if (literal) {
                    a::need(value >= interval.low && value <= interval.high, a::Fault::interval);
                    const auto cut = interval.cut(a::detail::frequency(*model, i));
                    bit = value > cut;
                    interval.select(cut, bit);
                    unsigned steps = 0U;
                    for (auto kind = interval.step(); kind != a::detail::Interval::Step::done; kind = interval.step()) {
                        a::detail::advance_renorm(work.model, steps);
                        if (kind == a::detail::Interval::Step::pending)
                            a::detail::defer(pending, work.model);
                        else
                            pending = 0U;
                        const auto bias = a::detail::Interval::offset(kind);
                        a::need(value >= bias && value - bias < a::kHalf, a::Fault::interval);
                        value = (value - bias) * 2U + static_cast<std::uint32_t>(reader.read());
                        interval.double_interval(kind);
                        a::need(value >= interval.low && value <= interval.high, a::Fault::interval);
                    }
                    a::need(interval.span() >= a::kQuarter, a::Fault::interval);
                    ++work.literal_decisions;
                } else {
                    bit = ((std::to_integer<unsigned>(copied) >> (7U - j)) & 1U) != 0U;
                    ++work.matched_decisions;
                }
                a::detail::observe(*model, i, bit, work.model);
                prefix = 2U * prefix + static_cast<std::uint32_t>(bit);
            }
            const auto octet = prefix - 256U;
            a::need(octet <= 255U, a::Fault::model);
            history.advance(octet);
            return static_cast<std::byte>(octet);
        };
        walk(
            s, [&](std::size_t out, std::size_t) { output[out] = visit(true, std::byte{0U}); },
            [&](std::size_t out, std::size_t earlier) { output[out] = visit(false, output[earlier]); });
        finish_work(s, work);
        reader.finish(work.model.renorm);
    }
    const auto canonical = full_encode(s, output, wire.size());
    need(canonical.has_value() && canonical->bits == bits && canonical->work == work &&
             std::ranges::equal(canonical->bytes, wire),
         Fault::canonical);
    return {std::move(output), work};
}
[[nodiscard]] inline Bytes raw_literals(const Schedule& s, View source) {
    validate_source(s, source);
    Bytes raw(s.literals);
    need(raw.capacity() <= s.literals, Fault::admission);
    walk(s, [&](std::size_t out, std::size_t at) { raw[at] = source[out]; }, [](std::size_t, std::size_t) {});
    return raw;
}
[[nodiscard]] inline Bytes raw_decode(const Schedule& s, View raw) {
    validate(s);
    need(raw.size() == s.literals, Fault::frame);
    Bytes out(s.logical);
    need(out.capacity() <= s.logical, Fault::admission);
    walk(
        s, [&](std::size_t p, std::size_t at) { out[p] = raw[at]; },
        [&](std::size_t p, std::size_t earlier) { out[p] = out[earlier]; });
    return out;
}
}  // namespace detail
[[nodiscard]] inline Row encode(const Schedule& s, View source, std::size_t named_budget) {
    detail::validate_source(s, source);
    need(named_budget >= kNamedBytes, Fault::admission);
    auto selected = detail::full_encode(s, source, s.literals - 1U);
    if (selected) {
        need(selected->bytes.size() < s.literals, Fault::canonical);
        return Row{std::move(selected->bytes), selected->bits, Mode::semantic};
    }
    return Row{detail::raw_literals(s, source), 0U, Mode::raw};
}
[[nodiscard]] inline Bytes decode(const Schedule& s, Mode mode, View body, std::uint32_t bits, std::size_t named_budget,
                                  std::size_t output_budget) {
    detail::validate(s);
    need(named_budget >= kNamedBytes && output_budget >= s.logical, Fault::admission);
    if (mode == Mode::raw) {
        need(bits == 0U && body.size() == s.literals, Fault::frame);
        auto output = detail::raw_decode(s, body);
        need(!detail::full_encode(s, output, s.literals - 1U), Fault::canonical);
        return output;
    }
    need(mode == Mode::semantic && body.size() < s.literals, Fault::frame);
    return detail::full_decode(s, body, bits).bytes;
}
}  // namespace flitz::research::semantic_literal
