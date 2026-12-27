#pragma once

// Original private literal-origin motif transform. Existing raw Plan grammar,
// source verification and cold reader remain unchanged. No carrier/default.
// Caller serializes use and keeps every input view immutable for both passes.
#include "../context_rank/context_rank_reference.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::origin_motif {
namespace cr = context_rank;
using cr::Bytes;
using cr::Fault;
using cr::need;
using cr::RawLanes;
using cr::Refusal;
using cr::View;
inline constexpr std::size_t kMax = 65536U;
inline constexpr std::size_t kCount = kMax / 4U;
inline constexpr std::size_t kBits = 18U * kCount + 16U * kMax;
inline constexpr std::size_t kRow = (kBits + 7U) / 8U;
inline constexpr std::size_t kNamed = 3U * kMax * sizeof(std::uint32_t) + kMax + kRow + 4096U;
static_assert(kBits == 1343488U && kRow == 167936U && kNamed == 1024000U);
using Roots = std::vector<std::uint32_t>;

struct Admission {
    std::size_t named_bytes{};
    std::uint64_t verify_bytes{};
    std::size_t row_cap{};
};
struct Work {
    std::array<std::size_t, 3U> modes{};
    std::size_t matched{}, motif{}, bits{}, period_comparisons{};
    bool operator==(const Work&) const = default;
};
struct Packed {
    Bytes row;
    Roots origins;
    Work work{};
};
struct Restored {
    Bytes source;
    Roots origins;
    Work work{};
};

namespace detail {
inline void extent(std::size_t n, std::size_t c, View control, View length, View literal, Admission a) {
    need(a.named_bytes >= kNamed && a.verify_bytes >= n && a.row_cap <= kRow, Fault::budget);
    need(n != 0U && n <= kMax && c <= n / 4U && control.size() >= c + 1U && control.size() <= 3U * (c + 1U) &&
             length.size() == 2U * c && literal.size() <= n - 4U * c,
         Fault::geometry);
}
[[nodiscard]] inline std::size_t octet(std::byte v) noexcept {
    return std::to_integer<std::size_t>(v);
}
[[nodiscard]] inline std::size_t width(std::size_t x) noexcept {
    return cr::detail::width(x);
}
template <class At>
[[nodiscard]] inline std::size_t period(std::size_t n, At at, std::span<std::uint32_t> prefix, Work& work) {
    need(n != 0U && n <= prefix.size(), Fault::geometry);
    prefix[0] = 0U;
    for (std::size_t i = 1U; i < n; ++i) {
        auto j = static_cast<std::size_t>(prefix[i - 1U]);
        for (;;) {
            ++work.period_comparisons;
            if (at(i) == at(j)) {
                ++j;
                break;
            }
            if (j == 0U)
                break;
            j = static_cast<std::size_t>(prefix[j - 1U]);
        }
        prefix[i] = static_cast<std::uint32_t>(j);
    }
    const auto p = n - static_cast<std::size_t>(prefix[n - 1U]);
    need(p != 0U && p <= n && work.period_comparisons <= 2U * kMax, Fault::work);
    return p;
}
template <class At> [[nodiscard]] inline std::size_t mode(std::size_t p, At at) {
    if (p == 1U)
        return 0U;
    const auto start = at(0U);
    for (std::size_t i = 1U; i < p; ++i)
        if (at(i) != start + static_cast<std::uint32_t>(i))
            return 2U;
    return 1U;
}
inline void charge(Work& w, std::size_t len, std::size_t p, std::size_t kind, std::size_t preceding_literals) {
    need(preceding_literals != 0U && p != 0U && p <= len && kind <= 2U, Fault::geometry);
    const auto rank_width = width(preceding_literals - 1U);
    const auto period_width = kind == 0U ? 0U : width(len - 1U);
    const auto ranks = kind == 2U ? p : 1U;
    need(rank_width <= 16U && period_width <= 16U && ranks <= kMax && ranks * rank_width <= kBits - 2U - period_width,
         Fault::work);
    const auto add = 2U + period_width + ranks * rank_width;
    need(add <= kBits - w.bits && len <= kMax - w.matched && p <= kMax - w.motif, Fault::work);
    w.bits += add;
    ++w.modes[kind];
    w.matched += len;
    w.motif += p;
}
class Writer final {
  public:
    Writer(Bytes& body, std::size_t declared) : body_(body), declared_(declared) {}
    void put(std::size_t value, std::size_t w) {
        need(w <= 16U && value < (std::size_t{1U} << w) && bit_ <= declared_ && w <= declared_ - bit_, Fault::tail);
        for (std::size_t left = w; left != 0U; --left, ++bit_)
            body_[bit_ / 8U] |= static_cast<std::byte>(((value >> (left - 1U)) & 1U) << (7U - bit_ % 8U));
    }
    [[nodiscard]] std::size_t used() const noexcept {
        return bit_;
    }

  private:
    Bytes& body_;
    std::size_t declared_{}, bit_{};
};
class Reader final {
  public:
    Reader(View body, std::size_t declared) : body_(body), declared_(declared) {}
    [[nodiscard]] std::uint32_t take(std::size_t w) {
        need(w <= 16U && bit_ <= declared_ && w <= declared_ - bit_, Fault::tail);
        std::uint32_t value = 0U;
        for (std::size_t i = 0U; i < w; ++i, ++bit_)
            value = (value << 1U) | static_cast<std::uint32_t>((octet(body_[bit_ / 8U]) >> (7U - bit_ % 8U)) & 1U);
        return value;
    }
    [[nodiscard]] std::size_t used() const noexcept {
        return bit_;
    }

  private:
    View body_;
    std::size_t declared_{}, bit_{};
};
[[nodiscard]] inline Roots project(std::size_t n, std::size_t c, RawLanes raw) {
    Roots roots(n);
    need(roots.capacity() <= n, Fault::budget);
    std::size_t cursor = 0U, p = 0U, lit = 0U;
    for (std::size_t i = 0U; i <= c; ++i) {
        const auto run = cr::detail::take_run(raw.control, cursor);
        for (std::size_t j = 0U; j < run; ++j)
            roots[p++] = static_cast<std::uint32_t>(lit++);
        if (i == c)
            break;
        const auto len = 4U + cr::detail::raw_plane(raw.length, c, i);
        const auto d = 1U + cr::detail::raw_plane(raw.distance, c, i);
        need(d <= p && lit != 0U && len <= n - p, Fault::coverage);
        for (std::size_t j = 0U; j < len; ++j) {
            roots[p + j] = roots[p - d + j];
            need(roots[p + j] < lit, Fault::coverage);
        }
        p += len;
    }
    need(p == n && lit == raw.literal.size() && cursor == raw.control.size(), Fault::coverage);
    return roots;
}
[[nodiscard]] inline Work encode_pass(std::span<const std::uint32_t> roots, std::size_t c, RawLanes raw,
                                      std::span<std::uint32_t> prefix, Writer* writer) {
    Work work{};
    std::size_t cursor = 0U, p = 0U, lit = 0U;
    for (std::size_t i = 0U; i <= c; ++i) {
        const auto run = cr::detail::take_run(raw.control, cursor);
        p += run;
        lit += run;
        if (i == c)
            break;
        const auto len = 4U + cr::detail::raw_plane(raw.length, c, i);
        const auto at = [&](std::size_t j) { return roots[p + j]; };
        const auto motif = period(len, at, prefix, work);
        const auto kind = mode(motif, at);
        charge(work, len, motif, kind, lit);
        if (writer != nullptr) {
            writer->put(kind, 2U);
            if (kind != 0U)
                writer->put(motif - 1U, width(len - 1U));
            const auto ranks = kind == 2U ? motif : 1U;
            for (std::size_t j = 0U; j < ranks; ++j) {
                need(at(j) < lit, Fault::coverage);
                writer->put(at(j), width(lit - 1U));
            }
        }
        p += len;
    }
    need(p == roots.size() && lit == raw.literal.size() && cursor == raw.control.size(), Fault::coverage);
    return work;
}
[[nodiscard]] inline Work decode_pass(std::size_t n, std::size_t c, View control, View length, View literal, View wire,
                                      std::size_t bits, std::span<std::uint32_t> motif_buffer,
                                      std::span<std::uint32_t> prefix, Restored* output) {
    Reader reader(wire, bits);
    Work work{};
    std::size_t cursor = 0U, p = 0U, lit = 0U;
    for (std::size_t i = 0U; i <= c; ++i) {
        const auto run = cr::detail::take_run(control, cursor);
        if (output != nullptr)
            for (std::size_t j = 0U; j < run; ++j) {
                output->source[p + j] = literal[lit + j];
                output->origins[p + j] = static_cast<std::uint32_t>(lit + j);
            }
        p += run;
        lit += run;  // per-match preceding literal count, never whole literal lane
        if (i == c)
            break;
        const auto len = 4U + cr::detail::raw_plane(length, c, i);
        const auto kind = static_cast<std::size_t>(reader.take(2U));
        need(kind <= 2U && lit != 0U, Fault::tag);
        const auto motif = kind == 0U ? 1U : 1U + static_cast<std::size_t>(reader.take(width(len - 1U)));
        need(motif <= len && motif <= motif_buffer.size() && (kind == 0U || motif >= 2U), Fault::tag);
        if (kind == 2U) {
            for (std::size_t j = 0U; j < motif; ++j)
                motif_buffer[j] = reader.take(width(lit - 1U));
        } else {
            const auto first = reader.take(width(lit - 1U));
            need(first < lit && motif <= lit - first, Fault::coverage);
            for (std::size_t j = 0U; j < motif; ++j)
                motif_buffer[j] = first + static_cast<std::uint32_t>(j);
        }
        for (std::size_t j = 0U; j < motif; ++j)
            need(motif_buffer[j] < lit, Fault::coverage);
        const auto at = [&](std::size_t j) { return motif_buffer[j % motif]; };
        need(period(len, at, prefix, work) == motif && mode(motif, at) == kind, Fault::canonical);
        charge(work, len, motif, kind, lit);
        if (output != nullptr)
            for (std::size_t j = 0U; j < len; ++j) {
                const auto rank = at(j);
                output->source[p + j] = literal[rank];
                output->origins[p + j] = rank;
            }
        p += len;
    }
    need(p == n && lit == literal.size() && cursor == control.size() && reader.used() == bits && work.bits == bits,
         Fault::coverage);
    return work;
}
}  // namespace detail

[[nodiscard]] inline Packed encode(View source, std::size_t c, RawLanes raw, Admission admitted) {
    const auto n = source.size();
    detail::extent(n, c, raw.control, raw.length, raw.literal, admitted);
    need(raw.distance.size() == 2U * c, Fault::geometry);
    // Reuse exact original preflight before any allocation or early row refusal.
    cr::detail::schedule(n, c, raw.control, raw.length, raw.literal, &raw, source);
    auto origins = detail::project(n, c, raw);
    Roots prefix(n);
    need(prefix.capacity() <= n, Fault::budget);
    const auto first = detail::encode_pass(origins, c, raw, prefix, nullptr);
    const auto bytes = (first.bits + 7U) / 8U;
    need(bytes <= admitted.row_cap, Fault::budget);
    Bytes row(bytes);
    need(row.capacity() <= bytes, Fault::budget);
    detail::Writer writer(row, first.bits);
    const auto second = detail::encode_pass(origins, c, raw, prefix, &writer);
    need(first == second && writer.used() == first.bits, Fault::work);
    return {std::move(row), std::move(origins), first};
}
[[nodiscard]] inline Restored decode(std::size_t n, std::size_t c, View control, View length, View literal, View row,
                                     std::size_t bits, Admission admitted) {
    detail::extent(n, c, control, length, literal, admitted);
    need(bits <= kBits && row.size() == (bits + 7U) / 8U && row.size() <= admitted.row_cap, Fault::tail);
    if (bits % 8U != 0U)
        need((detail::octet(row.back()) & ((std::size_t{1U} << (8U - bits % 8U)) - 1U)) == 0U, Fault::tail);
    cr::detail::schedule(n, c, control, length, literal, nullptr, {});
    // Full motif preflight and canonicality before output allocation. Repeat
    // exact grammar with bounded scratch to write only into private output.
    Roots motif(n), prefix(n);
    need(motif.capacity() <= n && prefix.capacity() <= n, Fault::budget);
    const auto first = detail::decode_pass(n, c, control, length, literal, row, bits, motif, prefix, nullptr);
    Restored out{Bytes(n), Roots(n), {}};
    need(out.source.capacity() <= n && out.origins.capacity() <= n, Fault::budget);
    const auto second = detail::decode_pass(n, c, control, length, literal, row, bits, motif, prefix, &out);
    need(first == second, Fault::work);
    out.work = first;
    return out;
}
}  // namespace flitz::research::origin_motif
