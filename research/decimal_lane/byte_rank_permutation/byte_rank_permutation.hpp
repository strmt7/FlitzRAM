#pragma once

// Original bounded causal full-byte rank permutation. No model weights,
// external data, carrier/default, device or system RAM authority.
#include "../adaptive_context/adaptive_context_reference.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::byte_rank_permutation {
namespace ac = adaptive_context;
using ac::Bytes;
using ac::Fault;
using ac::need;
using ac::View;
inline constexpr std::size_t kMax = 65536U;
inline constexpr std::size_t kCells = 24832U;
inline constexpr std::size_t kBank = 397312U;
inline constexpr std::size_t kNamed = 2429944U;
static_assert(kCells == 256U + 3U * 8192U && kBank == 16U * kCells && kNamed == kBank + 1704952U + 5U * kMax);

struct Work {
    std::size_t lookups{}, updates{}, hits{}, cold{}, evictions{}, known{}, unknown{}, max_union{};
    std::size_t union_checks{}, rank_checks{}, sort_checks{};
    [[nodiscard]] bool same_state(const Work& rhs) const noexcept {
        return lookups == rhs.lookups && updates == rhs.updates && hits == rhs.hits && cold == rhs.cold &&
               evictions == rhs.evictions && known == rhs.known && unknown == rhs.unknown && max_union == rhs.max_union;
    }
};
struct Converted {
    Bytes bytes;
    Work work{};
};
namespace detail {
struct Key {
    std::uint32_t lo{}, hi{};
    std::size_t slot{};
};
struct Row {
    std::uint32_t lo{}, hi{};
    std::array<std::uint8_t, 4U> successor{};
    std::uint8_t count{};
    std::array<std::uint8_t, 3U> reserved{};
};
static_assert(sizeof(Row) == 16U);
constexpr std::array<std::size_t, 4U> depths{1U, 2U, 4U, 8U};
constexpr std::array<std::size_t, 4U> offsets{0U, 256U, 8448U, 16640U};
constexpr std::array<std::uint32_t, 4U> seeds{0U, 0x52503231U, 0x52503431U, 0x52503831U};

[[nodiscard]] inline Key key(View prefix, std::size_t bank) {
    need(bank < depths.size() && prefix.size() >= depths[bank], Fault::model);
    Key result{};
    for (std::size_t j = 0U; j < depths[bank]; ++j) {
        const auto v = std::to_integer<std::uint32_t>(prefix[prefix.size() - 1U - j]);
        if (j < 4U)
            result.lo |= v << static_cast<unsigned>(8U * j);
        else
            result.hi |= v << static_cast<unsigned>(8U * (j - 4U));
    }
    if (bank == 0U) {
        result.slot = result.lo;
    } else {
        auto x = result.lo * std::uint32_t{0x9e3779b1U} + result.hi * std::uint32_t{0x85ebca6bU} + seeds[bank];
        x ^= x >> 16U;
        x *= std::uint32_t{0xc2b2ae35U};
        x ^= x >> 13U;
        result.slot = offsets[bank] + static_cast<std::size_t>(x >> 19U);
    }
    need(result.slot < kCells, Fault::model);
    return result;
}
struct Union {
    std::array<std::uint8_t, 16U> bytes{};
    std::size_t size{};
};
struct Prepared {
    std::array<Key, 4U> keys{};
    std::size_t count{};
    Union list{};
};

class Model final {
  public:
    Model() : rows_(kCells) {
        need(rows_.capacity() <= kCells, Fault::extent);
    }

    [[nodiscard]] Prepared prepare(View prefix, Work& w) const {
        Prepared out{};
        for (std::size_t bank = 0U; bank < depths.size(); ++bank) {
            if (prefix.size() < depths[bank])
                break;
            out.keys[out.count++] = key(prefix, bank);
            ++w.lookups;
        }
        for (std::size_t left = out.count; left != 0U; --left) {
            const auto& k = out.keys[left - 1U];
            const auto& row = rows_[k.slot];
            need(row.count <= 4U, Fault::model);
            if (row.count == 0U || row.lo != k.lo || row.hi != k.hi)
                continue;
            for (std::size_t j = 0U; j < row.count; ++j) {
                const auto x = row.successor[j];
                bool found = false;
                for (std::size_t i = 0U; i < out.list.size; ++i) {
                    ++w.union_checks;
                    if (out.list.bytes[i] == x) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    need(out.list.size < out.list.bytes.size(), Fault::model);
                    out.list.bytes[out.list.size++] = x;
                }
            }
        }
        w.max_union = (std::max)(w.max_union, out.list.size);
        return out;
    }

    void update(const Prepared& observed, std::uint8_t x, Work& w) {
        for (std::size_t i = 0U; i < observed.count; ++i) {
            const auto& k = observed.keys[i];
            auto& row = rows_[k.slot];
            need(row.count <= 4U, Fault::model);
            ++w.updates;
            if (row.count != 0U && row.lo == k.lo && row.hi == k.hi) {
                ++w.hits;
            } else {
                if (row.count == 0U)
                    ++w.cold;
                else
                    ++w.evictions;
                row = Row{};
                row.lo = k.lo;
                row.hi = k.hi;
            }
            auto n = static_cast<std::size_t>(row.count);
            std::size_t j = 0U;
            while (j < n && row.successor[j] != x)
                ++j;
            if (j == n)
                n = (std::min)(row.successor.size(), n + 1U);
            for (std::size_t v = (std::min)(j, row.successor.size() - 1U); v != 0U; --v)
                row.successor[v] = row.successor[v - 1U];
            row.successor[0] = x;
            row.count = static_cast<std::uint8_t>(n);
        }
    }

  private:
    std::vector<Row> rows_;
};

[[nodiscard]] inline std::uint8_t rank(const Union& list, std::uint8_t x, Work& w) {
    std::size_t less = 0U;
    for (std::size_t i = 0U; i < list.size; ++i) {
        ++w.rank_checks;
        if (list.bytes[i] == x) {
            ++w.known;
            return static_cast<std::uint8_t>(i);
        }
        less += static_cast<std::size_t>(list.bytes[i] < x);
    }
    ++w.unknown;
    const auto value = list.size + static_cast<std::size_t>(x) - less;
    need(value <= 255U, Fault::model);
    return static_cast<std::uint8_t>(value);
}
[[nodiscard]] inline std::uint8_t unrank(const Union& list, std::uint8_t rank_value, Work& w) {
    const auto r = static_cast<std::size_t>(rank_value);
    if (r < list.size) {
        ++w.known;
        return list.bytes[r];
    }
    ++w.unknown;
    need(list.size <= list.bytes.size(), Fault::model);
    auto sorted = list.bytes;
    // Fixed array bounds independent of untrusted/count-derived iterators.
    // Insertion sort at most 16*15/2 comparisons per byte.
    for (std::size_t i = 1U; i < sorted.size(); ++i) {
        if (i >= list.size)
            break;
        const auto value = sorted[i];
        auto j = i;
        while (j != 0U) {
            ++w.sort_checks;
            if (sorted[j - 1U] <= value)
                break;
            sorted[j] = sorted[j - 1U];
            --j;
        }
        sorted[j] = value;
    }
    auto x = r - list.size;
    for (std::size_t i = 0U; i < list.size; ++i) {
        ++w.rank_checks;
        if (static_cast<std::size_t>(sorted[i]) > x)
            break;
        ++x;
    }
    need(x <= 255U, Fault::model);
    return static_cast<std::uint8_t>(x);
}
inline void admitted(View source, std::size_t budget, std::size_t output_cap) {
    need(source.size() > 0U && source.size() <= kMax && budget >= kNamed && output_cap >= source.size() &&
             output_cap <= kMax,
         Fault::extent);
}
inline void finish(const Work& w, std::size_t n) {
    need(w.lookups == w.updates && w.updates <= 4U * n && w.hits + w.cold + w.evictions == w.updates &&
             w.known + w.unknown == n && w.max_union <= 16U && w.union_checks <= 256U * n && w.rank_checks <= 16U * n &&
             w.sort_checks <= 120U * n,
         Fault::model);
}
}  // namespace detail

[[nodiscard]] inline Converted encode(View input, std::size_t budget, std::size_t output_cap) {
    detail::admitted(input, budget, output_cap);
    detail::Model model{};
    Converted out{Bytes(input.size()), {}};
    need(out.bytes.capacity() <= input.size(), Fault::extent);
    for (std::size_t p = 0U; p < input.size(); ++p) {
        const auto observed = model.prepare(input.first(p), out.work);
        const auto x = std::to_integer<std::uint8_t>(input[p]);
        out.bytes[p] = static_cast<std::byte>(detail::rank(observed.list, x, out.work));
        model.update(observed, x, out.work);
    }
    detail::finish(out.work, input.size());
    return out;
}

[[nodiscard]] inline Converted decode(View input, std::size_t budget, std::size_t output_cap) {
    detail::admitted(input, budget, output_cap);
    detail::Model model{};
    Converted out{Bytes(input.size()), {}};
    need(out.bytes.capacity() <= input.size(), Fault::extent);
    for (std::size_t p = 0U; p < input.size(); ++p) {
        const auto observed = model.prepare(View{out.bytes}.first(p), out.work);
        const auto x = detail::unrank(observed.list, std::to_integer<std::uint8_t>(input[p]), out.work);
        out.bytes[p] = static_cast<std::byte>(x);
        model.update(observed, x, out.work);
    }
    detail::finish(out.work, input.size());
    return out;
}
}  // namespace flitz::research::byte_rank_permutation
