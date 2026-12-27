#pragma once

// Independent original rank permutation and complete frame oracle. No
// primary rank/slot/decoder calls. The old A/TH independent arithmetic
// coders and public result types are reused exactly.
#include "byte_rank_frame.hpp"
#include "../adaptive_context/adaptive_context_oracle.hpp"
#include "../tagged_context/tagged_context_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace flitz::research::byte_rank_oracle {
namespace rp = byte_rank_permutation;
namespace f = byte_rank_frame;
namespace ao = adaptive_oracle;
namespace to = tagged_oracle;
using ao::ensure;
using rp::Bytes;
using rp::View;
inline constexpr std::size_t maximum = 65536U, rows = 24832U, named = 2429944U;
namespace detail {
struct Cell {
    std::uint64_t tag{};
    std::array<std::uint8_t, 4U> recent{};
    std::uint8_t used{};
    std::array<std::uint8_t, 3U> padding{};
};
static_assert(sizeof(Cell) == 16U);
constexpr std::array<std::size_t, 4U> depth{1U, 2U, 4U, 8U};
constexpr std::array<std::size_t, 4U> bank_offset{0U, 256U, 8448U, 16640U};
constexpr std::array<std::uint64_t, 4U> seed{0U, 0x52503231ULL, 0x52503431ULL, 0x52503831ULL};
struct Address {
    std::uint64_t tag;
    std::size_t slot;
};
[[nodiscard]] inline Address address(View source, std::size_t index) {
    ensure(index < depth.size() && source.size() >= depth[index]);
    std::uint64_t tag = 0U;
    for (std::size_t k = depth[index]; k != 0U; --k)
        tag = tag * 256U + std::to_integer<std::uint64_t>(source[source.size() - k]);
    if (index == 0U)
        return {tag, static_cast<std::size_t>(tag)};
    constexpr std::uint64_t mask = 0xffffffffULL;
    auto h = ((tag & mask) * 0x9e3779b1ULL + (tag >> 32U) * 0x85ebca6bULL + seed[index]) & mask;
    h = (h ^ (h >> 16U)) & mask;
    h = (h * 0xc2b2ae35ULL) & mask;
    h = (h ^ (h >> 13U)) & mask;
    const auto at = bank_offset[index] + static_cast<std::size_t>(h / 524288U);
    ensure(at < rows);
    return {tag, at};
}
struct Permutation {
    std::array<std::uint8_t, 256U> alphabet{};
    std::array<Address, 4U> observed{};
    std::size_t count{}, known{};
};
class Bank final {
  public:
    Bank() : cells_(rows) {
        ensure(cells_.capacity() <= rows);
    }

    [[nodiscard]] Permutation observe(View prefix, rp::Work& work) const {
        Permutation p{};
        std::array<bool, 256U> seen{};
        for (std::size_t i = depth.size(); i != 0U; --i) {
            const auto bank = i - 1U;
            if (prefix.size() < depth[bank])
                continue;
            const auto a = address(prefix, bank);
            p.observed[p.count++] = a;
            ++work.lookups;
            const auto& c = cells_[a.slot];
            ensure(c.used <= 4U);
            if (c.used == 0U || c.tag != a.tag)
                continue;
            for (std::size_t j = 0U; j < c.used; ++j) {
                const auto x = c.recent[j];
                ++work.union_checks;
                if (!seen[x]) {
                    seen[x] = true;
                    ensure(p.known < 16U);
                    p.alphabet[p.known++] = x;
                }
            }
        }
        auto end = p.known;
        for (std::size_t x = 0U; x < seen.size(); ++x)
            if (!seen[x]) {
                ensure(end < p.alphabet.size());
                p.alphabet[end++] = static_cast<std::uint8_t>(x);
            }
        ensure(end == p.alphabet.size());
        work.max_union = (std::max)(work.max_union, p.known);
        return p;
    }

    void update(const Permutation& p, std::uint8_t value, rp::Work& work) {
        for (std::size_t j = 0U; j < p.count; ++j) {
            const auto& a = p.observed[j];
            auto& cell = cells_[a.slot];
            ++work.updates;
            auto next = Cell{};
            next.tag = a.tag;
            next.recent[0] = value;
            next.used = 1U;
            if (cell.used != 0U && cell.tag == a.tag) {
                ++work.hits;
                for (std::size_t i = 0U; i < cell.used && next.used < 4U; ++i)
                    if (cell.recent[i] != value)
                        next.recent[next.used++] = cell.recent[i];
            } else if (cell.used == 0U) {
                ++work.cold;
            } else {
                ++work.evictions;
            }
            cell = next;
        }
    }

  private:
    std::vector<Cell> cells_;
};
inline void extent(View source, std::size_t budget, std::size_t cap) {
    ensure(!source.empty() && source.size() <= maximum && budget >= named && cap >= source.size() && cap <= maximum);
}
inline void work_check(const rp::Work& w, std::size_t n) {
    ensure(w.lookups == w.updates && w.updates <= 4U * n && w.hits + w.cold + w.evictions == w.updates &&
           w.known + w.unknown == n && w.max_union <= 16U && w.union_checks <= 16U * n && w.rank_checks <= 256U * n);
}
[[nodiscard]] inline std::uint32_t read(View wire, std::size_t offset) {
    ensure(offset <= wire.size() && wire.size() - offset >= 4U);
    std::uint32_t n = 0U;
    for (std::size_t i = 4U; i != 0U; --i)
        n = n * 256U + std::to_integer<std::uint32_t>(wire[offset + i - 1U]);
    return n;
}
inline void write(Bytes& out, std::size_t x) {
    ensure(x <= 0xffffffffULL);
    for (unsigned j = 0U; j < 4U; ++j) {
        out.push_back(static_cast<std::byte>(x % 256U));
        x /= 256U;
    }
}
[[nodiscard]] inline std::uint32_t crc(View data) {
    // Independent nibble table, no primary CRC or table calls.
    constexpr auto table = [] {
        std::array<std::uint32_t, 16U> out{};
        for (std::size_t i = 0U; i < out.size(); ++i) {
            auto x = static_cast<std::uint32_t>(i);
            for (unsigned j = 0U; j < 4U; ++j)
                x = (x >> 1U) ^ ((x & 1U) != 0U ? 0x82f63b78U : 0U);
            out[i] = x;
        }
        return out;
    }();
    std::uint32_t state = 0xffffffffU;
    for (const auto b : data) {
        state ^= std::to_integer<std::uint32_t>(b);
        state = (state >> 4U) ^ table[state & 15U];
        state = (state >> 4U) ^ table[state & 15U];
    }
    return ~state;
}
constexpr std::array<unsigned, 8U> magic{70U, 90U, 82U, 80U, 48U, 48U, 48U, 49U};
[[nodiscard]] inline f::Candidate assemble(View encoded, std::size_t n, std::uint32_t bits, std::uint32_t model,
                                           const rp::Work& work, std::size_t ceiling) {
    ensure(n > 0U && n <= maximum && ceiling <= n && ceiling > 44U && !encoded.empty() &&
           encoded.size() < ceiling - 44U && (model == 1U || model == 2U) && bits >= 34U && bits <= 112U * n + 34U &&
           encoded.size() == (static_cast<std::size_t>(bits) + 7U) / 8U);
    const auto total = encoded.size() + 44U;
    Bytes wire;
    wire.reserve(total);
    ensure(wire.capacity() <= total);
    for (auto v : magic)
        wire.push_back(static_cast<std::byte>(v));
    for (auto v : std::array<std::size_t, 8U>{n, 0U, 1U, model, n, encoded.size(), bits, 1U})
        write(wire, v);
    wire.insert(wire.end(), encoded.begin(), encoded.end());
    write(wire, crc(wire));
    ensure(wire.size() == total && wire.size() < ceiling);
    return {std::move(wire), {work, model, bits, encoded.size()}};
}
}  // namespace detail

[[nodiscard]] inline rp::Converted rank_bytes(View plain, std::size_t budget, std::size_t cap) {
    detail::extent(plain, budget, cap);
    detail::Bank bank{};
    rp::Converted result{Bytes(plain.size()), {}};
    ensure(result.bytes.capacity() <= plain.size());
    for (std::size_t i = 0U; i < plain.size(); ++i) {
        const auto p = bank.observe(plain.first(i), result.work);
        const auto x = std::to_integer<std::uint8_t>(plain[i]);
        std::size_t rank = 0U;
        while (rank < p.alphabet.size() && p.alphabet[rank] != x) {
            ++rank;
            ++result.work.rank_checks;
        }
        ensure(rank < p.alphabet.size());
        if (rank < p.known)
            ++result.work.known;
        else
            ++result.work.unknown;
        result.bytes[i] = static_cast<std::byte>(rank);
        bank.update(p, x, result.work);
    }
    detail::work_check(result.work, plain.size());
    return result;
}

[[nodiscard]] inline rp::Converted unrank_bytes(View ranks, std::size_t budget, std::size_t cap) {
    detail::extent(ranks, budget, cap);
    detail::Bank bank{};
    rp::Converted plain{Bytes(ranks.size()), {}};
    ensure(plain.bytes.capacity() <= ranks.size());
    for (std::size_t i = 0U; i < ranks.size(); ++i) {
        const auto p = bank.observe(View{plain.bytes}.first(i), plain.work);
        const auto rank = std::to_integer<std::size_t>(ranks[i]);
        ensure(rank < p.alphabet.size());
        const auto x = p.alphabet[rank];
        if (rank < p.known)
            ++plain.work.known;
        else
            ++plain.work.unknown;
        plain.bytes[i] = static_cast<std::byte>(x);
        bank.update(p, x, plain.work);
    }
    detail::work_check(plain.work, ranks.size());
    return plain;
}
[[nodiscard]] inline f::Restored decode(View wire, std::size_t budget, std::size_t cap) {
    ensure(budget >= named && cap > 0U && cap <= maximum && wire.size() >= 49U && wire.size() < maximum);
    for (std::size_t i = 0U; i < detail::magic.size(); ++i)
        ensure(std::to_integer<unsigned>(wire[i]) == detail::magic[i]);
    const auto n = static_cast<std::size_t>(detail::read(wire, 8U));
    const auto model = detail::read(wire, 20U);
    const auto size = static_cast<std::size_t>(detail::read(wire, 28U));
    const auto bits = detail::read(wire, 32U);
    ensure(n > wire.size() && n <= cap && n <= maximum && detail::read(wire, 12U) == 0U &&
           detail::read(wire, 16U) == 1U && detail::read(wire, 24U) == n && detail::read(wire, 36U) == 1U &&
           (model == 1U || model == 2U) && size > 0U && size == wire.size() - 44U && bits >= 34U &&
           bits <= 112U * n + 34U && size == (static_cast<std::size_t>(bits) + 7U) / 8U);
    const auto tail = wire.size() - 4U;
    ensure(detail::crc(wire.first(tail)) == detail::read(wire, tail));
    const auto payload = wire.subspan(40U, size);
    auto ranks = model == 1U ? ao::decode(payload, bits, n).bytes : to::decode(payload, bits, n).bytes;
    ensure(ranks.size() == n && ranks.capacity() <= n);
    auto plain = unrank_bytes(ranks, budget, cap);
    {
        const auto replay = rank_bytes(plain.bytes, budget, cap);
        ensure(replay.work.same_state(plain.work) && replay.bytes == ranks);
    }
    return {std::move(plain.bytes), {plain.work, model, bits, size}};
}
[[nodiscard]] inline std::optional<f::Candidate> encode(View plain, std::size_t incumbent, f::Admission limits) {
    detail::extent(plain, limits.named_bytes, limits.output_cap);
    ensure(incumbent > 0U && incumbent <= plain.size() && limits.body_cap >= incumbent && limits.body_cap <= maximum &&
           limits.verify_bytes >= plain.size() && limits.verify_bytes <= maximum);
    if (incumbent <= 44U)
        return std::nullopt;
    auto selected = [&]() -> std::optional<f::Candidate> {
        const auto converted = rank_bytes(plain, limits.named_bytes, limits.output_cap);
        auto ceiling = incumbent;
        std::optional<f::Candidate> out;
        if (const auto encoded = ao::encode(converted.bytes, ceiling - 45U); encoded) {
            out.emplace(detail::assemble(encoded->bytes, plain.size(), encoded->bits, 1U, converted.work, ceiling));
            ceiling = out->body.size();
        }
        if (ceiling > 44U) {
            if (const auto encoded = to::encode(converted.bytes, ceiling - 45U); encoded)
                out.emplace(detail::assemble(encoded->bytes, plain.size(), encoded->bits, 2U, converted.work, ceiling));
        }
        return out;
    }();
    if (selected) {
        const auto cold = decode(selected->body, limits.named_bytes, limits.output_cap);
        ensure(cold.work.same_state(selected->work) && std::ranges::equal(cold.bytes, plain));
    }
    return selected;
}
}  // namespace flitz::research::byte_rank_oracle
