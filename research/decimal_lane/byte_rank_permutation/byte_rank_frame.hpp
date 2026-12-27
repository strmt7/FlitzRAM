#pragma once

// Original private rank-permutation complete carrier; strict earlier old
// incumbent and all existing readers remain unchanged.
#include "byte_rank_permutation.hpp"
#include "../tagged_context/tagged_context_reference.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace flitz::research::byte_rank_frame {
namespace rp = byte_rank_permutation;
namespace ac = adaptive_context;
namespace tc = tagged_context;
using ac::Bytes;
using ac::Fault;
using ac::need;
using ac::View;
inline constexpr std::array<std::byte, 8U> kMagic{std::byte{'F'}, std::byte{'Z'}, std::byte{'R'}, std::byte{'P'},
                                                  std::byte{'0'}, std::byte{'0'}, std::byte{'0'}, std::byte{'1'}};
inline constexpr std::size_t kFixed = 44U, kPayload = 40U, kMinimum = 49U;
static_assert(kFixed == 24U + 16U + 4U && kMinimum == kFixed + 5U);

struct Admission {
    std::size_t named_bytes{}, body_cap{}, output_cap{};
    std::uint64_t verify_bytes{};
};
struct Work {
    rp::Work permutation{};
    std::uint32_t model{}, bits{};
    std::size_t stored{};
    [[nodiscard]] bool same_state(const Work& rhs) const noexcept {
        return permutation.same_state(rhs.permutation) && model == rhs.model && bits == rhs.bits &&
               stored == rhs.stored;
    }
};
struct Candidate {
    Bytes body;
    Work work{};
};
struct Restored {
    Bytes bytes;
    Work work{};
};

namespace detail {
[[nodiscard]] inline std::uint32_t get(View wire, std::size_t at) {
    need(at <= wire.size() && 4U <= wire.size() - at, Fault::frame);
    std::uint32_t x = 0U;
    for (std::size_t i = 0U; i < 4U; ++i)
        x |= std::to_integer<std::uint32_t>(wire[at + i]) << static_cast<unsigned>(8U * i);
    return x;
}
inline void put(Bytes& out, std::size_t x) {
    need(x <= 0xffffffffULL, Fault::extent);
    for (std::size_t j = 0U; j < 4U; ++j) {
        out.push_back(static_cast<std::byte>(x & 255U));
        x >>= 8U;
    }
}
[[nodiscard]] inline std::uint32_t checksum(View wire) {
    std::uint32_t x = 0xffffffffU;
    for (const auto b : wire) {
        x ^= std::to_integer<std::uint32_t>(b);
        for (unsigned j = 0U; j < 8U; ++j)
            x = (x >> 1U) ^ ((x & 1U) != 0U ? 0x82f63b78U : 0U);
    }
    return x ^ 0xffffffffU;
}
inline void admitted(View source, std::size_t incumbent, Admission limits) {
    need(source.size() > 0U && source.size() <= rp::kMax && incumbent != 0U && incumbent <= source.size() &&
             limits.named_bytes >= rp::kNamed && limits.body_cap >= incumbent && limits.body_cap <= rp::kMax &&
             limits.output_cap >= source.size() && limits.output_cap <= rp::kMax &&
             limits.verify_bytes >= source.size() && limits.verify_bytes <= rp::kMax,
         Fault::extent);
}
inline void extent(std::size_t n, std::size_t stored, std::uint32_t bits, std::uint32_t model) {
    need(n > 0U && n <= rp::kMax && stored > 0U && stored < n && (model == 1U || model == 2U) && bits >= 34U &&
             bits <= 112U * n + 34U && stored == (static_cast<std::size_t>(bits) + 7U) / 8U,
         Fault::frame);
}
[[nodiscard]] inline Candidate body(std::size_t n, View encoded, std::uint32_t bits, std::uint32_t model,
                                    const rp::Work& work, std::size_t incumbent) {
    extent(n, encoded.size(), bits, model);
    need(incumbent > kFixed && encoded.size() < incumbent - kFixed && incumbent <= n, Fault::frame);
    const auto total = kFixed + encoded.size();
    Bytes wire;
    wire.reserve(total);
    need(wire.capacity() <= total, Fault::extent);
    wire.insert(wire.end(), kMagic.begin(), kMagic.end());
    put(wire, n);
    put(wire, 0U);
    put(wire, 1U);
    put(wire, model);
    put(wire, n);
    put(wire, encoded.size());
    put(wire, bits);
    put(wire, 1U);
    wire.insert(wire.end(), encoded.begin(), encoded.end());
    put(wire, checksum(wire));
    need(wire.size() == total && wire.size() < incumbent, Fault::frame);
    return {std::move(wire), {work, model, bits, encoded.size()}};
}
}  // namespace detail

[[nodiscard]] inline Restored decode(View wire, std::size_t budget, std::size_t output_cap) {
    need(budget >= rp::kNamed && output_cap > 0U && output_cap <= rp::kMax && wire.size() >= kMinimum &&
             wire.size() < rp::kMax && std::ranges::equal(wire.first(kMagic.size()), kMagic),
         Fault::frame);
    const auto n = static_cast<std::size_t>(detail::get(wire, 8U));
    const auto model = detail::get(wire, 20U);
    const auto stored = static_cast<std::size_t>(detail::get(wire, 28U));
    const auto bits = detail::get(wire, 32U);
    need(n <= output_cap && wire.size() < n && detail::get(wire, 12U) == 0U && detail::get(wire, 16U) == 1U &&
             detail::get(wire, 24U) == n && detail::get(wire, 36U) == 1U && stored == wire.size() - kFixed,
         Fault::frame);
    detail::extent(n, stored, bits, model);
    const auto end = wire.size() - 4U;
    need(detail::get(wire, end) == detail::checksum(wire.first(end)), Fault::frame);
    // Complete marker, index, CRC and extent before any decoder allocation.
    const auto payload = wire.subspan(kPayload, stored);
    auto ranks = model == 1U ? ac::decode(payload, bits, n).bytes : tc::decode(payload, bits, n).bytes;
    need(ranks.size() == n && ranks.capacity() <= n, Fault::extent);
    auto cold = rp::decode(ranks, budget, output_cap);
    {
        const auto replay = rp::encode(cold.bytes, budget, output_cap);
        need(replay.bytes == ranks && replay.work.same_state(cold.work), Fault::canonical);
    }
    return {std::move(cold.bytes), {cold.work, model, bits, stored}};
}

[[nodiscard]] inline std::optional<Candidate> encode(View source, std::size_t incumbent, Admission limits) {
    detail::admitted(source, incumbent, limits);
    if (incumbent <= kFixed)
        return std::nullopt;
    auto selected = [&]() -> std::optional<Candidate> {
        const auto converted = rp::encode(source, limits.named_bytes, limits.output_cap);
        std::optional<Candidate> best;
        auto inner = incumbent;
        if (const auto encoded = ac::encode(converted.bytes, inner - kFixed - 1U); encoded) {
            best.emplace(detail::body(source.size(), encoded->bytes, encoded->bits, 1U, converted.work, inner));
            inner = best->body.size();
        }
        // Earlier A arm wins equal complete price; earlier old carrier wins
        // every tie. A model and its row owner are retired before TH.
        if (inner > kFixed) {
            if (const auto encoded = tc::encode(converted.bytes, inner - kFixed - 1U); encoded)
                best.emplace(detail::body(source.size(), encoded->bytes, encoded->bits, 2U, converted.work, inner));
        }
        return best;
    }();
    if (selected) {
        const auto cold = decode(selected->body, limits.named_bytes, limits.output_cap);
        need(cold.work.same_state(selected->work) && std::ranges::equal(cold.bytes, source), Fault::canonical);
    }
    return selected;
}
}  // namespace flitz::research::byte_rank_frame
