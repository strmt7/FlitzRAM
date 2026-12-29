// Original bounded fixed-seven metadata digest wrapper. Reuses the exact
// existing first-party SHA compression recurrence, never changes its one-shot
// cap or any codec wire. Identity only; complete byte comparison is authority.
#pragma once
#include "owned_v2_sha256.hpp"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace flitz::research::fixed7_bridge {
namespace digest = flitz::research::app_owned_v2::digest;
inline constexpr std::size_t byte_digest_cap = 8388608U;
[[nodiscard]] inline std::optional<digest::Digest> bounded_bytes_sha(
    std::span<const std::byte> input) noexcept {
    if (input.size() > byte_digest_cap) return std::nullopt;
    if (input.size() <= digest::maximum) return digest::sha256(input);
    digest::detail::Hash hash{0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,
        0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U};
    std::size_t cursor = 0U;
    while (input.size()-cursor >= 64U) {
        digest::detail::sha_block(hash,
            std::span<const std::byte,64U>{input.data()+cursor,64U});
        cursor += 64U;
    }
    const auto remainder = input.size()-cursor;
    if (remainder >= 64U) return std::nullopt;
    std::array<std::byte,64U> last{};
    std::copy_n(input.begin()+static_cast<std::ptrdiff_t>(cursor),remainder,last.begin());
    last[remainder] = std::byte{0x80};
    const auto bits = static_cast<std::uint64_t>(input.size())*8U;
    if (remainder > 55U) {
        digest::detail::sha_block(hash,last);
        last.fill(std::byte{0});
    }
    for (unsigned j = 0U; j < 8U; ++j)
        last[63U-j] = static_cast<std::byte>((bits>>(8U*j))&255U);
    digest::detail::sha_block(hash,last);
    digest::Digest result{};
    for (std::size_t i = 0U; i < hash.size(); ++i)
        for (unsigned j = 0U; j < 4U; ++j)
            result[i*4U+j] = static_cast<std::byte>((hash[i]>>(24U-8U*j))&255U);
    return result;
}
} // namespace flitz::research::fixed7_bridge
