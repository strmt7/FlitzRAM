#pragma once

// Original deterministic contract fixture, not a production digest provider.
// Full expected SHA-256 values were independently computed from authored bytes.
// The portable fixture provider below only checks this closed byte roster.
#include "owned_adaptive_ingest.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace flitzram::experimental::adaptive_page::ingest_test {
enum class Fixture { zero, paired_near };
using Arena = AnchoredAdaptiveArena;
inline constexpr auto chunk_bytes = Arena::chunk_bytes;

[[nodiscard]] consteval ArenaIngestDigest hex_digest(std::string_view text) {
    if (text.size() != 64U) throw "digest extent";
    const auto nibble = [](char ch) consteval -> unsigned {
        if (ch >= '0' && ch <= '9') return static_cast<unsigned>(ch-'0');
        if (ch >= 'a' && ch <= 'f') return static_cast<unsigned>(ch-'a'+10);
        throw "digest digit";
    };
    ArenaIngestDigest result{};
    for (std::size_t i = 0U; i < result.size(); ++i)
        result[i] = static_cast<Octet>((nibble(text[i*2U])<<4U)|nibble(text[i*2U+1U]));
    return result;
}

[[nodiscard]] constexpr std::optional<ArenaIngestDigest>
expected(Fixture fixture,std::size_t chunks) noexcept {
    switch (fixture) {
    case Fixture::zero:
        switch (chunks) {
        case 1U: return hex_digest("de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31");
        case 2U: return hex_digest("fa43239bcee7b97ca62f007cc68487560a39e19f74f3dde7486db3f98df8e471");
        case 3U: return hex_digest("3381de4ca9f3a477f25989dfc8b744e7916046b7aa369f61a9a2f7dc0963ec9e");
        case 4U: return hex_digest("8a39d2abd3999ab73c34db2476849cddf303ce389b35826850f9a700589b4a90");
        case 256U: return hex_digest("080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e");
        default: break;
        }
        break;
    case Fixture::paired_near:
        switch (chunks) {
        case 1U: return hex_digest("68259d698b221d6e05dfd90476468fb4e91991705658c71e3897a04fd5e5c752");
        case 2U: return hex_digest("78593d0846a867d936a68dc65486a0ca485f782200af8c7449128b05803c1aa0");
        case 3U: return hex_digest("d8d316d5d1c255b9060e7f4ddd06f15c7a81a6965d277fe9838206191a5b1934");
        case 4U: return hex_digest("b785d7625650f98477e1ed177208da649174ca588ec7f5b9cc1bca4e805c908b");
        case 256U: return hex_digest("b33fe032d1c00014d4a59096c4feddc3426df169c83785ed5c5dc146cbd7fad9");
        default: break;
        }
        break;
    }
    return std::nullopt;
}

// Same authored paired-page generator as the prior A6 controlled cohort.
// Each call emits one complete chunk, with no second chunk-sized buffer.
template<class Emit>
void visit(Fixture fixture,std::size_t index,Emit&& emit) noexcept {
    if (fixture == Fixture::zero) {
        for (std::size_t at = 0U; at < chunk_bytes; ++at) emit(at,Octet{0U});
        return;
    }
    for (std::size_t k = 0U; k < 8U; ++k) {
        const auto pair = static_cast<std::uint32_t>(index*8U+k);
        std::uint32_t state = 0x9e3779b9U+pair*0x85ebca6bU;
        if (state == 0U) state = 1U;
        for (std::size_t j = 0U; j < 4096U; ++j) {
            state ^= state<<13U;
            state ^= state>>17U;
            state ^= state<<5U;
            const auto v = static_cast<Octet>(state & 0xffU);
            emit(k*8192U+j,v);
            emit(k*8192U+4096U+j,static_cast<Octet>(v ^ (j==11U ? 0x91U : 0U)));
        }
    }
}

[[nodiscard]] inline bool fill(Fixture fixture,std::size_t index,Output out) noexcept {
    if (index >= Arena::max_chunks || out.size() != chunk_bytes) return false;
    visit(fixture,index,[&](std::size_t at,Octet byte) noexcept { out[at] = byte; });
    return true;
}
[[nodiscard]] inline bool matches(Fixture fixture,std::size_t index,View in) noexcept {
    if (index >= Arena::max_chunks || in.size() != chunk_bytes) return false;
    bool same = true;
    visit(fixture,index,[&](std::size_t at,Octet byte) noexcept {
        if (in[at] != byte) same = false;
    });
    return same;
}
} // namespace flitzram::experimental::adaptive_page::ingest_test
