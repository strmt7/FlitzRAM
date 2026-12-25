#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string_view>
#include <vector>

namespace flitzram::research {

using Bytes = std::vector<unsigned char>;
using View = std::span<const unsigned char>;
using Buffer = std::span<unsigned char>;

enum class Failure { unit, frame_extent, restore_extent, bytes, input_changed, frame_changed, pattern };
enum class Pattern { zero, ramp, noise };

struct Fixture {
    std::string_view id;
    std::size_t size{};
    Pattern pattern{Pattern::zero};
    std::string_view sha256;
};

inline constexpr std::array<Fixture, 4> fixtures{{
    {"zero4k", 4096, Pattern::zero,
     "ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7"},
    {"ramp4k", 4096, Pattern::ramp,
     "c8f5d0341d54d951a71b136e6e2afcb14d11ed8489a7ae126a8fee0df6ecf193"},
    {"noise4k", 4096, Pattern::noise,
     "f2bf781e1932af5faf5740e5d320535f15f5f1ac7a06fc0190085e0c7e134469"},
    {"ramp64k", 65536, Pattern::ramp,
     "7daca2095d0438260fa849183dfc67faa459fdf4936e1bc91eec6b281b27e4c2"},
}};

inline void require_unit(std::size_t size) {
    if (size != 4096 && size != 65536) throw Failure::unit;
}

[[nodiscard]] inline Bytes make_input(const Fixture& fixture) {
    require_unit(fixture.size);
    if (fixture.pattern != Pattern::zero && fixture.pattern != Pattern::ramp &&
        fixture.pattern != Pattern::noise) throw Failure::pattern;
    Bytes data(fixture.size);
    std::uint32_t state = 0x6d2b79f5U;
    for (std::size_t i = 0; i < data.size(); ++i) {
        switch (fixture.pattern) {
        case Pattern::zero: break;
        case Pattern::ramp: data[i] = static_cast<unsigned char>(i & 255U); break;
        case Pattern::noise:
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            data[i] = static_cast<unsigned char>(state >> 24);
            break;
        }
    }
    return data;
}

// Illustrative storage accounting only, not a claim about physical residency.
// Capacity includes spare payload bytes; the other charges must be disjoint.
struct Charge {
    std::size_t descriptor;
    std::size_t index;
    std::size_t allocation_overhead;
};

[[nodiscard]] constexpr bool has_room(std::size_t raw, std::size_t used,
                                      std::size_t capacity, Charge other) noexcept {
    if (used == 0 || used > capacity || capacity >= raw) return false;
    auto remaining = raw - capacity;
    for (auto n : {other.descriptor, other.index, other.allocation_overhead}) {
        if (n >= remaining) return false;
        remaining -= n;
    }
    return true;
}

struct Trial {
    Bytes frame;
    Bytes restored;
};

// One unit, no caller-owned alias to the output. Adapters consume only the
// supplied spans, return actual byte counts, or report an error. Retain losses.
template<class Encode, class Decode>
[[nodiscard]] Trial round_trip(const Bytes& original, Encode encode, Decode decode) {
    const auto n = original.size();
    require_unit(n);
    Bytes source = original;
    Bytes scratch(2 * n + 4096); // Experiment ceiling, not a claim about any codec.
    const std::size_t used = encode(View(source), Buffer(scratch));
    if (source != original) throw Failure::input_changed;
    if (used == 0 || used > scratch.size()) throw Failure::frame_extent;
    scratch.resize(used);

    Trial result{scratch, Bytes(n)};
    for (std::size_t i = 0; i < n; ++i) {
        result.restored[i] = static_cast<unsigned char>(original[i] ^ 255U);
    }
    // Decode an independent copy of exactly the bytes the encoder reported.
    const std::size_t count = decode(View(result.frame), Buffer(result.restored));
    if (scratch != result.frame) throw Failure::frame_changed;
    if (count != n) throw Failure::restore_extent;
    if (result.restored != original) throw Failure::bytes;
    return result;
}

} // namespace flitzram::research
