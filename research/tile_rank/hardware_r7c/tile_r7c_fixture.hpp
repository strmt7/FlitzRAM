// Original R7c fixed tiny CPU oracle and typed buffer geometry, independent of the GPU scan.
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace flitz::research::tile_r7c {
inline constexpr std::uint32_t max_n = 257;
inline constexpr std::uint32_t bins = 16;
enum class Role : std::size_t {
    input_order,
    rank_values,
    lane_digit,
    lane_before,
    tile_histogram,
    tile_status,
    tile_before,
    bin_total,
    bin_status,
    bin_base,
    base_status,
    output_order,
    destination_by_input,
    scatter_status,
    count
};
inline constexpr auto role_count = static_cast<std::size_t>(Role::count);
inline constexpr std::size_t max_role_words = max_n;
inline constexpr std::uint32_t sentinel = std::numeric_limits<std::uint32_t>::max();
struct WordRole {
    std::array<std::uint32_t, max_role_words> words{};
    std::uint32_t used = 0;
    [[nodiscard]] std::span<std::uint32_t> view() noexcept {
        return {words.data(), used};
    }
    [[nodiscard]] std::span<const std::uint32_t> view() const noexcept {
        return {words.data(), used};
    }
};
struct Fixture {
    std::array<std::uint32_t, 8> control{};
    std::array<WordRole, role_count> roles{};
    [[nodiscard]] WordRole& role(Role r) noexcept {
        return roles[static_cast<std::size_t>(r)];
    }
    [[nodiscard]] const WordRole& role(Role r) const noexcept {
        return roles[static_cast<std::size_t>(r)];
    }
};
static_assert(sizeof(Fixture) <= 16U * 1024U);
inline constexpr std::uint32_t cases = 8;
enum class Stage : std::uint32_t { local = 1, column = 2, base = 3, scatter = 4 };
struct Binding {
    std::array<Role, 11> reads{};
    std::array<Role, 4> writes{};
    std::uint32_t read_count = 0;
    std::uint32_t write_count = 0;
    std::uint32_t groups = 0;
};
[[nodiscard]] inline constexpr Binding bind(Stage s, std::uint32_t t) noexcept {
    if (t < 1 || t > 3)
        return {};
    switch (s) {
    case Stage::local:
        return {{Role::input_order, Role::rank_values},
                {Role::lane_digit, Role::lane_before, Role::tile_histogram, Role::tile_status},
                2,
                4,
                t};
    case Stage::column:
        return {{Role::tile_histogram, Role::tile_status},
                {Role::tile_before, Role::bin_total, Role::bin_status},
                2,
                3,
                bins};
    case Stage::base:
        return {{Role::bin_total, Role::bin_status}, {Role::bin_base, Role::base_status}, 2, 2, 1};
    case Stage::scatter:
        return {{Role::input_order, Role::rank_values, Role::lane_digit, Role::lane_before, Role::tile_histogram,
                 Role::tile_before, Role::bin_total, Role::bin_base, Role::tile_status, Role::bin_status,
                 Role::base_status},
                {Role::output_order, Role::destination_by_input, Role::scatter_status},
                11,
                3,
                t};
    }
    return {};
}
[[nodiscard]] inline bool disjoint(const Binding& b) noexcept {
    if (b.read_count == 0 || b.read_count > b.reads.size() || b.write_count == 0 || b.write_count > b.writes.size() ||
        b.groups == 0 || b.groups > bins)
        return false;
    std::array<bool, role_count> seen{};
    const auto visit = [&](Role r) {
        const auto i = static_cast<std::size_t>(r);
        if (i >= seen.size() || seen[i])
            return false;
        seen[i] = true;
        return true;
    };
    for (std::uint32_t i = 0; i < b.read_count; ++i)
        if (!visit(b.reads[i]))
            return false;
    for (std::uint32_t i = 0; i < b.write_count; ++i)
        if (!visit(b.writes[i]))
            return false;
    return true;
}
[[nodiscard]] inline std::uint32_t input_order(std::uint32_t ix, std::uint32_t p) noexcept {
    switch (ix) {
    case 0:
        return 0;
    case 1:
        return (37U * p + 17U) % 129U;
    case 2:
        return (113U * p + 41U) % 257U;
    case 3:
        return 255U - p;
    default:
        return sentinel;
    }
}
[[nodiscard]] inline std::uint32_t rank(std::uint32_t ix, std::uint32_t p) noexcept {
    switch (ix) {
    case 0:
        return 65536U;
    case 1:
        return (257U * p + 4096U * (p % 7U)) % 65537U;
    case 2:
        return p % 9U == 0 ? 65536U : ((4093U * p) ^ (37U * p)) & 65535U;
    case 3:
        return 0x5a5aU;
    default:
        return sentinel;
    }
}
[[nodiscard]] inline bool build_fixture(std::uint32_t ordinal, Fixture& f) noexcept {
    if (ordinal >= cases)
        return false;
    const auto ix = ordinal / 2U;
    const std::uint32_t width = ordinal % 2U == 0U ? 128U : 256U;
    constexpr std::array<std::uint32_t, 4> lengths{1, 129, 257, 256};
    constexpr std::array<std::uint32_t, 4> offsets{0, 17, 113, 255};
    constexpr std::array<std::uint32_t, 4> shifts{16, 4, 16, 8};
    const auto n = lengths[ix], t = (n + width - 1U) / width, key = offsets[ix], shift = shifts[ix];
    const std::array<std::uint32_t, role_count> extents{n,    n,    n,    n, t * bins, t, t * bins,
                                                        bins, bins, bins, 1, n,        n, t};
    f = {};
    f.control = {n, t, key, shift, t * bins, width, 0, 0};
    for (std::size_t i = 0; i < extents.size(); ++i) {
        if (extents[i] == 0 || extents[i] > max_role_words)
            return false;
        f.roles[i].used = extents[i];
    }
    auto& order = f.role(Role::input_order).words;
    auto& values = f.role(Role::rank_values).words;
    auto& digit = f.role(Role::lane_digit).words;
    std::array<bool, max_n> seen{};
    for (std::uint32_t i = 0; i < n; ++i) {
        order[i] = input_order(ix, i);
        values[i] = rank(ix, i);
        if (order[i] >= n || values[i] > 65536U || seen[order[i]])
            return false;
        seen[order[i]] = true;
    }
    for (std::uint32_t i = 0; i < n; ++i)
        digit[i] = (values[(order[i] + key) % n] >> shift) & 15U;
    auto& local = f.role(Role::lane_before).words;
    auto& histogram = f.role(Role::tile_histogram).words;
    auto& preceding = f.role(Role::tile_before).words;
    auto& total = f.role(Role::bin_total).words;
    auto& base = f.role(Role::bin_base).words;
    auto& output = f.role(Role::output_order).words;
    auto& destination = f.role(Role::destination_by_input).words;
    std::array<bool, max_n> assigned{};
    // Brute ranks across the entire immutable input order, no scan tree or GPU algorithm.
    for (std::uint32_t i = 0; i < n; ++i) {
        const auto tile = i / width;
        ++histogram[tile * bins + digit[i]];
        ++total[digit[i]];
        for (std::uint32_t j = 0; j < n; ++j) {
            if (j < i && j / width == tile && digit[j] == digit[i])
                ++local[i];
            if (digit[j] < digit[i] || (digit[j] == digit[i] && j < i))
                ++destination[i];
        }
        if (destination[i] >= n || assigned[destination[i]])
            return false;
        assigned[destination[i]] = true;
        output[destination[i]] = order[i];
    }
    for (std::uint32_t tile = 0; tile < t; ++tile)
        for (std::uint32_t d = 0; d < bins; ++d)
            for (std::uint32_t p = 0; p < tile; ++p)
                preceding[tile * bins + d] += histogram[p * bins + d];
    for (std::uint32_t d = 0; d < bins; ++d)
        for (std::uint32_t p = 0; p < d; ++p)
            base[d] += total[p];
    for (std::uint32_t i = 0; i < n; ++i) {
        const auto d = digit[i];
        if (destination[i] != base[d] + preceding[(i / width) * bins + d] + local[i] ||
            output[destination[i]] != order[i])
            return false;
    }
    return true;
}
struct Layout {
    std::array<std::uint32_t, role_count> offset{};
    std::array<std::uint32_t, role_count> bytes{};
    std::uint32_t total = 0;
};
[[nodiscard]] inline bool layout(const Fixture& f, Layout& out) noexcept {
    const auto n = f.control[0], t = f.control[1], width = f.control[5];
    if (n == 0 || n > max_n || (width != 128U && width != 256U) || t != (n + width - 1U) / width || t == 0 || t > 3 ||
        f.control[2] >= n || f.control[3] > 16U || f.control[3] % 4U != 0U || f.control[4] != t * bins ||
        f.control[6] != 0 || f.control[7] != 0)
        return false;
    const std::array<std::uint32_t, role_count> extents{n,    n,    n,    n, t * bins, t, t * bins,
                                                        bins, bins, bins, 1, n,        n, t};
    Layout staged{};
    for (std::size_t i = 0; i < extents.size(); ++i) {
        if (f.roles[i].used != extents[i] || extents[i] == 0 || extents[i] > max_role_words)
            return false;
        staged.offset[i] = staged.total;
        staged.bytes[i] = extents[i] * 4U;
        staged.total += staged.bytes[i];
    }
    if (staged.total != 4U * (6U * n + 34U * t + 49U) || staged.total > 6772U)
        return false;
    out = staged;
    return true;
}
[[nodiscard]] inline std::uint32_t role_words(const Fixture& f) noexcept {
    std::uint32_t words = 0;
    for (const auto& role : f.roles)
        words += role.used;
    return words;
}
}  // namespace flitz::research::tile_r7c
