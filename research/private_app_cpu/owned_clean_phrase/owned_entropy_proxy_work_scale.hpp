// Original separate optional work-scale routing convention for the prior
// entropy-proxy Plan APIs. No new default, timing threshold or format.
#pragma once
#include "owned_entropy_proxy_monotone.hpp"
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::owned_entropy_proxy_work_scale {
namespace ep = flitz::research::owned_entropy_proxy;
namespace mn = flitz::research::owned_entropy_proxy_monotone;
namespace sp = flitz::research::owned_phrase;
inline constexpr std::uint64_t convention = ep::model_bytes / sizeof(std::uint32_t);
static_assert(convention == 65792U && ep::maximum == 65536U);
enum class Route : std::uint8_t { delegate_old_geometry, old, monotone };
struct Geometry {
    Route route{Route::delegate_old_geometry};
    std::uint32_t levels{};
    std::uint64_t old_children{}, new_joins{}, saved{};
    bool operator==(const Geometry&) const = default;
};
// Count only the guaranteed suffix tree single writes. Optional starts and
// query cover cells are excluded; these are not units of time or CPU cost.
[[nodiscard]] inline constexpr Geometry geometry(std::size_t n, std::size_t rows) noexcept {
    if (n == 0U || n > ep::maximum || rows != n)
        return {};
    const std::uint64_t e = static_cast<std::uint64_t>(n) + 1U;
    Geometry g{Route::old};
    for (std::uint64_t child = 1U; child < e; child *= 16U) {
        const auto span = 16U * child;
        const auto q = e / span, r = e % span;
        g.old_children += q * span * 16U + r * ((r + child - 1U) / child);
        g.new_joins += e;
        ++g.levels;
    }
    g.saved = g.old_children - g.new_joins;
    if (g.saved >= convention)
        g.route = Route::monotone;
    return g;
}
static_assert(geometry(1791U,1791U).saved==64512U &&
              geometry(1792U,1792U).saved==66311U &&
              geometry(ep::maximum,ep::maximum).saved==3997697U);
struct Result {
    ep::Result value;
    Geometry selection;
    bool actual_known{};
    mn::Actual actual{};
};
// Conservative extra wrapper descriptors remain within the existing fixed
// *named* allowance. No second vector allocation and no budget widening.
static_assert(2U * (sizeof(ep::detail::ChargedMinima) + sizeof(mn::detail::MonotoneMinima)) +
              sizeof(ep::detail::Choices) + sizeof(std::vector<std::uint32_t>) +
              2U * sizeof(ep::Result) + 2U * sizeof(mn::Result) +
              sizeof(Result) + sizeof(Geometry) + sizeof(mn::Actual) <= ep::fixed_allowance);
[[nodiscard]] inline Result plan(ep::View source, std::span<const sp::Match> rows, ep::Admission admitted,
                                 const std::atomic_bool* cancel=nullptr) {
    const auto selected=geometry(source.size(),rows.size());
    // Delegate malformed extents to the original API, retaining its exact
    // first refusal and order. The selected provider is called exactly once.
    if (selected.route != Route::monotone)
        return {ep::plan(source,rows,admitted,cancel),selected,false,{}};
    auto m=mn::plan(source,rows,admitted,cancel);
    return {{std::move(m.plan),m.proxy_q4,m.work},selected,true,m.actual};
}
} // namespace flitz::research::owned_entropy_proxy_work_scale
