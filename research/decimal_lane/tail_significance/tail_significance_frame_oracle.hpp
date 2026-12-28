#pragma once

// Independent private Q frame envelope, prior D oracle geometry/CRC/LE,
// P stripe oracle and independent half-open Q specialist. No scalar Q
// frame parser, encoder or specialist called from this oracle.
#include "tail_significance_frame.hpp"
#include "tail_significance_oracle.hpp"
#include "../distance_tail_stripe/distance_tail_stripe_frame_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace flitz::research::tail_significance_frame_oracle {
namespace f = tail_significance_frame;
namespace old = distance_class_frame_oracle;
namespace ps = distance_tail_stripe_oracle;
namespace qs = tail_significance_oracle;
namespace a = adaptive_oracle;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
using a::ensure;
using f::Bytes;
using f::View;
inline constexpr std::array<unsigned, 8U> kind{70U, 90U, 68U, 81U, 48U, 48U, 48U, 49U};
inline constexpr std::size_t fixed = 108U, named = 1458047U;

namespace detail {
struct RowSpec {
    std::size_t logical{}, stored{}, offset{};
    std::uint32_t bits{}, mode{};
};
[[nodiscard]] inline std::optional<f::Candidate> write(f::Lanes lanes, ps::Work dist, std::size_t n, std::size_t count,
                                                       std::size_t incumbent) {
    std::array<std::size_t, 5U> sizes{};
    for (std::size_t i = 0U; i < sizes.size(); ++i)
        sizes[i] = lanes[i].size();
    old::detail::geometry(n, count, sizes);
    const auto sites = qs::detail::geometry(lanes[1U], count).sites();
    ensure(dist.fresh + dist.repeated == count && dist.tail_bits == sites &&
           sizes[2U] == sites / 8U + static_cast<std::size_t>(sites % 8U != 0U));
    if (fixed >= incumbent)
        return std::nullopt;
    auto special = qs::choose_row(lanes[1U], lanes[2U], count);
    f::Work work{};
    work.frame.lane_count = sizes.size();
    work.frame.distance = dist;
    work.tail = special.work;
    work.joins = special.joins;
    std::array<old::detail::Row, 5U> chosen{};
    for (std::size_t i = 0U; i < chosen.size(); ++i) {
        auto row = i == 2U ? old::detail::Row{sizes[i], special.bits, static_cast<std::uint32_t>(special.mode),
                                              std::move(special.bytes)}
                           : old::detail::choose(std::move(lanes[i]));
        ensure(row.logical == sizes[i] && row.bytes.size() <= row.logical && fixed + work.frame.stored < incumbent);
        if (row.bytes.size() >= incumbent - (fixed + work.frame.stored))
            return std::nullopt;
        work.frame.logical += row.logical;
        work.frame.stored += row.bytes.size();
        if (row.mode == 1U)
            ++work.frame.arithmetic;
        else
            ++work.frame.raw;
        chosen[i] = std::move(row);
    }
    const auto size = fixed + work.frame.stored;
    ensure(size < incumbent && size < n);
    Bytes out;
    out.reserve(size);
    ensure(out.capacity() <= size);
    for (const auto v : kind)
        out.push_back(static_cast<std::byte>(v));
    for (auto v : std::array<std::size_t, 4U>{n, count, 5U, 0U})
        old::detail::put(out, v);
    for (const auto& r : chosen) {
        for (auto v : std::array<std::size_t, 4U>{r.logical, r.bytes.size(), r.bits, r.mode})
            old::detail::put(out, v);
    }
    for (const auto& row : chosen)
        out.insert(out.end(), row.bytes.begin(), row.bytes.end());
    old::detail::put(out, old::detail::checksum(out));
    ensure(out.size() == size);
    return f::Candidate{std::move(out), work};
}
}  // namespace detail

[[nodiscard]] inline f::Restored decode(View wire, std::size_t budget) {
    ensure(budget >= named && wire.size() >= fixed && wire.size() < 65536U);
    for (std::size_t i = 0U; i < kind.size(); ++i)
        ensure(std::to_integer<unsigned>(wire[i]) == kind[i]);
    const auto n = static_cast<std::size_t>(old::detail::get(wire, 8U));
    const auto count = static_cast<std::size_t>(old::detail::get(wire, 12U));
    ensure(n > 0U && n <= 65536U && count <= n / 4U && wire.size() < n && old::detail::get(wire, 16U) == 5U &&
           old::detail::get(wire, 20U) == 0U);
    const auto max_sites = 15U * count;
    const auto end = wire.size() - 4U;
    ensure(old::detail::get(wire, end) == old::detail::checksum(wire.first(end)));
    std::array<detail::RowSpec, 5U> rows{};
    std::array<std::size_t, 5U> sizes{};
    std::size_t next = 104U;
    for (std::size_t i = 0U; i < rows.size(); ++i) {
        const auto offset = 24U + 16U * i;
        const auto logical = static_cast<std::size_t>(old::detail::get(wire, offset));
        const auto stored = static_cast<std::size_t>(old::detail::get(wire, offset + 4U));
        const auto bits = old::detail::get(wire, offset + 8U), mode = old::detail::get(wire, offset + 12U);
        ensure(logical <= 65536U && next <= end && stored <= end - next && mode <= 1U);
        const auto ceiling = i == 2U ? 14U * max_sites + 34U : 112U * logical + 34U;
        if (mode == 0U) {
            ensure(stored == logical);
            if (i == 2U)
                ensure(bits <= max_sites && logical == bits / 8U + static_cast<std::size_t>(bits % 8U != 0U));
            else
                ensure(bits == 0U);
        } else {
            ensure(logical > 0U && stored > 0U && stored < logical && bits >= 34U && bits <= ceiling &&
                   stored == bits / 8U + static_cast<std::size_t>(bits % 8U != 0U));
        }
        sizes[i] = logical;
        rows[i] = {logical, stored, next, bits, mode};
        next += stored;
    }
    ensure(next == end);
    old::detail::geometry(n, count, sizes);
    f::Lanes lanes{};
    f::Work work{};
    work.frame.lane_count = 5U;
    for (std::size_t i = 0U; i < rows.size(); ++i) {
        const auto& r = rows[i];
        const auto body = wire.subspan(r.offset, r.stored);
        if (i == 2U) {
            const auto sites = qs::detail::geometry(lanes[1U], count).sites();
            ensure(sites <= max_sites && r.logical == sites / 8U + static_cast<std::size_t>(sites % 8U != 0U));
            ensure(r.mode == 0U ? r.bits == sites : r.bits <= 14U * sites + 34U);
            auto plain = qs::restore_row(lanes[1U], body, count, static_cast<qs::RowMode>(r.mode), r.bits);
            work.tail = plain.work;
            work.joins = plain.joins;
            lanes[i] = std::move(plain.bytes);
        } else if (r.mode == 1U) {
            lanes[i] = a::decode(body, r.bits, r.logical).bytes;
        } else {
            ensure(r.logical == 0U || !a::encode(body, r.logical - 1U));
            lanes[i].assign(body.begin(), body.end());
        }
        ensure(lanes[i].size() == r.logical && lanes[i].capacity() <= r.logical);
        work.frame.logical += r.logical;
        work.frame.stored += r.stored;
        if (r.mode == 0U)
            ++work.frame.raw;
        else
            ++work.frame.arithmetic;
    }
    auto distance = ps::decode(lanes[1U], lanes[2U], count);
    work.frame.distance = distance.work;
    sp::Lanes original{std::move(lanes[0U]), std::move(distance.plane), std::move(lanes[3U]), std::move(lanes[4U])};
    auto plain = sp::decode_raw_lanes(n, count, original, n);
    ensure(plain.size() == n && plain.capacity() <= n && wire.size() == fixed + work.frame.stored);
    return f::Restored{std::move(plain), work};
}

[[nodiscard]] inline std::optional<f::Candidate> phrase(View source, const sp::Plan& plan, std::size_t incumbent,
                                                        f::Admission admission) {
    old::detail::admission(source, incumbent, admission);
    ensure(admission.named_bytes >= named);
    if (fixed >= incumbent)
        return std::nullopt;
    auto result = [&] {
        auto original = sp::pack_raw_lanes(source, plan,
                                           sp::LaneAdmission{old::old_raw + sizeof(sp::Lanes), admission.verify_bytes});
        for (const auto& r : original)
            ensure(r.capacity() <= r.size());
        auto distance = ps::encode(original[1U], plan.phrases.size());
        f::Lanes lanes{std::move(original[0U]), std::move(distance.tags), std::move(distance.tail),
                       std::move(original[2U]), std::move(original[3U])};
        return detail::write(std::move(lanes), distance.work, source.size(), plan.phrases.size(), incumbent);
    }();
    if (result) {
        const auto cold = decode(result->body, admission.named_bytes);
        ensure(cold.work == result->work && std::ranges::equal(cold.bytes, source));
    }
    return result;
}
}  // namespace flitz::research::tail_significance_frame_oracle
