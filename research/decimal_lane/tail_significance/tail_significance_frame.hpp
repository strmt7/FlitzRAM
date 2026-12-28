#pragma once

// Original private Q five-row specialist frame. Only row 2 changes from
// the prior P stripe format; no product/default or device admission.
#include "tail_significance_reference.hpp"
#include "../distance_tail_stripe/distance_tail_stripe_frame.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace flitz::research::tail_significance_frame {
namespace pf = distance_tail_stripe_frame;
namespace df = distance_class_frame;
namespace q = tail_significance;
namespace p = distance_tail_stripe;
namespace ac = adaptive_context;
namespace af = adaptive_frame;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
namespace atom = flitz::research::selected_phrase_dependencies::wire;
using pf::Admission;
using pf::Bytes;
using pf::Fault;
using pf::Lanes;
using pf::need;
using pf::View;
inline constexpr std::array<std::byte, 8U> kMagic{std::byte{'F'}, std::byte{'Z'}, std::byte{'D'}, std::byte{'Q'},
                                                  std::byte{'0'}, std::byte{'0'}, std::byte{'0'}, std::byte{'1'}};
inline constexpr std::size_t kFixed = df::kFixed;
inline constexpr std::size_t kNamed = pf::kNamed + 72211U;
static_assert(kFixed == 108U && kNamed == 1458047U);
struct Work {
    df::Work frame{};
    ac::Work tail{};
    q::Joins joins{};
    bool operator==(const Work&) const = default;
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
struct Spec {
    View payload;
    std::size_t logical{}, stored{};
    std::uint32_t bits{}, mode{};
};
[[nodiscard]] inline std::optional<Candidate> assemble(Lanes lanes, p::Work distance, std::size_t n, std::size_t count,
                                                       std::size_t incumbent) {
    const auto shape = df::detail::sizes_of(lanes);
    df::detail::geometry(n, count, shape);
    const auto sites = q::detail::schedule(lanes[1U], count).sites();
    need(distance.fresh + distance.repeated == count && distance.tail_bits == sites && shape[2U] == (sites + 7U) / 8U,
         Fault::frame);
    if (kFixed >= incumbent)
        return std::nullopt;
    // Specialist depends on raw tags, before generic tag-row encoding.
    auto special = q::choose_row(lanes[1U], lanes[2U], count);
    need(special.bytes.size() <= shape[2U], Fault::canonical);
    Work work{};
    work.frame.lane_count = 5U;
    work.frame.distance = distance;
    work.tail = special.work;
    work.joins = special.joins;
    std::array<std::optional<af::detail::Row>, 5U> rows{};
    std::size_t size = kFixed;
    for (std::size_t i = 0U; i < rows.size(); ++i) {
        if (i == 2U) {
            rows[i].emplace(af::detail::Row{shape[i], special.bits, static_cast<std::uint32_t>(special.mode),
                                            std::move(special.bytes)});
        } else {
            rows[i].emplace(af::detail::choose(std::move(lanes[i])));
        }
        const auto& row = *rows[i];
        need(row.logical == shape[i] && row.body.size() <= row.logical, Fault::canonical);
        if (row.body.size() >= incumbent - size)
            return std::nullopt;
        size += row.body.size();
        work.frame.logical += row.logical;
        work.frame.stored += row.body.size();
        if (row.mode == 1U)
            ++work.frame.arithmetic;
        else
            ++work.frame.raw;
    }
    need(size == kFixed + work.frame.stored && size < incumbent && size < n, Fault::frame);
    Bytes out;
    out.reserve(size);
    need(out.capacity() <= size, Fault::extent);
    out.insert(out.end(), kMagic.begin(), kMagic.end());
    df::detail::put_size(out, n);
    df::detail::put_size(out, count);
    df::detail::put_word(out, 5U);
    df::detail::put_word(out, 0U);
    for (const auto& r : rows) {
        df::detail::put_size(out, r->logical);
        df::detail::put_size(out, r->body.size());
        df::detail::put_word(out, r->bits);
        df::detail::put_word(out, r->mode);
    }
    for (const auto& r : rows)
        out.insert(out.end(), r->body.begin(), r->body.end());
    df::detail::put_word(out, atom::crc(out));
    need(out.size() == size, Fault::frame);
    return Candidate{std::move(out), work};
}
}  // namespace detail

[[nodiscard]] inline Restored decode(View wire, std::size_t budget) {
    need(budget >= kNamed && wire.size() >= kFixed && wire.size() < ac::kMaxLogical &&
             std::ranges::equal(wire.first(kMagic.size()), kMagic),
         Fault::frame);
    const auto n = static_cast<std::size_t>(atom::get(wire, 8U, 4U));
    const auto count = static_cast<std::size_t>(atom::get(wire, 12U, 4U));
    need(n > 0U && n <= ac::kMaxLogical && count <= n / sp::kMinMatch && count <= 16384U && wire.size() < n &&
             atom::get(wire, 16U, 4U) == 5U && atom::get(wire, 20U, 4U) == 0U,
         Fault::frame);
    const auto max_sites = 15U * count;
    const auto end = wire.size() - df::kTrailer;
    need(atom::crc(wire.first(end)) == atom::get(wire, end, 4U), Fault::frame);
    std::array<detail::Spec, 5U> specs{};
    std::array<std::size_t, 5U> shape{};
    std::size_t cursor = df::kHeader + 5U * df::kDescriptor;
    for (std::size_t i = 0U; i < specs.size(); ++i) {
        const auto at = df::kHeader + df::kDescriptor * i;
        const auto logical = static_cast<std::size_t>(atom::get(wire, at, 4U));
        const auto stored = static_cast<std::size_t>(atom::get(wire, at + 4U, 4U));
        const auto bits = atom::get(wire, at + 8U, 4U), mode = atom::get(wire, at + 12U, 4U);
        need(logical <= ac::kMaxLogical && cursor <= end && stored <= end - cursor, Fault::frame);
        if (i == 2U) {
            need(logical <= (max_sites + 7U) / 8U, Fault::frame);
            if (mode == 0U) {
                need(stored == logical && bits <= max_sites && logical == (bits + 7U) / 8U, Fault::frame);
            } else {
                need(mode == 1U && logical > 0U && stored > 0U && stored < logical && bits >= 34U &&
                         bits <= 14U * max_sites + 34U && stored == (bits + 7U) / 8U,
                     Fault::frame);
            }
        } else if (mode == 0U) {
            need(stored == logical && bits == 0U, Fault::frame);
        } else {
            need(mode == 1U && logical > 0U && stored > 0U && stored < logical && bits >= 34U &&
                     bits <= 112U * logical + 34U && stored == (bits + 7U) / 8U,
                 Fault::frame);
        }
        specs[i] = {wire.subspan(cursor, stored), logical, stored, bits, mode};
        shape[i] = logical;
        cursor += stored;
    }
    need(cursor == end, Fault::frame);
    df::detail::geometry(n, count, shape);
    // Closed outer geometry and CRC before model/row allocation. The raw
    // tag row is then independently validated before any specialist model.
    Lanes lanes{};
    Work work{};
    work.frame.lane_count = 5U;
    for (std::size_t i = 0U; i < specs.size(); ++i) {
        const auto& r = specs[i];
        if (i == 2U) {
            const auto sites = q::detail::schedule(lanes[1U], count).sites();
            need(r.logical == (sites + 7U) / 8U && sites <= max_sites, Fault::frame);
            need(r.mode == 0U ? r.bits == sites : r.bits <= 14U * sites + 34U, Fault::frame);
            const auto mode = static_cast<q::RowMode>(r.mode);
            auto plain = q::restore_row(lanes[1U], r.payload, count, mode, r.bits);
            work.tail = plain.work;
            work.joins = plain.joins;
            lanes[i] = std::move(plain.bytes);
        } else if (r.mode == 0U) {
            need(r.logical == 0U || !ac::encode(r.payload, r.logical - 1U), Fault::canonical);
            lanes[i].assign(r.payload.begin(), r.payload.end());
        } else {
            lanes[i] = ac::decode(r.payload, r.bits, r.logical).bytes;
        }
        need(lanes[i].size() == r.logical && lanes[i].capacity() <= r.logical, Fault::extent);
        work.frame.logical += r.logical;
        work.frame.stored += r.stored;
        if (r.mode == 0U)
            ++work.frame.raw;
        else
            ++work.frame.arithmetic;
    }
    auto distance = p::decode(lanes[1U], lanes[2U], count);
    work.frame.distance = distance.work;
    sp::Lanes old{std::move(lanes[0U]), std::move(distance.plane), std::move(lanes[3U]), std::move(lanes[4U])};
    auto plain = sp::decode_raw_lanes(n, count, old, n);
    need(plain.size() == n && plain.capacity() <= n && wire.size() == kFixed + work.frame.stored, Fault::extent);
    return Restored{std::move(plain), work};
}

[[nodiscard]] inline std::optional<Candidate> encode_phrase(View input, const sp::Plan& plan, std::size_t incumbent,
                                                            Admission admitted) {
    df::detail::admission(input, incumbent, admitted);
    need(admitted.named_bytes >= kNamed, Fault::extent);
    if (kFixed >= incumbent)
        return std::nullopt;
    auto result = [&] {
        auto old = sp::pack_raw_lanes(input, plan,
                                      sp::LaneAdmission{df::kOldRawMaximum + sizeof(sp::Lanes), admitted.verify_bytes});
        for (const auto& row : old)
            need(row.capacity() <= row.size(), Fault::extent);
        auto distance = p::encode(old[1U], plan.phrases.size());
        Lanes lanes{std::move(old[0U]), std::move(distance.tags), std::move(distance.tail), std::move(old[2U]),
                    std::move(old[3U])};
        return detail::assemble(std::move(lanes), distance.work, input.size(), plan.phrases.size(), incumbent);
    }();
    if (result) {
        const auto cold = decode(result->body, admitted.named_bytes);
        need(cold.work == result->work && std::ranges::equal(cold.bytes, input), Fault::canonical);
    }
    return result;
}
}  // namespace flitz::research::tail_significance_frame
