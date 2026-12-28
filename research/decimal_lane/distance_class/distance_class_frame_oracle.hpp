#pragma once

// Independent private exact five-row distance frame. Uses the independent
// distance-plane and half-open adaptive oracles, separate CRC and LE parser.
// No scalar distance-frame encoder/decoder is invoked by these functions.
#include "distance_class_frame.hpp"
#include "distance_class_oracle.hpp"
#include "adaptive_context_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace flitz::research::distance_class_frame_oracle {
namespace f = flitz::research::distance_class_frame;
namespace d = flitz::research::distance_class_oracle;
namespace a = flitz::research::adaptive_oracle;
namespace sp = flitz::research::selected_phrase_dependencies::phrase;
using a::ensure;
using f::Bytes;
using f::View;
inline constexpr std::array<unsigned, 8U> kind{70U, 90U, 68U, 84U, 48U, 48U, 48U, 49U};
inline constexpr std::size_t maximum = 65536U;
inline constexpr std::size_t old_raw = 114691U, new_raw = 129027U, named = 1274884U;

namespace detail {
[[nodiscard]] inline std::uint32_t checksum(View data) {
    std::uint32_t crc = 0xffffffffU;
    for (auto v : data) {
        crc ^= std::to_integer<std::uint32_t>(v);
        for (unsigned j = 0U; j < 8U; ++j) {
            crc = crc % 2U != 0U ? (crc / 2U) ^ 0x82f63b78U : crc / 2U;
        }
    }
    return crc ^ 0xffffffffU;
}
inline void put(Bytes& packet, std::size_t value) {
    ensure(value <= 0xffffffffULL);
    for (unsigned i = 0U; i < 4U; ++i) {
        packet.push_back(static_cast<std::byte>(value % 256U));
        value /= 256U;
    }
}
[[nodiscard]] inline std::uint32_t get(View packet, std::size_t at) {
    ensure(at <= packet.size() && 4U <= packet.size() - at);
    std::uint32_t value = 0U;
    for (unsigned i = 4U; i > 0U; --i) {
        value = value * 256U + std::to_integer<std::uint32_t>(packet[at + i - 1U]);
    }
    return value;
}
[[nodiscard]] inline std::size_t tail_cap(std::size_t c) {
    ensure(c <= 16384U);
    return 15U * c / 8U + static_cast<std::size_t>((15U * c) % 8U != 0U);
}
inline void geometry(std::size_t n, std::size_t c, const std::array<std::size_t, 5U>& sizes) {
    ensure(n > 0U && n <= maximum && c <= n / 4U && c <= 16384U);
    ensure(sizes[0] >= c + 1U && sizes[0] <= 3U * (c + 1U) && sizes[1] == c && sizes[2] <= tail_cap(c) &&
           sizes[3] == 2U * c && sizes[4] <= n - 4U * c);
    std::size_t sum = 0U;
    for (auto x : sizes) {
        ensure(x <= maximum && x <= new_raw - sum);
        sum += x;
    }
    ensure(sum <= n + c * 2U + 3U + tail_cap(c));
}
inline void admission(View input, std::size_t incumbent, f::Admission admitted) {
    ensure(input.size() > 0U && input.size() <= maximum && incumbent > 0U && incumbent <= input.size() &&
           admitted.named_bytes >= named && incumbent <= admitted.body_cap && admitted.body_cap <= maximum &&
           admitted.verify_bytes <= maximum);
}
struct Row {
    std::size_t logical{};
    std::uint32_t bits{}, mode{};
    Bytes bytes;
};
[[nodiscard]] inline Row choose(Bytes source) {
    const auto n = source.size();
    ensure(n <= maximum);
    if (n != 0U) {
        auto coded = a::encode(source, n - 1U);
        if (coded) {
            ensure(coded->bytes.size() < n);
            return {n, coded->bits, 1U, std::move(coded->bytes)};
        }
    }
    return {n, 0U, 0U, std::move(source)};
}
[[nodiscard]] inline std::optional<f::Candidate> write(f::Lanes lanes, flitz::research::distance_class::Work distance,
                                                       std::size_t n, std::size_t c, std::size_t incumbent) {
    const std::array<std::size_t, 5U> sizes{lanes[0].size(), lanes[1].size(), lanes[2].size(), lanes[3].size(),
                                            lanes[4].size()};
    geometry(n, c, sizes);
    ensure(distance.fresh + distance.repeated == c && distance.tail_bits <= 15U * c &&
           sizes[2] == (distance.tail_bits + 7U) / 8U);
    constexpr std::size_t fixed = 108U;
    if (fixed >= incumbent) {
        return std::nullopt;
    }
    std::array<std::optional<Row>, 5U> chosen{};
    f::Work work{};
    work.lane_count = chosen.size();
    work.distance = distance;
    auto length = fixed;
    for (std::size_t j = 0U; j < chosen.size(); ++j) {
        chosen[j] = choose(std::move(lanes[j]));
        const auto& row = *chosen[j];
        ensure(row.logical == sizes[j] && row.bytes.size() <= row.logical);
        if (row.bytes.size() >= incumbent - length) {
            return std::nullopt;
        }
        length += row.bytes.size();
        work.logical += row.logical;
        work.stored += row.bytes.size();
        if (row.mode == 1U) {
            ++work.arithmetic;
        } else {
            ++work.raw;
        }
    }
    ensure(length == fixed + work.stored && length < incumbent && length < n);
    Bytes packet;
    packet.reserve(length);
    ensure(packet.capacity() <= length);
    for (auto byte : kind) {
        packet.push_back(static_cast<std::byte>(byte));
    }
    put(packet, n);
    put(packet, c);
    put(packet, 5U);
    put(packet, 0U);
    for (const auto& opt : chosen) {
        const auto& row = *opt;
        put(packet, row.logical);
        put(packet, row.bytes.size());
        put(packet, row.bits);
        put(packet, row.mode);
    }
    for (const auto& opt : chosen) {
        packet.insert(packet.end(), opt->bytes.begin(), opt->bytes.end());
    }
    put(packet, checksum(packet));
    ensure(packet.size() == length);
    return f::Candidate{std::move(packet), work};
}
struct Spec {
    std::size_t raw{}, size{}, offset{};
    std::uint32_t bits{}, mode{};
};
}  // namespace detail

[[nodiscard]] inline f::Restored decode(View packet, std::size_t budget) {
    ensure(budget >= named && packet.size() >= 108U && packet.size() < maximum);
    for (std::size_t i = 0U; i < kind.size(); ++i) {
        ensure(std::to_integer<unsigned>(packet[i]) == kind[i]);
    }
    const auto n = static_cast<std::size_t>(detail::get(packet, 8U));
    const auto count = static_cast<std::size_t>(detail::get(packet, 12U));
    ensure(n > 0U && n <= maximum && packet.size() < n && detail::get(packet, 16U) == 5U &&
           detail::get(packet, 20U) == 0U);
    const auto end = packet.size() - 4U;
    ensure(detail::checksum(packet.first(end)) == detail::get(packet, end));
    std::size_t next = 104U;
    std::array<detail::Spec, 5U> spec{};
    std::array<std::size_t, 5U> sizes{};
    for (std::size_t j = 0U; j < spec.size(); ++j) {
        const auto at = 24U + 16U * j;
        const auto raw = static_cast<std::size_t>(detail::get(packet, at));
        const auto size = static_cast<std::size_t>(detail::get(packet, at + 4U));
        const auto bits = detail::get(packet, at + 8U);
        const auto mode = detail::get(packet, at + 12U);
        ensure(raw <= maximum && next <= end && size <= end - next);
        if (mode == 0U) {
            ensure(size == raw && bits == 0U);
        } else {
            ensure(mode == 1U && raw > 0U && size > 0U && size < raw && bits >= 34U && bits <= 112U * raw + 34U &&
                   size == (bits + 7U) / 8U);
        }
        sizes[j] = raw;
        spec[j] = {raw, size, next, bits, mode};
        next += size;
    }
    ensure(next == end);
    detail::geometry(n, count, sizes);
    f::Lanes restore{};
    f::Work work{};
    work.lane_count = restore.size();
    for (std::size_t j = 0U; j < spec.size(); ++j) {
        const auto& row = spec[j];
        const auto payload = packet.subspan(row.offset, row.size);
        if (row.mode == 0U) {
            ensure(row.raw == 0U || !a::encode(payload, row.raw - 1U).has_value());
            restore[j].assign(payload.begin(), payload.end());
            ++work.raw;
        } else {
            restore[j] = a::decode(payload, row.bits, row.raw).bytes;
            ++work.arithmetic;
        }
        ensure(restore[j].size() == row.raw && restore[j].capacity() <= row.raw);
        work.logical += row.raw;
        work.stored += row.size;
    }
    auto distance = d::decode(restore[1], restore[2], count);
    work.distance = distance.work;
    sp::Lanes original{std::move(restore[0]), std::move(distance.plane), std::move(restore[3]), std::move(restore[4])};
    auto output = sp::decode_raw_lanes(n, count, original, n);
    ensure(output.size() == n && output.capacity() <= n && packet.size() == 108U + work.stored);
    return f::Restored{std::move(output), work};
}

[[nodiscard]] inline std::optional<f::Candidate> phrase(View input, const sp::Plan& plan, std::size_t incumbent,
                                                        f::Admission admitted) {
    detail::admission(input, incumbent, admitted);
    if (108U >= incumbent) {
        return std::nullopt;
    }
    auto result = [&]() {
        auto old =
            sp::pack_raw_lanes(input, plan, sp::LaneAdmission{old_raw + sizeof(sp::Lanes), admitted.verify_bytes});
        for (const auto& row : old) {
            ensure(row.capacity() <= row.size());
        }
        auto distance = d::encode(old[1], plan.phrases.size());
        f::Lanes lanes{std::move(old[0]), std::move(distance.tags), std::move(distance.tail), std::move(old[2]),
                       std::move(old[3])};
        return detail::write(std::move(lanes), distance.work, input.size(), plan.phrases.size(), incumbent);
    }();
    if (result) {
        const auto cold = decode(result->body, admitted.named_bytes);
        ensure(cold.work == result->work && std::ranges::equal(cold.bytes, input));
    }
    return result;
}
}  // namespace flitz::research::distance_class_frame_oracle
