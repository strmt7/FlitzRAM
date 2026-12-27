#pragma once

// Independent private complete semantic-literal reader/writer. The earlier
// independent A entropy and LE/CRC primitives and the independent SL lane
// oracle are used; no primary SL frame encoder/decoder is invoked.
#include "../adaptive_context/adaptive_context_frame_oracle.hpp"
#include "semantic_literal_frame.hpp"
#include "semantic_literal_oracle.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace flitz::research::semantic_literal_frame_oracle {
namespace f = semantic_literal_frame;
namespace a = adaptive_oracle;
namespace af = adaptive_frame_oracle;
namespace sl = semantic_literal;
namespace so = semantic_literal_oracle;
namespace sp = flitzzip::research::self_phrase;
using a::ensure;
using f::Bytes;
using f::View;
inline constexpr std::array<unsigned, 8U> kind{70U, 90U, 83U, 76U, 48U, 48U, 48U, 49U};
inline constexpr std::size_t maximum = 65536U, named = 1739765U, fixed = 92U;
namespace detail {
struct Row {
    std::size_t raw{};
    std::uint32_t bits{}, mode{};
    Bytes bytes;
};
struct Spec {
    std::size_t raw{}, size{}, offset{};
    std::uint32_t bits{}, mode{};
};
inline void geometry(std::size_t n, std::size_t c, const std::array<std::size_t, 4U>& size) {
    ensure(n > 0U && n <= maximum && c != 0U && c <= n / 4U && size[0] >= c + 1U && size[0] <= 3U * (c + 1U) &&
           size[1] == 2U * c && size[2] == 2U * c && size[3] != 0U && size[3] <= n - 4U * c);
    std::size_t sum = 0U;
    for (auto count : size) {
        ensure(count <= maximum && count <= 114691U - sum);
        sum += count;
    }
    ensure(sum <= n + 3U * c + 3U);
}
inline void account(f::Work& work, std::size_t raw, std::size_t size, std::uint32_t mode) {
    ensure(raw <= maximum && size <= raw && mode <= 2U);
    work.logical += raw;
    work.stored += size;
    switch (mode) {
    case 0U:
        ++work.raw;
        break;
    case 1U:
        ++work.generic;
        break;
    case 2U:
        ++work.semantic;
        break;
    default:
        ensure(false);
    }
}
inline void valid(std::size_t raw, std::size_t size, std::uint32_t bits, std::uint32_t mode, std::size_t ordinal) {
    if (mode == 0U) {
        ensure(size == raw && bits == 0U);
        return;
    }
    ensure(mode == (ordinal == 3U ? 2U : 1U) && raw != 0U && size > 0U && size < raw && bits >= 34U &&
           bits <= 112U * raw + 34U && size == (bits + 7U) / 8U);
}
inline void admit(View input, std::size_t incumbent, f::Admission given) {
    ensure(input.size() > 0U && input.size() <= maximum && incumbent > 0U && incumbent <= input.size() &&
           given.named_bytes >= named && given.body_cap >= incumbent && given.body_cap <= maximum &&
           given.verify_bytes <= maximum && given.output_cap >= input.size());
}
}  // namespace detail

[[nodiscard]] inline f::Restored decode(View packet, std::size_t budget, std::size_t output_cap) {
    using namespace detail;
    ensure(budget >= named && packet.size() >= fixed && packet.size() < maximum);
    for (std::size_t j = 0U; j < kind.size(); ++j)
        ensure(std::to_integer<unsigned>(packet[j]) == kind[j]);
    const auto n = static_cast<std::size_t>(af::detail::get(packet, 8U));
    const auto c = static_cast<std::size_t>(af::detail::get(packet, 12U));
    ensure(n > packet.size() && n <= maximum && n <= output_cap && af::detail::get(packet, 16U) == 4U &&
           af::detail::get(packet, 20U) == 0U);
    const auto tail = packet.size() - 4U;
    ensure(af::detail::checksum(packet.first(tail)) == af::detail::get(packet, tail));
    std::size_t next = 88U;
    std::array<Spec, 4U> spec{};
    std::array<std::size_t, 4U> sizes{};
    for (std::size_t j = 0U; j < 4U; ++j) {
        const auto at = 24U + 16U * j;
        const auto raw = static_cast<std::size_t>(af::detail::get(packet, at));
        const auto size = static_cast<std::size_t>(af::detail::get(packet, at + 4U));
        const auto bits = af::detail::get(packet, at + 8U), mode = af::detail::get(packet, at + 12U);
        ensure(raw <= maximum && next <= tail && size <= tail - next);
        valid(raw, size, bits, mode, j);
        spec[j] = {raw, size, next, bits, mode};
        sizes[j] = raw;
        next += size;
    }
    ensure(next == tail);
    geometry(n, c, sizes);
    std::array<Bytes, 3U> schedule_rows{};
    f::Work work{};
    for (std::size_t j = 0U; j < 3U; ++j) {
        const auto& row = spec[j];
        const auto payload = packet.subspan(row.offset, row.size);
        if (row.mode == 0U) {
            ensure(row.raw != 0U && !a::encode(payload, row.raw - 1U));
            schedule_rows[j] = Bytes(payload.begin(), payload.end());
        } else {
            schedule_rows[j] = a::decode(payload, row.bits, row.raw).bytes;
        }
        ensure(schedule_rows[j].size() == row.raw && schedule_rows[j].capacity() <= row.raw);
        account(work, row.raw, row.size, row.mode);
    }
    const auto& literal = spec[3U];
    const sl::Schedule schedule{n, c, literal.raw, schedule_rows[0], schedule_rows[1], schedule_rows[2]};
    const auto method = literal.mode == 0U ? sl::Mode::raw : sl::Mode::semantic;
    auto decoded = so::decode(schedule, method, packet.subspan(literal.offset, literal.size), literal.bits,
                              sl::kNamedBytes, output_cap);
    ensure(decoded.size() == n && decoded.capacity() <= n);
    account(work, literal.raw, literal.size, literal.mode);
    ensure(work.raw + work.generic + work.semantic == 4U && work.semantic <= 1U &&
           work.stored == packet.size() - fixed);
    return {std::move(decoded), work};
}

[[nodiscard]] inline std::optional<f::Candidate> phrase(View input, const sp::Plan& plan, std::size_t incumbent,
                                                        f::Admission given) {
    using namespace detail;
    admit(input, incumbent, given);
    const auto n = input.size(), c = plan.phrases.size();
    auto result = [&]() -> std::optional<f::Candidate> {
        auto raw = sp::pack_raw_lanes(input, plan, sp::LaneAdmission{114691U + sizeof(sp::Lanes), given.verify_bytes});
        for (const auto& lane : raw)
            ensure(lane.capacity() <= lane.size());
        if (c == 0U || fixed >= incumbent)
            return std::nullopt;
        const std::array<std::size_t, 4U> sizes{raw[0].size(), raw[1].size(), raw[2].size(), raw[3].size()};
        geometry(n, c, sizes);
        const sl::Schedule schedule{n, c, sizes[3], raw[0], raw[1], raw[2]};
        auto special = so::encode(schedule, input, sl::kNamedBytes);
        ensure(special.mode == sl::Mode::raw || special.mode == sl::Mode::semantic);
        std::array<Row, 4U> rows{};
        const auto method = special.mode == sl::Mode::raw ? 0U : 2U;
        rows.back() = {sizes.back(), special.bits, method, std::move(special.bytes)};
        if (method == 0U)
            ensure(rows.back().bytes == raw.back());
        for (std::size_t j = 0U; j < 3U; ++j) {
            auto picked = af::detail::choose(std::move(raw[j]));
            rows[j] = {picked.logical, picked.bits, picked.mode, std::move(picked.bytes)};
        }
        std::size_t size = fixed;
        f::Work observed{};
        for (std::size_t j = 0U; j < rows.size(); ++j) {
            const auto& row = rows[j];
            ensure(row.raw == sizes[j] && row.bytes.size() <= row.raw && row.bytes.capacity() <= row.raw);
            valid(row.raw, row.bytes.size(), row.bits, row.mode, j);
            if (row.bytes.size() >= incumbent - size)
                return std::nullopt;
            size += row.bytes.size();
            account(observed, row.raw, row.bytes.size(), row.mode);
        }
        ensure(size < incumbent && size < n && size <= given.body_cap && observed.stored == size - fixed);
        Bytes packet;
        packet.reserve(size);
        ensure(packet.capacity() <= size);
        for (auto cbyte : kind)
            packet.push_back(static_cast<std::byte>(cbyte));
        af::detail::put(packet, n);
        af::detail::put(packet, c);
        af::detail::put(packet, 4U);
        af::detail::put(packet, 0U);
        for (const auto& row : rows) {
            af::detail::put(packet, row.raw);
            af::detail::put(packet, row.bytes.size());
            af::detail::put(packet, row.bits);
            af::detail::put(packet, row.mode);
        }
        for (const auto& row : rows)
            packet.insert(packet.end(), row.bytes.begin(), row.bytes.end());
        af::detail::put(packet, af::detail::checksum(packet));
        ensure(packet.size() == size);
        return f::Candidate{std::move(packet), observed};
    }();
    if (result) {
        const auto cold = decode(result->body, given.named_bytes, given.output_cap);
        ensure(cold.work == result->work && std::ranges::equal(cold.bytes, input));
    }
    return result;
}
}  // namespace flitz::research::semantic_literal_frame_oracle
