#pragma once

// Opt-in predecessor transport for the compact adaptive-page parser.
// Numeric R32_UINT words have a canonical little-endian octet interpretation.
// No frame grammar, encoder policy, owner, quota, or default is changed.
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>

namespace flitzram::experimental::adaptive_page::gpu_compact {
using Word = std::uint32_t;
using Octet = unsigned char;
using Words = std::span<Word>;
using ConstWords = std::span<const Word>;
using Octets = std::span<Octet>;
using ConstOctets = std::span<const Octet>;

inline constexpr std::size_t page_bytes = 4096;
inline constexpr std::size_t valid = 4094;
inline constexpr Word missing = 4095;
inline constexpr std::size_t buckets = 512;
inline constexpr std::size_t chunks = 512;
inline constexpr std::size_t input_stride = 1024;
inline constexpr std::size_t payload_words = 1536;
inline constexpr std::size_t output_stride = 1544;
inline constexpr std::size_t status_stride = 520;
inline constexpr std::size_t compact_bytes = 6144;
inline constexpr std::size_t max_pages = 32;
inline constexpr std::size_t max_transport_bytes =
    max_pages * (input_stride + output_stride + status_stride) * sizeof(Word);
inline constexpr std::size_t chronology_scratch_bytes = buckets * sizeof(std::uint16_t);
static_assert(sizeof(Word) == 4 && sizeof(std::uint16_t) == 2);
static_assert(max_transport_bytes == 395264 && chronology_scratch_bytes == 1024);

enum class Result { admissible, count, extent, overlap, status, guard, content };

[[nodiscard]] constexpr bool valid_count(std::size_t n) noexcept {
    return n >= 1 && n <= max_pages;
}
[[nodiscard]] constexpr Word output_seed(std::size_t i) noexcept {
    return 0xA5A50000U ^ (static_cast<Word>(i) * 0x9E3779B1U);
}
[[nodiscard]] constexpr Word status_seed(std::size_t i) noexcept {
    return 0xD0000000U | static_cast<Word>(i);
}

namespace detail {
template<class A, class B>
[[nodiscard]] inline bool overlap(std::span<A> a, std::span<B> b) noexcept {
    const auto x = std::as_bytes(a);
    const auto y = std::as_bytes(b);
    if (x.empty() || y.empty()) return false;
    const std::less<const std::byte*> less{};
    return less(x.data(), y.data() + y.size()) && less(y.data(), x.data() + x.size());
}
[[nodiscard]] constexpr Word octet(ConstWords src, std::size_t at) noexcept {
    return (src[at / 4U] >> (8U * (at % 4U))) & 255U;
}
[[nodiscard]] constexpr std::size_t bucket(ConstWords src, std::size_t at) noexcept {
    return (251U * octet(src, at) ^ 31U * octet(src, at + 1U) ^ octet(src, at + 2U)) & 511U;
}
[[nodiscard]] inline Result geometry(std::size_t n, ConstWords source,
                                     ConstWords output, ConstWords status) noexcept {
    if (!valid_count(n)) return Result::count;
    if (source.size() != n * input_stride || output.size() != n * output_stride ||
        status.size() != n * status_stride) return Result::extent;
    if (overlap(source, output) || overlap(source, status) || overlap(output, status))
        return Result::overlap;
    return Result::admissible;
}
// Start with a new table for each page, every field written once.
[[nodiscard]] inline Word next(ConstWords q, std::size_t at,
                              std::array<std::uint16_t, buckets>& recent) noexcept {
    if (at >= valid) return missing;
    const auto k = bucket(q, at);
    const Word prev = recent[k];
    recent[k] = static_cast<std::uint16_t>(at);
    return prev;
}
[[nodiscard]] constexpr std::array<Word, 3> pack8(const std::array<Word, 8>& v) noexcept {
    return {
        v[0] | (v[1] << 12U) | ((v[2] & 255U) << 24U),
        (v[2] >> 8U) | (v[3] << 4U) | (v[4] << 16U) | ((v[5] & 15U) << 28U),
        (v[5] >> 4U) | (v[6] << 8U) | (v[7] << 20U)
    };
}
} // namespace detail

// Convert caller-owned transformed q bytes into complete numeric input words.
// All geometry is checked before any output is touched. Caller keeps these
// immutable until result validation and, separately, any actual GPU retirement.
[[nodiscard]] inline Result pack_input(std::size_t n, ConstOctets q, Words out) noexcept {
    if (!valid_count(n)) return Result::count;
    if (q.size() != n * page_bytes || out.size() != n * input_stride) return Result::extent;
    if (detail::overlap(q, out)) return Result::overlap;
    for (std::size_t i = 0; i < out.size(); ++i) {
        const auto j = i * 4U;
        out[i] = Word{q[j]} | (Word{q[j + 1U]} << 8U) |
                 (Word{q[j + 2U]} << 16U) | (Word{q[j + 3U]} << 24U);
    }
    return Result::admissible;
}

// Portable exact CPU fallback. Neither allocation nor physical peak is implied
// by the named scratch constant; the caller owns the three transport spans.
[[nodiscard]] inline Result cpu_fallback(std::size_t n, ConstWords source,
                                        Words output, Words status) noexcept {
    const auto check = detail::geometry(n, source, output, status);
    if (check != Result::admissible) return check;
    for (std::size_t i = 0; i < output.size(); ++i) output[i] = output_seed(i);
    for (std::size_t i = 0; i < status.size(); ++i) status[i] = status_seed(i);
    for (std::size_t page = 0; page < n; ++page) {
        const auto q = source.subspan(page * input_stride, input_stride);
        auto dst = output.subspan(page * output_stride, payload_words);
        auto flags = status.subspan(page * status_stride, chunks);
        std::array<std::uint16_t, buckets> recent{};
        recent.fill(static_cast<std::uint16_t>(missing));
        for (std::size_t g = 0; g < chunks; ++g) {
            std::array<Word, 8> v{};
            for (std::size_t j = 0; j < v.size(); ++j)
                v[j] = detail::next(q, 8U * g + j, recent);
            const auto w = detail::pack8(v);
            for (std::size_t j = 0; j < w.size(); ++j) dst[3U * g + j] = w[j];
            flags[g] = 0;
        }
    }
    return Result::admissible;
}

// Whole readback verification. Independent pair-octet packing compares every
// payload byte, not just status, checksum, guard, or an active prefix. This
// validates bytes against the current immutable input, not GPU execution,
// write counts, device/driver correctness or historical completion.
[[nodiscard]] inline Result validate(std::size_t n, ConstWords source,
                                    ConstWords output, ConstWords status) noexcept {
    const auto check = detail::geometry(n, source, output, status);
    if (check != Result::admissible) return check;
    for (std::size_t page = 0; page < n; ++page) {
        const auto q = source.subspan(page * input_stride, input_stride);
        const auto dst = output.subspan(page * output_stride, payload_words);
        const auto st = page * status_stride;
        const auto out = page * output_stride;
        for (std::size_t i = 0; i < chunks; ++i)
            if (status[st + i] != 0) return Result::status;
        for (std::size_t i = chunks; i < status_stride; ++i)
            if (status[st + i] != status_seed(st + i)) return Result::guard;
        for (std::size_t i = payload_words; i < output_stride; ++i)
            if (output[out + i] != output_seed(out + i)) return Result::guard;
        // Byte pair chronology deliberately does not use pack8 or next().
        std::array<std::uint16_t, buckets> prior{};
        prior.fill(static_cast<std::uint16_t>(missing));
        for (std::size_t at = 0; at < page_bytes;) {
            std::array<Word, 2> fields{missing, missing};
            for (auto& f : fields) {
                if (at < valid) {
                    const auto k = detail::bucket(q, at);
                    f = prior[k];
                    prior[k] = static_cast<std::uint16_t>(at);
                }
                ++at;
            }
            const auto b = 3U * (at / 2U - 1U);
            if (detail::octet(dst, b) != (fields[0] & 255U) ||
                detail::octet(dst, b + 1U) != ((fields[0] >> 8U) | ((fields[1] & 15U) << 4U)) ||
                detail::octet(dst, b + 2U) != (fields[1] >> 4U)) return Result::content;
        }
    }
    return Result::admissible;
}

// Expose the compact predecessor bytes only after all pages pass. Destination
// must be exclusive and disjoint from every transport role. On any refusal
// destination is untouched. Caller must guarantee source/readback immutable
// for the entire call and external serialization; no concurrent DMA allowed.
[[nodiscard]] inline Result materialize(std::size_t n, ConstWords source,
                                       ConstWords output, ConstWords status,
                                       Octets compact) noexcept {
    const auto check = detail::geometry(n, source, output, status);
    if (check != Result::admissible) return check;
    if (compact.size() != n * compact_bytes) return Result::extent;
    if (detail::overlap(compact, source) || detail::overlap(compact, output) ||
        detail::overlap(compact, status)) return Result::overlap;
    const auto result = validate(n, source, output, status);
    if (result != Result::admissible) return result;
    for (std::size_t page = 0; page < n; ++page) {
        const auto dst = output.subspan(page * output_stride, payload_words);
        for (std::size_t i = 0; i < compact_bytes; ++i)
            compact[page * compact_bytes + i] = static_cast<Octet>(detail::octet(dst, i));
    }
    return Result::admissible;
}
} // namespace flitzram::experimental::adaptive_page::gpu_compact
