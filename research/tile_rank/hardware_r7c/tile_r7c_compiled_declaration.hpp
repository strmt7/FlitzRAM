// Original targeted R7c compiled-shader declaration framing.
// This is not a D3D shader validator, reflection API, decoder or loader.
#pragma once

#include "tile_r7c_native_input.hpp"
#include <array>
#include <cstddef>
#include <cstdint>

namespace flitz::research::tile_r7c::compiled_declaration {
namespace ni = flitz::research::tile_r7c::native_input;
namespace digest = ni::digest;
inline constexpr std::size_t max_chunks = 32U;
inline constexpr std::size_t max_pairs = max_chunks * (max_chunks - 1U) / 2U;
inline constexpr std::size_t max_words = (ni::max_shader_bytes - 44U) / 4U;
static_assert(max_pairs == 496U && max_words == 16388U);

enum class Status : std::uint8_t {
    ok,
    role_width,
    extent,
    magic,
    directory,
    chunk,
    shader_kind,
    shader_model,
    opcode,
    dynamic_linkage,
    thread_shape,
    thread_duplicate,
    thread_dimensions,
    custom_class,
    custom_extent,
    instruction_extent,
    extension_extent,
    extension_kind,
    thread_missing
};

struct Work {
    std::uint32_t parts = 0U;
    std::uint32_t pairs = 0U;
    std::uint32_t words = 0U;
    std::uint32_t instructions = 0U;
    std::uint32_t custom = 0U;
    std::uint32_t extensions = 0U;
    std::uint32_t thread_width = 0U;
    constexpr bool operator==(const Work&) const noexcept = default;
};
struct Result {
    Status status = Status::extent;
    Work work{};
    constexpr bool operator==(const Result&) const noexcept = default;
};
[[nodiscard]] constexpr Result failure(Status status) noexcept {
    return {status, {}};
}
[[nodiscard]] constexpr bool reserved(std::uint32_t op) noexcept {
    return op > 234U || op == 107U || op == 112U || op == 209U || op == 218U;
}
[[nodiscard]] constexpr bool dynamic_linkage(std::uint32_t op) noexcept {
    return op == 120U || op == 144U || op == 145U || op == 146U;
}

[[nodiscard]] inline Result inspect(digest::View body, std::uint32_t expected_width) noexcept {
    // All reads are reached only with the containing byte/word range proved.
    // Unknown non-code chunks and opaque operands are deliberately not interpreted.
    if (expected_width != 128U && expected_width != 256U)
        return failure(Status::role_width);
    if (body.size() < 44U || body.size() > ni::max_shader_bytes)
        return failure(Status::extent);
    if (ni::le32(body, 0U) != ni::dxbc || ni::le32(body, 20U) != 1U || ni::le32(body, 24U) != body.size())
        return failure(Status::magic);
    const auto parts = ni::le32(body, 28U);
    if (parts == 0U || parts > max_chunks || 32U + 4U * parts > body.size())
        return failure(Status::directory);
    const auto table_end = static_cast<std::size_t>(32U + 4U * parts);
    std::array<ni::Extent, max_chunks> ranges{};
    std::size_t code_base = 0U, code_words = 0U;
    Work work{};
    work.parts = parts;
    for (std::uint32_t i = 0U; i < parts; ++i) {
        const auto start = static_cast<std::size_t>(ni::le32(body, 32U + 4U * i));
        if (start < table_end || start % 4U != 0U || start > body.size() || body.size() - start < 8U)
            return failure(Status::chunk);
        const auto tag = ni::le32(body, start);
        const auto extent = static_cast<std::size_t>(ni::le32(body, start + 4U));
        if (extent > body.size() - start - 8U)
            return failure(Status::chunk);
        const ni::Extent r{start, start + 8U + extent};
        for (std::uint32_t j = 0U; j < i; ++j) {
            ++work.pairs;
            if (ni::intersects(r, ranges[j]))
                return failure(Status::chunk);
        }
        ranges[i] = r;
        if (tag == ni::dxil)
            return failure(Status::shader_kind);
        if (tag == ni::shdr || tag == ni::shex) {
            if (code_base != 0U || extent < 8U || extent % 4U != 0U)
                return failure(Status::shader_kind);
            code_base = start + 8U;
            code_words = extent / 4U;
        }
    }
    if (code_base == 0U)
        return failure(Status::shader_kind);
    const auto word = [body, code_base](std::size_t ordinal) noexcept {
        return ni::le32(body, code_base + ordinal * 4U);
    };
    if (word(0U) != ni::compute_5_1 || word(1U) != code_words)
        return failure(Status::shader_model);
    // Code length and table geometry already bound every word to max_words.
    if (code_words > max_words || work.pairs > max_pairs)
        return failure(Status::instruction_extent);
    work.words = static_cast<std::uint32_t>(code_words);
    std::size_t at = 2U;
    std::uint32_t declarations = 0U;
    while (at < code_words) {
        const auto remaining = code_words - at;
        const auto token = word(at);
        const auto op = token & 2047U;
        if (reserved(op))
            return failure(Status::opcode);
        if (dynamic_linkage(op))
            return failure(Status::dynamic_linkage);
        std::size_t length = 0U;
        if (op == 155U) {
            // Fixed unextended DCL_THREAD_GROUP: length four, zero controls.
            if (token != 0x0400009bU || remaining < 4U)
                return failure(Status::thread_shape);
            if (declarations != 0U)
                return failure(Status::thread_duplicate);
            if (word(at + 1U) != expected_width || word(at + 2U) != 1U || word(at + 3U) != 1U)
                return failure(Status::thread_dimensions);
            declarations = 1U;
            length = 4U;
        } else if (op == 53U) {
            // Custom data is opaque. Only the fixed immediate constant buffer
            // declaration class is supported by this closed research profile.
            if ((token >> 11U) != 3U)
                return failure(Status::custom_class);
            if (remaining < 2U)
                return failure(Status::custom_extent);
            length = static_cast<std::size_t>(word(at + 1U));
            if (length < 2U || length > remaining || (length - 2U) % 4U != 0U)
                return failure(Status::custom_extent);
            ++work.custom;
        } else {
            // Standard instruction length includes its opcode and extension
            // words. The declared frame's opaque operand bytes are skipped.
            length = static_cast<std::size_t>((token >> 24U) & 127U);
            if (length == 0U || length > remaining)
                return failure(Status::instruction_extent);
            bool more = (token >> 31U) != 0U;
            std::size_t j = 1U;
            while (more) {
                if (j >= length || j > 3U)
                    return failure(Status::extension_extent);
                const auto extension = word(at + j);
                if ((extension & 63U) > 3U)
                    return failure(Status::extension_kind);
                more = (extension >> 31U) != 0U;
                ++work.extensions;
                ++j;
            }
        }
        at += length;
        ++work.instructions;
    }
    if (declarations != 1U)
        return failure(Status::thread_missing);
    if (at != code_words)
        return failure(Status::instruction_extent);
    work.thread_width = expected_width;
    return {Status::ok, work};
}
}  // namespace flitz::research::tile_r7c::compiled_declaration
