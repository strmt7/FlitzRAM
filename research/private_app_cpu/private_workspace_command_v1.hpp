// Original pure private V1 workspace command shape and ASCII parser.
// No direct session/owner execution, pressure sample, OS or I/O.
#pragma once
#include "common_block_store/block_store_v1.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace flitz::research::private_v1_workspace {
namespace store=flitz::research::private_v1_store;
namespace codec=flitz::codec::v1;
using Byte=codec::Byte;
inline constexpr std::size_t slots=8U, max_each=16384U, max_preview=slots*max_each;
inline constexpr std::size_t max_wire_each=codec::fixed+max_each;
inline constexpr std::size_t retained_limit=store::fixed_named+slots*max_wire_each;
inline constexpr std::size_t child_stage_cap=32U*1024U*1024U;
inline constexpr std::size_t outer_named=512U*1024U, combined_named=child_stage_cap+outer_named;
inline constexpr std::size_t line_limit=2U*max_each+64U, command_limit=128U;
inline constexpr std::size_t token_limit=2U+3U*slots;
static_assert(retained_limit==197120U && max_preview==131072U && line_limit==32832U);
static_assert(retained_limit+2U*max_wire_each+max_each+codec::encode_named+codec::decode_named==31518968U);
static_assert(retained_limit+codec::decode_named+max_each==10344764U);
static_assert(retained_limit+codec::decode_named+max_each+max_preview==10475836U);
static_assert(31518968U<child_stage_cap && child_stage_cap<=store::maximum_stage);
static_assert(combined_named==34078720U && slots<=store::maximum_batch_ranges && max_each<=codec::maximum);
enum class Op : std::uint8_t { invalid, create, status, put, replace, read, batch, erase, close };
struct Command {
    Op op{Op::invalid};
    bool confirmed{};
    std::uint64_t generation{};
    std::size_t index{},offset{},size{},count{};
    std::array<store::ReadRange,slots> ranges{};
    std::array<Byte,max_each> data{};
};
struct SlotSummary {
    bool occupied{};
    std::uint64_t revision{};
    std::size_t logical{},wire{};
    codec::Codec codec_id{};
    bool operator==(const SlotSummary&) const noexcept=default;
};
// Strict bounded canonical ASCII command. Invalid has all other fields zero.
[[nodiscard]] Command parse(std::string_view line) noexcept;
// Exact pure typed shape for a separate explicitly pressure-admitted consumer.
[[nodiscard]] bool canonical_command(const Command& command) noexcept;
} // namespace flitz::research::private_v1_workspace
