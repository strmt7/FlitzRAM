// Original explicit internal private-app V1 workspace command ingredient.
// Named requested storage only. No pressure sample, OS, file, driver or product route.
#pragma once
#include "common_block_store/block_store_v1.hpp"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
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
enum class Status : std::uint8_t {
    syntax, alias, busy, state, stale, occupied, empty, extent, cancelled, child_refused,
    quarantined, created, observed, committed, restored, closed
};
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
struct Reply {
    Status status{Status::syntax};
    store::Status child{store::Status::record};
    std::uint64_t generation{};
    std::size_t occupied{},logical{},named_retained{},preview_size{};
    std::array<SlotSummary,slots> rows{};
    std::array<Byte,max_preview> preview{};
};
// Strict bounded canonical ASCII command. Invalid has all other fields zero.
[[nodiscard]] Command parse(std::string_view line) noexcept;
[[nodiscard]] std::string_view status_name(Status value) noexcept;
[[nodiscard]] bool success(Status value) noexcept;
// One externally lifetime-synchronized session. The controller does not
// expose an internal owner, data alias or provider. Contention/alias refuses
// without writing the borrowed reply; every other ordinary refusal clears it.
// Commands/Reply/stop complete object ranges must be valid, stable and disjoint.
// Stop is monotonic seq_cst; an arbitrarily late stop may not veto success.
// Quarantined is sticky and does not assert an impossible committed child was
// rolled back. No retry/fallback. Destructor is normal private memory lifetime,
// not an OS wipe, persistence or explicit close receipt.
class Session final {
  public:
    Session() noexcept=default;
    Session(const Session&)=delete;
    Session& operator=(const Session&)=delete;
    Session(Session&&)=delete;
    Session& operator=(Session&&)=delete;
    ~Session() noexcept=default;
    [[nodiscard]] Status dispatch(const Command& request,Reply& out,
                                  const std::atomic_bool& stop) noexcept;
  private:
    enum class Phase : std::uint8_t { fresh, open, closed, quarantined };
    std::unique_ptr<store::StoreV1> owner_{};
    std::atomic_flag entered_{};
    Phase phase_{Phase::fresh};
};
// Deliberately separate fixed explicit developer CLI, not an ordinary default.
[[nodiscard]] int run_stdio() noexcept;
} // namespace flitz::research::private_v1_workspace
