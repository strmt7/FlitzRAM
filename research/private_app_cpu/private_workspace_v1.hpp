// Original explicit internal private-app V1 workspace command ingredient.
// Named requested storage only. No pressure sample, OS, file, driver or product route.
#pragma once
#include "private_workspace_command_v1.hpp"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>

namespace flitz::research::private_v1_workspace {
enum class Status : std::uint8_t {
    syntax, alias, busy, state, stale, occupied, empty, extent, cancelled, child_refused,
    quarantined, created, observed, committed, restored, closed
};
struct Reply {
    Status status{Status::syntax};
    store::Status child{store::Status::record};
    std::uint64_t generation{};
    std::size_t occupied{},logical{},named_retained{},preview_size{};
    std::array<SlotSummary,slots> rows{};
    std::array<Byte,max_preview> preview{};
};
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
