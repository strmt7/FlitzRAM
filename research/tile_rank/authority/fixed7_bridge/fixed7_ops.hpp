// Original native-shaped multi-owner bridge composition research.
// Abstract invented Ops only; no native pointer, file, loader or GPU call.
#pragma once
#include "fixed7_shapes.hpp"
#include "fixed7_bytes_sha.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace flitz::research::fixed7_bridge {
enum class Phase : std::uint8_t { initial, named, final };
struct Role {
    Phase phase{};
    std::uint8_t ordinal{};
    [[nodiscard]] constexpr bool root() const noexcept { return ordinal < 3U; }
    [[nodiscard]] constexpr bool original() const noexcept { return phase == Phase::initial; }
    [[nodiscard]] constexpr bool operator==(const Role&) const noexcept = default;
};
enum class RecordClass : std::uint8_t { id = 18, standard = 1, attribute = 9 };
[[nodiscard]] constexpr std::size_t record_extent(RecordClass kind) noexcept {
    switch (kind) {
    case RecordClass::id: return fo::id_extent;
    case RecordClass::standard: return fo::standard_extent;
    case RecordClass::attribute: return fo::attribute_extent;
    }
    return 0U;
}
struct RecordCall {
    bool natural{}, typed{};
    std::int32_t result{};
    std::size_t extent{};
    std::array<std::uint8_t,24U> bytes{};
};
struct DescriptorCall { bool natural{}, typed{}; std::uint32_t status{}; std::uint64_t token{}; };
struct LengthCall { bool natural{}, typed{}; std::uint32_t value{}; };
struct CopyCall { bool natural{}, typed{}; std::size_t extent{}; };
struct PositionCall { bool natural{}, typed{}; std::int64_t value{}; };
enum class LogicalEvent : std::uint8_t { typed_join, acl_join };
// All raw values are opaque invented tokens. The actual future adapter is
// separately qualified; no pointer interpretation or Win32 call here.
// Logical events merely let an inert fixture observe checks, never decide them.
struct Ops {
    virtual fo::Boolean gate(bool final) noexcept = 0;
    virtual fo::Raw scratch_alloc(std::size_t extent) noexcept = 0;
    virtual fo::Natural scratch_free(std::uint64_t token) noexcept = 0;
    virtual fo::Raw open(Role role) noexcept = 0;
    virtual fo::Boolean pretransfer(Role role, std::uint64_t raw) noexcept = 0;
    virtual fo::Handoff safe(Role role, std::uint64_t raw, bool owns) noexcept = 0;
    virtual fo::Handoff stream(Role role, std::uint64_t safe_token) noexcept = 0;
    virtual fo::Boolean addref(Role role, std::uint64_t safe_token) noexcept = 0;
    virtual fo::Raw dangerous(Role role, std::uint64_t safe_token) noexcept = 0;
    virtual RecordCall record(Role role, std::uint64_t raw, std::uint64_t scratch,
                              RecordClass kind, std::size_t expected_extent) noexcept = 0;
    virtual void observe(LogicalEvent event, Role role) noexcept = 0;
    virtual DescriptorCall descriptor(Role role, std::uint64_t raw,
                                      std::uint32_t object_type,
                                      std::uint32_t information) noexcept = 0;
    virtual fo::Boolean descriptor_valid(Role role, std::uint64_t token) noexcept = 0;
    virtual LengthCall descriptor_length(Role role, std::uint64_t token) noexcept = 0;
    virtual CopyCall descriptor_copy(Role role, std::uint64_t token,
                                     std::span<std::uint8_t> private_output) noexcept = 0;
    virtual fo::Raw descriptor_free(Role role, std::uint64_t token) noexcept = 0;
    virtual fo::Boolean begin_read(Role role, std::uint8_t pass, std::uint64_t stream,
                                   std::uint64_t extent) noexcept = 0;
    virtual ReadValue read_piece(Role role, std::uint64_t stream,
                                 std::span<std::uint8_t> private_output) noexcept = 0;
    virtual PositionCall read_position(Role role, std::uint64_t stream) noexcept = 0;
    virtual fo::Natural release(Role role, std::uint64_t safe_token) noexcept = 0;
    virtual fo::Dispose dispose(Role role, std::uint64_t stream_token,
                                std::uint64_t safe_token) noexcept = 0;
    virtual fo::RawClose close_raw(Role role, std::uint64_t raw) noexcept = 0;
protected:
    ~Ops() = default;
};
struct Counters {
    std::uint32_t open_attempts{}, opened{}, safe_attempts{}, stream_attempts{},
        addref_attempts{}, borrow_attempts{}, query_attempts{}, queries{},
        typed_sets{}, acl_calls{}, acl_copied{}, acl_free_attempts{},
        acl_known_free{}, acl_parsed{}, read_attempts{}, read_passes{},
        read_accepted{}, raw_close_attempts{}, raw_known_close{},
        ref_release_attempts{}, managed_dispose_attempts{}, managed_known_dispose{},
        scratch_free_attempts{}, scratch_known_free{};
    std::uint64_t read_bytes{};
    [[nodiscard]] constexpr bool operator==(const Counters&) const noexcept = default;
};
struct Slot {
    Role role{};
    fo::Owner raw_owner{fo::Owner::none}, safe_owner{fo::Owner::none}, ref{fo::Owner::none};
    std::uint64_t raw{}, safe_token{}, stream_token{}, reported_raw{}, reported_safe{}, borrowed{};
    bool reserved{};
};
struct OwnedRecords {
    std::array<std::uint8_t,fo::id_extent> id{};
    std::array<std::uint8_t,fo::standard_extent> standard{};
    std::array<std::uint8_t,fo::attribute_extent> attribute{};
    [[nodiscard]] fo::Bundle view() const noexcept { return {id,standard,attribute}; }
};
struct OwnedAcl {
    std::array<std::uint8_t,sd_cap> bytes{};
    std::size_t extent{};
    [[nodiscard]] View view() const noexcept { return {bytes.data(),extent}; }
};
struct OwnedLeaf {
    std::unique_ptr<std::uint8_t[]> bytes;
    std::size_t extent{};
    digest::Digest initial_sha{};
    bool hash_valid{};
};
} // namespace flitz::research::fixed7_bridge
