// Original invented fixed-two inbox FileID and one owning SafeHandle
// handoff policy. Portable facts only, no Windows or managed runtime calls,
// pointer interpretation, file, loader, trust, driver, native API or device.
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>

namespace flitz::research::fixed2_file_owner {
using View = std::span<const std::uint8_t>;
inline constexpr std::size_t id_extent = 24U;
inline constexpr std::size_t standard_extent = 24U;
inline constexpr std::size_t attribute_extent = 8U;
inline constexpr std::uint64_t leaf_cap = 8388608U;
inline constexpr std::size_t role_count = 5U;

enum class Shape : std::uint8_t {
    extent, fileid_shape, standard_shape, leaf_extent, reparse, attribute_shape,
    metadata_single, metadata_multi, metadata_root, repeat_refused, changed,
    same_typed, same_typed_tag_unassessed, same_typed_padding_unassessed,
    same_typed_unused_unassessed, role_count_error, role_shape, volume_changed,
    identity_alias, metadata
};
[[nodiscard]] constexpr std::string_view name(Shape s) noexcept {
    switch (s) {
    case Shape::extent: return "EXTENT";
    case Shape::fileid_shape: return "FILEID_SHAPE";
    case Shape::standard_shape: return "STANDARD_SHAPE";
    case Shape::leaf_extent: return "LEAF_EXTENT";
    case Shape::reparse: return "REPARSE";
    case Shape::attribute_shape: return "ATTRIBUTE_SHAPE";
    case Shape::metadata_single: return "METADATA_SINGLE";
    case Shape::metadata_multi: return "METADATA_MULTI";
    case Shape::metadata_root: return "METADATA_ROOT";
    case Shape::repeat_refused: return "REPEAT_REFUSED";
    case Shape::changed: return "CHANGED";
    case Shape::same_typed: return "SAME_TYPED";
    case Shape::same_typed_tag_unassessed: return "SAME_TYPED_TAG_UNASSESSED";
    case Shape::same_typed_padding_unassessed: return "SAME_TYPED_PADDING_UNASSESSED";
    case Shape::same_typed_unused_unassessed: return "SAME_TYPED_UNUSED_UNASSESSED";
    case Shape::role_count_error: return "ROLE_COUNT";
    case Shape::role_shape: return "ROLE_SHAPE";
    case Shape::volume_changed: return "VOLUME_CHANGED";
    case Shape::identity_alias: return "IDENTITY_ALIAS";
    case Shape::metadata: return "METADATA";
    }
    return "UNKNOWN_SHAPE";
}
using Id = std::array<std::uint8_t, 16U>;
struct Identity {
    std::uint64_t volume{};
    Id id{};
    [[nodiscard]] constexpr bool operator==(const Identity&) const noexcept = default;
};
struct Facts {
    Identity identity{};
    std::uint64_t allocation{}, eof{};
    std::uint32_t links{}, attributes{};
    bool directory{};
    [[nodiscard]] constexpr bool operator==(const Facts&) const noexcept = default;
};
struct Parsed {
    Shape status{Shape::extent};
    bool valid{};
    Facts facts{};
};
struct Bundle {
    View id, standard, attribute;
};
namespace detail {
[[nodiscard]] constexpr std::uint64_t le(View bytes, std::size_t offset,
                                          std::size_t extent) noexcept {
    // All callers have already proved each complete fixed record extent.
    std::uint64_t value = 0U;
    for (std::size_t j = 0U; j < extent; ++j)
        value |= static_cast<std::uint64_t>(bytes[offset+j]) << (8U*j);
    return value;
}
[[nodiscard]] constexpr bool zero(const Id& id) noexcept {
    for (std::uint8_t b : id)
        if (b != 0U) return false;
    return true;
}
[[nodiscard]] constexpr Parsed refuse(Shape status) noexcept {
    return {status, false, {}};
}
} // namespace detail

[[nodiscard]] constexpr Parsed parse(Bundle b, bool root) noexcept {
    if (b.id.size() != id_extent || b.standard.size() != standard_extent ||
        b.attribute.size() != attribute_extent)
        return detail::refuse(Shape::extent);
    Facts result{};
    result.identity.volume = detail::le(b.id, 0U, 8U);
    for (std::size_t j = 0U; j < result.identity.id.size(); ++j)
        result.identity.id[j] = b.id[8U+j];
    if (result.identity.volume == 0U || detail::zero(result.identity.id))
        return detail::refuse(Shape::fileid_shape);
    result.allocation = detail::le(b.standard, 0U, 8U);
    result.eof = detail::le(b.standard, 8U, 8U);
    result.links = static_cast<std::uint32_t>(detail::le(b.standard, 16U, 4U));
    // FILE_STANDARD_INFO signed LARGE_INTEGER cannot be negative. Allocation
    // may be below EOF; this is metadata, not physical allocation authority.
    constexpr std::uint64_t sign = std::uint64_t{1} << 63U;
    if ((result.allocation & sign) != 0U || (result.eof & sign) != 0U ||
        result.links == 0U || b.standard[20U] != 0U ||
        b.standard[21U] != (root ? 1U : 0U))
        return detail::refuse(Shape::standard_shape);
    result.directory = root;
    result.attributes = static_cast<std::uint32_t>(detail::le(b.attribute, 0U, 4U));
    if ((result.attributes & 0x400U) != 0U)
        return detail::refuse(Shape::reparse);
    if (((result.attributes & 0x10U) != 0U) != root)
        return detail::refuse(Shape::attribute_shape);
    if (!root && (result.eof == 0U || result.eof > leaf_cap))
        return detail::refuse(Shape::leaf_extent);
    // ReparseTag for nonreparse and trailing native padding are deliberately
    // not part of this typed receipt; no semantics or raw equality inferred.
    return {root ? Shape::metadata_root :
            (result.links == 1U ? Shape::metadata_single : Shape::metadata_multi),
            true, result};
}
[[nodiscard]] constexpr Shape compare(Bundle first, Bundle again, bool root) noexcept {
    const Parsed a = parse(first, root), b = parse(again, root);
    if (!a.valid || !b.valid) return Shape::repeat_refused;
    if (!(a.facts == b.facts)) return Shape::changed;
    bool tag_drift = false, padding_drift = false;
    for (std::size_t j = 4U; j < 8U; ++j)
        tag_drift = tag_drift || first.attribute[j] != again.attribute[j];
    for (std::size_t j = 22U; j < 24U; ++j)
        padding_drift = padding_drift || first.standard[j] != again.standard[j];
    if (tag_drift && padding_drift) return Shape::same_typed_unused_unassessed;
    if (tag_drift) return Shape::same_typed_tag_unassessed;
    if (padding_drift) return Shape::same_typed_padding_unassessed;
    return Shape::same_typed;
}
struct RoleIdentity {
    std::size_t ordinal{};
    Identity identity{};
    bool directory{};
};
[[nodiscard]] constexpr Shape cohort(std::span<const RoleIdentity> rows) noexcept {
    if (rows.size() != role_count) return Shape::role_count_error;
    for (std::size_t i = 0U; i < rows.size(); ++i)
        if (rows[i].ordinal != i || rows[i].directory != (i < 3U) ||
            rows[i].identity.volume == 0U || detail::zero(rows[i].identity.id))
            return Shape::role_shape;
    for (const RoleIdentity& r : rows)
        if (r.identity.volume != rows[0].identity.volume) return Shape::volume_changed;
    for (std::size_t i = 0U; i < rows.size(); ++i)
        for (std::size_t j = 0U; j < i; ++j)
            if (rows[i].identity == rows[j].identity) return Shape::identity_alias;
    return Shape::metadata;
}

enum class Life : std::uint8_t {
    none, metadata, metadata_root, open_refused, open_unknown,
    pretransfer_refused, raw_close_unknown, safe_ctor_unknown,
    stream_ctor_unknown, addref_unknown, raw_unknown, query_refused,
    query_unknown, repeat_changed, repeat_unknown, ref_release_unknown,
    managed_close_unknown, gate_refused
};
enum class Owner : std::uint8_t { none, owned, retired, transferred, transfer_unknown, unknown };
[[nodiscard]] constexpr std::string_view name(Life s) noexcept {
    switch (s) {
    case Life::none: return "NONE";
    case Life::metadata: return "METADATA";
    case Life::metadata_root: return "METADATA_ROOT";
    case Life::open_refused: return "OPEN_REFUSED";
    case Life::open_unknown: return "OPEN_UNKNOWN";
    case Life::pretransfer_refused: return "PRETRANSFER_REFUSED";
    case Life::raw_close_unknown: return "RAW_CLOSE_UNKNOWN";
    case Life::safe_ctor_unknown: return "SAFE_CTOR_UNKNOWN";
    case Life::stream_ctor_unknown: return "STREAM_CTOR_UNKNOWN";
    case Life::addref_unknown: return "ADDREF_UNKNOWN";
    case Life::raw_unknown: return "RAW_UNKNOWN";
    case Life::query_refused: return "QUERY_REFUSED";
    case Life::query_unknown: return "QUERY_UNKNOWN";
    case Life::repeat_changed: return "REPEAT_CHANGED";
    case Life::repeat_unknown: return "REPEAT_UNKNOWN";
    case Life::ref_release_unknown: return "REF_RELEASE_UNKNOWN";
    case Life::managed_close_unknown: return "MANAGED_CLOSE_UNKNOWN";
    case Life::gate_refused: return "GATE_REFUSED";
    }
    return "UNKNOWN_LIFE";
}
[[nodiscard]] constexpr std::string_view name(Owner s) noexcept {
    switch (s) {
    case Owner::none: return "none";
    case Owner::owned: return "owned";
    case Owner::retired: return "retired";
    case Owner::transferred: return "transferred";
    case Owner::transfer_unknown: return "transfer_unknown";
    case Owner::unknown: return "unknown";
    }
    return "unknown";
}
inline constexpr std::uint64_t invalid_handle = std::numeric_limits<std::uint64_t>::max();
struct Raw { bool natural{}; std::uint64_t value{}; };
struct Handoff { bool natural{}; std::uint64_t owner{}, same{}; };
struct Boolean { bool natural{}, value{}; };
struct Repeat { bool natural{}, same_held{}, same_named{}; };
struct Natural { bool natural{}; };
struct RawClose { bool natural{}; std::int32_t result{}; };
struct Dispose { bool natural{}, is_closed{}; };
struct Scope { bool admitted{}, root{}, pretransfer{}; };
struct Receipt {
    Life status{Life::none};
    bool held{};
    Owner raw_owner{Owner::none}, safe_owner{Owner::none}, ref{Owner::none};
    std::uint32_t close_raw{}, managed_dispose{};
    [[nodiscard]] constexpr bool operator==(const Receipt&) const noexcept = default;
};

// Synthetic typed transport only. A real Windows adapter must separately
// prove exact FileID ABI/module/owner custody; ordinary managed retirement
// cannot be inferred as an observed native CloseHandle return.
struct Ops {
    virtual Raw open(bool root) noexcept = 0;
    virtual Handoff safe(std::uint64_t raw, bool owns_handle) noexcept = 0;
    virtual Handoff stream(std::uint64_t safe_token) noexcept = 0;
    virtual Boolean addref(std::uint64_t safe_token) noexcept = 0;
    virtual Raw dangerous(std::uint64_t safe_token) noexcept = 0;
    virtual Boolean query(std::uint64_t raw, bool root) noexcept = 0;
    virtual Repeat repeat(std::uint64_t raw, bool root) noexcept = 0;
    virtual Natural release(std::uint64_t safe_token) noexcept = 0;
    virtual Dispose dispose(std::uint64_t stream_token, std::uint64_t safe_token) noexcept = 0;
    virtual RawClose close_raw(std::uint64_t raw) noexcept = 0;
protected:
    ~Ops() = default;
};

class Graph final {
public:
    Graph() = default;
    Graph(const Graph&) = delete;
    Graph& operator=(const Graph&) = delete;
    Graph(Graph&&) = delete;
    Graph& operator=(Graph&&) = delete;
    // Single synchronous caller, nonmoving graph. No destructor cleanup;
    // caller retains graph on uncertainty. Terminal reentry has no effects.
    [[nodiscard]] Receipt run(Scope scope, Ops& ops) noexcept {
        if (done_ || running_) return receipt();
        running_ = true;
        if (!scope.admitted) return finish(Life::gate_refused);
        raw_owner_ = Owner::unknown; // reserve raw custody before call
        const Raw opened = ops.open(scope.root);
        raw_ = opened.value; // retained before any interpretation
        if (!opened.natural || raw_ == 0U) return hold(Life::open_unknown);
        if (raw_ == invalid_handle) {
            raw_owner_ = Owner::none;
            return finish(Life::open_refused);
        }
        raw_owner_ = Owner::owned;
        if (scope.root) return root_flow(ops);
        if (!scope.pretransfer) return raw_retire(ops, Life::pretransfer_refused);

        raw_owner_ = Owner::transfer_unknown;
        safe_owner_ = Owner::unknown;
        const Handoff wrapped = ops.safe(raw_, true);
        safe_ = wrapped.owner;
        safe_reported_raw_ = wrapped.same;
        if (!wrapped.natural || !usable(safe_) || safe_reported_raw_ != raw_)
            return hold(Life::safe_ctor_unknown);
        // Same sole owning SafeHandle now owns the raw handle. Never invoke
        // raw CloseHandle for this slot again, even if later handoff fails.
        raw_owner_ = Owner::transferred;
        safe_owner_ = Owner::unknown;
        const Handoff streaming = ops.stream(safe_);
        stream_ = streaming.owner;
        stream_reported_safe_ = streaming.same;
        if (!streaming.natural || !usable(stream_) || stream_reported_safe_ != safe_)
            return hold(Life::stream_ctor_unknown);
        safe_owner_ = Owner::owned;
        ref_ = Owner::unknown;
        const Boolean extra = ops.addref(safe_);
        // The actual .NET contract succeeds with success=true on natural
        // return; a normal false is a contradiction, not known refusal.
        if (!extra.natural || !extra.value) return hold(Life::addref_unknown);
        ref_ = Owner::owned;
        const Raw borrowed = ops.dangerous(safe_);
        borrowed_ = borrowed.value;
        if (!borrowed.natural || borrowed_ != raw_ || !usable(borrowed_))
            return hold(Life::raw_unknown);
        const Boolean q = ops.query(borrowed_, false);
        if (!q.natural) return hold(Life::query_unknown);
        if (!q.value) return managed_retire(ops, Life::query_refused);
        const Repeat r = ops.repeat(borrowed_, false);
        // Same-held identity contradiction is custody uncertainty; known
        // independently named reopen mismatch is a logical refusal only.
        if (!r.natural || !r.same_held) return hold(Life::repeat_unknown);
        if (!r.same_named) return managed_retire(ops, Life::repeat_changed);
        return managed_retire(ops, Life::metadata);
    }
    [[nodiscard]] Receipt receipt() const noexcept {
        return {status_, held_, raw_owner_, safe_owner_, ref_, raw_closed_, managed_closed_};
    }
private:
    [[nodiscard]] static constexpr bool usable(std::uint64_t value) noexcept {
        return value != 0U && value != invalid_handle;
    }
    [[nodiscard]] Receipt finish(Life status) noexcept {
        status_ = status;
        running_ = false;
        done_ = true;
        return receipt();
    }
    [[nodiscard]] Receipt hold(Life status) noexcept {
        held_ = true;
        return finish(status);
    }
    [[nodiscard]] Receipt raw_retire(Ops& ops, Life status) noexcept {
        if (raw_owner_ != Owner::owned || safe_owner_ != Owner::none ||
            ref_ != Owner::none || !usable(raw_))
            return hold(Life::raw_close_unknown);
        raw_owner_ = Owner::unknown;
        const RawClose close = ops.close_raw(raw_);
        if (!close.natural || close.result == 0) return hold(Life::raw_close_unknown);
        raw_owner_ = Owner::retired;
        ++raw_closed_;
        return finish(status);
    }
    [[nodiscard]] Receipt root_flow(Ops& ops) noexcept {
        const Boolean q = ops.query(raw_, true);
        if (!q.natural) return hold(Life::query_unknown);
        if (!q.value) return raw_retire(ops, Life::query_refused);
        const Repeat r = ops.repeat(raw_, true);
        if (!r.natural || !r.same_held) return hold(Life::repeat_unknown);
        return raw_retire(ops, r.same_named ? Life::metadata_root : Life::repeat_changed);
    }
    [[nodiscard]] Receipt managed_retire(Ops& ops, Life status) noexcept {
        if (raw_owner_ != Owner::transferred || safe_owner_ != Owner::owned ||
            ref_ != Owner::owned || !usable(safe_) || !usable(stream_))
            return hold(Life::ref_release_unknown);
        ref_ = Owner::unknown;
        if (!ops.release(safe_).natural) return hold(Life::ref_release_unknown);
        ref_ = Owner::none;
        safe_owner_ = Owner::unknown;
        const Dispose closed = ops.dispose(stream_, safe_);
        if (!closed.natural || !closed.is_closed) return hold(Life::managed_close_unknown);
        // Known managed retirement only, not a native CloseHandle BOOL.
        safe_owner_ = Owner::retired;
        ++managed_closed_;
        return finish(status);
    }
    Life status_{Life::none};
    Owner raw_owner_{Owner::none}, safe_owner_{Owner::none}, ref_{Owner::none};
    std::uint64_t raw_{}, safe_{}, stream_{}, safe_reported_raw_{},
        stream_reported_safe_{}, borrowed_{};
    std::uint32_t raw_closed_{}, managed_closed_{};
    bool running_{}, done_{}, held_{};
};
} // namespace flitz::research::fixed2_file_owner
