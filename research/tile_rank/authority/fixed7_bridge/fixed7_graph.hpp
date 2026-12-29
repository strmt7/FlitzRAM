// Original bounded fake native-shaped multi-owner composition. Single
// synchronous caller; no actual native API or file access.
#pragma once
#include "fixed7_ops.hpp"
#include <new>
namespace flitz::research::fixed7_bridge {

// The original composition owns its synthetic tokens and private bounded
// copies. Destruction never calls Ops. Caller retains graph on a HOLD.
enum class Life : std::uint8_t {
    none, metadata, pre_gate_refused, scratch_alloc_unknown, open_refused,
    open_unknown, pretransfer_refused, safe_ctor_unknown, stream_ctor_unknown,
    addref_unknown, raw_unknown, query_refused, query_unknown,
    typed_shape_changed, cohort_volume_changed, cohort_identity_alias,
    named_identity_changed, same_held_identity_unknown, desc_custody_unknown,
    acl_call_refused, acl_call_unknown, acl_invalid, acl_validate_unknown,
    acl_extent, acl_length_unknown, acl_copy_unknown, local_free_unknown,
    acl_shape, acl_repeat_changed, read_refused, read_unknown,
    read_repeat_changed, post_gate_refused, owner_custody_unknown,
    ref_release_unknown, managed_close_unknown, raw_close_unknown,
    scratch_free_unknown
};
[[nodiscard]] constexpr std::string_view label(Life value) noexcept {
    switch (value) {
    case Life::none: return "NONE";
    case Life::metadata: return "METADATA";
    case Life::pre_gate_refused: return "PRE_GATE_REFUSED";
    case Life::scratch_alloc_unknown: return "SCRATCH_ALLOC_UNKNOWN";
    case Life::open_refused: return "OPEN_REFUSED";
    case Life::open_unknown: return "OPEN_UNKNOWN";
    case Life::pretransfer_refused: return "PRETRANSFER_REFUSED";
    case Life::safe_ctor_unknown: return "SAFE_CTOR_UNKNOWN";
    case Life::stream_ctor_unknown: return "STREAM_CTOR_UNKNOWN";
    case Life::addref_unknown: return "ADDREF_UNKNOWN";
    case Life::raw_unknown: return "RAW_UNKNOWN";
    case Life::query_refused: return "QUERY_REFUSED";
    case Life::query_unknown: return "QUERY_UNKNOWN";
    case Life::typed_shape_changed: return "TYPED_SHAPE_CHANGED";
    case Life::cohort_volume_changed: return "COHORT_VOLUME_CHANGED";
    case Life::cohort_identity_alias: return "COHORT_IDENTITY_ALIAS";
    case Life::named_identity_changed: return "NAMED_IDENTITY_CHANGED";
    case Life::same_held_identity_unknown: return "SAME_HELD_IDENTITY_UNKNOWN";
    case Life::desc_custody_unknown: return "DESC_CUSTODY_UNKNOWN";
    case Life::acl_call_refused: return "ACL_CALL_REFUSED";
    case Life::acl_call_unknown: return "ACL_CALL_UNKNOWN";
    case Life::acl_invalid: return "ACL_INVALID";
    case Life::acl_validate_unknown: return "ACL_VALIDATE_UNKNOWN";
    case Life::acl_extent: return "ACL_EXTENT";
    case Life::acl_length_unknown: return "ACL_LENGTH_UNKNOWN";
    case Life::acl_copy_unknown: return "ACL_COPY_UNKNOWN";
    case Life::local_free_unknown: return "LOCAL_FREE_UNKNOWN";
    case Life::acl_shape: return "ACL_SHAPE";
    case Life::acl_repeat_changed: return "ACL_REPEAT_CHANGED";
    case Life::read_refused: return "READ_REFUSED";
    case Life::read_unknown: return "READ_UNKNOWN";
    case Life::read_repeat_changed: return "READ_REPEAT_CHANGED";
    case Life::post_gate_refused: return "POST_GATE_REFUSED";
    case Life::owner_custody_unknown: return "OWNER_CUSTODY_UNKNOWN";
    case Life::ref_release_unknown: return "REF_RELEASE_UNKNOWN";
    case Life::managed_close_unknown: return "MANAGED_CLOSE_UNKNOWN";
    case Life::raw_close_unknown: return "RAW_CLOSE_UNKNOWN";
    case Life::scratch_free_unknown: return "SCRATCH_FREE_UNKNOWN";
    }
    return "UNKNOWN";
}
struct SlotState {
    Role role{};
    fo::Owner raw{fo::Owner::none}, safe{fo::Owner::none}, ref{fo::Owner::none};
    [[nodiscard]] constexpr bool operator==(const SlotState&) const noexcept = default;
};
struct Receipt {
    Life reason{Life::none}, first{Life::none};
    bool held{}, published{};
    fo::Owner scratch{fo::Owner::none}, descriptor{fo::Owner::none};
    bool descriptor_role_valid{};
    Role descriptor_role{};
    std::array<SlotState,10U> slots{};
    std::size_t slot_count{};
    Counters counts{};
    [[nodiscard]] constexpr bool operator==(const Receipt&) const noexcept = default;
};
class Graph final {
public:
    Graph() = default;
    Graph(const Graph&) = delete;
    Graph& operator=(const Graph&) = delete;
    Graph(Graph&&) = delete;
    Graph& operator=(Graph&&) = delete;
    [[nodiscard]] Receipt run(Ops& ops) noexcept {
        if (done_ || running_) return receipt();
        running_ = true;
        if (flow(ops)) reason_ = Life::metadata;
        if (!held_) retire_all(ops);
        running_ = false;
        done_ = true;
        return receipt();
    }
    [[nodiscard]] Receipt receipt() const noexcept {
        Receipt out{};
        out.reason = reason_; out.first = first_; out.held = held_;
        out.published = done_ && !held_ && reason_ == Life::metadata;
        out.scratch = scratch_owner_; out.descriptor = descriptor_owner_;
        out.descriptor_role_valid = descriptor_role_valid_;
        out.descriptor_role = descriptor_role_;
        out.slot_count = slot_count_; out.counts = counts_;
        for (std::size_t i = 0U; i < slot_count_; ++i) {
            const auto& slot = slots_[i];
            out.slots[i] = {slot.role, slot.raw_owner, slot.safe_owner, slot.ref};
        }
        return out;
    }
    [[nodiscard]] std::optional<digest::Digest> leaf_digest(std::size_t ordinal) const noexcept {
        if (!done_ || held_ || reason_ != Life::metadata || ordinal < 3U || ordinal >= 5U)
            return std::nullopt;
        const auto& leaf = leaves_[ordinal-3U];
        if (!leaf.hash_valid) return std::nullopt;
        return leaf.initial_sha;
    }
    [[nodiscard]] std::optional<AclProjection> acl_projection(std::size_t ordinal) const noexcept {
        if (!done_ || held_ || reason_ != Life::metadata || ordinal >= acl_facts_.size())
            return std::nullopt;
        return acl_facts_[ordinal];
    }
private:
    [[nodiscard]] static constexpr bool usable(std::uint64_t token) noexcept {
        return token != 0U && token != fo::invalid_handle;
    }
    [[nodiscard]] bool halt(Life reason, bool unknown = false) noexcept {
        if (first_ == Life::none) first_ = reason;
        reason_ = reason; held_ = held_ || unknown;
        return false;
    }
    [[nodiscard]] bool gate(Ops& ops, bool final) noexcept {
        const auto result = ops.gate(final);
        if (!result.natural || !result.value)
            return halt(final ? Life::post_gate_refused : Life::pre_gate_refused,
                        !result.natural);
        return true;
    }
    [[nodiscard]] bool acquire(Ops& ops, Role role) noexcept {
        if (slot_count_ >= slots_.size()) return halt(Life::owner_custody_unknown,true);
        const auto ordinal = slot_count_++;
        auto& slot = slots_[ordinal];
        slot.role = role; slot.reserved = true; slot.raw_owner = fo::Owner::unknown;
        ++counts_.open_attempts;
        const auto opened = ops.open(role);
        slot.raw = opened.value;
        if (!opened.natural || slot.raw == 0U) return halt(Life::open_unknown,true);
        if (slot.raw == fo::invalid_handle) {
            slot.raw_owner = fo::Owner::none;
            return halt(Life::open_refused);
        }
        for (std::size_t i = 0U; i < ordinal; ++i)
            if (slots_[i].raw == slot.raw && slots_[i].raw_owner != fo::Owner::none)
                return halt(Life::open_unknown,true);
        slot.raw_owner = fo::Owner::owned;
        ++counts_.opened;
        if (role.root() || !role.original()) return true;
        const auto permitted = ops.pretransfer(role,slot.raw);
        if (!permitted.natural || !permitted.value)
            return halt(Life::pretransfer_refused,!permitted.natural);
        slot.raw_owner = fo::Owner::transfer_unknown;
        slot.safe_owner = fo::Owner::unknown;
        ++counts_.safe_attempts;
        const auto wrapped = ops.safe(role,slot.raw,true);
        slot.safe_token = wrapped.owner; slot.reported_raw = wrapped.same;
        if (!wrapped.natural || !usable(slot.safe_token) || slot.reported_raw != slot.raw)
            return halt(Life::safe_ctor_unknown,true);
        for (std::size_t i = 0U; i < ordinal; ++i)
            if (slots_[i].safe_token == slot.safe_token)
                return halt(Life::safe_ctor_unknown,true);
        slot.raw_owner = fo::Owner::transferred;
        ++counts_.stream_attempts;
        const auto stream = ops.stream(role,slot.safe_token);
        slot.stream_token = stream.owner; slot.reported_safe = stream.same;
        if (!stream.natural || !usable(slot.stream_token) || slot.reported_safe != slot.safe_token)
            return halt(Life::stream_ctor_unknown,true);
        for (std::size_t i = 0U; i < ordinal; ++i)
            if (slots_[i].stream_token == slot.stream_token)
                return halt(Life::stream_ctor_unknown,true);
        slot.safe_owner = fo::Owner::owned;
        slot.ref = fo::Owner::unknown;
        ++counts_.addref_attempts;
        const auto extra = ops.addref(role,slot.safe_token);
        if (!extra.natural || !extra.value) return halt(Life::addref_unknown,true);
        slot.ref = fo::Owner::owned;
        ++counts_.borrow_attempts;
        const auto borrowed = ops.dangerous(role,slot.safe_token);
        slot.borrowed = borrowed.value;
        if (!borrowed.natural || slot.borrowed != slot.raw || !usable(slot.borrowed))
            return halt(Life::raw_unknown,true);
        return true;
    }
    [[nodiscard]] static std::uint64_t raw_for(const Slot& slot) noexcept {
        if (slot.raw_owner == fo::Owner::owned && slot.safe_owner == fo::Owner::none &&
            slot.ref == fo::Owner::none) return slot.raw;
        if (slot.raw_owner == fo::Owner::transferred && slot.safe_owner == fo::Owner::owned &&
            slot.ref == fo::Owner::owned && slot.borrowed == slot.raw)
            return slot.borrowed;
        return 0U;
    }
    template<std::size_t N>
    [[nodiscard]] bool query(Ops& ops, Role role, std::uint64_t raw,
                             RecordClass kind, std::array<std::uint8_t,N>& output) noexcept {
        if (N != record_extent(kind) || scratch_owner_ != fo::Owner::owned || !usable(raw))
            return halt(Life::query_unknown,true);
        ++counts_.query_attempts;
        pending_record_ = ops.record(role,raw,scratch_token_,kind,N);
        if (!pending_record_.natural || !pending_record_.typed)
            return halt(Life::query_unknown,true);
        if (pending_record_.result == 0) return halt(Life::query_refused);
        if (pending_record_.extent != N) return halt(Life::query_unknown,true);
        for (std::size_t i = 0U; i < N; ++i) output[i] = pending_record_.bytes[i];
        ++counts_.queries;
        return true;
    }
    [[nodiscard]] bool same_typed(fo::Bundle previous, fo::Bundle next,
                                  bool root) const noexcept {
        const auto comparison = fo::compare(previous,next,root);
        return comparison == fo::Shape::same_typed ||
            comparison == fo::Shape::same_typed_tag_unassessed ||
            comparison == fo::Shape::same_typed_padding_unassessed ||
            comparison == fo::Shape::same_typed_unused_unassessed;
    }
    [[nodiscard]] bool records(Ops& ops, Role role, const Slot& slot) noexcept {
        const auto raw = raw_for(slot);
        if (!usable(raw)) return halt(Life::query_unknown,true);
        OwnedRecords current{};
        if (!query(ops,role,raw,RecordClass::id,current.id) ||
            !query(ops,role,raw,RecordClass::standard,current.standard) ||
            !query(ops,role,raw,RecordClass::attribute,current.attribute)) return false;
        ops.observe(LogicalEvent::typed_join,role);
        const auto parsed = fo::parse(current.view(),role.root());
        const auto role_index = static_cast<std::size_t>(role.ordinal);
        if (role_index >= originals_.size()) return halt(Life::owner_custody_unknown,true);
        if (role.phase == Phase::final && current.id != originals_[role_index].id)
            return halt(Life::same_held_identity_unknown,true);
        if (!parsed.valid) return halt(Life::typed_shape_changed);
        if (!role.root() && parsed.facts.eof < 512U) return halt(Life::typed_shape_changed);
        if (role.original()) {
            for (std::size_t i = 0U; i < role_index; ++i) {
                if (facts_[i].identity.volume != parsed.facts.identity.volume)
                    return halt(Life::cohort_volume_changed);
                if (facts_[i].identity == parsed.facts.identity)
                    return halt(Life::cohort_identity_alias);
            }
            originals_[role_index] = current;
            facts_[role_index] = parsed.facts;
        } else {
            if (!(facts_[role_index].identity == parsed.facts.identity))
                return halt(role.phase == Phase::final ? Life::same_held_identity_unknown :
                            Life::named_identity_changed,role.phase == Phase::final);
            if (!same_typed(originals_[role_index].view(),current.view(),role.root()))
                return halt(Life::typed_shape_changed);
        }
        ++counts_.typed_sets;
        return acl(ops,role,raw);
    }
    [[nodiscard]] bool free_descriptor(Ops& ops, Role role) noexcept {
        if (descriptor_owner_ != fo::Owner::owned || !descriptor_role_valid_ ||
            !(descriptor_role_ == role) || !usable(descriptor_token_))
            return halt(Life::desc_custody_unknown,true);
        descriptor_owner_ = fo::Owner::unknown;
        ++counts_.acl_free_attempts;
        descriptor_free_result_ = ops.descriptor_free(role,descriptor_token_);
        if (!descriptor_free_result_.natural || descriptor_free_result_.value != 0U)
            return halt(Life::local_free_unknown,true);
        descriptor_owner_ = fo::Owner::none;
        descriptor_role_valid_ = false;
        descriptor_role_ = {};
        ++counts_.acl_known_free;
        return true;
    }
    [[nodiscard]] bool known_bad_descriptor(Ops& ops, Role role, Life reason) noexcept {
        (void)halt(reason);
        (void)free_descriptor(ops,role);
        return false;
    }
    [[nodiscard]] bool acl(Ops& ops, Role role, std::uint64_t raw) noexcept {
        if (descriptor_owner_ != fo::Owner::none)
            return halt(Life::desc_custody_unknown,true);
        descriptor_owner_ = fo::Owner::unknown;
        descriptor_role_ = role; descriptor_role_valid_ = true;
        ++counts_.acl_calls;
        descriptor_result_ = ops.descriptor(role,raw,1U,7U);
        descriptor_token_ = descriptor_result_.token;
        if (!descriptor_result_.natural || !descriptor_result_.typed)
            return halt(Life::acl_call_unknown,true);
        if (descriptor_result_.status != 0U && descriptor_token_ == 0U) {
            descriptor_owner_ = fo::Owner::none; descriptor_role_valid_ = false;
            descriptor_role_ = {};
            return halt(Life::acl_call_refused);
        }
        if (descriptor_result_.status != 0U || !usable(descriptor_token_))
            return halt(Life::acl_call_unknown,true);
        descriptor_owner_ = fo::Owner::owned;
        const auto valid = ops.descriptor_valid(role,descriptor_token_);
        if (!valid.natural) return halt(Life::acl_validate_unknown,true);
        if (!valid.value) return known_bad_descriptor(ops,role,Life::acl_invalid);
        const auto length = ops.descriptor_length(role,descriptor_token_);
        if (!length.natural || !length.typed) return halt(Life::acl_length_unknown,true);
        if (length.value < 20U || length.value > sd_cap)
            return known_bad_descriptor(ops,role,Life::acl_extent);
        const auto n = static_cast<std::size_t>(length.value);
        for (std::size_t i = 0U; i < n; ++i) acl_scratch_.bytes[i] = 0U;
        const auto copied = ops.descriptor_copy(role,descriptor_token_,
            std::span<std::uint8_t>{acl_scratch_.bytes.data(),n});
        if (!copied.natural || !copied.typed || copied.extent != n)
            return halt(Life::acl_copy_unknown,true);
        acl_scratch_.extent = n;
        ++counts_.acl_copied;
        if (!free_descriptor(ops,role)) return false;
        ops.observe(LogicalEvent::acl_join,role);
        const auto classified = classify_acl(acl_scratch_.view(),role.root());
        if (!classified.valid()) return halt(Life::acl_shape);
        const auto ordinal = static_cast<std::size_t>(role.ordinal);
        if (role.original()) {
            acl_facts_[ordinal] = classified.value;
            original_acl_[ordinal].extent = n;
            for (std::size_t i = 0U; i < n; ++i)
                original_acl_[ordinal].bytes[i] = acl_scratch_.bytes[i];
        } else {
            if (original_acl_[ordinal].extent != n) return halt(Life::acl_repeat_changed);
            for (std::size_t i = 0U; i < n; ++i)
                if (original_acl_[ordinal].bytes[i] != acl_scratch_.bytes[i])
                    return halt(Life::acl_repeat_changed);
        }
        ++counts_.acl_parsed;
        return true;
    }
    [[nodiscard]] bool allocate_leaves() noexcept {
        for (std::size_t i = 0U; i < leaves_.size(); ++i) {
            const auto n = facts_[i+3U].eof;
            if (n < 512U || n > fo::leaf_cap) return halt(Life::read_refused);
            leaves_[i].extent = static_cast<std::size_t>(n);
            leaves_[i].bytes.reset(new (std::nothrow) std::uint8_t[leaves_[i].extent]);
            if (!leaves_[i].bytes) return halt(Life::read_refused);
        }
        return true;
    }
    [[nodiscard]] bool read(Ops& ops, std::uint8_t ordinal, std::uint8_t pass) noexcept {
        const Role role{Phase::initial,ordinal};
        const auto& slot = slots_[ordinal];
        auto& owner = leaves_[static_cast<std::size_t>(ordinal)-3U];
        if (!owner.bytes || owner.extent == 0U || !usable(raw_for(slot)))
            return halt(Life::read_unknown,true);
        ++counts_.read_attempts;
        const auto initial = ops.begin_read(role,pass,slot.stream_token,owner.extent);
        if (!initial.natural || !initial.value)
            return halt(initial.natural ? Life::read_refused : Life::read_unknown,
                        !initial.natural);
        const auto budget = (owner.extent+read_chunk-1U)/read_chunk + 8U;
        std::size_t attempts = 0U, used = 0U;
        bool equal = true;
        while (used < owner.extent) {
            if (attempts == budget) return halt(Life::read_refused);
            const auto remain = owner.extent-used;
            const auto requested = remain < read_chunk ? remain : read_chunk;
            ++attempts;
            const auto value = ops.read_piece(role,slot.stream_token,
                std::span<std::uint8_t>{read_scratch_.data(),requested});
            if (!value.natural || !value.integer || value.value < 0 ||
                static_cast<std::uint64_t>(value.value) > requested)
                return halt(Life::read_unknown,true);
            if (value.value == 0) return halt(Life::read_refused);
            const auto received = static_cast<std::size_t>(value.value);
            for (std::size_t i = 0U; i < received; ++i) {
                if (pass == 0U) owner.bytes[used+i] = read_scratch_[i];
                else if (owner.bytes[used+i] != read_scratch_[i]) equal = false;
            }
            used += received;
        }
        const auto position = ops.read_position(role,slot.stream_token);
        if (!position.natural || !position.typed ||
            position.value != static_cast<std::int64_t>(owner.extent))
            return halt(Life::read_unknown,true);
        const auto eof = ops.read_piece(role,slot.stream_token,
            std::span<std::uint8_t>{read_scratch_.data(),1U});
        if (!eof.natural || !eof.integer || eof.value < 0 || eof.value > 1)
            return halt(Life::read_unknown,true);
        if (eof.value != 0) return halt(Life::read_refused);
        ++counts_.read_passes;
        counts_.read_bytes += owner.extent;
        if (!equal) return halt(Life::read_repeat_changed);
        const auto exact = bounded_bytes_sha(std::as_bytes(
            std::span<const std::uint8_t>{owner.bytes.get(),owner.extent}));
        if (!exact) return halt(Life::read_unknown,true);
        if (pass == 0U) {
            owner.initial_sha = *exact; owner.hash_valid = true;
        } else if (!owner.hash_valid || owner.initial_sha != *exact) {
            return halt(Life::read_unknown,true);
        }
        ++counts_.read_accepted;
        return true;
    }
    [[nodiscard]] bool flow(Ops& ops) noexcept {
        if (!gate(ops,false)) return false;
        scratch_owner_ = fo::Owner::unknown;
        const auto scratch = ops.scratch_alloc(24U);
        scratch_token_ = scratch.value;
        if (!scratch.natural || !usable(scratch_token_))
            return halt(Life::scratch_alloc_unknown,true);
        scratch_owner_ = fo::Owner::owned;
        std::array<fo::RoleIdentity,fo::role_count> cohort_ids{};
        for (std::uint8_t i = 0U; i < fo::role_count; ++i) {
            const Role role{Phase::initial,i};
            if (!acquire(ops,role) || !records(ops,role,slots_[i])) return false;
            cohort_ids[i] = {i,facts_[i].identity,role.root()};
        }
        if (fo::cohort(cohort_ids) != fo::Shape::metadata)
            return halt(Life::owner_custody_unknown,true);
        if (!allocate_leaves()) return false;
        for (std::uint8_t pass = 0U; pass < 2U; ++pass)
            for (std::uint8_t role = 3U; role < 5U; ++role)
                if (!read(ops,role,pass)) return false;
        for (std::uint8_t i = 0U; i < fo::role_count; ++i) {
            const Role role{Phase::named,i};
            if (!acquire(ops,role) || !records(ops,role,slots_[5U+i])) return false;
        }
        for (std::uint8_t i = 0U; i < fo::role_count; ++i)
            if (!records(ops,{Phase::final,i},slots_[i])) return false;
        for (std::uint8_t role = 3U; role < 5U; ++role)
            if (!read(ops,role,2U)) return false;
        return gate(ops,true);
    }
    void retire_all(Ops& ops) noexcept {
        if (descriptor_owner_ != fo::Owner::none) {
            (void)halt(Life::desc_custody_unknown,true); return;
        }
        for (std::size_t i = slot_count_; i > 0U; --i) {
            auto& slot = slots_[i-1U];
            if (slot.raw_owner == fo::Owner::none) continue;
            if (slot.raw_owner == fo::Owner::transferred &&
                slot.safe_owner == fo::Owner::owned && slot.ref == fo::Owner::owned) {
                slot.ref = fo::Owner::unknown;
                ++counts_.ref_release_attempts;
                if (!ops.release(slot.role,slot.safe_token).natural) {
                    (void)halt(Life::ref_release_unknown,true); return;
                }
                slot.ref = fo::Owner::none;
                slot.safe_owner = fo::Owner::unknown;
                ++counts_.managed_dispose_attempts;
                const auto closed = ops.dispose(slot.role,slot.stream_token,slot.safe_token);
                if (!closed.natural || !closed.is_closed) {
                    (void)halt(Life::managed_close_unknown,true); return;
                }
                slot.safe_owner = fo::Owner::retired;
                ++counts_.managed_known_dispose;
            } else if (slot.raw_owner == fo::Owner::owned &&
                       slot.safe_owner == fo::Owner::none && slot.ref == fo::Owner::none) {
                slot.raw_owner = fo::Owner::unknown;
                ++counts_.raw_close_attempts;
                const auto closed = ops.close_raw(slot.role,slot.raw);
                if (!closed.natural || closed.result == 0) {
                    (void)halt(Life::raw_close_unknown,true); return;
                }
                slot.raw_owner = fo::Owner::retired;
                ++counts_.raw_known_close;
            } else {
                (void)halt(Life::owner_custody_unknown,true); return;
            }
        }
        if (scratch_owner_ == fo::Owner::owned) {
            scratch_owner_ = fo::Owner::unknown;
            ++counts_.scratch_free_attempts;
            if (!ops.scratch_free(scratch_token_).natural) {
                (void)halt(Life::scratch_free_unknown,true); return;
            }
            scratch_owner_ = fo::Owner::retired;
            ++counts_.scratch_known_free;
        }
    }
    std::array<Slot,10U> slots_{};
    std::size_t slot_count_{};
    std::array<OwnedRecords,fo::role_count> originals_{};
    std::array<fo::Facts,fo::role_count> facts_{};
    std::array<OwnedAcl,fo::role_count> original_acl_{};
    std::array<AclProjection,fo::role_count> acl_facts_{};
    OwnedAcl acl_scratch_{};
    std::array<std::uint8_t,read_chunk> read_scratch_{};
    std::array<OwnedLeaf,2U> leaves_{};
    RecordCall pending_record_{};
    DescriptorCall descriptor_result_{};
    fo::Raw descriptor_free_result_{};
    Role descriptor_role_{};
    std::uint64_t scratch_token_{}, descriptor_token_{};
    fo::Owner scratch_owner_{fo::Owner::none}, descriptor_owner_{fo::Owner::none};
    Counters counts_{};
    Life reason_{Life::none}, first_{Life::none};
    bool descriptor_role_valid_{}, held_{}, running_{}, done_{};
};
} // namespace flitz::research::fixed7_bridge
