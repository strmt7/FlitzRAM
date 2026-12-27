#pragma once

// Original user-mode file-bridge controller. No OS calls, paths, provider,
// driver, system-memory service, or external callbacks in this source.
// Ops is a trusted, fixed, synchronous implementation selected at build time;
// these typed receipts are not evidence of kernel custody on their own.
#include "owned_dataset_session.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <span>
#include <utility>

namespace flitzram::experimental::private_cpu::file_bridge {
using Session = OwnedDatasetSession;
using Octet = Session::Octet;
using View = Session::View;
using Output = Session::Output;
using Inner = Session::Status;
constexpr auto chunk = Session::chunk_bytes;

enum class Effect { complete, refused, unknown };
// Compile-time fixed custody profiles. The synthetic held-fd lane cannot
// satisfy or claim Windows sharing restrictions; no fallback between them.
enum class Profile { windows_share, private_synthetic_fd };
enum class SourceCustody { none, windows_read_share_read, synthetic_held_read_only };
enum class OutputCustody { none, windows_rw_delete_share_zero, synthetic_exclusive_rw };
inline std::atomic<std::uint64_t> next_owner_birth{1U};
enum class State { idle, busy, recovery, unknown };
enum class Status {
    imported,
    exported,
    busy,
    recovery_required,
    unknown,
    state,
    stale,
    exhausted,
    overlap,
    selection,
    limits,
    cancelled,
    open_refused,
    source_metadata,
    source_read,
    source_eof,
    session_refused,
    output_write,
    output_flush,
    output_cold,
    output_eof,
    destination,
    rename_refused
};
struct Identity {
    std::uint64_t volume{}, high{}, low{};
    [[nodiscard]] constexpr bool valid() const noexcept {
        return volume != 0U && (high != 0U || low != 0U);
    }
    friend bool operator==(const Identity&, const Identity&) = default;
};
struct AttemptKey {
    Profile profile{Profile::windows_share};
    std::uint64_t owner{}, attempt{};
    friend bool operator==(const AttemptKey&, const AttemptKey&) = default;
};
struct Handle {
    AttemptKey key{};
    std::uint64_t token{};
    [[nodiscard]] constexpr bool valid(AttemptKey wanted) const noexcept {
        return wanted.owner != 0U && wanted.attempt != 0U && key == wanted && token != 0U;
    }
    friend bool operator==(const Handle&, const Handle&) = default;
};
struct FileStamp {
    Identity id{};
    std::uint64_t creation{}, write{}, change{};
    std::size_t extent{};
    std::uint32_t links{};
    bool ordinary{}, local{}, default_stream{}, no_recall{}, not_delete_pending{};
    // No access time: ordinary reads can change that field.
    [[nodiscard]] constexpr bool admitted() const noexcept {
        return id.valid() && links == 1U && ordinary && local && default_stream && no_recall && not_delete_pending &&
               extent <= Session::max_bytes;
    }
    friend bool operator==(const FileStamp&, const FileStamp&) = default;
};
struct DirectoryStamp {
    Identity id{};
    bool ordinary{}, local{}, no_recall{}, not_delete_pending{};
    [[nodiscard]] constexpr bool admitted() const noexcept {
        return id.valid() && ordinary && local && no_recall && not_delete_pending;
    }
    friend bool operator==(const DirectoryStamp&, const DirectoryStamp&) = default;
};
// The first, deliberately narrow portable profile accepts only a bounded
// ordinary ASCII basename. Native Unicode admission is a separate profile.
// No raw path, ADS, separators, trailing dot, or DOS device stem.
struct Name {
    std::array<char, 128> bytes{};
    std::size_t length{};
    [[nodiscard]] constexpr bool admitted() const noexcept {
        if (length == 0U || length >= bytes.size() || bytes[0] == '.' || bytes[length - 1U] == '.')
            return false;
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            const char c = bytes[i];
            if (i >= length) {
                if (c != '\0')
                    return false;
                continue;
            }
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' ||
                  c == '.'))
                return false;
        }
        std::size_t stem = 0;
        while (stem < length && bytes[stem] != '.')
            ++stem;
        auto upper = [&](std::size_t i) constexpr noexcept {
            const char c = bytes[i];
            return c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c;
        };
        if (stem == 3U) {
            const char a = upper(0), b = upper(1), c = upper(2);
            if ((a == 'C' && b == 'O' && c == 'N') || (a == 'P' && b == 'R' && c == 'N') ||
                (a == 'A' && b == 'U' && c == 'X') || (a == 'N' && b == 'U' && c == 'L'))
                return false;
        }
        if (stem == 4U && bytes[3] >= '0' && bytes[3] <= '9') {
            const char a = upper(0), b = upper(1), c = upper(2);
            if ((a == 'C' && b == 'O' && c == 'M') || (a == 'L' && b == 'P' && c == 'T'))
                return false;
        }
        return true;
    }
    friend bool operator==(const Name&, const Name&) = default;
};
struct SourceChoice {
    std::uint64_t selection{};
    Identity expected{};
    std::size_t extent{};
};
struct TargetChoice {
    std::uint64_t selection{};
    Identity parent{}, private_directory{};
    Name name{};
};
struct SourceOpen {
    Effect effect{Effect::unknown};
    Handle file{};
    FileStamp stamp{};
    SourceCustody custody{SourceCustody::none};
};
struct Completion {
    Effect effect{Effect::unknown};
    Handle file{};
    FileStamp stamp{};
    std::size_t offset{}, count{};
};
struct OutputOpen {
    Effect effect{Effect::unknown};
    Handle file{}, parent{}, stage{};
    FileStamp stamp{};
    DirectoryStamp parent_stamp{}, stage_stamp{};
    bool exclusive_create{}, private_stage{};
    OutputCustody custody{OutputCustody::none};
};
struct Destination {
    Effect effect{Effect::unknown};
    Handle file{}, parent{}, stage{};
    FileStamp stamp{};
    DirectoryStamp parent_stamp{}, stage_stamp{};
    Name name{};
    bool exact_relative_name{}, target_absent{}, published_here{};
};
struct Close {
    Effect effect{Effect::unknown};
    Handle file{}, parent{}, stage{};
    bool all_closed{};
};
struct Ownership {
    Handle file{}, parent{}, stage{};
    Identity identity{};
    bool source{}, possibly_published{}, handles_known_closed{};
};
struct Receipt {
    Status status{};
    Inner session_status{Inner::state};
    std::uint64_t owner{}, attempt{}, generation{};
    std::size_t logical{}, named_retained{}, named_stage_limit{}, named_scratch{};
    bool known_close{}, published{};
    State state{};
    Profile profile{Profile::windows_share};
};
// Source and destination selections are already explicit user choices from a
// separate trusted selector. Their selection serial is one-use in this owner.
// No native operation may be pending on a returned COMPLETE or REFUSED;
// UNKNOWN is sticky and must not be interpreted as a known closed handle.
// A native Ops owner must outlive this controller and retain any unresolved
// external custody across its destruction. No destructor guesses a file
// close, rename, recovery or deletion; a new C++ owner is not recovery proof.
template <class Ops> class Bridge final {
  public:
    using Limits = Session::Limits;
    static constexpr Profile profile = Ops::profile;
    static_assert(profile == Profile::windows_share || profile == Profile::private_synthetic_fd);
    static constexpr SourceCustody source_custody = profile == Profile::windows_share
                                                        ? SourceCustody::windows_read_share_read
                                                        : SourceCustody::synthetic_held_read_only;
    static constexpr OutputCustody output_custody = profile == Profile::windows_share
                                                        ? OutputCustody::windows_rw_delete_share_zero
                                                        : OutputCustody::synthetic_exclusive_rw;
    struct ImportWork final {
        Session::WriteWork session{};
        std::array<Octet, chunk> input{};
    };
    struct ExportWork final {
        Session::ReadWork session{};
        std::array<Octet, chunk> expected{}, cold{};
    };
    // Charge all selected typed observation records (conservative sum of
    // named roles, not an allocator/stack/RSS measurement). These are local
    // scalars/records in addition to the complete caller-owned Work object.
    static constexpr std::size_t import_metadata =
        sizeof(SourceChoice) + sizeof(Limits) + sizeof(Session::Info) + sizeof(std::optional<Limits>) +
        sizeof(std::optional<Session::Ticket>) + sizeof(SourceOpen) + sizeof(Session::BeginResult) +
        2U * sizeof(Completion) + sizeof(Close) + sizeof(Receipt);
    static constexpr std::size_t export_metadata = sizeof(TargetChoice) + sizeof(Limits) + sizeof(Session::Info) +
                                                   sizeof(std::optional<Limits>) + sizeof(OutputOpen) +
                                                   sizeof(FileStamp) + 2U * sizeof(Completion) +
                                                   3U * sizeof(Destination) + sizeof(Close) + sizeof(Receipt);
    static_assert(sizeof(ImportWork) + import_metadata <= Session::scratch_cap &&
                  sizeof(ExportWork) + export_metadata <= Session::scratch_cap);
    static_assert(noexcept(std::declval<Ops&>().open_source(AttemptKey{}, SourceChoice{})));
    static_assert(noexcept(std::declval<Ops&>().read_source(Handle{}, std::size_t{}, Output{})));
    static_assert(noexcept(std::declval<Ops&>().close_source(Handle{})));
    static_assert(noexcept(std::declval<Ops&>().create_output(AttemptKey{}, TargetChoice{})));
    static_assert(noexcept(std::declval<Ops&>().write_output(Handle{}, std::size_t{}, View{})));
    static_assert(noexcept(std::declval<Ops&>().flush_output(Handle{})));
    static_assert(noexcept(std::declval<Ops&>().read_output(Handle{}, std::size_t{}, Output{})));
    static_assert(noexcept(std::declval<Ops&>().check_destination(Handle{}, Handle{}, Handle{}, Name{})));
    static_assert(noexcept(std::declval<Ops&>().rename_no_replace(Handle{}, Handle{}, Handle{}, Name{})));
    static_assert(noexcept(std::declval<Ops&>().observe_published(Handle{}, Handle{}, Handle{}, Name{})));
    static_assert(noexcept(std::declval<Ops&>().close_output(Handle{}, Handle{}, Handle{})));

    Bridge() noexcept : birth_(issue_birth()) {}
    Bridge(const Bridge&) = delete;
    Bridge& operator=(const Bridge&) = delete;
    Bridge(Bridge&&) = delete;
    Bridge& operator=(Bridge&&) = delete;
    [[nodiscard]] State state() const noexcept {
        return state_;
    }
    [[nodiscard]] Session::Info observe() const noexcept {
        return session_.observe();
    }
    [[nodiscard]] Ownership unresolved() const noexcept {
        return owned_;
    }
    [[nodiscard]] static constexpr std::size_t extra_objects() noexcept {
        return sizeof(Bridge) - sizeof(Session) + sizeof(Ops);
    }
    [[nodiscard]] static constexpr std::size_t import_scratch() noexcept {
        return sizeof(ImportWork) + import_metadata;
    }
    [[nodiscard]] static constexpr std::size_t export_scratch() noexcept {
        return sizeof(ExportWork) + export_metadata;
    }

    [[nodiscard]] Receipt import_file(Ops& ops, SourceChoice choice, std::uint64_t generation, Limits limits,
                                      ImportWork& work, const std::atomic<bool>& cancel) noexcept {
        const auto initial = session_.observe();
        if (state_ != State::idle)
            return receipt(blocked(), Inner::state, 0U, 0U, false, false);
        if (!initial.valid || initial.closed || initial.active)
            return receipt(Status::state, Inner::state, 0U, 0U, true, false);
        if (generation != initial.generation)
            return receipt(Status::stale, Inner::stale, 0U, 0U, true, false);
        if (aliases(ops, work, cancel))
            return receipt(Status::overlap, Inner::overlap, 0U, 0U, true, false);
        if (!choice.expected.valid() || choice.extent == 0U || choice.extent > Session::max_bytes ||
            choice.selection == 0U || choice.selection <= selection_)
            return receipt(Status::selection, Inner::state, 0U, 0U, true, false);
        const auto translated = local_limits(limits, import_scratch(), sizeof(work.session));
        if (!translated)
            return receipt(Status::limits, Inner::limits, 0U, 0U, true, false);
        if (cancel.load(std::memory_order_acquire))
            return receipt(Status::cancelled, Inner::cancelled, 0U, 0U, true, false);
        if (!start(choice.selection))
            return receipt(Status::exhausted, Inner::exhausted, 0U, 0U, true, false);

        std::optional<Session::Ticket> ticket;
        const auto abort_pending = [&]() noexcept {
            const auto curr = session_.observe();
            if (!curr.valid)
                return false;
            if (!curr.active)
                return true;  // append/commit refusal already retired own candidate
            return ticket && session_.abort(*ticket) == Inner::aborted;
        };
        const auto unknown = [&](Inner inner) noexcept {
            (void)abort_pending();
            state_ = State::unknown;
            return receipt(Status::unknown, inner, limits.named_stage, import_scratch(), false, false);
        };
        const auto source_finish = [&](Status why, Inner inner) noexcept {
            const bool aborted = abort_pending();
            if (!source_close(ops) || !aborted) {
                state_ = State::unknown;
                return receipt(Status::unknown, inner, limits.named_stage, import_scratch(), false, false);
            }
            idle();
            return receipt(why, inner, limits.named_stage, import_scratch(), true, false);
        };
        const SourceOpen opened = ops.open_source(key(), choice);
        if (opened.effect == Effect::refused && opened.file == Handle{} && opened.stamp == FileStamp{} &&
            opened.custody == SourceCustody::none) {
            idle();
            return receipt(Status::open_refused, Inner::state, limits.named_stage, import_scratch(), true, false);
        }
        owned_ = {opened.file, {}, {}, opened.stamp.id, true, false, false};
        if (opened.effect != Effect::complete || !owned_.file.valid(key()))
            return unknown(Inner::state);
        if (!opened.stamp.admitted() || opened.stamp.id != choice.expected || opened.stamp.extent != choice.extent ||
            opened.custody != source_custody)
            return source_finish(Status::source_metadata, Inner::state);
        if (cancel.load(std::memory_order_acquire))
            return source_finish(Status::cancelled, Inner::cancelled);

        const auto begun = session_.begin(generation, choice.extent, *translated, cancel);
        if (begun.status != Inner::opened)
            return source_finish(Status::session_refused, begun.status);
        if (!begun.ticket)
            return unknown(Inner::record);
        ticket = *begun.ticket;
        for (std::size_t at = 0U, ordinal = 0U; at < choice.extent; ++ordinal) {
            if (cancel.load(std::memory_order_acquire))
                return source_finish(Status::cancelled, Inner::cancelled);
            const auto n = (std::min)(chunk, choice.extent - at);
            const auto span = Output{work.input}.first(n);
            const Completion read = ops.read_source(owned_.file, at, span);
            if (!known_file(read.effect, read.file) || !identity_stable(read.stamp, opened.stamp))
                return unknown(Inner::state);
            if (read.effect != Effect::complete || read.count != n || read.offset != at || read.stamp != opened.stamp)
                return source_finish(Status::source_read, Inner::state);
            if (cancel.load(std::memory_order_acquire))
                return source_finish(Status::cancelled, Inner::cancelled);
            const auto result = session_.append(*ticket, ordinal, View{span}, work.session, cancel);
            if (result != Inner::accepted)
                return source_finish(Status::session_refused, result);
            at += n;
        }
        if (cancel.load(std::memory_order_acquire))
            return source_finish(Status::cancelled, Inner::cancelled);
        const Completion eof = ops.read_source(owned_.file, choice.extent, Output{work.input}.first(1U));
        if (!known_file(eof.effect, eof.file) || !identity_stable(eof.stamp, opened.stamp))
            return unknown(Inner::state);
        if (eof.effect != Effect::complete || eof.count != 0U || eof.offset != choice.extent ||
            eof.stamp != opened.stamp)
            return source_finish(Status::source_eof, Inner::state);
        if (!source_close(ops))
            return unknown(Inner::state);
        // The entire source is now known closed. Its immutable exact-byte
        // candidate is private; only the serialized Session commit publishes.
        owned_ = {};
        if (cancel.load(std::memory_order_acquire)) {
            if (!abort_pending())
                return unknown(Inner::record);
            idle();
            return receipt(Status::cancelled, Inner::cancelled, limits.named_stage, import_scratch(), true, false);
        }
        const auto committed = session_.commit(*ticket, cancel);
        if (committed != Inner::published) {
            if (!abort_pending())
                return unknown(committed);
            idle();
            return receipt(Status::session_refused, committed, limits.named_stage, import_scratch(), true, false);
        }
        idle();
        return receipt(Status::imported, committed, limits.named_stage, import_scratch(), true, true);
    }

    [[nodiscard]] Receipt export_file(Ops& ops, TargetChoice choice, std::uint64_t generation, Limits limits,
                                      ExportWork& work, const std::atomic<bool>& cancel) noexcept {
        const auto initial = session_.observe();
        if (state_ != State::idle)
            return receipt(blocked(), Inner::state, 0U, 0U, false, false);
        if (!initial.valid || !initial.ready || initial.closed || initial.active)
            return receipt(Status::state, Inner::state, 0U, 0U, true, false);
        if (generation != initial.generation)
            return receipt(Status::stale, Inner::stale, 0U, 0U, true, false);
        if (aliases(ops, work, cancel))
            return receipt(Status::overlap, Inner::overlap, 0U, 0U, true, false);
        if (!choice.parent.valid() || !choice.private_directory.valid() || choice.parent == choice.private_directory ||
            choice.parent.volume != choice.private_directory.volume || !choice.name.admitted() ||
            choice.selection == 0U || choice.selection <= selection_)
            return receipt(Status::selection, Inner::state, 0U, 0U, true, false);
        const auto translated = local_limits(limits, export_scratch(), sizeof(work.session));
        if (!translated || initial.retained_bytes >= translated->retained_exclusive ||
            initial.retained_bytes > translated->named_stage)
            return receipt(Status::limits, Inner::limits, 0U, 0U, true, false);
        if (cancel.load(std::memory_order_acquire))
            return receipt(Status::cancelled, Inner::cancelled, 0U, 0U, true, false);
        if (!start(choice.selection))
            return receipt(Status::exhausted, Inner::exhausted, 0U, 0U, true, false);

        const auto unknown = [&](Inner inner) noexcept {
            state_ = State::unknown;
            return receipt(Status::unknown, inner, limits.named_stage, export_scratch(), false, false);
        };
        const auto recover = [&](Status reason, Inner inner) noexcept {
            // Known pre-publication refusal: close only the exact known own
            // handles once. Retain the identity of the private stage, never
            // delete it by guess or permit a second attempt.
            if (!output_close(ops))
                return unknown(inner);
            owned_.handles_known_closed = true;
            state_ = State::recovery;
            return receipt(reason, inner, limits.named_stage, export_scratch(), true, false);
        };
        const OutputOpen opened = ops.create_output(key(), choice);
        if (opened.effect == Effect::refused && opened.file == Handle{} && opened.parent == Handle{} &&
            opened.stage == Handle{} && opened.stamp == FileStamp{} && opened.parent_stamp == DirectoryStamp{} &&
            opened.stage_stamp == DirectoryStamp{} && !opened.exclusive_create && !opened.private_stage &&
            opened.custody == OutputCustody::none) {
            idle();
            return receipt(Status::open_refused, Inner::state, limits.named_stage, export_scratch(), true, false);
        }
        owned_ = {opened.file, opened.parent, opened.stage, opened.stamp.id, false, false, false};
        if (opened.effect != Effect::complete || !output_handles() || !owned_.identity.valid())
            return unknown(Inner::state);
        if (!opened.exclusive_create || !opened.private_stage || opened.custody != output_custody ||
            !opened.stamp.admitted() || opened.stamp.extent != 0U || opened.stamp.id.volume != choice.parent.volume ||
            opened.stamp.id == choice.parent || opened.stamp.id == choice.private_directory ||
            !opened.parent_stamp.admitted() || !opened.stage_stamp.admitted() ||
            opened.parent_stamp.id != choice.parent || opened.stage_stamp.id != choice.private_directory)
            return unknown(Inner::state);  // no proved exclusive private stage custody
        for (std::size_t at = 0U; at < initial.logical;) {
            if (cancel.load(std::memory_order_acquire))
                return recover(Status::cancelled, Inner::cancelled);
            const auto n = (std::min)(chunk, initial.logical - at);
            const auto span = Output{work.expected}.first(n);
            const auto got = session_.read_into(generation, at, span, work.session, sizeof(work.session), cancel);
            if (got != Inner::restored)
                return recover(Status::session_refused, got);
            if (cancel.load(std::memory_order_acquire))
                return recover(Status::cancelled, Inner::cancelled);
            const Completion wrote = ops.write_output(owned_.file, at, View{span});
            if (!known_file(wrote.effect, wrote.file) || !identity_stable(wrote.stamp, opened.stamp))
                return unknown(Inner::state);
            if (wrote.effect != Effect::complete || wrote.offset != at || wrote.count != n ||
                !same_object(wrote.stamp, opened.stamp, at + n))
                return recover(Status::output_write, Inner::state);
            at += n;
        }
        if (cancel.load(std::memory_order_acquire))
            return recover(Status::cancelled, Inner::cancelled);
        const Completion flushed = ops.flush_output(owned_.file);
        if (!known_file(flushed.effect, flushed.file) || !identity_stable(flushed.stamp, opened.stamp))
            return unknown(Inner::state);
        if (flushed.effect != Effect::complete || flushed.count != 0U || flushed.offset != 0U ||
            !same_object(flushed.stamp, opened.stamp, initial.logical))
            return recover(Status::output_flush, Inner::state);
        const auto cold_stamp = flushed.stamp;
        for (std::size_t at = 0U; at < initial.logical;) {
            if (cancel.load(std::memory_order_acquire))
                return recover(Status::cancelled, Inner::cancelled);
            const auto n = (std::min)(chunk, initial.logical - at);
            const auto expected = Output{work.expected}.first(n);
            const auto cold = Output{work.cold}.first(n);
            const auto got = session_.read_into(generation, at, expected, work.session, sizeof(work.session), cancel);
            if (got != Inner::restored)
                return recover(Status::session_refused, got);
            if (cancel.load(std::memory_order_acquire))
                return recover(Status::cancelled, Inner::cancelled);
            const Completion read = ops.read_output(owned_.file, at, cold);
            if (!known_file(read.effect, read.file) || !identity_stable(read.stamp, opened.stamp))
                return unknown(Inner::state);
            if (read.effect != Effect::complete || read.offset != at || read.count != n || read.stamp != cold_stamp ||
                !std::equal(cold.begin(), cold.end(), expected.begin()))
                return recover(Status::output_cold, Inner::state);
            at += n;
        }
        if (cancel.load(std::memory_order_acquire))
            return recover(Status::cancelled, Inner::cancelled);
        const Completion eof = ops.read_output(owned_.file, initial.logical, Output{work.cold}.first(1U));
        if (!known_file(eof.effect, eof.file) || !identity_stable(eof.stamp, opened.stamp))
            return unknown(Inner::state);
        if (eof.effect != Effect::complete || eof.offset != initial.logical || eof.count != 0U ||
            eof.stamp != cold_stamp)
            return recover(Status::output_eof, Inner::state);
        if (cancel.load(std::memory_order_acquire))
            return recover(Status::cancelled, Inner::cancelled);
        const Destination before = ops.check_destination(owned_.file, owned_.parent, owned_.stage, choice.name);
        if (!known_destination(before) || !identity_stable(before.stamp, opened.stamp) ||
            before.parent_stamp.id != opened.parent_stamp.id || before.stage_stamp.id != opened.stage_stamp.id)
            return unknown(Inner::state);
        if (before.effect != Effect::complete || !destination_matches(before, opened, choice, initial.logical) ||
            before.stamp != cold_stamp || !before.target_absent || before.published_here)
            return recover(Status::destination, Inner::state);
        if (cancel.load(std::memory_order_acquire))
            return recover(Status::cancelled, Inner::cancelled);
        // Exact held temp, parent and private stage. The transport implements
        // a single native no-replace operation, never copy/overwrite/fallback.
        owned_.possibly_published = true;
        const Destination moved = ops.rename_no_replace(owned_.file, owned_.parent, owned_.stage, choice.name);
        if (!known_destination(moved))
            return unknown(Inner::state);
        if (moved.effect == Effect::refused) {
            // Only a definitive no-effect refusal may use REFUSED. The
            // transport must supply the unchanged own stage receipt.
            if (!destination_matches(moved, opened, choice, initial.logical) || moved.stamp != cold_stamp ||
                moved.published_here)
                return unknown(Inner::state);
            owned_.possibly_published = false;
            return recover(Status::rename_refused, Inner::state);
        }
        if (moved.effect != Effect::complete || !destination_matches(moved, opened, choice, initial.logical) ||
            !moved.published_here || moved.target_absent)
            return unknown(Inner::state);
        // Cancellation after a successful possible publication cannot undo it.
        // Complete the proof or retain sticky unknown; never delete the result.
        const Destination after = ops.observe_published(owned_.file, owned_.parent, owned_.stage, choice.name);
        if (!known_destination(after) || after.effect != Effect::complete ||
            !destination_matches(after, opened, choice, initial.logical) || after.stamp != moved.stamp ||
            !after.published_here || after.target_absent)
            return unknown(Inner::state);
        if (!output_close(ops))
            return unknown(Inner::state);
        idle();
        return receipt(Status::exported, Inner::restored, limits.named_stage, export_scratch(), true, true);
    }

    // One bounded app-owned logical range, no transport required. Public
    // output remains untouched unless the existing Session restores fully.
    [[nodiscard]] Inner read(std::uint64_t generation, std::size_t offset, Output output, Session::ReadWork& work,
                             const std::atomic<bool>& cancel) const noexcept {
        if (state_ != State::idle)
            return Inner::busy;
        if (intersects(this, this + 1, &work, &work + 1) || intersects(this, this + 1, &cancel, &cancel + 1) ||
            (!output.empty() && intersects(this, this + 1, output.data(), output.data() + output.size())))
            return Inner::overlap;
        return session_.read_into(generation, offset, output, work, sizeof(work), cancel);
    }
    [[nodiscard]] Inner retire(std::uint64_t generation) noexcept {
        return state_ == State::idle ? session_.close(generation) : Inner::busy;
    }

  private:
    Session session_{};
    State state_{State::idle};
    const std::uint64_t birth_;
    std::uint64_t attempt_{}, selection_{};
    Ownership owned_{};

    [[nodiscard]] static bool intersects(const void* a, const void* az, const void* b, const void* bz) noexcept {
        const std::less<const void*> less{};
        return less(a, bz) && less(b, az);
    }
    template <class Work>
    [[nodiscard]] bool aliases(const Ops& ops, const Work& work, const std::atomic<bool>& cancel) const noexcept {
        return intersects(this, this + 1, &ops, &ops + 1) || intersects(this, this + 1, &work, &work + 1) ||
               intersects(this, this + 1, &cancel, &cancel + 1) || intersects(&ops, &ops + 1, &work, &work + 1) ||
               intersects(&ops, &ops + 1, &cancel, &cancel + 1) || intersects(&work, &work + 1, &cancel, &cancel + 1);
    }
    [[nodiscard]] static std::optional<Limits> local_limits(Limits limits, std::size_t scratch,
                                                            std::size_t inner) noexcept {
        const auto extra = extra_objects();
        if (limits.retained_exclusive <= extra || limits.retained_exclusive > Session::retained_cap ||
            limits.named_stage <= extra || limits.named_stage > Session::stage_cap || limits.named_scratch < scratch ||
            limits.named_scratch > Session::scratch_cap)
            return std::nullopt;
        // The complete Work includes its Session work; pass the exact inner
        // portion, not the entire outer allowance, and subtract object extras
        // once from both explicit retained and named stage bounds.
        return Limits{limits.retained_exclusive - extra, limits.named_stage - extra, inner};
    }
    [[nodiscard]] static std::uint64_t issue_birth() noexcept {
        constexpr auto max = (std::numeric_limits<std::uint64_t>::max)();
        auto n = next_owner_birth.load(std::memory_order_relaxed);
        for (unsigned i = 0U; i < 16U; ++i) {
            if (n == 0U || n == max)
                return 0U;
            if (next_owner_birth.compare_exchange_weak(n, n + 1U, std::memory_order_relaxed, std::memory_order_relaxed))
                return n;
        }
        return 0U;
    }
    [[nodiscard]] AttemptKey key() const noexcept {
        return {profile, birth_, attempt_};
    }
    [[nodiscard]] bool start(std::uint64_t selection) noexcept {
        if (birth_ == 0U || attempt_ == (std::numeric_limits<std::uint64_t>::max)())
            return false;
        ++attempt_;
        selection_ = selection;
        owned_ = {};
        state_ = State::busy;
        return true;
    }
    void idle() noexcept {
        state_ = State::idle;
        owned_ = {};
    }
    [[nodiscard]] Status blocked() const noexcept {
        if (state_ == State::busy)
            return Status::busy;
        if (state_ == State::recovery)
            return Status::recovery_required;
        return Status::unknown;
    }
    [[nodiscard]] Receipt receipt(Status status, Inner inner, std::size_t stage, std::size_t scratch, bool closed,
                                  bool published) const noexcept {
        const auto info = session_.observe();
        const auto extra = extra_objects();
        const auto max = (std::numeric_limits<std::size_t>::max)();
        const auto retained = info.valid && info.retained_bytes <= max - extra ? info.retained_bytes + extra : 0U;
        return {status, inner,   birth_, attempt_,  info.generation, info.logical, retained,
                stage,  scratch, closed, published, state_,          profile};
    }
    [[nodiscard]] bool known_file(Effect effect, Handle file) const noexcept {
        return (effect == Effect::complete || effect == Effect::refused) && owned_.file.valid(key()) &&
               file == owned_.file;
    }
    [[nodiscard]] bool source_close(Ops& ops) const noexcept {
        const Close close = ops.close_source(owned_.file);
        return close.effect == Effect::complete && close.file == owned_.file && close.parent == Handle{} &&
               close.stage == Handle{} && close.all_closed;
    }
    [[nodiscard]] bool output_handles() const noexcept {
        return owned_.file.valid(key()) && owned_.parent.valid(key()) && owned_.stage.valid(key()) &&
               owned_.file != owned_.parent && owned_.file != owned_.stage && owned_.parent != owned_.stage;
    }
    [[nodiscard]] bool output_close(Ops& ops) const noexcept {
        const Close close = ops.close_output(owned_.file, owned_.parent, owned_.stage);
        return close.effect == Effect::complete && close.file == owned_.file && close.parent == owned_.parent &&
               close.stage == owned_.stage && close.all_closed;
    }
    [[nodiscard]] static bool identity_stable(FileStamp now, FileStamp first) noexcept {
        return now.id == first.id && now.creation == first.creation;
    }
    [[nodiscard]] static bool same_object(FileStamp now, FileStamp first, std::size_t extent) noexcept {
        return now.admitted() && identity_stable(now, first) && now.extent == extent;
    }
    [[nodiscard]] bool known_destination(const Destination& d) const noexcept {
        return known_file(d.effect, d.file) && output_handles() && d.parent == owned_.parent && d.stage == owned_.stage;
    }
    [[nodiscard]] static bool destination_matches(const Destination& d, const OutputOpen& original,
                                                  const TargetChoice& choice, std::size_t extent) noexcept {
        return same_object(d.stamp, original.stamp, extent) && d.parent_stamp == original.parent_stamp &&
               d.stage_stamp == original.stage_stamp && d.name == choice.name && d.exact_relative_name;
    }
};
}  // namespace flitzram::experimental::private_cpu::file_bridge
