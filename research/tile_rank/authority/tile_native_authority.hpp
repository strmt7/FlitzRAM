// Original portable model of a prospective external validator/reflection
// authority sequence. Every fact is synthetic and cannot authorize a native
// call, provider load, shader/device execution, rights or product default.
// No owning native pointer, actual body, SDK API or OS handle enters this model.
#pragma once

#include "tile_postcompiler_receipt.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <variant>

namespace flitz::research::tile_native_authority {

namespace receipt = tile_postcompiler;
using Word = std::uint32_t;
using Run = std::uint64_t;
inline constexpr std::size_t no_row = receipt::count;
inline constexpr std::size_t diagnostic_cap = 65536u;
inline constexpr std::size_t owned_limit = 9u;

// Only symbolic identities and own-reference serials, not raw pointer values.
// A future native adapter must separately establish module-file and COM
// identity domains and assign nonconflicting tags; this model never compares
// raw module handles with COM addresses.
enum class Role : Word {
    none,
    validator_module,
    compiler_module,
    validator,
    utilities,
    version,
    input,
    operation,
    error_buffer,
    result,
    reflection,
    identity
};
enum class Origin : Word {
    none,
    loader,
    validator_factory,
    compiler_factory,
    validator,
    utilities,
    operation,
    own_query
};
enum class State : Word { receiving, refusing, refused_closed, unknown, complete };
enum class Cause : Word {
    none,
    order,
    schema,
    admission,
    module,
    export_join,
    route,
    call_unknown,
    api,
    output,
    identity,
    validator_flags,
    row_identity,
    source_repeat,
    immutable_copy,
    operation_status,
    diagnostic,
    diagnostic_extent,
    reflection,
    retirement,
    terminal
};
enum class Step : Word {
    admission,
    load_validator,
    join_validator,
    export_validator,
    load_compiler,
    join_compiler,
    export_compiler,
    make_validator,
    query_validator,
    release_validator_identity,
    make_utilities,
    query_utilities,
    release_utilities_identity,
    make_version,
    query_version,
    release_version_identity,
    version_flags,
    release_version,
    row_begin,
    create_input,
    query_input,
    release_input_identity,
    input_exact,
    validate,
    query_operation,
    release_operation_identity,
    input_repeat,
    get_status,
    get_error,
    query_error,
    release_error_identity,
    error_extent,
    release_error,
    get_result,
    query_result,
    release_result_identity,
    result_exact,
    create_reflection,
    query_reflection,
    release_reflection_identity,
    reflection_exact,
    row_repeat,
    release_reflection,
    release_result,
    release_operation,
    release_input,
    row_accept,
    final_repeat,
    release_utilities,
    release_validator,
    unload_compiler,
    unload_validator,
    terminal,
    drain_release,
    done
};
struct Ref {
    Role role{};
    Word object{}, serial{};
    constexpr bool operator==(const Ref&) const = default;
};

// Synthetic receipt masks are deliberately closed; native provenance is not
// inferred from these assertions. A future adapter must derive each fact
// from exact held source/stock and known calls in its own admitted process.
inline constexpr Word admission_facts =
    0x7ffu;  // owner/image/source/stock/rights/ABI/startup/current-run/no-occupied/snapshot/16-repeat
inline constexpr Word module_facts = 0x0fu;        // path/file/native identity/current module join
inline constexpr Word loader_flags = 0x900u;       // DLL_LOAD_DIR | SYSTEM32, typed synthetic facts only
inline constexpr Word export_facts = 0x0fu;        // exact name/direct executable/nonforwarded/held repeat
inline constexpr Word row_facts = 0x07u;           // source/stock and 16 role repeats
inline constexpr Word input_repeat_facts = 0x03u;  // actual input and original body/listing
inline constexpr Word row_repeat_facts = 0x07u;    // actual input, result and original body/listing
inline constexpr Word final_facts = 0x03u;         // source/stock and complete 16 role cold repeat
inline constexpr Word terminal_facts = 0x0fu;      // known natural direct/dual EOF/held source-stock/poststage

struct Gate {
    Word facts{};
    bool known{};
};
enum class Output : Word { null, owned, ambiguous };
struct Acquire {
    Origin origin{};
    bool known{};
    std::int32_t api{-1};
    Output output{Output::ambiguous};
    Word object{}, flags{};
};
struct Release {
    Ref ref{};
    bool known{}, retired{};
};
struct Version {
    bool known{};
    std::int32_t api{-1};
    Word flags{};
};
struct Row {
    receipt::Profile profile{};
    receipt::Identity body{}, listing{};
    Word facts{};
    bool known{};
};
struct Copy {
    receipt::Identity identity{};
    bool known{}, exact_bytes{}, disjoint_live{}, original_repeat{};
};
struct Status {
    bool known{};
    std::int32_t api{-1}, operation{-1};
};
struct Diagnostic {
    bool known{};
    std::size_t bytes{};
    bool read{};
    receipt::Digest hashed{};
};
struct Reflection {
    bool known{};
    receipt::Reflection actual{};
    Word resources{}, borrowed_pairs{};
};
using Value = std::variant<Gate, Acquire, Release, Version, Row, Copy, Status, Diagnostic, Reflection>;
struct Event {
    Run run{};
    Word ordinal{};
    std::size_t row{no_row};
    Step step{};
    Value value{};
};

class Model final {
  public:
    explicit Model(Run run) noexcept : run_(run) {
        if (!run_)
            fail(Cause::admission);
    }
    Model(const Model&) = delete;
    Model& operator=(const Model&) = delete;
    State state() const noexcept {
        return state_;
    }
    Cause first_cause() const noexcept {
        return cause_;
    }
    Step expected() const noexcept {
        return next_;
    }
    std::size_t accepted_rows() const noexcept {
        return row_;
    }
    Word acquired() const noexcept {
        return acquired_;
    }
    Word retired() const noexcept {
        return retired_;
    }
    std::size_t live_refs() const noexcept {
        return depth_;
    }
    std::size_t peak_refs() const noexcept {
        return peak_;
    }
    Word resources() const noexcept {
        return resources_;
    }
    Word borrowed_pairs() const noexcept {
        return borrowed_;
    }
    std::size_t accepted_receipt_bytes() const noexcept {
        return bytes_;
    }
    Word next_ordinal() const noexcept {
        return ordinal_;
    }
    // A modeled success never becomes real/native authorization.
    static constexpr bool native_authority() noexcept {
        return false;
    }
    std::optional<Ref> top() const noexcept {
        return depth_ ? std::optional<Ref>{refs_[depth_ - 1u]} : std::nullopt;
    }

    bool observe(const Event& event) noexcept {
        if (state_ == State::unknown || state_ == State::complete || state_ == State::refused_closed)
            return false;
        if (state_ == State::refusing)
            return drain(event);
        const auto expected_row = row_step(next_) ? row_ : no_row;
        if (event.run != run_ || event.ordinal != ordinal_ || event.row != expected_row || event.step != next_ ||
            ordinal_ >= 1024u)
            return fail(Cause::order, possible_ownership(event));
        ++ordinal_;
        switch (next_) {
        case Step::admission:
            return gate(event, admission_facts, Cause::admission, Step::load_validator);
        case Step::load_validator:
            return acquire(event, Role::validator_module, Origin::loader, Step::join_validator, 0u, false, Step::done,
                           loader_flags);
        case Step::join_validator:
            return gate(event, module_facts, Cause::module, Step::export_validator);
        case Step::export_validator:
            return gate(event, export_facts, Cause::export_join, Step::load_compiler);
        case Step::load_compiler:
            return acquire(event, Role::compiler_module, Origin::loader, Step::join_compiler, 0u, false, Step::done,
                           loader_flags);
        case Step::join_compiler:
            return gate(event, module_facts, Cause::module, Step::export_compiler);
        case Step::export_compiler:
            return gate(event, export_facts, Cause::export_join, Step::make_validator);
        case Step::make_validator:
            return acquire(event, Role::validator, Origin::validator_factory, Step::query_validator);
        case Step::query_validator:
            return query(event, Role::validator, Step::release_validator_identity);
        case Step::release_validator_identity:
            return release(event, Role::identity, Step::make_utilities);
        case Step::make_utilities:
            return acquire(event, Role::utilities, Origin::compiler_factory, Step::query_utilities);
        case Step::query_utilities:
            return query(event, Role::utilities, Step::release_utilities_identity);
        case Step::release_utilities_identity:
            return release(event, Role::identity, Step::make_version);
        case Step::make_version: {
            const auto prior_object = object(Role::validator);
            if (!prior_object)
                return fail(Cause::identity, true);
            return acquire(event, Role::version, Origin::validator, Step::query_version, prior_object);
        }
        case Step::query_version:
            return query(event, Role::version, Step::release_version_identity);
        case Step::release_version_identity:
            return release(event, Role::identity, Step::version_flags);
        case Step::version_flags: {
            const auto* v = std::get_if<Version>(&event.value);
            if (!v)
                return fail(Cause::schema, possible_ownership(event));
            if (!v->known)
                return fail(Cause::call_unknown, true);
            if (v->api != 0)
                return fail(Cause::api);
            if (v->flags != 0u)
                return fail(Cause::validator_flags);
            return advance(Step::release_version);
        }
        case Step::release_version:
            return release(event, Role::version, Step::row_begin);
        case Step::row_begin: {
            const auto* value = std::get_if<Row>(&event.value);
            if (!value)
                return fail(Cause::schema, possible_ownership(event));
            if (!value->known)
                return fail(Cause::call_unknown, true);
            if (row_ >= receipt::count)
                return fail(Cause::order);
            const auto& pin = receipt::historical[row_];
            if (value->profile != pin.role || value->body != pin.body || value->listing != pin.listing)
                return fail(Cause::row_identity);
            if (value->facts != row_facts)
                return fail(Cause::source_repeat);
            return advance(Step::create_input);
        }
        case Step::create_input:
            return acquire(event, Role::input, Origin::utilities, Step::query_input);
        case Step::query_input:
            return query(event, Role::input, Step::release_input_identity);
        case Step::release_input_identity:
            return release(event, Role::identity, Step::input_exact);
        case Step::input_exact:
            return copy(event, Step::validate);
        case Step::validate:
            return acquire(event, Role::operation, Origin::validator, Step::query_operation);
        case Step::query_operation:
            return query(event, Role::operation, Step::release_operation_identity);
        case Step::release_operation_identity:
            return release(event, Role::identity, Step::input_repeat);
        case Step::input_repeat:
            return gate(event, input_repeat_facts, Cause::source_repeat, Step::get_status);
        case Step::get_status: {
            const auto* value = std::get_if<Status>(&event.value);
            if (!value)
                return fail(Cause::schema, possible_ownership(event));
            if (!value->known)
                return fail(Cause::call_unknown, true);
            if (value->api != 0)
                return fail(Cause::api);
            if (value->operation != 0)
                return fail(Cause::operation_status);
            return advance(Step::get_error);
        }
        case Step::get_error:
            return acquire(event, Role::error_buffer, Origin::operation, Step::query_error, 0u, true, Step::get_result);
        case Step::query_error:
            return query(event, Role::error_buffer, Step::release_error_identity);
        case Step::release_error_identity:
            return release(event, Role::identity, Step::error_extent);
        case Step::error_extent: {
            const auto* value = std::get_if<Diagnostic>(&event.value);
            if (!value)
                return fail(Cause::schema, possible_ownership(event));
            if (!value->known)
                return fail(Cause::call_unknown, true);
            if (value->bytes > diagnostic_cap) {
                if (value->read || receipt::nonzero(value->hashed))
                    return fail(Cause::diagnostic_extent, true);
                return fail(Cause::diagnostic_extent);
            }
            if (value->bytes != 0u) {
                if (value->read != receipt::nonzero(value->hashed))
                    return fail(Cause::diagnostic, true);
                return fail(Cause::diagnostic);
            }
            if (value->read || receipt::nonzero(value->hashed))
                return fail(Cause::diagnostic);
            return advance(Step::release_error);
        }
        case Step::release_error:
            return release(event, Role::error_buffer, Step::get_result);
        case Step::get_result:
            return acquire(event, Role::result, Origin::operation, Step::query_result);
        case Step::query_result:
            return query(event, Role::result, Step::release_result_identity);
        case Step::release_result_identity:
            return release(event, Role::identity, Step::result_exact);
        case Step::result_exact:
            return copy(event, Step::create_reflection);
        case Step::create_reflection:
            return acquire(event, Role::reflection, Origin::utilities, Step::query_reflection);
        case Step::query_reflection:
            return query(event, Role::reflection, Step::release_reflection_identity);
        case Step::release_reflection_identity:
            return release(event, Role::identity, Step::reflection_exact);
        case Step::reflection_exact: {
            const auto* value = std::get_if<Reflection>(&event.value);
            if (!value)
                return fail(Cause::schema, possible_ownership(event));
            if (!value->known)
                return fail(Cause::call_unknown, true);
            const auto expected_value = receipt::expected_reflection(receipt::profile_at(row_));
            if (value->actual != expected_value || value->resources != expected_value.binding_count ||
                value->borrowed_pairs != 8u)
                return fail(Cause::reflection);
            return advance(Step::row_repeat);
        }
        case Step::row_repeat:
            return gate(event, row_repeat_facts, Cause::source_repeat, Step::release_reflection);
        case Step::release_reflection:
            return release(event, Role::reflection, Step::release_result);
        case Step::release_result:
            return release(event, Role::result, Step::release_operation);
        case Step::release_operation:
            return release(event, Role::operation, Step::release_input);
        case Step::release_input:
            return release(event, Role::input, Step::row_accept);
        case Step::row_accept: {
            const auto* value = std::get_if<Gate>(&event.value);
            if (!value)
                return fail(Cause::schema, possible_ownership(event));
            if (!value->known)
                return fail(Cause::call_unknown, true);
            if (value->facts != 0u || depth_ != 4u || row_ >= receipt::count)
                return fail(Cause::retirement);
            const auto& pin = receipt::historical[row_];
            bytes_ += pin.body.bytes + pin.listing.bytes;
            resources_ += receipt::expected_reflection(pin.role).binding_count;
            borrowed_ += 8u;
            ++row_;
            return advance(row_ == receipt::count ? Step::final_repeat : Step::row_begin);
        }
        case Step::final_repeat:
            if (bytes_ != receipt::historical_bytes || resources_ != 66u || borrowed_ != 64u)
                return fail(Cause::row_identity);
            return gate(event, final_facts, Cause::source_repeat, Step::release_utilities);
        case Step::release_utilities:
            return release(event, Role::utilities, Step::release_validator);
        case Step::release_validator:
            return release(event, Role::validator, Step::unload_compiler);
        case Step::unload_compiler:
            return release(event, Role::compiler_module, Step::unload_validator);
        case Step::unload_validator:
            return release(event, Role::validator_module, Step::terminal);
        case Step::terminal:
            return terminal(event, false);
        case Step::drain_release:
        case Step::done:
            return fail(Cause::order);
        }
        return fail(Cause::schema);
    }

  private:
    static constexpr bool row_step(Step step) noexcept {
        return step >= Step::row_begin && step <= Step::row_accept;
    }
    static bool possible_ownership(const Event& event) noexcept {
        if (const auto* a = std::get_if<Acquire>(&event.value))
            return !a->known || a->output != Output::null || a->object != 0u;
        return std::holds_alternative<Release>(event.value);
    }
    bool advance(Step step) noexcept {
        next_ = step;
        return true;
    }
    bool fail(Cause why, bool uncertain = false) noexcept {
        if (cause_ == Cause::none)
            cause_ = why;
        state_ = uncertain ? State::unknown : State::refusing;
        return false;
    }
    Word object(Role role) const noexcept {
        for (std::size_t i = 0; i < depth_; ++i)
            if (refs_[i].role == role)
                return refs_[i].object;
        return 0u;
    }
    bool distinct(Word id) const noexcept {
        for (std::size_t i = 0; i < depth_; ++i)
            if (refs_[i].object == id)
                return false;
        return true;
    }
    bool gate(const Event& event, Word facts, Cause why, Step target) noexcept {
        const auto* value = std::get_if<Gate>(&event.value);
        if (!value)
            return fail(Cause::schema, possible_ownership(event));
        if (!value->known)
            return fail(Cause::call_unknown, true);
        if (value->facts != facts)
            return fail(why);
        return advance(target);
    }
    bool acquire(const Event& event, Role role, Origin origin, Step target, Word alias = 0u, bool allow_null = false,
                 Step null_target = Step::done, Word flags = 0u) noexcept {
        const auto* value = std::get_if<Acquire>(&event.value);
        if (!value)
            return fail(Cause::schema, true);
        if (!value->known || value->output == Output::ambiguous)
            return fail(Cause::call_unknown, true);
        if (value->output != Output::null && value->output != Output::owned)
            return fail(Cause::output, true);
        const bool owned = value->output == Output::owned;
        if (value->origin != origin || value->flags != flags)
            return fail(Cause::route, owned || value->object != 0u);
        if (!owned && value->object != 0u)
            return fail(Cause::output, true);
        if (value->api != 0)
            return fail(Cause::api, owned);
        if (!owned)
            return allow_null ? advance(null_target) : fail(Cause::output);
        if (!value->object || (alias ? value->object != alias : !distinct(value->object)))
            return fail(Cause::identity, true);
        if (depth_ >= refs_.size() || acquired_ >= 128u)
            return fail(Cause::retirement, true);
        ++acquired_;
        refs_[depth_++] = {role, value->object, acquired_};
        if (depth_ > peak_)
            peak_ = depth_;
        return advance(target);
    }
    bool query(const Event& event, Role owner, Step target) noexcept {
        const Word identity = object(owner);
        if (!identity || !depth_ || refs_[depth_ - 1u].role != owner)
            return fail(Cause::identity, true);
        return acquire(event, Role::identity, Origin::own_query, target, identity);
    }
    bool retire_ref(const Event& event, Role expected_role) noexcept {
        const auto* value = std::get_if<Release>(&event.value);
        if (!value || !depth_ || refs_[depth_ - 1u].role != expected_role || value->ref != refs_[depth_ - 1u] ||
            !value->known || !value->retired)
            return fail(Cause::retirement, true);
        refs_[--depth_] = {};
        ++retired_;
        return true;
    }
    bool release(const Event& event, Role expected_role, Step target) noexcept {
        return retire_ref(event, expected_role) && advance(target);
    }
    bool copy(const Event& event, Step target) noexcept {
        const auto* value = std::get_if<Copy>(&event.value);
        if (!value)
            return fail(Cause::schema, possible_ownership(event));
        if (!value->known)
            return fail(Cause::call_unknown, true);
        if (row_ >= receipt::count || value->identity != receipt::historical[row_].body || !value->exact_bytes ||
            !value->disjoint_live)
            return fail(Cause::immutable_copy);
        if (!value->original_repeat)
            return fail(Cause::source_repeat);
        return advance(target);
    }
    bool terminal(const Event& event, bool was_refused) noexcept {
        const auto* value = std::get_if<Gate>(&event.value);
        if (!value || !value->known || value->facts != terminal_facts || depth_ || acquired_ != retired_)
            return fail(Cause::terminal, true);
        state_ = was_refused ? State::refused_closed : State::complete;
        return advance(Step::done);
    }
    bool drain(const Event& event) noexcept {
        // Non-drain proposals are refused before any modeled operation. Only
        // previously confirmed own refs in reverse order may be retired. A
        // malformed attempted retirement is sticky unknown; no speculation.
        if (!run_)
            return false;
        if (event.run != run_ || event.ordinal != ordinal_ || event.row != no_row || ordinal_ >= 1024u) {
            if (event.step == Step::drain_release)
                return fail(Cause::retirement, true);
            return false;
        }
        if (depth_) {
            if (event.step != Step::drain_release)
                return false;
            ++ordinal_;
            return retire_ref(event, refs_[depth_ - 1u].role);
        }
        if (event.step != Step::terminal)
            return false;
        ++ordinal_;
        return terminal(event, true);
    }
    Run run_{};
    State state_{State::receiving};
    Cause cause_{Cause::none};
    Step next_{Step::admission};
    Word ordinal_{}, acquired_{}, retired_{}, resources_{}, borrowed_{};
    std::size_t row_{}, depth_{}, peak_{}, bytes_{};
    std::array<Ref, owned_limit> refs_{};
};

}  // namespace flitz::research::tile_native_authority
