// Original authored synthetic authority transition controls. No SDK,
// historical shader bytes, native provider, external process or device.
#include "tile_native_authority.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <variant>

namespace m = flitz::research::tile_native_authority;
namespace r = flitz::research::tile_postcompiler;
using m::Acquire;
using m::Cause;
using m::Copy;
using m::Diagnostic;
using m::Event;
using m::Gate;
using m::Origin;
using m::Output;
using m::Ref;
using m::Reflection;
using m::Release;
using m::Role;
using m::Row;
using m::State;
using m::Status;
using m::Step;
using m::Version;
using m::Word;

namespace {
void require(bool ok) {
    if (!ok) {
        std::fputs("FLITZ_TILE_NATIVE_AUTHORITY_MODEL HOLD\n", stderr);
        std::abort();
    }
}

constexpr m::Run run_id = 0x202612260001ull;
inline constexpr std::size_t event_cap = 256u;
struct Plan {
    std::array<Event, event_cap> events{};
    std::array<Ref, 9> refs{};
    std::size_t count{}, depth{};
    Word serial{}, retired{};
    std::size_t row{m::no_row};
    template <class T> void event(Step step, T value) {
        require(count < events.size());
        events[count] = {run_id, static_cast<Word>(count), row, step, m::Value{value}};
        ++count;
    }
    void gate(Step step, Word flags) {
        event(step, Gate{flags, true});
    }
    void create(Step step, Role role, Origin origin, Word object, Word flags = 0u) {
        require(depth < refs.size() && object != 0u);
        event(step, Acquire{origin, true, 0, Output::owned, object, flags});
        refs[depth++] = {role, object, ++serial};
    }
    void release(Step step, Role role) {
        require(depth && refs[depth - 1u].role == role);
        event(step, Release{refs[depth - 1u], true, true});
        refs[--depth] = {};
        ++retired;
    }
    void query(Step create_step, Step release_step, Role owner) {
        require(depth && refs[depth - 1u].role == owner);
        const auto id = refs[depth - 1u].object;
        create(create_step, Role::identity, Origin::own_query, id);
        release(release_step, Role::identity);
    }
};

// Independently authored exact sequence; not generated from Model::expected.
Plan fixture(unsigned error_mode) {
    require(error_mode <= 2u);
    Plan p{};
    p.gate(Step::admission, 0x7ffu);
    p.create(Step::load_validator, Role::validator_module, Origin::loader, 101u, 0x900u);
    p.gate(Step::join_validator, 15u);
    p.gate(Step::export_validator, 15u);
    p.create(Step::load_compiler, Role::compiler_module, Origin::loader, 102u, 0x900u);
    p.gate(Step::join_compiler, 15u);
    p.gate(Step::export_compiler, 15u);
    p.create(Step::make_validator, Role::validator, Origin::validator_factory, 103u);
    p.query(Step::query_validator, Step::release_validator_identity, Role::validator);
    p.create(Step::make_utilities, Role::utilities, Origin::compiler_factory, 104u);
    p.query(Step::query_utilities, Step::release_utilities_identity, Role::utilities);
    p.create(Step::make_version, Role::version, Origin::validator, 103u);
    p.query(Step::query_version, Step::release_version_identity, Role::version);
    p.event(Step::version_flags, Version{true, 0, 0});
    p.release(Step::release_version, Role::version);
    require(p.count == 18u && p.depth == 4u && p.serial == 8u && p.retired == 4u);
    for (std::size_t i = 0; i < 8u; ++i) {
        p.row = i;
        const auto& pin = r::historical[i];
        const auto profile = r::Profile{i < 4u ? 128u : 256u, static_cast<Word>(i % 4u) + 1u};
        require(profile == pin.role);
        const Word base = 200u + static_cast<Word>(i) * 10u;
        p.event(Step::row_begin, Row{profile, pin.body, pin.listing, 7u, true});
        p.create(Step::create_input, Role::input, Origin::utilities, base);
        p.query(Step::query_input, Step::release_input_identity, Role::input);
        p.event(Step::input_exact, Copy{pin.body, true, true, true, true});
        p.create(Step::validate, Role::operation, Origin::validator, base + 1u);
        p.query(Step::query_operation, Step::release_operation_identity, Role::operation);
        p.gate(Step::input_repeat, 3u);
        p.event(Step::get_status, Status{true, 0, 0});
        const bool error_owned = error_mode == 2u || (error_mode == 1u && i % 2u == 0u);
        if (error_owned) {
            p.create(Step::get_error, Role::error_buffer, Origin::operation, base + 2u);
            p.query(Step::query_error, Step::release_error_identity, Role::error_buffer);
            p.event(Step::error_extent, Diagnostic{true, 0u, false, {}});
            p.release(Step::release_error, Role::error_buffer);
        } else {
            p.event(Step::get_error, Acquire{Origin::operation, true, 0, Output::null, 0, 0});
        }
        p.create(Step::get_result, Role::result, Origin::operation, base + 3u);
        p.query(Step::query_result, Step::release_result_identity, Role::result);
        p.event(Step::result_exact, Copy{pin.body, true, true, true, true});
        p.create(Step::create_reflection, Role::reflection, Origin::utilities, base + 4u);
        p.query(Step::query_reflection, Step::release_reflection_identity, Role::reflection);
        constexpr std::array<Word, 4> resources{7, 6, 5, 15};
        p.event(Step::reflection_exact, Reflection{true, r::expected_reflection(profile), resources[i % 4u], 8u});
        p.gate(Step::row_repeat, 7u);
        p.release(Step::release_reflection, Role::reflection);
        p.release(Step::release_result, Role::result);
        p.release(Step::release_operation, Role::operation);
        p.release(Step::release_input, Role::input);
        p.gate(Step::row_accept, 0u);
    }
    p.row = m::no_row;
    p.gate(Step::final_repeat, 3u);
    p.release(Step::release_utilities, Role::utilities);
    p.release(Step::release_validator, Role::validator);
    p.release(Step::unload_compiler, Role::compiler_module);
    p.release(Step::unload_validator, Role::validator_module);
    p.gate(Step::terminal, 15u);
    require(!p.depth && p.serial == p.retired);
    return p;
}

std::size_t find(const Plan& p, Step step, std::size_t row = m::no_row) {
    std::size_t at = p.count;
    for (std::size_t i = 0; i < p.count; ++i)
        if (p.events[i].step == step && p.events[i].row == row) {
            require(at == p.count);
            at = i;
        }
    require(at < p.count);
    return at;
}
void prefix(const Plan& p, std::size_t until, m::Model& model) {
    require(until <= p.count);
    for (std::size_t i = 0; i < until; ++i)
        require(model.observe(p.events[i]));
}

struct Totals {
    std::size_t positive{}, events{}, refs{}, refusals{}, known_drains{}, unknown_drains{}, late{};
};
void positives(Totals& totals) {
    constexpr std::array<std::size_t, 3> counts{224, 240, 256};
    constexpr std::array<Word, 3> refs{72, 80, 88};
    for (unsigned mode = 0; mode < 3u; ++mode) {
        const auto p = fixture(mode);
        require(p.count == counts[mode] && p.serial == refs[mode]);
        m::Model model(run_id);
        for (std::size_t i = 0; i < p.count; ++i) {
            require(model.observe(p.events[i]));
            require(!model.native_authority());
        }
        require(model.state() == State::complete && model.first_cause() == Cause::none &&
                model.expected() == Step::done && model.accepted_rows() == 8u && model.acquired() == refs[mode] &&
                model.retired() == refs[mode] && model.live_refs() == 0u && model.peak_refs() == 9u &&
                model.resources() == 66u && model.borrowed_pairs() == 64u &&
                model.accepted_receipt_bytes() == 273543u && model.next_ordinal() == counts[mode]);
        require(!model.observe(p.events[p.count - 1u]) && model.state() == State::complete);
        ++totals.late;
        ++totals.positive;
        totals.events += p.count;
        totals.refs += p.serial;
    }
}

template <class Mutate>
void bad(const Plan& p, Step step, std::size_t row, Cause why, State state, Totals& totals, Mutate mutate) {
    const auto at = find(p, step, row);
    m::Model model(run_id);
    prefix(p, at, model);
    Event event = p.events[at];
    const auto accepted = model.accepted_rows();
    mutate(event);
    require(!model.observe(event) && model.state() == state && model.first_cause() == why &&
            model.accepted_rows() == accepted && !model.native_authority());
    const auto next = (at + 1u < p.count) ? p.events[at + 1u] : event;
    require(!model.observe(next) && model.state() == state && model.first_cause() == why &&
            model.accepted_rows() == accepted);
    ++totals.refusals;
    ++totals.late;
}

void refusals(Totals& t) {
    const auto p = fixture(1);
    constexpr auto none = m::no_row;
    constexpr State known = State::refusing, unknown = State::unknown;
    bad(p, Step::admission, none, Cause::order, known, t, [](auto& e) { ++e.run; });
    bad(p, Step::admission, none, Cause::order, known, t, [](auto& e) { ++e.ordinal; });
    bad(p, Step::admission, none, Cause::order, known, t, [](auto& e) { e.row = 0u; });
    bad(p, Step::admission, none, Cause::order, known, t, [](auto& e) { e.step = Step::load_compiler; });
    bad(p, Step::admission, none, Cause::admission, known, t, [](auto& e) { std::get<Gate>(e.value).facts ^= 1u; });
    bad(p, Step::admission, none, Cause::admission, known, t, [](auto& e) { std::get<Gate>(e.value).facts |= 0x800u; });
    bad(p, Step::admission, none, Cause::call_unknown, unknown, t,
        [](auto& e) { std::get<Gate>(e.value).known = false; });
    bad(p, Step::admission, none, Cause::schema, known, t, [](auto& e) { e.value = Status{}; });
    bad(p, Step::admission, none, Cause::schema, unknown, t,
        [](auto& e) { e.value = Acquire{Origin::loader, true, 0, Output::owned, 777u, 0x900u}; });
    bad(p, Step::load_validator, none, Cause::order, unknown, t, [](auto& e) { ++e.run; });
    bad(p, Step::load_validator, none, Cause::route, unknown, t,
        [](auto& e) { std::get<Acquire>(e.value).flags = 0x800u; });
    bad(p, Step::load_validator, none, Cause::call_unknown, unknown, t,
        [](auto& e) { std::get<Acquire>(e.value).known = false; });
    bad(p, Step::load_validator, none, Cause::call_unknown, unknown, t,
        [](auto& e) { std::get<Acquire>(e.value).output = Output::ambiguous; });
    bad(p, Step::load_validator, none, Cause::output, known, t, [](auto& e) {
        auto& a = std::get<Acquire>(e.value);
        a.output = Output::null;
        a.object = 0u;
    });
    bad(p, Step::load_validator, none, Cause::api, known, t, [](auto& e) {
        auto& a = std::get<Acquire>(e.value);
        a.output = Output::null;
        a.object = 0u;
        a.api = -7;
    });
    bad(p, Step::load_validator, none, Cause::api, unknown, t, [](auto& e) { std::get<Acquire>(e.value).api = 1; });
    bad(p, Step::load_validator, none, Cause::identity, unknown, t,
        [](auto& e) { std::get<Acquire>(e.value).object = 0u; });
    bad(p, Step::load_validator, none, Cause::output, unknown, t,
        [](auto& e) { std::get<Acquire>(e.value).output = Output::null; });
    bad(p, Step::join_validator, none, Cause::module, known, t, [](auto& e) { std::get<Gate>(e.value).facts = 13u; });
    bad(p, Step::export_validator, none, Cause::export_join, known, t,
        [](auto& e) { std::get<Gate>(e.value).facts = 7u; });
    bad(p, Step::load_compiler, none, Cause::identity, unknown, t,
        [](auto& e) { std::get<Acquire>(e.value).object = 101u; });
    bad(p, Step::join_compiler, none, Cause::module, known, t, [](auto& e) { std::get<Gate>(e.value).facts = 0u; });
    bad(p, Step::export_compiler, none, Cause::export_join, known, t,
        [](auto& e) { std::get<Gate>(e.value).facts |= 16u; });
    bad(p, Step::make_validator, none, Cause::route, unknown, t,
        [](auto& e) { std::get<Acquire>(e.value).origin = Origin::compiler_factory; });
    bad(p, Step::query_validator, none, Cause::identity, unknown, t,
        [](auto& e) { std::get<Acquire>(e.value).object = 999u; });
    bad(p, Step::release_validator_identity, none, Cause::order, unknown, t, [](auto& e) { ++e.ordinal; });
    bad(p, Step::release_validator_identity, none, Cause::retirement, unknown, t,
        [](auto& e) { ++std::get<Release>(e.value).ref.serial; });
    bad(p, Step::make_utilities, none, Cause::route, unknown, t,
        [](auto& e) { std::get<Acquire>(e.value).origin = Origin::validator_factory; });
    bad(p, Step::make_version, none, Cause::identity, unknown, t,
        [](auto& e) { std::get<Acquire>(e.value).object = 104u; });
    bad(p, Step::version_flags, none, Cause::validator_flags, known, t,
        [](auto& e) { std::get<Version>(e.value).flags = 2u; });
    bad(p, Step::version_flags, none, Cause::api, known, t, [](auto& e) { std::get<Version>(e.value).api = 1; });
    bad(p, Step::version_flags, none, Cause::call_unknown, unknown, t,
        [](auto& e) { std::get<Version>(e.value).known = false; });
    bad(p, Step::release_version, none, Cause::retirement, unknown, t,
        [](auto& e) { std::get<Release>(e.value).known = false; });
    bad(p, Step::row_begin, 0, Cause::row_identity, known, t,
        [](auto& e) { std::get<Row>(e.value).profile.width = 256u; });
    bad(p, Step::row_begin, 1, Cause::row_identity, known, t, [](auto& e) { ++std::get<Row>(e.value).body.bytes; });
    bad(p, Step::row_begin, 2, Cause::row_identity, known, t, [](auto& e) {
        auto& b = std::get<Row>(e.value).listing.native[0];
        b = static_cast<r::Byte>(b ^ 1u);
    });
    bad(p, Step::row_begin, 3, Cause::source_repeat, known, t, [](auto& e) { std::get<Row>(e.value).facts = 0u; });
    bad(p, Step::create_input, 0, Cause::schema, unknown, t, [](auto& e) { e.value = Gate{}; });
    bad(p, Step::input_exact, 0, Cause::immutable_copy, known, t,
        [](auto& e) { std::get<Copy>(e.value).exact_bytes = false; });
    bad(p, Step::input_exact, 0, Cause::immutable_copy, known, t,
        [](auto& e) { std::get<Copy>(e.value).disjoint_live = false; });
    bad(p, Step::input_exact, 0, Cause::source_repeat, known, t,
        [](auto& e) { std::get<Copy>(e.value).original_repeat = false; });
    bad(p, Step::input_exact, 0, Cause::call_unknown, unknown, t,
        [](auto& e) { std::get<Copy>(e.value).known = false; });
    bad(p, Step::validate, 0, Cause::route, unknown, t, [](auto& e) { std::get<Acquire>(e.value).flags = 1u; });
    bad(p, Step::input_repeat, 0, Cause::source_repeat, known, t, [](auto& e) { std::get<Gate>(e.value).facts = 7u; });
    bad(p, Step::get_status, 0, Cause::api, known, t, [](auto& e) { std::get<Status>(e.value).api = 1; });
    bad(p, Step::get_status, 0, Cause::operation_status, known, t,
        [](auto& e) { std::get<Status>(e.value).operation = -1; });
    bad(p, Step::get_status, 0, Cause::call_unknown, unknown, t,
        [](auto& e) { std::get<Status>(e.value).known = false; });
    bad(p, Step::get_status, 0, Cause::schema, unknown, t,
        [](auto& e) { e.value = Release{Ref{Role::input, 200u, 9u}, true, true}; });
    bad(p, Step::get_error, 0, Cause::api, unknown, t, [](auto& e) { std::get<Acquire>(e.value).api = -1; });
    bad(p, Step::error_extent, 0, Cause::diagnostic_extent, known, t,
        [](auto& e) { std::get<Diagnostic>(e.value).bytes = 65537u; });
    bad(p, Step::error_extent, 0, Cause::diagnostic_extent, unknown, t, [](auto& e) {
        auto& x = std::get<Diagnostic>(e.value);
        x.bytes = 65537u;
        x.read = true;
    });
    bad(p, Step::error_extent, 0, Cause::diagnostic, known, t,
        [](auto& e) { std::get<Diagnostic>(e.value).bytes = 65536u; });
    bad(p, Step::error_extent, 0, Cause::diagnostic, unknown, t, [](auto& e) {
        auto& x = std::get<Diagnostic>(e.value);
        x.bytes = 1u;
        x.read = true;
    });
    bad(p, Step::error_extent, 0, Cause::diagnostic, known, t, [](auto& e) {
        auto& x = std::get<Diagnostic>(e.value);
        x.bytes = 1u;
        x.read = true;
        x.hashed[0] = 1u;
    });
    bad(p, Step::error_extent, 0, Cause::diagnostic, known, t,
        [](auto& e) { std::get<Diagnostic>(e.value).read = true; });
    bad(p, Step::get_result, 0, Cause::identity, unknown, t, [](auto& e) { std::get<Acquire>(e.value).object = 200u; });
    bad(p, Step::result_exact, 0, Cause::immutable_copy, known, t, [](auto& e) {
        auto& b = std::get<Copy>(e.value).identity.strong[0];
        b = static_cast<r::Byte>(b ^ 1u);
    });
    bad(p, Step::result_exact, 0, Cause::immutable_copy, known, t,
        [](auto& e) { std::get<Copy>(e.value).disjoint_live = false; });
    bad(p, Step::create_reflection, 3, Cause::route, unknown, t,
        [](auto& e) { std::get<Acquire>(e.value).origin = Origin::validator; });
    bad(p, Step::reflection_exact, 3, Cause::reflection, known, t,
        [](auto& e) { std::get<Reflection>(e.value).actual.x = 256u; });
    bad(p, Step::reflection_exact, 3, Cause::reflection, known, t,
        [](auto& e) { std::get<Reflection>(e.value).actual.shader_minor = 1u; });
    bad(p, Step::reflection_exact, 3, Cause::reflection, known, t,
        [](auto& e) { std::get<Reflection>(e.value).actual.bindings[1].name = r::Name::none; });
    bad(p, Step::reflection_exact, 3, Cause::reflection, known, t,
        [](auto& e) { ++std::get<Reflection>(e.value).actual.bindings[1].slot; });
    bad(p, Step::reflection_exact, 3, Cause::reflection, known, t,
        [](auto& e) { std::get<Reflection>(e.value).actual.bindings[1].stride = 8u; });
    bad(p, Step::reflection_exact, 3, Cause::reflection, known, t,
        [](auto& e) { std::get<Reflection>(e.value).actual.fields[2].offset = 0u; });
    bad(p, Step::reflection_exact, 3, Cause::reflection, known, t,
        [](auto& e) { std::get<Reflection>(e.value).actual.fields[2].scalar_uint = false; });
    bad(p, Step::reflection_exact, 3, Cause::reflection, known, t,
        [](auto& e) { --std::get<Reflection>(e.value).resources; });
    bad(p, Step::reflection_exact, 3, Cause::reflection, known, t,
        [](auto& e) { --std::get<Reflection>(e.value).borrowed_pairs; });
    bad(p, Step::reflection_exact, 3, Cause::call_unknown, unknown, t,
        [](auto& e) { std::get<Reflection>(e.value).known = false; });
    bad(p, Step::row_repeat, 7, Cause::source_repeat, known, t, [](auto& e) { std::get<Gate>(e.value).facts = 3u; });
    bad(p, Step::release_result, 7, Cause::retirement, unknown, t,
        [](auto& e) { std::get<Release>(e.value).retired = false; });
    bad(p, Step::release_input, 7, Cause::retirement, unknown, t,
        [](auto& e) { std::get<Release>(e.value).ref.role = Role::identity; });
    bad(p, Step::row_accept, 7, Cause::retirement, known, t, [](auto& e) { std::get<Gate>(e.value).facts = 1u; });
    bad(p, Step::final_repeat, none, Cause::source_repeat, known, t,
        [](auto& e) { std::get<Gate>(e.value).facts = 1u; });
    bad(p, Step::unload_compiler, none, Cause::retirement, unknown, t,
        [](auto& e) { std::get<Release>(e.value).known = false; });
    bad(p, Step::terminal, none, Cause::terminal, unknown, t, [](auto& e) { std::get<Gate>(e.value).facts = 7u; });
    bad(p, Step::terminal, none, Cause::terminal, unknown, t, [](auto& e) { std::get<Gate>(e.value).known = false; });
}

void drains(Totals& totals) {
    const auto p = fixture(1);
    // Exact known status failure after two row refs and four global refs:
    // drain only confirmed references in reverse, never GetError or another row.
    const auto at = find(p, Step::get_status, 0u);
    for (unsigned mode = 0; mode < 4u; ++mode) {
        m::Model model(run_id);
        prefix(p, at, model);
        auto refusal = p.events[at];
        std::get<Status>(refusal.value).operation = -1;
        require(!model.observe(refusal) && model.state() == State::refusing &&
                model.first_cause() == Cause::operation_status && model.live_refs() == 6u);
        const auto successor = p.events[at + 1u];
        require(!model.observe(successor) && model.state() == State::refusing);
        if (mode == 0u) {
            constexpr std::array<Role, 6> reverse{Role::operation, Role::input,           Role::utilities,
                                                  Role::validator, Role::compiler_module, Role::validator_module};
            for (const auto role : reverse) {
                const auto ref = model.top();
                require(ref && ref->role == role);
                require(model.observe(
                    Event{run_id, model.next_ordinal(), m::no_row, Step::drain_release, Release{*ref, true, true}}));
            }
            require(model.live_refs() == 0u && model.acquired() == model.retired());
            require(model.observe(Event{run_id, model.next_ordinal(), m::no_row, Step::terminal, Gate{15u, true}}));
            require(model.state() == State::refused_closed && model.first_cause() == Cause::operation_status &&
                    !model.native_authority());
            ++totals.known_drains;
        } else {
            const auto ref = model.top();
            require(ref.has_value());
            auto release = Release{*ref, true, true};
            if (mode == 1u)
                release.known = false;
            if (mode == 2u)
                ++release.ref.serial;
            const Word observed_ordinal = model.next_ordinal() + (mode == 3u ? 1u : 0u);
            require(!model.observe(Event{run_id, observed_ordinal, m::no_row, Step::drain_release, release}));
            require(model.state() == State::unknown && model.live_refs() == 6u &&
                    model.first_cause() == Cause::operation_status);
            require(!model.observe(
                Event{run_id, model.next_ordinal(), m::no_row, Step::drain_release, Release{*ref, true, true}}));
            ++totals.unknown_drains;
        }
    }
    // A provider with uncertain returned ownership never permits a drain.
    m::Model unknown(run_id);
    const auto load_at = find(p, Step::load_compiler);
    prefix(p, load_at, unknown);
    auto malformed = p.events[load_at];
    std::get<Acquire>(malformed.value).api = -1;
    require(!unknown.observe(malformed) && unknown.state() == State::unknown && unknown.live_refs() == 1u &&
            unknown.first_cause() == Cause::api);
    const auto ref = unknown.top();
    require(ref.has_value());
    require(!unknown.observe(
        Event{run_id, unknown.next_ordinal(), m::no_row, Step::drain_release, Release{*ref, true, true}}));
    ++totals.unknown_drains;
    m::Model wrong_run(0u);
    require(wrong_run.state() == State::refusing && wrong_run.first_cause() == Cause::admission &&
            !wrong_run.observe(p.events[0]) && !wrong_run.native_authority());
    require(!wrong_run.observe(Event{0u, wrong_run.next_ordinal(), m::no_row, Step::terminal, Gate{15u, true}}));
    ++totals.refusals;
}
}  // namespace

int main() {
    Totals t{};
    positives(t);
    refusals(t);
    drains(t);
    require(t.positive == 3u && t.events == 720u && t.refs == 240u && t.refusals == 78u && t.known_drains == 1u &&
            t.unknown_drains == 4u && t.late == 80u);
    std::printf("FLITZ_TILE_NATIVE_AUTHORITY_MODEL PASS positive=%zu events=%zu own_refs=%zu "
                "refusals=%zu known_drains=%zu unknown_drains=%zu late=%zu historical_rows=8 "
                "receipt_bytes=273543 resources=66 borrowed_pairs=64 max_live_refs=9 "
                "provider=NO native_authority=NO device=NO\n",
                t.positive, t.events, t.refs, t.refusals, t.known_drains, t.unknown_drains, t.late);
}
