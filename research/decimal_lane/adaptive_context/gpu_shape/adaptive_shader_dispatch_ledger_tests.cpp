// Original synthetic host ledger controls. No device/compiler call by the
// fixture; a provider would need its own exact native lifecycle receipt.
#include "adaptive_shader_dispatch_ledger.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <initializer_list>
#include <limits>
#include <stdexcept>
#include <utility>

namespace {
namespace l = flitz::research::adaptive_shader_ledger;
using l::Access;
using l::Allocation;
using l::Allocations;
using l::Constants;
using l::Fault;
using l::Geometry;
using l::Identity;
using l::Ledger;
using l::Plan;
using l::Preflight;
using l::Recorded;
using l::Retired;
using l::Role;
using l::Stage;
using l::State;
using l::Ticket;
using l::View;
using l::Word;
using l::Words;
constexpr Identity attempt = 77U;
void check(bool good) {
    if (!good)
        throw std::runtime_error("adaptive shader synthetic control");
}
template <class F> void fault(Fault why, F&& f) {
    bool rejected = false;
    try {
        std::forward<F>(f)();
    } catch (const l::Hold& e) {
        check(e.why() == why);
        rejected = true;
    }
    check(rejected);
}
[[nodiscard]] Allocations make_alloc(const Geometry& g) {
    Allocations a{};
    if (g.logical == 0U)
        return a;
    for (std::size_t i = 0U; i < a.size(); ++i)
        a[i] = {static_cast<Role>(i), static_cast<Identity>(1000U + i), g.capacity[i], 4U, 0U};
    return a;
}
[[nodiscard]] Ticket ticket_for(const Plan& p) {
    return {attempt, 100000U + p.sequence, 200000U + p.sequence, p.sequence, p.generation};
}
[[nodiscard]] Preflight preflight(const Plan& p) {
    Preflight b{};
    b.attempt = attempt;
    b.input_immutable = b.allocation_identity = b.exact_views = b.transition_plan_exact = b.queue_idle = true;
    b.poison_role = p.status;
    b.poison_count = p.status_count;
    b.poison_value = l::poison;
    return b;
}
[[nodiscard]] Recorded recorded(const Plan& p, Ticket t) {
    Recorded out{};
    out.ticket = t;
    out.poison_submitted = out.barriers_known = out.launch_known = out.exact_dispatch = true;
    out.copy_submitted = out.ordered_effects = out.event_recorded = true;
    out.poisoned_role = p.status;
    out.poisoned_count = p.status_count;
    out.poisoned_value = l::poison;
    return out;
}
[[nodiscard]] Retired retired(const Plan& p, Ticket t) {
    Retired out{};
    out.ticket = t;
    out.fence_known = out.device_healthy = out.copy_complete = out.status_read_known = true;
    out.identity_repeat = out.input_repeat = out.event_close_known = true;
    out.completed_value = t.fence;
    out.status_count = out.zero_status = p.status_count;
    if (p.stage == Stage::init) {
        constexpr std::array<Word, 3U> counts{255U, 65535U, 65536U};
        check(p.order < counts.size());
        out.initialized_cells = counts[p.order];
        out.initial_exact = true;
    } else if (p.stage == Stage::join) {
        out.qword_cells = 3U * p.sites;
        out.frequency_cells = p.sites;
        out.model_cells = 131326U;
        out.scalar_exact = true;
    }
    return out;
}
void step(Ledger& ledger) {
    const Plan p = ledger.expected();
    const Ticket t = ticket_for(p);
    ledger.propose(p, preflight(p), t);
    check(ledger.state() == State::submitted && ledger.pending() == t && !ledger.may_release());
    ledger.record(recorded(p, t));
    check(ledger.state() == State::recorded && ledger.pending() == t && !ledger.may_release());
    ledger.retire(retired(p, t));
    check(ledger.state() == State::ready && ledger.pending() == Ticket{} && !ledger.may_release());
}
void to_stage(Ledger& ledger, Stage stage) {
    while (ledger.expected().stage != stage)
        step(ledger);
}

template <std::size_t N> [[nodiscard]] std::array<Role, N> roles(std::initializer_list<Role> values) {
    check(values.size() <= N);
    std::array<Role, N> out{};
    out.fill(Role::none);
    std::copy(values.begin(), values.end(), out.begin());
    return out;
}
using Srv = std::array<Role, 11U>;
using Uav = std::array<Role, 5U>;
struct Slots {
    Srv srv;
    Uav uav;
    Role status;
};
[[nodiscard]] Slots expected_slots(const Plan& p) {
    constexpr std::array<Role, 3U> model{Role::model0, Role::model1, Role::model2};
    constexpr std::array<Role, 3U> init{Role::init0, Role::init1, Role::init2};
    constexpr std::array<Role, 3U> q{Role::q0, Role::q1, Role::q2};
    constexpr std::array<Role, 3U> owner{Role::owner0, Role::owner1, Role::owner2};
    if (p.stage == Stage::join)
        return {roles<11U>({Role::q0, Role::q1, Role::q2, Role::owner0, Role::owner1, Role::owner2}),
                roles<5U>({Role::frequency, Role::join_status}), Role::join_status};
    check(p.order < 3U);
    const auto in = (p.pass % 2U) == 0U ? Role::order_a : Role::order_b;
    const auto out = in == Role::order_a ? Role::order_b : Role::order_a;
    switch (p.stage) {
    case Stage::init:
        return {roles<11U>({}), roles<5U>({model[p.order], init[p.order]}), init[p.order]};
    case Stage::key:
        return {roles<11U>({Role::input}),
                roles<5U>({Role::key, Role::order_a, Role::owners, q[p.order], Role::key_status}), Role::key_status};
    case Stage::tile_digit:
        return {roles<11U>({in, Role::key}),
                roles<5U>({Role::lane_digit, Role::lane_before, Role::tile_histogram, Role::tile_status}),
                Role::tile_status};
    case Stage::bin_scan:
        return {roles<11U>({Role::tile_histogram, Role::tile_status}),
                roles<5U>({Role::tile_before, Role::bin_total, Role::bin_status}), Role::bin_status};
    case Stage::bin_base:
        return {roles<11U>({Role::bin_total, Role::bin_status}), roles<5U>({Role::bin_base, Role::base_status}),
                Role::base_status};
    case Stage::scatter:
        return {roles<11U>({in, Role::key, Role::lane_digit, Role::lane_before, Role::tile_histogram, Role::tile_before,
                            Role::bin_total, Role::bin_base, Role::tile_status, Role::bin_status, Role::base_status}),
                roles<5U>({out, Role::destination, Role::scatter_status}), Role::scatter_status};
    case Stage::validate:
        return {
            roles<11U>({Role::input, Role::key, Role::order_b, model[p.order], Role::key_status, Role::scatter_status}),
            roles<5U>({Role::owners, Role::validate_status}), Role::validate_status};
    case Stage::owner:
        return {roles<11U>({Role::input, Role::key, Role::order_b, Role::owners, Role::validate_status}),
                roles<5U>({model[p.order], q[p.order], owner[p.order]}), owner[p.order]};
    case Stage::join:
        break;
    }
    throw std::runtime_error("unreachable synthetic stage");
}
[[nodiscard]] Word independent_extent(const Geometry& g, Role role, Word n, Word tiles) {
    switch (role) {
    case Role::input:
        return g.logical;
    case Role::model0:
        return 255U;
    case Role::model1:
        return 65535U;
    case Role::model2:
        return 65536U;
    case Role::init0:
        return (255U + g.width - 1U) / g.width;
    case Role::init1:
        return (65535U + g.width - 1U) / g.width;
    case Role::init2:
        return (65536U + g.width - 1U) / g.width;
    case Role::q0:
    case Role::q1:
    case Role::q2:
    case Role::frequency:
    case Role::owners:
    case Role::key:
    case Role::order_a:
    case Role::order_b:
    case Role::destination:
    case Role::lane_digit:
    case Role::lane_before:
        return n;
    case Role::tile_histogram:
    case Role::tile_before:
        return 16U * tiles;
    case Role::bin_total:
    case Role::bin_base:
    case Role::bin_status:
        return 16U;
    case Role::key_status:
    case Role::tile_status:
    case Role::scatter_status:
    case Role::owner0:
    case Role::owner1:
    case Role::owner2:
    case Role::join_status:
        return tiles;
    case Role::base_status:
    case Role::validate_status:
        return 1U;
    default:
        throw std::runtime_error("bad independent extent");
    }
}

struct Row {
    Word width, logical, named, dispatches, groups;
};
constexpr std::array<Row, 8U> geometry_rows{{{128U, 1U, 530120U, 73U, 1321U},
                                             {128U, 1024U, 904136U, 73U, 3652U},
                                             {128U, 1025U, 904140U, 143U, 3947U},
                                             {128U, 65536U, 1162184U, 4483U, 169090U},
                                             {256U, 1U, 528068U, 73U, 808U},
                                             {256U, 1024U, 897092U, 73U, 1955U},
                                             {256U, 1025U, 897096U, 143U, 2250U},
                                             {256U, 65536U, 1155140U, 4483U, 92801U}}};
struct Census {
    Word dispatches{}, groups{}, empty{}, geometry{}, allocation{}, proposal{}, known_pre{}, unknown_pre{}, record{},
        retirement{}, semantic{}, ordering{};
};
void timeline(const Row& row, Census& count) {
    const auto g = l::geometry(row.logical, row.width);
    check(g.named == row.named && g.dispatches == row.dispatches && g.groups == row.groups);
    check(l::geometry(row.logical, row.width, row.named) == g);
    fault(Fault::geometry, [&] { (void)l::geometry(row.logical, row.width, row.named - 1U); });
    ++count.geometry;
    const auto a = make_alloc(g);
    l::validate_allocations(g, a);
    std::uint64_t named = 0U;
    for (std::size_t i = 0U; i < a.size(); ++i) {
        const auto r = static_cast<Role>(i);
        check(a[i].count == independent_extent(g, r, g.maximum_slab, g.maximum_tiles));
        named += 4ULL * a[i].count;
    }
    check(named == row.named);
    Ledger ledger(g, a, attempt);
    Words versions{};
    versions[static_cast<std::size_t>(Role::input)] = 1U;
    std::array<Word, 9U> stages{};
    Word group_sum = 0U;
    for (Word sequence = 1U; sequence <= row.dispatches; ++sequence) {
        const auto p = ledger.expected();
        check(p.sequence == sequence && p.groups_y == 1U && p.groups_z == 1U && p.status_poison == 0xffffffffU);
        const auto s = expected_slots(p);
        check(p.status == s.status && p.status_count == p.groups_x);
        Word expected_groups = 0U;
        std::array<Word, 12U> cb{};
        Word n = 0U;
        Word tiles = 0U;
        if (sequence <= 3U) {
            constexpr std::array<Word, 3U> cells{255U, 65535U, 65536U};
            const auto order = sequence - 1U;
            check(p.stage == Stage::init && p.generation == 0U && p.order == order && p.pass == 0U && p.begin == 0U &&
                  p.sites == 0U && p.constants == Constants::adaptive && p.cb_bytes == 48U);
            expected_groups = (cells[order] + g.width - 1U) / g.width;
            cb = {g.logical, 0U, 0U, 0U, g.width, order, cells[order], 0U, 0U, 0U, 0U, 0U};
        } else {
            constexpr std::array<Stage, 4U> radix{Stage::tile_digit, Stage::bin_scan, Stage::bin_base, Stage::scatter};
            constexpr std::array<Word, 3U> cells{255U, 65535U, 65536U};
            const auto slab = (sequence - 4U) / 70U;
            const auto phase = (sequence - 4U) % 70U;
            const auto begin = 8192U * slab;
            n = (std::min)(8192U, g.sites - begin);
            tiles = (n + g.width - 1U) / g.width;
            check(p.generation == slab + 1U && p.begin == begin && p.sites == n);
            expected_groups = tiles;
            if (phase == 69U) {
                check(p.stage == Stage::join && p.order == 3U && p.pass == 0U && p.constants == Constants::adaptive &&
                      p.cb_bytes == 48U);
                cb = {g.logical, begin, n, slab + 1U, g.width, 3U, 0U, tiles, 16U * tiles, 0U, 0U, 0U};
            } else {
                const auto order = phase / 23U;
                const auto slot = phase % 23U;
                check(p.order == order);
                if (slot >= 1U && slot <= 20U) {
                    const auto pass = (slot - 1U) / 4U;
                    const auto stage = (slot - 1U) % 4U;
                    check(p.stage == radix[stage] && p.pass == pass && p.constants == Constants::tile &&
                          p.cb_bytes == 32U);
                    if (stage == 1U)
                        expected_groups = 16U;
                    if (stage == 2U)
                        expected_groups = 1U;
                    cb = {n, tiles, 0U, pass * 4U, 16U * tiles, g.width, 0U, 0U, 0U, 0U, 0U, 0U};
                } else {
                    check(p.stage == (slot == 0U ? Stage::key : (slot == 21U ? Stage::validate : Stage::owner)) &&
                          p.pass == 0U && p.constants == Constants::adaptive && p.cb_bytes == 48U);
                    if (slot == 21U)
                        expected_groups = 1U;
                    cb = {g.logical, begin, n, slab + 1U, g.width, order, cells[order], tiles, 16U * tiles, 0U, 0U, 0U};
                }
            }
        }
        check(p.groups_x == expected_groups && p.cb == cb);
        std::array<bool, l::role_count> used{};
        auto inspect = [&](const View& v, Role r, bool write) {
            if (r == Role::none) {
                check(v == View{});
                return;
            }
            const auto i = static_cast<std::size_t>(r);
            check(i < used.size() && !used[i]);
            used[i] = true;
            const bool read_write =
                write && ((p.stage == Stage::validate && r == Role::owners) ||
                          (p.stage == Stage::owner && (r == Role::model0 || r == Role::model1 || r == Role::model2 ||
                                                       r == Role::q0 || r == Role::q1 || r == Role::q2)));
            const auto access = write ? (read_write ? Access::read_write : Access::write) : Access::read;
            check(v.role == r && v.access == access && v.identity == a[i].identity && v.base == 0U &&
                  v.count == independent_extent(g, r, n, tiles) && v.count <= a[i].count && v.stride == 4U &&
                  v.before == versions[i] && v.after == (write ? sequence + 1U : versions[i]));
            if (access != Access::write)
                check(v.before != 0U);
        };
        for (std::size_t i = 0U; i < p.srv.size(); ++i)
            inspect(p.srv[i], s.srv[i], false);
        for (std::size_t i = 0U; i < p.uav.size(); ++i)
            inspect(p.uav[i], s.uav[i], true);
        for (const auto& v : p.uav)
            if (v.role != Role::none)
                versions[static_cast<std::size_t>(v.role)] = sequence + 1U;
        check(ledger.accepted() == sequence - 1U);
        step(ledger);
        check(ledger.versions() == versions && ledger.accepted() == sequence);
        ++stages[static_cast<std::size_t>(p.stage)];
        group_sum += p.groups_x;
    }
    check(stages == (std::array<Word, 9U>{3U, 3U * g.slabs, 15U * g.slabs, 15U * g.slabs, 15U * g.slabs, 15U * g.slabs,
                                          3U * g.slabs, 3U * g.slabs, g.slabs}));
    check(group_sum == row.groups && ledger.groups() == row.groups && ledger.slabs() == g.slabs);
    ledger.finish(true, true, true);
    check(ledger.state() == State::complete && ledger.may_release());
    fault(Fault::terminal, [&] { (void)ledger.expected(); });
    count.dispatches += row.dispatches;
    count.groups += row.groups;
}

void stable_terminal(Ledger& ledger, State state, Word accepted, const Words& before) {
    check(ledger.state() == state && ledger.accepted() == accepted && ledger.versions() == before &&
          ledger.may_release() == (state == State::refused_known));
    fault(Fault::terminal, [&] { (void)ledger.expected(); });
    fault(Fault::terminal, [&] { ledger.finish(true, true, true); });
    check(ledger.state() == state && ledger.versions() == before);
}
void geometry_controls(Census& c) {
    for (const auto width : {128U, 256U}) {
        const auto g = l::geometry(0U, width, 0U);
        check(g.dispatches == 0U && g.groups == 0U && g.named == 0U);
        Ledger empty(g, Allocations{}, attempt);
        fault(Fault::terminal, [&] { (void)empty.expected(); });
        empty.finish(true, true, true);
        check(empty.state() == State::complete && empty.may_release());
        ++c.empty;
    }
    for (const auto bad : {0U, 64U, 129U, 512U}) {
        fault(Fault::geometry, [&] { (void)l::geometry(1U, bad); });
        ++c.geometry;
    }
    fault(Fault::geometry, [] { (void)l::geometry(65537U, 128U); });
    ++c.geometry;
    auto g = l::geometry(1U, 128U);
    auto a = make_alloc(g);
    ++g.named;
    fault(Fault::geometry, [&] { l::validate_allocations(g, a); });
    ++c.geometry;
    g = l::geometry(1U, 128U);
    for (unsigned kind = 0U; kind < 8U; ++kind) {
        auto bad = a;
        switch (kind) {
        case 0U:
            bad[1].identity = bad[0].identity;
            break;
        case 1U:
            bad[1].role = Role::input;
            break;
        case 2U:
            bad[1].role = Role::none;
            break;
        case 3U:
            --bad[1].count;
            break;
        case 4U:
            bad[1].stride = 8U;
            break;
        case 5U:
            bad[1].base = 1U;
            break;
        case 6U:
            bad[1].identity = 0U;
            break;
        default:
            bad[1] = Allocation{};
            break;
        }
        fault(Fault::allocation, [&] { l::validate_allocations(g, bad); });
        ++c.allocation;
    }
    fault(Fault::allocation, [&] { l::validate_allocations(l::geometry(0U, 128U), a); });
    fault(Fault::allocation, [&] {
        Ledger bad(g, a, 0U);
        (void)bad;
    });
    c.allocation += 2U;
}

void proposal_controls(Census& c) {
    const auto g = l::geometry(1U, 128U);
    const auto a = make_alloc(g);
    // Fixed initial dispatch, independently mutate one proposal component at a
    // time. Every invalid proposal is refused before a synthetic effect.
    for (unsigned kind = 0U; kind < 23U; ++kind) {
        Ledger lgr(g, a, attempt);
        auto p = lgr.expected();
        const auto before = lgr.versions();
        const auto b = preflight(p);
        const auto t = ticket_for(p);
        switch (kind) {
        case 0U:
            ++p.sequence;
            break;
        case 1U:
            ++p.generation;
            break;
        case 2U:
            ++p.order;
            break;
        case 3U:
            ++p.begin;
            break;
        case 4U:
            ++p.sites;
            break;
        case 5U:
            ++p.pass;
            break;
        case 6U:
            ++p.groups_x;
            break;
        case 7U:
            p.groups_y = 0U;
            break;
        case 8U:
            p.groups_z = 2U;
            break;
        case 9U:
            p.stage = Stage::key;
            break;
        case 10U:
            p.constants = Constants::tile;
            break;
        case 11U:
            p.cb_bytes = 32U;
            break;
        case 12U:
            p.cb[11] = 1U;
            break;
        case 13U:
            p.uav[0].role = Role::model1;
            break;
        case 14U:
            p.uav[0].identity = a[0].identity;
            break;
        case 15U:
            p.uav[0].base = 1U;
            break;
        case 16U:
            --p.uav[0].count;
            break;
        case 17U:
            p.uav[0].stride = 8U;
            break;
        case 18U:
            p.uav[0].access = Access::read_write;
            break;
        case 19U:
            ++p.uav[0].before;
            break;
        case 20U:
            ++p.uav[0].after;
            break;
        case 21U:
            p.srv[10].identity = 1U;
            break;
        default:
            p.status_poison = 0U;
            break;
        }
        fault(Fault::proposal, [&] { lgr.propose(p, b, t); });
        stable_terminal(lgr, State::refused_known, 0U, before);
        ++c.proposal;
    }
    for (unsigned k = 0U; k < 10U; ++k) {
        Ledger lgr(g, a, attempt);
        auto p = lgr.expected();
        auto t = ticket_for(p);
        auto b = preflight(p);
        const auto before = lgr.versions();
        switch (k) {
        case 0U:
            ++t.attempt;
            break;
        case 1U:
            ++t.sequence;
            break;
        case 2U:
            ++t.generation;
            break;
        case 3U:
            t.event = 0U;
            break;
        case 4U:
            t.event = std::numeric_limits<Identity>::max();
            break;
        case 5U:
            t.fence = 0U;
            break;
        case 6U:
            t.fence = std::numeric_limits<Identity>::max();
            break;
        case 7U:
            p.uav[4].role = Role::input;
            break;
        case 8U:
            p.status = Role::init1;
            break;
        default:
            ++p.status_count;
            break;
        }
        fault(Fault::proposal, [&] { lgr.propose(p, b, t); });
        stable_terminal(lgr, State::refused_known, 0U, before);
        ++c.proposal;
    }
    for (unsigned k = 0U; k < 9U; ++k) {
        Ledger lgr(g, a, attempt);
        const auto p = lgr.expected();
        auto b = preflight(p);
        const auto before = lgr.versions();
        switch (k) {
        case 0U:
            b.input_immutable = false;
            break;
        case 1U:
            b.exact_views = false;
            break;
        case 2U:
            b.transition_plan_exact = false;
            break;
        case 3U:
            b.poison_role = Role::init1;
            break;
        case 4U:
            ++b.poison_count;
            break;
        case 5U:
            b.poison_value = 0U;
            break;
        case 6U:
            b.allocation_identity = false;
            break;
        case 7U:
            b.queue_idle = false;
            break;
        default:
            ++b.attempt;
            break;
        }
        fault(Fault::precondition, [&] { lgr.propose(p, b, ticket_for(p)); });
        const auto state = k < 6U ? State::refused_known : State::unknown;
        stable_terminal(lgr, state, 0U, before);
        if (k < 6U)
            ++c.known_pre;
        else
            ++c.unknown_pre;
    }
    // An unknown physical lifetime dominates even a malformed proposal/ticket.
    for (unsigned k = 0U; k < 2U; ++k) {
        Ledger lgr(g, a, attempt);
        auto p = lgr.expected();
        auto b = preflight(p);
        auto ticket = ticket_for(p);
        const auto before = lgr.versions();
        if (k == 0U) {
            ++p.groups_x;
            b.queue_idle = false;
        } else {
            ticket.fence = 0U;
            b.allocation_identity = false;
        }
        fault(Fault::precondition, [&] { lgr.propose(p, b, ticket); });
        stable_terminal(lgr, State::unknown, 0U, before);
        ++c.unknown_pre;
    }
}

void lifetime_controls(Census& c) {
    const auto g = l::geometry(1U, 128U);
    const auto a = make_alloc(g);
    for (unsigned k = 0U; k < 11U; ++k) {
        Ledger lgr(g, a, attempt);
        const auto p = lgr.expected();
        const auto t = ticket_for(p);
        const auto before = lgr.versions();
        lgr.propose(p, preflight(p), t);
        auto r = recorded(p, t);
        switch (k) {
        case 0U:
            ++r.ticket.sequence;
            break;
        case 1U:
            r.poison_submitted = false;
            break;
        case 2U:
            r.barriers_known = false;
            break;
        case 3U:
            r.launch_known = false;
            break;
        case 4U:
            r.exact_dispatch = false;
            break;
        case 5U:
            r.copy_submitted = false;
            break;
        case 6U:
            r.ordered_effects = false;
            break;
        case 7U:
            r.event_recorded = false;
            break;
        case 8U:
            r.poisoned_role = Role::init2;
            break;
        case 9U:
            ++r.poisoned_count;
            break;
        default:
            r.poisoned_value = 0U;
            break;
        }
        fault(Fault::record, [&] { lgr.record(r); });
        check(lgr.pending() == t);
        stable_terminal(lgr, State::unknown, 0U, before);
        ++c.record;
    }
    for (unsigned k = 0U; k < 10U; ++k) {
        Ledger lgr(g, a, attempt);
        const auto p = lgr.expected();
        const auto t = ticket_for(p);
        const auto before = lgr.versions();
        lgr.propose(p, preflight(p), t);
        lgr.record(recorded(p, t));
        auto r = retired(p, t);
        switch (k) {
        case 0U:
            ++r.ticket.event;
            break;
        case 1U:
            r.fence_known = false;
            break;
        case 2U:
            r.device_healthy = false;
            break;
        case 3U:
            r.copy_complete = false;
            break;
        case 4U:
            r.status_read_known = false;
            break;
        case 5U:
            r.identity_repeat = false;
            break;
        case 6U:
            r.input_repeat = false;
            break;
        case 7U:
            r.event_close_known = false;
            break;
        case 8U:
            ++r.completed_value;
            break;
        default:
            r.completed_value = std::numeric_limits<Identity>::max();
            break;
        }
        fault(Fault::retirement, [&] { lgr.retire(r); });
        check(lgr.pending() == t);
        stable_terminal(lgr, State::unknown, 0U, before);
        ++c.retirement;
    }
    // Known lifetime, but a status or full typed readback mismatch cannot
    // publish even one version. Both init and join extra receipt shapes closed.
    for (unsigned k = 0U; k < 12U; ++k) {
        Ledger lgr(g, a, attempt);
        if (k >= 7U)
            to_stage(lgr, Stage::join);
        const auto p = lgr.expected();
        const auto t = ticket_for(p);
        const auto before = lgr.versions();
        const auto accepted = lgr.accepted();
        lgr.propose(p, preflight(p), t);
        lgr.record(recorded(p, t));
        auto r = retired(p, t);
        switch (k) {
        case 0U:
            ++r.status_count;
            break;
        case 1U:
            --r.zero_status;
            break;
        case 2U:
            r.finite_refused = 1U;
            break;
        case 3U:
            r.poison_status = 1U;
            break;
        case 4U:
            --r.initialized_cells;
            break;
        case 5U:
            r.initial_exact = false;
            break;
        case 6U:
            r.qword_cells = 1U;
            break;
        case 7U:
            --r.qword_cells;
            break;
        case 8U:
            --r.frequency_cells;
            break;
        case 9U:
            --r.model_cells;
            break;
        case 10U:
            r.scalar_exact = false;
            break;
        default:
            r.initial_exact = true;
            break;
        }
        fault(Fault::semantic, [&] { lgr.retire(r); });
        check(lgr.pending() == Ticket{});
        stable_terminal(lgr, State::refused_known, accepted, before);
        ++c.semantic;
    }
}

void ordering_controls(Census& c) {
    const auto g = l::geometry(1U, 128U);
    const auto a = make_alloc(g);
    for (unsigned k = 0U; k < 9U; ++k) {
        Ledger lgr(g, a, attempt);
        const auto initial = lgr.expected();
        const auto old_ticket = ticket_for(initial);
        if (k == 0U || k == 1U || k == 2U) {
            lgr.propose(initial, preflight(initial), old_ticket);
            if (k == 2U)
                lgr.record(recorded(initial, old_ticket));
            const auto before = lgr.versions();
            if (k == 0U)
                fault(Fault::terminal, [&] { lgr.propose(initial, preflight(initial), old_ticket); });
            else if (k == 1U)
                fault(Fault::retirement, [&] { lgr.retire(retired(initial, old_ticket)); });
            else
                fault(Fault::record, [&] { lgr.record(recorded(initial, old_ticket)); });
            check(lgr.pending() == old_ticket);
            stable_terminal(lgr, State::unknown, 0U, before);
        } else if (k == 3U || k == 4U || k == 5U) {
            step(lgr);
            const auto before = lgr.versions();
            const auto now = lgr.expected();
            auto t = ticket_for(now);
            if (k == 3U)
                t.event = old_ticket.event;
            if (k == 4U)
                t.fence = old_ticket.fence;
            const auto p = k == 5U ? initial : now;
            fault(Fault::proposal, [&] { lgr.propose(p, preflight(now), t); });
            stable_terminal(lgr, State::refused_known, 1U, before);
        } else {
            if (k != 6U) {
                while (lgr.accepted() < g.dispatches)
                    step(lgr);
            }
            const auto before = lgr.versions();
            const auto accepted = lgr.accepted();
            if (k == 6U)
                fault(Fault::semantic, [&] { lgr.finish(true, true, true); });
            else if (k == 7U)
                fault(Fault::semantic, [&] { lgr.finish(true, false, true); });
            else
                fault(Fault::retirement, [&] { lgr.finish(true, true, false); });
            stable_terminal(lgr, k == 8U ? State::unknown : State::refused_known, accepted, before);
        }
        ++c.ordering;
    }
    // Synthetic calls without an accepted ticket never invent a retirement.
    {
        Ledger lgr(g, a, attempt);
        const auto p = lgr.expected();
        const auto t = ticket_for(p);
        const auto before = lgr.versions();
        fault(Fault::record, [&] { lgr.record(recorded(p, t)); });
        stable_terminal(lgr, State::unknown, 0U, before);
        ++c.ordering;
    }
    {
        Ledger lgr(g, a, attempt);
        const auto p = lgr.expected();
        const auto t = ticket_for(p);
        const auto before = lgr.versions();
        fault(Fault::retirement, [&] { lgr.retire(retired(p, t)); });
        stable_terminal(lgr, State::unknown, 0U, before);
        ++c.ordering;
    }
    // Even a previously known terminal cannot turn a later unsolicited native
    // effect claim into release authority. It is now quarantined permanently.
    {
        Ledger empty(l::geometry(0U, 128U), Allocations{}, attempt);
        const auto before = empty.versions();
        empty.finish(true, true, true);
        check(empty.may_release());
        fault(Fault::record, [&] { empty.record(Recorded{}); });
        stable_terminal(empty, State::unknown, 0U, before);
        ++c.ordering;
    }
    {
        Ledger lgr(g, a, attempt);
        auto p = lgr.expected();
        const auto b = preflight(p);
        const auto t = ticket_for(p);
        const auto before = lgr.versions();
        ++p.groups_x;
        fault(Fault::proposal, [&] { lgr.propose(p, b, t); });
        check(lgr.may_release());
        fault(Fault::retirement, [&] { lgr.retire(Retired{}); });
        stable_terminal(lgr, State::unknown, 0U, before);
        ++c.ordering;
    }
}
}  // namespace

int main() {
    try {
        Census c{};
        for (const auto& row : geometry_rows)
            timeline(row, c);
        geometry_controls(c);
        proposal_controls(c);
        lifetime_controls(c);
        ordering_controls(c);
        check(c.dispatches == 9544U && c.groups == 275824U && c.empty == 2U && c.geometry == 14U &&
              c.allocation == 10U && c.proposal == 33U && c.known_pre == 6U && c.unknown_pre == 5U && c.record == 11U &&
              c.retirement == 10U && c.semantic == 12U && c.ordering == 13U);
        std::cout << "FLITZ_ADAPTIVE_SHADER_LEDGER_R1 geometry=8 empty=2 dispatches=9544 groups=275824"
                     " roles=32 geometry_refused=14 allocation_refused=10 proposal_refused=33"
                     " known_pre=6 unknown_pre=5 record_unknown=11 retirement_unknown=10"
                     " semantic_refused=12 ordering=13 provider=NO device=NO\n";
        return 0;
    } catch (const std::exception&) {
        return 1;
    }
}
