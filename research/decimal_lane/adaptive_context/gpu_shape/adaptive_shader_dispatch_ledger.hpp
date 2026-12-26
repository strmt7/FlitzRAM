#pragma once

// Original provider-free host dispatch ledger for the separate adaptive
// probability shader reference. All event/identity/copy/transition facts
// are synthetic caller evidence here; no API, native allocation or device
// action is performed. A terminal unknown never admits a successor.
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <initializer_list>
#include <stdexcept>
#include <utility>

namespace flitz::research::adaptive_shader_ledger {
using Word = std::uint32_t;
using Identity = std::uint64_t;
inline constexpr Word max_bytes = 65536U;
inline constexpr Word slab_sites = 8192U;
inline constexpr Word max_slabs = 64U;
inline constexpr Word max_dispatches = 3U + 70U * max_slabs;
inline constexpr Word poison = 0xffffffffU;
inline constexpr Word model_words = 131326U;
inline constexpr Word named128 = 1162184U;
inline constexpr Word named256 = 1155140U;

enum class Fault : std::uint8_t {
    geometry,
    allocation,
    proposal,
    precondition,
    record,
    retirement,
    semantic,
    terminal
};
class Hold final : public std::runtime_error {
  public:
    explicit Hold(Fault why) : std::runtime_error("private adaptive shader ledger refusal"), why_(why) {}
    [[nodiscard]] Fault why() const noexcept {
        return why_;
    }

  private:
    Fault why_;
};
inline void need(bool good, Fault why) {
    if (!good)
        throw Hold(why);
}

enum class Role : std::uint8_t {
    input,
    model0,
    model1,
    model2,
    init0,
    init1,
    init2,
    q0,
    q1,
    q2,
    frequency,
    owners,
    key,
    order_a,
    order_b,
    destination,
    lane_digit,
    lane_before,
    tile_histogram,
    tile_before,
    bin_total,
    bin_base,
    key_status,
    tile_status,
    bin_status,
    base_status,
    scatter_status,
    validate_status,
    owner0,
    owner1,
    owner2,
    join_status,
    count,
    none = 255U
};
inline constexpr std::size_t role_count = static_cast<std::size_t>(Role::count);
static_assert(role_count == 32U);
using Words = std::array<Word, role_count>;
constexpr std::array<Role, 3U> models{Role::model0, Role::model1, Role::model2};
constexpr std::array<Role, 3U> initial_status{Role::init0, Role::init1, Role::init2};
constexpr std::array<Role, 3U> qwords{Role::q0, Role::q1, Role::q2};
constexpr std::array<Role, 3U> owner_status{Role::owner0, Role::owner1, Role::owner2};
constexpr std::array<Word, 3U> cells{255U, 65535U, 65536U};
static_assert(cells[0] + cells[1] + cells[2] == model_words);

[[nodiscard]] inline std::size_t index(Role role) {
    const auto i = static_cast<std::size_t>(role);
    need(i < role_count, Fault::geometry);
    return i;
}
[[nodiscard]] inline Word ceil_words(Word n, Word d) {
    need(d != 0U, Fault::geometry);
    return n / d + static_cast<Word>(n % d != 0U);
}

struct Geometry {
    Word logical{}, width{}, sites{}, slabs{}, maximum_slab{}, maximum_tiles{}, maximum_table{};
    Word dispatches{}, groups{}, named{};
    Words capacity{};
    bool operator==(const Geometry&) const = default;
};
[[nodiscard]] inline Geometry geometry(Word logical, Word width, Word budget = named128) {
    need(logical <= max_bytes && (width == 128U || width == 256U), Fault::geometry);
    Geometry g{};
    g.logical = logical;
    g.width = width;
    if (logical == 0U)
        return g;  // Empty lane has no device allocation or dispatch.
    g.sites = logical * 8U;
    g.slabs = ceil_words(g.sites, slab_sites);
    g.maximum_slab = (std::min)(slab_sites, g.sites);
    g.maximum_tiles = ceil_words(g.maximum_slab, width);
    g.maximum_table = 16U * g.maximum_tiles;
    need(g.slabs <= max_slabs && g.maximum_tiles <= 64U && g.maximum_table <= 1024U, Fault::geometry);
    auto put = [&](Role r, Word extent) { g.capacity[index(r)] = extent; };
    put(Role::input, logical);
    Word init_groups = 0U;
    for (std::size_t j = 0U; j < models.size(); ++j) {
        put(models[j], cells[j]);
        const auto count = ceil_words(cells[j], width);
        put(initial_status[j], count);
        init_groups += count;
        put(qwords[j], g.maximum_slab);
        put(owner_status[j], g.maximum_tiles);
    }
    for (Role r : {Role::frequency, Role::owners, Role::key, Role::order_a, Role::order_b, Role::destination,
                   Role::lane_digit, Role::lane_before})
        put(r, g.maximum_slab);
    for (Role r : {Role::tile_histogram, Role::tile_before})
        put(r, g.maximum_table);
    for (Role r : {Role::bin_total, Role::bin_base, Role::bin_status})
        put(r, 16U);
    for (Role r : {Role::key_status, Role::tile_status, Role::scatter_status, Role::join_status})
        put(r, g.maximum_tiles);
    for (Role r : {Role::base_status, Role::validate_status})
        put(r, 1U);

    std::uint64_t measured = 0U;
    for (Word n : g.capacity) {
        need(n != 0U, Fault::geometry);
        measured += 4ULL * n;
    }
    const auto named = 4ULL * logical + 525304ULL + 44ULL * g.maximum_slab + 8ULL * g.maximum_table + 128ULL +
                       4ULL * (7U * g.maximum_tiles + 18U + init_groups);
    need(measured == named && named <= budget && named <= (width == 128U ? named128 : named256), Fault::geometry);
    g.named = static_cast<Word>(named);
    g.dispatches = 3U + 70U * g.slabs;
    g.groups = init_groups;
    for (Word begin = 0U; begin < g.sites;) {
        const auto n = (std::min)(slab_sites, g.sites - begin);
        const auto t = ceil_words(n, width);
        g.groups += 37U * t + 258U;
        begin += n;
    }
    need(g.dispatches <= max_dispatches && g.groups <= (width == 128U ? 169090U : 92801U), Fault::geometry);
    return g;
}

struct Allocation {
    Role role{Role::none};
    Identity identity{};
    Word count{}, stride{}, base{};
    bool operator==(const Allocation&) const = default;
};
using Allocations = std::array<Allocation, role_count>;
inline void validate_allocations(const Geometry& g, const Allocations& a) {
    need(g == geometry(g.logical, g.width), Fault::geometry);
    for (std::size_t i = 0U; i < a.size(); ++i) {
        const auto& row = a[i];
        if (g.logical == 0U) {
            need(row == Allocation{}, Fault::allocation);
            continue;
        }
        need(static_cast<std::size_t>(row.role) == i && row.identity != 0U && row.count == g.capacity[i] &&
                 row.stride == 4U && row.base == 0U,
             Fault::allocation);
        for (std::size_t j = 0U; j < i; ++j)
            need(a[j].identity != row.identity, Fault::allocation);
    }
}

// Versions mark only known accepted role state. The original immutable
// input is version 1; each accepted writing dispatch commits sequence+1.
// A physical allocation is never reused as another role.
enum class Access : std::uint8_t { none, read, write, read_write };
struct View {
    Role role{Role::none};
    Access access{Access::none};
    Identity identity{};
    Word base{}, count{}, stride{}, before{}, after{};
    bool operator==(const View&) const = default;
};
enum class Stage : std::uint8_t { init, key, tile_digit, bin_scan, bin_base, scatter, validate, owner, join };
enum class Constants : std::uint8_t { adaptive, tile };
struct Plan {
    Word sequence{}, generation{}, order{}, begin{}, sites{}, pass{}, groups_x{}, groups_y{}, groups_z{};
    Stage stage{Stage::init};
    Constants constants{Constants::adaptive};
    std::array<Word, 12U> cb{};
    Word cb_bytes{};
    std::array<View, 11U> srv{};
    std::array<View, 5U> uav{};
    Role status{Role::none};
    Word status_count{}, status_poison{};
    bool operator==(const Plan&) const = default;
};

namespace detail {
[[nodiscard]] inline Word actual_extent(const Geometry& g, Role role, Word s, Word t) {
    switch (role) {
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
        return s;
    case Role::tile_histogram:
    case Role::tile_before:
        return 16U * t;
    case Role::key_status:
    case Role::tile_status:
    case Role::scatter_status:
    case Role::owner0:
    case Role::owner1:
    case Role::owner2:
    case Role::join_status:
        return t;
    default:
        return g.capacity[index(role)];
    }
}
class Builder final {
  public:
    Builder(const Geometry& g, const Allocations& alloc, const Words& versions, Word sequence)
        : g_(g), alloc_(alloc), versions_(versions) {
        need(sequence != 0U && sequence <= g.dispatches && g.logical != 0U, Fault::geometry);
        p_.sequence = sequence;
        p_.groups_y = p_.groups_z = 1U;
        p_.status_poison = poison;
        p_.cb_bytes = 48U;
        if (sequence <= 3U) {
            order_ = static_cast<std::size_t>(sequence - 1U);
            p_.order = sequence - 1U;
            p_.stage = Stage::init;
            p_.groups_x = g.capacity[index(initial_status[order_])];
            p_.cb = {g.logical, 0U, 0U, 0U, g.width, p_.order, cells[order_], 0U, 0U, 0U, 0U, 0U};
            write(models[order_]);
            status(initial_status[order_]);
            return;
        }
        const auto slab = (sequence - 4U) / 70U;
        const auto phase = (sequence - 4U) % 70U;
        p_.begin = slab * slab_sites;
        need(slab < g.slabs && p_.begin < g.sites, Fault::geometry);
        p_.generation = slab + 1U;
        p_.sites = (std::min)(slab_sites, g.sites - p_.begin);
        tiles_ = ceil_words(p_.sites, g.width);
        p_.groups_x = tiles_;
        if (phase == 69U) {
            p_.order = 3U;
            p_.stage = Stage::join;
            adaptive_cb(0U);
            for (Role r : qwords)
                read(r);
            for (Role r : owner_status)
                read(r);
            write(Role::frequency);
            status(Role::join_status);
            return;
        }
        p_.order = phase / 23U;
        order_ = static_cast<std::size_t>(p_.order);
        const auto step = phase % 23U;
        need(order_ < models.size(), Fault::geometry);
        adaptive_cb(cells[order_]);
        if (step == 0U) {
            p_.stage = Stage::key;
            read(Role::input);
            write(Role::key);
            write(Role::order_a);
            write(Role::owners);
            write(qwords[order_]);
            status(Role::key_status);
        } else if (step <= 20U) {
            radix(step - 1U);
        } else if (step == 21U) {
            p_.stage = Stage::validate;
            p_.groups_x = 1U;
            read(Role::input);
            read(Role::key);
            read(Role::order_b);
            read(models[order_]);
            read(Role::key_status);
            read(Role::scatter_status);
            write(Role::owners, Access::read_write);
            status(Role::validate_status);
        } else {
            p_.stage = Stage::owner;
            read(Role::input);
            read(Role::key);
            read(Role::order_b);
            read(Role::owners);
            read(Role::validate_status);
            write(models[order_], Access::read_write);
            write(qwords[order_], Access::read_write);
            status(owner_status[order_]);
        }
    }

    [[nodiscard]] Plan finish() const {
        need(p_.groups_x != 0U && p_.status != Role::none && p_.status_count == p_.groups_x, Fault::geometry);
        return p_;
    }

  private:
    [[nodiscard]] View view(Role role, Access access) {
        const auto i = index(role);
        need(!bound_[i] && alloc_[i].role == role && alloc_[i].identity != 0U, Fault::allocation);
        bound_[i] = true;
        const auto n = actual_extent(g_, role, p_.sites, tiles_);
        need(n != 0U && n <= alloc_[i].count && alloc_[i].base == 0U && alloc_[i].stride == 4U, Fault::allocation);
        const auto before = versions_[i];
        need((access == Access::write || before != 0U) && before <= p_.sequence, Fault::proposal);
        return {
            role, access, alloc_[i].identity, 0U, n, 4U, before, access == Access::read ? before : p_.sequence + 1U};
    }
    void read(Role role) {
        need(srv_ < p_.srv.size(), Fault::geometry);
        p_.srv[srv_++] = view(role, Access::read);
    }
    void write(Role role, Access access = Access::write) {
        need(uav_ < p_.uav.size() && (access == Access::write || access == Access::read_write), Fault::geometry);
        p_.uav[uav_++] = view(role, access);
    }
    void status(Role role) {
        need(p_.status == Role::none, Fault::geometry);
        write(role);
        p_.status = role;
        p_.status_count = p_.uav[uav_ - 1U].count;
    }
    void adaptive_cb(Word count) {
        p_.cb = {g_.logical, p_.begin, p_.sites, p_.generation, g_.width, p_.order, count, tiles_, 16U * tiles_,
                 0U,         0U,       0U};
    }
    void radix(Word step) {
        p_.pass = step / 4U;
        const auto stage = step % 4U;
        need(p_.pass < 5U, Fault::geometry);
        const auto input = (p_.pass & 1U) == 0U ? Role::order_a : Role::order_b;
        const auto output = input == Role::order_a ? Role::order_b : Role::order_a;
        p_.constants = Constants::tile;
        p_.cb_bytes = 32U;
        p_.cb = {p_.sites, tiles_, 0U, 4U * p_.pass, 16U * tiles_, g_.width, 0U, 0U, 0U, 0U, 0U, 0U};
        if (stage == 0U) {
            p_.stage = Stage::tile_digit;
            read(input);
            read(Role::key);
            write(Role::lane_digit);
            write(Role::lane_before);
            write(Role::tile_histogram);
            status(Role::tile_status);
        } else if (stage == 1U) {
            p_.stage = Stage::bin_scan;
            p_.groups_x = 16U;
            read(Role::tile_histogram);
            read(Role::tile_status);
            write(Role::tile_before);
            write(Role::bin_total);
            status(Role::bin_status);
        } else if (stage == 2U) {
            p_.stage = Stage::bin_base;
            p_.groups_x = 1U;
            read(Role::bin_total);
            read(Role::bin_status);
            write(Role::bin_base);
            status(Role::base_status);
        } else {
            p_.stage = Stage::scatter;
            read(input);
            read(Role::key);
            read(Role::lane_digit);
            read(Role::lane_before);
            read(Role::tile_histogram);
            read(Role::tile_before);
            read(Role::bin_total);
            read(Role::bin_base);
            read(Role::tile_status);
            read(Role::bin_status);
            read(Role::base_status);
            write(output);
            write(Role::destination);
            status(Role::scatter_status);
        }
    }
    const Geometry& g_;
    const Allocations& alloc_;
    const Words& versions_;
    Plan p_{};
    std::array<bool, role_count> bound_{};
    std::size_t srv_{}, uav_{}, order_{};
    Word tiles_{};
};
}  // namespace detail

struct Ticket {
    Identity attempt{}, event{}, fence{};
    Word sequence{}, generation{};
    bool operator==(const Ticket&) const = default;
};
struct Preflight {
    Identity attempt{};
    // Metadata/plan only. No poison, transitions, launch or copy is allowed
    // before propose installs the submitted/unknown lifetime phase.
    bool input_immutable{}, allocation_identity{}, exact_views{}, transition_plan_exact{}, queue_idle{};
    Role poison_role{Role::none};
    Word poison_count{}, poison_value{};
};
struct Recorded {
    Ticket ticket{};
    bool poison_submitted{}, barriers_known{}, launch_known{}, exact_dispatch{}, copy_submitted{}, ordered_effects{},
        event_recorded{};
    Role poisoned_role{Role::none};
    Word poisoned_count{}, poisoned_value{};
};
struct Retired {
    Ticket ticket{};
    bool fence_known{}, device_healthy{}, copy_complete{}, status_read_known{}, identity_repeat{}, input_repeat{},
        event_close_known{};
    Identity completed_value{};
    Word status_count{}, zero_status{}, finite_refused{}, poison_status{};
    // Only init and join require the extra exact full readback/scalar checks;
    // all other steps have precisely zero extra typed extents and false parity.
    Word initialized_cells{}, qword_cells{}, frequency_cells{}, model_cells{};
    bool initial_exact{}, scalar_exact{};
};
enum class State : std::uint8_t { ready, submitted, recorded, unknown, refused_known, complete };

class Ledger final {
  public:
    Ledger(Geometry g, Allocations a, Identity attempt)
        : geom_(std::move(g)), allocations_(std::move(a)), attempt_(attempt) {
        validate_allocations(geom_, allocations_);
        need(attempt_ != 0U, Fault::allocation);
        if (geom_.logical != 0U)
            versions_[index(Role::input)] = 1U;
    }
    Ledger(const Ledger&) = delete;
    Ledger& operator=(const Ledger&) = delete;
    Ledger(Ledger&&) = delete;
    Ledger& operator=(Ledger&&) = delete;

    [[nodiscard]] State state() const noexcept {
        return state_;
    }
    [[nodiscard]] Word accepted() const noexcept {
        return accepted_;
    }
    [[nodiscard]] Word groups() const noexcept {
        return groups_;
    }
    [[nodiscard]] Word slabs() const noexcept {
        return slabs_;
    }
    [[nodiscard]] const Words& versions() const noexcept {
        return versions_;
    }
    [[nodiscard]] Ticket pending() const noexcept {
        return ticket_;
    }
    // Permitted to request separately known release, never proof it happened.
    [[nodiscard]] bool may_release() const noexcept {
        return state_ == State::complete || state_ == State::refused_known;
    }
    [[nodiscard]] Plan expected() const {
        need(state_ == State::ready && accepted_ < geom_.dispatches, Fault::terminal);
        return detail::Builder(geom_, allocations_, versions_, accepted_ + 1U).finish();
    }

    // A proposal is admitted BEFORE any effect. Submitted means lifetime is
    // not known, even if a caller has yet to issue a real device operation.
    // This portable ledger cannot itself know native resource or queue facts.
    void propose(const Plan& plan, const Preflight& before, Ticket ticket) {
        ready_gate();
        // Unknown external queue/allocation lifetime dominates any simultaneous
        // semantic proposal/ticket defect; never authorize release from it.
        if (!(before.attempt == attempt_ && before.allocation_identity && before.queue_idle))
            unknown(Fault::precondition);
        if (accepted_ >= geom_.dispatches)
            refuse(Fault::proposal);
        const auto selected = expected();
        if (!(plan == selected) ||
            !(ticket.attempt == attempt_ && ticket.sequence == selected.sequence &&
              ticket.generation == selected.generation && ticket.event != 0U && ticket.event > prior_event_ &&
              ticket.event != std::numeric_limits<Identity>::max() && ticket.fence != 0U &&
              ticket.fence > prior_fence_ && ticket.fence != std::numeric_limits<Identity>::max()))
            refuse(Fault::proposal);
        if (!(before.input_immutable && before.exact_views && before.transition_plan_exact &&
              before.poison_role == selected.status && before.poison_count == selected.status_count &&
              before.poison_value == poison))
            refuse(Fault::precondition);
        p_ = selected;
        ticket_ = ticket;
        state_ = State::submitted;
    }

    void record(const Recorded& record) {
        if (state_ != State::submitted)
            effect_wrong_state(Fault::record);
        if (!(record.ticket == ticket_ && record.poison_submitted && record.barriers_known && record.launch_known &&
              record.exact_dispatch && record.copy_submitted && record.ordered_effects && record.event_recorded &&
              record.poisoned_role == p_.status && record.poisoned_count == p_.status_count &&
              record.poisoned_value == poison))
            unknown(Fault::record);
        state_ = State::recorded;
    }

    void retire(const Retired& r) {
        if (state_ != State::recorded)
            effect_wrong_state(Fault::retirement);
        // A device removal sentinel or uncertain event/copy/close is never
        // interpreted as a known retirement, even if a numerical value is large.
        if (!(r.ticket == ticket_ && r.fence_known && r.device_healthy && r.copy_complete && r.status_read_known &&
              r.identity_repeat && r.input_repeat && r.event_close_known && r.completed_value == ticket_.fence &&
              r.completed_value != std::numeric_limits<Identity>::max()))
            unknown(Fault::retirement);
        // Lifetime now known. Any status/shape/semantic mismatch is a terminal
        // known-refusal, never a partial version or successful output.
        if (!(r.status_count == p_.status_count && r.zero_status == p_.status_count && r.finite_refused == 0U &&
              r.poison_status == 0U && exact_extra(r)))
            refuse_retired(Fault::semantic);
        for (const auto& v : p_.uav) {
            if (v.role == Role::none)
                continue;
            versions_[index(v.role)] = v.after;
        }
        ++accepted_;
        groups_ += p_.groups_x;
        if (p_.stage == Stage::join)
            ++slabs_;
        prior_event_ = ticket_.event;
        prior_fence_ = ticket_.fence;
        ticket_ = {};
        p_ = {};
        state_ = State::ready;
    }

    // Final ordered CPU arithmetic/cold verification is separate evidence
    // after every exact plan and full join readback. Empty lane is CPU-only.
    void finish(bool ordered_emitter_exact, bool independent_cold_exact, bool held_close_known) {
        ready_gate();
        if (!held_close_known)
            unknown(Fault::retirement);
        if (!(accepted_ == geom_.dispatches && groups_ == geom_.groups && slabs_ == geom_.slabs &&
              ordered_emitter_exact && independent_cold_exact))
            refuse(Fault::semantic);
        state_ = State::complete;
    }

  private:
    [[nodiscard]] bool exact_extra(const Retired& r) const {
        if (p_.stage == Stage::init) {
            return r.initialized_cells == cells[static_cast<std::size_t>(p_.order)] && r.initial_exact &&
                   r.qword_cells == 0U && r.frequency_cells == 0U && r.model_cells == 0U && !r.scalar_exact;
        }
        if (p_.stage == Stage::join) {
            return r.initialized_cells == 0U && !r.initial_exact && r.qword_cells == 3U * p_.sites &&
                   r.frequency_cells == p_.sites && r.model_cells == model_words && r.scalar_exact;
        }
        return r.initialized_cells == 0U && r.qword_cells == 0U && r.frequency_cells == 0U && r.model_cells == 0U &&
               !r.initial_exact && !r.scalar_exact;
    }
    [[noreturn]] void unknown(Fault why) {
        state_ = State::unknown;
        // Keep ticket and plan: caller must quarantine the exact live resources.
        throw Hold(why);
    }
    [[noreturn]] void refuse(Fault why) {
        state_ = State::refused_known;
        throw Hold(why);
    }
    [[noreturn]] void refuse_retired(Fault why) {
        ticket_ = {};
        p_ = {};
        refuse(why);
    }
    [[noreturn]] void effect_wrong_state(Fault why) {
        // An unsolicited effect/retirement receipt is not a harmless proposal.
        // Even after a known terminal, quarantine rather than infer no effect.
        if (state_ == State::unknown)
            throw Hold(Fault::terminal);
        unknown(why);
    }
    [[noreturn]] void wrong_state(Fault why) {
        if (state_ == State::submitted || state_ == State::recorded)
            unknown(why);
        if (state_ == State::ready)
            refuse(why);
        // Never equate a previously unknown terminal with a known refusal.
        throw Hold(Fault::terminal);
    }
    void ready_gate() {
        if (state_ != State::ready)
            wrong_state(Fault::terminal);
    }
    const Geometry geom_;
    const Allocations allocations_;
    const Identity attempt_;
    Words versions_{};
    State state_{State::ready};
    Word accepted_{}, groups_{}, slabs_{};
    Identity prior_event_{}, prior_fence_{};
    Ticket ticket_{};
    Plan p_{};
};
}  // namespace flitz::research::adaptive_shader_ledger
