// Original separate bounded V3 app-owned dataset owner.
// Existing OwnedDatasetSession and single-block SessionV3 remain unchanged.
#include "owned_v3_dataset_api.hpp"
#include "../owned_clean_phrase/owned_v2_sha256.hpp"
#include "../owned_hybrid_facade/owned_hybrid_facade_gate.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <functional>
#include <initializer_list>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

namespace flitz::research::app_owned_v3 {
namespace {
namespace digest = flitz::research::app_owned_v2::digest;
using DS = DatasetStatus;
using Gate = flitz::research::app_owned_static::detail::TryLease;
using Bytes = std::vector<Byte>;
using Raw = std::span<const std::byte>;
constexpr std::size_t chunk = 65536U, count_max = 256U, logical_max = chunk * count_max;
constexpr std::size_t retained_max = 32U * 1024U * 1024U, stage_max = 96U * 1024U * 1024U, scratch_max = 1024U * 1024U;
constexpr std::size_t allowance = 4096U;
constexpr auto serial_max = (std::numeric_limits<std::uint64_t>::max)();
using Cold = std::array<Byte, chunk>;
constexpr std::size_t cold_named = sizeof(Cold) + sizeof(std::unique_ptr<Cold>);
static_assert(logical_max == 16U * 1024U * 1024U && cold_named < scratch_max);
std::atomic<std::uint64_t> next_birth{1U};

[[nodiscard]] std::uint64_t issue_birth() noexcept {
    auto value = next_birth.load(std::memory_order_relaxed);
    for (unsigned attempt = 0U; attempt < 16U; ++attempt) {
        if (value == 0U || value == serial_max)
            return 0U;
        if (next_birth.compare_exchange_weak(value, value + 1U, std::memory_order_relaxed, std::memory_order_relaxed))
            return value;
    }
    return 0U;
}
[[nodiscard]] bool stopped(const std::atomic_bool& stop) noexcept {
    return stop.load(std::memory_order_acquire);
}
[[nodiscard]] bool valid_extent(std::size_t n) noexcept {
    return n > 0U && n <= logical_max;
}
[[nodiscard]] std::size_t chunks(std::size_t n) noexcept {
    return 1U + (n - 1U) / chunk;
}
[[nodiscard]] std::size_t expected_extent(std::size_t n, std::size_t ordinal) noexcept {
    const auto offset = ordinal * chunk;
    return (std::min)(chunk, n - offset);
}
[[nodiscard]] std::optional<std::size_t> add(std::size_t a, std::size_t b) noexcept {
    return b > (std::numeric_limits<std::size_t>::max)() - a ? std::nullopt : std::optional<std::size_t>{a + b};
}
[[nodiscard]] std::optional<std::size_t> remaining(std::size_t limit,
                                                   std::initializer_list<std::size_t> charges) noexcept {
    for (auto charge : charges) {
        if (charge > limit)
            return std::nullopt;
        limit -= charge;
    }
    return limit;
}
[[nodiscard]] bool valid_limits(DatasetLimits l) noexcept {
    return l.retained_exclusive > 0U && l.retained_exclusive <= retained_max && l.named_stage > 0U &&
           l.named_stage <= stage_max && l.named_scratch > 0U && l.named_scratch <= scratch_max;
}
[[nodiscard]] bool valid_read_limits(DatasetReadLimits l) noexcept {
    return l.named_stage > 0U && l.named_stage <= stage_max && l.named_scratch > 0U && l.named_scratch <= scratch_max;
}
[[nodiscard]] bool valid_policy(Policy policy) noexcept {
    return policy == Policy::incumbent_only || policy == Policy::tagged_optional || policy == Policy::deep_trial;
}
[[nodiscard]] bool valid_mode(Mode mode) noexcept {
    return mode == Mode::arena || mode == Mode::tagged || mode == Mode::jl || mode == Mode::jt || mode == Mode::js;
}
[[nodiscard]] DS child_failure(Status status) noexcept {
    switch (status) {
    case Status::stale:
        return DS::stale;
    case Status::exhausted:
        return DS::exhausted;
    case Status::extent:
        return DS::extent;
    case Status::overlap:
        return DS::overlap;
    case Status::limits:
        return DS::limits;
    case Status::scratch_quota:
        return DS::scratch_quota;
    case Status::staging_quota:
        return DS::staging_quota;
    case Status::quota:
        return DS::quota;
    case Status::allocation:
        return DS::allocation;
    case Status::cancelled:
        return DS::cancelled;
    default:
        return DS::record;
    }
}
template <class T> [[nodiscard]] Raw object(const T& value) noexcept {
    return std::as_bytes(std::span<const T, 1U>{std::addressof(value), 1U});
}
[[nodiscard]] bool overlap(Raw a, Raw b) noexcept {
    if (a.empty() || b.empty())
        return false;
    const auto less = std::less<const void*>{};
    return less(a.data(), b.data() + b.size()) && less(b.data(), a.data() + a.size());
}
struct Slot {
    std::unique_ptr<SessionV3> child;
    digest::Digest hash{};
    std::size_t logical{}, charge{};
    Mode mode{Mode::empty};
    [[nodiscard]] bool empty() const noexcept {
        return !child && hash == digest::Digest{} && logical == 0U && charge == 0U && mode == Mode::empty;
    }
    [[nodiscard]] bool valid(std::size_t extent, const Capacities& cap) const noexcept {
        if (!child || logical != extent || !valid_mode(mode) || charge <= cap.empty_retained ||
            charge >= cap.max_retained_exclusive)
            return false;
        const auto info = child->observe();
        const auto named = add(cap.empty_retained, info.dynamic);
        return info.status == Status::observed && info.ready && !info.closed && info.generation == 1U &&
               info.logical == logical && info.mode == mode && info.named_retained == charge && named &&
               *named == charge;
    }
};
using Slots = std::array<Slot, count_max>;
static_assert(std::is_nothrow_move_assignable_v<Slot> && std::is_nothrow_swappable_v<Slots>);
void retire(Slots& slots) noexcept {
    // All objects are exclusively owned synchronous C++ memory, no native handles.
    for (auto& slot : slots)
        slot = Slot{};
}
[[nodiscard]] std::optional<std::size_t> sum_slots(const Slots& slots, std::size_t n, std::size_t formed,
                                                   const Capacities& cap) noexcept {
    std::size_t sum = 0U;
    for (std::size_t i = 0U; i < slots.size(); ++i) {
        if (i >= formed) {
            if (!slots[i].empty())
                return std::nullopt;
            continue;
        }
        if (!slots[i].valid(expected_extent(n, i), cap))
            return std::nullopt;
        const auto next = add(sum, slots[i].charge);
        if (!next)
            return std::nullopt;
        sum = *next;
    }
    return sum;
}
struct ChildBudget {
    DS status{DS::record};
    std::size_t retained{}, stage{}, scratch{};
};
static_assert(sizeof(DatasetAppend) + 2U * sizeof(DatasetInfo) + 2U * sizeof(DatasetLimits) +
                  2U * sizeof(DatasetReadLimits) + 2U * sizeof(DatasetTicket) + 2U * sizeof(ChildBudget) +
                  sizeof(Bytes) + 2U * sizeof(digest::Digest) + sizeof(std::unique_ptr<SessionV3>) + sizeof(Slot) +
                  2U * sizeof(Observation) + sizeof(Replacement) <=
              allowance);
// Allowance is a conservative named holder budget, not a stack/allocator/RSS proof.
[[nodiscard]] ChildBudget append_budget(DatasetInfo old, DatasetLimits limits, const Capacities& cap,
                                        std::size_t base) noexcept {
    const auto r = remaining(limits.retained_exclusive, {base, old.pending_named});
    if (!r || *r <= cap.empty_retained)
        return {DS::quota};
    const auto s = remaining(limits.named_stage, {old.occupied_named, allowance, cold_named});
    if (!s || *s < cap.empty_retained)
        return {DS::staging_quota};
    const auto w = remaining(limits.named_scratch, {cold_named});
    if (!w || *w == 0U)
        return {DS::scratch_quota};
    return {DS::accepted, (std::min)(*r, cap.max_retained_exclusive), (std::min)(*s, cap.max_named_stage),
            (std::min)(*w, cap.max_scratch)};
}
[[nodiscard]] ChildBudget read_budget(DatasetInfo old, const Slot& slot, DatasetReadLimits limits,
                                      const Capacities& cap, std::size_t result) noexcept {
    if (old.occupied_named < slot.charge)
        return {};
    // The existing child's own named retained is replaced by its child-local
    // stage, not counted a second time in total occupancy.
    const auto s = remaining(limits.named_stage, {old.occupied_named - slot.charge, allowance, cold_named, result});
    if (!s || *s < slot.charge)
        return {DS::staging_quota};
    const auto w = remaining(limits.named_scratch, {cold_named});
    if (!w || *w == 0U)
        return {DS::scratch_quota};
    return {DS::accepted, 0U, (std::min)(*s, cap.max_named_stage), (std::min)(*w, cap.max_scratch)};
}
[[nodiscard]] DS cold_read(const Slot& slot, Cold& work, ChildBudget budget, const Capacities& cap,
                           const std::atomic_bool& stop) noexcept {
    if (budget.status != DS::accepted)
        return budget.status;
    if (stopped(stop))
        return DS::cancelled;
    if (!slot.valid(slot.logical, cap))
        return DS::record;
    auto decoded = Output{work}.first(slot.logical);
    const auto result = slot.child->export_into(1U, decoded, {budget.stage, budget.scratch}, stop);
    if (result != Status::restored)
        return child_failure(result);
    const auto hash = digest::sha256(std::as_bytes(decoded));
    if (!hash || *hash != slot.hash)
        return DS::record;
    return stopped(stop) ? DS::cancelled : DS::restored;
}
}  // namespace

struct DatasetV3::Impl {
    explicit Impl(std::uint64_t issued) noexcept : birth(issued) {}
    mutable std::atomic_flag active = ATOMIC_FLAG_INIT;
    const std::uint64_t birth;
    std::uint64_t attempt{}, generation{};
    Slots selected{}, pending{};
    std::size_t selected_logical{}, selected_count{}, pending_logical{}, pending_count{}, formed{};
    DatasetLimits limits{};
    Policy policy{Policy::incumbent_only};
    bool closed{};
    [[nodiscard]] DatasetInfo info(std::size_t base, const Capacities& cap) const noexcept {
        if (birth == 0U || attempt < generation || selected_count > count_max || pending_count > count_max ||
            formed > pending_count)
            return {};
        if (closed && (selected_count != 0U || pending_count != 0U))
            return {};
        if (selected_count == 0U) {
            if (selected_logical != 0U || (!closed && generation != 0U))
                return {};
        } else if (!valid_extent(selected_logical) || chunks(selected_logical) != selected_count || generation == 0U)
            return {};
        if (pending_count == 0U) {
            if (pending_logical != 0U || formed != 0U || limits != DatasetLimits{} || policy != Policy::incumbent_only)
                return {};
        } else if (!valid_extent(pending_logical) || chunks(pending_logical) != pending_count ||
                   !valid_limits(limits) || !valid_policy(policy) || attempt == 0U)
            return {};
        const auto s = sum_slots(selected, selected_logical, selected_count, cap);
        const auto p = sum_slots(pending, pending_logical, formed, cap);
        if (!s || !p)
            return {};
        const auto retained = add(base, *s), pending_total = add(base, *p);
        if (!retained || !pending_total || *retained >= retained_max)
            return {};
        const auto occupied = add(*retained, *p);
        if (!occupied || *occupied > stage_max ||
            (pending_count != 0U && (*pending_total >= limits.retained_exclusive || *occupied > limits.named_stage)))
            return {};
        return {DS::observed,
                selected_count != 0U,
                pending_count != 0U,
                closed,
                generation,
                selected_logical,
                selected_count,
                *retained,
                pending_logical,
                pending_count,
                formed,
                *p,
                *occupied};
    }
    [[nodiscard]] bool matches(std::uint64_t b, std::uint64_t a, std::uint64_t g) const noexcept {
        return !closed && pending_count != 0U && b == birth && a == attempt && g == generation;
    }
    void discard() noexcept {
        retire(pending);
        pending_logical = pending_count = formed = 0U;
        limits = {};
        policy = Policy::incumbent_only;
    }
    [[nodiscard]] DS reject(DS reason) noexcept {
        discard();
        return reason;
    }
    [[nodiscard]] bool aliases(const DatasetV3& self, Raw data, const std::atomic_bool& stop) const noexcept {
        const auto a = object(self), b = object(*this), c = object(stop);
        if (overlap(data, a) || overlap(data, b) || overlap(data, c) || overlap(c, a) || overlap(c, b))
            return true;
        for (const auto* slots : {&selected, &pending})
            for (const auto& slot : *slots)
                if (slot.child && (overlap(data, object(*slot.child)) || overlap(c, object(*slot.child))))
                    return true;
        return false;
    }
};
DatasetV3::DatasetV3(std::unique_ptr<Impl> owner) noexcept : impl_(std::move(owner)) {}
DatasetV3::~DatasetV3() noexcept = default;
DatasetCapacities DatasetV3::capacities() noexcept {
    constexpr auto base = sizeof(DatasetV3) + sizeof(Impl);
    static_assert(base <= 65536U && base < retained_max);
    return {chunk, count_max, logical_max, base, retained_max, stage_max, scratch_max, cold_named, allowance};
}
DatasetCreation DatasetV3::create(std::size_t retained_exclusive) noexcept {
    const auto c = capacities();
    if (retained_exclusive == 0U || retained_exclusive > c.max_retained_exclusive)
        return {DS::limits, {}};
    if (retained_exclusive <= c.empty_retained)
        return {DS::quota, {}};
    const auto birth = issue_birth();
    if (birth == 0U)
        return {DS::exhausted, {}};
    try {
        auto impl = std::make_unique<Impl>(birth);
        auto owner = std::unique_ptr<DatasetV3>(new DatasetV3(std::move(impl)));
        return {DS::created, std::move(owner)};
    } catch (const std::bad_alloc&) {
        return {DS::allocation, {}};
    } catch (...) {
        return {};
    }
}
DatasetInfo DatasetV3::observe() const noexcept {
    if (!impl_)
        return {};
    Gate lease(impl_->active);
    if (!lease.entered())
        return {DS::busy};
    return impl_->info(capacities().empty_retained, SessionV3::capacities());
}
DatasetBegin DatasetV3::begin(std::uint64_t generation, std::size_t logical, DatasetLimits limits,
                              const std::atomic_bool& stop, Policy policy) noexcept {
    if (!impl_)
        return {};
    Gate lease(impl_->active);
    if (!lease.entered())
        return {DS::busy};
    const auto c = capacities();
    const auto child = SessionV3::capacities();
    const auto old = impl_->info(c.empty_retained, child);
    if (old.status != DS::observed)
        return {};
    if (old.closed)
        return {DS::state};
    if (old.active)
        return {DS::busy};
    if (generation != old.generation)
        return {DS::stale};
    if (impl_->attempt == serial_max || old.generation == serial_max)
        return {DS::exhausted};
    if (!valid_extent(logical))
        return {DS::extent};
    if (!valid_limits(limits) || !valid_policy(policy))
        return {DS::limits};
    if (impl_->aliases(*this, {}, stop))
        return {DS::overlap};
    if (stopped(stop))
        return {DS::cancelled};
    const auto count = chunks(logical);
    if (child.empty_retained == 0U || count > (std::numeric_limits<std::size_t>::max)() / child.empty_retained)
        return {DS::record};
    const auto minimal = remaining(limits.retained_exclusive, {c.empty_retained, count * child.empty_retained});
    if (!minimal || *minimal == 0U)
        return {DS::quota};
    if (!remaining(limits.named_stage, {old.selected_named, allowance, cold_named, child.empty_retained}))
        return {DS::staging_quota};
    const auto min_scratch = (std::max)(child.old_write_scratch, child.old_read_scratch);
    if (!remaining(limits.named_scratch, {cold_named, min_scratch}))
        return {DS::scratch_quota};
    if (stopped(stop))
        return {DS::cancelled};
    impl_->pending_logical = logical;
    impl_->pending_count = count;
    impl_->limits = limits;
    impl_->policy = policy;
    ++impl_->attempt;
    return {DS::opened, DatasetTicket(impl_->birth, impl_->attempt, impl_->generation)};
}
DatasetAppend DatasetV3::append(DatasetTicket ticket, std::size_t ordinal, View source,
                                const std::atomic_bool& stop) noexcept {
    if (!impl_)
        return {};
    Gate lease(impl_->active);
    if (!lease.entered())
        return {DS::busy};
    const auto c = capacities();
    const auto cap = SessionV3::capacities();
    const auto old = impl_->info(c.empty_retained, cap);
    const auto match = impl_->matches(ticket.birth_, ticket.attempt_, ticket.generation_);
    if (old.status != DS::observed)
        return {match ? impl_->reject(DS::record) : DS::record};
    if (!match)
        return {DS::stale};
    if (ordinal != old.accepted || ordinal >= old.pending_chunks)
        return {impl_->reject(DS::sequence)};
    if (source.size() != expected_extent(old.pending_logical, ordinal))
        return {impl_->reject(DS::extent)};
    const auto input = std::as_bytes(source);
    if (impl_->aliases(*this, input, stop))
        return {impl_->reject(DS::overlap)};
    if (stopped(stop))
        return {impl_->reject(DS::cancelled)};
    const auto budget = append_budget(old, impl_->limits, cap, c.empty_retained);
    if (budget.status != DS::accepted)
        return {impl_->reject(budget.status)};
    try {
        const auto hash = digest::sha256(input);
        if (!hash)
            return {impl_->reject(DS::record)};
        auto created = SessionV3::create(budget.retained);
        if (created.status != Status::created || !created.owner)
            return {impl_->reject(child_failure(created.status))};
        const auto result =
            created.owner->replace(0U, source, {budget.retained, budget.stage, budget.scratch}, stop, impl_->policy);
        if (result.status != Status::stored)
            return {impl_->reject(child_failure(result.status))};
        const auto observed = created.owner->observe();
        Slot candidate{std::move(created.owner), *hash, source.size(), observed.named_retained, observed.mode};
        if (!candidate.valid(source.size(), cap) || result.selected_named != candidate.charge ||
            candidate.charge >= budget.retained || result.selected_named > result.incumbent_named)
            return {impl_->reject(DS::record)};
        const auto total =
            remaining(impl_->limits.retained_exclusive, {c.empty_retained, old.pending_named, candidate.charge});
        if (!total || *total == 0U)
            return {impl_->reject(DS::quota)};
        auto work = std::make_unique<Cold>();
        const auto cold = cold_read(candidate, *work, budget, cap, stop);
        if (cold != DS::restored)
            return {impl_->reject(cold)};
        if (!std::ranges::equal(source, View{*work}.first(source.size())) || digest::sha256(input) != hash)
            return {impl_->reject(DS::record)};
        if (stopped(stop))
            return {impl_->reject(DS::cancelled)};
        // Candidate only; final load is the admission linearization of append.
        const auto mode = candidate.mode;
        impl_->pending[ordinal] = std::move(candidate);
        ++impl_->formed;
        return {DS::accepted, ordinal, source.size(), mode, result};
    } catch (const std::bad_alloc&) {
        return {impl_->reject(DS::allocation)};
    } catch (...) {
        return {impl_->reject(stopped(stop) ? DS::cancelled : DS::record)};
    }
}
DatasetStatus DatasetV3::commit(DatasetTicket ticket, const std::atomic_bool& stop) noexcept {
    if (!impl_)
        return DS::record;
    Gate lease(impl_->active);
    if (!lease.entered())
        return DS::busy;
    const auto c = capacities();
    const auto cap = SessionV3::capacities();
    const auto old = impl_->info(c.empty_retained, cap);
    const auto match = impl_->matches(ticket.birth_, ticket.attempt_, ticket.generation_);
    if (old.status != DS::observed)
        return match ? impl_->reject(DS::record) : DS::record;
    if (!match)
        return DS::stale;
    if (old.accepted != old.pending_chunks)
        return impl_->reject(DS::sequence);
    if (impl_->aliases(*this, {}, stop))
        return impl_->reject(DS::overlap);
    if (stopped(stop))
        return impl_->reject(DS::cancelled);
    const DatasetReadLimits limits{impl_->limits.named_stage, impl_->limits.named_scratch};
    // Pre-admit every one-child read before allocation or re-decoding.
    for (std::size_t i = 0U; i < old.pending_chunks; ++i) {
        const auto b = read_budget(old, impl_->pending[i], limits, cap, 0U);
        if (b.status != DS::accepted)
            return impl_->reject(b.status);
    }
    try {
        auto work = std::make_unique<Cold>();
        std::size_t total = 0U;
        for (std::size_t i = 0U; i < old.pending_chunks; ++i) {
            const auto& slot = impl_->pending[i];
            if (!slot.valid(expected_extent(old.pending_logical, i), cap))
                return impl_->reject(DS::record);
            const auto budget = read_budget(old, slot, limits, cap, 0U);
            const auto restored = cold_read(slot, *work, budget, cap, stop);
            if (restored != DS::restored)
                return impl_->reject(restored);
            const auto sum = add(total, slot.charge);
            if (!sum)
                return impl_->reject(DS::record);
            total = *sum;
        }
        const auto retained = add(c.empty_retained, total);
        if (!retained || total != old.pending_named || old.generation == serial_max)
            return impl_->reject(DS::record);
        if (*retained >= impl_->limits.retained_exclusive)
            return impl_->reject(DS::quota);
        if (stopped(stop))
            return impl_->reject(DS::cancelled);
        // Final cancellation load linearizes publication. Old selected remains
        // live through all proof. Fixed no-throw array swap and old-memory retire.
        impl_->selected.swap(impl_->pending);
        impl_->selected_count = old.pending_chunks;
        impl_->selected_logical = old.pending_logical;
        ++impl_->generation;
        impl_->discard();
        return DS::published;
    } catch (const std::bad_alloc&) {
        return impl_->reject(DS::allocation);
    } catch (...) {
        return impl_->reject(stopped(stop) ? DS::cancelled : DS::record);
    }
}
DatasetStatus DatasetV3::abort(DatasetTicket ticket) noexcept {
    if (!impl_)
        return DS::record;
    Gate lease(impl_->active);
    if (!lease.entered())
        return DS::busy;
    const auto old = impl_->info(capacities().empty_retained, SessionV3::capacities());
    if (!impl_->matches(ticket.birth_, ticket.attempt_, ticket.generation_))
        return old.status == DS::observed ? DS::stale : DS::record;
    return impl_->reject(old.status == DS::observed ? DS::aborted : DS::record);
}
DatasetStatus DatasetV3::read_impl(std::uint64_t generation, std::size_t offset, Output output,
                                   DatasetReadLimits limits, const std::atomic_bool& stop, bool entire) const noexcept {
    if (!impl_)
        return DS::record;
    Gate lease(impl_->active);
    if (!lease.entered())
        return DS::busy;
    const auto c = capacities();
    const auto cap = SessionV3::capacities();
    const auto old = impl_->info(c.empty_retained, cap);
    if (old.status != DS::observed)
        return DS::record;
    if (!old.ready || old.closed)
        return DS::state;
    if (generation != old.generation)
        return DS::stale;
    if (output.empty() || offset >= old.logical || output.size() > old.logical - offset ||
        (entire && (offset != 0U || output.size() != old.logical)))
        return DS::extent;
    if (!valid_read_limits(limits))
        return DS::limits;
    if (impl_->aliases(*this, std::as_bytes(output), stop))
        return DS::overlap;
    if (stopped(stop))
        return DS::cancelled;
    const auto end = offset + output.size(), first = offset / chunk, last = (end - 1U) / chunk;
    // Requested private result bytes charged before allocation. No caller
    // output touched until exact capacity, every child's cold digest and stop.
    for (std::size_t i = first; i <= last; ++i) {
        const auto b = read_budget(old, impl_->selected[i], limits, cap, output.size());
        if (b.status != DS::accepted)
            return b.status;
    }
    try {
        Bytes staged(output.size());
        if (staged.capacity() != staged.size())
            return DS::record;
        for (std::size_t i = first; i <= last; ++i) {
            const auto b = read_budget(old, impl_->selected[i], limits, cap, staged.capacity());
            if (b.status != DS::accepted)
                return b.status;
        }
        auto work = std::make_unique<Cold>();
        std::size_t copied = 0U;
        for (std::size_t i = first; i <= last; ++i) {
            const auto& slot = impl_->selected[i];
            if (!slot.valid(expected_extent(old.logical, i), cap))
                return DS::record;
            const auto budget = read_budget(old, slot, limits, cap, staged.capacity());
            const auto restored = cold_read(slot, *work, budget, cap, stop);
            if (restored != DS::restored)
                return restored;
            const auto start = i * chunk, from = (std::max)(offset, start), to = (std::min)(end, start + slot.logical);
            if (from >= to || from - offset != copied)
                return DS::record;
            const auto take = to - from;
            std::ranges::copy(View{*work}.subspan(from - start, take),
                              staged.begin() + static_cast<std::ptrdiff_t>(copied));
            copied += take;
        }
        if (copied != staged.size())
            return DS::record;
        if (stopped(stop))
            return DS::cancelled;
        std::ranges::copy(staged, output.begin());
        return entire ? DS::exported : DS::restored;
    } catch (const std::bad_alloc&) {
        return DS::allocation;
    } catch (...) {
        return stopped(stop) ? DS::cancelled : DS::record;
    }
}
DatasetStatus DatasetV3::read_into(std::uint64_t generation, std::size_t offset, Output output,
                                   DatasetReadLimits limits, const std::atomic_bool& stop) const noexcept {
    return read_impl(generation, offset, output, limits, stop, false);
}
DatasetStatus DatasetV3::export_into(std::uint64_t generation, Output output, DatasetReadLimits limits,
                                     const std::atomic_bool& stop) const noexcept {
    return read_impl(generation, 0U, output, limits, stop, true);
}
DatasetStatus DatasetV3::close(std::uint64_t generation) noexcept {
    if (!impl_)
        return DS::record;
    Gate lease(impl_->active);
    if (!lease.entered())
        return DS::busy;
    const auto old = impl_->info(capacities().empty_retained, SessionV3::capacities());
    if (old.status != DS::observed)
        return DS::record;
    if (old.closed)
        return DS::state;
    if (old.active)
        return DS::busy;
    if (generation != old.generation)
        return DS::stale;
    retire(impl_->selected);
    impl_->selected_count = impl_->selected_logical = 0U;
    impl_->closed = true;
    return DS::closed;
}
}  // namespace flitz::research::app_owned_v3
