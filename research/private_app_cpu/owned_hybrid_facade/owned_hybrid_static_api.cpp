// Original noninline static app-owned facade over the unchanged prior
// HybridOwnedBlock. Research-only, no new codec/format or OS provider.
#include "owned_hybrid_static_api.hpp"
#include "owned_hybrid_facade_gate.hpp"
#include "../owned_hybrid_block.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <new>
#include <span>
#include <type_traits>
#include <utility>

namespace flitz::research::app_owned_static {
namespace {
using Core = flitzram::experimental::private_cpu::HybridOwnedBlock;
using W = Core::WriteWork;
using R = Core::ReadWork;
static_assert(std::is_same_v<Core::Octet, Byte>);
using detail::Representation;

[[nodiscard]] Status from_core(Core::Status s) noexcept {
    switch (s) {
    case Core::Status::stored:
        return Status::stored;
    case Core::Status::restored:
        return Status::restored;
    case Core::Status::closed:
        return Status::closed;
    case Core::Status::state:
        return Status::state;
    case Core::Status::stale:
        return Status::stale;
    case Core::Status::exhausted:
        return Status::exhausted;
    case Core::Status::extent:
        return Status::extent;
    case Core::Status::overlap:
        return Status::overlap;
    case Core::Status::limits:
        return Status::limits;
    case Core::Status::scratch_quota:
        return Status::scratch_quota;
    case Core::Status::staging_quota:
        return Status::staging_quota;
    case Core::Status::quota:
        return Status::quota;
    case Core::Status::allocation:
        return Status::allocation;
    case Core::Status::record:
        return Status::record;
    case Core::Status::cancelled:
        return Status::cancelled;
    }
    return Status::record;
}
[[nodiscard]] Mode from_mode(Core::Mode m) noexcept {
    switch (m) {
    case Core::Mode::empty:
        return Mode::empty;
    case Core::Mode::arena:
        return Mode::arena;
    case Core::Mode::tagged:
        return Mode::tagged;
    }
    return Mode::empty;
}
template <class ImplType>
[[nodiscard]] bool external_alias(const Session& self, const ImplType& impl, Representation data,
                                  const std::atomic_bool& cancel) noexcept {
    const auto owner = std::as_bytes(std::span<const Session, 1U>{&self, 1U});
    const auto hidden = std::as_bytes(std::span<const ImplType, 1U>{&impl, 1U});
    const auto cancellation = std::as_bytes(std::span<const std::atomic_bool, 1U>{&cancel, 1U});
    return detail::intersects(data, owner) || detail::intersects(data, hidden) ||
           detail::intersects(data, cancellation) || detail::intersects(cancellation, owner) ||
           detail::intersects(cancellation, hidden);
}
}  // namespace

struct Session::Impl {
    std::atomic_flag active = ATOMIC_FLAG_INIT;
    Core block{};
};
Session::Session(std::unique_ptr<Impl> owner) noexcept : impl_(std::move(owner)) {}
Session::~Session() noexcept = default;

Capacities Session::capacities() noexcept {
    static_assert(sizeof(Impl) >= sizeof(Core));
    constexpr auto overhead = sizeof(Session) + sizeof(Impl) - sizeof(Core);
    static_assert(overhead <= (std::numeric_limits<std::size_t>::max)() - Core::stage_cap);
    static_assert(sizeof(W) <= Core::scratch_cap && sizeof(R) <= Core::scratch_cap);
    static_assert(sizeof(std::unique_ptr<W>) <= (std::numeric_limits<std::size_t>::max)() - Core::scratch_cap);
    static_assert(sizeof(std::unique_ptr<R>) <= (std::numeric_limits<std::size_t>::max)() - Core::scratch_cap);
    return {Core::chunk_bytes,
            sizeof(Session) + sizeof(Impl),
            overhead,
            Core::retained_cap + overhead,
            Core::stage_cap + overhead,
            sizeof(W) + sizeof(std::unique_ptr<W>),
            sizeof(R) + sizeof(std::unique_ptr<R>),
            Core::scratch_cap + sizeof(std::unique_ptr<W>),
            Core::scratch_cap + sizeof(std::unique_ptr<R>)};
}
Creation Session::create(std::size_t retained_exclusive) noexcept {
    const auto caps = capacities();
    if (retained_exclusive == 0U || retained_exclusive > caps.maximum_retained_exclusive)
        return {Status::limits, {}};
    if (retained_exclusive <= caps.minimum_empty_retained)
        return {Status::quota, {}};
    try {
        std::unique_ptr<Impl> impl(new (std::nothrow) Impl{});
        if (!impl)
            return {Status::allocation, {}};
        std::unique_ptr<Session> result(new (std::nothrow) Session(std::move(impl)));
        if (!result)
            return {Status::allocation, {}};
        return {Status::created, std::move(result)};
    } catch (const std::bad_alloc&) {
        return {Status::allocation, {}};
    } catch (...) {
        return {Status::record, {}};
    }
}
Observation Session::observe() const noexcept {
    if (!impl_)
        return {Status::record};
    detail::TryLease lease(impl_->active);
    if (!lease.entered())
        return {Status::busy};
    const auto state = impl_->block.observe();
    if (!state.valid)
        return {Status::record};
    const auto p = capacities().persistent_overhead;
    return {Status::observed, state.ready,   state.closed,  from_mode(state.mode),
            state.generation, state.logical, state.dynamic, state.retained + p};
}
Replacement Session::replace(std::uint64_t expected_generation, View input, Limits limits,
                             const std::atomic_bool& cancel, Policy policy) noexcept {
    if (!impl_)
        return {Status::record};
    detail::TryLease lease(impl_->active);
    if (!lease.entered())
        return {Status::busy};
    const auto before = impl_->block.observe();
    const auto caps = capacities();
    if (!before.valid)
        return {Status::record};
    if (before.closed)
        return {Status::state};
    if (before.generation != expected_generation)
        return {Status::stale};
    if (expected_generation == (std::numeric_limits<std::uint64_t>::max)())
        return {Status::exhausted};
    if (input.empty() || input.size() > caps.chunk)
        return {Status::extent};
    if (policy != Policy::incumbent_only && policy != Policy::tagged_optional)
        return {Status::limits};
    if (limits.retained_exclusive == 0U || limits.retained_exclusive > caps.maximum_retained_exclusive ||
        limits.named_stage == 0U || limits.named_stage > caps.maximum_stage || limits.named_scratch == 0U ||
        limits.named_scratch > caps.maximum_write_scratch)
        return {Status::limits};
    if (limits.named_scratch < caps.write_scratch)
        return {Status::scratch_quota};
    if (external_alias(*this, *impl_, std::as_bytes(input), cancel))
        return {Status::overlap};
    if (cancel.load(std::memory_order_acquire))
        return {Status::cancelled};
    const auto p = caps.persistent_overhead;
    if (limits.retained_exclusive <= caps.minimum_empty_retained)
        return {Status::quota};
    if (limits.named_stage <= p || before.retained > limits.named_stage - p)
        return {Status::staging_quota};
    // One exact transient scratch and its owner; all wrapper admission
    // above precedes its acquisition, and retirement precedes lease release.
    try {
        std::unique_ptr<W> work(new (std::nothrow) W{});
        if (!work)
            return {Status::allocation};
        const auto choice =
            policy == Policy::incumbent_only ? Core::Policy::incumbent_only : Core::Policy::tagged_optional;
        const Core::Limits admitted{limits.retained_exclusive - p, limits.named_stage - p,
                                    limits.named_scratch - sizeof(std::unique_ptr<W>)};
        const auto result = impl_->block.replace(expected_generation, input, choice, admitted, *work, cancel);
        const auto status = from_core(result.status);
        if (status != Status::stored)
            return {status};
        // The unchanged core charges both successful prices within its
        // fixed bounded arithmetic; p was statically checked above.
        return {status, result.attempted, result.skipped_stage, result.incumbent_retained + p,
                result.selected_retained + p};
    } catch (const std::bad_alloc&) {
        return {Status::allocation};
    } catch (...) {
        return {Status::record};
    }
}
Status Session::read_impl(std::uint64_t generation, std::size_t offset, Output output, ReadLimits limits,
                          const std::atomic_bool& cancel, bool entire) const noexcept {
    if (!impl_)
        return Status::record;
    detail::TryLease lease(impl_->active);
    if (!lease.entered())
        return Status::busy;
    const auto before = impl_->block.observe();
    const auto caps = capacities();
    if (!before.valid)
        return Status::record;
    if (before.closed || !before.ready)
        return Status::state;
    if (before.generation != generation)
        return Status::stale;
    if (output.empty() || output.size() > caps.chunk || offset >= before.logical ||
        output.size() > before.logical - offset || (entire && (offset != 0U || output.size() != before.logical)))
        return Status::extent;
    if (limits.named_stage == 0U || limits.named_stage > caps.maximum_stage || limits.named_scratch == 0U ||
        limits.named_scratch > caps.maximum_read_scratch)
        return Status::limits;
    if (limits.named_scratch < caps.read_scratch)
        return Status::scratch_quota;
    if (external_alias(*this, *impl_, std::as_bytes(output), cancel))
        return Status::overlap;
    if (cancel.load(std::memory_order_acquire))
        return Status::cancelled;
    const auto p = caps.persistent_overhead;
    if (limits.named_stage <= p || before.retained > limits.named_stage - p)
        return Status::staging_quota;
    try {
        std::unique_ptr<R> work(new (std::nothrow) R{});
        if (!work)
            return Status::allocation;
        const auto scratch = limits.named_scratch - sizeof(std::unique_ptr<R>), stage = limits.named_stage - p;
        if (entire)
            return from_core(impl_->block.export_into(generation, output, *work, scratch, stage, cancel));
        return from_core(impl_->block.read_into(generation, offset, output, *work, scratch, stage, cancel));
    } catch (const std::bad_alloc&) {
        return Status::allocation;
    } catch (...) {
        return Status::record;
    }
}
Status Session::read_into(std::uint64_t generation, std::size_t offset, Output output, ReadLimits limits,
                          const std::atomic_bool& cancel) const noexcept {
    return read_impl(generation, offset, output, limits, cancel, false);
}
Status Session::export_into(std::uint64_t generation, Output output, ReadLimits limits,
                            const std::atomic_bool& cancel) const noexcept {
    return read_impl(generation, 0U, output, limits, cancel, true);
}
Status Session::close(std::uint64_t generation) noexcept {
    if (!impl_)
        return Status::record;
    detail::TryLease lease(impl_->active);
    if (!lease.entered())
        return Status::busy;
    return from_core(impl_->block.close(generation));
}
}  // namespace flitz::research::app_owned_static
