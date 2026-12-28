// Original noninline explicit clean V3 owner. Legacy Core remains unchanged.
// Current selected owner stays live until final verified nonthrowing swap.
#include "owned_v3_api.hpp"
#include "owned_v3_codec.hpp"
#include "../owned_hybrid_block.hpp"
#include "../owned_hybrid_facade/owned_hybrid_facade_gate.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <limits>
#include <memory>
#include <new>
#include <optional>
#include <utility>
#include <vector>

namespace flitz::research::app_owned_v3 {
namespace digest = flitz::research::app_owned_v2::digest;
namespace {
using Core = flitzram::experimental::private_cpu::HybridOwnedBlock;
using W = Core::WriteWork;
using R = Core::ReadWork;
using Space = record::Workspace;
using Bytes = std::vector<std::byte>;
using Gate = flitz::research::app_owned_static::detail::TryLease;
constexpr std::size_t stage_max = 32U * 1024U * 1024U, legacy_extra = 4096U;
constexpr std::size_t old_write_scratch = sizeof(W) + sizeof(std::unique_ptr<W>);
constexpr std::size_t old_read_scratch = sizeof(R) + sizeof(std::unique_ptr<R>);
constexpr std::size_t deep_scratch = sizeof(Space) + sizeof(std::unique_ptr<Space>);
constexpr std::size_t scratch_max = Core::scratch_cap + sizeof(std::unique_ptr<W>);
static_assert(old_write_scratch <= scratch_max && old_read_scratch <= scratch_max && deep_scratch <= scratch_max);
static_assert(Core::chunk_bytes == record::maximum && sizeof(std::unique_ptr<Core>) + sizeof(Bytes) <= legacy_extra);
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
[[nodiscard]] Status from_record(record::Status s) noexcept {
    if (s == record::Status::ok)
        return Status::restored;
    if (s == record::Status::cancelled)
        return Status::cancelled;
    if (s == record::Status::alias)
        return Status::overlap;
    return Status::record;
}
[[nodiscard]] bool policy_ok(Policy p) noexcept {
    return p == Policy::incumbent_only || p == Policy::tagged_optional || p == Policy::deep_trial;
}
[[nodiscard]] bool cancelled(const std::atomic_bool& stop) noexcept {
    return stop.load(std::memory_order_acquire);
}
[[nodiscard]] std::optional<std::size_t> add(std::size_t x, std::size_t y) noexcept {
    return y > (std::numeric_limits<std::size_t>::max)() - x ? std::nullopt : std::optional<std::size_t>{x + y};
}
[[nodiscard]] Mode from_core_mode(Core::Mode m) noexcept {
    return m == Core::Mode::arena ? Mode::arena : (m == Core::Mode::tagged ? Mode::tagged : Mode::empty);
}
[[nodiscard]] bool is_deep(Mode mode) noexcept {
    return mode == Mode::jl || mode == Mode::jt || mode == Mode::js;
}
[[nodiscard]] record::Codec codec_for(Mode mode) noexcept {
    switch (mode) {
    case Mode::jl:
        return record::Codec::jl;
    case Mode::jt:
        return record::Codec::jt;
    case Mode::js:
        return record::Codec::js;
    default:
        return static_cast<record::Codec>(0U);
    }
}
[[nodiscard]] Mode from_codec(record::Codec mode) noexcept {
    switch (mode) {
    case record::Codec::jl:
        return Mode::jl;
    case record::Codec::jt:
        return Mode::jt;
    case record::Codec::js:
        return Mode::js;
    }
    return Mode::empty;
}
}  // namespace
struct SessionV3::Impl {
    std::atomic_flag active = ATOMIC_FLAG_INIT;
    std::unique_ptr<Core> core;
    Bytes wire;
    record::Meta meta{};
    bool closed{};
    Mode mode{Mode::empty};
    std::uint64_t generation{};
    std::size_t logical{};
    [[nodiscard]] Observation observe(std::size_t base) const noexcept {
        std::size_t dynamic = 0U;
        if (mode == Mode::empty) {
            if (core || wire.capacity() != 0U || logical != 0U || meta != record::Meta{})
                return {};
        } else if (closed || generation == 0U || logical == 0U || logical > record::maximum) {
            return {};
        } else if (mode == Mode::arena || mode == Mode::tagged) {
            if (!core || wire.capacity() != 0U || meta != record::Meta{})
                return {};
            const auto old = core->observe();
            if (!old.valid || !old.ready || old.closed || old.generation != 1U || old.logical != logical ||
                from_core_mode(old.mode) != mode)
                return {};
            dynamic = old.retained;
        } else if (is_deep(mode)) {
            if (core || wire.size() != wire.capacity() || meta.logical != logical || meta.codec != codec_for(mode))
                return {};
            const auto parsed = record::inspect(wire);
            if (parsed.status != record::Status::ok || parsed.meta != meta)
                return {};
            dynamic = wire.capacity();
        } else
            return {};
        const auto total = add(base, dynamic);
        if (!total || dynamic >= Core::retained_cap)
            return {};
        return {Status::observed, mode != Mode::empty, closed, mode, generation, logical, dynamic, *total};
    }
    [[nodiscard]] bool overlaps(const SessionV3& self, record::View data, const std::atomic_bool& stop) const noexcept {
        using record::detail::object;
        using record::detail::overlap;
        const auto a = object(self), b = object(*this), c = object(stop);
        if (overlap(data, a) || overlap(data, b) || overlap(data, c) || overlap(c, a) || overlap(c, b))
            return true;
        if (core && (overlap(data, object(*core)) || overlap(c, object(*core))))
            return true;
        const auto bytes = record::View{wire};
        return overlap(data, bytes) || overlap(c, bytes);
    }
};
SessionV3::SessionV3(std::unique_ptr<Impl> owner) noexcept : impl_(std::move(owner)) {}
SessionV3::~SessionV3() noexcept = default;
Capacities SessionV3::capacities() noexcept {
    constexpr auto base = sizeof(SessionV3) + sizeof(Impl);
    static_assert(base < legacy_extra && base + 2U * Core::retained_cap + codec::temporary_named < stage_max);
    return {record::maximum, base,        base + Core::retained_cap, stage_max, old_write_scratch, old_read_scratch,
            deep_scratch,    scratch_max, codec::temporary_named};
}
Creation SessionV3::create(std::size_t retained_exclusive) noexcept {
    const auto c = capacities();
    if (retained_exclusive == 0U || retained_exclusive > c.max_retained_exclusive)
        return {Status::limits, {}};
    if (retained_exclusive <= c.empty_retained)
        return {Status::quota, {}};
    try {
        auto impl = std::make_unique<Impl>();
        auto owner = std::unique_ptr<SessionV3>(new SessionV3(std::move(impl)));
        return {Status::created, std::move(owner)};
    } catch (const std::bad_alloc&) {
        return {Status::allocation, {}};
    } catch (...) {
        return {Status::record, {}};
    }
}
Observation SessionV3::observe() const noexcept {
    if (!impl_)
        return {};
    Gate lease(impl_->active);
    if (!lease.entered())
        return {Status::busy};
    return impl_->observe(capacities().empty_retained);
}
Replacement SessionV3::replace(std::uint64_t generation, View source, Limits limits, const std::atomic_bool& stop,
                               Policy policy) noexcept {
    if (!impl_)
        return {};
    Gate lease(impl_->active);
    if (!lease.entered())
        return {Status::busy};
    const auto c = capacities();
    const auto before = impl_->observe(c.empty_retained);
    if (before.status != Status::observed)
        return {};
    if (before.closed)
        return {Status::state};
    if (generation != before.generation)
        return {Status::stale};
    if (generation == (std::numeric_limits<std::uint64_t>::max)())
        return {Status::exhausted};
    if (source.empty() || source.size() > c.chunk)
        return {Status::extent};
    if (!policy_ok(policy) || limits.retained_exclusive == 0U || limits.retained_exclusive > c.max_retained_exclusive ||
        limits.named_stage == 0U || limits.named_stage > c.max_named_stage || limits.named_scratch == 0U ||
        limits.named_scratch > c.max_scratch)
        return {Status::limits};
    if (limits.retained_exclusive <= c.empty_retained)
        return {Status::quota};
    if (limits.named_scratch < c.old_write_scratch)
        return {Status::scratch_quota};
    const auto input = std::as_bytes(source);
    if (impl_->overlaps(*this, input, stop))
        return {Status::overlap};
    if (cancelled(stop))
        return {Status::cancelled};
    const auto outside = add(before.named_retained, legacy_extra);
    const auto old_min = Core::minimum_old_stage(sizeof(Core));
    if (!outside || !old_min || *outside > limits.named_stage || *old_min > limits.named_stage - *outside)
        return {Status::staging_quota};
    const auto child_stage = (std::min)(Core::stage_cap, limits.named_stage - *outside);
    try {
        const auto source_digest = digest::sha256(input);
        if (!source_digest)
            return {};
        auto incumbent = std::make_unique<Core>();
        {
            auto work = std::make_unique<W>();
            const auto chosen =
                policy == Policy::incumbent_only ? Core::Policy::incumbent_only : Core::Policy::tagged_optional;
            const auto saved = incumbent->replace(
                0U, source, chosen,
                {Core::retained_cap, child_stage, limits.named_scratch - sizeof(std::unique_ptr<W>)}, *work, stop);
            if (saved.status != Core::Status::stored)
                return {from_core(saved.status)};
        }
        const auto old = incumbent->observe();
        if (!old.valid || !old.ready || old.closed || old.generation != 1U || old.logical != source.size())
            return {};
        const auto incumbent_price = add(c.empty_retained, old.retained);
        if (!incumbent_price)
            return {};
        auto selected_price = *incumbent_price;
        auto selected_mode = from_core_mode(old.mode);
        if (selected_mode == Mode::empty)
            return {};
        Bytes selected_wire;
        record::Meta selected_meta{};
        Replacement result{Status::stored, false, false, false, *incumbent_price, *incumbent_price};
        if (policy == Policy::deep_trial) {
            const auto both = add(before.named_retained, old.retained);
            const auto required = both ? add(*both, codec::temporary_named) : std::nullopt;
            if (!required)
                return {};
            if (*required > limits.named_stage || limits.named_scratch < c.deep_scratch)
                result.deep_skipped = true;
            else {
                result.deep_attempted = true;
                auto deep = codec::trial(input, stop);
                if (cancelled(stop))
                    return {Status::cancelled};
                if (deep) {
                    result.deep_offered = true;
                    result.predecessor_complete = deep->predecessor;
                    result.direct = deep->direct;
                    result.linked = deep->linked;
                    const auto complete = record::fixed + deep->body.size();
                    result.offered_complete = complete;
                    if (complete < old.retained) {
                        auto work = std::make_unique<Space>();
                        Bytes formed(complete);
                        if (formed.capacity() != complete)
                            return {};
                        auto code = record::form(input, deep->mode, deep->body, formed, codec::decoders, *work, stop);
                        if (code != record::Status::ok)
                            return {from_record(code)};
                        const auto parsed = record::inspect(formed);
                        if (parsed.status != record::Status::ok || parsed.meta.logical != source.size() ||
                            parsed.meta.digest != *source_digest)
                            return {};
                        Bytes proof(source.size());
                        if (proof.capacity() != proof.size())
                            return {};
                        code = record::read_into(formed, parsed.meta, 0U, proof, codec::decoders, *work, stop);
                        if (code != record::Status::ok)
                            return {from_record(code)};
                        if (!std::ranges::equal(proof, input))
                            return {};
                        const auto price = add(c.empty_retained, formed.capacity());
                        if (!price || *price >= *incumbent_price)
                            return {};
                        selected_price = *price;
                        selected_mode = from_codec(deep->mode);
                        if (!is_deep(selected_mode))
                            return {};
                        selected_meta = parsed.meta;
                        result.complete_record = complete;
                        selected_wire.swap(formed);
                    }
                }
            }
        }
        if (selected_price >= limits.retained_exclusive)
            return {Status::quota};
        if (digest::sha256(input) != source_digest)
            return {};
        if (cancelled(stop))
            return {Status::cancelled};
        if (is_deep(selected_mode))
            incumbent.reset();
        // Final atomic cancellation load is the admission linearization, not
        // a promise to veto a cancellation arriving during the no-throw swap.
        if (cancelled(stop))
            return {Status::cancelled};
        impl_->core.swap(incumbent);
        impl_->wire.swap(selected_wire);
        impl_->meta = selected_meta;
        impl_->mode = selected_mode;
        impl_->logical = source.size();
        ++impl_->generation;
        result.selected_named = selected_price;
        return result;
    } catch (const std::bad_alloc&) {
        return {Status::allocation};
    } catch (...) {
        return {cancelled(stop) ? Status::cancelled : Status::record};
    }
}
Status SessionV3::read_impl(std::uint64_t generation, std::size_t offset, Output output, ReadLimits limits,
                            const std::atomic_bool& stop, bool entire) const noexcept {
    if (!impl_)
        return Status::record;
    Gate lease(impl_->active);
    if (!lease.entered())
        return Status::busy;
    const auto c = capacities();
    const auto before = impl_->observe(c.empty_retained);
    if (before.status != Status::observed)
        return Status::record;
    if (!before.ready || before.closed)
        return Status::state;
    if (generation != before.generation)
        return Status::stale;
    if (output.empty() || offset >= before.logical || output.size() > before.logical - offset ||
        (entire && (offset != 0U || output.size() != before.logical)))
        return Status::extent;
    if (limits.named_stage == 0U || limits.named_stage > c.max_named_stage || limits.named_scratch == 0U ||
        limits.named_scratch > c.max_scratch)
        return Status::limits;
    auto target = std::as_writable_bytes(output);
    if (impl_->overlaps(*this, target, stop))
        return Status::overlap;
    if (cancelled(stop))
        return Status::cancelled;
    try {
        if (impl_->core) {
            if (limits.named_scratch < c.old_read_scratch)
                return Status::scratch_quota;
            const auto outside = add(c.empty_retained, legacy_extra);
            if (!outside || *outside >= limits.named_stage)
                return Status::staging_quota;
            const auto child_stage = (std::min)(Core::stage_cap, limits.named_stage - *outside);
            if (before.dynamic > child_stage ||
                (before.mode == Mode::tagged && Core::tagged_extra > child_stage - before.dynamic))
                return Status::staging_quota;
            auto work = std::make_unique<R>();
            return from_core(impl_->core->read_into(
                1U, offset, output, *work, limits.named_scratch - sizeof(std::unique_ptr<R>), child_stage, stop));
        }
        if (limits.named_scratch < c.deep_scratch)
            return Status::scratch_quota;
        constexpr auto read_extra = codec::t::named + 5U * record::maximum;
        const auto required = add(before.named_retained, read_extra);
        if (!required || *required > limits.named_stage)
            return Status::staging_quota;
        auto work = std::make_unique<Space>();
        return from_record(record::read_into(impl_->wire, impl_->meta, offset, target, codec::decoders, *work, stop));
    } catch (const std::bad_alloc&) {
        return Status::allocation;
    } catch (...) {
        return cancelled(stop) ? Status::cancelled : Status::record;
    }
}
Status SessionV3::read_into(std::uint64_t generation, std::size_t offset, Output out, ReadLimits lim,
                            const std::atomic_bool& stop) const noexcept {
    return read_impl(generation, offset, out, lim, stop, false);
}
Status SessionV3::export_into(std::uint64_t generation, Output out, ReadLimits lim,
                              const std::atomic_bool& stop) const noexcept {
    return read_impl(generation, 0U, out, lim, stop, true);
}
Status SessionV3::close(std::uint64_t generation) noexcept {
    if (!impl_)
        return Status::record;
    Gate lease(impl_->active);
    if (!lease.entered())
        return Status::busy;
    const auto before = impl_->observe(capacities().empty_retained);
    if (before.status != Status::observed)
        return Status::record;
    if (before.closed)
        return Status::state;
    if (generation != before.generation)
        return Status::stale;
    impl_->core.reset();
    Bytes{}.swap(impl_->wire);
    impl_->meta = {};
    impl_->mode = Mode::empty;
    impl_->logical = 0U;
    impl_->closed = true;
    return Status::closed;
}
}  // namespace flitz::research::app_owned_v3
