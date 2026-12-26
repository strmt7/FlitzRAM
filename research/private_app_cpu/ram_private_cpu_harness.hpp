#pragma once

// Original process-owned synthetic console test ingredient. No user data, file,
// device, Windows memory setting, concurrent arena access or shipping format.
#include "../adaptive_page/owned_adaptive_arena.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <memory>
#include <new>
#include <span>
#include <vector>

namespace flitzram::experimental::private_cpu {

using Arena = adaptive_page::AnchoredAdaptiveArena;
using Octet = adaptive_page::Octet;
using View = adaptive_page::View;
using Output = adaptive_page::Output;
using Status = Arena::Status;

inline constexpr std::size_t chunk = Arena::chunk_bytes;
inline constexpr std::size_t page = adaptive_page::page_bytes;
inline constexpr std::size_t retained_exclusive = 4U * 1024U * 1024U;
inline constexpr std::size_t stage_limit = 8U * 1024U * 1024U;
inline constexpr std::size_t scratch_cap = 2U * 1024U * 1024U;
inline constexpr std::size_t source_cap = 3U * chunk;
inline constexpr std::size_t outward_bytes = chunk + 2U;
inline constexpr std::size_t result_cap = 65536U;
inline constexpr std::size_t named_budget =
    stage_limit + 2U * scratch_cap + source_cap + outward_bytes + result_cap;
static_assert(chunk == 65536U && page == 4096U && named_budget == 12910594U);
static_assert(Arena::named_write_scratch_bytes() > 0U &&
              Arena::named_read_scratch_bytes() > 0U);

enum class Pattern : std::uint8_t { solid, pair, mixed, replacement };
struct Spec {
    Pattern pattern;
    std::size_t chunks;
    std::uint64_t check;
};
inline constexpr std::array<Spec, 4U> specs{{
    {Pattern::solid, 1U, UINT64_C(0x7f59e7ab325f2325)},
    {Pattern::pair, 2U, UINT64_C(0x46756a7d7f771785)},
    {Pattern::mixed, 3U, UINT64_C(0x135f15c00355b82d)},
    {Pattern::replacement, 3U, UINT64_C(0xd85d38ee1b54d5b1)},
}};

[[nodiscard]] constexpr Octet mix(std::uint32_t index, std::uint32_t salt) noexcept {
    auto x = index ^ salt;
    x ^= x >> 16U;
    x *= UINT32_C(0x7feb352d);
    x ^= x >> 15U;
    x *= UINT32_C(0x846ca68b);
    x ^= x >> 16U;
    return static_cast<Octet>(x & UINT32_C(0xff));
}

[[nodiscard]] constexpr Octet paired(std::size_t index) noexcept {
    const auto p = index / page;
    const auto offset = index % page;
    const auto shared = static_cast<std::uint32_t>((p / 2U) * page + offset);
    auto value = mix(shared, UINT32_C(0x83a96e17));
    if (p % 2U != 0U && offset == 37U) value = static_cast<Octet>(value ^ 0x9bU);
    if (p % 2U != 0U && offset == 197U) value = static_cast<Octet>(value ^ 0x62U);
    return value;
}

// Only the fixed admitted synthetic range [0, source_cap); no data input.
[[nodiscard]] constexpr Octet expected_byte(Pattern kind, std::size_t index) noexcept {
    if (kind == Pattern::solid) return 0x37U;
    if (kind == Pattern::pair) return paired(index);
    const auto region = index / chunk;
    auto value = region == 0U ? mix(static_cast<std::uint32_t>(index), UINT32_C(0x41c6ce57))
        : region == 1U ? static_cast<Octet>(((index % 37U) * 13U + (index / 37U) % 5U) & 0xffU)
        : paired(index);
    if (kind == Pattern::replacement && index % page == 101U)
        value = static_cast<Octet>(value ^ 0x5dU);
    return value;
}

[[nodiscard]] inline std::uint64_t receipt_check(View bytes) noexcept {
    // Non-security deterministic FNV-1a, not authenticity or a digest substitute.
    std::uint64_t state = UINT64_C(0xcbf29ce484222325);
    for (const auto value : bytes) {
        state ^= static_cast<std::uint64_t>(value);
        state *= UINT64_C(0x100000001b3);
    }
    return state;
}

[[nodiscard]] constexpr bool known_spec(Spec spec) noexcept {
    return std::any_of(specs.begin(), specs.end(), [spec](Spec known) {
        return known.pattern == spec.pattern && known.chunks == spec.chunks && known.check == spec.check;
    });
}

[[nodiscard]] inline bool source_exact(View source, Spec spec) noexcept {
    if (!known_spec(spec) || source.size() != spec.chunks * chunk || receipt_check(source) != spec.check)
        return false;
    for (std::size_t i = 0U; i < source.size(); ++i)
        if (source[i] != expected_byte(spec.pattern, i)) return false;
    return true;
}

[[nodiscard]] inline std::vector<Octet> make_source(Spec spec) {
    if (!known_spec(spec)) return {};
    std::vector<Octet> source(spec.chunks * chunk);
    if (source.capacity() > source_cap) return {};
    for (std::size_t i = 0U; i < source.size(); ++i)
        source[i] = expected_byte(spec.pattern, i);
    return source;
}

struct Metrics {
    Pattern pattern{};
    std::size_t chunks{}, logical{}, object_bytes{}, record_capacity{}, retained{};
    std::size_t saved{}, overhead{};
    std::uint64_t fixture_check{};
};
enum class State : std::uint8_t { hold, cancelled, passed };
enum class Cause : std::uint8_t { none, abi, allocation, source, status, charge,
                                  output, count, cancelled, unexpected };
struct Result {
    State state{State::hold};
    Cause cause{Cause::unexpected};
    std::array<Metrics, 4U> rows{};
    std::size_t published_rows{}, read_calls{}, read_bytes{}, refusals{}, checkpoints{};
};
static_assert(sizeof(Result) <= result_cap);

struct Cancel {
    // Optional future process-local flag. Producer never touches the Arena.
    // A non-null flag must remain live through the synchronous self_test call.
    // The test ordinal only requests cancellation at a safe checkpoint.
    const std::atomic_bool* requested{};
    std::size_t stop_at{};
};

namespace detail {

struct Progress {
    Cancel cancel;
    Result draft{};
    Cause cause{Cause::none};

    [[nodiscard]] bool checkpoint() noexcept {
        if (cause != Cause::none) return false;
        if (draft.checkpoints >= 512U) {
            cause = Cause::count;
            return false;
        }
        ++draft.checkpoints;
        if ((cancel.stop_at != 0U && draft.checkpoints == cancel.stop_at) ||
            (cancel.requested != nullptr && cancel.requested->load(std::memory_order_acquire))) {
            cause = Cause::cancelled;
            return false;
        }
        return true;
    }

    [[nodiscard]] bool need(bool value, Cause failure) noexcept {
        if (!value && cause == Cause::none) cause = failure;
        return value;
    }

    [[nodiscard]] Result refused() const noexcept {
        // Do not export partial result rows, read counts or candidate charges.
        Result result{};
        result.state = cause == Cause::cancelled ? State::cancelled : State::hold;
        result.cause = cause == Cause::none ? Cause::unexpected : cause;
        return result;
    }
};

[[nodiscard]] inline bool same_charge(const Arena::Charge& a, const Arena::Charge& b) noexcept {
    return a.valid == b.valid && a.ready == b.ready && a.chunks == b.chunks &&
        a.logical_size == b.logical_size && a.object_bytes == b.object_bytes &&
        a.record_capacity_bytes == b.record_capacity_bytes && a.retained_bytes == b.retained_bytes;
}

[[nodiscard]] inline bool valid_charge(const Arena::Charge& c, Spec spec) noexcept {
    const auto objects = sizeof(Arena) + spec.chunks * sizeof(Arena::Chunk);
    return c.valid && c.ready && c.chunks == spec.chunks &&
        c.logical_size == spec.chunks * chunk && c.object_bytes == objects &&
        c.record_capacity_bytes > 0U && objects < retained_exclusive &&
        c.record_capacity_bytes < retained_exclusive - objects &&
        c.retained_bytes == objects + c.record_capacity_bytes;
}

[[nodiscard]] inline bool save(Progress& p, const Arena& arena, Spec spec) noexcept {
    const auto c = arena.charge();
    if (!p.need(valid_charge(c, spec), Cause::charge) ||
        !p.need(p.draft.published_rows < p.draft.rows.size(), Cause::count))
        return false;
    const auto saved = c.logical_size > c.retained_bytes ? c.logical_size - c.retained_bytes : 0U;
    const auto overhead = c.retained_bytes > c.logical_size ? c.retained_bytes - c.logical_size : 0U;
    p.draft.rows[p.draft.published_rows++] =
        {spec.pattern, spec.chunks, c.logical_size, c.object_bytes,
         c.record_capacity_bytes, c.retained_bytes, saved, overhead, spec.check};
    return true;
}

inline constexpr Octet canary = 0xa7U;

[[nodiscard]] inline bool untouched(View view) noexcept {
    return std::all_of(view.begin(), view.end(), [](Octet value) { return value == canary; });
}

[[nodiscard]] inline bool cold_part(Progress& p, const Arena& arena, Spec spec,
                                    std::size_t offset, std::size_t extent,
                                    Arena::ReadScratch& read, Output outward) noexcept {
    if (!p.checkpoint()) return false;
    const auto total = spec.chunks * chunk;
    if (!p.need(extent > 0U && extent <= chunk && offset < total &&
                extent <= total - offset && outward.size() == outward_bytes, Cause::count))
        return false;
    std::fill(outward.begin(), outward.end(), canary);
    const auto selected = outward.subspan(1U, extent);
    if (!p.need(arena.read_into(offset, selected, read, Arena::named_read_scratch_bytes())
                == Status::restored, Cause::status))
        return false;
    if (!p.need(outward.front() == canary && untouched(View{outward}.subspan(extent + 1U)),
                Cause::output))
        return false;
    for (std::size_t i = 0U; i < extent; ++i)
        if (!p.need(selected[i] == expected_byte(spec.pattern, offset + i), Cause::output))
            return false;
    if (!p.need(p.draft.read_calls < 42U && p.draft.read_bytes <= 2228232U - extent,
                Cause::count))
        return false;
    ++p.draft.read_calls;
    p.draft.read_bytes += extent;
    return p.checkpoint();
}

[[nodiscard]] inline bool cold_all(Progress& p, const Arena& arena, Spec spec,
                                   Arena::ReadScratch& read, Output outward) noexcept {
    if (!p.need(valid_charge(arena.charge(), spec), Cause::charge)) return false;
    for (std::size_t i = spec.chunks; i > 0U; --i)
        if (!cold_part(p, arena, spec, (i - 1U) * chunk, chunk, read, outward)) return false;
    for (std::size_t i = 1U; i < spec.chunks; ++i)
        if (!cold_part(p, arena, spec, i * chunk - 13U, chunk, read, outward)) return false;
    return cold_part(p, arena, spec, spec.chunks * chunk - 1U, 1U, read, outward);
}

[[nodiscard]] inline bool read_refusal(Progress& p, const Arena& arena, std::size_t offset,
                                      std::size_t extent, std::size_t budget, Status expected,
                                      Arena::ReadScratch& read, Output outward) noexcept {
    if (!p.checkpoint()) return false;
    if (!p.need(outward.size() == outward_bytes && extent <= chunk, Cause::count)) return false;
    const auto prior = arena.charge();
    std::fill(outward.begin(), outward.end(), canary);
    if (!p.need(arena.read_into(offset, outward.subspan(1U, extent), read, budget) == expected,
                Cause::status) ||
        !p.need(untouched(outward), Cause::output) ||
        !p.need(same_charge(arena.charge(), prior), Cause::charge) ||
        !p.need(p.draft.refusals < 8U, Cause::count))
        return false;
    ++p.draft.refusals;
    return p.checkpoint();
}

[[nodiscard]] inline bool put_refusal(Progress& p, Arena& arena, View source, Spec spec,
                                     View selected, std::size_t quota, std::size_t scratch,
                                     std::size_t stage, Status expected,
                                     Arena::WriteScratch& write) noexcept {
    if (!p.checkpoint()) return false;
    const auto prior = arena.charge();
    if (!p.need(arena.put_all_below(selected, write, quota, scratch, stage) == expected,
                Cause::status) ||
        !p.need(same_charge(arena.charge(), prior), Cause::charge) ||
        !p.need(source_exact(source, spec), Cause::source) ||
        !p.need(p.draft.refusals < 8U, Cause::count))
        return false;
    ++p.draft.refusals;
    return p.checkpoint();
}

[[nodiscard]] inline bool store(Progress& p, Arena& arena, std::vector<Octet>& source,
                                Spec spec, Arena::WriteScratch& write) noexcept {
    if (!p.need(source_exact(source, spec), Cause::source) || !p.checkpoint())
        return false;
    if (!p.need(arena.put_all_below(source, write, retained_exclusive,
                                   Arena::named_write_scratch_bytes(), stage_limit)
                == Status::stored, Cause::status) ||
        !p.need(source_exact(source, spec), Cause::source) ||
        !p.need(valid_charge(arena.charge(), spec), Cause::charge))
        return false;
    // Release the caller's raw allocation before the first full cold restore.
    // This does not claim release of physical memory or allocator internals.
    std::vector<Octet>{}.swap(source);
    return p.checkpoint();
}

[[nodiscard]] inline bool replacement(Progress& p, Arena& arena, Arena::WriteScratch& write,
                                      Arena::ReadScratch& read, Output outward) {
    if (!p.checkpoint()) return false;
    auto next = make_source(specs[3]);
    if (!p.need(source_exact(next, specs[3]), Cause::source)) return false;
    const auto old = arena.charge();
    const auto floor = Arena::minimum_named_stage_bytes(old.retained_bytes, specs[3].chunks);
    if (!p.need(floor && *floor > 0U && *floor <= stage_limit, Cause::charge))
        return false;
    for (const auto kind : {Status::quota, Status::staging_quota, Status::scratch_quota}) {
        const auto quota = kind == Status::quota ? old.object_bytes : retained_exclusive;
        const auto scratch = kind == Status::scratch_quota ? Arena::named_write_scratch_bytes() - 1U
                                                          : Arena::named_write_scratch_bytes();
        const auto stage = kind == Status::staging_quota ? *floor - 1U : stage_limit;
        if (!put_refusal(p, arena, next, specs[3], next, quota, scratch, stage, kind, write) ||
            !cold_all(p, arena, specs[2], read, outward))
            return false;
    }
    if (!read_refusal(p, arena, old.logical_size, 1U, Arena::named_read_scratch_bytes(),
                      Status::extent, read, outward) ||
        !read_refusal(p, arena, 0U, 0U, Arena::named_read_scratch_bytes(),
                      Status::extent, read, outward) ||
        !read_refusal(p, arena, 0U, 1U, Arena::named_read_scratch_bytes() - 1U,
                      Status::scratch_quota, read, outward) ||
        !cold_all(p, arena, specs[2], read, outward))
        return false;
    return store(p, arena, next, specs[3], write) &&
        cold_all(p, arena, specs[3], read, outward) && save(p, arena, specs[3]);
}

} // namespace detail

[[nodiscard]] inline Result self_test(Cancel cancel = {}) noexcept {
    detail::Progress p{cancel, {}, Cause::none};
    if (!p.checkpoint()) return p.refused();
    if (!p.need(Arena::named_write_scratch_bytes() <= scratch_cap &&
                Arena::named_read_scratch_bytes() <= scratch_cap, Cause::abi))
        return p.refused();
    try {
        auto write = std::make_unique<Arena::WriteScratch>();
        auto read = std::make_unique<Arena::ReadScratch>();
        std::vector<Octet> outward(outward_bytes);
        if (!p.need(outward.capacity() <= outward_bytes, Cause::allocation)) return p.refused();
        for (std::size_t n = 0U; n < 3U; ++n) {
            if (!p.checkpoint()) return p.refused();
            Arena arena;
            auto source = make_source(specs[n]);
            if (!p.need(source_exact(source, specs[n]), Cause::source)) return p.refused();
            if (n == 0U) {
                if (!detail::read_refusal(p, arena, 0U, chunk, Arena::named_read_scratch_bytes(),
                                          Status::uninitialized, *read, outward) ||
                    !detail::put_refusal(p, arena, source, specs[n], View{source}.first(chunk - 1U),
                                         retained_exclusive, Arena::named_write_scratch_bytes(),
                                         stage_limit, Status::extent, *write))
                    return p.refused();
            }
            if (!detail::store(p, arena, source, specs[n], *write) ||
                !detail::cold_all(p, arena, specs[n], *read, outward) ||
                !detail::save(p, arena, specs[n]))
                return p.refused();
            if (n == 2U && !detail::replacement(p, arena, *write, *read, outward))
                return p.refused();
        }
    } catch (const std::bad_alloc&) {
        p.cause = Cause::allocation;
        return p.refused();
    } catch (...) {
        p.cause = Cause::unexpected;
        return p.refused();
    }
    if (!p.need(p.draft.published_rows == 4U && p.draft.read_calls == 42U &&
                p.draft.read_bytes == 2228232U && p.draft.refusals == 8U, Cause::count) ||
        !p.checkpoint())
        return p.refused();
    p.draft.state = State::passed;
    p.draft.cause = Cause::none;
    return p.draft;
}

} // namespace flitzram::experimental::private_cpu
