// Original R7 host resource and descriptor arithmetic. Portable, no device API.
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace flitz::research::tile_dispatch_ledger {

using U32 = std::uint32_t;
using U64 = std::uint64_t;

inline constexpr U32 resource_count = 21;
inline constexpr U32 default_count = 14;
inline constexpr U32 view_count = 29;
inline constexpr U64 max_named_bytes = 4072180;
inline constexpr U64 max_committed_charge = 64u * 1024u * 1024u;

enum class Role : U32 {
    input_order, rank_values, lane_digit, lane_before, tile_histogram, tile_status,
    tile_before, bin_total, bin_status, bin_base, base_status, output_order,
    destination_by_input, scatter_status, upload_inputs, upload_sentinel,
    read_stage1, read_stage2, read_stage3, read_stage4, read_inputs, none
};

enum class Heap : U32 { device, upload, readback };

struct Resource {
    Role role{Role::none};
    Heap heap{Heap::device};
    U64 bytes{};
    bool unordered_access{};
    constexpr bool operator==(const Resource&) const = default;
};

struct Segment {
    Role role{Role::none};
    U64 offset{};
    U64 bytes{};
    constexpr bool operator==(const Segment&) const = default;
};

struct Stage {
    U32 groups{}, srv_base{}, srv_count{}, uav_base{}, uav_count{};
    std::array<Role, 11> srvs{};
    std::array<Role, 4> uavs{};
    Role readback{Role::none};
    std::array<Segment, 4> copy{};
    constexpr bool operator==(const Stage&) const = default;
};

struct Plan {
    U32 ordinals{}, lanes{}, tiles{}, table_entries{}, scan_pad{};
    U64 core_named_bytes{}, resource_bytes{}, named_bytes{}, group_shared_bytes{};
    std::array<Resource, resource_count> buffers{};
    std::array<Stage, 4> stages{};
    std::array<Segment, 2> inputs{};
    constexpr bool operator==(const Plan&) const = default;
};

enum class Status : U32 {
    admitted, profile, named_budget, role_geometry, control_geometry,
    descriptor_geometry, descriptor_overflow, allocation_geometry, allocation_budget
};

struct Receipt {
    Status status{Status::profile};
    Plan plan{};
};

constexpr U32 index(Role role) noexcept {
    return static_cast<U32>(role);
}

constexpr bool valid_role(Role role) noexcept {
    return index(role) < resource_count;
}

constexpr bool add(U64 a, U64 b, U64& out) noexcept {
    if (b > std::numeric_limits<U64>::max() - a) {
        return false;
    }
    out = a + b;
    return true;
}

constexpr bool multiply(U64 a, U64 b, U64& out) noexcept {
    if (a != 0u && b > std::numeric_limits<U64>::max() / a) {
        return false;
    }
    out = a * b;
    return true;
}

namespace detail {

constexpr U64 bytes_for(U32 words) noexcept {
    // All callers derive at most 139795 words from the admitted profile.
    return U64{words} * 4u;
}

template <std::size_t N>
constexpr void fill(std::array<Role, N>& dst, std::span<const Role> src) noexcept {
    dst.fill(Role::none);
    for (std::size_t i = 0; i < src.size(); ++i) {
        dst[i] = src[i];
    }
}

constexpr bool set_stage(Plan& p, U32 stage, U32 groups, U32& next,
                         std::span<const Role> srvs, std::span<const Role> uavs,
                         Role readback) noexcept {
    if (stage >= p.stages.size() || srvs.empty() || srvs.size() > 11u ||
        uavs.empty() || uavs.size() > 4u || !valid_role(readback) ||
        p.buffers[index(readback)].heap != Heap::readback ||
        next > view_count || srvs.size() + uavs.size() > view_count - next) {
        return false;
    }
    Stage s{};
    s.groups = groups;
    s.srv_base = next;
    s.srv_count = static_cast<U32>(srvs.size());
    next += s.srv_count;
    s.uav_base = next;
    s.uav_count = static_cast<U32>(uavs.size());
    next += s.uav_count;
    s.readback = readback;
    fill(s.srvs, srvs);
    fill(s.uavs, uavs);
    std::array<bool, default_count> used{};
    for (Role role : srvs) {
        if (index(role) >= default_count || used[index(role)] ||
            p.buffers[index(role)].heap != Heap::device) {
            return false;
        }
        used[index(role)] = true;
    }
    U64 at = 0;
    for (std::size_t i = 0; i < uavs.size(); ++i) {
        const Role role = uavs[i];
        if (index(role) >= default_count || used[index(role)] ||
            p.buffers[index(role)].heap != Heap::device ||
            !p.buffers[index(role)].unordered_access) {
            return false;
        }
        used[index(role)] = true;
        const U64 bytes = p.buffers[index(role)].bytes;
        s.copy[i] = {role, at, bytes};
        if (!add(at, bytes, at)) {
            return false;
        }
    }
    if (at != p.buffers[index(readback)].bytes) {
        return false;
    }
    p.stages[stage] = s;
    return true;
}

}  // namespace detail

constexpr Receipt make_plan(U32 n, U32 lanes, U64 budget = max_named_bytes) noexcept {
    using namespace detail;
    using R = Role;
    const auto fail = [](Status status) constexpr { return Receipt{status, {}}; };
    if (n == 0u || n > 65537u || (lanes != 128u && lanes != 256u)) {
        return fail(Status::profile);
    }
    Plan p{};
    p.ordinals = n;
    p.lanes = lanes;
    p.tiles = n / lanes + (n % lanes != 0u ? 1u : 0u);
    p.table_entries = 16u * p.tiles;
    p.scan_pad = lanes == 128u ? 1024u : 512u;
    if (p.tiles > p.scan_pad) {
        return fail(Status::profile);
    }
    const U32 t = p.tiles;
    const U32 e = p.table_entries;
    const auto set = [&](Role role, Heap heap, U32 words, bool uav = false) constexpr {
        p.buffers[index(role)] = {role, heap, bytes_for(words), uav};
    };
    set(R::input_order, Heap::device, n);
    set(R::rank_values, Heap::device, n);
    set(R::lane_digit, Heap::device, n, true);
    set(R::lane_before, Heap::device, n, true);
    set(R::tile_histogram, Heap::device, e, true);
    set(R::tile_status, Heap::device, t, true);
    set(R::tile_before, Heap::device, e, true);
    set(R::bin_total, Heap::device, 16u, true);
    set(R::bin_status, Heap::device, 16u, true);
    set(R::bin_base, Heap::device, 16u, true);
    set(R::base_status, Heap::device, 1u, true);
    set(R::output_order, Heap::device, n, true);
    set(R::destination_by_input, Heap::device, n, true);
    set(R::scatter_status, Heap::device, t, true);
    set(R::upload_inputs, Heap::upload, 2u * n);
    set(R::upload_sentinel, Heap::upload, std::max({n, e, t, 16u}));
    set(R::read_stage1, Heap::readback, 2u * n + e + t);
    set(R::read_stage2, Heap::readback, e + 32u);
    set(R::read_stage3, Heap::readback, 17u);
    set(R::read_stage4, Heap::readback, 2u * n + t);
    set(R::read_inputs, Heap::readback, 2u * n);

    // Independent named totals: 32 bytes root constants have no buffer
    // allocation. All DEFAULT output/status buffers fit the sentinel upload.
    p.named_bytes = 32u;
    p.core_named_bytes = 32u;
    for (U32 i = 0; i < resource_count; ++i) {
        const auto& b = p.buffers[i];
        if (index(b.role) != i || b.bytes == 0u || b.bytes % 4u != 0u ||
            !add(p.resource_bytes, b.bytes, p.resource_bytes) ||
            !add(p.named_bytes, b.bytes, p.named_bytes)) {
            return fail(Status::role_geometry);
        }
        if (i < default_count &&
            (!add(p.core_named_bytes, b.bytes, p.core_named_bytes) ||
             (b.unordered_access && b.bytes > p.buffers[index(R::upload_sentinel)].bytes))) {
            return fail(Status::role_geometry);
        }
    }
    p.group_shared_bytes = bytes_for(p.scan_pad + lanes + 49u);
    if (p.named_bytes > max_named_bytes || p.named_bytes > budget) {
        return fail(Status::named_budget);
    }

    constexpr std::array s1{R::input_order, R::rank_values};
    constexpr std::array u1{R::lane_digit, R::lane_before, R::tile_histogram, R::tile_status};
    constexpr std::array s2{R::tile_histogram, R::tile_status};
    constexpr std::array u2{R::tile_before, R::bin_total, R::bin_status};
    constexpr std::array s3{R::bin_total, R::bin_status};
    constexpr std::array u3{R::bin_base, R::base_status};
    constexpr std::array s4{R::input_order, R::rank_values, R::lane_digit, R::lane_before,
                            R::tile_histogram, R::tile_before, R::bin_total, R::bin_base,
                            R::tile_status, R::bin_status, R::base_status};
    constexpr std::array u4{R::output_order, R::destination_by_input, R::scatter_status};
    U32 next = 0;
    if (!set_stage(p, 0u, t, next, s1, u1, R::read_stage1) ||
        !set_stage(p, 1u, 16u, next, s2, u2, R::read_stage2) ||
        !set_stage(p, 2u, 1u, next, s3, u3, R::read_stage3) ||
        !set_stage(p, 3u, t, next, s4, u4, R::read_stage4) || next != view_count) {
        return fail(Status::role_geometry);
    }
    // Both the input upload and fifth readback use rank then order.
    p.inputs = {{{R::rank_values, 0u, bytes_for(n)},
                 {R::input_order, bytes_for(n), bytes_for(n)}}};
    return {Status::admitted, p};
}

constexpr bool canonical(const Plan& p) noexcept {
    const auto r = make_plan(p.ordinals, p.lanes);
    return r.status == Status::admitted && p == r.plan;
}

struct Control {
    Status status{Status::control_geometry};
    std::array<U32, 8> words{};
};

constexpr Control constants(const Plan& p, U32 offset, U32 shift) noexcept {
    if (!canonical(p) || offset >= p.ordinals || shift > 16u || shift % 4u != 0u) {
        return {};
    }
    return {Status::admitted, {p.ordinals, p.tiles, offset, shift, p.table_entries,
                               p.lanes, 0u, 0u}};
}

struct Descriptor {
    Status status{Status::descriptor_geometry};
    U64 cpu{}, gpu{};
};

constexpr Descriptor descriptor(U64 cpu_base, U64 gpu_base, U32 increment,
                                U32 slot, U64 cpu_pointer_max) noexcept {
    if (cpu_base == 0u || gpu_base == 0u || increment == 0u ||
        slot >= view_count || cpu_base > cpu_pointer_max) {
        return {};
    }
    U64 offset = 0, cpu = 0, gpu = 0;
    if (!multiply(increment, slot, offset) || !add(cpu_base, offset, cpu) ||
        !add(gpu_base, offset, gpu) || cpu > cpu_pointer_max) {
        return {Status::descriptor_overflow, 0u, 0u};
    }
    return {Status::admitted, cpu, gpu};
}

// Observations returned by GetResourceAllocationInfo are separate from logical
// extent and do not establish physical memory, residency or driver overhead.
struct Allocation {
    U64 bytes{}, alignment{};
};

struct Charge {
    Status status{Status::allocation_geometry};
    U64 total{};
};

constexpr Charge committed_charge(const Plan& p,
                                  const std::array<Allocation, resource_count>& rows,
                                  U64 cap = max_committed_charge) noexcept {
    if (!canonical(p)) {
        return {};
    }
    U64 total = 0;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto& a = rows[i];
        if (a.alignment == 0u || (a.alignment & (a.alignment - 1u)) != 0u ||
            a.bytes < p.buffers[i].bytes || a.bytes % a.alignment != 0u ||
            a.bytes == std::numeric_limits<U64>::max() || !add(total, a.bytes, total)) {
            return {};
        }
    }
    if (total > max_committed_charge || total > cap) {
        return {Status::allocation_budget, 0u};
    }
    return {Status::admitted, total};
}

}  // namespace flitz::research::tile_dispatch_ledger
