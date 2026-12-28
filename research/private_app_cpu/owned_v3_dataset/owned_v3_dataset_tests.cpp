// Original fixed independent synthetic DatasetV3 directed controls.
// No corpus, physical residency, device, system-wide/default/Store claim.
#include "owned_v3_dataset_api.hpp"
#include "../owned_clean_phrase/owned_v2_sha256.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory>
#include <source_location>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {
namespace v = flitz::research::app_owned_v3;
namespace d = flitz::research::app_owned_v2::digest;
using DS = v::DatasetStatus;
using Bytes = std::vector<v::Byte>;
constexpr std::size_t fixed_count = 9U, logical = 528385U, chunk = 65536U;
std::size_t checks{}, refused{}, reads{}, compared{}, old_reads{}, phase{};
void check(bool good, const std::source_location where = std::source_location::current()) {
    ++checks;
    if (!good) {
        std::cerr << "V3_DATASET_CHECK phase=" << phase << " line=" << where.line() << " ordinal=" << checks << '\n';
        throw std::runtime_error("V3 dataset directed fixture mismatch");
    }
}
std::string hash(v::View source) {
    // Test-only larger source-role digest using previously qualified original
    // SHA block recurrence; the bounded production per-block digest unchanged.
    check(source.size() <= 16U * 1024U * 1024U);
    const auto input = std::as_bytes(source);
    d::detail::Hash state{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                          0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    std::size_t pos = 0U;
    while (input.size() - pos >= 64U) {
        d::detail::sha_block(state, std::span<const std::byte, 64U>{input.data() + pos, 64U});
        pos += 64U;
    }
    std::array<std::byte, 128U> last{};
    const auto remain = input.size() - pos;
    std::ranges::copy(input.subspan(pos), last.begin());
    last[remain] = std::byte{0x80U};
    const auto extent = remain <= 55U ? 64U : 128U;
    const auto bits = static_cast<std::uint64_t>(input.size()) * 8U;
    for (unsigned j = 0U; j < 8U; ++j)
        last[extent - 1U - j] = static_cast<std::byte>((bits >> (8U * j)) & 255U);
    d::detail::sha_block(state, std::span<const std::byte, 64U>{last.data(), 64U});
    if (extent == 128U)
        d::detail::sha_block(state, std::span<const std::byte, 64U>{last.data() + 64U, 64U});
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (auto x : state)
        for (unsigned j = 8U; j != 0U; --j)
            out.push_back(digits[(x >> (4U * (j - 1U))) & 15U]);
    return out;
}
struct Fixture {
    std::size_t n;
    unsigned kind;
    std::uint32_t seed;
    std::string_view sha;
};
constexpr std::array<Fixture, 11U> fixtures{
    {{65536U, 0U, 309869205U, "e084145a5fef3368f6506b52042ef81ff449732685ade6e1049b26e21592a5c5"},
     {65536U, 1U, 2588067603U, "ba4b540aeba47e8a30148c2decf83b6e78865f4ab347ce0182dfe5a14d189383"},
     {65536U, 2U, 1747041869U, "1dd225b28c3d338a16aa36942e8cad01d4e06f0f9962269cbc3eb6902f299486"},
     {65536U, 3U, 1051687349U, "e259ce01a88bb187d6903ed1a7d24099a868f4e0a4661154c2d7719b0837eff8"},
     {65536U, 4U, 1346994131U, "a319369d24c9997170e2b58f6ff1f2a2036519ef9a3a6d52666730e187e5eb35"},
     {65536U, 5U, 2352145691U, "695565e67f29cf72450965dffeb63156f36795f914c3a58ac49ac56f44c038d3"},
     {65536U, 6U, 706058447U, "31c7bc1e6a2628f14ed19822993569d813cf659cb51ad62e856fcaa250fb3474"},
     {65536U, 7U, 4086055319U, "af2561175deb7ff2ff16c63016055f4d3b637751778c2a15b88f8f9ef17df1b9"},
     {4097U, 8U, 2097303995U, "5af300b6ccda93e7723d802a82eebb97f537fde1d7d5e3aaf1cd5f36a5d38192"},
     {1025U, 8U, 3091141129U, "848650fd9f84171b55b3aa6125f91369926f20140f020599deb2b7a468a4d4f1"},
     {257U, 0U, 1100633053U, "f2d6600f02979fe77ab0b167ac51b0016a8912a9b6cc0f93790bf862deb29030"}}};
constexpr std::string_view whole_sha = "a4ad0bc6ce41a347f78a1b79903312a9d6195996353fe2b2b9f3aaec8cd8191d";
struct Slice {
    std::size_t offset, count;
    std::string_view sha;
};
constexpr std::array<Slice, 7U> slices{
    {{0U, 1U, "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"},
     {65535U, 3U, "8cb57e13ee5a52a2c5f7a121b29997a40182eb88a128446b8f6d2192ef2e505c"},
     {65553U, 4096U, "97b0696a0f9c08b2623a77fbc29a452697838c74d2d3e6be13ce3d9da22db508"},
     {131056U, 32U, "bd853e72cfb5c4241be9957eb049b88ddd669a23d2227e1d0a6c5a63ddfd1232"},
     {32768U, 131097U, "4d82a434964866a985cc5c9b663421afdb9f0d3fae1d5ad6df7b91ea5dd8d290"},
     {524281U, 16U, "78cb6e42aff382d8fd82ced3116dd81de86dc4a91f9c707cd6eb6c646094b3f2"},
     {528384U, 1U, "dbc1b4c900ffe48d575b5da5c638040125f65db0fe3e24494b76ea986457d986"}}};
std::uint32_t next(std::uint32_t& x) {
    x ^= x << 13U;
    x ^= x >> 17U;
    x ^= x << 5U;
    return x;
}
Bytes make(const Fixture& f) {
    auto state = f.seed;
    std::array<v::Byte, 1024U> motif{};
    for (auto& b : motif)
        b = static_cast<v::Byte>(next(state) & 255U);
    Bytes out(f.n);
    for (std::size_t i = 0U; i < f.n; ++i) {
        std::size_t n = 0U;
        switch (f.kind) {
        case 0U:
            n = ((i % 19U) * 11U) ^ ((i % 4093U == 17U) ? i / 4096U : 0U);
            break;
        case 1U:
            n = next(state);
            break;
        case 2U:
            n = (static_cast<std::uint32_t>(i / 4U) + f.seed) >> static_cast<unsigned>((i % 4U) * 8U);
            break;
        case 3U:
            n = static_cast<std::size_t>(motif[i % 1024U]) ^ ((i % 1024U == 3U) ? i / 1024U : 0U);
            break;
        case 4U:
            n = i % 128U == 29U ? next(state) : 0U;
            break;
        case 5U:
            n = i < f.n / 4U ? next(state) : static_cast<std::size_t>(motif[(i % 73U) + (i / 512U) % 7U * 73U]);
            break;
        case 6U:
            n = (((i / 53U) % 13U) * 19U) ^ (((i / 32U) % 2U) * 128U);
            break;
        case 7U:
            n = static_cast<std::size_t>(motif[i % 127U]) + ((i % 127U == 11U) ? (i / 127U) % 17U : 0U);
            break;
        case 8U:
            n = i % 61U == 31U ? next(state) : static_cast<std::size_t>(motif[(i % 101U) + (i / 256U) % 5U * 101U]);
            break;
        default:
            throw std::runtime_error("fixed dataset fixture kind");
        }
        out[i] = static_cast<v::Byte>(n & 255U);
    }
    check(hash(out) == f.sha);
    return out;
}
v::DatasetLimits all_limits(const v::DatasetCapacities& c) {
    return {c.max_retained_exclusive, c.max_named_stage, c.max_named_scratch};
}
v::DatasetReadLimits read_limits(const v::DatasetCapacities& c) {
    return {c.max_named_stage, c.max_named_scratch};
}
std::unique_ptr<v::DatasetV3> create(const v::DatasetCapacities& c) {
    auto result = v::DatasetV3::create(c.max_retained_exclusive);
    check(result.status == DS::created && result.owner);
    return std::move(result.owner);
}
v::DatasetTicket open(v::DatasetV3& owner, std::uint64_t gen, std::size_t n, v::DatasetLimits limits,
                      const std::atomic_bool& stop, v::Policy policy) {
    const auto result = owner.begin(gen, n, limits, stop, policy);
    check(result.status == DS::opened && result.ticket);
    return *result.ticket;
}
bool selected_same(const v::DatasetInfo& a, const v::DatasetInfo& b) {
    return a.status == DS::observed && b.status == DS::observed && a.ready == b.ready && a.closed == b.closed &&
           a.generation == b.generation && a.logical == b.logical && a.chunks == b.chunks &&
           a.selected_named == b.selected_named;
}
void verify_small(const v::DatasetV3& owner, std::uint64_t gen, v::View source, const v::DatasetCapacities& c,
                  const std::atomic_bool& stop) {
    const auto before = owner.observe();
    Bytes out(source.size(), 0x75U);
    check(owner.export_into(gen, out, read_limits(c), stop) == DS::exported && std::ranges::equal(out, source) &&
          owner.observe() == before);
    ++old_reads;
    compared += out.size();
}
void publish_one(v::DatasetV3& owner, std::uint64_t gen, v::View source, const v::DatasetCapacities& c,
                 const std::atomic_bool& stop) {
    const auto t = open(owner, gen, source.size(), all_limits(c), stop, v::Policy::tagged_optional);
    const auto row = owner.append(t, 0U, source, stop);
    check(row.status == DS::accepted && row.ordinal == 0U && row.logical == source.size() &&
          row.child.status == v::Status::stored);
    check(owner.commit(t, stop) == DS::published);
    const auto seen = owner.observe();
    check(seen.status == DS::observed && seen.ready && !seen.active && seen.generation == gen + 1U &&
          seen.selected_named == c.empty_retained + row.child.selected_named && seen.logical == source.size() &&
          seen.chunks == 1U);
}
struct Witness {
    std::array<v::DatasetAppend, fixed_count> rows{};
    std::size_t named{};
};
Witness publish_fixed(v::DatasetV3& owner, std::uint64_t gen, const v::DatasetCapacities& c,
                      const std::atomic_bool& stop, v::Policy policy, v::View committed_small = {}) {
    const auto old = owner.observe();
    const auto t = open(owner, gen, logical, all_limits(c), stop, policy);
    Witness result{};
    std::size_t pending = 0U;
    for (std::size_t i = 0U; i < fixed_count; ++i) {
        // Borrow only this immutable block. Its raw owner retires each iteration.
        const auto source = make(fixtures[i]);
        const auto before = owner.observe();
        check(selected_same(old, before) && before.active && before.accepted == i &&
              before.pending_chunks == fixed_count && before.pending_logical == logical &&
              before.pending_named == pending && before.occupied_named == before.selected_named + pending);
        const auto row = owner.append(t, i, source, stop);
        check(row.status == DS::accepted && row.ordinal == i && row.logical == source.size() &&
              row.child.status == v::Status::stored && row.child.selected_named <= row.child.incumbent_named);
        if (policy == v::Policy::deep_trial)
            check(row.child.deep_attempted && !row.child.deep_skipped);
        else
            check(!row.child.deep_attempted && !row.child.deep_skipped && !row.child.deep_offered);
        pending += row.child.selected_named;
        result.rows[i] = row;
        const auto after = owner.observe();
        check(selected_same(old, after) && after.active && after.accepted == i + 1U && after.pending_named == pending &&
              after.occupied_named == after.selected_named + pending);
        if (i == 0U && !committed_small.empty())
            verify_small(owner, gen, committed_small, c, stop);
    }
    check(owner.commit(t, stop) == DS::published);
    const auto final = owner.observe();
    result.named = c.empty_retained + pending;
    check(final.status == DS::observed && final.ready && !final.active && !final.closed &&
          final.generation == gen + 1U && final.logical == logical && final.chunks == fixed_count &&
          final.selected_named == result.named && final.pending_logical == 0U && final.pending_chunks == 0U &&
          final.accepted == 0U && final.pending_named == 0U && final.occupied_named == result.named);
    return result;
}
void compare_fixed_range(v::View got, std::size_t offset) {
    const auto end = offset + got.size(), first = offset / chunk, last = (end - 1U) / chunk;
    std::size_t checked = 0U;
    for (std::size_t i = first; i <= last; ++i) {
        const auto source = make(fixtures[i]);
        const auto start = i * chunk, from = (std::max)(offset, start), to = (std::min)(end, start + source.size());
        check(from < to && from - offset == checked &&
              std::ranges::equal(got.subspan(checked, to - from), v::View{source}.subspan(from - start, to - from)));
        checked += to - from;
    }
    check(checked == got.size());
}
void reads_fixed(const v::DatasetV3& owner, std::uint64_t gen, const v::DatasetCapacities& c,
                 const std::atomic_bool& stop) {
    const auto before = owner.observe();
    {
        Bytes full(logical, 0x71U);
        check(owner.export_into(gen, full, read_limits(c), stop) == DS::exported && hash(full) == whole_sha &&
              owner.observe() == before);
        compare_fixed_range(full, 0U);
        ++reads;
        compared += full.size();
    }
    for (const auto& part : slices) {
        Bytes out(part.count, 0x54U);
        check(owner.read_into(gen, part.offset, out, read_limits(c), stop) == DS::restored && hash(out) == part.sha &&
              owner.observe() == before);
        compare_fixed_range(out, part.offset);
        ++reads;
        compared += out.size();
    }
}
void create_controls(const v::DatasetCapacities& c, const std::atomic_bool& stop, v::View source) {
    check(v::DatasetV3::create(0U).status == DS::limits);
    ++refused;
    check(v::DatasetV3::create(c.max_retained_exclusive + 1U).status == DS::limits);
    ++refused;
    check(v::DatasetV3::create(c.empty_retained).status == DS::quota);
    ++refused;
    auto low = v::DatasetV3::create(c.empty_retained + 1U);
    check(low.status == DS::created && low.owner);
    const auto before = low.owner->observe();
    auto limits = all_limits(c);
    limits.retained_exclusive = c.empty_retained + 1U;
    check(low.owner->begin(0U, source.size(), limits, stop, v::Policy::incumbent_only).status == DS::quota &&
          low.owner->observe() == before);
    ++refused;
    publish_one(*low.owner, 0U, source, c, stop);
    verify_small(*low.owner, 1U, source, c, stop);
    check(low.owner->close(1U) == DS::closed);
}
void begin_controls(v::DatasetV3& owner, v::View source, const v::DatasetCapacities& c, std::atomic_bool& stop) {
    const auto before = owner.observe();
    const auto child = v::SessionV3::capacities();
    auto expect = [&](std::uint64_t g, std::size_t n, v::DatasetLimits l, v::Policy p, DS status) {
        const auto result = owner.begin(g, n, l, stop, p);
        check(result.status == status && !result.ticket && owner.observe() == before);
        ++refused;
    };
    expect(0U, source.size(), all_limits(c), v::Policy::deep_trial, DS::stale);
    expect(1U, 0U, all_limits(c), v::Policy::deep_trial, DS::extent);
    expect(1U, c.max_logical + 1U, all_limits(c), v::Policy::deep_trial, DS::extent);
    expect(1U, source.size(), all_limits(c), static_cast<v::Policy>(3U), DS::limits);
    auto l = all_limits(c);
    l.named_stage = 0U;
    expect(1U, source.size(), l, v::Policy::deep_trial, DS::limits);
    l = all_limits(c);
    l.retained_exclusive = c.empty_retained;
    expect(1U, source.size(), l, v::Policy::deep_trial, DS::quota);
    l = all_limits(c);
    l.named_stage = 1U;
    expect(1U, source.size(), l, v::Policy::deep_trial, DS::staging_quota);
    l = all_limits(c);
    l.named_scratch = c.outer_scratch + (std::max)(child.old_write_scratch, child.old_read_scratch) - 1U;
    expect(1U, source.size(), l, v::Policy::deep_trial, DS::scratch_quota);
    stop.store(true, std::memory_order_release);
    expect(1U, source.size(), all_limits(c), v::Policy::deep_trial, DS::cancelled);
    stop.store(false, std::memory_order_release);
    verify_small(owner, 1U, source, c, stop);
}
void foreign_controls(v::DatasetV3& owner, v::View source, const v::DatasetCapacities& c,
                      const std::atomic_bool& stop) {
    const auto old = owner.observe();
    auto stranger = create(c);
    const auto foreign_source = make(fixtures[10U]);
    const auto foreign = open(*stranger, 0U, foreign_source.size(), all_limits(c), stop, v::Policy::incumbent_only);
    check(stranger->append(foreign, 0U, foreign_source, stop).status == DS::accepted);
    const auto foreign_before = stranger->observe();
    const auto t = open(owner, 1U, source.size(), all_limits(c), stop, v::Policy::incumbent_only);
    const auto active = owner.observe();
    const auto busy = owner.begin(1U, source.size(), all_limits(c), stop, v::Policy::deep_trial);
    check(busy.status == DS::busy && !busy.ticket && owner.observe() == active);
    ++refused;
    check(owner.close(1U) == DS::busy && owner.observe() == active);
    ++refused;
    check(owner.append(foreign, 0U, source, stop).status == DS::stale && owner.observe() == active &&
          stranger->observe() == foreign_before);
    ++refused;
    check(owner.commit(foreign, stop) == DS::stale && owner.observe() == active);
    ++refused;
    check(owner.abort(foreign) == DS::stale && owner.observe() == active);
    ++refused;
    check(owner.abort(t) == DS::aborted && owner.observe() == old);
    check(owner.abort(t) == DS::stale && owner.observe() == old);
    ++refused;
    const auto next_ticket = open(owner, 1U, source.size(), all_limits(c), stop, v::Policy::incumbent_only);
    const auto next_state = owner.observe();
    check(owner.append(t, 0U, source, stop).status == DS::stale && owner.observe() == next_state);
    ++refused;
    check(owner.abort(next_ticket) == DS::aborted && owner.observe() == old);
    check(stranger->abort(foreign) == DS::aborted && stranger->close(0U) == DS::closed);
    verify_small(owner, 1U, source, c, stop);
}
void append_controls(v::DatasetV3& owner, v::View source, const v::DatasetCapacities& c, std::atomic_bool& stop) {
    const auto old = owner.observe();
    const auto child = v::SessionV3::capacities();
    {
        const auto t = open(owner, 1U, chunk + source.size(), all_limits(c), stop, v::Policy::incumbent_only);
        const auto first = make(fixtures.front());
        check(owner.append(t, 0U, first, stop).status == DS::accepted && owner.observe().accepted == 1U);
        check(owner.append(t, 0U, source, stop).status == DS::sequence && owner.observe() == old);
        ++refused;
        verify_small(owner, 1U, source, c, stop);
    }
    {
        const auto t = open(owner, 1U, source.size(), all_limits(c), stop, v::Policy::incumbent_only);
        check(owner.append(t, 0U, source.first(source.size() - 1U), stop).status == DS::extent &&
              owner.observe() == old);
        ++refused;
    }
    {
        const auto t = open(owner, 1U, source.size(), all_limits(c), stop, v::Policy::incumbent_only);
        stop.store(true, std::memory_order_release);
        check(owner.append(t, 0U, source, stop).status == DS::cancelled && owner.observe() == old);
        ++refused;
        stop.store(false, std::memory_order_release);
    }
    {
        const auto t = open(owner, 1U, 1U, all_limits(c), stop, v::Policy::incumbent_only);
        check(owner.append(t, 0U, v::View{reinterpret_cast<const v::Byte*>(&stop), 1U}, stop).status == DS::overlap &&
              owner.observe() == old);
        ++refused;
    }
    {
        const auto t = open(owner, 1U, 1U, all_limits(c), stop, v::Policy::incumbent_only);
        check(owner.append(t, 0U, v::View{reinterpret_cast<const v::Byte*>(&owner), 1U}, stop).status == DS::overlap &&
              owner.observe() == old);
        ++refused;
    }
    {
        auto l = all_limits(c);
        l.retained_exclusive = c.empty_retained + child.empty_retained + 1U;
        const auto t = open(owner, 1U, source.size(), l, stop, v::Policy::incumbent_only);
        check(owner.append(t, 0U, source, stop).status == DS::quota && owner.observe() == old);
        ++refused;
    }
    {
        auto l = all_limits(c);
        l.named_stage = old.selected_named + c.fixed_allowance + c.outer_scratch + child.empty_retained;
        const auto t = open(owner, 1U, source.size(), l, stop, v::Policy::incumbent_only);
        check(owner.append(t, 0U, source, stop).status == DS::staging_quota && owner.observe() == old);
        ++refused;
    }
    verify_small(owner, 1U, source, c, stop);
}
void commit_read_controls(v::DatasetV3& owner, v::View source, const v::DatasetCapacities& c, std::atomic_bool& stop) {
    const auto old = owner.observe();
    {
        const auto t = open(owner, 1U, source.size(), all_limits(c), stop, v::Policy::incumbent_only);
        check(owner.commit(t, stop) == DS::sequence && owner.observe() == old);
        ++refused;
    }
    {
        const auto t = open(owner, 1U, source.size(), all_limits(c), stop, v::Policy::incumbent_only);
        check(owner.append(t, 0U, source, stop).status == DS::accepted);
        stop.store(true, std::memory_order_release);
        check(owner.commit(t, stop) == DS::cancelled && owner.observe() == old);
        ++refused;
        stop.store(false, std::memory_order_release);
    }
    {
        const auto t = open(owner, 1U, source.size(), all_limits(c), stop, v::Policy::incumbent_only);
        check(owner.append(t, 0U, source, stop).status == DS::accepted);
        const auto active = owner.observe();
        check(selected_same(old, active) && active.pending_named > 0U &&
              active.occupied_named == old.selected_named + active.pending_named);
        Bytes out(source.size(), 0x35U);
        const auto untouched = out;
        // Exact old-only occupancy omits the pending owner; must refuse without
        // changing either selected data, candidate or caller output.
        const v::DatasetReadLimits too_small{old.selected_named + c.fixed_allowance + c.outer_scratch + out.size(),
                                             c.max_named_scratch};
        check(owner.export_into(1U, out, too_small, stop) == DS::staging_quota && out == untouched &&
              owner.observe() == active);
        ++refused;
        verify_small(owner, 1U, source, c, stop);
        check(owner.abort(t) == DS::aborted && owner.observe() == old);
    }
    verify_small(owner, 1U, source, c, stop);
}
void read_refusals(v::DatasetV3& owner, std::uint64_t gen, const v::DatasetCapacities& c, std::atomic_bool& stop) {
    const auto before = owner.observe();
    Bytes out(32U, 0x39U);
    const auto untouched = out;
    auto expect = [&](std::uint64_t g, std::size_t offset, v::Output dest, v::DatasetReadLimits l, DS status) {
        check(owner.read_into(g, offset, dest, l, stop) == status && out == untouched && owner.observe() == before);
        ++refused;
    };
    expect(gen - 1U, chunk - 16U, out, read_limits(c), DS::stale);
    expect(gen, before.logical, out, read_limits(c), DS::extent);
    expect(gen, before.logical - 1U, out, read_limits(c), DS::extent);
    expect(gen, 0U, {}, read_limits(c), DS::extent);
    expect(gen, 0U, v::Output{reinterpret_cast<v::Byte*>(&stop), 1U}, read_limits(c), DS::overlap);
    // The owner object is logically opaque to caller; alias check must
    // precede any output store. Use its byte representation only as a refusal seam.
    expect(gen, 0U, v::Output{reinterpret_cast<v::Byte*>(&owner), 1U}, read_limits(c), DS::overlap);
    expect(gen, chunk - 16U, out, {1U, c.max_named_scratch}, DS::staging_quota);
    expect(gen, chunk - 16U, out, {c.max_named_stage, c.outer_scratch}, DS::scratch_quota);
    expect(gen, chunk - 16U, out, {0U, c.max_named_scratch}, DS::limits);
    stop.store(true, std::memory_order_release);
    expect(gen, chunk - 16U, out, read_limits(c), DS::cancelled);
    stop.store(false, std::memory_order_release);
    check(owner.export_into(gen, out, read_limits(c), stop) == DS::extent && out == untouched &&
          owner.observe() == before);
    ++refused;
}
struct Summary {
    std::size_t selected{}, offered{}, js{}, jl{}, jt{}, records{};
};
Summary compare_prices(const Witness& baseline, const Witness& deep) {
    Summary total{};
    for (std::size_t i = 0U; i < fixed_count; ++i) {
        const auto& a = baseline.rows[i];
        const auto& b = deep.rows[i];
        check(a.ordinal == b.ordinal && a.logical == b.logical && a.child.selected_named == b.child.incumbent_named &&
              b.child.selected_named <= a.child.selected_named && b.child.deep_attempted && !b.child.deep_skipped);
        if (b.child.deep_offered) {
            ++total.offered;
            check(b.child.offered_complete > 64U && b.child.predecessor_complete >= b.child.offered_complete);
        } else
            check(b.child.offered_complete == 0U && b.child.complete_record == 0U &&
                  b.child.predecessor_complete == 0U);
        if (b.mode == v::Mode::js || b.mode == v::Mode::jl || b.mode == v::Mode::jt) {
            ++total.selected;
            total.records += b.child.complete_record;
            check(b.child.deep_offered && b.child.complete_record == b.child.offered_complete &&
                  b.child.selected_named < a.child.selected_named);
            if (b.mode == v::Mode::js)
                ++total.js;
            else if (b.mode == v::Mode::jl)
                ++total.jl;
            else
                ++total.jt;
        } else
            check(b.mode == a.mode && b.child.selected_named == a.child.selected_named &&
                  b.child.complete_record == 0U);
    }
    return total;
}
void receipt(std::ostream& out, const Witness& baseline, const Witness& deep) {
    for (std::size_t i = 0U; i < fixed_count; ++i) {
        const auto& a = baseline.rows[i];
        const auto& b = deep.rows[i];
        out << "V3_DATASET_ROW ordinal=" << i << " logical=" << a.logical
            << " old_mode=" << static_cast<unsigned>(a.mode) << " new_mode=" << static_cast<unsigned>(b.mode)
            << " incumbent=" << a.child.selected_named << " selected=" << b.child.selected_named
            << " attempted=" << b.child.deep_attempted << " skipped=" << b.child.deep_skipped
            << " offered=" << b.child.deep_offered << " offered_complete=" << b.child.offered_complete
            << " predecessor=" << b.child.predecessor_complete << " selected_record=" << b.child.complete_record
            << '\n';
    }
}
}  // namespace
int main() {
    const auto c = v::DatasetV3::capacities();
    check(c.chunk == chunk && c.max_chunks == 256U && c.max_logical == 16U * 1024U * 1024U &&
          c.empty_retained <= 65536U && c.max_retained_exclusive == 32U * 1024U * 1024U &&
          c.max_named_stage == 96U * 1024U * 1024U && c.max_named_scratch == 1024U * 1024U &&
          c.outer_scratch >= chunk && c.fixed_allowance == 4096U);
    check(hash({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    std::atomic_bool stop{false};
    const auto old_source = make(fixtures[9U]);
    phase = 1U;
    create_controls(c, stop, old_source);
    auto baseline = create(c);
    auto deep = create(c);
    phase = 2U;
    publish_one(*deep, 0U, old_source, c, stop);
    verify_small(*deep, 1U, old_source, c, stop);
    phase = 3U;
    begin_controls(*deep, old_source, c, stop);
    phase = 4U;
    foreign_controls(*deep, old_source, c, stop);
    phase = 5U;
    append_controls(*deep, old_source, c, stop);
    phase = 6U;
    commit_read_controls(*deep, old_source, c, stop);
    phase = 7U;
    const auto incumbent = publish_fixed(*baseline, 0U, c, stop, v::Policy::tagged_optional);
    phase = 8U;
    const auto selected = publish_fixed(*deep, 1U, c, stop, v::Policy::deep_trial, old_source);
    phase = 9U;
    reads_fixed(*baseline, 1U, c, stop);
    reads_fixed(*deep, 2U, c, stop);
    phase = 10U;
    read_refusals(*deep, 2U, c, stop);
    const auto total = compare_prices(incumbent, selected);
    check(baseline->close(0U) == DS::stale);
    ++refused;
    check(deep->close(1U) == DS::stale);
    ++refused;
    check(baseline->close(1U) == DS::closed && deep->close(2U) == DS::closed);
    check(deep->close(2U) == DS::state);
    ++refused;
    check(deep->observe().status == DS::observed && deep->observe().closed && !deep->observe().ready &&
          deep->observe().selected_named == c.empty_retained && deep->observe().generation == 2U);
    check(reads == 16U && old_reads == 9U && compared == 1336487U && refused == 44U);
    const bool aggregate = total.selected > 0U && selected.named < incumbent.named;
    if (!aggregate) {
        receipt(std::cerr, incumbent, selected);
        std::cerr << "V3_DATASET_AGG incumbent=" << incumbent.named << " selected=" << selected.named
                  << " offers=" << total.offered << " records=" << total.selected << '\n';
    }
    check(aggregate);
    receipt(std::cout, incumbent, selected);
    std::cout << "FLITZRAM_OWNED_CLEAN_V3_DATASET_DIRECTED PASS fixed=9 logical=" << logical
              << " chunks=9 base=" << c.empty_retained << " incumbent=" << incumbent.named
              << " selected=" << selected.named << " offers=" << total.offered << " records=" << total.selected
              << " js=" << total.js << " jl=" << total.jl << " jt=" << total.jt << " complete=" << total.records
              << " reads=" << reads << " old_reads=" << old_reads << " compared=" << compared << " refused=" << refused
              << " checks=" << checks
              << " cold=YES ticket=YES named_only=YES synthetic=YES corpus=NO device=NO system=NO default=NO\n";
}
