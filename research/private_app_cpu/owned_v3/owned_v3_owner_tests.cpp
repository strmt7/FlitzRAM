// Original bounded explicit app-owned V2 owner proof, fixed invented sources only.
#include "owned_v3_api.hpp"
#include "owned_v2_sha256.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <source_location>
#include <string>
#include <string_view>
#include <vector>

namespace {
namespace v = flitz::research::app_owned_v3;
namespace d = flitz::research::app_owned_v2::digest;
using Bytes = std::vector<v::Byte>;
std::size_t checks = 0U, refused = 0U, reads = 0U, compared = 0U, fixture_ordinal = 0U;
void check(bool good, const std::source_location where = std::source_location::current()) {
    ++checks;
    if (!good) {
        std::cerr << "V3_OWNER_CHECK fixture=" << fixture_ordinal << " line=" << where.line() << " ordinal=" << checks
                  << '\n';
        throw std::runtime_error("V3 owner directed fixture mismatch");
    }
}
std::string sha(v::View source) {
    const auto h = d::sha256(std::as_bytes(source));
    check(h.has_value());
    std::string result;
    constexpr std::string_view digits = "0123456789abcdef";
    for (auto b : *h) {
        const auto n = std::to_integer<unsigned>(b);
        result.push_back(digits[n >> 4U]);
        result.push_back(digits[n & 15U]);
    }
    return result;
}
struct Fixture {
    std::size_t n;
    unsigned kind;
    std::uint32_t seed;
    std::string_view digest;
};
constexpr std::array<Fixture, 7U> fixtures{
    {{1U, 0U, 1U, "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"},
     {4095U, 0U, 2U, "2cae68411db14d6b340e650cd7e512a0d604379425f48e5a8ba846336777ff5c"},
     {4096U, 1U, 3U, "d79560166e1ae92a128751350b0729bc16a0339fc759fc258f25cad8a61999a9"},
     {4097U, 2U, 4U, "ae1ed97c56c67f6dfe99b2ec38cac1cc6fd0d5ab5f77fcb1fc1f4144589020c3"},
     {8192U, 4U, 305419896U, "7041b22ef62e2eb5886f29a678a2596e0c1d043526fce8a051c98decf8f2750c"},
     {65535U, 3U, 11256099U, "b803f336187e693968daf3e6d02138bceb58b5b13ccd19a0a43f8e4c72d1aaf7"},
     {65536U, 2U, 11259375U, "969672dce684a48e300dbac7adec9960d0b28f7019709ecedae929e87c425e75"}}};
std::uint32_t next(std::uint32_t& x) {
    x ^= x << 13U;
    x ^= x >> 17U;
    x ^= x << 5U;
    return x;
}
Bytes make(const Fixture& f) {
    auto seed = f.seed;
    std::array<v::Byte, 257U> motif{};
    for (auto& b : motif)
        b = static_cast<v::Byte>(next(seed) & 255U);
    Bytes out(f.n);
    for (std::size_t i = 0U; i < f.n; ++i) {
        std::size_t n = 0U;
        switch (f.kind) {
        case 0U:
            n = 0U;
            break;
        case 1U:
            n = (i % 17U) * 13U;
            break;
        case 2U:
            n = static_cast<std::size_t>(motif[i % 257U]) + ((i % 257U == 97U) ? (i / 257U) % 13U : 0U);
            break;
        case 3U:
            n = next(seed) & 255U;
            break;
        case 4U:
            n = static_cast<std::size_t>(motif[(i + (i / 512U) % 7U) % 257U]) +
                ((i % 251U == 0U) ? (i / 512U) % 31U : 0U);
            break;
        default:
            throw std::runtime_error("fixed fixture kind");
        }
        out[i] = static_cast<v::Byte>(n & 255U);
    }
    check(sha(out) == f.digest);
    return out;
}
constexpr std::array<Fixture, 8U> fresh_fixtures{
    {{257U, 0U, 1260192677U, "2b103b8fd91e0a7b45caba9afcb93c750b84702c20c0c48b4ddcc7fc49632957"},
     {2048U, 1U, 2136214257U, "c3f3dc7f113864f000b3950c7cd8592c3c37c8de5a1847a50e0c2de94d3a0079"},
     {4096U, 2U, 2708678105U, "d1681f7d0c72d648c00f02748ae4ae7eb4827dc453c6b4a17bd44a5ae8cf8e13"},
     {8193U, 3U, 2473202147U, "40938b1ba928d0450850606b0d3db433d1bc5b9b443c31aca7def6f4213af441"},
     {16385U, 4U, 2849030952U, "2622d2573f9245aed3070c36f803a4dd969a0c75ba2fa27f5fab7fa5defef466"},
     {32768U, 5U, 2739422509U, "40002bb6e088d3d7f4584bce1fd6062bfb8ca9c441df580d5a239932860121fc"},
     {65536U, 6U, 1691461433U, "31c79e72b4213adbeeda6ae57ace8a360ec548720343c1f2bcefd8f62161630d"},
     {65536U, 7U, 2313331395U, "dd2548fa3b58a4f9de76bb83dfedd94c67d29f31e3d811aec9cce95e8bc3c14c"}}};
Bytes make_fresh(const Fixture& f) {
    auto state = f.seed;
    std::array<v::Byte, 4096U> motif{};
    for (auto& b : motif)
        b = static_cast<v::Byte>(next(state) & 255U);
    Bytes out(f.n);
    for (std::size_t i = 0U; i < f.n; ++i) {
        std::size_t n = 0U;
        switch (f.kind) {
        case 0U:
            n = (i * 73U + 19U) ^ (i / 17U);
            break;
        case 1U:
            n = (static_cast<std::uint32_t>(i / 4U) + f.seed) >> static_cast<unsigned>((i % 4U) * 8U);
            break;
        case 2U:
            n = static_cast<std::size_t>(motif[(i % 43U) + (i / 128U) % 3U * 43U]) ^ ((i % 127U == 0U) ? i / 128U : 0U);
            break;
        case 3U:
            n = (i % 64U == 17U) ? next(state) : 0U;
            break;
        case 4U:
            n = (((i / 37U) % 16U) * 13U) ^ (((i / 16U) % 2U) * 128U);
            break;
        case 5U:
            n = i < f.n / 2U ? next(state) : static_cast<std::size_t>(motif[(i % 97U) + (i / 256U) % 5U * 97U]);
            break;
        case 6U:
            n = static_cast<std::size_t>(motif[i % 4096U]) ^ ((i % 4096U == 17U) ? i / 4096U : 0U);
            break;
        case 7U:
            n = next(state);
            break;
        default:
            throw std::runtime_error("fixed fresh fixture kind");
        }
        out[i] = static_cast<v::Byte>(n & 255U);
    }
    check(sha(out) == f.digest);
    return out;
}
v::Limits all_limits(const v::Capacities& c) {
    return {c.max_retained_exclusive, c.max_named_stage, c.max_scratch};
}
v::ReadLimits read_limits(const v::Capacities& c) {
    return {c.max_named_stage, c.max_scratch};
}
void compare(v::SessionV3& owner, v::View source, std::uint64_t gen, const v::Capacities& c,
             const std::atomic_bool& stop) {
    Bytes out(source.size(), 0x77U);
    check(owner.export_into(gen, out, read_limits(c), stop) == v::Status::restored && std::ranges::equal(out, source));
    ++reads;
    compared += out.size();
    const auto off = source.size() / 3U;
    Bytes slice(source.size() - off, 0x33U);
    check(owner.read_into(gen, off, slice, read_limits(c), stop) == v::Status::restored &&
          std::ranges::equal(slice, source.subspan(off)));
    ++reads;
    compared += slice.size();
}
struct DiagnosticRow {
    std::size_t logical{}, incumbent{}, selected{}, offered_complete{}, predecessor{}, selected_record{};
    v::Mode old_mode{}, new_mode{};
    bool attempted{}, skipped{}, offered{};
};
struct Totals {
    std::size_t count{}, logical{}, arena{}, tagged{}, jl{}, jt{}, js{}, offered{}, old_named{}, new_named{},
        complete{};
    bool repeated{};
    std::array<DiagnosticRow, 8U> diagnostic{};
};
void directed_case(v::View source, const v::Capacities& c, const std::atomic_bool& stop, Totals& totals) {
    auto old = v::SessionV3::create(c.max_retained_exclusive);
    auto created = v::SessionV3::create(c.max_retained_exclusive);
    check(old.status == v::Status::created && old.owner && created.status == v::Status::created && created.owner);
    auto& a = *old.owner;
    auto& b = *created.owner;
    const auto initial = b.observe();
    check(initial.status == v::Status::observed && !initial.ready && !initial.closed && initial.generation == 0U &&
          initial.mode == v::Mode::empty && initial.named_retained == c.empty_retained);
    const auto baseline = a.replace(0U, source, all_limits(c), stop, v::Policy::tagged_optional);
    const auto selected = b.replace(0U, source, all_limits(c), stop, v::Policy::deep_trial);
    check(baseline.status == v::Status::stored && selected.status == v::Status::stored && !baseline.deep_attempted &&
          !baseline.deep_skipped && !baseline.deep_offered && selected.deep_attempted && !selected.deep_skipped &&
          selected.incumbent_named == baseline.selected_named);
    const auto ao = a.observe(), bo = b.observe();
    check(ao.status == v::Status::observed && bo.status == v::Status::observed && ao.ready && bo.ready &&
          ao.generation == 1U && bo.generation == 1U && ao.logical == source.size() && bo.logical == source.size() &&
          bo.named_retained == selected.selected_named && ao.named_retained == baseline.selected_named &&
          bo.named_retained <= ao.named_retained);
    if (selected.deep_offered) {
        check(selected.offered_complete > 64U && selected.predecessor_complete >= selected.offered_complete);
    } else {
        check(!selected.offered_complete && !selected.predecessor_complete && !selected.direct && !selected.linked);
    }
    if (bo.mode == v::Mode::jl || bo.mode == v::Mode::jt || bo.mode == v::Mode::js) {
        check(selected.deep_offered && selected.complete_record == bo.dynamic &&
              selected.offered_complete == selected.complete_record &&
              selected.complete_record == bo.named_retained - c.empty_retained &&
              selected.complete_record < source.size() + 64U && bo.named_retained < ao.named_retained &&
              selected.predecessor_complete >= selected.complete_record);
        if (bo.mode == v::Mode::jl)
            ++totals.jl;
        else if (bo.mode == v::Mode::jt)
            ++totals.jt;
        else
            ++totals.js;
        if (!totals.repeated) {
            auto repeat = v::SessionV3::create(c.max_retained_exclusive);
            check(repeat.status == v::Status::created && repeat.owner);
            const auto one = repeat.owner->replace(0U, source, all_limits(c), stop, v::Policy::deep_trial);
            check(one.status == v::Status::stored && one.selected_named == selected.selected_named &&
                  one.complete_record == selected.complete_record &&
                  one.predecessor_complete == selected.predecessor_complete && one.direct == selected.direct &&
                  one.linked == selected.linked && repeat.owner->observe() == bo);
            compare(*repeat.owner, source, 1U, c, stop);
            // Test the live deep owner, not simply the empty/old owner.
            auto& live = *repeat.owner;
            const auto stable = live.observe();
            std::atomic_bool cancelled{true};
            Bytes untouched(source.size(), 0x29U);
            const auto original = untouched;
            check(live.replace(0U, source, all_limits(c), stop, v::Policy::deep_trial).status == v::Status::stale &&
                  live.observe() == stable);
            ++refused;
            check(live.replace(1U, source, all_limits(c), cancelled, v::Policy::deep_trial).status ==
                      v::Status::cancelled &&
                  live.observe() == stable);
            ++refused;
            auto low = all_limits(c);
            low.retained_exclusive = c.empty_retained + 1U;
            check(live.replace(1U, source, low, stop, v::Policy::incumbent_only).status == v::Status::quota &&
                  live.observe() == stable);
            ++refused;
            check(live.read_into(1U, 0U, untouched, {c.max_named_stage, c.deep_scratch - 1U}, stop) ==
                      v::Status::scratch_quota &&
                  untouched == original && live.observe() == stable);
            ++refused;
            check(live.read_into(1U, 0U, untouched, {1U, c.max_scratch}, stop) == v::Status::staging_quota &&
                  untouched == original && live.observe() == stable);
            ++refused;
            check(live.export_into(1U, untouched, read_limits(c), cancelled) == v::Status::cancelled &&
                  untouched == original && live.observe() == stable);
            ++refused;
            compare(live, source, 1U, c, stop);
            const auto tiny = make(fixtures.front());
            check(live.replace(1U, tiny, all_limits(c), stop, v::Policy::incumbent_only).status == v::Status::stored &&
                  live.observe().generation == 2U && live.observe().mode == v::Mode::arena);
            compare(live, tiny, 2U, c, stop);
            check(live.close(2U) == v::Status::closed);
            totals.repeated = true;
        }
    } else {
        check(bo.mode == ao.mode && bo.named_retained == ao.named_retained && selected.complete_record == 0U &&
              (!selected.deep_offered || selected.offered_complete >= ao.dynamic));
        if (bo.mode == v::Mode::arena)
            ++totals.arena;
        else {
            check(bo.mode == v::Mode::tagged);
            ++totals.tagged;
        }
    }
    check(totals.count < totals.diagnostic.size());
    totals.diagnostic[totals.count++] = {source.size(),
                                         ao.named_retained,
                                         bo.named_retained,
                                         selected.offered_complete,
                                         selected.predecessor_complete,
                                         selected.complete_record,
                                         ao.mode,
                                         bo.mode,
                                         selected.deep_attempted,
                                         selected.deep_skipped,
                                         selected.deep_offered};
    if (selected.deep_offered)
        ++totals.offered;
    totals.logical += source.size();
    totals.old_named += ao.named_retained;
    totals.new_named += bo.named_retained;
    totals.complete += selected.complete_record;
    compare(a, source, 1U, c, stop);
    compare(b, source, 1U, c, stop);
    check(a.close(1U) == v::Status::closed && b.close(1U) == v::Status::closed && !b.observe().ready &&
          b.observe().closed && b.observe().named_retained == c.empty_retained);
}
void controls(const v::Capacities& c, std::atomic_bool& stop) {
    auto created = v::SessionV3::create(c.max_retained_exclusive);
    check(created.status == v::Status::created && created.owner);
    check(v::SessionV3::create(0U).status == v::Status::limits);
    check(v::SessionV3::create(c.empty_retained).status == v::Status::quota);
    auto& owner = *created.owner;
    auto first = make(fixtures[2U]);
    auto second = make(fixtures[3U]);
    // Initial-only quota is distinct from explicit per-call admission.
    auto low = v::SessionV3::create(c.empty_retained + 1U);
    check(low.status == v::Status::created && low.owner);
    const auto low_before = low.owner->observe();
    auto low_cap = all_limits(c);
    low_cap.retained_exclusive = c.empty_retained + 1U;
    check(low.owner->replace(0U, first, low_cap, stop, v::Policy::incumbent_only).status == v::Status::quota &&
          low.owner->observe() == low_before);
    ++refused;
    const auto explicit_wider = low.owner->replace(0U, first, all_limits(c), stop, v::Policy::incumbent_only);
    check(explicit_wider.status == v::Status::stored && low.owner->observe().generation == 1U &&
          low.owner->close(1U) == v::Status::closed);
    const auto stored = owner.replace(0U, first, all_limits(c), stop, v::Policy::incumbent_only);
    check(stored.status == v::Status::stored && !stored.deep_attempted);
    const auto before = owner.observe();
    auto expect = [&](std::uint64_t gen, v::View input, v::Limits cap, v::Policy p, v::Status wanted) {
        check(owner.replace(gen, input, cap, stop, p).status == wanted && owner.observe() == before);
        ++refused;
    };
    expect(0U, second, all_limits(c), v::Policy::deep_trial, v::Status::stale);
    expect(1U, {}, all_limits(c), v::Policy::deep_trial, v::Status::extent);
    expect(1U, Bytes(c.chunk + 1U), all_limits(c), v::Policy::deep_trial, v::Status::extent);
    expect(1U, second, all_limits(c), static_cast<v::Policy>(3U), v::Status::limits);
    expect(1U, v::View{reinterpret_cast<const v::Byte*>(&stop), 1U}, all_limits(c), v::Policy::deep_trial,
           v::Status::overlap);
    auto lim = all_limits(c);
    lim.named_stage = 0U;
    expect(1U, second, lim, v::Policy::deep_trial, v::Status::limits);
    lim = all_limits(c);
    lim.named_scratch = c.old_write_scratch - 1U;
    expect(1U, second, lim, v::Policy::deep_trial, v::Status::scratch_quota);
    lim = all_limits(c);
    lim.named_stage = 1U;
    expect(1U, second, lim, v::Policy::deep_trial, v::Status::staging_quota);
    lim = all_limits(c);
    lim.retained_exclusive = c.empty_retained;
    expect(1U, second, lim, v::Policy::deep_trial, v::Status::quota);
    lim = all_limits(c);
    lim.retained_exclusive = c.empty_retained + 1U;
    expect(1U, second, lim, v::Policy::incumbent_only, v::Status::quota);
    stop.store(true, std::memory_order_release);
    expect(1U, second, all_limits(c), v::Policy::deep_trial, v::Status::cancelled);
    stop.store(false, std::memory_order_release);
    compare(owner, first, 1U, c, stop);
    Bytes out(first.size(), 0x55U);
    const auto untouched = out;
    auto read_expect = [&](std::uint64_t gen, std::size_t off, v::Output dest, v::ReadLimits cap, v::Status wanted) {
        check(owner.read_into(gen, off, dest, cap, stop) == wanted && out == untouched && owner.observe() == before);
        ++refused;
    };
    read_expect(0U, 0U, out, read_limits(c), v::Status::stale);
    read_expect(1U, first.size(), out, read_limits(c), v::Status::extent);
    read_expect(1U, 1U, out, read_limits(c), v::Status::extent);
    read_expect(1U, 0U, {}, read_limits(c), v::Status::extent);
    read_expect(1U, 0U, v::Output{reinterpret_cast<v::Byte*>(&stop), 1U}, read_limits(c), v::Status::overlap);
    read_expect(1U, 0U, out, {1U, c.max_scratch}, v::Status::staging_quota);
    read_expect(1U, 0U, out, {c.max_named_stage, c.old_read_scratch - 1U}, v::Status::scratch_quota);
    stop.store(true, std::memory_order_release);
    read_expect(1U, 0U, out, read_limits(c), v::Status::cancelled);
    stop.store(false, std::memory_order_release);
    check(owner.export_into(1U, v::Output{out}.first(out.size() - 1U), read_limits(c), stop) == v::Status::extent &&
          out == untouched);
    ++refused;
    // Exact low-stage optional deep skip still publishes the independently cold incumbent.
    lim = all_limits(c);
    lim.named_stage = 10U * 1024U * 1024U;
    const auto skip = owner.replace(1U, second, lim, stop, v::Policy::deep_trial);
    check(skip.status == v::Status::stored && skip.deep_skipped && !skip.deep_attempted && !skip.deep_offered &&
          skip.selected_named == skip.incumbent_named);
    check(owner.observe().generation == 2U);
    check(owner.read_into(1U, 0U, out, read_limits(c), stop) == v::Status::stale && out == untouched);
    ++refused;
    compare(owner, second, 2U, c, stop);
    check(owner.close(1U) == v::Status::stale && owner.close(2U) == v::Status::closed);
    ++refused;
    check(owner.close(2U) == v::Status::state &&
          owner.replace(2U, first, all_limits(c), stop, v::Policy::deep_trial).status == v::Status::state);
    refused += 2U;
}
[[nodiscard]] bool aggregate(const Totals& totals, std::size_t count, std::size_t logical) {
    return totals.count == count && totals.logical == logical &&
           totals.arena + totals.tagged + totals.jl + totals.jt + totals.js == count &&
           totals.jl + totals.jt + totals.js > 0U && totals.new_named < totals.old_named && totals.repeated;
}
void receipt(std::ostream& out, const Totals& totals, unsigned group) {
    out << "V3_OWNER_AGG group=" << group << " logical=" << totals.logical << " arena=" << totals.arena
        << " tagged=" << totals.tagged << " jl=" << totals.jl << " jt=" << totals.jt << " js=" << totals.js
        << " offered=" << totals.offered << " incumbent=" << totals.old_named << " selected=" << totals.new_named
        << " selected_record=" << totals.complete << " repeated=" << totals.repeated << '\n';
    for (std::size_t i = 0U; i < totals.count; ++i) {
        const auto& d = totals.diagnostic[i];
        out << "V3_OWNER_AGG_ROW group=" << group << " ordinal=" << i + 1U << " logical=" << d.logical
            << " old_mode=" << static_cast<unsigned>(d.old_mode) << " new_mode=" << static_cast<unsigned>(d.new_mode)
            << " incumbent=" << d.incumbent << " selected=" << d.selected << " attempted=" << d.attempted
            << " skipped=" << d.skipped << " offered=" << d.offered << " offered_complete=" << d.offered_complete
            << " predecessor=" << d.predecessor << " selected_record=" << d.selected_record << '\n';
    }
}
}  // namespace
int main() {
    const auto c = v::SessionV3::capacities();
    check(c.chunk == 65536U && c.max_named_stage == 32U * 1024U * 1024U && c.deep_scratch >= 131072U &&
          c.deep_trial_additional == 17843042U);
    std::atomic_bool stop{false};
    Totals prior{}, fresh{};
    for (const auto& f : fixtures) {
        ++fixture_ordinal;
        const auto source = make(f);
        directed_case(source, c, stop, prior);
    }
    for (const auto& f : fresh_fixtures) {
        ++fixture_ordinal;
        const auto source = make_fresh(f);
        directed_case(source, c, stop, fresh);
    }
    fixture_ordinal = 16U;
    controls(c, stop);
    const bool old_ok = aggregate(prior, 7U, 151552U), fresh_ok = aggregate(fresh, 8U, 194819U);
    if (!old_ok || !fresh_ok) {
        receipt(std::cerr, prior, 1U);
        receipt(std::cerr, fresh, 2U);
    }
    check(old_ok && fresh_ok);
    receipt(std::cout, prior, 1U);
    receipt(std::cout, fresh, 2U);
    std::cout << "FLITZRAM_OWNED_V3_CLEAN_GENERIC_OWNER_DIRECTED PASS fixed=7 fresh=8 logical="
              << prior.logical + fresh.logical << " js=" << prior.js + fresh.js << " jl=" << prior.jl + fresh.jl
              << " jt=" << prior.jt + fresh.jt << " offered=" << prior.offered + fresh.offered
              << " old_named=" << prior.old_named + fresh.old_named
              << " selected_named=" << prior.new_named + fresh.new_named
              << " deep_records=" << prior.complete + fresh.complete << " reads=" << reads << " compared=" << compared
              << " refused=" << refused << " checks=" << checks
              << " repeat=YES clean=YES named_only=YES synthetic=YES corpus=NO device=NO system=NO default=NO\n";
}
