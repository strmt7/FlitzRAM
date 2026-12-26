// Original private A8 immutable deduplicated arena contract. The exact
// synthetic cohort is supplied as a bounded private byte stream; the local
// independent fixture generator verifies every byte before and after use.
#include "owned_adaptive_arena.hpp"
#include "deduplicated_adaptive_arena.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
namespace ap = flitzram::experimental::adaptive_page;
using Arena = ap::DeduplicatedAdaptiveArena;
using Incumbent = ap::AnchoredAdaptiveArena;
using Octet = ap::Octet;
using View = ap::View;
using Output = ap::Output;
using Bytes = std::vector<Octet>;
constexpr auto chunk = Arena::chunk_bytes;
constexpr auto cap = 128U * 1024U * 1024U;
constexpr auto stage = 128U * 1024U * 1024U;
constexpr auto write_quota = Arena::named_write_scratch_bytes();
constexpr auto read_quota = Arena::named_read_scratch_bytes();

void check(bool condition, const char* message) {
    if (!condition)
        throw std::runtime_error(message);
}

struct Spec {
    std::string_view name;
    std::size_t chunks, unique, keys, probes;
};
constexpr std::array<Spec, 6U> specs{{{"zero-256", 256U, 1U, 255U, 255U},
                                      {"pattern-256", 256U, 1U, 255U, 255U},
                                      {"four-cyclic-256", 256U, 4U, 636U, 252U},
                                      {"distinct-256", 256U, 256U, 32640U, 0U},
                                      {"random-32", 32U, 32U, 496U, 0U},
                                      {"same-key-cap-7", 7U, 6U, 15U, 15U}}};
constexpr std::array<Octet, 7U> collision_values{1U, 2U, 3U, 4U, 5U, 5U, 1U};
constexpr std::array<std::size_t, 7U> collision_map{0U, 1U, 2U, 3U, 4U, 5U, 0U};

[[nodiscard]] std::size_t expected_map(std::size_t fixture, std::size_t logical) {
    switch (fixture) {
    case 0U:
    case 1U:
        return 0U;
    case 2U:
        return logical % 4U;
    case 3U:
    case 4U:
        return logical;
    case 5U:
        return collision_map[logical];
    default:
        throw std::logic_error("fixed fixture map");
    }
}
[[nodiscard]] std::uint32_t random_next(std::uint32_t& v) noexcept {
    v ^= v << 13U;
    v ^= v >> 17U;
    v ^= v << 5U;
    return v;
}
void verify_source(std::size_t fixture, View source) {
    check(fixture < specs.size() && source.size() == specs[fixture].chunks * chunk, "fixed source extent");
    for (std::size_t j = 0U; j < specs[fixture].chunks; ++j) {
        auto body = source.subspan(j * chunk, chunk);
        const auto ord = static_cast<std::uint32_t>(j);
        auto state = 0x6d2b79f5U ^ ((ord + 1U) * 0x9e3779b9U);
        if (fixture == 4U)
            check(state != 0U, "fixed nonzero random seed");
        for (std::size_t i = 0U; i < chunk; ++i) {
            unsigned value = 0U;
            switch (fixture) {
            case 0U:
                break;
            case 1U:
                value = static_cast<unsigned>((i % 16U) * 7U + 19U);
                break;
            case 2U: {
                const auto f = j % 4U;
                value = static_cast<unsigned>(i == 0U ? f + 1U : f * 11U + (i % 16U) * 3U + (i / 4096U) * 17U);
                break;
            }
            case 3U:
                value = i == 0U ? ord : (i == 1U ? ord ^ 0xa5U : 0U);
                break;
            case 4U:
                value = random_next(state);
                break;
            case 5U:
                value = i == 123U ? collision_values[j] : 0U;
                break;
            default:
                throw std::logic_error("fixed fixture kind");
            }
            check(body[i] == static_cast<Octet>(value & 255U), "source byte oracle");
        }
    }
}

template <class Owner> void cold(const Owner& owner, View source) {
    using Status = typename Owner::Status;
    typename Owner::ReadScratch work{};
    std::array<Octet, chunk + 2U> guard{};
    const auto verify = [&](std::size_t offset, std::size_t extent) {
        guard[0] = 0x5aU;
        guard[extent + 1U] = 0xa5U;
        auto out = Output{guard}.subspan(1U, extent);
        check(owner.read_into(offset, out, work, Owner::named_read_scratch_bytes()) == Status::restored,
              "cold named range");
        check(std::equal(out.begin(), out.end(), source.begin() + static_cast<std::ptrdiff_t>(offset)) &&
                  guard.front() == 0x5aU && guard[extent + 1U] == 0xa5U,
              "complete cold bytes and canaries");
    };
    for (std::size_t n = source.size() / chunk; n != 0U; --n)
        verify((n - 1U) * chunk, chunk);
    for (std::size_t at = chunk; at < source.size(); at += chunk)
        verify(at - 17U, 36U);
    if (source.size() >= 2U * chunk)
        verify(chunk - 1U, chunk);
    verify(0U, 1U);
    verify(source.size() - 1U, 1U);
}

void charge_ok(const Arena::Charge& c, std::size_t logical, std::size_t unique) {
    check(c.valid && c.ready && c.logical_chunks == logical && c.unique_chunks == unique &&
              c.logical_size == logical * chunk && c.object_bytes == sizeof(Arena) + unique * sizeof(Arena::Chunk) &&
              c.retained_bytes == c.object_bytes + c.record_capacity_bytes,
          "exact unique object and actual record capacity");
}

void cohort() {
    for (std::size_t id = 0U; id < specs.size(); ++id) {
        const auto& spec = specs[id];
        Bytes source(spec.chunks * chunk);
        std::cin.read(reinterpret_cast<char*>(source.data()), static_cast<std::streamsize>(source.size()));
        check(std::cin.gcount() == static_cast<std::streamsize>(source.size()) && !std::cin.bad(),
              "exact closed authored input stream");
        verify_source(id, source);
        Incumbent incumbent;
        Incumbent::WriteScratch old_work{};
        check(incumbent.put_all_below(source, old_work, cap, Incumbent::named_write_scratch_bytes(), stage) ==
                  Incumbent::Status::stored,
              "unchanged incumbent admission");
        const auto old = incumbent.charge();
        check(old.valid && old.ready && old.chunks == spec.chunks && old.logical_size == source.size() &&
                  old.object_bytes == sizeof(Incumbent) + spec.chunks * sizeof(Arena::Chunk) &&
                  old.retained_bytes == old.object_bytes + old.record_capacity_bytes,
              "exact incumbent same-body named charge");
        cold(incumbent, source);
        verify_source(id, source);

        Arena candidate;
        Arena::WriteScratch work{};
        const auto result = candidate.put_all_below(source, work, cap, write_quota, stage);
        check(result.status == Arena::Status::stored && result.logical_chunks == spec.chunks &&
                  result.unique_chunks == spec.unique && result.formed_unique == spec.unique &&
                  result.key_checks == spec.keys && result.full_comparisons == spec.probes,
              "exact frozen map and comparison census");
        const auto retained = candidate.charge();
        charge_ok(retained, spec.chunks, spec.unique);
        for (std::size_t j = 0U; j < spec.chunks; ++j)
            check(candidate.representative_index(j) == expected_map(id, j), "direct map oracle");
        check(!candidate.representative_index(spec.chunks), "closed map extent");
        cold(candidate, source);
        verify_source(id, source);
        std::cout << "CASE name=" << spec.name << " bytes=" << source.size() << " logical=" << spec.chunks
                  << " unique=" << spec.unique << " keys=" << result.key_checks << " probes=" << result.full_comparisons
                  << " incumbent_object=" << old.object_bytes << " incumbent_records=" << old.record_capacity_bytes
                  << " incumbent_retained=" << old.retained_bytes << " candidate_object=" << retained.object_bytes
                  << " candidate_records=" << retained.record_capacity_bytes
                  << " candidate_retained=" << retained.retained_bytes << " cold=YES source_unchanged=YES\n";
    }
    const auto terminal = std::cin.get();
    check(terminal == std::char_traits<char>::eof() && std::cin.eof() && !std::cin.bad(), "exact input stream EOF");
}

void map_controls() {
    using ap::dedup_detail::canonical_map;
    std::array<Octet, Arena::max_chunks> map{};
    check(canonical_map(map, 0U, 0U, false), "empty map");
    check(canonical_map(map, 256U, 1U, true), "full duplicate map");
    check(!canonical_map(View{map}.first(255U), 0U, 0U, false), "map extent");
    check(!canonical_map(map, 257U, 1U, true), "logical extent");
    check(!canonical_map(map, 1U, 2U, true), "unique exceeds logical");
    check(!canonical_map(map, 1U, 1U, false), "missing live records");
    check(!canonical_map(map, 0U, 0U, true), "unexpected live records");
    check(!canonical_map(map, 2U, 2U, true), "unused unique");
    map[0] = 1U;
    check(!canonical_map(map, 2U, 2U, true), "future initial ordinal");
    map[0] = 0U;
    map[1] = 2U;
    check(!canonical_map(map, 2U, 2U, true), "out of range ordinal");
    map[1] = 1U;
    map[2] = 1U;
    check(!canonical_map(map, 2U, 2U, true), "nonzero suffix");
    map[2] = 0U;
    check(canonical_map(map, 2U, 2U, true), "direct two-map");
    for (std::size_t i = 0U; i < map.size(); ++i)
        map[i] = static_cast<Octet>(i);
    check(canonical_map(map, 256U, 256U, true), "maximum direct map");
    check(!ap::dedup_detail::sample_key({}), "invalid sample extent");
}

void transaction_controls() {
    using Status = Arena::Status;
    Arena live, first, trial;
    Arena::WriteScratch work{};
    Arena::ReadScratch read{};
    Bytes old(2U * chunk, 0U), next(2U * chunk, 0U);
    next[0] = 11U;
    next[chunk] = 12U;
    const auto old_copy = old, next_copy = next;
    std::array<Octet, chunk + 2U> output{};
    output.fill(0x5aU);
    work.chunk.staged.fill(0x73U);

    const auto refuse = [&](View source, std::size_t retained, std::size_t scratch, std::size_t staging, Status want) {
        const auto result = live.put_all_below(source, work, retained, scratch, staging);
        check(result.status == want, "typed transaction refusal");
        return result;
    };
    const auto empty = live.charge();
    check(empty.valid && !empty.ready && empty.logical_chunks == 0U && empty.unique_chunks == 0U &&
              empty.retained_bytes == sizeof(Arena),
          "empty owner");
    check(!live.representative_index(0U), "uninitialized map");
    refuse({}, cap, write_quota, stage, Status::extent);
    refuse(View{old}.first(chunk - 1U), cap, write_quota, stage, Status::extent);
    refuse(View{old}.first(chunk + 1U), cap, write_quota, stage, Status::extent);
    refuse(old, cap, write_quota - 1U, stage, Status::scratch_quota);
    refuse(View{work.chunk.staged}, cap, write_quota, stage, Status::overlap);
    refuse(old, sizeof(Arena) + sizeof(Arena::Chunk), write_quota, stage, Status::quota);
    const auto unavoidable = Arena::minimum_named_stage_bytes(empty.retained_bytes, 1U);
    check(unavoidable && *unavoidable > 0U, "unavoidable first stage");
    const auto early = refuse(old, cap, write_quota, *unavoidable - 1U, Status::staging_quota);
    check(early.key_checks == 0U && early.full_comparisons == 0U && early.formed_unique == 0U,
          "stage refusal before census");
    check(live.read_into(0U, {}, read, read_quota) == Status::extent &&
              live.read_into(0U, Output{output}.first(1U), read, read_quota) == Status::uninitialized,
          "empty read checks");
    check(std::all_of(work.chunk.staged.begin(), work.chunk.staged.end(), [](Octet x) { return x == 0x73U; }),
          "early scratch unchanged");
    check(live.put_all_below(old, work, cap, write_quota, stage).status == Status::stored, "initial duplicate owner");
    charge_ok(live.charge(), 2U, 1U);
    const auto initial = live.charge();
    cold(live, old);
    const auto exact_minimum = Arena::minimum_named_stage_bytes(initial.retained_bytes, 2U);
    check(exact_minimum && *exact_minimum > 0U, "two-unique preflight");
    const auto census_only = refuse(next, cap, write_quota, *exact_minimum - 1U, Status::staging_quota);
    check(census_only.logical_chunks == 2U && census_only.unique_chunks == 2U && census_only.formed_unique == 0U,
          "exact census before allocation");
    const auto first_min = Arena::minimum_named_stage_bytes(sizeof(Arena), 1U);
    check(first_min &&
              first.put_all_below(View{next}.first(chunk), work, cap, write_quota, *first_min).status == Status::stored,
          "genuine first minimal stage");
    const auto first_charge = first.charge();
    charge_ok(first_charge, 1U, 1U);
    check(first_charge.record_capacity_bytes > 0U && *exact_minimum < stage &&
              first_charge.record_capacity_bytes <= stage - *exact_minimum,
          "late stage bounds");
    const auto late =
        refuse(next, cap, write_quota, *exact_minimum + first_charge.record_capacity_bytes - 1U, Status::staging_quota);
    check(late.formed_unique == 1U && live.charge().retained_bytes == initial.retained_bytes,
          "late stage holds actual old owner");
    cold(live, old);
    check(trial.put_all_below(next, work, cap, write_quota, stage).status == Status::stored,
          "independent exact quota trial");
    const auto wanted = trial.charge();
    charge_ok(wanted, 2U, 2U);
    const auto equal = refuse(next, wanted.retained_bytes, write_quota, stage, Status::quota);
    check(equal.formed_unique == 1U && live.charge().retained_bytes == initial.retained_bytes,
          "strict equality late refusal holds old owner");
    cold(live, old);
    check(live.put_all_below(next, work, wanted.retained_bytes + 1U, write_quota, stage).status == Status::stored &&
              live.charge().retained_bytes == wanted.retained_bytes,
          "strict exact capacity plus one");
    cold(live, next);

    auto out = Output{output};
    check(live.read_into(0U, out, read, read_quota) == Status::extent &&
              live.read_into(next.size(), out.first(1U), read, read_quota) == Status::extent &&
              live.read_into(next.size() - 1U, out.first(2U), read, read_quota) == Status::extent &&
              live.read_into(0U, out.first(1U), read, read_quota - 1U) == Status::scratch_quota &&
              live.read_into(0U, Output{read.staged}.first(1U), read, read_quota) == Status::overlap &&
              live.read_into(0U, Output{reinterpret_cast<Octet*>(&live), 1U}, read, read_quota) == Status::overlap &&
              std::all_of(output.begin(), output.end(), [](Octet x) { return x == 0x5aU; }),
          "read refusals and outward canaries");
    const Bytes oversized(Arena::max_bytes + chunk, 0U);
    refuse(oversized, cap, write_quota, stage, Status::extent);
    cold(live, next);
    const auto shrink_floor = Arena::minimum_named_stage_bytes(live.charge().retained_bytes, 1U);
    check(shrink_floor && live.put_all_below(View{old}.first(chunk), work, cap, write_quota, *shrink_floor).status ==
                              Status::stored,
          "whole owner shrink exact inclusive stage");
    charge_ok(live.charge(), 1U, 1U);
    cold(live, View{old}.first(chunk));
    check(old == old_copy && next == next_copy, "all immutable control source bytes");
    std::cout << "CONTROLS map_controls=13 sample_extent=1 typed_put=11 typed_read=8 late_stage=1 late_quota=1 "
                 "strict_plus_one=YES shrink=YES old_cold=YES source_unchanged=YES\n";
}
}  // namespace

int main() {
    try {
        map_controls();
        transaction_controls();
        cohort();
        std::cout << "FLITZ_RAM_A8_DEDUP_R1 fixtures=6 logical_chunks=1063 "
                     "input_bytes=69664768 exact_cold=YES exact_map=YES "
                     "immutable_owner=YES physical=NO timing=NO gpu=NO product=NO\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FLITZ_RAM_A8_DEDUP_HOLD " << error.what() << '\n';
        return 1;
    }
}
