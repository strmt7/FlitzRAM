// Original maintained 1..256 chunk adaptive arena, complete byte oracle.
#include "owned_adaptive_arena.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string_view>
#include <type_traits>
#include <vector>

namespace flitzram::experimental::adaptive_page::contract {
bool anchored_buffer_contract(bool report) noexcept;
bool anchored_arena_contract() {
    using Arena = AnchoredAdaptiveArena;
    using Chunk = Arena::Chunk;
    using Status = Arena::Status;
    constexpr auto chunk = Arena::chunk_bytes;
    constexpr auto rw_read = Arena::named_read_scratch_bytes();
    constexpr auto rw_write = Arena::named_write_scratch_bytes();
    constexpr auto cap = 32U * 1024U * 1024U;
    constexpr auto stage = 48U * 1024U * 1024U;
    constexpr auto max_size = (std::numeric_limits<std::size_t>::max)();
    constexpr auto first_floor = Arena::minimum_named_stage_bytes(sizeof(Arena), 1U);
    constexpr auto triple_floor = Arena::minimum_named_stage_bytes(sizeof(Arena), 3U);
    static_assert(chunk==65536U && Arena::max_chunks==256U && Arena::max_bytes==16777216U);
    static_assert(first_floor && triple_floor && *triple_floor-*first_floor==2U*sizeof(Chunk));
    static_assert(!Arena::minimum_named_stage_bytes(sizeof(Arena),0U) &&
                  !Arena::minimum_named_stage_bytes(sizeof(Arena),257U) &&
                  !Arena::minimum_named_stage_bytes(0U,1U) &&
                  !Arena::minimum_named_stage_bytes(max_size,1U));
    static_assert(!std::is_copy_constructible_v<Arena> && !std::is_move_constructible_v<Arena>);

    Arena arena, trial, first;
    Arena::WriteScratch write{};
    Arena::ReadScratch read{};
    std::array<Octet, chunk+2U> outward{};
    const auto full = Output{outward}.subspan(1U,chunk);
    const auto charge_ok = [](const Arena::Charge& c,std::size_t n) noexcept {
        return c.valid && c.ready && c.chunks==n &&
            c.logical_size==n*chunk && c.object_bytes==sizeof(Arena)+n*sizeof(Chunk) &&
            c.retained_bytes==c.object_bytes+c.record_capacity_bytes && c.record_capacity_bytes>0U;
    };
    const auto part = [&](const Arena& object, View expected, std::size_t at,
                          std::size_t extent) noexcept {
        outward.fill(0x5aU);
        const auto dst=Output{outward}.subspan(1U,extent);
        return object.read_into(at,dst,read,rw_read)==Status::restored &&
            outward.front()==0x5aU &&
            std::all_of(outward.begin()+static_cast<std::ptrdiff_t>(extent+1U),outward.end(),
                        [](auto x){return x==0x5aU;}) &&
            std::equal(dst.begin(),dst.end(),expected.begin()+static_cast<std::ptrdiff_t>(at));
    };
    const auto complete = [&](const Arena& object,View expected) noexcept {
        if (expected.empty() || expected.size()%chunk!=0U) return false;
        // Cold outward exact bytes in reverse chunk order, then one span
        // across every adjacent chunk boundary. No output beyond 64 KiB.
        for (auto n=expected.size()/chunk; n!=0U; --n)
            if (!part(object,expected,(n-1U)*chunk,chunk)) return false;
        for (std::size_t i=chunk;i<expected.size();i+=chunk)
            if (!part(object,expected,i-13U,chunk)) return false;
        return part(object,expected,expected.size()-1U,1U);
    };

    std::vector<Octet> original(3U*chunk), changed(3U*chunk);
    std::uint32_t state=0x9e3779b9U;
    for (std::size_t i=0U;i<original.size();i+=2U*page_bytes) {
        for (std::size_t j=0U;j<page_bytes;++j) {
            state^=state<<13U;state^=state>>17U;state^=state<<5U;
            const auto v=static_cast<Octet>(state&0xffU);
            original[i+j]=original[i+page_bytes+j]=v;
        }
        original[i+page_bytes+11U]^=0x91U;
    }
    changed=original;
    for (std::size_t i=0U;i<changed.size();i+=2U*page_bytes) {
        changed[i+page_bytes+43U]^=0xa7U;
        changed[i+page_bytes+53U]^=0x31U;
    }
    const auto original_copy=original, changed_copy=changed;
    outward.fill(0x5aU);write.staged.fill(0x73U);read.staged.fill(0x3cU);
    const auto empty=arena.charge();
    if (!empty.valid || empty.ready || empty.chunks!=0U || empty.logical_size!=0U ||
        empty.object_bytes!=sizeof(Arena) || empty.record_capacity_bytes!=0U ||
        empty.retained_bytes!=sizeof(Arena) ||
        arena.put_all_below({},write,cap,rw_write,stage)!=Status::extent ||
        arena.put_all_below(View{original}.first(chunk-1U),write,cap,rw_write,stage)!=Status::extent ||
        arena.put_all_below(original,write,cap,rw_write-1U,stage)!=Status::scratch_quota ||
        arena.put_all_below(original,write,cap,rw_write,*triple_floor-1U)!=Status::staging_quota ||
        arena.put_all_below(write.staged,write,cap,rw_write,stage)!=Status::overlap ||
        arena.put_all_below(original,write,sizeof(Arena)+3U*sizeof(Chunk),rw_write,stage)!=Status::quota ||
        arena.read_into(0U,{},read,rw_read)!=Status::extent ||
        arena.read_into(0U,full,read,rw_read)!=Status::uninitialized ||
        !std::all_of(outward.begin(),outward.end(),[](auto n){return n==0x5aU;}) ||
        !std::all_of(write.staged.begin(),write.staged.end(),[](auto n){return n==0x73U;}) ||
        !std::all_of(read.staged.begin(),read.staged.end(),[](auto n){return n==0x3cU;}) ||
        arena.charge().ready) return false;

    if (arena.put_all_below(original,write,cap,rw_write,stage)!=Status::stored ||
        !complete(arena,original)) return false;
    const auto initial=arena.charge();
    if (!charge_ok(initial,3U) || initial.retained_bytes>=original.size()) return false;
    outward.fill(0x5aU);read.staged.fill(0x3cU);
    if (arena.read_into(max_size,Output{outward}.first(1U),read,rw_read)!=Status::extent ||
        arena.read_into(original.size()-1U,Output{outward}.first(2U),read,rw_read)!=Status::extent ||
        arena.read_into(0U,Output{outward},read,rw_read)!=Status::extent ||
        arena.read_into(0U,full,read,rw_read-1U)!=Status::scratch_quota ||
        arena.read_into(0U,Output{read.staged}.first(1U),read,rw_read)!=Status::overlap ||
        !std::all_of(outward.begin(),outward.end(),[](auto n){return n==0x5aU;}) ||
        !std::all_of(read.staged.begin(),read.staged.end(),[](auto n){return n==0x3cU;}) ||
        !complete(arena,original)) return false;

    // Real first chunk with the inclusive minimum-stage request; its actual
    // retained record capacity determines a later second-chunk refusal.
    if (first.put_all_below(View{changed}.first(chunk),write,cap,rw_write,*first_floor)!=Status::stored ||
        !complete(first,View{changed}.first(chunk))) return false;
    const auto first_charge=first.charge();
    if (!charge_ok(first_charge,1U)) return false;
    const auto old_floor=Arena::minimum_named_stage_bytes(initial.retained_bytes,3U);
    if (!old_floor || *old_floor>stage || first_charge.record_capacity_bytes>stage-*old_floor) return false;
    const auto late_stage=*old_floor+first_charge.record_capacity_bytes-1U;
    if (arena.put_all_below(changed,write,cap,rw_write,late_stage)!=Status::staging_quota ||
        arena.charge().retained_bytes!=initial.retained_bytes || !complete(arena,original)) return false;

    if (trial.put_all_below(changed,write,cap,rw_write,stage)!=Status::stored ||
        !complete(trial,changed)) return false;
    const auto want=trial.charge();
    if (!charge_ok(want,3U) ||
        arena.put_all_below(changed,write,want.retained_bytes,rw_write,stage)!=Status::quota ||
        arena.charge().retained_bytes!=initial.retained_bytes || !complete(arena,original) ||
        arena.put_all_below(changed,write,want.retained_bytes+1U,rw_write,stage)!=Status::stored ||
        arena.charge().retained_bytes!=want.retained_bytes || !complete(arena,changed) ||
        original!=original_copy || changed!=changed_copy) return false;

    // Maximum geometry uses a real 16 MiB authored body. Every byte is
    // restored; the logical charge is not a process/private-working-set claim.
    std::vector<Octet> maximum(Arena::max_bytes+1U,0U);
    maximum.back()=0x96U;
    const auto max_body=View{maximum}.first(Arena::max_bytes);
    if (arena.put_all_below(maximum,write,cap,rw_write,stage)!=Status::extent ||
        arena.charge().retained_bytes!=want.retained_bytes || !complete(arena,changed) ||
        arena.put_all_below(max_body,write,cap,rw_write,stage)!=Status::stored ||
        !complete(arena,max_body)) return false;
    const auto max_charge=arena.charge();
    if (!charge_ok(max_charge,Arena::max_chunks) || max_charge.retained_bytes>=Arena::max_bytes ||
        maximum.back()!=0x96U ||
        !std::all_of(max_body.begin(),max_body.end(),[](auto n){return n==0U;})) return false;

    // Shrink from 256 chunks to one without a partial old publication.
    const auto shrink_floor=Arena::minimum_named_stage_bytes(max_charge.retained_bytes,1U);
    if (!shrink_floor ||
        arena.put_all_below(View{original}.first(chunk),write,cap,rw_write,*shrink_floor-1U)!=Status::staging_quota ||
        arena.charge().retained_bytes!=max_charge.retained_bytes ||
        !part(arena,max_body,0U,chunk) || !part(arena,max_body,Arena::max_bytes-chunk,chunk) ||
        arena.put_all_below(View{changed}.first(chunk),write,first_charge.retained_bytes+1U,
                           rw_write,*shrink_floor)!=Status::stored ||
        arena.charge().retained_bytes!=first_charge.retained_bytes ||
        !complete(arena,View{changed}.first(chunk))) return false;
    if (std::printf("FLITZ_RAM_ADAPTIVE_ARENA_R1 chunks=256 logical_bytes=16777216 cross_chunk=YES "
        "late_stage=YES strict_quota=YES resize=YES exact=YES timing=NO physical=NO\n"
        "FLITZ_RAM_ADAPTIVE_ARENA_CHARGE_R1 object=%zu chunk_object=%zu initial_capacity=%zu "
        "initial_retained=%zu replaced_retained=%zu max_capacity=%zu max_retained=%zu "
        "shrunk_retained=%zu read_scratch=%zu writer_scratch=%zu\n",
        sizeof(Arena),sizeof(Chunk),initial.record_capacity_bytes,initial.retained_bytes,
        want.retained_bytes,max_charge.record_capacity_bytes,max_charge.retained_bytes,
        arena.charge().retained_bytes,rw_read,rw_write)<0 || std::fflush(stdout)!=0)
        return false;
    return true;
}
} // namespace flitzram::experimental::adaptive_page::contract

int main(int argc,char** argv) {
    using flitzram::experimental::adaptive_page::contract::anchored_buffer_contract;
    if (argc==2 && std::string_view{argv[1]}=="--prior-buffer")
        return anchored_buffer_contract(true)?0:1;
    if (argc!=1) return 2;
    try {
        return flitzram::experimental::adaptive_page::contract::anchored_arena_contract()?0:1;
    } catch (...) {
        return 2;
    }
}
