// Original maintained fixed 64 KiB app-owned random-access consumer.
#include "owned_adaptive_buffer.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <type_traits>

namespace flitzram::experimental::adaptive_page::contract {
bool anchored_buffer_contract(bool report) noexcept {
    using Buffer = AnchoredAdaptiveBuffer;
    using Status = Buffer::Status;
    constexpr auto logical = Buffer::logical_bytes;
    constexpr auto pair_bytes = Buffer::pair_bytes;
    constexpr auto read_limit = Buffer::named_read_scratch_bytes();
    constexpr auto write_limit = Buffer::named_write_scratch_bytes();
    constexpr auto stage8 = Buffer::named_stage_request_bytes(0U, logical);
    constexpr auto stage2 = Buffer::named_stage_request_bytes(pair_bytes-7U, 37U);
    constexpr auto stage1 = Buffer::named_stage_request_bytes(logical-11U, 11U);
    constexpr auto max_size = (std::numeric_limits<std::size_t>::max)();
    static_assert(stage8 && stage2 && stage1 && *stage8 > *stage2 && *stage2 > *stage1);
    static_assert(!Buffer::named_stage_request_bytes(max_size, 1U) &&
                  !Buffer::named_stage_request_bytes(0U, 0U) &&
                  !Buffer::named_stage_request_bytes(logical-1U, 2U));
    static_assert(!std::is_copy_constructible_v<Buffer> && !std::is_move_constructible_v<Buffer>);
    std::array<Octet, logical> original{};
    std::uint32_t state = 0x7f4a7c15U;
    for (std::size_t i = 0U; i < Buffer::Pool::pair_count; ++i) {
        const auto start = i * pair_bytes;
        for (std::size_t j = 0U; j < page_bytes; ++j) {
            state ^= state << 13U;
            state ^= state >> 17U;
            state ^= state << 5U;
            const auto v = static_cast<Octet>(state & 0xffU);
            original[start+j] = original[start+page_bytes+j] = v;
        }
        original[start+page_bytes+29U+i] ^= static_cast<Octet>(0x81U+i);
    }
    const auto saved = original;
    auto expected = original;
    std::array<Octet, 37U> patch{};
    std::array<Octet, 11U> tail{};
    for (std::size_t i=0U; i<patch.size(); ++i)
        patch[i] = static_cast<Octet>(0xa0U+i);
    for (std::size_t i=0U; i<tail.size(); ++i)
        tail[i] = static_cast<Octet>(0x40U+i);
    const auto saved_patch = patch;
    const auto saved_tail = tail;

    Buffer buffer, trial;
    Buffer::ReadScratch read{};
    Buffer::WriteScratch write{};
    std::array<Octet, logical+2U> outward{};
    const auto full = Output{outward}.subspan(1U, logical);
    const auto complete = [&](const Buffer& candidate, const auto& want) noexcept {
        outward.fill(0x5aU);
        return candidate.read_into(0U, full, read, read_limit) == Status::restored &&
            outward.front()==0x5aU && outward.back()==0x5aU &&
            std::equal(full.begin(),full.end(),want.begin(),want.end());
    };
    const auto valid_charge = [](const Buffer::Charge& c) noexcept {
        return c.valid && c.ready && c.object_bytes==sizeof(Buffer) &&
            c.logical_size==logical && c.retained_bytes==c.object_bytes+c.record_capacity_bytes &&
            c.retained_bytes<logical;
    };
    const auto initial_empty = buffer.charge();
    outward.fill(0x5aU); write.staged.fill(0x73U);
    if (!initial_empty.valid || initial_empty.ready || initial_empty.object_bytes!=sizeof(Buffer) ||
        initial_empty.retained_bytes!=sizeof(Buffer) || initial_empty.record_capacity_bytes!=0U ||
        initial_empty.logical_size!=0U ||
        buffer.read_into(0U,full,read,read_limit)!=Status::uninitialized ||
        buffer.write_below(0U,patch,write,logical,write_limit,*stage2)!=Status::uninitialized ||
        buffer.read_into(0U,{},read,read_limit)!=Status::extent ||
        buffer.put_below(View{original}.first(logical-1U),write,logical,write_limit,*stage8)!=Status::extent ||
        buffer.put_below(original,write,logical,write_limit-1U,*stage8)!=Status::scratch_quota ||
        buffer.put_below(original,write,logical,write_limit,*stage8-1U)!=Status::staging_quota ||
        buffer.put_below(write.staged,write,logical,write_limit,*stage8)!=Status::overlap ||
        buffer.put_below(original,write,sizeof(Buffer),write_limit,*stage8)!=Status::quota ||
        !std::all_of(outward.begin(),outward.end(),[](auto n){return n==0x5aU;}) ||
        !std::all_of(write.staged.begin(),write.staged.end(),[](auto n){return n==0x73U;}) ||
        buffer.charge().ready) return false;

    if (buffer.put_below(original,write,logical,write_limit,*stage8)!=Status::stored ||
        !complete(buffer,expected)) return false;
    const auto initial = buffer.charge();
    if (!valid_charge(initial) ||
        trial.put_below(original,write,logical,write_limit,*stage8)!=Status::stored ||
        !complete(trial,expected) || trial.charge().retained_bytes!=initial.retained_bytes) return false;
    outward.fill(0x5aU); read.staged.fill(0x3cU); write.staged.fill(0x73U);
    if (buffer.read_into(max_size,Output{outward}.first(1U),read,read_limit)!=Status::extent ||
        buffer.read_into(logical-1U,Output{outward}.first(2U),read,read_limit)!=Status::extent ||
        buffer.read_into(0U,full,read,read_limit-1U)!=Status::scratch_quota ||
        buffer.read_into(0U,Output{read.staged}.first(1U),read,read_limit)!=Status::overlap ||
        buffer.write_below(max_size,patch,write,logical,write_limit,*stage2)!=Status::extent ||
        buffer.write_below(logical-1U,patch,write,logical,write_limit,*stage2)!=Status::extent ||
        buffer.write_below(0U,{},write,logical,write_limit,*stage2)!=Status::extent ||
        buffer.write_below(pair_bytes-7U,patch,write,logical,write_limit-1U,*stage2)!=Status::scratch_quota ||
        buffer.write_below(pair_bytes-7U,patch,write,logical,write_limit,*stage2-1U)!=Status::staging_quota ||
        buffer.write_below(0U,View{write.staged}.first(1U),write,logical,write_limit,*stage1)!=Status::overlap ||
        !std::all_of(outward.begin(),outward.end(),[](auto n){return n==0x5aU;}) ||
        !std::all_of(read.staged.begin(),read.staged.end(),[](auto n){return n==0x3cU;}) ||
        !std::all_of(write.staged.begin(),write.staged.end(),[](auto n){return n==0x73U;}) ||
        buffer.charge().retained_bytes!=initial.retained_bytes || !complete(buffer,expected)) return false;

    const auto patch_start = pair_bytes-7U;
    std::copy(patch.begin(),patch.end(),expected.begin()+static_cast<std::ptrdiff_t>(patch_start));
    if (trial.write_below(patch_start,patch,write,logical,write_limit,*stage2)!=Status::stored ||
        !complete(trial,expected)) return false;
    const auto updated = trial.charge();
    if (!valid_charge(updated) ||
        buffer.write_below(patch_start,patch,write,updated.retained_bytes,write_limit,*stage2)!=Status::quota ||
        buffer.charge().retained_bytes!=initial.retained_bytes || !complete(buffer,original) ||
        buffer.write_below(patch_start,patch,write,updated.retained_bytes+1U,write_limit,*stage2)!=Status::stored ||
        buffer.charge().retained_bytes!=updated.retained_bytes || !complete(buffer,expected)) return false;

    std::copy(tail.begin(),tail.end(),expected.end()-static_cast<std::ptrdiff_t>(tail.size()));
    if (buffer.write_below(logical-tail.size(),tail,write,logical,write_limit,*stage1)!=Status::stored ||
        !complete(buffer,expected)) return false;
    const auto tailed = buffer.charge();
    if (!valid_charge(tailed)) return false;
    const auto partial = [&](std::size_t offset,std::size_t length) noexcept {
        std::array<Octet, 39U> out{};
        out.fill(0xc3U);
        auto dst=Output{out}.subspan(1U,length);
        return buffer.read_into(offset,dst,read,read_limit)==Status::restored &&
            out.front()==0xc3U && out[length+1U]==0xc3U &&
            std::equal(dst.begin(),dst.end(),expected.begin()+static_cast<std::ptrdiff_t>(offset));
    };
    if (!partial(page_bytes-3U,9U) || !partial(pair_bytes-2U,11U) ||
        !partial(logical-1U,1U) ||
        buffer.put_below(original,write,logical,write_limit,*stage8)!=Status::stored ||
        !complete(buffer,original)) return false;
    const auto replaced=buffer.charge();
    if (!valid_charge(replaced) || replaced.retained_bytes!=initial.retained_bytes ||
        original!=saved || patch!=saved_patch || tail!=saved_tail) return false;
    if (report) {
        if (std::printf("FLITZ_RAM_ADAPTIVE_BUFFER_R1 bytes=65536 cross_pair=YES quota_rollback=YES exact=YES timing=NO physical=NO\n"
            "FLITZ_RAM_ADAPTIVE_BUFFER_CHARGE_R1 object=%zu initial_capacity=%zu initial_retained=%zu updated_retained=%zu tail_retained=%zu replaced_retained=%zu read_scratch=%zu writer_scratch=%zu\n",
            sizeof(Buffer),initial.record_capacity_bytes,initial.retained_bytes,updated.retained_bytes,
            tailed.retained_bytes,replaced.retained_bytes,read_limit,write_limit)<0 || std::fflush(stdout)!=0)
            return false;
    }
    return true;
}
} // namespace flitzram::experimental::adaptive_page::contract
