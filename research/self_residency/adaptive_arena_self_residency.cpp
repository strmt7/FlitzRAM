// Original developer-only A5 application-owned self-residency witness.
// One authored fixture and one retained representation in this process.
// No foreign process, address, lock, trim, service, driver, system memory
// interception, timer result, persistence, installation or deployment.
#if !defined(_WIN32) || !defined(_WIN64) || !defined(_M_X64) || defined(_M_ARM64) || defined(_M_ARM64EC)
#error This witness requires the qualified native Windows x64 process.
#endif
#include "probe.hpp"
#include "owned_adaptive_arena.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <limits>
#include <ranges>
#include <span>
#include <string_view>
#include <type_traits>

namespace ad = flitzram::experimental::adaptive_page;
namespace {
using Arena = ad::AnchoredAdaptiveArena;
using Byte = ad::Octet;
static_assert(std::is_same_v<Byte,frm::Octet>);
constexpr auto chunk = Arena::chunk_bytes;
constexpr auto logical = Arena::max_bytes;
constexpr auto pages_per_chunk = chunk/ad::page_bytes;
constexpr auto stage_limit = 48U*1024U*1024U;
static_assert(chunk==65536U && logical==16U*1024U*1024U && Arena::max_chunks==256U);
static_assert(ad::page_bytes==4096U && pages_per_chunk==16U && logical==frm::source_bytes);

enum class Fixture { zero, paired_near };
enum class Mode { raw, owned };
enum class Hold : unsigned { arguments=1, scratch, warm, generate, source, quota,
                            admission, read, canaries, parity, retained, counters, output };
void require(bool ok,Hold why) { if (!ok) throw why; }
constexpr const char* name(Fixture f) noexcept {return f==Fixture::zero?"zero":"near";}
constexpr const char* name(Mode m) noexcept {return m==Mode::raw?"raw":"owned";}
constexpr const char* digest(Fixture f) noexcept {
    return f==Fixture::zero
        ?"080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e"
        :"b33fe032d1c00014d4a59096c4feddc3426df169c83785ed5c5dc146cbd7fad9";
}

// Each chunk's body is generated independently by its absolute ordinal;
// no second full input or mutable generator state survives a boundary.
// A separate neutral fixed-body SHA-256 pin controls the whole source.
void generate(Fixture fixture,std::size_t index,ad::Output out) {
    require(index<Arena::max_chunks && out.size()==chunk,Hold::generate);
    if (fixture==Fixture::zero) {
        std::fill(out.begin(),out.end(),Byte{0});
        return;
    }
    for (std::size_t k=0U;k<pages_per_chunk/2U;++k) {
        const auto pair=static_cast<std::uint32_t>(index*(pages_per_chunk/2U)+k);
        std::uint32_t state=0x9e3779b9U+pair*0x85ebca6bU;
        if (state==0U) state=1U;
        const auto start=k*2U*ad::page_bytes;
        for (std::size_t j=0U;j<ad::page_bytes;++j) {
            state^=state<<13U;state^=state>>17U;state^=state<<5U;
            const auto v=static_cast<Byte>(state&0xffU);
            out[start+j]=out[start+ad::page_bytes+j]=v;
        }
        out[start+ad::page_bytes+11U]^=0x91U;
    }
}

struct ScratchPack {
    Arena::WriteScratch writer{};
    Arena::ReadScratch reader{};
    std::array<Byte,chunk> expected{};
    std::array<Byte,chunk+2U> outward{};
};
static_assert(std::is_nothrow_default_constructible_v<ScratchPack>);
static_assert(std::is_nothrow_destructible_v<ScratchPack>);
constexpr auto scratch_pages=(sizeof(ScratchPack)+frm::measured_page-1U)/frm::measured_page;
constexpr auto scratch_extent=scratch_pages*frm::measured_page;
static_assert(alignof(ScratchPack)<=frm::measured_page && scratch_extent>=sizeof(ScratchPack) &&
              scratch_extent<=1024U*1024U);

// The same separately measured/prefaulted bounded scratch mapping and
// empty arena object occur in both arms. Never trim, lock or hint an allocator.
class Scratch final {
    frm::Region storage_;
    ScratchPack* value_{};
public:
    Scratch() {
        storage_.acquire(scratch_extent);
        storage_.touch();
        value_=std::construct_at(reinterpret_cast<ScratchPack*>(storage_.bytes().data()));
    }
    Scratch(const Scratch&)=delete;
    Scratch& operator=(const Scratch&)=delete;
    ~Scratch() { if (value_) std::destroy_at(value_); }
    [[nodiscard]] ScratchPack& get() noexcept { return *value_; }
    void close() {
        require(value_!=nullptr && storage_.active(),Hold::scratch);
        std::destroy_at(value_);value_=nullptr;
        storage_.release(); // checked MEM_RELEASE or the witness cannot pass
    }
};

class Rows final {
    std::array<frm::Snapshot,5> rows_{};
    std::size_t next_{};
    static constexpr char order[]="BIRCD";
public:
    void sample(char label) {
        require(next_<rows_.size() && label==order[next_],Hold::counters);
        auto& current=rows_[next_];
        current.read(); // exact PROCESS_MEMORY_COUNTERS_EX2, current process only
        if (next_!=0U) {
            const auto& prior=rows_[next_-1U];
            // Internal chronology/monotonic consistency only; no timing
            // values, throughput or latency are reported by this witness.
            require(current.begin>=prior.end && current.kernel>=prior.kernel && current.user>=prior.user &&
                    current.peak_commit>=prior.peak_commit && current.peak_working>=prior.peak_working,
                    Hold::counters);
        }
        ++next_;
    }
    void print() const {
        require(next_==rows_.size(),Hold::output);
        for (std::size_t j=0U;j<next_;++j) {
            const auto& r=rows_[j];
            require(std::printf("FLITZ_RAM_A5_RESIDENCY_ROW phase=%c private_commit=%llu private_ws=%llu "
                                "working=%llu peak_commit=%llu peak_working=%llu shared_commit=%llu\n",
                                order[j],r.private_commit,r.private_ws,r.working,
                                r.peak_commit,r.peak_working,r.shared_commit)>0,Hold::output);
        }
    }
};

[[nodiscard]] bool charge_ok(const Arena::Charge& c,std::size_t count) noexcept {
    return c.valid && c.ready && c.chunks==count &&
           c.logical_size==count*chunk && c.object_bytes==sizeof(Arena)+count*sizeof(Arena::Chunk) &&
           c.record_capacity_bytes>0U && c.record_capacity_bytes<=
             (std::numeric_limits<std::size_t>::max)()-c.object_bytes &&
           c.retained_bytes==c.object_bytes+c.record_capacity_bytes;
}

// Both fresh-process arms warm the same existing allocator/codec path,
// self-counter API, ordinary kernel mapping and source SHA operation.
void warm(ScratchPack& s) {
    frm::Region page;
    page.acquire(frm::measured_page);page.touch();
    frm::verify_sha(page.bytes(),"ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7");
    page.release();
    Arena one;
    generate(Fixture::zero,0U,s.expected);
    require(one.put_all_below(s.expected,s.writer,chunk+sizeof(Arena),
                Arena::named_write_scratch_bytes(),stage_limit)==Arena::Status::stored &&
            charge_ok(one.charge(),1U),Hold::warm);
    const auto out=ad::Output{s.outward}.subspan(1U,chunk);
    s.outward.fill(0x5aU);
    require(one.read_into(0U,out,s.reader,Arena::named_read_scratch_bytes())==Arena::Status::restored &&
            s.outward.front()==0x5aU && s.outward.back()==0x5aU &&
            std::ranges::equal(out,s.expected),Hold::warm);
    frm::Snapshot trial{};trial.read();
}

// One selected source per arm. The original source Region in the owned
// arm must already be released before the second complete check.
void exact_read(Mode mode,frm::Region& raw,const Arena& arena,std::size_t at,
                ad::Output out,ScratchPack& s) {
    require(!out.empty() && out.size()<=chunk && at<logical && out.size()<=logical-at,Hold::read);
    if (mode==Mode::raw) {
        require(raw.active() && raw.size()==logical,Hold::source);
        std::memcpy(out.data(),raw.bytes().data()+at,out.size());
    } else {
        require(arena.read_into(at,out,s.reader,Arena::named_read_scratch_bytes())==Arena::Status::restored,
                Hold::read);
    }
}

void check_range(Fixture fixture,Mode mode,frm::Region& raw,const Arena& arena,
                 std::size_t at,std::size_t length,ScratchPack& s) {
    s.outward.fill(0x5aU);
    const auto out=ad::Output{s.outward}.subspan(1U,length);
    exact_read(mode,raw,arena,at,out,s);
    // During the first owned pass compare directly to the still-held input
    // as well as the independently pinned deterministic source generator.
    if (mode==Mode::owned && raw.active()) {
        require(raw.size()==logical && std::ranges::equal(out,raw.bytes().subspan(at,length)),Hold::parity);
    }
    require(s.outward.front()==0x5aU &&
            std::all_of(s.outward.begin()+static_cast<std::ptrdiff_t>(length+1U),s.outward.end(),
                        [](Byte b){return b==0x5aU;}),Hold::canaries);
    std::size_t done=0U;
    while (done<length) {
        const auto absolute=at+done;
        const auto index=absolute/chunk;
        const auto inside=absolute%chunk;
        const auto amount=(std::min)(length-done,chunk-inside);
        generate(fixture,index,s.expected);
        require(std::equal(out.begin()+static_cast<std::ptrdiff_t>(done),
                    out.begin()+static_cast<std::ptrdiff_t>(done+amount),
                    s.expected.begin()+static_cast<std::ptrdiff_t>(inside)),Hold::parity);
        done+=amount;
    }
}

// Complete exact bytes in reverse chunk order, then all adjacent
// cross-chunk 64 KiB reads and the exact terminal byte. Expected data is
// generated into one common 64 KiB buffer; no held 16 MiB oracle copy.
void complete(Fixture fixture,Mode mode,frm::Region& raw,const Arena& arena,ScratchPack& s) {
    for (std::size_t n=Arena::max_chunks;n!=0U;--n)
        check_range(fixture,mode,raw,arena,(n-1U)*chunk,chunk,s);
    for (std::size_t at=chunk;at<logical;at+=chunk)
        check_range(fixture,mode,raw,arena,at-13U,chunk,s);
    check_range(fixture,mode,raw,arena,logical-1U,1U,s);
}

int observe(Fixture fixture,Mode mode) {
    SYSTEM_INFO sys{};
    ::GetSystemInfo(&sys);
    require(sys.dwPageSize==frm::measured_page &&
            sys.dwAllocationGranularity>=frm::measured_page &&
            sys.dwAllocationGranularity%frm::measured_page==0U,Hold::counters);
    LARGE_INTEGER freq{};
    require(::QueryPerformanceFrequency(&freq)!=0 && freq.QuadPart>0,Hold::counters);

    Scratch common;
    auto& s=common.get();
    warm(s);
    Rows rows;
    std::size_t named=0U,object=0U,capacity=0U,raw_extent=0U;
    {
        Arena arena; // equal empty-object presence before the B sample
        frm::Region raw;
        const auto baseline=arena.charge();
        require(baseline.valid && !baseline.ready && baseline.chunks==0U &&
                baseline.object_bytes==sizeof(Arena) &&
                baseline.record_capacity_bytes==0U && baseline.retained_bytes==sizeof(Arena),
                Hold::retained);
        rows.sample('B');
        raw.acquire(logical);
        for (std::size_t i=0U;i<Arena::max_chunks;++i)
            generate(fixture,i,raw.bytes().subspan(i*chunk,chunk));
        raw.touch();
        frm::verify_sha(raw.bytes(),digest(fixture)); // exact complete original source
        rows.sample('I');

        if (mode==Mode::owned) {
            require(arena.put_all_below(raw.bytes(),s.writer,
                        logical+sizeof(Arena),Arena::named_write_scratch_bytes(),stage_limit)
                    ==Arena::Status::stored,Hold::admission);
            const auto charge=arena.charge();
            require(charge_ok(charge,Arena::max_chunks) &&
                    charge.retained_bytes<logical+sizeof(Arena),Hold::quota);
            // Complete candidate readback while original source is held,
            // then checked explicit release; failure is never reported as a reduction.
            complete(fixture,mode,raw,arena,s);
            raw.release();
            require(!raw.active() && raw.size()==0U &&
                    arena.charge().retained_bytes==charge.retained_bytes,Hold::retained);
            named=charge.retained_bytes;object=charge.object_bytes;
            capacity=charge.record_capacity_bytes;raw_extent=0U;
        }else{
            // The identical whole source and first complete comparison.
            // No adaptive record is built in this arm after common warmup.
            complete(fixture,mode,raw,arena,s);
            const auto empty=arena.charge();
            require(raw.active() && raw.size()==logical && empty.valid && !empty.ready &&
                    empty.retained_bytes==sizeof(Arena),Hold::retained);
            named=logical+sizeof(Arena);object=sizeof(Arena);capacity=0U;raw_extent=logical;
        }
        rows.sample('R');
        complete(fixture,mode,raw,arena,s); // exact cold read after retention transition
        if (mode==Mode::owned) {
            const auto c=arena.charge();
            require(!raw.active() && charge_ok(c,Arena::max_chunks) &&
                    c.retained_bytes==named && c.record_capacity_bytes==capacity,Hold::retained);
        }else{
            require(raw.active() && raw.size()==raw_extent && !arena.charge().ready,Hold::retained);
        }
        rows.sample('C');
        if (mode==Mode::raw) raw.release();
        // Both actual retained representations are retired by this exit;
        // the A5 destructor releases its own heap objects. No guarantee
        // is made that the allocator returns all heap pages to Windows.
    }
    rows.sample('D');
    common.close();
    require(std::printf("FLITZ_RAM_A5_RESIDENCY_R1 fixture=%s mode=%s logical=%zu source_sha256=%s "
                        "owner_named=%zu object=%zu record_capacity=%zu raw_region=%zu common_scratch=%zu "
                        "writer_scratch=%zu reader_scratch=%zu complete_passes=2 reverse_chunks=256 "
                        "cross_boundaries=255 canaries=YES raw_release=YES raw_released_before_retention=%s self_only=YES timing=NO os_wide=NO\n",
                        name(fixture),name(mode),logical,digest(fixture),named,object,capacity,raw_extent,
                        scratch_extent,Arena::named_write_scratch_bytes(),Arena::named_read_scratch_bytes(),mode==Mode::owned?"YES":"NO")>0,
            Hold::output);
    rows.print();
    require(std::printf("FLITZ_RAM_A5_SELF_RESIDENCY_COMPLETE exact=YES current_commit_and_private_ws=SEPARATE "
                        "native_self=YES gpu=NO whole_os=NO timing=NO\n")>0 &&
            std::fflush(stdout)==0,Hold::output);
    return 0;
}
} // namespace

int main(int argc,char** argv) {
    try {
        require(argc==3,Hold::arguments);
        const std::string_view fixture{argv[1]},mode{argv[2]};
        require((fixture=="zero" || fixture=="near") && (mode=="raw" || mode=="owned"),Hold::arguments);
        return observe(fixture=="zero"?Fixture::zero:Fixture::paired_near,mode=="raw"?Mode::raw:Mode::owned);
    } catch (Hold why) {
        (void)std::printf("FLITZ_RAM_A5_SELF_RESIDENCY_HOLD code=%u\n",static_cast<unsigned>(why));
    } catch (frm::Fault why) {
        (void)std::printf("FLITZ_RAM_A5_SELF_RESIDENCY_HOLD region_code=%u\n",static_cast<unsigned>(why));
    } catch (...) {
        (void)std::printf("FLITZ_RAM_A5_SELF_RESIDENCY_HOLD other=YES\n");
    }
    (void)std::fflush(stdout);
    return 78;
}
