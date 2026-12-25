// Original nonshipping software WARP DXC-only authored cohort. Exactly one
// fixed synthetic role per fresh process and no user data. The previous
// diagnostic ladder, complete first five native/software outcomes and complex
// FXC HOLD remain unchanged. No FXC compile/dispatch, hardware, timing or release.
#if !defined(_WIN32)
#error This witness requires the admitted stock Windows D3D12 runtime.
#endif
#include "gpu_compact_d3d12.hpp"
#include "owned_adaptive_page.hpp"
#include <dxgi1_4.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <span>
#include <vector>

namespace g = flitzram::experimental::adaptive_page::gpu_compact;
namespace a = flitzram::experimental::adaptive_page;
namespace {
template<class T> using Ref = g::d3d12_detail::Ref<T>;
class Handle final {
    HANDLE value_{INVALID_HANDLE_VALUE};
public:
    explicit Handle(HANDLE value) noexcept : value_(value) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { if (valid()) (void)CloseHandle(value_); }
    [[nodiscard]] bool valid() const noexcept {
        return value_ != nullptr && value_ != INVALID_HANDLE_VALUE;
    }
    [[nodiscard]] HANDLE get() const noexcept { return value_; }
};

// Fixed ASCII lines go directly to the captured pipe, not CRT buffering.
// A failed/short write has no useful progress authority. In particular,
// do not unwind a submitted list when completion is unknown.
void progress(const char* role, const char* phase) noexcept {
    std::array<char,128> line{};
    std::size_t used{};
    const auto append=[&](const char* text) noexcept {
        while (*text!='\0') {
            if (used==line.size()) std::_Exit(78);
            line[used++]=*text++;
        }
    };
    append("FLITZ_RAM_WARP_PROGRESS role=");
    append(role);
    append(" phase=");
    append(phase);
    append("\r\n");
    const auto output=GetStdHandle(STD_OUTPUT_HANDLE);
    const auto expected=static_cast<DWORD>(used);
    DWORD written{};
    if (output==nullptr || output==INVALID_HANDLE_VALUE ||
        !WriteFile(output,line.data(),expected,&written,nullptr) || written!=expected)
        std::_Exit(78);
}

[[nodiscard]] bool hold(const char* role, const char* phase, HRESULT hr,
                        bool completion_unknown = false) noexcept {
    (void)std::printf("FLITZ_RAM_WARP_HOLD role=%s phase=%s hr=%08lX completion=%s\n",
                     role, phase, static_cast<unsigned long>(hr),
                     completion_unknown ? "UNASSESSED" : "NOT_CLAIMED");
    (void)std::fflush(stdout);
    // A submitted list with unknown retirement must never unwind into
    // destruction/reuse of resources, list, allocator, queue, event or device.
    // Terminate only this standalone test process without stack unwinding.
    // The actor must not launch a successor on this receipt. Process exit
    // does not establish hardware/driver/queue completion.
    if (completion_unknown) std::_Exit(78);
    return false;
}
[[nodiscard]] constexpr bool exact_ok(HRESULT hr) noexcept {return hr == S_OK;}
enum class Completion { complete, sentinel, wait_unknown, fence_unknown, device_unknown };
[[nodiscard]] constexpr Completion classify(DWORD wait, UINT64 completed, HRESULT reason) noexcept {
    if (completed == (std::numeric_limits<UINT64>::max)()) return Completion::sentinel;
    if (wait != WAIT_OBJECT_0) return Completion::wait_unknown;
    if (completed != 1u) return Completion::fence_unknown;
    return exact_ok(reason) ? Completion::complete : Completion::device_unknown;
}
static_assert(exact_ok(S_OK) && !exact_ok(S_FALSE) && !exact_ok(E_FAIL));
static_assert(classify(WAIT_OBJECT_0,1u,S_OK)==Completion::complete);
static_assert(classify(WAIT_OBJECT_0,(std::numeric_limits<UINT64>::max)(),S_OK)==Completion::sentinel);
static_assert(classify(WAIT_TIMEOUT,1u,S_OK)==Completion::wait_unknown);
static_assert(classify(WAIT_OBJECT_0,0u,S_OK)==Completion::fence_unknown);
static_assert(classify(WAIT_OBJECT_0,2u,S_OK)==Completion::fence_unknown);
static_assert(classify(WAIT_OBJECT_0,1u,S_FALSE)==Completion::device_unknown);
static_assert(classify(WAIT_OBJECT_0,1u,DXGI_ERROR_DEVICE_REMOVED)==Completion::device_unknown);

[[nodiscard]] bool read_shader(const wchar_t* name, const char* role,
                               std::vector<std::byte>& body) {
    // The parent actor admits the fixed private cwd, ancestors, exactly
    // generated artifact bytes and source/tool provenance. Hold only the
    // selected ordinary last component here, deny write/delete during read.
    Handle file(CreateFileW(name, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!file.valid() || GetFileType(file.get()) != FILE_TYPE_DISK)
        return hold(role,"shader-open",E_FAIL);
    FILE_ATTRIBUTE_TAG_INFO tag{};
    FILE_STANDARD_INFO before{},after{};
    FILE_BASIC_INFO first{},last{};
    FILE_ID_INFO id1{},id2{};
    if (!GetFileInformationByHandleEx(file.get(),FileAttributeTagInfo,&tag,static_cast<DWORD>(sizeof(tag))) ||
        (tag.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) != 0u ||
        !GetFileInformationByHandleEx(file.get(),FileStandardInfo,&before,static_cast<DWORD>(sizeof(before))) ||
        !GetFileInformationByHandleEx(file.get(),FileBasicInfo,&first,static_cast<DWORD>(sizeof(first))) ||
        !GetFileInformationByHandleEx(file.get(),FileIdInfo,&id1,static_cast<DWORD>(sizeof(id1))) ||
        before.Directory || before.DeletePending || before.NumberOfLinks != 1u ||
        before.EndOfFile.QuadPart <= 0 ||
        before.EndOfFile.QuadPart > static_cast<LONGLONG>(g::D3D12Recording::max_shader_bytes))
        return hold(role,"shader-held",E_FAIL);
    body.resize(static_cast<std::size_t>(before.EndOfFile.QuadPart));
    DWORD got{};
    if (!ReadFile(file.get(),body.data(),static_cast<DWORD>(body.size()),&got,nullptr) ||
        got != static_cast<DWORD>(body.size()))
        return hold(role,"shader-read",E_FAIL);
    std::byte tail{};
    if (!ReadFile(file.get(),&tail,1u,&got,nullptr) || got != 0u ||
        !GetFileInformationByHandleEx(file.get(),FileStandardInfo,&after,static_cast<DWORD>(sizeof(after))) ||
        !GetFileInformationByHandleEx(file.get(),FileBasicInfo,&last,static_cast<DWORD>(sizeof(last))) ||
        !GetFileInformationByHandleEx(file.get(),FileIdInfo,&id2,static_cast<DWORD>(sizeof(id2))) ||
        after.EndOfFile.QuadPart != before.EndOfFile.QuadPart ||
        after.Directory || after.DeletePending || after.NumberOfLinks != 1u ||
        first.CreationTime.QuadPart != last.CreationTime.QuadPart ||
        first.LastWriteTime.QuadPart != last.LastWriteTime.QuadPart ||
        first.ChangeTime.QuadPart != last.ChangeTime.QuadPart ||
        first.FileAttributes != last.FileAttributes ||
        id1.VolumeSerialNumber != id2.VolumeSerialNumber ||
        std::memcmp(&id1.FileId,&id2.FileId,sizeof(id1.FileId)) != 0)
        return hold(role,"shader-repeat",E_FAIL);
    return true;
}

enum class Fixture { zero, periodic, high_entropy, mixed };
enum class PagePattern { zero, periodic, high_entropy, sparse };

[[nodiscard]] constexpr PagePattern pattern(Fixture fixture, std::size_t page) noexcept {
    switch (fixture) {
    case Fixture::zero: return PagePattern::zero;
    case Fixture::periodic: return PagePattern::periodic;
    case Fixture::high_entropy: return PagePattern::high_entropy;
    case Fixture::mixed:
        switch (page%4u) {
        case 0u: return PagePattern::zero;
        case 1u: return PagePattern::periodic;
        case 2u: return PagePattern::high_entropy;
        default: return PagePattern::sparse;
        }
    }
    return PagePattern::zero;
}
[[nodiscard]] constexpr std::uint32_t pattern_step(std::uint32_t x) noexcept {
    x^=x<<13u; x^=x>>17u; x^=x<<5u;
    return x;
}
[[nodiscard]] constexpr std::uint32_t page_seed(std::size_t page) noexcept {
    return (0x9E3779B9u ^ (static_cast<std::uint32_t>(page)*0x85EBCA6Bu))|1u;
}
[[nodiscard]] constexpr g::Octet sample(PagePattern selected, std::size_t page,
                                       std::size_t i, std::uint32_t& state) noexcept {
    switch (selected) {
    case PagePattern::zero: return 0u;
    case PagePattern::periodic:
        return static_cast<g::Octet>(((i%31u)*17u+page*13u+5u)&255u);
    case PagePattern::high_entropy:
        state=pattern_step(state);
        return static_cast<g::Octet>(state>>24u);
    case PagePattern::sparse:
        return (i%257u==0u || i>=g::page_bytes-3u)
            ? static_cast<g::Octet>((i+page*29u+71u)&255u) : static_cast<g::Octet>(page&255u);
    }
    return 0u;
}
static_assert(pattern(Fixture::mixed,0u)==PagePattern::zero &&
              pattern(Fixture::mixed,1u)==PagePattern::periodic &&
              pattern(Fixture::mixed,2u)==PagePattern::high_entropy &&
              pattern(Fixture::mixed,31u)==PagePattern::sparse);
static_assert(page_seed(0u)!=0u && pattern_step(page_seed(0u))!=page_seed(0u));

struct AuthoredBatch {
    std::size_t pages;
    std::vector<g::Octet> raw;
    std::vector<g::Word> input, expected, flags, actual, actual_flags;
    std::vector<g::Octet> compact, cpu_compact;
    explicit AuthoredBatch(std::size_t n, Fixture fixture) :
        pages(n), raw(n*g::page_bytes), input(n*g::input_stride),
        expected(n*g::output_stride), flags(n*g::status_stride),
        actual(n*g::output_stride), actual_flags(n*g::status_stride),
        compact(n*g::compact_bytes), cpu_compact(n*g::compact_bytes) {
        for (std::size_t page=0u;page<n;++page) {
            auto state=page_seed(page);
            const auto selected=pattern(fixture,page);
            for (std::size_t i=0u;i<g::page_bytes;++i)
                raw[page*g::page_bytes+i]=sample(selected,page,i,state);
        }
    }
};

[[nodiscard]] bool run_case(ID3D12Device* device, const char* role,
                            D3D_SHADER_MODEL requested, std::span<const std::byte> shader,
                            std::size_t pages, Fixture fixture, const char* progress_role) {
    progress(progress_role,"case-entry");
    if (!device || !g::valid_count(pages) || shader.empty())
        return hold(role,"case-admission",E_INVALIDARG);
    progress(progress_role,"shader-model-start");
    D3D12_FEATURE_DATA_SHADER_MODEL mode{requested};
    auto hr=device->CheckFeatureSupport(D3D12_FEATURE_SHADER_MODEL,&mode,static_cast<UINT>(sizeof(mode)));
    if (!exact_ok(hr) || mode.HighestShaderModel<requested)
        return hold(role,"shader-model",exact_ok(hr)?E_NOTIMPL:hr);
    // Allocate all transport buffers before submission. The input and full
    // CPU oracle remain immutable during native command-list use.
    progress(progress_role,"cpu-oracle-start");
    AuthoredBatch b(pages,fixture);
    if (g::pack_input(pages,b.raw,b.input)!=g::Result::admissible ||
        g::cpu_fallback(pages,b.input,b.expected,b.flags)!=g::Result::admissible ||
        g::materialize(pages,b.input,b.expected,b.flags,b.cpu_compact)!=g::Result::admissible)
        return hold(role,"cpu-oracle",E_UNEXPECTED);

    progress(progress_role,"cpu-oracle-complete");
    Ref<ID3D12CommandQueue> queue;
    D3D12_COMMAND_QUEUE_DESC desc{};
    desc.Type=D3D12_COMMAND_LIST_TYPE_DIRECT;
    desc.Priority=D3D12_COMMAND_QUEUE_PRIORITY_NORMAL;
    auto** queue_out=queue.put();
    progress(progress_role,"queue-start");
    hr=device->CreateCommandQueue(&desc,IID_PPV_ARGS(queue_out));
    if (!exact_ok(hr) || !queue.get()) return hold(role,"queue",exact_ok(hr)?E_UNEXPECTED:hr);
    progress(progress_role,"queue-complete");
    Ref<ID3D12CommandAllocator> allocator;
    auto** allocator_out=allocator.put();
    progress(progress_role,"allocator-start");
    hr=device->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT,IID_PPV_ARGS(allocator_out));
    if (!exact_ok(hr) || !allocator.get()) return hold(role,"allocator",exact_ok(hr)?E_UNEXPECTED:hr);
    progress(progress_role,"allocator-complete");
    Ref<ID3D12GraphicsCommandList> list;
    auto** list_out=list.put();
    progress(progress_role,"list-start");
    hr=device->CreateCommandList(0u,D3D12_COMMAND_LIST_TYPE_DIRECT,allocator.get(),nullptr,IID_PPV_ARGS(list_out));
    if (!exact_ok(hr) || !list.get()) return hold(role,"list",exact_ok(hr)?E_UNEXPECTED:hr);
    progress(progress_role,"list-complete");
    Ref<ID3D12Fence> fence;
    auto** fence_out=fence.put();
    progress(progress_role,"fence-start");
    hr=device->CreateFence(0u,D3D12_FENCE_FLAG_NONE,IID_PPV_ARGS(fence_out));
    if (!exact_ok(hr) || !fence.get() || fence.get()->GetCompletedValue()!=0u)
        return hold(role,"fence",exact_ok(hr)?E_UNEXPECTED:hr);
    progress(progress_role,"fence-complete");
    Handle event(CreateEventW(nullptr,FALSE,FALSE,nullptr));
    if (!event.valid()) return hold(role,"event",E_FAIL);
    progress(progress_role,"event-complete");
    g::D3D12Recording recording;
    progress(progress_role,"prepare-start");
    hr=recording.prepare(device,pages,b.input,shader);
    if (!exact_ok(hr)) return hold(role,"prepare",hr);
    progress(progress_role,"prepare-complete");
    hr=recording.record(list.get());
    if (!exact_ok(hr)) return hold(role,"record",hr);
    progress(progress_role,"record-complete");
    hr=list.get()->Close();
    if (!exact_ok(hr)) return hold(role,"close",hr);
    progress(progress_role,"close-complete");
    if (!recording.recorded_readback() || recording.recorded_output_bytes()!=b.actual.size()*sizeof(g::Word) ||
        recording.recorded_status_bytes()!=b.actual_flags.size()*sizeof(g::Word) ||
        !exact_ok(device->GetDeviceRemovedReason()))
        return hold(role,"pre-submit",E_UNEXPECTED);

    progress(progress_role,"pre-submit-complete");
    ID3D12CommandList* submitted[]{list.get()};
    progress(progress_role,"submit-start");
    queue.get()->ExecuteCommandLists(1u,submitted);
    // Beginning here, any missing exact completion authority is sticky.
    progress(progress_role,"submit-returned");
    hr=queue.get()->Signal(fence.get(),1u);
    if (!exact_ok(hr)) return hold(role,"signal",hr,true);
    progress(progress_role,"signal-accepted");
    hr=fence.get()->SetEventOnCompletion(1u,event.get());
    if (!exact_ok(hr)) return hold(role,"fence-event",hr,true);
    progress(progress_role,"fence-event-accepted");
    const auto wait=WaitForSingleObject(event.get(),60000u);
    progress(progress_role,"wait-returned");
    const auto completed=fence.get()->GetCompletedValue();
    progress(progress_role,"fence-value-returned");
    const auto removed=device->GetDeviceRemovedReason();
    progress(progress_role,"device-reason-returned");
    switch(classify(wait,completed,removed)) {
    case Completion::complete: break;
    case Completion::sentinel: return hold(role,"fence-sentinel",exact_ok(removed)?E_UNEXPECTED:removed,true);
    case Completion::wait_unknown: return hold(role,"wait-unknown",E_FAIL,true);
    case Completion::fence_unknown: return hold(role,"fence-unknown",E_UNEXPECTED,true);
    case Completion::device_unknown: return hold(role,"device-unknown",removed,true);
    }

    // Only the exact fence=1 and device S_OK permit readback. The complete
    // both word sets, not just status or a sample, are compared to CPU.
    progress(progress_role,"completion-proven");
    auto* readback=recording.recorded_readback();
    const auto output_bytes=static_cast<std::size_t>(recording.recorded_output_bytes());
    const auto status_bytes=static_cast<std::size_t>(recording.recorded_status_bytes());
    const D3D12_RANGE read_range{0u,output_bytes+status_bytes};
    const D3D12_RANGE no_writes{0u,0u};
    void* mapped{};
    progress(progress_role,"readback-map-start");
    hr=readback->Map(0u,&read_range,&mapped);
    if (!exact_ok(hr)) return hold(role,"readback-map",hr);
    if (!mapped) {
        readback->Unmap(0u,&no_writes);
        return hold(role,"readback-map-null",E_UNEXPECTED);
    }
    progress(progress_role,"readback-mapped");
    std::memcpy(b.actual.data(),mapped,output_bytes);
    std::memcpy(b.actual_flags.data(),static_cast<const std::byte*>(mapped)+output_bytes,status_bytes);
    readback->Unmap(0u,&no_writes);
    progress(progress_role,"readback-unmapped");
    hr=device->GetDeviceRemovedReason();
    if (!exact_ok(hr) || fence.get()->GetCompletedValue()!=1u)
        return hold(role,"readback-retirement",exact_ok(hr)?E_UNEXPECTED:hr);
    progress(progress_role,"readback-retirement-proven");
    if (b.actual!=b.expected || b.actual_flags!=b.flags ||
        g::validate(pages,b.input,b.actual,b.actual_flags)!=g::Result::admissible ||
        g::materialize(pages,b.input,b.actual,b.actual_flags,b.compact)!=g::Result::admissible ||
        b.compact!=b.cpu_compact)
        return hold(role,"whole-parity",E_UNEXPECTED);
    progress(progress_role,"whole-parity-proven");
    for (std::size_t k=0u;k<pages;++k) {
        a::EncodeScratch work{};
        a::HistoryExtra extra{};
        a::CompactParseScratch old{};
        old.predecessors.fill(0xE7u);
        const auto q=g::ConstOctets(b.raw).subspan(k*g::page_bytes,g::page_bytes);
        if (!a::writer_detail::surrogate_matches(q,work,extra,old))
            return hold(role,"owner-oracle",E_UNEXPECTED);
        const auto got=g::ConstOctets(b.compact).subspan(k*g::compact_bytes,g::compact_bytes);
        if (!std::equal(got.begin(),got.end(),old.predecessors.begin(),old.predecessors.end()))
            return hold(role,"owner-byte-parity",E_UNEXPECTED);

        // Independent existing CPU-owned record and fresh cold restore. The
        // GPU-produced predecessor bytes are not injected into this owner;
        // the proven identical predecessor transport remains the native result.
        a::OwnedAdaptivePage owner;
        if (owner.put_compact_surrogate_deep_below(q,work,extra,old,8192u)!=a::Retain::stored)
            return hold(role,"cold-owner-store",E_UNEXPECTED);
        if (owner.charge().retained()>=8192u)
            return hold(role,"cold-owner-charge",E_UNEXPECTED);
        std::array<g::Octet,a::scratch_bytes> scratch{};
        scratch.fill(0xD5u);
        std::array<g::Octet,g::page_bytes+2u> guarded{};
        guarded.fill(0xA7u);
        auto restored=a::Output(guarded).subspan(1u,g::page_bytes);
        if (owner.copy_page_into(a::Output(scratch),restored)!=a::Result::restored ||
            guarded.front()!=0xA7u || guarded.back()!=0xA7u ||
            !std::equal(q.begin(),q.end(),restored.begin(),restored.end()))
            return hold(role,"cold-owner-parity",E_UNEXPECTED);
    }
    progress(progress_role,"owner-parity-proven");
    progress(progress_role,"cold-owner-proven");
    if (std::printf("FLITZ_RAM_WARP_CASE role=%s pages=%zu output_words=%zu status_words=%zu compact_bytes=%zu "
                    "fence=1 software=YES parity=YES owner=YES cold_cpu_pages=%zu timing=NO\n",
                    role,pages,b.actual.size(),b.actual_flags.size(),b.compact.size(),pages)<0 ||
        std::fflush(stdout)!=0)
        return false;
    return true;
}

enum class Cohort { zero_one, periodic_one, high_one, mixed_thirty_two };
[[nodiscard]] bool decode_role(const char* arg, Cohort& selected) noexcept {
    if (std::strcmp(arg,"dxc-zero-1")==0) selected=Cohort::zero_one;
    else if (std::strcmp(arg,"dxc-periodic-1")==0) selected=Cohort::periodic_one;
    else if (std::strcmp(arg,"dxc-high-1")==0) selected=Cohort::high_one;
    else if (std::strcmp(arg,"dxc-mixed-32")==0) selected=Cohort::mixed_thirty_two;
    else return false;
    return true;
}
} // namespace

int main(int argc,char** argv) {
    progress("host","main-entry");
    Cohort selected{};
    if (argc!=2 || !decode_role(argv[1],selected))
        return hold("host","fixed-arguments",E_INVALIDARG)?0:78;
    const char* role=selected==Cohort::zero_one?"dxc-zero-1":
                     selected==Cohort::periodic_one?"dxc-periodic-1":
                     selected==Cohort::high_one?"dxc-high-1":"dxc-mixed-32";
    const auto fixture=selected==Cohort::zero_one?Fixture::zero:
                       selected==Cohort::periodic_one?Fixture::periodic:
                       selected==Cohort::high_one?Fixture::high_entropy:Fixture::mixed;
    const std::size_t pages=selected==Cohort::mixed_thirty_two?32u:1u;
    try {
        std::vector<std::byte> shader;
        progress(role,"shader-selection-start");
        if (!read_shader(L"gpu_compact_dxc.cso",role,shader)) return 78;
        progress(role,"shader-selection-complete");
        {
            Ref<IDXGIFactory4> factory;
            auto** factory_out=factory.put();
            progress(role,"factory-start");
            auto hr=CreateDXGIFactory1(IID_PPV_ARGS(factory_out));
            if (!exact_ok(hr) || !factory.get()) return hold(role,"factory",exact_ok(hr)?E_UNEXPECTED:hr)?0:78;
            progress(role,"factory-complete");
            Ref<IDXGIAdapter1> adapter;
            auto** adapter_out=adapter.put();
            progress(role,"warp-adapter-start");
            hr=factory.get()->EnumWarpAdapter(IID_PPV_ARGS(adapter_out));
            if (!exact_ok(hr) || !adapter.get()) return hold(role,"warp-adapter",exact_ok(hr)?E_UNEXPECTED:hr)?0:78;
            progress(role,"warp-adapter-complete");
            DXGI_ADAPTER_DESC1 desc{};
            progress(role,"adapter-desc-start");
            hr=adapter.get()->GetDesc1(&desc);
            if (!exact_ok(hr) || (desc.Flags&static_cast<UINT>(DXGI_ADAPTER_FLAG_SOFTWARE))==0u)
                return hold(role,"software-adapter",exact_ok(hr)?E_UNEXPECTED:hr)?0:78;
            progress(role,"software-adapter-proven");
            Ref<ID3D12Device> device;
            auto** device_out=device.put();
            progress(role,"device-start");
            hr=D3D12CreateDevice(adapter.get(),D3D_FEATURE_LEVEL_11_0,IID_PPV_ARGS(device_out));
            if (!exact_ok(hr) || !device.get()) return hold(role,"device",exact_ok(hr)?E_UNEXPECTED:hr)?0:78;
            progress(role,"device-created");
            if (device.get()->GetNodeCount()!=1u || !exact_ok(device.get()->GetDeviceRemovedReason()))
                return hold(role,"device-state",E_NOTIMPL)?0:78;
            progress(role,"device-state-proven");
            progress(role,"case-call");
            if (!run_case(device.get(),"dxc",D3D_SHADER_MODEL_6_0,shader,pages,fixture,role)) return 78;
            progress(role,"case-returned");
        }
        progress(role,"device-scope-returned");
        const auto words=pages*(g::output_stride+g::status_stride);
        if (std::printf("FLITZ_RAM_WARP_DXC_COHORT role=%s stage=PASS pages=%zu readback_words=%zu "
                        "fence=1 software=YES hardware=NO timing=NO\n",role,pages,words)<0 ||
            std::fflush(stdout)!=0) return 78;
        return 0;
    } catch (...) {
        return hold(role,"exception",E_FAIL)?0:78;
    }
}
