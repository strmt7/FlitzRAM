// Original hosted WARP compute parity witness only. The independently
// admitted actor must supply this exact source and the two freshly compiled
// stock shader artifacts under fixed names in a private stage.
// No physical adapter selection, driver change, signing, timing or release.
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

struct AuthoredBatch {
    std::size_t pages;
    std::vector<g::Octet> raw;
    std::vector<g::Word> input, expected, flags, actual, actual_flags;
    std::vector<g::Octet> compact, cpu_compact;
    explicit AuthoredBatch(std::size_t n) :
        pages(n), raw(n*g::page_bytes), input(n*g::input_stride),
        expected(n*g::output_stride), flags(n*g::status_stride),
        actual(n*g::output_stride), actual_flags(n*g::status_stride),
        compact(n*g::compact_bytes), cpu_compact(n*g::compact_bytes) {
        for (std::size_t page=0u;page<n;++page) {
            for (std::size_t i=0u;i<g::page_bytes;++i) {
                raw[page*g::page_bytes+i]= (page&1u)!=0u ? g::Octet{0} :
                    static_cast<g::Octet>((i*73u+i/127u+19u+page*13u)&255u);
            }
        }
    }
};

[[nodiscard]] bool run_case(ID3D12Device* device, const char* role,
                            D3D_SHADER_MODEL requested, std::span<const std::byte> shader,
                            std::size_t pages, const char* progress_role) {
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
    AuthoredBatch b(pages);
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
    }
    progress(progress_role,"owner-parity-proven");
    if (std::printf("FLITZ_RAM_WARP_CASE role=%s pages=%zu output_words=%zu status_words=%zu compact_bytes=%zu "
                    "fence=1 software=YES parity=YES owner=YES timing=NO\n",
                    role,pages,b.actual.size(),b.actual_flags.size(),b.compact.size())<0 ||
        std::fflush(stdout)!=0)
        return false;
    return true;
}
} // namespace

int main(int argc,char**) {
    progress("host","main-entry");
    if (argc!=1) return hold("host","fixed-arguments",E_INVALIDARG)?0:78;
    try {
        progress("host","shader-vectors-start");
        std::vector<std::byte> fxc,dxc;
        progress("host","fxc-read-start");
        if (!read_shader(L"gpu_compact_fxc.cso","fxc",fxc)) return 78;
        progress("host","fxc-read-complete");
        progress("host","dxc-read-start");
        if (!read_shader(L"gpu_compact_dxc.cso","dxc",dxc)) return 78;
        progress("host","dxc-read-complete");
        Ref<IDXGIFactory4> factory;
        auto** factory_out=factory.put();
        progress("host","factory-start");
        auto hr=CreateDXGIFactory1(IID_PPV_ARGS(factory_out));
        if (!exact_ok(hr) || !factory.get()) return hold("host","factory",exact_ok(hr)?E_UNEXPECTED:hr)?0:78;
        progress("host","factory-complete");
        Ref<IDXGIAdapter1> adapter;
        auto** adapter_out=adapter.put();
        progress("host","warp-adapter-start");
        hr=factory.get()->EnumWarpAdapter(IID_PPV_ARGS(adapter_out));
        if (!exact_ok(hr) || !adapter.get()) return hold("host","warp-adapter",exact_ok(hr)?E_UNEXPECTED:hr)?0:78;
        progress("host","warp-adapter-complete");
        DXGI_ADAPTER_DESC1 desc{};
        progress("host","adapter-desc-start");
        hr=adapter.get()->GetDesc1(&desc);
        if (!exact_ok(hr) || (desc.Flags&static_cast<UINT>(DXGI_ADAPTER_FLAG_SOFTWARE))==0u)
            return hold("host","software-adapter",exact_ok(hr)?E_UNEXPECTED:hr)?0:78;
        progress("host","software-adapter-proven");
        Ref<ID3D12Device> device;
        auto** device_out=device.put();
        progress("host","device-start");
        hr=D3D12CreateDevice(adapter.get(),D3D_FEATURE_LEVEL_11_0,IID_PPV_ARGS(device_out));
        if (!exact_ok(hr) || !device.get()) return hold("host","device",exact_ok(hr)?E_UNEXPECTED:hr)?0:78;
        progress("host","device-created");
        if (device.get()->GetNodeCount()!=1u || !exact_ok(device.get()->GetDeviceRemovedReason()))
            return hold("host","device-state",E_NOTIMPL)?0:78;
        progress("host","device-state-proven");
        progress("fxc-1","case-call");
        if (!run_case(device.get(),"fxc",D3D_SHADER_MODEL_5_1,fxc,1u,"fxc-1")) return 78;
        progress("fxc-1","case-returned");
        progress("fxc-32","case-call");
        if (!run_case(device.get(),"fxc",D3D_SHADER_MODEL_5_1,fxc,32u,"fxc-32")) return 78;
        progress("fxc-32","case-returned");
        progress("dxc-1","case-call");
        if (!run_case(device.get(),"dxc",D3D_SHADER_MODEL_6_0,dxc,1u,"dxc-1")) return 78;
        progress("dxc-1","case-returned");
        progress("dxc-32","case-call");
        if (!run_case(device.get(),"dxc",D3D_SHADER_MODEL_6_0,dxc,32u,"dxc-32")) return 78;
        progress("dxc-32","case-returned");
        progress("host","cases-complete");
        if (std::printf("FLITZ_RAM_WARP_PARITY cases=4 authored_pages=66 software=YES exact_fxc=YES exact_dxc=YES "
                        "hardware=NO timing=NO native_loader_graph=UNASSESSED\n")<0 ||
            std::fflush(stdout)!=0) return 78;
        return 0;
    } catch (...) {
        // All potential allocations happen before submission; submitted
        // unknown completion uses the non-unwinding hold path above.
        return hold("host","exception",E_FAIL)?0:78;
    }
}
