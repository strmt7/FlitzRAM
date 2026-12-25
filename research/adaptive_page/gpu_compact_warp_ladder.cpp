// Original nonshipping software WARP diagnostic ladder. Each process runs
// exactly one fixed role and accepts no user data. The parent must admit the
// exact original source, freshly generated fixed shader roles, and stock path.
// The common full one-page parity implementation below is the original
// current standalone R1d witness body; only the separate main/controls are new.
// No hardware adapter, installation, signing, timing or release.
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

// Separate fixed diagnostic process roles. Each is constructed and retired
// independently; no allocator, queue, descriptor, resource or device is
// reset/reused after an unknown completion.
enum class Ladder { queue_only, empty_list, copy_fence, canary, dxc_one, fxc_one };
[[nodiscard]] bool decode_role(const char* arg, Ladder& selected) noexcept {
    if (std::strcmp(arg,"queue-only")==0) selected=Ladder::queue_only;
    else if (std::strcmp(arg,"empty-list")==0) selected=Ladder::empty_list;
    else if (std::strcmp(arg,"copy-fence")==0) selected=Ladder::copy_fence;
    else if (std::strcmp(arg,"canary")==0) selected=Ladder::canary;
    else if (std::strcmp(arg,"dxc-1")==0) selected=Ladder::dxc_one;
    else if (std::strcmp(arg,"fxc-1")==0) selected=Ladder::fxc_one;
    else return false;
    return true;
}

constexpr std::array<g::Word,4> control_seed{0x11223344u,0x93dba03fu,0x55aa55aau,0xdeadbeefu};
constexpr g::Word canary_replacement=0x6e45c12bu;
constexpr UINT64 control_bytes=sizeof(control_seed);
static_assert(control_bytes==16u);

[[nodiscard]] bool control_wait(ID3D12Device* device, ID3D12CommandQueue* queue,
                                ID3D12Fence* fence, HANDLE event, const char* role) noexcept {
    // At this point a queue operation is being submitted or a closed list
    // has already been submitted. Even queue-only unknown is sticky.
    progress(role,"signal-start");
    auto hr=queue->Signal(fence,1u);
    if (!exact_ok(hr)) return hold(role,"signal",hr,true);
    progress(role,"signal-accepted");
    hr=fence->SetEventOnCompletion(1u,event);
    if (!exact_ok(hr)) return hold(role,"fence-event",hr,true);
    progress(role,"fence-event-accepted");
    const auto wait=WaitForSingleObject(event,60000u);
    progress(role,"wait-returned");
    const auto completed=fence->GetCompletedValue();
    progress(role,"fence-value-returned");
    const auto removed=device->GetDeviceRemovedReason();
    progress(role,"device-reason-returned");
    switch(classify(wait,completed,removed)) {
    case Completion::complete: break;
    case Completion::sentinel: return hold(role,"fence-sentinel",exact_ok(removed)?E_UNEXPECTED:removed,true);
    case Completion::wait_unknown: return hold(role,"wait-unknown",E_FAIL,true);
    case Completion::fence_unknown: return hold(role,"fence-unknown",E_UNEXPECTED,true);
    case Completion::device_unknown: return hold(role,"device-unknown",removed,true);
    }
    progress(role,"completion-proven");
    return true;
}

[[nodiscard]] bool run_control(ID3D12Device* device, Ladder mode, const char* role,
                               std::span<const std::byte> shader) {
    const bool list_needed=mode!=Ladder::queue_only;
    const bool copy_needed=mode==Ladder::copy_fence || mode==Ladder::canary;
    const bool compute_needed=mode==Ladder::canary;
    if (!device || (mode!=Ladder::queue_only && mode!=Ladder::empty_list &&
                    mode!=Ladder::copy_fence && mode!=Ladder::canary) ||
        compute_needed!=!shader.empty()) return hold(role,"control-admission",E_INVALIDARG);
    progress(role,"control-entry");
    Ref<ID3D12CommandQueue> queue;
    D3D12_COMMAND_QUEUE_DESC queue_desc{};
    queue_desc.Type=D3D12_COMMAND_LIST_TYPE_DIRECT;
    queue_desc.Priority=D3D12_COMMAND_QUEUE_PRIORITY_NORMAL;
    auto** queue_out=queue.put();
    progress(role,"queue-start");
    auto hr=device->CreateCommandQueue(&queue_desc,IID_PPV_ARGS(queue_out));
    if (!exact_ok(hr) || !queue.get()) return hold(role,"queue",exact_ok(hr)?E_UNEXPECTED:hr);
    progress(role,"queue-complete");
    Ref<ID3D12Fence> fence;
    auto** fence_out=fence.put();
    progress(role,"fence-start");
    hr=device->CreateFence(0u,D3D12_FENCE_FLAG_NONE,IID_PPV_ARGS(fence_out));
    if (!exact_ok(hr) || !fence.get() || fence.get()->GetCompletedValue()!=0u)
        return hold(role,"fence",exact_ok(hr)?E_UNEXPECTED:hr);
    progress(role,"fence-complete");
    Handle event(CreateEventW(nullptr,FALSE,FALSE,nullptr));
    if (!event.valid()) return hold(role,"event",E_FAIL);
    progress(role,"event-complete");

    Ref<ID3D12CommandAllocator> allocator;
    Ref<ID3D12GraphicsCommandList> list;
    Ref<ID3D12Resource> upload, work, readback;
    Ref<ID3D12RootSignature> root;
    Ref<ID3D12PipelineState> pipeline;
    Ref<ID3D12DescriptorHeap> descriptors;
    if (list_needed) {
        auto** allocator_out=allocator.put();
        progress(role,"allocator-start");
        hr=device->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT,IID_PPV_ARGS(allocator_out));
        if (!exact_ok(hr) || !allocator.get()) return hold(role,"allocator",exact_ok(hr)?E_UNEXPECTED:hr);
        progress(role,"allocator-complete");
        auto** list_out=list.put();
        progress(role,"list-start");
        hr=device->CreateCommandList(0u,D3D12_COMMAND_LIST_TYPE_DIRECT,allocator.get(),nullptr,IID_PPV_ARGS(list_out));
        if (!exact_ok(hr) || !list.get()) return hold(role,"list",exact_ok(hr)?E_UNEXPECTED:hr);
        progress(role,"list-complete");
    }

    if (copy_needed) {
        using g::d3d12_detail::make_buffer;
        using g::d3d12_detail::transition;
        using g::d3d12_detail::uav_barrier;
        progress(role,"buffer-start");
        hr=make_buffer(device,control_bytes,D3D12_HEAP_TYPE_UPLOAD,D3D12_RESOURCE_FLAG_NONE,
                       D3D12_RESOURCE_STATE_GENERIC_READ,upload);
        if (!exact_ok(hr) || !upload.get()) return hold(role,"control-upload",exact_ok(hr)?E_UNEXPECTED:hr);
        hr=make_buffer(device,control_bytes,D3D12_HEAP_TYPE_DEFAULT,
                       compute_needed?D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS:D3D12_RESOURCE_FLAG_NONE,
                       D3D12_RESOURCE_STATE_COPY_DEST,work);
        if (!exact_ok(hr) || !work.get()) return hold(role,"control-work",exact_ok(hr)?E_UNEXPECTED:hr);
        hr=make_buffer(device,control_bytes,D3D12_HEAP_TYPE_READBACK,D3D12_RESOURCE_FLAG_NONE,
                       D3D12_RESOURCE_STATE_COPY_DEST,readback);
        if (!exact_ok(hr) || !readback.get()) return hold(role,"control-readback",exact_ok(hr)?E_UNEXPECTED:hr);
        progress(role,"buffer-complete");
        const D3D12_RANGE no_reads{0u,0u};
        const D3D12_RANGE all_words{0u,static_cast<SIZE_T>(control_bytes)};
        void* mapped{};
        hr=upload.get()->Map(0u,&no_reads,&mapped);
        if (!exact_ok(hr)) return hold(role,"control-upload-map",hr);
        if (!mapped) {
            upload.get()->Unmap(0u,&no_reads);
            return hold(role,"control-upload-null",E_UNEXPECTED);
        }
        std::memcpy(mapped,control_seed.data(),static_cast<std::size_t>(control_bytes));
        upload.get()->Unmap(0u,&all_words);
        progress(role,"upload-seeded");
        list.get()->CopyBufferRegion(work.get(),0u,upload.get(),0u,control_bytes);
        if (compute_needed) {
            D3D12_FEATURE_DATA_SHADER_MODEL model{D3D_SHADER_MODEL_5_1};
            hr=device->CheckFeatureSupport(D3D12_FEATURE_SHADER_MODEL,&model,static_cast<UINT>(sizeof(model)));
            if (!exact_ok(hr) || model.HighestShaderModel<D3D_SHADER_MODEL_5_1)
                return hold(role,"shader-model",exact_ok(hr)?E_NOTIMPL:hr);
            D3D12_FEATURE_DATA_FORMAT_SUPPORT format{};
            format.Format=DXGI_FORMAT_R32_UINT;
            hr=device->CheckFeatureSupport(D3D12_FEATURE_FORMAT_SUPPORT,&format,static_cast<UINT>(sizeof(format)));
            constexpr UINT support1=static_cast<UINT>(D3D12_FORMAT_SUPPORT1_BUFFER) |
                                    static_cast<UINT>(D3D12_FORMAT_SUPPORT1_TYPED_UNORDERED_ACCESS_VIEW);
            if (!exact_ok(hr) || (static_cast<UINT>(format.Support1)&support1)!=support1 ||
                (static_cast<UINT>(format.Support2)&static_cast<UINT>(D3D12_FORMAT_SUPPORT2_UAV_TYPED_STORE))==0u)
                return hold(role,"control-format",exact_ok(hr)?E_NOTIMPL:hr);
            progress(role,"compute-prepare-start");
            D3D12_DESCRIPTOR_RANGE range{};
            range.RangeType=D3D12_DESCRIPTOR_RANGE_TYPE_UAV;
            range.NumDescriptors=1u;
            D3D12_ROOT_PARAMETER param{};
            param.ParameterType=D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE;
            param.DescriptorTable.NumDescriptorRanges=1u;
            param.DescriptorTable.pDescriptorRanges=&range;
            param.ShaderVisibility=D3D12_SHADER_VISIBILITY_ALL;
            D3D12_ROOT_SIGNATURE_DESC desc{};
            desc.NumParameters=1u;
            desc.pParameters=&param;
            Ref<ID3DBlob> root_bytes, detail;
            hr=D3D12SerializeRootSignature(&desc,D3D_ROOT_SIGNATURE_VERSION_1,root_bytes.put(),detail.put());
            if (!exact_ok(hr) || !root_bytes.get() || !root_bytes.get()->GetBufferPointer() ||
                root_bytes.get()->GetBufferSize()==0u || root_bytes.get()->GetBufferSize()>65536u)
                return hold(role,"control-root-serialize",exact_ok(hr)?E_UNEXPECTED:hr);
            auto** root_out=root.put();
            hr=device->CreateRootSignature(0u,root_bytes.get()->GetBufferPointer(),
                                            root_bytes.get()->GetBufferSize(),IID_PPV_ARGS(root_out));
            if (!exact_ok(hr) || !root.get()) return hold(role,"control-root",exact_ok(hr)?E_UNEXPECTED:hr);
            D3D12_COMPUTE_PIPELINE_STATE_DESC pso{};
            pso.pRootSignature=root.get();
            pso.CS.pShaderBytecode=shader.data();
            pso.CS.BytecodeLength=shader.size();
            auto** pipeline_out=pipeline.put();
            hr=device->CreateComputePipelineState(&pso,IID_PPV_ARGS(pipeline_out));
            if (!exact_ok(hr) || !pipeline.get()) return hold(role,"control-pipeline",exact_ok(hr)?E_UNEXPECTED:hr);
            D3D12_DESCRIPTOR_HEAP_DESC heap{};
            heap.Type=D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV;
            heap.NumDescriptors=1u;
            heap.Flags=D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE;
            auto** heap_out=descriptors.put();
            hr=device->CreateDescriptorHeap(&heap,IID_PPV_ARGS(heap_out));
            if (!exact_ok(hr) || !descriptors.get()) return hold(role,"control-descriptor",exact_ok(hr)?E_UNEXPECTED:hr);
            const auto cpu=descriptors.get()->GetCPUDescriptorHandleForHeapStart();
            const auto gpu=descriptors.get()->GetGPUDescriptorHandleForHeapStart();
            if (cpu.ptr==0u || gpu.ptr==0u) return hold(role,"control-descriptor",E_UNEXPECTED);
            D3D12_UNORDERED_ACCESS_VIEW_DESC view{};
            view.Format=DXGI_FORMAT_R32_UINT;
            view.ViewDimension=D3D12_UAV_DIMENSION_BUFFER;
            view.Buffer.NumElements=4u;
            device->CreateUnorderedAccessView(work.get(),nullptr,&view,cpu);
            progress(role,"compute-prepare-complete");
            const auto before=transition(work.get(),D3D12_RESOURCE_STATE_COPY_DEST,
                                         D3D12_RESOURCE_STATE_UNORDERED_ACCESS);
            list.get()->ResourceBarrier(1u,&before);
            ID3D12DescriptorHeap* heaps[]{descriptors.get()};
            list.get()->SetDescriptorHeaps(1u,heaps);
            list.get()->SetComputeRootSignature(root.get());
            list.get()->SetPipelineState(pipeline.get());
            list.get()->SetComputeRootDescriptorTable(0u,gpu);
            list.get()->Dispatch(1u,1u,1u);
            const D3D12_RESOURCE_BARRIER after[]{
                uav_barrier(work.get()),
                transition(work.get(),D3D12_RESOURCE_STATE_UNORDERED_ACCESS,D3D12_RESOURCE_STATE_COPY_SOURCE)
            };
            list.get()->ResourceBarrier(2u,after);
        } else {
            const auto after=transition(work.get(),D3D12_RESOURCE_STATE_COPY_DEST,D3D12_RESOURCE_STATE_COPY_SOURCE);
            list.get()->ResourceBarrier(1u,&after);
        }
        list.get()->CopyBufferRegion(readback.get(),0u,work.get(),0u,control_bytes);
        progress(role,"control-recorded");
    }
    if (list_needed) {
        hr=list.get()->Close();
        if (!exact_ok(hr)) return hold(role,"close",hr);
        progress(role,"close-complete");
    }
    if (!exact_ok(device->GetDeviceRemovedReason())) return hold(role,"pre-submit",E_UNEXPECTED);
    progress(role,"pre-submit-complete");
    if (list_needed) {
        ID3D12CommandList* submitted[]{list.get()};
        progress(role,"submit-start");
        queue.get()->ExecuteCommandLists(1u,submitted);
        progress(role,"submit-returned");
    }
    if (!control_wait(device,queue.get(),fence.get(),event.get(),role)) return false;
    if (copy_needed) {
        const D3D12_RANGE all_words{0u,static_cast<SIZE_T>(control_bytes)};
        const D3D12_RANGE no_writes{0u,0u};
        void* mapped{};
        progress(role,"readback-map-start");
        hr=readback.get()->Map(0u,&all_words,&mapped);
        if (!exact_ok(hr)) return hold(role,"readback-map",hr);
        if (!mapped) {
            readback.get()->Unmap(0u,&no_writes);
            return hold(role,"readback-map-null",E_UNEXPECTED);
        }
        std::array<g::Word,4> actual{};
        std::memcpy(actual.data(),mapped,static_cast<std::size_t>(control_bytes));
        readback.get()->Unmap(0u,&no_writes);
        progress(role,"readback-unmapped");
        hr=device->GetDeviceRemovedReason();
        if (!exact_ok(hr) || fence.get()->GetCompletedValue()!=1u)
            return hold(role,"readback-retirement",exact_ok(hr)?E_UNEXPECTED:hr);
        auto expected=control_seed;
        if (compute_needed) expected[1u]=canary_replacement;
        if (actual!=expected) return hold(role,"whole-parity",E_UNEXPECTED);
        progress(role,"whole-parity-proven");
    }
    return true;
}
} // namespace

int main(int argc,char** argv) {
    progress("host","main-entry");
    Ladder selected{};
    if (argc!=2 || !decode_role(argv[1],selected))
        return hold("host","fixed-arguments",E_INVALIDARG)?0:78;
    const char* role=selected==Ladder::queue_only?"queue-only":
                     selected==Ladder::empty_list?"empty-list":
                     selected==Ladder::copy_fence?"copy-fence":
                     selected==Ladder::canary?"canary":
                     selected==Ladder::dxc_one?"dxc-1":"fxc-1";
    try {
        std::vector<std::byte> shader;
        progress(role,"shader-selection-start");
        if (selected==Ladder::canary) {
            if (!read_shader(L"warp_ladder_canary_fxc.cso",role,shader)) return 78;
        } else if (selected==Ladder::dxc_one) {
            if (!read_shader(L"gpu_compact_dxc.cso",role,shader)) return 78;
        } else if (selected==Ladder::fxc_one) {
            if (!read_shader(L"gpu_compact_fxc.cso",role,shader)) return 78;
        }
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
            if (selected==Ladder::dxc_one) {
                progress(role,"case-call");
                if (!run_case(device.get(),"dxc",D3D_SHADER_MODEL_6_0,shader,1u,role)) return 78;
                progress(role,"case-returned");
            } else if (selected==Ladder::fxc_one) {
                progress(role,"case-call");
                if (!run_case(device.get(),"fxc",D3D_SHADER_MODEL_5_1,shader,1u,role)) return 78;
                progress(role,"case-returned");
            } else {
                if (!run_control(device.get(),selected,role,shader)) return 78;
                progress(role,"control-returned");
            }
        }
        progress(role,"device-scope-returned");
        const bool full=selected==Ladder::dxc_one || selected==Ladder::fxc_one;
        const bool copy=full || selected==Ladder::copy_fence || selected==Ladder::canary;
        const bool compute=full || selected==Ladder::canary;
        const unsigned words=full?2064u:copy?4u:0u;
        if (std::printf("FLITZ_RAM_WARP_LADDER role=%s stage=PASS list=%s dispatch=%s copy=%s readback_words=%u "
                        "fence=1 software=YES hardware=NO timing=NO\n",
                        role,selected==Ladder::queue_only?"NO":"YES",compute?"YES":"NO",copy?"YES":"NO",words)<0 ||
            std::fflush(stdout)!=0) return 78;
        return 0;
    } catch (...) {
        return hold(role,"exception",E_FAIL)?0:78;
    }
}
