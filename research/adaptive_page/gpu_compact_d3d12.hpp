#pragma once

// Windows-only source projection for a one-shot, no-submission recorder.
// This file does not create a device/adapter/queue/command list, compile or
// obtain a shader, submit, signal, wait, map readback, or install anything.
// Stock SDK, shader-bytecode provenance, driver/adapter, caller command-list
// openness, isolation, and lifetime/fence authority require separate admission.
#if defined(_WIN32)
#include "gpu_compact_predecessor.hpp"
#include <windows.h>
#include <d3d12.h>
#include <bit>
#include <cstring>
#include <limits>
#include <span>

namespace flitzram::experimental::adaptive_page::gpu_compact {
namespace d3d12_detail {
template<class T> class Ref final {
    T* ptr_{};
public:
    Ref() noexcept = default;
    Ref(const Ref&) = delete;
    Ref& operator=(const Ref&) = delete;
    Ref(Ref&&) = delete;
    Ref& operator=(Ref&&) = delete;
    ~Ref() { if (ptr_) ptr_->Release(); }
    [[nodiscard]] T* get() const noexcept { return ptr_; }
    [[nodiscard]] T** put() noexcept {
        if (ptr_) ptr_->Release();
        ptr_ = nullptr;
        return &ptr_;
    }
    void retain(T* p) noexcept {
        if (p) p->AddRef();
        if (ptr_) ptr_->Release();
        ptr_ = p;
    }
};
[[nodiscard]] inline HRESULT make_buffer(ID3D12Device* device, UINT64 bytes,
                                         D3D12_HEAP_TYPE type, D3D12_RESOURCE_FLAGS flags,
                                         D3D12_RESOURCE_STATES before,
                                         Ref<ID3D12Resource>& out) noexcept {
    D3D12_HEAP_PROPERTIES heap{};
    heap.Type = type;
    heap.CreationNodeMask = 1u;
    heap.VisibleNodeMask = 1u;
    D3D12_RESOURCE_DESC desc{};
    desc.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
    desc.Width = bytes;
    desc.Height = 1u;
    desc.DepthOrArraySize = 1u;
    desc.MipLevels = 1u;
    desc.Format = DXGI_FORMAT_UNKNOWN;
    desc.SampleDesc.Count = 1u;
    desc.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
    desc.Flags = flags;
    auto** p = out.put();
    return device->CreateCommittedResource(&heap, D3D12_HEAP_FLAG_NONE, &desc,
                                           before, nullptr, IID_PPV_ARGS(p));
}
[[nodiscard]] inline D3D12_RESOURCE_BARRIER transition(ID3D12Resource* resource,
                                                       D3D12_RESOURCE_STATES before,
                                                       D3D12_RESOURCE_STATES after) noexcept {
    D3D12_RESOURCE_BARRIER b{};
    b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b.Transition.pResource = resource;
    b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    b.Transition.StateBefore = before;
    b.Transition.StateAfter = after;
    return b;
}
[[nodiscard]] inline D3D12_RESOURCE_BARRIER uav_barrier(ID3D12Resource* resource) noexcept {
    D3D12_RESOURCE_BARRIER b{};
    b.Type = D3D12_RESOURCE_BARRIER_TYPE_UAV;
    b.UAV.pResource = resource;
    return b;
}
} // namespace d3d12_detail

class D3D12Recording final {
    using Resource = d3d12_detail::Ref<ID3D12Resource>;
    d3d12_detail::Ref<ID3D12Device> device_;
    d3d12_detail::Ref<ID3D12RootSignature> root_;
    d3d12_detail::Ref<ID3D12PipelineState> pipeline_;
    d3d12_detail::Ref<ID3D12DescriptorHeap> descriptors_;
    Resource source_, output_, status_, upload_, readback_;
    UINT pages_{};
    UINT64 source_bytes_{}, output_bytes_{}, status_bytes_{};
    bool attempted_{}, prepared_{}, recorded_{};

    [[nodiscard]] HRESULT fill_upload(ConstWords source) noexcept {
        static_assert(std::endian::native == std::endian::little);
        const D3D12_RANGE no_reads{0, 0};
        void* mapped{};
        auto hr = upload_.get()->Map(0, &no_reads, &mapped);
        if (FAILED(hr)) return hr;
        if (!mapped) {
            upload_.get()->Unmap(0, &no_reads);
            return E_UNEXPECTED;
        }
        auto* raw = static_cast<std::byte*>(mapped);
        std::memcpy(raw, source.data(), static_cast<std::size_t>(source_bytes_));
        for (std::size_t i = 0; i < pages_ * output_stride; ++i) {
            const Word v = output_seed(i);
            std::memcpy(raw + source_bytes_ + i * sizeof(Word), &v, sizeof(v));
        }
        for (std::size_t i = 0; i < pages_ * status_stride; ++i) {
            const Word v = status_seed(i);
            std::memcpy(raw + source_bytes_ + output_bytes_ + i * sizeof(Word), &v, sizeof(v));
        }
        const D3D12_RANGE written{0, static_cast<SIZE_T>(source_bytes_ + output_bytes_ + status_bytes_)};
        upload_.get()->Unmap(0, &written);
        return S_OK;
    }

public:
    // These are named logical buffer extents, not resource allocation alignment,
    // residency, physical RAM/VRAM, scratch peak, or driver overhead.
    static constexpr UINT64 max_default_bytes = max_transport_bytes;
    static constexpr UINT64 max_upload_bytes = max_transport_bytes;
    static constexpr UINT64 max_readback_bytes =
        max_pages * (output_stride + status_stride) * sizeof(Word);
    static constexpr UINT64 max_named_buffer_bytes =
        max_default_bytes + max_upload_bytes + max_readback_bytes;
    static_assert(max_named_buffer_bytes == 1054720);
    static constexpr std::size_t max_shader_bytes = 1024U * 1024U;

    D3D12Recording() noexcept = default;
    D3D12Recording(const D3D12Recording&) = delete;
    D3D12Recording& operator=(const D3D12Recording&) = delete;
    D3D12Recording(D3D12Recording&&) = delete;
    D3D12Recording& operator=(D3D12Recording&&) = delete;
    ~D3D12Recording() = default;

    // Caller supplies the *separately qualified* exact shader artifact for
    // gpu_compact_predecessor.hlsl (entry main, SM5.1). Pointer/extent checks
    // cannot authenticate it. This source contains no admitted bytecode.
    // Caller must hold device, source and bytecode immutable through prepare.
    // No implicit compilation, fallback bytecode, or alternate adapter.
    [[nodiscard]] HRESULT prepare(ID3D12Device* device, std::size_t pages, ConstWords source,
                                  std::span<const std::byte> admitted_shader) noexcept {
        if (attempted_) return E_UNEXPECTED;
        attempted_ = true;
        if (!device || !valid_count(pages) || source.size() != pages * input_stride ||
            admitted_shader.empty() || admitted_shader.size() > max_shader_bytes)
            return E_INVALIDARG;
        if (device->GetNodeCount() != 1u) return E_NOTIMPL;
        D3D12_FEATURE_DATA_SHADER_MODEL model{D3D_SHADER_MODEL_5_1};
        auto hr = device->CheckFeatureSupport(D3D12_FEATURE_SHADER_MODEL, &model, static_cast<UINT>(sizeof(model)));
        if (FAILED(hr)) return hr;
        if (model.HighestShaderModel < D3D_SHADER_MODEL_5_1) return E_NOTIMPL;
        D3D12_FEATURE_DATA_FORMAT_SUPPORT format{};
        format.Format = DXGI_FORMAT_R32_UINT;
        hr = device->CheckFeatureSupport(D3D12_FEATURE_FORMAT_SUPPORT, &format, static_cast<UINT>(sizeof(format)));
        if (FAILED(hr)) return hr;
        constexpr UINT support1 = static_cast<UINT>(D3D12_FORMAT_SUPPORT1_BUFFER) |
                                  static_cast<UINT>(D3D12_FORMAT_SUPPORT1_SHADER_LOAD) |
                                  static_cast<UINT>(D3D12_FORMAT_SUPPORT1_TYPED_UNORDERED_ACCESS_VIEW);
        if ((static_cast<UINT>(format.Support1) & support1) != support1 ||
            (static_cast<UINT>(format.Support2) & static_cast<UINT>(D3D12_FORMAT_SUPPORT2_UAV_TYPED_STORE)) == 0u) return E_NOTIMPL;

        device_.retain(device);
        pages_ = static_cast<UINT>(pages);
        source_bytes_ = pages * input_stride * sizeof(Word);
        output_bytes_ = pages * output_stride * sizeof(Word);
        status_bytes_ = pages * status_stride * sizeof(Word);

        D3D12_DESCRIPTOR_RANGE ranges[2]{};
        ranges[0].RangeType = D3D12_DESCRIPTOR_RANGE_TYPE_SRV;
        ranges[0].NumDescriptors = 1u;
        ranges[0].OffsetInDescriptorsFromTableStart = 0u; // t0
        ranges[1].RangeType = D3D12_DESCRIPTOR_RANGE_TYPE_UAV;
        ranges[1].NumDescriptors = 2u;
        ranges[1].OffsetInDescriptorsFromTableStart = 1u; // u0, u1
        D3D12_ROOT_PARAMETER param{};
        param.ParameterType = D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE;
        param.DescriptorTable.NumDescriptorRanges = 2u;
        param.DescriptorTable.pDescriptorRanges = ranges;
        param.ShaderVisibility = D3D12_SHADER_VISIBILITY_ALL;
        D3D12_ROOT_SIGNATURE_DESC root_desc{};
        root_desc.NumParameters = 1u;
        root_desc.pParameters = &param;
        d3d12_detail::Ref<ID3DBlob> root_bytes, detail;
        hr = D3D12SerializeRootSignature(&root_desc, D3D_ROOT_SIGNATURE_VERSION_1,
                                         root_bytes.put(), detail.put());
        if (FAILED(hr)) return hr;
        if (!root_bytes.get() || !root_bytes.get()->GetBufferPointer() ||
            root_bytes.get()->GetBufferSize() == 0u ||
            root_bytes.get()->GetBufferSize() > 65536u) return E_UNEXPECTED;
        auto** root_out = root_.put();
        hr = device->CreateRootSignature(0u, root_bytes.get()->GetBufferPointer(),
                                         root_bytes.get()->GetBufferSize(), IID_PPV_ARGS(root_out));
        if (FAILED(hr)) return hr;
        if (!root_.get()) return E_UNEXPECTED;
        D3D12_COMPUTE_PIPELINE_STATE_DESC pso{};
        pso.pRootSignature = root_.get();
        pso.CS.pShaderBytecode = admitted_shader.data();
        pso.CS.BytecodeLength = admitted_shader.size();
        pso.NodeMask = 0u;
        auto** pso_out = pipeline_.put();
        hr = device->CreateComputePipelineState(&pso, IID_PPV_ARGS(pso_out));
        if (FAILED(hr)) return hr;
        if (!pipeline_.get()) return E_UNEXPECTED;

        using d3d12_detail::make_buffer;
        hr = make_buffer(device, source_bytes_, D3D12_HEAP_TYPE_DEFAULT, D3D12_RESOURCE_FLAG_NONE,
                         D3D12_RESOURCE_STATE_COPY_DEST, source_);
        if (FAILED(hr)) return hr;
        hr = make_buffer(device, output_bytes_, D3D12_HEAP_TYPE_DEFAULT,
                         D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS,
                         D3D12_RESOURCE_STATE_COPY_DEST, output_);
        if (FAILED(hr)) return hr;
        hr = make_buffer(device, status_bytes_, D3D12_HEAP_TYPE_DEFAULT,
                         D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS,
                         D3D12_RESOURCE_STATE_COPY_DEST, status_);
        if (FAILED(hr)) return hr;
        hr = make_buffer(device, source_bytes_ + output_bytes_ + status_bytes_,
                         D3D12_HEAP_TYPE_UPLOAD, D3D12_RESOURCE_FLAG_NONE,
                         D3D12_RESOURCE_STATE_GENERIC_READ, upload_);
        if (FAILED(hr)) return hr;
        hr = make_buffer(device, output_bytes_ + status_bytes_, D3D12_HEAP_TYPE_READBACK,
                         D3D12_RESOURCE_FLAG_NONE, D3D12_RESOURCE_STATE_COPY_DEST, readback_);
        if (FAILED(hr)) return hr;
        if (!source_.get() || !output_.get() || !status_.get() || !upload_.get() ||
            !readback_.get()) return E_UNEXPECTED;

        D3D12_DESCRIPTOR_HEAP_DESC heap{};
        heap.Type = D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV;
        heap.NumDescriptors = 3u;
        heap.Flags = D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE;
        heap.NodeMask = 0u;
        auto** heap_out = descriptors_.put();
        hr = device->CreateDescriptorHeap(&heap, IID_PPV_ARGS(heap_out));
        if (FAILED(hr)) return hr;
        if (!descriptors_.get()) return E_UNEXPECTED;
        auto cpu = descriptors_.get()->GetCPUDescriptorHandleForHeapStart();
        const auto increment = device->GetDescriptorHandleIncrementSize(heap.Type);
        if (cpu.ptr == 0u || increment == 0u ||
            increment > (std::numeric_limits<SIZE_T>::max)() / 2u ||
            cpu.ptr > (std::numeric_limits<SIZE_T>::max)() - 2u * static_cast<SIZE_T>(increment))
            return E_UNEXPECTED;
        D3D12_SHADER_RESOURCE_VIEW_DESC srv{};
        srv.Format = DXGI_FORMAT_R32_UINT;
        srv.ViewDimension = D3D12_SRV_DIMENSION_BUFFER;
        srv.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING;
        srv.Buffer.NumElements = pages_ * static_cast<UINT>(input_stride);
        device->CreateShaderResourceView(source_.get(), &srv, cpu);
        cpu.ptr += increment;
        D3D12_UNORDERED_ACCESS_VIEW_DESC uav{};
        uav.Format = DXGI_FORMAT_R32_UINT;
        uav.ViewDimension = D3D12_UAV_DIMENSION_BUFFER;
        uav.Buffer.NumElements = pages_ * static_cast<UINT>(output_stride);
        device->CreateUnorderedAccessView(output_.get(), nullptr, &uav, cpu);
        cpu.ptr += increment;
        uav.Buffer.NumElements = pages_ * static_cast<UINT>(status_stride);
        device->CreateUnorderedAccessView(status_.get(), nullptr, &uav, cpu);

        hr = fill_upload(source);
        if (FAILED(hr)) return hr;
        prepared_ = true;
        return S_OK;
    }

    // One recording only: caller guarantees fresh open exclusive direct/compute
    // list on the same device, no previous commands/alias and no submission
    // here or by this API. Native command methods are void: S_OK means only
    // that recording calls were made; no actual GPU completion/readiness.
    // Keep this object and the caller's command-list/allocator alive until a
    // separately qualified owner establishes actual retirement (or discards
    // the never-submitted list). Do not destruct on unknown retirement.
    [[nodiscard]] HRESULT record(ID3D12GraphicsCommandList* list) noexcept {
        if (!prepared_ || recorded_ || !list) return E_INVALIDARG;
        const auto type = list->GetType();
        if (type != D3D12_COMMAND_LIST_TYPE_DIRECT && type != D3D12_COMMAND_LIST_TYPE_COMPUTE)
            return E_INVALIDARG;
        d3d12_detail::Ref<ID3D12Device> actual;
        auto** actual_out = actual.put();
        auto hr = list->GetDevice(IID_PPV_ARGS(actual_out));
        if (FAILED(hr)) return hr;
        if (!actual.get()) return E_UNEXPECTED;
        d3d12_detail::Ref<IUnknown> expected_identity, actual_identity;
        auto** expected_out = expected_identity.put();
        hr = device_.get()->QueryInterface(IID_PPV_ARGS(expected_out));
        if (FAILED(hr)) return hr;
        auto** identity_out = actual_identity.put();
        hr = actual.get()->QueryInterface(IID_PPV_ARGS(identity_out));
        if (FAILED(hr)) return hr;
        if (!expected_identity.get() || expected_identity.get() != actual_identity.get())
            return E_INVALIDARG;

        const auto gpu = descriptors_.get()->GetGPUDescriptorHandleForHeapStart();
        if (gpu.ptr == 0u) return E_UNEXPECTED;
        using d3d12_detail::transition;
        using d3d12_detail::uav_barrier;
        recorded_ = true;
        list->CopyBufferRegion(source_.get(), 0, upload_.get(), 0, source_bytes_);
        list->CopyBufferRegion(output_.get(), 0, upload_.get(), source_bytes_, output_bytes_);
        list->CopyBufferRegion(status_.get(), 0, upload_.get(), source_bytes_ + output_bytes_, status_bytes_);
        const D3D12_RESOURCE_BARRIER before[]{
            transition(source_.get(), D3D12_RESOURCE_STATE_COPY_DEST,
                       D3D12_RESOURCE_STATE_NON_PIXEL_SHADER_RESOURCE),
            transition(output_.get(), D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_UNORDERED_ACCESS),
            transition(status_.get(), D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_UNORDERED_ACCESS)
        };
        list->ResourceBarrier(3, before);
        ID3D12DescriptorHeap* heaps[]{descriptors_.get()};
        list->SetDescriptorHeaps(1, heaps);
        list->SetComputeRootSignature(root_.get());
        list->SetPipelineState(pipeline_.get());
        list->SetComputeRootDescriptorTable(0, gpu);
        list->Dispatch(pages_, 1, 1);
        const D3D12_RESOURCE_BARRIER after[]{
            uav_barrier(output_.get()), uav_barrier(status_.get()),
            transition(output_.get(), D3D12_RESOURCE_STATE_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_COPY_SOURCE),
            transition(status_.get(), D3D12_RESOURCE_STATE_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_COPY_SOURCE)
        };
        list->ResourceBarrier(4, after);
        list->CopyBufferRegion(readback_.get(), 0, output_.get(), 0, output_bytes_);
        list->CopyBufferRegion(readback_.get(), output_bytes_, status_.get(), 0, status_bytes_);
        return S_OK;
    }

    // Borrowed, not mapped and NOT ready. Future completion-authorized owners
    // must verify the whole immutable source/readback with gpu_compact::validate
    // or materialize before exposing any compact predecessor bytes.
    [[nodiscard]] ID3D12Resource* recorded_readback() const noexcept {
        return recorded_ ? readback_.get() : nullptr;
    }
    [[nodiscard]] UINT64 recorded_output_bytes() const noexcept {
        return recorded_ ? output_bytes_ : 0u;
    }
    [[nodiscard]] UINT64 recorded_status_bytes() const noexcept {
        return recorded_ ? status_bytes_ : 0u;
    }
};
} // namespace flitzram::experimental::adaptive_page::gpu_compact
#endif // _WIN32
