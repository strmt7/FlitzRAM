// Original R7c fixed tiny Direct3D12 hardware witness, prospective only.
// Exact generated compiled input and qualified stock/native launcher are separate gates.
#include "tile_r7c_fixture.hpp"
#include "tile_r7c_native_input.hpp"
#include "tile_r7c_native_owners.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>

namespace {
namespace tr = flitz::research::tile_r7c;
namespace ni = tr::native_input;
namespace hw = tr::native;
using hw::Fault;
using hw::Status;
static_assert(std::endian::native == std::endian::little);
static_assert(sizeof(std::uint32_t) == 4U);
inline constexpr UINT no_adapter = 9U;
inline constexpr std::size_t upload_index = tr::role_count;
inline constexpr std::size_t readback_index = tr::role_count + 1U;
inline constexpr std::size_t physical_count = tr::role_count + 2U;
struct Totals {
    std::uint32_t fixtures = 0, logical = 0, dispatches = 0, groups = 0, threads = 0, compared = 0;
    std::uint64_t max_allocation = 0;
};

struct Host {
    hw::OwnRef<IDXGIFactory1> factory;
    std::array<hw::OwnRef<IDXGIAdapter1>, 9> adapters{};
    hw::OwnRef<IDXGIAdapter3> budget_adapter;
    hw::OwnRef<ID3D12Device> device;
    hw::OwnRef<ID3D12CommandQueue> queue;
    hw::OwnRef<ID3D12Fence> fence;
    hw::OwnEvent event;
    LUID selected_luid{};
    UINT selected = no_adapter;
    std::uint64_t ordinal = 0;
    bool pending = false;

    [[nodiscard]] bool select(const ni::Approved& input, Status& s) noexcept {
        if (factory.acquire(s, Fault::factory,
                            [](IDXGIFactory1** out) { return CreateDXGIFactory1(IID_PPV_ARGS(out)); }) != S_OK)
            return s.fail(Fault::factory);
        bool exhausted = false;
        for (UINT i = 0; i < adapters.size(); ++i) {
            const auto hr = adapters[i].acquire(
                s, Fault::adapter, [&](IDXGIAdapter1** out) { return factory.value->EnumAdapters1(i, out); });
            if (hr == DXGI_ERROR_NOT_FOUND && !s.unknown) {
                exhausted = true;
                break;
            }
            if (hr != S_OK || i == 8U)
                return s.fail(Fault::adapter);
            DXGI_ADAPTER_DESC1 desc{};
            if (adapters[i].value->GetDesc1(&desc) != S_OK)
                return s.fail(Fault::adapter);
            if (desc.VendorId == input.vendor && desc.DeviceId == input.device &&
                (desc.Flags & static_cast<UINT>(DXGI_ADAPTER_FLAG_SOFTWARE)) == 0U) {
                if (selected != no_adapter)
                    return s.fail(Fault::adapter);
                selected = i;
                selected_luid = desc.AdapterLuid;
            }
        }
        if (!exhausted || selected == no_adapter || !factory.value->IsCurrent())
            return s.fail(Fault::adapter);
        for (std::size_t i = adapters.size(); i > 0; --i)
            if (i - 1U != selected && !adapters[i - 1U].retire(s))
                return false;
        auto& adapter = adapters[selected];
        if (budget_adapter.acquire(s, Fault::adapter, [&](IDXGIAdapter3** out) {
                return adapter.value->QueryInterface(IID_PPV_ARGS(out));
            }) != S_OK)
            return s.fail(Fault::adapter);
        if (device.acquire(s, Fault::device, [&](ID3D12Device** out) {
                return D3D12CreateDevice(adapter.value, D3D_FEATURE_LEVEL_11_0, IID_PPV_ARGS(out));
            }) != S_OK)
            return s.fail(Fault::device);
        const auto luid = device.value->GetAdapterLuid();
        if (luid.LowPart != selected_luid.LowPart || luid.HighPart != selected_luid.HighPart ||
            device.value->GetNodeCount() != 1U || device.value->GetDeviceRemovedReason() != S_OK)
            return s.fail(Fault::device);
        D3D12_FEATURE_DATA_SHADER_MODEL sm{D3D_SHADER_MODEL_5_1};
        D3D12_FEATURE_DATA_D3D12_OPTIONS options{};
        if (device.value->CheckFeatureSupport(D3D12_FEATURE_SHADER_MODEL, &sm, static_cast<UINT>(sizeof(sm))) != S_OK ||
            sm.HighestShaderModel < D3D_SHADER_MODEL_5_1 ||
            device.value->CheckFeatureSupport(D3D12_FEATURE_D3D12_OPTIONS, &options,
                                              static_cast<UINT>(sizeof(options))) != S_OK ||
            options.ResourceBindingTier < D3D12_RESOURCE_BINDING_TIER_1)
            return s.fail(Fault::feature);
        if (!hw::budget(*budget_adapter.value))
            return s.fail(Fault::budget);
        D3D12_COMMAND_QUEUE_DESC desc{};
        desc.Type = D3D12_COMMAND_LIST_TYPE_COMPUTE;
        desc.Priority = D3D12_COMMAND_QUEUE_PRIORITY_NORMAL;
        desc.Flags = D3D12_COMMAND_QUEUE_FLAG_NONE;
        if (queue.acquire(s, Fault::device, [&](ID3D12CommandQueue** out) {
                return device.value->CreateCommandQueue(&desc, IID_PPV_ARGS(out));
            }) != S_OK)
            return s.fail(Fault::device);
        if (fence.acquire(s, Fault::fence, [&](ID3D12Fence** out) {
                return device.value->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(out));
            }) != S_OK)
            return s.fail(Fault::fence);
        return event.create(s);
    }

    [[nodiscard]] bool submit(ID3D12GraphicsCommandList& list, Status& s) noexcept {
        if (s.unknown || pending || ordinal >= 32U)
            return s.fail(Fault::fence, true);
        if (list.Close() != S_OK)
            return s.fail(Fault::command_list);
        if (fence.value->GetCompletedValue() != ordinal || device.value->GetDeviceRemovedReason() != S_OK)
            return s.fail(Fault::fence, true);
        const auto next = ordinal + 1U;
        ID3D12CommandList* const commands[] = {&list};
        pending = true;
        queue.value->ExecuteCommandLists(1, commands);
        if (queue.value->Signal(fence.value, next) != S_OK ||
            fence.value->SetEventOnCompletion(next, event.value) != S_OK ||
            WaitForSingleObject(event.value, hw::wait_limit_ms) != WAIT_OBJECT_0)
            return s.fail(Fault::fence, true);
        const auto completed = fence.value->GetCompletedValue();
        if (completed == std::numeric_limits<std::uint64_t>::max() || completed != next ||
            device.value->GetDeviceRemovedReason() != S_OK)
            return s.fail(Fault::fence, true);
        ordinal = next;
        pending = false;
        return true;
    }

    [[nodiscard]] bool retire(Status& s) noexcept {
        if (s.unknown || pending)
            return s.fail(Fault::retirement, true);
        if (!event.retire(s) || !fence.retire(s) || !queue.retire(s) || !device.retire(s) || !budget_adapter.retire(s))
            return false;
        for (std::size_t i = adapters.size(); i > 0; --i)
            if (!adapters[i - 1U].retire(s))
                return false;
        return factory.retire(s);
    }
};

struct Resources {
    std::array<hw::OwnRef<ID3D12Resource>, physical_count> values{};
    std::array<D3D12_RESOURCE_STATES, tr::role_count> states{};
    std::uint64_t reported_allocation = 0;
    void* upload_mapping = nullptr;
    void* readback_mapping = nullptr;
    bool upload_reserved = false;
    bool readback_reserved = false;

    [[nodiscard]] bool unmapped() const noexcept {
        return !upload_mapping && !readback_mapping && !upload_reserved && !readback_reserved;
    }

    [[nodiscard]] bool create(Host& h, const tr::Layout& layout, Status& s) noexcept {
        if (s.unknown || !unmapped())
            return s.fail(Fault::retirement, true);
        for (const auto& owner : values)
            if (!owner.empty())
                return s.fail(Fault::retirement, true);
        reported_allocation = 0;
        if (!hw::budget(*h.budget_adapter.value))
            return s.fail(Fault::budget);
        std::array<D3D12_RESOURCE_DESC, physical_count> descs{};
        for (std::size_t i = 0; i < tr::role_count; ++i)
            descs[i] = hw::buffer(layout.bytes[i], i >= 2U);
        descs[upload_index] = hw::buffer(layout.total, false);
        descs[readback_index] = hw::buffer(layout.total * 2U, false);
        for (const auto& d : descs)
            if (!hw::charge(*h.device.value, d, reported_allocation))
                return s.fail(Fault::allocation_info);
        std::array<hw::Interval, tr::role_count> intervals{};
        for (std::size_t i = 0; i < physical_count; ++i) {
            const auto type = i < upload_index    ? D3D12_HEAP_TYPE_DEFAULT
                              : i == upload_index ? D3D12_HEAP_TYPE_UPLOAD
                                                  : D3D12_HEAP_TYPE_READBACK;
            const auto initial = i == upload_index ? D3D12_RESOURCE_STATE_GENERIC_READ : D3D12_RESOURCE_STATE_COPY_DEST;
            const auto properties = hw::heap(type);
            const auto& d = descs[i];
            if (values[i].acquire(s, Fault::resource, [&](ID3D12Resource** out) {
                    return h.device.value->CreateCommittedResource(&properties, D3D12_HEAP_FLAG_NONE, &d, initial,
                                                                   nullptr, IID_PPV_ARGS(out));
                }) != S_OK)
                return s.fail(Fault::resource);
            for (std::size_t j = 0; j < i; ++j)
                if (values[i].value == values[j].value)
                    return s.fail(Fault::resource, true);
            const auto actual = values[i].value->GetDesc();
            if (actual.Dimension != d.Dimension || actual.Width != d.Width || actual.Height != d.Height ||
                actual.DepthOrArraySize != d.DepthOrArraySize || actual.MipLevels != d.MipLevels ||
                actual.Format != d.Format || actual.SampleDesc.Count != d.SampleDesc.Count ||
                actual.SampleDesc.Quality != d.SampleDesc.Quality || actual.Layout != d.Layout ||
                actual.Flags != d.Flags)
                return s.fail(Fault::resource);
            if (i < tr::role_count) {
                const auto address = values[i].value->GetGPUVirtualAddress();
                if (address == 0 || address > std::numeric_limits<std::uint64_t>::max() - d.Width)
                    return s.fail(Fault::resource);
                intervals[i] = {address, address + d.Width};
                for (std::size_t j = 0; j < i; ++j)
                    if (!hw::nonoverlap(intervals[i], intervals[j]))
                        return s.fail(Fault::resource);
                states[i] = D3D12_RESOURCE_STATE_COPY_DEST;
            }
        }
        return true;
    }

    [[nodiscard]] bool initialize(const tr::Fixture& fixture, const tr::Layout& layout, Status& s) noexcept {
        if (s.unknown || !unmapped())
            return s.fail(Fault::upload_map, true);
        D3D12_RANGE no_read{0, 0};
        upload_reserved = true;
        if (values[upload_index].value->Map(0, &no_read, &upload_mapping) != S_OK || !upload_mapping)
            return s.fail(Fault::upload_map, true);
        auto* const dst = static_cast<std::byte*>(upload_mapping);
        for (std::size_t i = 0; i < tr::role_count; ++i) {
            if (i < 2U)
                std::memcpy(dst + layout.offset[i], fixture.roles[i].words.data(), layout.bytes[i]);
            else
                for (std::uint32_t j = 0; j < fixture.roles[i].used; ++j)
                    std::memcpy(dst + layout.offset[i] + 4U * j, &tr::sentinel, 4U);
        }
        D3D12_RANGE written{0, layout.total};
        values[upload_index].value->Unmap(0, &written);
        upload_mapping = nullptr;
        upload_reserved = false;
        return true;
    }

    [[nodiscard]] bool transition(ID3D12GraphicsCommandList& list, std::size_t i, D3D12_RESOURCE_STATES after,
                                  Status& s) noexcept {
        if (i >= tr::role_count || !values[i].known)
            return s.fail(Fault::resource_state, true);
        if (states[i] == after)
            return true;
        D3D12_RESOURCE_BARRIER b{};
        b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        b.Transition.pResource = values[i].value;
        b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
        b.Transition.StateBefore = states[i];
        b.Transition.StateAfter = after;
        list.ResourceBarrier(1, &b);
        states[i] = after;
        return true;
    }

    [[nodiscard]] bool record_initial_upload(ID3D12GraphicsCommandList& list, const tr::Layout& layout,
                                             Status& s) noexcept {
        for (std::size_t i = 0; i < tr::role_count; ++i) {
            if (states[i] != D3D12_RESOURCE_STATE_COPY_DEST)
                return s.fail(Fault::resource_state);
            list.CopyBufferRegion(values[i].value, 0, values[upload_index].value, layout.offset[i], layout.bytes[i]);
        }
        return true;
    }

    [[nodiscard]] bool copy_readback(ID3D12GraphicsCommandList& list, const tr::Layout& layout, std::size_t i,
                                     std::uint32_t base, Status& s) noexcept {
        if (i >= tr::role_count || (base != 0 && base != layout.total) || layout.offset[i] > layout.total ||
            layout.bytes[i] > layout.total - layout.offset[i])
            return s.fail(Fault::resource_state);
        if (!transition(list, i, D3D12_RESOURCE_STATE_COPY_SOURCE, s))
            return false;
        list.CopyBufferRegion(values[readback_index].value, base + layout.offset[i], values[i].value, 0,
                              layout.bytes[i]);
        return true;
    }

    [[nodiscard]] bool compare(const tr::Fixture& fixture, const tr::Layout& layout, const tr::Binding& b, bool final,
                               Status& s, Totals& totals) noexcept {
        std::uint32_t begin = layout.total, end = 0;
        for (std::uint32_t j = 0; j < b.write_count; ++j) {
            const auto i = static_cast<std::size_t>(b.writes[j]);
            begin = (std::min)(begin, layout.offset[i]);
            end = (std::max)(end, layout.offset[i] + layout.bytes[i]);
        }
        if (final)
            end = layout.total * 2U;
        if (begin >= end || end > layout.total * 2U)
            return s.fail(Fault::readback_map);
        if (s.unknown || !unmapped())
            return s.fail(Fault::readback_map, true);
        D3D12_RANGE read{begin, end};
        readback_reserved = true;
        if (values[readback_index].value->Map(0, &read, &readback_mapping) != S_OK || !readback_mapping)
            return s.fail(Fault::readback_map, true);
        const auto* const src = static_cast<const std::byte*>(readback_mapping);
        bool match = true;
        std::uint32_t compared = 0;
        const auto check = [&](std::size_t i, std::uint32_t base) {
            const bool same =
                std::memcmp(src + base + layout.offset[i], fixture.roles[i].words.data(), layout.bytes[i]) == 0;
            match = match && same;
            compared += layout.bytes[i];
        };
        for (std::uint32_t j = 0; j < b.write_count; ++j)
            check(static_cast<std::size_t>(b.writes[j]), 0);
        if (final)
            for (std::size_t i = 0; i < tr::role_count; ++i)
                check(i, layout.total);
        D3D12_RANGE no_write{0, 0};
        values[readback_index].value->Unmap(0, &no_write);
        readback_mapping = nullptr;
        readback_reserved = false;
        if (!match)
            return s.fail(Fault::data);
        totals.compared += compared;
        return true;
    }

    [[nodiscard]] bool retire(Status& s) noexcept {
        if (s.unknown || !unmapped())
            return s.fail(Fault::retirement, true);
        for (std::size_t i = values.size(); i > 0; --i)
            if (!values[i - 1U].retire(s))
                return false;
        return true;
    }
};

struct StageOwners {
    hw::OwnRef<ID3DBlob> serialized;
    hw::OwnRef<ID3D12RootSignature> root;
    hw::OwnRef<ID3D12PipelineState> pipeline;
    hw::OwnRef<ID3D12DescriptorHeap> descriptors;
    hw::OwnRef<ID3D12CommandAllocator> allocator;
    hw::OwnRef<ID3D12GraphicsCommandList> list;

    [[nodiscard]] bool empty() const noexcept {
        return serialized.empty() && root.empty() && pipeline.empty() && descriptors.empty() && allocator.empty() &&
               list.empty();
    }

    [[nodiscard]] bool pipeline_create(Host& h, const ni::Shader& shader, const tr::Binding& b, Status& s) noexcept {
        D3D12_DESCRIPTOR_RANGE ranges[2]{};
        ranges[0].RangeType = D3D12_DESCRIPTOR_RANGE_TYPE_SRV;
        ranges[0].NumDescriptors = b.read_count;
        ranges[1].RangeType = D3D12_DESCRIPTOR_RANGE_TYPE_UAV;
        ranges[1].NumDescriptors = b.write_count;
        D3D12_ROOT_PARAMETER params[3]{};
        params[0].ParameterType = D3D12_ROOT_PARAMETER_TYPE_32BIT_CONSTANTS;
        params[0].Constants.Num32BitValues = 8;
        params[0].ShaderVisibility = D3D12_SHADER_VISIBILITY_ALL;
        for (UINT j = 0; j < 2U; ++j) {
            params[j + 1U].ParameterType = D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE;
            params[j + 1U].DescriptorTable.NumDescriptorRanges = 1;
            params[j + 1U].DescriptorTable.pDescriptorRanges = &ranges[j];
            params[j + 1U].ShaderVisibility = D3D12_SHADER_VISIBILITY_ALL;
        }
        D3D12_ROOT_SIGNATURE_DESC desc{};
        desc.NumParameters = 3;
        desc.pParameters = params;
        desc.Flags = D3D12_ROOT_SIGNATURE_FLAG_NONE;
        if (serialized.acquire(s, Fault::root_signature, [&](ID3DBlob** out) {
                return D3D12SerializeRootSignature(&desc, D3D_ROOT_SIGNATURE_VERSION_1, out, nullptr);
            }) != S_OK)
            return s.fail(Fault::root_signature);
        const auto* const bytes = serialized.value->GetBufferPointer();
        const auto extent = serialized.value->GetBufferSize();
        if (!bytes || extent == 0 || extent > 65536U)
            return s.fail(Fault::root_signature);
        if (root.acquire(s, Fault::root_signature, [&](ID3D12RootSignature** out) {
                return h.device.value->CreateRootSignature(0, bytes, extent, IID_PPV_ARGS(out));
            }) != S_OK)
            return s.fail(Fault::root_signature);
        if (!serialized.retire(s))
            return false;
        D3D12_COMPUTE_PIPELINE_STATE_DESC pd{};
        pd.pRootSignature = root.value;
        pd.CS = {shader.body.data(), shader.body.size()};
        if (pipeline.acquire(s, Fault::pipeline, [&](ID3D12PipelineState** out) {
                return h.device.value->CreateComputePipelineState(&pd, IID_PPV_ARGS(out));
            }) != S_OK)
            return s.fail(Fault::pipeline);
        return true;
    }

    [[nodiscard]] bool descriptor_create(Host& h, const tr::Fixture& fixture, Resources& r, const tr::Binding& b,
                                         D3D12_GPU_DESCRIPTOR_HANDLE& srv, D3D12_GPU_DESCRIPTOR_HANDLE& uav,
                                         Status& s) noexcept {
        D3D12_DESCRIPTOR_HEAP_DESC desc{};
        desc.Type = D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV;
        desc.NumDescriptors = b.read_count + b.write_count;
        desc.Flags = D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE;
        if (desc.NumDescriptors == 0 || desc.NumDescriptors > 14U)
            return s.fail(Fault::descriptor);
        if (descriptors.acquire(s, Fault::descriptor, [&](ID3D12DescriptorHeap** out) {
                return h.device.value->CreateDescriptorHeap(&desc, IID_PPV_ARGS(out));
            }) != S_OK)
            return s.fail(Fault::descriptor);
        const auto inc = h.device.value->GetDescriptorHandleIncrementSize(desc.Type);
        const auto cpu = descriptors.value->GetCPUDescriptorHandleForHeapStart();
        const auto gpu = descriptors.value->GetGPUDescriptorHandleForHeapStart();
        const auto offset = static_cast<std::uint64_t>(inc) * (desc.NumDescriptors - 1U);
        if (inc == 0 || inc > 1048576U || cpu.ptr == 0 || gpu.ptr == 0 ||
            offset > std::numeric_limits<SIZE_T>::max() - cpu.ptr ||
            offset > std::numeric_limits<UINT64>::max() - gpu.ptr)
            return s.fail(Fault::descriptor);
        for (UINT j = 0; j < b.read_count; ++j) {
            const auto i = static_cast<std::size_t>(b.reads[j]);
            D3D12_SHADER_RESOURCE_VIEW_DESC view{};
            view.Format = DXGI_FORMAT_UNKNOWN;
            view.ViewDimension = D3D12_SRV_DIMENSION_BUFFER;
            view.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING;
            view.Buffer.NumElements = fixture.roles[i].used;
            view.Buffer.StructureByteStride = 4;
            D3D12_CPU_DESCRIPTOR_HANDLE handle{cpu.ptr + static_cast<SIZE_T>(inc) * j};
            h.device.value->CreateShaderResourceView(r.values[i].value, &view, handle);
        }
        for (UINT j = 0; j < b.write_count; ++j) {
            const auto i = static_cast<std::size_t>(b.writes[j]);
            D3D12_UNORDERED_ACCESS_VIEW_DESC view{};
            view.Format = DXGI_FORMAT_UNKNOWN;
            view.ViewDimension = D3D12_UAV_DIMENSION_BUFFER;
            view.Buffer.NumElements = fixture.roles[i].used;
            view.Buffer.StructureByteStride = 4;
            D3D12_CPU_DESCRIPTOR_HANDLE handle{cpu.ptr + static_cast<SIZE_T>(inc) * (b.read_count + j)};
            h.device.value->CreateUnorderedAccessView(r.values[i].value, nullptr, &view, handle);
        }
        srv = gpu;
        uav.ptr = gpu.ptr + static_cast<UINT64>(inc) * b.read_count;
        return true;
    }

    [[nodiscard]] bool command_create(Host& h, Status& s) noexcept {
        if (allocator.acquire(s, Fault::command_allocator, [&](ID3D12CommandAllocator** out) {
                return h.device.value->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_COMPUTE, IID_PPV_ARGS(out));
            }) != S_OK)
            return s.fail(Fault::command_allocator);
        if (list.acquire(s, Fault::command_list, [&](ID3D12GraphicsCommandList** out) {
                return h.device.value->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_COMPUTE, allocator.value, nullptr,
                                                         IID_PPV_ARGS(out));
            }) != S_OK)
            return s.fail(Fault::command_list);
        return true;
    }

    [[nodiscard]] bool retire(Status& s) noexcept {
        if (s.unknown)
            return false;
        return list.retire(s) && allocator.retire(s) && descriptors.retire(s) && pipeline.retire(s) && root.retire(s) &&
               serialized.retire(s);
    }
};

[[nodiscard]] bool stage(Host& h, Resources& r, StageOwners& own, const tr::Fixture& f, const tr::Layout& layout,
                         const ni::Shader& shader, std::uint32_t stage_id, Status& s, Totals& totals) noexcept {
    if (s.unknown || !own.empty())
        return s.fail(Fault::retirement, true);
    const auto b = tr::bind(static_cast<tr::Stage>(stage_id), f.control[1]);
    if (!tr::disjoint(b))
        return s.fail(Fault::resource_state);
    D3D12_GPU_DESCRIPTOR_HANDLE srv{}, uav{};
    bool good = own.pipeline_create(h, shader, b, s) && own.descriptor_create(h, f, r, b, srv, uav, s) &&
                own.command_create(h, s);
    if (good && stage_id == 1U)
        good = r.record_initial_upload(*own.list.value, layout, s);
    for (std::uint32_t j = 0; good && j < b.read_count; ++j)
        good = r.transition(*own.list.value, static_cast<std::size_t>(b.reads[j]),
                            D3D12_RESOURCE_STATE_NON_PIXEL_SHADER_RESOURCE, s);
    for (std::uint32_t j = 0; good && j < b.write_count; ++j)
        good = r.transition(*own.list.value, static_cast<std::size_t>(b.writes[j]),
                            D3D12_RESOURCE_STATE_UNORDERED_ACCESS, s);
    if (good) {
        ID3D12DescriptorHeap* const heaps[] = {own.descriptors.value};
        own.list.value->SetDescriptorHeaps(1, heaps);
        own.list.value->SetComputeRootSignature(own.root.value);
        own.list.value->SetPipelineState(own.pipeline.value);
        own.list.value->SetComputeRoot32BitConstants(0, 8, f.control.data(), 0);
        own.list.value->SetComputeRootDescriptorTable(1, srv);
        own.list.value->SetComputeRootDescriptorTable(2, uav);
        own.list.value->Dispatch(b.groups, 1, 1);
        for (std::uint32_t j = 0; good && j < b.write_count; ++j)
            good = r.copy_readback(*own.list.value, layout, static_cast<std::size_t>(b.writes[j]), 0, s);
        if (stage_id == 4U)
            for (std::size_t i = 0; good && i < tr::role_count; ++i)
                good = r.copy_readback(*own.list.value, layout, i, layout.total, s);
    }
    if (good)
        good = h.submit(*own.list.value, s);
    if (good) {
        // DEFAULT buffer state decays to COMMON after completed ExecuteCommandLists.
        r.states.fill(D3D12_RESOURCE_STATE_COMMON);
        good = r.compare(f, layout, b, stage_id == 4U, s, totals);
    }
    if (!s.unknown && !own.retire(s))
        good = false;
    if (good) {
        ++totals.dispatches;
        totals.groups += b.groups;
        totals.threads += b.groups * f.control[5];
    }
    return good && !s.unknown;
}

[[nodiscard]] bool fixture(Host& h, Resources& resources, StageOwners& own, const ni::Approved& input,
                           std::uint32_t index, Status& s, Totals& totals) noexcept {
    if (s.unknown || !own.empty())
        return s.fail(Fault::retirement, true);
    tr::Fixture f{};
    tr::Layout layout{};
    bool good = tr::build_fixture(index, f) && tr::layout(f, layout);
    if (!good)
        (void)s.fail(Fault::resource_state);
    if (good)
        good = resources.create(h, layout, s) && resources.initialize(f, layout, s);
    for (std::uint32_t id = 1; good && id <= 4U; ++id) {
        const auto* shader = ni::row(input, f.control[5], id);
        if (!shader)
            good = s.fail(Fault::manifest);
        else
            good = stage(h, resources, own, f, layout, *shader, id, s, totals);
    }
    if (!s.unknown && !resources.retire(s))
        good = false;
    if (good) {
        ++totals.fixtures;
        totals.logical += f.control[0];
        totals.max_allocation = (std::max)(totals.max_allocation, resources.reported_allocation);
    }
    return good && !s.unknown;
}
}  // namespace

int main(int argc, char**) {
    // Caller owns the complete COM/map graph through all fixture/stage returns and final receipt.
    // Unknown state retains raw owner slots; no explicit Release/Unmap or successor is taken.
    // Process teardown is external and never reported as known device/resource retirement.
    Status s;
    Host host;
    Resources resources;
    StageOwners own;
    Totals totals;
    if (argc != 1) {
        std::printf("RAM_R7C_HARDWARE_HOLD fault=%u unknown=0 acquired=0 retired=0 fixtures=0 dispatches=0\n",
                    static_cast<unsigned>(Fault::arguments));
        return 78;
    }
    // No user paths, arguments, corpus or supplier body. Generated first-party role absent until FXC proof.
    const auto& input = ni::approved_inputs();
    if (s.first == Fault::none && ni::admit(input) != ni::Status::ok)
        (void)s.fail(Fault::manifest);
    bool good = s.first == Fault::none && host.select(input, s);
    for (std::uint32_t i = 0; good && i < tr::cases; ++i)
        good = fixture(host, resources, own, input, i, s, totals);
    if (good && (totals.fixtures != 8U || totals.logical != 1286U || totals.dispatches != 32U ||
                 totals.groups != 162U || totals.threads != 30720U || totals.compared != 58112U ||
                 host.ordinal != 32U || totals.max_allocation > hw::allocation_cap))
        good = s.fail(Fault::totals);
    if (good && (!host.factory.value->IsCurrent() || host.fence.value->GetCompletedValue() != host.ordinal ||
                 host.device.value->GetDeviceRemovedReason() != S_OK))
        good = s.fail(Fault::device, true);
    if (!s.unknown && !host.retire(s))
        good = false;
    if (good && (!own.empty() || !resources.unmapped() || s.acquired != s.retired))
        good = s.fail(Fault::retirement, true);
    if (good)
        for (const auto& owner : resources.values)
            if (!owner.empty())
                good = s.fail(Fault::retirement, true);
    if (!good || s.first != Fault::none || s.unknown) {
        std::printf("RAM_R7C_HARDWARE_HOLD fault=%u unknown=%u acquired=%u retired=%u fixtures=%u dispatches=%u\n",
                    static_cast<unsigned>(s.first), s.unknown ? 1U : 0U, s.acquired, s.retired, totals.fixtures,
                    totals.dispatches);
        return 78;
    }
    std::printf(
        "RAM_R7C_HARDWARE_PASS vendor=%04X device=%04X luidMatch=YES fixtures=8 logical=1286 dispatches=32 groups=162 "
        "threads=30720 compared=58112 maxReportedAllocation=%llu acquired=%u retired=%u gpu=HARDWARE\n",
        input.vendor, input.device, static_cast<unsigned long long>(totals.max_allocation), s.acquired, s.retired);
    return 0;
}
