// Original R7c fixed native owner helpers. No RAII release after unknown GPU work.
// This source is not compiled or linked until exact stock/native admission.
#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <d3dcommon.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <initializer_list>
#include <utility>

namespace flitz::research::tile_r7c::native {
enum class Fault : std::uint32_t {
    none,
    arguments,
    manifest,
    factory,
    adapter,
    feature,
    device,
    budget,
    allocation_info,
    resource,
    upload_map,
    root_signature,
    pipeline,
    descriptor,
    command_allocator,
    command_list,
    resource_state,
    fence,
    readback_map,
    data,
    retirement,
    totals
};
struct Status {
    Fault first = Fault::none;
    bool unknown = false;
    std::uint32_t acquired = 0;
    std::uint32_t retired = 0;
    [[nodiscard]] bool fail(Fault f, bool uncertain = false) noexcept {
        if (first == Fault::none)
            first = f;
        unknown = unknown || uncertain;
        return false;
    }
};
template <class T> struct OwnRef {
    T* value = nullptr;
    OwnRef() = default;
    OwnRef(const OwnRef&) = delete;
    OwnRef& operator=(const OwnRef&) = delete;
    OwnRef(OwnRef&&) = delete;
    OwnRef& operator=(OwnRef&&) = delete;
    bool reserved = false;
    bool known = false;
    [[nodiscard]] bool empty() const noexcept {
        return !value && !reserved && !known;
    }
    template <class Invoke> [[nodiscard]] HRESULT acquire(Status& status, Fault fault, Invoke&& invoke) noexcept {
        if (status.unknown || !empty()) {
            (void)status.fail(fault, true);
            return E_UNEXPECTED;
        }
        reserved = true;
        const HRESULT hr = invoke(&value);
        if (hr == S_OK && value) {
            known = true;
            reserved = false;
            ++status.acquired;
            return hr;
        }
        if (FAILED(hr) && !value) {
            reserved = false;
            return hr;
        }
        // Unexpected success status/null or failure carrying a pointer is unknown.
        (void)status.fail(fault, true);
        return E_UNEXPECTED;
    }
    [[nodiscard]] bool retire(Status& status) noexcept {
        if (status.unknown)
            return false;
        if (empty())
            return true;
        if (!known || reserved || !value)
            return status.fail(Fault::retirement, true);
        // Consume our one known reference once. Return count is not destruction proof.
        T* const p = value;
        reserved = true;
        known = false;
        p->Release();
        value = nullptr;
        reserved = false;
        ++status.retired;
        return true;
    }
};
struct OwnEvent {
    HANDLE value = nullptr;
    OwnEvent() = default;
    OwnEvent(const OwnEvent&) = delete;
    OwnEvent& operator=(const OwnEvent&) = delete;
    OwnEvent(OwnEvent&&) = delete;
    OwnEvent& operator=(OwnEvent&&) = delete;
    bool reserved = false;
    bool known = false;
    [[nodiscard]] bool create(Status& status) noexcept {
        if (status.unknown || value || known || reserved)
            return status.fail(Fault::fence, true);
        reserved = true;
        value = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        if (!value) {
            reserved = false;
            return status.fail(Fault::fence);
        }
        if (value == INVALID_HANDLE_VALUE)
            return status.fail(Fault::fence, true);
        known = true;
        reserved = false;
        ++status.acquired;
        return true;
    }
    [[nodiscard]] bool retire(Status& status) noexcept {
        if (status.unknown)
            return false;
        if (!value && !known && !reserved)
            return true;
        if (!value || !known || reserved)
            return status.fail(Fault::retirement, true);
        known = false;
        reserved = true;
        if (!CloseHandle(value))
            return status.fail(Fault::retirement, true);
        value = nullptr;
        reserved = false;
        ++status.retired;
        return true;
    }
};
inline constexpr std::uint64_t budget_margin = 128ULL * 1024ULL * 1024ULL;
inline constexpr std::uint64_t allocation_cap = 2ULL * 1024ULL * 1024ULL;
inline constexpr std::uint64_t alignment = 65536ULL;
inline constexpr DWORD wait_limit_ms = 2000U;
[[nodiscard]] inline D3D12_RESOURCE_DESC buffer(std::uint32_t bytes, bool uav) noexcept {
    D3D12_RESOURCE_DESC d{};
    d.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
    d.Width = bytes;
    d.Height = 1;
    d.DepthOrArraySize = 1;
    d.MipLevels = 1;
    d.Format = DXGI_FORMAT_UNKNOWN;
    d.SampleDesc.Count = 1;
    d.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
    d.Flags = uav ? D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS : D3D12_RESOURCE_FLAG_NONE;
    return d;
}
[[nodiscard]] inline D3D12_HEAP_PROPERTIES heap(D3D12_HEAP_TYPE type) noexcept {
    D3D12_HEAP_PROPERTIES h{};
    h.Type = type;
    h.CPUPageProperty = D3D12_CPU_PAGE_PROPERTY_UNKNOWN;
    h.MemoryPoolPreference = D3D12_MEMORY_POOL_UNKNOWN;
    h.CreationNodeMask = 1;
    h.VisibleNodeMask = 1;
    return h;
}
[[nodiscard]] inline bool charge(ID3D12Device& device, const D3D12_RESOURCE_DESC& d, std::uint64_t& total) noexcept {
    // Official single-GPU VisibleMask zero. No tight-alignment flag.
    const auto a = device.GetResourceAllocationInfo(0, 1, &d);
    if (a.SizeInBytes == std::numeric_limits<std::uint64_t>::max() || a.Alignment != alignment ||
        a.SizeInBytes < d.Width || a.SizeInBytes % alignment != 0 || total > allocation_cap ||
        a.SizeInBytes > allocation_cap - total)
        return false;
    total += a.SizeInBytes;
    return true;
}
[[nodiscard]] inline bool budget(IDXGIAdapter3& adapter) noexcept {
    for (const auto segment : {DXGI_MEMORY_SEGMENT_GROUP_LOCAL, DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL}) {
        DXGI_QUERY_VIDEO_MEMORY_INFO info{};
        if (adapter.QueryVideoMemoryInfo(0, segment, &info) != S_OK || info.CurrentUsage > info.Budget ||
            info.Budget - info.CurrentUsage < budget_margin)
            return false;
    }
    return true;
}
struct Interval {
    std::uint64_t first = 0, last = 0;
};
[[nodiscard]] inline bool nonoverlap(Interval a, Interval b) noexcept {
    return a.first >= b.last || b.first >= a.last;
}
}  // namespace flitz::research::tile_r7c::native
