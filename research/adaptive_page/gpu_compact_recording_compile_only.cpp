// Private stock Windows SDK compile-only witness. No main, device creation,
// process entry, command submission, synchronization, or readback mapping.
// The wrappers force C++ type checking and object emission for the actual
// recorder methods, using only parameters supplied by an eventual caller.
#if !defined(_WIN32)
#error This source requires the admitted stock Windows C++ SDK.
#endif
#include "gpu_compact_d3d12.hpp"
#include <type_traits>

namespace flitzram::experimental::adaptive_page::gpu_compact {
static_assert(!std::is_copy_constructible_v<D3D12Recording>);
static_assert(!std::is_move_constructible_v<D3D12Recording>);
static_assert(D3D12Recording::max_default_bytes == 395264);
static_assert(D3D12Recording::max_upload_bytes == 395264);
static_assert(D3D12Recording::max_readback_bytes == 264192);
static_assert(D3D12Recording::max_named_buffer_bytes == 1054720);

HRESULT compile_only_prepare(D3D12Recording& owner, ID3D12Device* device,
                             std::size_t pages, ConstWords source,
                             std::span<const std::byte> admitted_shader) noexcept {
    return owner.prepare(device, pages, source, admitted_shader);
}
HRESULT compile_only_record(D3D12Recording& owner, ID3D12GraphicsCommandList* list) noexcept {
    return owner.record(list);
}
ID3D12Resource* compile_only_borrow(D3D12Recording& owner,
                                  UINT64& output_bytes, UINT64& status_bytes) noexcept {
    output_bytes = owner.recorded_output_bytes();
    status_bytes = owner.recorded_status_bytes();
    return owner.recorded_readback();
}
} // namespace flitzram::experimental::adaptive_page::gpu_compact
