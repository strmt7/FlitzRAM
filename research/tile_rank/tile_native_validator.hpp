#pragma once

// Original private native DXIL validator/reflection worker core.
// Caller must first prove exact held stock DXC/SDK provider, immutable paths,
// actual module identity, and same-job historical compiled/listing bodies.
// This source performs no loader discovery, file IO, GPU/device or product
// operation. A source build alone is not native validation or rights evidence.
#if !defined(_WIN32) || !defined(_WIN64) || !defined(_M_X64)
#error This private native worker requires the genuine Windows x64 compiler target.
#endif
#include "tile_postcompiler_receipt.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <d3d12shader.h>
#include <dxcapi.h>
#include <wrl/client.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string_view>
#include <utility>

namespace flitz::research::tile_native_validator {
namespace pc = tile_postcompiler;
using pc::Binding;
using pc::Bytes;
using pc::Field;
using pc::Identity;
using pc::Kind;
using pc::Name;
using pc::Profile;
using pc::Reflection;
using pc::Validation;
using Microsoft::WRL::ComPtr;

enum class Phase : std::uint8_t {
    ready, scope, snapshot, create_blob, input_blob, validator_api,
    validator_status, diagnostics, result, input_repeat, reflection_api,
    reflection_shape, reflection_requirements, ledger, unexpected, complete
};
struct RoleReceipt {
    Profile role{};
    Validation observation{};
    std::uint64_t required_flags{};
    std::uint32_t buffer_info_records{}, structured_info_records{};
    bool no_wave_or_int64_requirements{};
};
struct Receipt {
    Phase phase{Phase::ready};
    std::size_t accepted{};
    std::array<RoleReceipt, pc::count> rows{};
    bool provider_identity_proved_by_core{}; // Always false: external precondition only.
    bool device_invoked{};                    // Always false.
};

namespace detail {
[[nodiscard]] constexpr std::string_view spelling(Name n) noexcept {
    switch (n) {
    case Name::tile_control: return "TileControl";
    case Name::input_order: return "input_order";
    case Name::rank_values: return "rank_values";
    case Name::lane_digit: return "lane_digit";
    case Name::lane_before: return "lane_before";
    case Name::tile_histogram: return "tile_histogram";
    case Name::tile_status: return "tile_status";
    case Name::tile_before: return "tile_before";
    case Name::bin_total: return "bin_total";
    case Name::bin_status: return "bin_status";
    case Name::bin_base: return "bin_base";
    case Name::base_status: return "base_status";
    case Name::output_order: return "output_order";
    case Name::destination_by_input: return "destination_by_input";
    case Name::scatter_status: return "scatter_status";
    case Name::ordinal_count: return "ordinal_count";
    case Name::tile_count: return "tile_count";
    case Name::key_offset: return "key_offset";
    case Name::digit_shift: return "digit_shift";
    case Name::table_count: return "table_count";
    case Name::lane_count: return "lane_count";
    case Name::reserved0: return "reserved0";
    case Name::reserved1: return "reserved1";
    default: return {};
    }
}
[[nodiscard]] inline bool fixed_text(const char* observed, std::string_view expected) noexcept {
    if (!observed || expected.empty())
        return false;
    // Provider contract: the reflection pointer is a valid terminated name.
    // Read at most the exact closed candidate name + terminator, never export it.
    for (std::size_t i = 0; i < expected.size(); ++i)
        if (observed[i] != expected[i])
            return false;
    return observed[expected.size()] == '\0';
}
[[nodiscard]] inline bool fixed_name(const char* observed, Name name) noexcept {
    return fixed_text(observed, spelling(name));
}
[[nodiscard]] inline std::optional<Identity> blob_identity(IDxcBlob* blob) noexcept {
    if (!blob)
        return {};
    const auto size = blob->GetBufferSize();
    const auto* data = static_cast<const pc::Byte*>(blob->GetBufferPointer());
    if (!data || size == 0 || size > tile_dxil::container_cap)
        return {};
    return pc::identify(Bytes{data, size});
}
[[nodiscard]] constexpr std::optional<Kind> kind(D3D_SHADER_INPUT_TYPE type) noexcept {
    switch (type) {
    case D3D_SIT_CBUFFER: return Kind::cbuffer;
    case D3D_SIT_STRUCTURED: return Kind::srv;
    case D3D_SIT_UAV_RWSTRUCTURED: return Kind::uav;
    default: return {};
    }
}

[[nodiscard]] inline bool binding_match(const D3D12_SHADER_INPUT_BIND_DESC& actual,
                                        const Binding& expected) noexcept {
    const auto k = kind(actual.Type);
    if (!k || *k != expected.kind || !fixed_name(actual.Name, expected.name) ||
        actual.BindPoint != expected.slot || actual.Space != expected.space ||
        actual.BindCount != expected.bind_count)
        return false;
    if (*k == Kind::cbuffer)
        return expected.stride == 0U;
    // For a structured resource D3D12 reflection's NumSamples field records the
    // element stride in bytes (not a texture sample count).
    return actual.Dimension == D3D_SRV_DIMENSION_BUFFER &&
           actual.NumSamples == expected.stride && expected.stride == 4U;
}
[[nodiscard]] inline bool uint_type(ID3D12ShaderReflectionVariable& variable) noexcept {
    auto* type = variable.GetType();
    D3D12_SHADER_TYPE_DESC t{};
    return type && type->GetDesc(&t) == S_OK && t.Class == D3D_SVC_SCALAR &&
           t.Type == D3D_SVT_UINT && t.Rows == 1U && t.Columns == 1U &&
           t.Elements == 0U && t.Members == 0U;
}
[[nodiscard]] inline bool scalar_field(ID3D12ShaderReflectionVariable& variable,
                                       const D3D12_SHADER_VARIABLE_DESC& v,
                                       const Field& expected) noexcept {
    return fixed_name(v.Name, expected.name) && v.StartOffset == expected.offset &&
           v.Size == expected.bytes && expected.scalar_uint && uint_type(variable);
}
[[nodiscard]] inline bool structured_info(ID3D12ShaderReflectionConstantBuffer& record,
                                          const D3D12_SHADER_BUFFER_DESC& desc,
                                          const Binding& expected) noexcept {
    // DXC includes a D3D11_CT_RESOURCE_BIND_INFO buffer record for each
    // structured SRV/UAV. The single reflected variable is the element, not
    // an extra cbuffer. Unknown/absent type annotation is a refusal.
    if (expected.kind == Kind::cbuffer || expected.stride != 4U ||
        desc.Type != D3D11_CT_RESOURCE_BIND_INFO || desc.Size != expected.stride ||
        desc.Variables != 1U || desc.uFlags != 0U ||
        !fixed_name(desc.Name, expected.name))
        return false;
    auto* var = record.GetVariableByIndex(0U);
    D3D12_SHADER_VARIABLE_DESC v{};
    return var && var->GetDesc(&v) == S_OK && fixed_text(v.Name, "$Element") &&
           v.StartOffset == 0U && v.Size == expected.stride &&
           v.uFlags == D3D_SVF_USED &&
           v.StartTexture == (std::numeric_limits<UINT>::max)() &&
           v.StartSampler == (std::numeric_limits<UINT>::max)() &&
           v.TextureSize == 0U && v.SamplerSize == 0U && v.DefaultValue == nullptr && uint_type(*var);
}
struct ObservedReflection {
    Reflection reflection{};
    std::uint64_t flags{};
    std::uint32_t buffer_records{}, structured_records{};
};
[[nodiscard]] inline std::optional<ObservedReflection>
reflect(ID3D12ShaderReflection& provider, Profile role) noexcept {
    const auto expected = pc::expected_reflection(role);
    if (!pc::valid(role))
        return {};
    D3D12_SHADER_DESC d{};
    if (provider.GetDesc(&d) != S_OK || d.BoundResources != expected.binding_count ||
        d.ConstantBuffers != expected.binding_count)
        return {};
    Reflection out{};
    out.compute = D3D12_SHVER_GET_TYPE(d.Version) == D3D12_SHVER_COMPUTE_SHADER;
    out.shader_major = D3D12_SHVER_GET_MAJOR(d.Version);
    out.shader_minor = D3D12_SHVER_GET_MINOR(d.Version);
    UINT x = 0, y = 0, z = 0;
    const UINT total = provider.GetThreadGroupSize(&x, &y, &z);
    out.x = x; out.y = y; out.z = z;
    if (!out.compute || out.shader_major != 6U || out.shader_minor != 0U ||
        x != role.width || y != 1U || z != 1U || total != role.width)
        return {};
    out.binding_count = d.BoundResources;
    std::array<bool, 15U> bound{};
    for (UINT i = 0; i < d.BoundResources; ++i) {
        D3D12_SHADER_INPUT_BIND_DESC v{};
        if (provider.GetResourceBindingDesc(i, &v) != S_OK)
            return {};
        std::size_t at = expected.binding_count;
        for (std::size_t j = 0; j < expected.binding_count; ++j) {
            if (binding_match(v, expected.bindings[j])) {
                if (at != expected.binding_count)
                    return {};
                at = j;
            }
        }
        if (at >= expected.binding_count || bound[at])
            return {};
        bound[at] = true;
        const auto k = kind(v.Type);
        if (!k)
            return {};
        out.bindings[at] = {expected.bindings[at].name, *k, v.BindPoint, v.Space,
                            v.BindCount, *k == Kind::cbuffer ? 0U : v.NumSamples};
    }
    for (std::size_t j = 0; j < out.binding_count; ++j)
        if (!bound[j])
            return {};
    // Count and enumerate the full reflected buffer-info roster. Every
    // record must match exactly one already observed native binding, with
    // one real TileControl and no duplicates or hidden additional records.
    ID3D12ShaderReflectionConstantBuffer* cb = nullptr;
    D3D12_SHADER_BUFFER_DESC cb_desc{};
    std::array<bool, 15U> buffers{};
    std::uint32_t structured_count = 0U;
    for (UINT i = 0U; i < d.ConstantBuffers; ++i) {
        auto* record = provider.GetConstantBufferByIndex(i);
        D3D12_SHADER_BUFFER_DESC desc{};
        if (!record || record->GetDesc(&desc) != S_OK)
            return {};
        std::size_t at = expected.binding_count;
        for (std::size_t j = 0U; j < expected.binding_count; ++j) {
            if (fixed_name(desc.Name, expected.bindings[j].name)) {
                if (at != expected.binding_count)
                    return {};
                at = j;
            }
        }
        if (at >= expected.binding_count || !bound[at] || buffers[at])
            return {};
        buffers[at] = true;
        const auto& binding = expected.bindings[at];
        if (binding.kind == Kind::cbuffer) {
            if (cb || binding.name != Name::tile_control || desc.Type != D3D_CT_CBUFFER ||
                desc.Size != expected.cbuffer_bytes || desc.Variables != expected.field_count)
                return {};
            cb = record;
            cb_desc = desc;
        } else {
            if (!structured_info(*record, desc, binding))
                return {};
            ++structured_count;
        }
    }
    if (!cb || structured_count + 1U != d.ConstantBuffers)
        return {};
    for (std::size_t j = 0U; j < expected.binding_count; ++j)
        if (!buffers[j])
            return {};
    out.cbuffer_bytes = cb_desc.Size;
    out.field_count = cb_desc.Variables;
    std::array<bool, 8U> fields{};
    for (UINT i = 0; i < cb_desc.Variables; ++i) {
        auto* variable = cb->GetVariableByIndex(i);
        D3D12_SHADER_VARIABLE_DESC v{};
        if (!variable || variable->GetDesc(&v) != S_OK)
            return {};
        std::size_t at = expected.field_count;
        for (std::size_t j = 0; j < expected.field_count; ++j) {
            if (scalar_field(*variable, v, expected.fields[j])) {
                if (at != expected.field_count)
                    return {};
                at = j;
            }
        }
        if (at >= expected.field_count || fields[at])
            return {};
        fields[at] = true;
        out.fields[at] = {expected.fields[at].name, v.StartOffset, v.Size, true};
    }
    for (std::size_t j = 0; j < out.field_count; ++j)
        if (!fields[j])
            return {};
    if (out != expected)
        return {};
    return ObservedReflection{out, provider.GetRequiresFlags(), d.ConstantBuffers, structured_count};
}
[[nodiscard]] inline bool exact_group_requirements(std::uint64_t flags) noexcept {
    // Do not infer wave width, adapter support or hardware compatibility from
    // these two absent requirements. Other reflection flags remain observed.
    constexpr auto mask = static_cast<std::uint64_t>(D3D_SHADER_REQUIRES_WAVE_OPS) |
                          static_cast<std::uint64_t>(D3D_SHADER_REQUIRES_INT64_OPS);
    return (flags & mask) == 0U;
}
} // namespace detail

// Native COM providers are synchronous and must be genuine, already observed
// held stock objects under the parent worker's independently checked loader
// closure. This function does not infer a provider from a pointer or a path.
// Historical scope only; synthetic fixture bodies cannot be promoted. Stop on
// the first unknown/refusal; no next native API candidate is admitted.
[[nodiscard]] inline Receipt validate_historical(pc::Snapshot&& snapshot, IDxcUtils& utils,
                                                   IDxcValidator& validator) noexcept {
    // Consume this exact snapshot even on a refusal. A caller retains only a
    // retired moved-from object; local owned bytes retire with this scope.
    pc::Snapshot owned(std::move(snapshot));
    Receipt result{};
    if (owned.scope() != pc::Scope::historical_receipt) {
        result.phase = Phase::scope;
        return result;
    }
    try {
        for (std::size_t i = 0; i < pc::count; ++i) {
            const auto* p = owned.pin(i);
            result.phase = Phase::snapshot;
            if (!p || p->role != pc::profile_at(i) || !owned.repeat(i))
                return result;
            const auto body = owned.body(i);
            if (body.empty() || body.size() > tile_dxil::container_cap ||
                body.size() > (std::numeric_limits<UINT32>::max)())
                return result;
            RoleReceipt row{};
            row.role = p->role;
            auto& v = row.observation;
            v.role = p->role;
            v.body = p->body;
            v.listing = p->listing;
            v.validator_flags = 0U;
            ComPtr<IDxcBlobEncoding> input;
            result.phase = Phase::create_blob;
            const auto created = utils.CreateBlob(body.data(), static_cast<UINT32>(body.size()),
                                                  DXC_CP_ACP, input.GetAddressOf());
            if (created != S_OK || !input)
                return result;
            result.phase = Phase::input_blob;
            if (detail::blob_identity(input.Get()) != std::optional<Identity>{p->body})
                return result;
            ComPtr<IDxcOperationResult> operation;
            result.phase = Phase::validator_api;
            const auto api = validator.Validate(input.Get(), 0U, operation.GetAddressOf());
            v.api_known = true;
            v.api_status = static_cast<std::int32_t>(api);
            if (api != S_OK || !operation)
                return result;
            result.phase = Phase::validator_status;
            HRESULT status = E_FAIL;
            const auto returned = operation->GetStatus(&status);
            v.operation_known = returned == S_OK;
            v.operation_status = static_cast<std::int32_t>(status);
            if (returned != S_OK || status != S_OK)
                return result;
            result.phase = Phase::diagnostics;
            ComPtr<IDxcBlobEncoding> diagnostics;
            if (operation->GetErrorBuffer(diagnostics.GetAddressOf()) != S_OK)
                return result;
            v.diagnostic_bytes = diagnostics ? diagnostics->GetBufferSize() : 0U;
            if (v.diagnostic_bytes != 0U)
                return result;
            result.phase = Phase::result;
            ComPtr<IDxcBlob> validated;
            if (operation->GetResult(validated.GetAddressOf()) != S_OK || !validated)
                return result;
            const auto identity = detail::blob_identity(validated.Get());
            if (!identity || *identity != p->body)
                return result;
            v.result = *identity;
            v.result_known = true;
            result.phase = Phase::input_repeat;
            if (detail::blob_identity(input.Get()) != std::optional<Identity>{p->body} ||
                !owned.repeat(i))
                return result;
            v.input_repeat = true;

            result.phase = Phase::reflection_api;
            const DxcBuffer buffer{body.data(), body.size(), DXC_CP_ACP};
            ComPtr<ID3D12ShaderReflection> reflection;
            if (utils.CreateReflection(&buffer, IID_PPV_ARGS(reflection.GetAddressOf())) != S_OK ||
                !reflection)
                return result;
            result.phase = Phase::reflection_shape;
            const auto observed = detail::reflect(*reflection.Get(), p->role);
            if (!observed)
                return result;
            v.reflection = observed->reflection;
            v.reflection_known = true;
            row.required_flags = observed->flags;
            row.buffer_info_records = observed->buffer_records;
            row.structured_info_records = observed->structured_records;
            result.phase = Phase::reflection_requirements;
            row.no_wave_or_int64_requirements = detail::exact_group_requirements(row.required_flags);
            if (!row.no_wave_or_int64_requirements)
                return result;
            // All synchronous COM operations complete, independently recheck
            // original body/listing and both blob views before accepting row.
            result.phase = Phase::input_repeat;
            if (!owned.repeat(i) || detail::blob_identity(input.Get()) != std::optional<Identity>{p->body} ||
                detail::blob_identity(validated.Get()) != std::optional<Identity>{p->body})
                return result;
            // Release our five synchronous COM owners before a successor.
            // Returned COM reference counts are not lifetime/loader authority.
            reflection.Reset();
            validated.Reset();
            diagnostics.Reset();
            operation.Reset();
            input.Reset();
            if (!owned.repeat(i))
                return result;
            result.rows[i] = row;
            ++result.accepted;
        }
        result.phase = Phase::ledger;
        for (std::size_t i = 0; i < pc::count; ++i)
            if (!owned.repeat(i))
                return result;
        pc::Ledger ledger(std::move(owned));
        for (const auto& row : result.rows)
            if (!ledger.record(row.observation))
                return result;
        if (ledger.state() != pc::LedgerState::complete || ledger.accepted() != pc::count)
            return result;
        ledger.retire();
        if (ledger.state() != pc::LedgerState::retired)
            return result;
        result.phase = Phase::complete;
        return result;
    } catch (...) {
        result.phase = Phase::unexpected;
        return result;
    }
}
} // namespace flitz::research::tile_native_validator
