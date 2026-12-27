// Private stock Windows x64 compile-only instantiation of native DXIL core.
// No file, loader, COM call, device, process or target execution.
#include "tile_native_validator.hpp"

#include <type_traits>

namespace flitz::research::tile_native_validator {
using Procedure = Receipt (*)(pc::Snapshot&&, IDxcUtils&, IDxcValidator&) noexcept;
static_assert(std::is_same_v<decltype(&validate_historical), Procedure>);
static_assert(pc::count == 8U);
static_assert(detail::spelling(Name::tile_control) == "TileControl");
static_assert(detail::spelling(Name::destination_by_input) == "destination_by_input");
static_assert(detail::spelling(Name::reserved1) == "reserved1");
static_assert(detail::spelling(Name::none).empty());
static_assert(detail::kind(D3D_SIT_CBUFFER) == Kind::cbuffer);
static_assert(detail::kind(D3D_SIT_STRUCTURED) == Kind::srv);
static_assert(detail::kind(D3D_SIT_UAV_RWSTRUCTURED) == Kind::uav);
static_assert(!detail::kind(D3D_SIT_TEXTURE).has_value());

// Exact external linkage compile-only anchor ensures the complete core is
// type-checked and emitted under the genuine compiler's normal warning flags.
Procedure native_validation_core_compile_only_anchor() noexcept {
    return &validate_historical;
}
} // namespace flitz::research::tile_native_validator
