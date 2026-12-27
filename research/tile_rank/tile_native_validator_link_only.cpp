// Private exact link-only anchor. The separately compiled original
// validator/reflection core is retained by its external typed symbol.
// No native API, loader, validator, file, device or target work is performed.
#include "tile_native_validator.hpp"

#include <type_traits>

namespace flitz::research::tile_native_validator {
using LinkProcedure = Receipt (*)(pc::Snapshot&&, IDxcUtils&, IDxcValidator&) noexcept;
LinkProcedure native_validation_core_compile_only_anchor() noexcept;
static_assert(std::is_same_v<decltype(&validate_historical), LinkProcedure>);
static_assert(pc::count == 8U);
}  // namespace flitz::research::tile_native_validator

int main() {
    // The qualification actor never launches this image. Even an accidental
    // entry obtains only the address of the original core, never invokes it,
    // and returns a non-success status without external side effects.
    const auto anchor = flitz::research::tile_native_validator::native_validation_core_compile_only_anchor();
    return anchor == nullptr ? 79 : 78;
}
