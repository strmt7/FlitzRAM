#include "adaptive_page.hpp"

namespace ap = flitzram::experimental::adaptive_page;
namespace contract_peer {
[[nodiscard]] ap::Result restore(ap::View body, ap::Mode mode, ap::Transform t,
                                 ap::Output scratch, ap::Output out) noexcept {
    return ap::restore(body, mode, t, scratch, out);
}
} // namespace contract_peer
