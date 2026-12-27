// Original separate fixture-only scalar allocation hook. No production code,
// includes, data or public API. Link only with the allocation-fault fixture,
// with separate compilation and no LTO; retain all strict compiler warnings.
#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <new>

namespace {
constexpr std::size_t exact_model = 1704952U;
std::atomic<bool> armed{false};
std::atomic<unsigned> hits{0U};
}  // namespace
namespace ram_hybrid_fault_fixture {
bool arm_once() noexcept {
    return !armed.exchange(true, std::memory_order_relaxed);
}
bool disarm() noexcept {
    return armed.exchange(false, std::memory_order_relaxed);
}
bool is_armed() noexcept {
    return armed.load(std::memory_order_relaxed);
}
unsigned hit_count() noexcept {
    return hits.load(std::memory_order_relaxed);
}
}  // namespace ram_hybrid_fault_fixture
void* operator new(std::size_t size) {
    if (size == exact_model && armed.exchange(false, std::memory_order_relaxed)) {
        hits.fetch_add(1U, std::memory_order_relaxed);
        throw std::bad_alloc{};
    }
    for (;;) {
        if (auto* p = std::malloc(size == 0U ? 1U : size))
            return p;
        const auto handler = std::get_new_handler();
        if (handler == nullptr)
            throw std::bad_alloc{};
        handler();
    }
}
void operator delete(void* p) noexcept {
    std::free(p);
}
void operator delete(void* p, std::size_t) noexcept {
    std::free(p);
}
