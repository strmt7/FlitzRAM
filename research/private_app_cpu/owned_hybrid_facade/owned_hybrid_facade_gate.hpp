// Original bounded nonblocking owner gate; private static facade detail.
#pragma once
#include <atomic>
#include <cstddef>
#include <functional>
#include <span>

namespace flitz::research::app_owned_static::detail {
class TryLease final {
  public:
    explicit TryLease(std::atomic_flag& flag) noexcept
        : flag_(flag), entered_(!flag_.test_and_set(std::memory_order_acquire)) {}
    TryLease(const TryLease&) = delete;
    TryLease& operator=(const TryLease&) = delete;
    TryLease(TryLease&&) = delete;
    TryLease& operator=(TryLease&&) = delete;
    ~TryLease() noexcept {
        if (entered_)
            flag_.clear(std::memory_order_release);
    }
    [[nodiscard]] bool entered() const noexcept {
        return entered_;
    }

  private:
    std::atomic_flag& flag_;
    bool entered_;
};
using Representation = std::span<const std::byte>;
// Only valid represented objects/spans are accepted by the public contract.
// No unrelated pointer relational comparison or invalid pointer probing.
[[nodiscard]] inline bool intersects(Representation a, Representation b) noexcept {
    if (a.empty() || b.empty())
        return false;
    const std::less<const void*> less{};
    return less(a.data(), b.data() + b.size()) && less(b.data(), a.data() + a.size());
}
}  // namespace flitz::research::app_owned_static::detail
