#pragma once

// Original exact stable byte-radix predecessor research. Caller keeps source
// immutable during the synchronous cooperative-stop call. No codec dispatch.
#include "owned_phrase_primitives.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace flitz::research::stable_radix_predecessor {
namespace sp = flitz::research::owned_phrase;
using sp::View;
inline constexpr std::size_t maximum = sp::kMaxWindow;
inline constexpr std::size_t minimum = sp::kMinMatch;
inline constexpr std::uint32_t unavailable = (std::numeric_limits<std::uint32_t>::max)();
inline constexpr std::size_t fixed = 4096U, threshold = 1024U;
inline constexpr std::uint64_t maximum_visits = 4U * (maximum - minimum + 1U);
inline constexpr std::uint64_t maximum_source_reads = 8U * (maximum - minimum + 1U);
inline constexpr std::size_t prefix_steps = 4U * 256U;
struct Key {
    std::uint32_t value{}, ordinal{};
};
static_assert(maximum == 65536U && minimum == 4U && sizeof(Key) == 8U &&
              unavailable == sp::detail::unavailable && maximum_visits == 262132U &&
              maximum_source_reads == 524264U);
enum class Fault : std::uint8_t { extent, budget, work, capacity, source, cancelled };
class Hold final : public std::runtime_error {
public:
    explicit Hold(Fault why) : std::runtime_error("private stable radix predecessor refusal"), why_(why) {}
    [[nodiscard]] Fault why() const noexcept { return why_; }

private:
    Fault why_;
};
inline void need(bool good, Fault why) {
    if (!good)
        throw Hold(why);
}
inline void stop(const std::atomic_bool* cancel) {
    need(cancel == nullptr || !cancel->load(std::memory_order_seq_cst), Fault::cancelled);
}
[[nodiscard]] inline constexpr std::size_t keys(std::size_t n) noexcept {
    return n >= minimum && n <= maximum ? n - minimum + 1U : 0U;
}
[[nodiscard]] inline constexpr std::size_t named(std::size_t n) noexcept {
    if (n == 0U || n > maximum)
        return 0U;
    const auto k = keys(n);
    return (std::max)(2U * k * sizeof(Key), k * sizeof(Key) + n * sizeof(std::uint32_t)) + fixed;
}
[[nodiscard]] inline constexpr bool profile(std::size_t n) noexcept {
    // Memory-derived threshold only. Existing Graph conservative role
    // envelope counts 20*n bytes. No performance threshold or fallback here.
    return n >= threshold && n <= maximum && named(n) <= 20U * n && 20U * n <= sp::graph_named_max;
}
static_assert(named(maximum) == 1052624U && named(threshold) == 20432U &&
              profile(threshold) && !profile(threshold - 1U));
struct Admission {
    std::size_t named_bytes{};
    std::uint64_t histogram{}, scatter{}, source_reads{}, prefixes{};
};
struct Work {
    std::size_t named_bytes{}, logical{}, count{}, duplicates{};
    std::uint64_t histogram{}, scatter{}, source_reads{}, prefixes{};
    std::uint32_t passes{};
    bool operator==(const Work&) const noexcept = default;
};
struct Result {
    std::vector<std::uint32_t> previous;
    Work work{};
};
static_assert(sizeof(Result) + 2U * sizeof(std::vector<Key>) + sizeof(std::array<std::uint32_t, 256U>) +
                  sizeof(Key) + sizeof(Admission) < fixed);
namespace detail {
[[nodiscard]] inline std::uint32_t source_key(View source, std::size_t ordinal, Work& work, Admission a) {
    need(ordinal < keys(source.size()) && work.source_reads <= a.source_reads &&
         a.source_reads - work.source_reads >= minimum, Fault::source);
    std::uint32_t out = 0U;
    for (std::size_t i = 0U; i < minimum; ++i) {
        out = (out << 8U) | std::to_integer<std::uint32_t>(source[ordinal + i]);
        ++work.source_reads;
    }
    return out;
}
[[nodiscard]] inline std::size_t bucket(Key k, unsigned shift) noexcept {
    return static_cast<std::size_t>((k.value >> shift) & 255U);
}
inline void pass(std::vector<Key>& values, std::vector<Key>& scratch, unsigned shift, Work& work,
                 Admission admitted, const std::atomic_bool* cancel) {
    need(shift <= 24U && shift % 8U == 0U && values.size() == scratch.size(), Fault::work);
    const auto k = values.size();
    std::array<std::uint32_t, 256U> counts{};
    for (std::size_t i = 0U; i < k; ++i) {
        if ((i & 255U) == 0U)
            stop(cancel);
        auto& count = counts[bucket(values[i], shift)];
        need(count < k && work.histogram < admitted.histogram, Fault::work);
        ++count;
        ++work.histogram;
    }
    std::uint32_t cursor = 0U;
    for (auto& count : counts) {
        const auto amount = count;
        count = cursor;
        need(amount <= k - cursor && work.prefixes < admitted.prefixes, Fault::work);
        cursor += amount;
        ++work.prefixes;
    }
    need(cursor == k, Fault::work);
    for (std::size_t i = 0U; i < k; ++i) {
        if ((i & 255U) == 0U)
            stop(cancel);
        auto& target = counts[bucket(values[i], shift)];
        need(target < k && work.scatter < admitted.scatter, Fault::work);
        scratch[target++] = values[i];
        ++work.scatter;
    }
    need(counts.back() == k && std::ranges::is_sorted(counts), Fault::work);
    values.swap(scratch);
    ++work.passes;
    stop(cancel);
}
} // namespace detail
[[nodiscard]] inline Result chain(View source, Admission admitted, const std::atomic_bool* cancel = nullptr) {
    const auto n = source.size(), k = keys(n), bytes = named(n);
    need(n > 0U && n <= maximum, Fault::extent);
    need(bytes != 0U && admitted.named_bytes >= bytes && admitted.named_bytes <= sp::graph_named_max &&
         admitted.histogram >= 4U * k && admitted.histogram <= maximum_visits &&
         admitted.scatter >= 4U * k && admitted.scatter <= maximum_visits &&
         admitted.source_reads >= 8U * k && admitted.source_reads <= maximum_source_reads &&
         admitted.prefixes == prefix_steps, Fault::budget);
    stop(cancel);
    try {
        Work work{};
        work.named_bytes = bytes;
        work.logical = n;
        work.count = k;
        std::vector<Key> values(k);
        need(values.capacity() == k, Fault::capacity);
        for (std::size_t i = 0U; i < k; ++i) {
            if ((i & 255U) == 0U)
                stop(cancel);
            values[i] = {detail::source_key(source, i, work, admitted), static_cast<std::uint32_t>(i)};
        }
        {
            std::vector<Key> scratch(k);
            need(scratch.capacity() == k, Fault::capacity);
            for (unsigned shift = 0U; shift < 32U; shift += 8U)
                detail::pass(values, scratch, shift, work, admitted, cancel);
        } // Scratch and histogram retired before the prior vector is admitted.
        std::vector<std::uint32_t> previous(n, unavailable);
        need(previous.capacity() == n, Fault::capacity);
        std::optional<Key> last;
        for (std::size_t i = 0U; i < k; ++i) {
            if ((i & 255U) == 0U)
                stop(cancel);
            const auto v = values[i];
            need(v.ordinal < k && v.value == detail::source_key(source, v.ordinal, work, admitted), Fault::source);
            if (last) {
                need(last->value < v.value || (last->value == v.value && last->ordinal < v.ordinal), Fault::work);
                if (last->value == v.value) {
                    previous[v.ordinal] = last->ordinal;
                    ++work.duplicates;
                }
            }
            last = v;
        }
        // Exact k rows, exact source-key replay and strict (key,ordinal)
        // order imply a unique permutation of all source key ordinals.
        need(work.histogram == 4U * k && work.scatter == 4U * k &&
             work.source_reads == 8U * k && work.prefixes == prefix_steps && work.passes == 4U &&
             work.duplicates <= k, Fault::work);
        for (std::size_t i = 0U; i < n; ++i) {
            if ((i & 255U) == 0U)
                stop(cancel);
            need(previous[i] == unavailable || (i < k && previous[i] < i), Fault::work);
        }
        stop(cancel);
        return {std::move(previous), work};
    } catch (const std::bad_alloc&) {
        throw Hold(Fault::budget);
    }
}
} // namespace flitz::research::stable_radix_predecessor
