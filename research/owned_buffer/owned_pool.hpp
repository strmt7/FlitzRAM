#pragma once

#include "owned_unit.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <type_traits>

namespace flitzram::research {

enum class PoolFailure { index, unit, ticket, exhausted, record, not_smaller, overlap };

namespace pool_detail {
inline std::uint64_t next_generation(std::uint64_t value) {
    if (value == (std::numeric_limits<std::uint64_t>::max)()) throw PoolFailure::exhausted;
    return value + 1;
}

struct Staging {
    // Count every split run, even for a raw fallback. With a nonempty
    // destination, write the same pairs straight into the private replacement.
    static std::size_t scan(View input, Buffer target) {
        std::size_t end = 0;
        for (std::size_t i = 0; i < input.size();) {
            std::size_t count = 1;
            while (count < 255 && i + count < input.size() && input[i] == input[i + count]) ++count;
            if (!target.empty()) {
                if (end + 2 > target.size()) throw PoolFailure::record;
                target[end] = static_cast<unsigned char>(count);
                target[end + 1] = input[i];
            }
            end += 2;
            i += count;
        }
        return end;
    }

    static Bytes slabs(std::size_t n) { return Bytes(n); }
};

// Single-threaded developer model. One directory and one packed byte vector.
// Writes normally repack. A prevalidated default overwrite can retain the
// exact same geometry without allocating or moving any neighboring record.
template<class Storage>
class OwnedPool final {
    static constexpr std::size_t unit = 4096;
    static constexpr std::size_t slots = 16;
    static constexpr std::size_t quantum = 16;

    struct Slot {
        std::uint64_t generation{}; // Zero reserves an empty slot.
        std::uint32_t offset{};
        std::uint16_t used{};       // Exactly unit means raw; smaller means runs.
        std::uint16_t candidate{};  // Full run bytes, even when rejected.
    };
    std::array<Slot, slots> directory_{};
    Bytes data_;

    // Inputs below are at most 8192 candidate bytes or 16 * 4096 pool bytes.
    static constexpr std::size_t round_up(std::size_t n, std::size_t step) noexcept {
        return (n + step - 1) / step * step;
    }

    // Only address comparisons for valid caller spans and live objects.
    // The typed one-past owner pointer does not inspect its representation.
    // No spare vector capacity, invalid pointer or object lifetime is made
    // accessible by checking overlap.
    [[nodiscard]] static bool intersects(View span, const void* first,
                                         const void* last) noexcept {
        if (span.empty()) return false;
        const std::less<const void*> less{};
        return less(static_cast<const void*>(span.data()), last) &&
               less(first, static_cast<const void*>(span.data() + span.size()));
    }
    [[nodiscard]] bool overlaps_self(View span) const noexcept {
        return intersects(span, static_cast<const void*>(this),
                          static_cast<const void*>(this + 1));
    }
    [[nodiscard]] bool overlaps_data(View span) const noexcept {
        if (data_.empty()) return false;
        return intersects(span, static_cast<const void*>(data_.data()),
                          static_cast<const void*>(data_.data() + data_.size()));
    }

    View stored(const Slot& record) const {
        if (!record.used || record.used > unit || record.offset > data_.size() ||
            record.used > data_.size() - record.offset) throw PoolFailure::record;
        return View(data_).subspan(record.offset, record.used);
    }

    // Consume every input byte before the first backing write. Only the
    // complete encoded record and its zero padding are copied from scratch.
    static void replace_packed(View input, std::size_t used, Buffer stripe) {
        std::array<unsigned char, unit - quantum> staged;
        auto encoded = Buffer(staged).first(stripe.size());
        if (Staging::scan(input, encoded.first(used)) != used) throw PoolFailure::record;
        std::ranges::fill(encoded.subspan(used), static_cast<unsigned char>(0));
        std::memcpy(stripe.data(), encoded.data(), encoded.size());
    }

public:
    OwnedPool() = default;
    OwnedPool(const OwnedPool&) = delete;
    OwnedPool& operator=(const OwnedPool&) = delete;

    // Process-local, valid only during the originating pool's lifetime.
    // Tickets contain no view into the relocatable data vector.
    class Ticket {
        friend class OwnedPool;
        const OwnedPool* owner_{};
        std::size_t index_{};
        std::uint64_t generation_{};
        Ticket(const OwnedPool* owner, std::size_t index, std::uint64_t generation)
            : owner_(owner), index_(index), generation_(generation) {}
    public:
        Ticket() = default;
    };

    [[nodiscard]] Ticket put(std::size_t index, View input) {
        return repack(index, input, {false, 0});
    }

    // A retained-storage rule, not a working-memory limit. Compares
    // the entire proposed pool (object + actual vector capacity).
    [[nodiscard]] Ticket put_below(std::size_t index, View input, std::size_t exclusive) {
        return repack(index, input, {true, exclusive});
    }

private:
    struct Limit {
        bool active;
        std::size_t exclusive;
    };

    [[nodiscard]] Ticket repack(std::size_t index, View input, Limit limit) {
        if (index >= slots) throw PoolFailure::index;
        if (input.size() != unit) throw PoolFailure::unit;
        // Correctly sized source may not name the live owner's object.
        // A stable source in the separate live data allocation remains
        // admitted: the existing overlap-safe/repack paths consume it
        // before any action that invalidates that source.
        if (overlaps_self(input)) throw PoolFailure::overlap;
        const auto generation = pool_detail::next_generation(directory_[index].generation);
        const auto require_room = [&](std::size_t bytes) {
            if (limit.active && (limit.exclusive <= sizeof(*this) ||
                bytes >= limit.exclusive - sizeof(*this))) throw PoolFailure::not_smaller;
        };
        // Even a shrinking update leaves at least one occupied slab.
        require_room(unit);
        constexpr auto minimum = 2 * ((unit + 254) / 255);
        if (limit.active && limit.exclusive <= sizeof(*this) + slots * unit) {
            // Even one constant page needs 17 pairs. Reclaim the old record,
            // but keep every other aligned record before rounding to slabs.
            auto least = round_up(minimum, quantum);
            for (std::size_t i = 0; i < slots; ++i) {
                const auto& record = directory_[i];
                if (i != index && record.generation) least += round_up(record.used, quantum);
            }
            require_room(round_up(least, unit));
        }
        const auto candidate = Storage::scan(input, {});
        if (candidate < minimum || candidate > 2 * unit || candidate % 2) throw PoolFailure::record;
        const auto used = round_up(candidate, quantum) < unit ? candidate : unit;

        if constexpr (std::is_same_v<Storage, Staging>) {
            auto& current = directory_[index];
            const auto actual = data_.capacity();
            if (current.generation && actual == data_.size()) {
                if (current.used == unit && used == unit) {
                    // The retained allocation is the proposed allocation on this path.
                    require_room(actual);
                    // The caller's stable source is consumed with overlap-safe semantics.
                    const auto old = stored(current);
                    std::memmove(data_.data() + current.offset, input.data(), old.size());
                    current.candidate = static_cast<std::uint16_t>(candidate);
                    current.generation = generation;
                    return Ticket(this, index, generation);
                }
                if (current.used < unit && used < unit) {
                    const auto stride = round_up(used, quantum);
                    if (stride == round_up(current.used, quantum)) {
                        require_room(actual);
                        (void)stored(current);
                        if (stride > data_.size() - current.offset) throw PoolFailure::record;
                        replace_packed(input, used, Buffer(data_).subspan(current.offset, stride));
                        current.used = static_cast<std::uint16_t>(used);
                        current.candidate = static_cast<std::uint16_t>(candidate);
                        current.generation = generation;
                        return Ticket(this, index, generation);
                    }
                }
            }
        }

        auto next = directory_;
        next[index] = {generation, 0, static_cast<std::uint16_t>(used),
                        static_cast<std::uint16_t>(candidate)};
        std::size_t end = 0;
        for (auto& record : next) {
            if (!record.generation) continue;
            record.offset = static_cast<std::uint32_t>(end);
            end += round_up(record.used, quantum);
        }
        const auto size = round_up(end, unit);
        require_room(size);
        Bytes replacement = Storage::slabs(size); // Padding is initialized to zero.
        if (replacement.size() != size) throw PoolFailure::record;
        for (std::size_t i = 0; i < slots; ++i) {
            if (!next[i].generation) continue;
            auto target = Buffer(replacement).subspan(next[i].offset, next[i].used);
            if (i == index && used < unit) {
                if (Storage::scan(input, target) != target.size()) throw PoolFailure::record;
            } else {
                const View bytes = i == index ? input : stored(directory_[i]);
                std::ranges::copy(bytes, target.begin());
            }
        }
        // Logical size can reject, never admit: spare capacity also counts.
        require_room(replacement.capacity());
        // No mutation until all allocations and copies have succeeded.
        data_.swap(replacement);
        directory_ = next;
        return Ticket(this, index, generation);
    }

public:
    [[nodiscard]] Bytes read(const Ticket& key) const {
        if (key.owner_ != this || key.index_ >= slots || !key.generation_ ||
            directory_[key.index_].generation != key.generation_) throw PoolFailure::ticket;
        const View bytes = stored(directory_[key.index_]);
        if (bytes.size() == unit) return Bytes(bytes.begin(), bytes.end());
        if (bytes.size() % 2) throw PoolFailure::record;
        Bytes output;
        output.reserve(unit);
        for (std::size_t i = 0; i < bytes.size(); i += 2) {
            const auto count = bytes[i];
            if (!count || count > unit - output.size()) throw PoolFailure::record;
            output.insert(output.end(), count, bytes[i + 1]);
        }
        if (output.size() != unit) throw PoolFailure::record;
        return output;
    }

    // Copy into the caller's independent, writable page, never a borrowed pool view.
    // As with read(), keep the originating pool and ticket alive and serialize calls.
    // A caller contract error or invalid record leaves the entire destination alone.
    // Destination must not intersect this live object, its live packed
    // allocation, or the actual supplied live ticket. This is checked before
    // reading the selected record.
    void copy_page_into(const Ticket& key, Buffer output) const {
        if (key.owner_ != this || key.index_ >= slots || !key.generation_ ||
            directory_[key.index_].generation != key.generation_) throw PoolFailure::ticket;
        if (output.size() != unit) throw PoolFailure::unit;
        if (overlaps_self(output) || overlaps_data(output) ||
            intersects(output, static_cast<const void*>(&key),
                       static_cast<const void*>(&key + 1))) throw PoolFailure::overlap;
        const View bytes = stored(directory_[key.index_]);
        if (bytes.size() == unit) {
            std::ranges::copy(bytes, output.begin());
            return;
        }
        if (bytes.size() % 2) throw PoolFailure::record;
        std::size_t written = 0;
        // Check the whole record before publishing even its first byte.
        for (std::size_t i = 0; i < bytes.size(); i += 2) {
            const auto count = bytes[i];
            if (!count || count > unit - written) throw PoolFailure::record;
            written += count;
        }
        if (written != unit) throw PoolFailure::record;

        written = 0;
        for (std::size_t i = 0; i < bytes.size(); i += 2) {
            const auto count = bytes[i];
            std::ranges::fill(output.subspan(written, count), bytes[i + 1]);
            written += count;
        }
    }

    // Account the actual byte-vector capacity and the whole object exactly
    // once. This is not an allocator, physical residency or peak-memory meter.
    struct Ledger {
        std::size_t live{}, raw{}, candidates{}, payload{}, record_pad{}, slab_pad{};
        std::size_t spare{}, capacity{}, index{}, descriptors{}, control{};

        [[nodiscard]] std::size_t retained() const noexcept {
            return capacity + index + descriptors + control;
        }
    };

    [[nodiscard]] Ledger ledger() const noexcept {
        Ledger a{};
        for (const auto& record : directory_) {
            if (!record.generation) continue;
            ++a.live;
            if (record.used == unit) ++a.raw;
            a.candidates += record.candidate;
            a.payload += record.used;
            a.record_pad += round_up(record.used, quantum) - record.used;
        }
        a.capacity = data_.capacity();
        a.spare = a.capacity - data_.size();
        a.slab_pad = data_.size() - a.payload - a.record_pad;
        a.index = slots * sizeof(Slot::offset);
        a.descriptors = sizeof(directory_) - a.index;
        a.control = sizeof(*this) - sizeof(directory_);
        return a;
    }

    // Separate owned copy for byte-level layout tests, never a borrowed view.
    [[nodiscard]] Bytes snapshot() const { return data_; }
};
} // namespace pool_detail

using OwnedPool = pool_detail::OwnedPool<pool_detail::Staging>;
} // namespace flitzram::research
