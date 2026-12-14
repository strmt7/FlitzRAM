#pragma once

// FR-U1/C1 private controls, not a production API. All tickets die with their owners.
#include "owned_pool.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <type_traits>

namespace fr_u1 {
using flitzram::research::Bytes;
using flitzram::research::OwnedPool;
using flitzram::research::PoolFailure;
using flitzram::research::View;

enum class Fault { size, key, table, missing, value, tail, incomplete };
using Directory = std::array<unsigned char, 1072>;

// Size the final partial group to its actual width, not to 16 pages.
class Raw final {
    std::array<std::uint64_t, 16> generations_{};
    Bytes backing_;

public:
    Raw() = default;
    Raw(const Raw&) = delete;
    Raw& operator=(const Raw&) = delete;

    class Ticket {
        friend class Raw;
        const Raw* owner_{};
        std::size_t slot_{};
        std::uint64_t generation_{};
        Ticket(const Raw* owner, std::size_t slot, std::uint64_t generation)
            : owner_(owner), slot_(slot), generation_(generation) {}
    public:
        Ticket() = default;
    };

    [[nodiscard]] Ticket put(std::size_t slot, View input, std::size_t width) {
        if (width > 16 || slot >= width ||
            (!backing_.empty() && backing_.size() != width * 4096)) throw PoolFailure::index;
        if (input.size() != 4096) throw PoolFailure::unit;
        if (generations_[slot] == (std::numeric_limits<std::uint64_t>::max)())
            throw PoolFailure::exhausted;
        const auto next = generations_[slot] + 1;
        if (backing_.empty()) backing_.resize(width * 4096);
        std::ranges::copy(input, backing_.data() + slot * 4096);
        generations_[slot] = next;
        return Ticket(this, slot, next);
    }

    [[nodiscard]] Bytes read(const Ticket& key) const {
        if (key.owner_ != this || key.slot_ >= 16 || !key.generation_ ||
            generations_[key.slot_] != key.generation_) throw PoolFailure::ticket;
        const auto bytes = View(backing_).subspan(key.slot_ * 4096, 4096);
        return Bytes(bytes.begin(), bytes.end());
    }

    // Never mislabel unwritten but already allocated bytes as alignment padding.
    [[nodiscard]] std::size_t capacity() const noexcept { return backing_.capacity(); }
    [[nodiscard]] OwnedPool::Ledger ledger() const {
        OwnedPool::Ledger l{};
        for (auto n : generations_) if (n) ++l.live;
        l.raw = l.live;
        l.payload = l.live * 4096;
        if (l.payload != backing_.size()) throw Fault::incomplete;
        l.capacity = capacity();
        l.spare = l.capacity - l.payload;
        l.descriptors = sizeof(generations_);
        l.control = sizeof(*this) - l.descriptors;
        return l;
    }
    [[nodiscard]] Bytes snapshot() const { return backing_; }
};

template<class G>
class Dense final {
    static_assert(std::is_same_v<G, Raw> || std::is_same_v<G, OwnedPool>);
    using Ticket = typename G::Ticket;
    static_assert(std::is_nothrow_copy_assignable_v<Ticket> && std::is_nothrow_move_assignable_v<Ticket>);
    std::size_t count_;
    std::unique_ptr<G[]> groups_;
    std::unique_ptr<Ticket[]> keys_; // destroyed before groups

public:
    explicit Dense(std::size_t count) : count_(count) {
        if (!count || count > 547) throw Fault::size;
        groups_ = std::make_unique<G[]>((count + 15) / 16);
        keys_ = std::make_unique<Ticket[]>(count);
    }
    Dense(const Dense&) = delete;
    Dense& operator=(const Dense&) = delete;

    [[nodiscard]] std::size_t size() const noexcept { return count_; }
    [[nodiscard]] const G& group(std::size_t g) const {
        if (g >= (count_ + 15) / 16) throw Fault::key;
        return groups_[g];
    }
    void put(std::size_t page, View input) {
        if (page >= count_) throw Fault::key;
        const auto g = page / 16;
        if constexpr (std::is_same_v<G, Raw>) {
            const auto width = (std::min)(std::size_t{16}, count_ - 16 * g);
            keys_[page] = groups_[g].put(page % 16, input, width);
        } else {
            keys_[page] = groups_[g].put(page % 16, input);
        }
    }
    [[nodiscard]] Bytes read(std::size_t page) const {
        if (page >= count_) throw Fault::key;
        return groups_[page / 16].read(keys_[page]);
    }
};

template<class G>
class Text final {
    static Bytes own(View tail) {
        if (tail.size() != 3081) throw Fault::tail;
        return Bytes(tail.begin(), tail.end());
    }
    const Bytes tail_;
public:
    Dense<G> pages{547};
    explicit Text(View tail) : tail_(own(tail)) {}
    [[nodiscard]] bool matches(View tail) const { return std::ranges::equal(tail_, tail); }
    [[nodiscard]] std::size_t capacity() const noexcept { return tail_.capacity(); }
};

template<class G>
class Index final {
    std::unique_ptr<const Directory> table_;
    Dense<G> dense_;

    static std::size_t word(const Directory& d, std::size_t start, unsigned length) {
        std::size_t value = 0;
        while (length) value = value * 256 + d[start + --length];
        return value;
    }
    static std::size_t validate(const Directory& d) {
        const auto k = word(d, 4, 4), n = word(d, 8, 4);
        if (word(d, 0, 4) != 1 || !k || k > 255 || !n || n > 272 ||
            word(d, 12, 4) != 272 || d[16] || d[17]) throw Fault::table;
        unsigned prior = 0;
        for (std::size_t i = 1; i < 256; ++i) {
            const auto a = d[16 + 2 * i], b = d[17 + 2 * i];
            if (i > k) {
                if (a || b) throw Fault::table;
            } else {
                const auto tag = 256u * a + b;
                if (a < 'A' || a > 'Z' || b < 'a' || b > 'z' || tag <= prior) throw Fault::table;
                prior = tag;
            }
        }
        std::size_t count = 0;
        for (std::size_t page = 0; page < 272; ++page) {
            const auto code = word(d, 528 + 2 * page, 2);
            if (code == 65535) continue;
            if (code != count) throw Fault::table;
            ++count;
        }
        if (count != n) throw Fault::table;
        return n;
    }
    [[nodiscard]] std::size_t rank(std::size_t page) const {
        if (page >= 272) throw Fault::key;
        return word(*table_, 528 + 2 * page, 2);
    }

public:
    explicit Index(const Directory& d)
        : table_(std::make_unique<const Directory>(d)), dense_(validate(*table_)) {}

    void put(std::size_t page, View input) {
        const auto r = rank(page);
        if (r == 65535) throw Fault::missing;
        if (input.size() != 4096) throw PoolFailure::unit;
        const auto k = word(*table_, 4, 4);
        unsigned char high = 0;
        for (const auto byte : input) high = (std::max)(high, byte);
        if (!high || high > k) throw Fault::value;
        dense_.put(r, input);
    }
    [[nodiscard]] Bytes read(std::size_t page) const {
        const auto r = rank(page);
        return r == 65535 ? Bytes(4096) : dense_.read(r);
    }
    [[nodiscard]] bool matches(const Directory& d) const noexcept { return *table_ == d; }
    [[nodiscard]] const Dense<G>& dense() const noexcept { return dense_; }
};

// Refuse to price a different object ABI as this x64 profile.
static_assert(sizeof(void*) == 8 && sizeof(Bytes) == 24 && sizeof(Directory) == 1072);
static_assert(sizeof(Raw) == 152 && sizeof(OwnedPool) == 280);
static_assert(sizeof(Raw::Ticket) == 24 && sizeof(OwnedPool::Ticket) == 24);
static_assert(sizeof(Dense<Raw>) == 24 && sizeof(Dense<OwnedPool>) == 24);
static_assert(sizeof(Text<Raw>) == 48 && sizeof(Text<OwnedPool>) == 48);
static_assert(sizeof(Index<Raw>) == 32 && sizeof(Index<OwnedPool>) == 32);
} // namespace fr_u1
