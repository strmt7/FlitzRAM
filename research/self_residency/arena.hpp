#pragma once

// FRM1 research layout. Fixed, immutable, process-owned; no persistent file API.
#include <bit>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <span>

namespace frm {
using Octet = unsigned char;
using Bytes = std::span<Octet>;
using View = std::span<const Octet>;
static_assert(sizeof(std::size_t) == 8 && CHAR_BIT == 8);

enum class Fixture { solid, m14, m15, narrow, ramp };
enum class Fault {
    geometry = 3, identity, padding, entry, decode, hash,
    platform, allocation, release, clock, counters, output, overlap
};

inline void ensure(bool ok, Fault reason) {
    if (!ok) throw reason;
}

inline constexpr std::size_t unit_bytes = 4096;
inline constexpr std::size_t slots = 4096;
inline constexpr std::size_t stride = 16;
inline constexpr std::size_t directory = slots * stride;
inline constexpr std::size_t source_bytes = slots * unit_bytes;

struct Price {
    std::size_t trial, payload, padding, total;
    bool operator==(const Price&) const = default;
};

struct Entry {
    std::size_t offset, used, trial;
};

inline void generate(Fixture profile, Bytes output) {
    ensure(output.size() == source_bytes, Fault::geometry);
    for (std::size_t slot = 0; slot < slots; ++slot) {
        const auto row = output.subspan(slot * unit_bytes, unit_bytes);
        auto value = static_cast<Octet>(slot & 255);
        const auto increment = 1 + 2 * (slot >> 8);
        const auto low = slot & 15;
        const bool compact = profile == Fixture::solid ||
                             (profile == Fixture::m14 && low < 2) ||
                             (profile == Fixture::m15 && low == 0);
        std::size_t written = 0;
        for (std::size_t k = 0; written < row.size(); ++k) {
            const std::size_t count = compact ? (k < 16 ? 255U : 16U)
                : profile == Fixture::narrow ? (k < 16 ? 3U : 2U) : 1U;
            ensure(count <= row.size() - written, Fault::geometry);
            std::memset(row.data() + written, value, count);
            written += count;
            value = static_cast<Octet>(value + increment);
        }
    }
}

inline std::size_t rounded(std::size_t length) {
    ensure(length > 0 && length <= 2 * unit_bytes, Fault::geometry);
    return (length + 15) & ~std::size_t{15};
}

inline std::size_t selected_size(std::size_t trial) {
    ensure((trial & 1) == 0, Fault::geometry);
    return rounded(trial) < unit_bytes ? trial : unit_bytes;
}

namespace detail {
// Address-only half-open test for valid, live caller byte spans on the
// supported ordinary actor. Empty regions do not intersect. This neither
// reads a representation nor makes an invalid caller pointer accessible.
inline bool overlaps(View a, View b) noexcept {
    if (a.empty() || b.empty()) return false;
    const std::less<const void*> before{};
    return before(static_cast<const void*>(a.data()), static_cast<const void*>(b.data() + b.size())) &&
           before(static_cast<const void*>(b.data()), static_cast<const void*>(a.data() + a.size()));
}
// The caller supplies the nonempty suffix of an admitted owned 4096-byte page.
// Take an eight-byte step only after a short constant prefix. memcpy permits
// unaligned input; never load outside this suffix or the canonical 255 limit.
inline std::size_t repeated_prefix(View suffix) {
    constexpr auto width = sizeof(std::uint64_t);
    const auto limit = suffix.size() < 255 ? suffix.size() : std::size_t{255};
    const auto probe = limit < width ? limit : width;
    const auto value = suffix.front();
    std::size_t n = 1;
    while (n < probe) {
        if (suffix[n] != value) return n;
        ++n;
    }
    const auto repeated = std::uint64_t{0x0101010101010101} * value;
    while (limit - n >= width) {
        std::uint64_t word;
        std::memcpy(&word, suffix.data() + n, width);
        const auto different = word ^ repeated;
        if (different != 0) {
            if constexpr (std::endian::native == std::endian::little)
                return n + static_cast<std::size_t>(std::countr_zero(different)) / CHAR_BIT;
            if constexpr (std::endian::native == std::endian::big)
                return n + static_cast<std::size_t>(std::countl_zero(different)) / CHAR_BIT;
            break;  // A mixed order uses the original scalar comparison for the tail.
        }
        n += width;
    }
    while (n < limit && suffix[n] == value) ++n;
    return n;
}

// With rounded()'s 16-byte stripes, only trials at most this size may
// be selected instead of the raw page. The build still records every pair.
inline constexpr std::size_t max_selected_trial = unit_bytes - 16;
static_assert(max_selected_trial % 2 == 0);

inline std::size_t scan_pairs(View input, Bytes prefix) {
    ensure(input.size() == unit_bytes && prefix.size() <= 2 * unit_bytes &&
           (prefix.size() & 1) == 0, Fault::geometry);
    ensure(!overlaps(input, prefix), Fault::overlap);
    std::size_t pos = 0, out = 0;
    while (pos < input.size()) {
        const auto value = input[pos];
        const auto n = repeated_prefix(input.subspan(pos));
        // Both the offset and extent are even, so a fitting start fits a pair.
        if (out < prefix.size()) {
            prefix[out] = static_cast<Octet>(n);
            prefix[out + 1] = value;
        }
        out += 2;
        pos += n;
    }
    return out;
}
} // namespace detail

// The public trial helper still emits all pairs when given a full scratch.
inline std::size_t run_pairs(View input, Bytes scratch = {}) {
    ensure(scratch.empty() || scratch.size() == 2 * unit_bytes, Fault::geometry);
    return detail::scan_pairs(input, scratch);
}

inline void account(Price& bill, std::size_t trial) {
    const auto used = selected_size(trial);
    const auto bytes = rounded(used);
    // Exactly 4096 records, each at most 8192 trial / 4096 retained.
    ensure(bill.total <= directory + source_bytes - bytes, Fault::geometry);
    bill.trial += trial;
    bill.payload += used;
    bill.padding += bytes - used;
    bill.total += bytes;
}

inline Price price(View raw) {
    ensure(raw.size() == source_bytes, Fault::geometry);
    Price bill{0, 0, 0, directory};
    for (std::size_t i = 0; i < slots; ++i)
        account(bill, run_pairs(raw.subspan(i * unit_bytes, unit_bytes)));
    return bill;
}

inline void store(Bytes dst, std::size_t value) {
    for (auto& b : dst) {
        b = static_cast<Octet>(value & 255);
        value >>= 8;
    }
    ensure(value == 0, Fault::entry);
}

inline std::size_t load(View src) {
    ensure(src.size() == 2 || src.size() == 4, Fault::entry);
    std::size_t value = 0;
    for (auto j = src.size(); j != 0; --j)
        value = (value << 8) | src[j - 1];
    return value;
}

inline Price build(View raw, Bytes arena, Bytes trial_buffer) {
    ensure(raw.size() == source_bytes && trial_buffer.size() == 2 * unit_bytes &&
           arena.size() >= directory && arena.size() <= directory + source_bytes,
           Fault::geometry);
    Price bill{0, 0, 0, directory};
    // Keep the admitted scratch extent, but write only a selectable prefix.
    const auto trial_prefix = trial_buffer.first(detail::max_selected_trial);
    // Guard the complete input, output arena, and actually used scratch
    // span before any scan, directory or payload write. The unused scratch
    // tail is not accessed as scratch; an alias of that tail to another
    // legitimate role does not create an additional active span.
    ensure(!detail::overlaps(raw, arena) && !detail::overlaps(raw, trial_prefix) &&
           !detail::overlaps(arena, trial_prefix), Fault::overlap);
    for (std::size_t i = 0; i < slots; ++i) {
        const auto input = raw.subspan(i * unit_bytes, unit_bytes);
        const auto trial = detail::scan_pairs(input, trial_prefix);
        const auto used = selected_size(trial);
        const auto offset = bill.total;
        account(bill, trial);
        ensure(bill.total <= arena.size(), Fault::geometry);
        const auto location = arena.subspan(i * stride, stride);
        store(location.first(4), offset);
        store(location.subspan(4, 4), i);
        store(location.subspan(8, 4), 1);  // immutable generation
        store(location.subspan(12, 2), used);
        store(location.last(2), trial);
        const auto* src = used == unit_bytes ? input.data() : trial_buffer.data();
        std::memcpy(arena.data() + offset, src, used);
        if (bill.total > offset + used)
            std::memset(arena.data() + offset + used, 0, bill.total - offset - used);
    }
    ensure(bill.total == arena.size(), Fault::geometry);
    return bill;
}

inline Entry entry(View arena, std::size_t i) {
    ensure(i < slots && arena.size() >= directory &&
           arena.size() <= directory + source_bytes, Fault::entry);
    const auto x = arena.subspan(i * stride, stride);
    const auto offset = load(x.first(4));
    const auto used = load(x.subspan(12, 2));
    const auto trial = load(x.last(2));
    ensure(load(x.subspan(4, 4)) == i && load(x.subspan(8, 4)) == 1 &&
           offset >= directory && (offset & 15) == 0 && offset <= arena.size() &&
           used == selected_size(trial) && rounded(used) <= arena.size() - offset,
           Fault::entry);
    return {offset, used, trial};
}

inline void restore(View arena, std::size_t i, Bytes output) {
    ensure(output.size() == unit_bytes, Fault::geometry);
    const auto m = entry(arena, i);
    // Preserve the actual old extent and entry checks first. A destination
    // must not change any part of the immutable arena, even a neighbor.
    // The historical disjoint decoder/fault behavior below is unchanged.
    ensure(!detail::overlaps(arena, output), Fault::overlap);
    const auto record = arena.subspan(m.offset, m.used);
    if (m.used == unit_bytes) {
        std::memcpy(output.data(), record.data(), unit_bytes);
        ensure(run_pairs(output) == m.trial, Fault::decode);
        return;
    }
    std::size_t written = 0, trial_bytes = 0;
    unsigned tail = 0;
    Octet preceding = 0;
    for (std::size_t at = 0; at < record.size(); at += 2) {
        const unsigned count = record[at];
        const Octet value = record[at + 1];
        ensure(count != 0 && count <= unit_bytes - written, Fault::decode);
        if (at == 0 || value != preceding) tail = 0;
        // A canonical pair represents at most 255 adjacent equal bytes.
        const auto together = tail + count;
        if (tail == 0 || together > 255) trial_bytes += 2;
        tail = together >= 255 ? together - 255 : together;
        preceding = value;
        std::memset(output.data() + written, value, count);
        written += count;
    }
    ensure(written == unit_bytes && trial_bytes == m.trial, Fault::decode);
}
} // namespace frm
