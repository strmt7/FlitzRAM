// In-memory developer controls, not a memory or throughput benchmark.
#include "owned_pool.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <limits>
#include <memory>
#include <new>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace {
using namespace flitzram::research;

void check(bool ok) {
    if (!ok) throw std::logic_error("owned pool");
}

template<class Action>
void rejects(PoolFailure expected, Action action) {
    try { action(); }
    catch (PoolFailure actual) { check(actual == expected); return; }
    throw std::logic_error("expected refusal");
}

void account(const auto& pool, std::size_t live, std::size_t raw,
             std::size_t candidates, std::size_t payload, std::size_t pad,
             std::size_t slab) {
    const auto a = pool.ledger();
    check(a.live == live && a.raw == raw && a.candidates == candidates);
    check(a.payload == payload && a.record_pad == pad && a.slab_pad == slab);
    check(a.capacity >= payload + pad + slab);
    check(a.spare == a.capacity - payload - pad - slab);
    check(a.index == 16 * sizeof(std::uint32_t));
    check(a.descriptors >= 16 * (sizeof(std::uint64_t) + 2 * sizeof(std::uint16_t)));
    check(a.index + a.descriptors + a.control == sizeof(OwnedPool));
    check(a.retained() == sizeof(OwnedPool) + a.capacity);
}

// Exercise the original trial hook without counting unrelated allocations.
// Test policy explicitly supplies both hooks rather than inheriting defaults.
struct TrialWatch {
    static std::size_t scan(View input, Buffer target) {
        return pool_detail::Staging::scan(input, target);
    }
    static Bytes slabs(std::size_t n) { return pool_detail::Staging::slabs(n); }
    static inline unsigned requests{};
    static void reserve(Bytes& trial, std::size_t n) {
        check(trial.capacity() == 0 && n == 8192);
        ++requests;
        trial.reserve(n);
    }
};

bool no_trial() {
    pool_detail::OwnedPool<TrialWatch> pool;
    const auto ramp = make_input(fixtures[1]);
    const Bytes zero(4096);
    TrialWatch::requests = 0;
    const auto a = pool.put(0, ramp);
    const auto raw = TrialWatch::requests;
    TrialWatch::requests = 0;
    const auto b = pool.put(1, zero);
    const auto packed = TrialWatch::requests;

    Bytes expected(8192);
    std::ranges::copy(ramp, expected.begin());
    for (std::size_t i = 0; i < 16; ++i) expected[4096 + 2 * i] = 255;
    expected[4096 + 32] = 16;
    check(pool.snapshot() == expected && pool.read(a) == ramp && pool.read(b) == zero);
    account(pool, 2, 1, 8226, 4130, 14, 4048);
    if (!raw && !packed) return true;
    check(std::fprintf(stderr, "POOL_TRIAL raw=%u packed=%u\n", raw, packed) > 0 &&
          std::fflush(stderr) == 0);
    return false;
}

// Count the classification and slab stages, and observe bounded emission.
struct Observed {
    static inline unsigned calls{}, emits{};
    static inline std::size_t declared{};
    static inline bool fail{}, spare{}, wrong_extent{};

    static void reset() { calls = emits = 0; }
    static std::size_t scan(View input, Buffer target) {
        if (target.empty()) {
            check(++calls == 1);
            const auto n = pool_detail::Staging::scan(input, target);
            return declared ? declared : n;
        }
        check(calls == 2 && ++emits == 1);
        return pool_detail::Staging::scan(input, target);
    }
    static Bytes slabs(std::size_t n) {
        check(++calls == 2);
        if (fail) throw std::bad_alloc{};
        auto bytes = pool_detail::Staging::slabs(wrong_extent ? n + 1 : n);
        if (spare) bytes.reserve(n + 1);
        return bytes;
    }
};

bool staging() {
    using Pool = pool_detail::OwnedPool<Observed>;
    static_assert(sizeof(Pool) == sizeof(OwnedPool));
    const Bytes zero(4096);
    const auto ramp = make_input(fixtures[1]);
    Pool pool;
    const auto other = pool.put(1, zero);
    check(Observed::calls == 2 && Observed::emits == 1);
    const auto lower = pool.ledger().retained();
    Observed::reset();
    const auto old = pool.put(0, ramp);
    check(Observed::calls == 2 && !Observed::emits);
    const auto before = pool.snapshot();
    const auto charge = pool.ledger().retained();
    const auto unchanged = [&] {
        check(pool.snapshot() == before && pool.ledger().retained() == charge);
        check(pool.read(old) == ramp && pool.read(other) == zero);
        account(pool, 2, 1, 8226, 4130, 14, 4048);
    };

    Observed::reset();
    rejects(PoolFailure::index, [&] { (void)pool.put_below(16, {}, 0); });
    unchanged();
    rejects(PoolFailure::unit, [&] { (void)pool.put_below(0, {}, 0); });
    check(!Observed::calls);
    unchanged();

    const auto refuse = [&](const Bytes& input, std::size_t limit) {
        Observed::reset();
        rejects(PoolFailure::not_smaller, [&] { (void)pool.put_below(0, input, limit); });
        check(!Observed::emits);
        unchanged();
        return Observed::calls;
    };
    const auto none = refuse(zero, 0);
    const auto shrink = refuse(zero, sizeof(Pool) + 4096);
    const auto same = refuse(ramp, sizeof(Pool) + 8192);
    Observed::spare = true;
    const auto extra = refuse(ramp, sizeof(Pool) + 8193);
    Observed::spare = false;

    // A logical extra byte is not spare capacity and invalidates the slab shape.
    Observed::reset();
    Observed::wrong_extent = true;
    rejects(PoolFailure::record, [&] { (void)pool.put(0, zero); });
    Observed::wrong_extent = false;
    check(Observed::calls == 2 && !Observed::emits);
    unchanged();

    // The only staging allocation now is the full replacement.
    Observed::reset();
    Observed::fail = true;
    bool failed = false;
    try { (void)pool.put_below(0, zero, lower + 1); }
    catch (const std::bad_alloc&) { failed = true; }
    check(failed && Observed::calls == 2 && !Observed::emits);
    Observed::fail = false;
    unchanged();

    // 4095 zeros and one 1: sixteen full pairs, (15,0), (1,1).
    Bytes tail(4096);
    tail.back() = 1;
    std::array<unsigned char, 38> guard{};
    guard.fill(0xcc);
    rejects(PoolFailure::record, [&] {
        (void)pool_detail::Staging::scan(tail, Buffer(guard).subspan(1, 34));
    });
    check(guard[0] == 0xcc && guard[35] == 0xcc && guard[36] == 0xcc);

    // An impossible count fails before allocation. Valid-looking counts
    // one pair short or long must fail during emission, before the swap.
    for (const auto n : {2U, 35U, 8194U, 34U, 38U}) {
        Observed::reset();
        Observed::declared = n;
        rejects(PoolFailure::record, [&] { (void)pool.put(0, tail); });
        const bool emits = n == 34 || n == 38;
        check(Observed::calls == (emits ? 2U : 1U) && Observed::emits == (emits ? 1U : 0U));
        unchanged();
    }
    Observed::declared = 0;
    Observed::reset();
    const auto back = pool.put_below(0, zero, lower + 1);
    check(pool.read(back) == zero && pool.read(other) == zero);
    rejects(PoolFailure::ticket, [&] { (void)pool.read(old); });

    Observed::reset();
    const auto split = pool.put(0, tail);
    Bytes layout(4096);
    for (std::size_t i = 0; i < 16; ++i) layout[2 * i] = layout[48 + 2 * i] = 255;
    layout[32] = 15;
    layout[34] = layout[35] = 1;
    layout[80] = 16;
    check(pool.snapshot() == layout && pool.read(split) == tail && pool.read(other) == zero);
    account(pool, 2, 0, 70, 70, 26, 4000);

    if (!none && !shrink && same == 1 && extra == 2) return true;
    check(std::fprintf(stderr, "POOL_STAGES zero=%u shrink=%u same=%u spare=%u\n",
                       none, shrink, same, extra) > 0 && std::fflush(stderr) == 0);
    return false;
}

Bytes alternating(std::size_t runs) {
    Bytes input(4096);
    for (std::size_t i = 0; i < input.size(); ++i)
        input[i] = static_cast<unsigned char>((i * runs / 4096) % 2);
    return input;
}

bool floor_control() {
    using Pool = pool_detail::OwnedPool<Observed>;
    constexpr std::size_t raw = 16 * 4096;
    constexpr std::size_t tie = sizeof(Pool) + 15 * 4096;
    const auto ramp = make_input(fixtures[1]);
    const Bytes zero(4096);
    Pool pool;
    std::array<Pool::Ticket, 16> keys{};
    for (std::size_t i = 0; i < 15; ++i) {
        Observed::reset();
        keys[i] = pool.put(i, ramp);
    }
    const auto lower = pool.ledger().retained();
    check(lower < raw);

    // Slot 15 is empty or raw. Slot 14 controls the last few packed bytes.
    const auto refuse = [&](const Bytes& input, std::size_t bound, const Bytes& neighbor,
                            unsigned emits = 0) {
        const auto before = pool.snapshot();
        const auto a = pool.ledger();
        Observed::reset();
        rejects(PoolFailure::not_smaller, [&] { (void)pool.put_below(15, input, bound); });
        check(Observed::emits == emits && pool.snapshot() == before);
        check(pool.ledger().retained() == a.retained());
        account(pool, a.live, a.raw, a.candidates, a.payload, a.record_pad, a.slab_pad);
        for (std::size_t i = 0; i < a.live; ++i)
            check(pool.read(keys[i]) == (i == 14 ? neighbor : ramp));
        return Observed::calls;
    };
    const auto insert = refuse(zero, sizeof(Pool) + raw, ramp);
    Observed::reset();
    keys[15] = pool.put_below(15, ramp, (std::numeric_limits<std::size_t>::max)());
    check(Observed::calls == 2 && !Observed::emits);
    const auto replace = refuse(zero, raw, ramp);

    // 14 raw neighbors + 4064 + 48 spill by 16. With 4048 they fit exactly.
    const auto wide = alternating(2025);
    const auto fit = alternating(2024);
    Observed::reset();
    keys[14] = pool.put(14, wide);
    const auto cross = refuse(zero, raw, wide);
    Observed::reset();
    keys[14] = pool.put(14, fit);
    const auto equal = refuse(zero, tie, fit);
    check(refuse(ramp, raw, fit) == 1); // Actual size veto still needs the count.
    Observed::spare = true;
    check(refuse(zero, tie + 1, fit, 1) == 2); // Spare veto follows emission.
    Observed::spare = false;

    // Reclaim the old raw record, then overwrite a packed one on a full slab.
    const auto old = keys[15];
    const auto packed = keys[14];
    Observed::reset();
    keys[15] = pool.put_below(15, zero, lower + 1);
    check(Observed::calls == 2 && Observed::emits == 1 && pool.read(packed) == fit);
    rejects(PoolFailure::ticket, [&] { (void)pool.read(old); });
    const auto layout = pool.snapshot();
    Observed::reset();
    keys[14] = pool.put_below(14, fit, lower + 1);
    check(Observed::calls == 2 && Observed::emits == 1 && pool.snapshot() == layout);
    rejects(PoolFailure::ticket, [&] { (void)pool.read(packed); });
    for (std::size_t i = 0; i < 14; ++i) check(pool.read(keys[i]) == ramp);
    check(pool.read(keys[14]) == fit && pool.read(keys[15]) == zero);
    account(pool, 16, 14, 118770, 61426, 14, 0);
    check(pool.ledger().retained() == lower);

    if (!insert && !replace && !cross && !equal) return true;
    check(std::fprintf(stderr, "POOL_FLOOR insert=%u replace=%u cross=%u tie=%u\n",
                       insert, replace, cross, equal) > 0 && std::fflush(stderr) == 0);
    return false;
}

void admission() {
    OwnedPool pool;
    account(pool, 0, 0, 0, 0, 0, 0);
    // Each request is one unit. Every maximal byte run here has length 1..3.
    // Expansion, tie, gains lost to rounding, then accepted with and without padding.
    for (std::size_t runs : {4096U, 2049U, 2048U, 2047U, 2041U, 2040U, 2039U}) {
        Bytes input = alternating(runs);
        const Bytes before = input;
        const auto key = pool.put(7, input);
        check(before == input && pool.read(key) == before);
        if (runs == 2040 || runs == 2039) {
            account(pool, 1, 0, 2 * runs, 2 * runs, 4080 - 2 * runs, 16);
            Bytes expected(4096);
            // Independent run boundaries at ceil(k * 4096 / runs).
            for (std::size_t k = 0; k < runs; ++k) {
                const auto first = (k * 4096 + runs - 1) / runs;
                const auto last = ((k + 1) * 4096 + runs - 1) / runs;
                expected[2 * k] = static_cast<unsigned char>(last - first);
                expected[2 * k + 1] = static_cast<unsigned char>(k % 2);
            }
            check(pool.snapshot() == expected);
        } else {
            account(pool, 1, 1, 2 * runs, 4096, 0, 0);
            check(pool.snapshot() == before);
        }
        check(pool.ledger().retained() > 4096); // Single slab plus directory.
    }
}

void generations() {
    OwnedPool a;
    OwnedPool b;
    const Bytes zero(4096);
    const auto ramp = make_input(fixtures[1]);
    rejects(PoolFailure::ticket, [&] { (void)a.read({}); });
    const auto live = a.put(15, zero);
    const auto foreign = b.put(15, zero);
    rejects(PoolFailure::ticket, [&] { (void)a.read(foreign); });
    const auto old = a.put(0, zero);
    const auto expanded = a.put(0, ramp);
    check(a.read(live) == zero && a.read(expanded) == ramp);
    rejects(PoolFailure::ticket, [&] { (void)a.read(old); });
    const auto back = a.put(0, zero);
    rejects(PoolFailure::ticket, [&] { (void)a.read(old); }); // Same slot and bytes, older generation.
    rejects(PoolFailure::ticket, [&] { (void)a.read(expanded); });
    const auto snapshot = a.snapshot();
    rejects(PoolFailure::index, [&] { (void)a.put(16, zero); });
    for (const auto n : {0U, 4095U, 4097U, 65536U}) {
        rejects(PoolFailure::unit, [&] { (void)a.put(0, Bytes(n)); });
    }
    check(a.snapshot() == snapshot && a.read(back) == zero && a.read(live) == zero);
    constexpr auto max = (std::numeric_limits<std::uint64_t>::max)();
    check(pool_detail::next_generation(max - 1) == max);
    rejects(PoolFailure::exhausted, [=] { (void)pool_detail::next_generation(max); });
}

void owned_reads() {
    Bytes zero(4096);
    auto ramp = make_input(fixtures[1]);
    check(ramp.size() == zero.size() && ramp.back() == 255);
    Bytes decoded, raw;
    {
        OwnedPool pool;
        auto left = zero;
        auto right = ramp;
        // Mutate each source immediately, even before the next repack.
        const auto a = pool.put(0, left);
        check(left == zero);
        left[255] = 0x11;
        const auto b = pool.put(1, right);
        check(right == ramp);
        right[255] = 0x22;
        account(pool, 2, 1, 8226, 4130, 14, 4048);

        static_assert(std::is_same_v<decltype(pool.read(a)), Bytes>);
        decoded = pool.read(a);
        raw = pool.read(b);
        check(decoded == zero && raw == ramp);
        decoded.front() = 0x33;
        raw.back() = 0x44;
        check(left.front() == 0 && left[255] == 0x11);
        check(right.back() == 255 && right[255] == 0x22);
        check(pool.read(a) == zero && pool.read(b) == ramp);

        const auto next_a = pool.put(0, ramp);
        rejects(PoolFailure::ticket, [&] { (void)pool.read(a); });
        check(pool.read(b) == ramp);
        const auto next_b = pool.put(1, zero);
        rejects(PoolFailure::ticket, [&] { (void)pool.read(b); });
        check(pool.read(next_a) == ramp && pool.read(next_b) == zero);
    }
    // The copies, not their tickets, must survive the pool.
    zero.front() = 0x33;
    ramp.back() = 0x44;
    check(decoded == zero && raw == ramp);
}

void changed_raw_overwrite() {
    constexpr std::size_t unit = 4096, offset = 48;
    const auto ramp = make_input(fixtures[1]);
    const Bytes lower(unit, 0x37);
    Bytes changed(unit), upper(unit), frame(3 * unit);
    for (std::size_t i = 0; i < unit; ++i) {
        changed[i] = static_cast<unsigned char>((2 * (i / 2) + 2) & 255U);
        upper[i] = static_cast<unsigned char>((i + 7) & 255U);
        check(changed[i] != ramp[i]);
    }
    for (std::size_t i = 0; i < 17; ++i) {
        frame[2 * i] = i == 16 ? 16 : 255;
        frame[2 * i + 1] = 0x37;
    }
    std::ranges::copy(ramp, frame.begin() + offset);
    std::ranges::copy(upper, frame.begin() + offset + unit);

    OwnedPool pool;
    const auto low = pool.put(0, lower);
    const auto old = pool.put(7, ramp);
    const auto high = pool.put(15, upper);
    const auto detached = pool.read(old);
    account(pool, 3, 2, 16418, 8226, 14, 4048);
    check(pool.snapshot() == frame);

    std::ranges::copy(changed, frame.begin() + offset);
    const auto current = pool.put(7, changed);
    account(pool, 3, 2, 12322, 8226, 14, 4048);
    check(pool.snapshot() == frame && pool.read(low) == lower && pool.read(high) == upper);
    rejects(PoolFailure::ticket, [&] { (void)pool.read(old); });

    const auto expected = View(frame).subspan(offset, unit);
    std::array<unsigned char, unit + 2> guarded{};
    guarded.front() = 0x23;
    guarded.back() = 0xd4;
    const auto out = Buffer(guarded).subspan(1, unit);
    for (std::size_t i = 0; i < unit; ++i) out[i] = static_cast<unsigned char>(expected[i] ^ 255U);
    pool.copy_page_into(current, out);
    check(std::ranges::equal(out, expected) && std::ranges::equal(changed, expected));
    check(guarded.front() == 0x23 && guarded.back() == 0xd4 && detached == ramp);
}

void packed_replacement_stripes() {
    constexpr std::size_t unit = 4096, alignment = 16, lower_stride = 48;
    const Bytes lower(unit, 0x37);
    const auto upper = make_input(fixtures[1]);
    // The independently constructed oracle partitions all 4096 bytes into
    // exactly the requested number of nonmerging runs with lengths <= 255.
    const auto runs = [](std::size_t pairs, unsigned char seed) {
        Bytes source(unit), encoded;
        std::size_t offset = 0;
        for (std::size_t i = 0; i < pairs; ++i) {
            const auto count = unit / pairs + static_cast<std::size_t>(i < unit % pairs);
            const auto value = static_cast<unsigned char>(seed + (i % 2));
            std::ranges::fill(Buffer(source).subspan(offset, count), value);
            encoded.push_back(static_cast<unsigned char>(count));
            encoded.push_back(value);
            offset += count;
        }
        check(offset == unit);
        return std::pair{std::move(source), std::move(encoded)};
    };

    OwnedPool pool;
    const auto low = pool.put(0, lower);
    const auto high = pool.put(15, upper);
    OwnedPool::Ticket current;
    // 34 -> 46 -> 34 changes bytes and used length within stride 48;
    // 34 -> 50 crosses the stripe boundary and must use ordinary repack.
    for (const auto pairs : {17U, 23U, 17U, 25U}) {
        const auto [source, encoded] = runs(pairs, static_cast<unsigned char>(pairs * 3U));
        const auto stride = (encoded.size() + alignment - 1) / alignment * alignment;
        Bytes expected(2 * unit);
        for (std::size_t i = 0; i < 17; ++i) {
            expected[2 * i] = static_cast<unsigned char>(i == 16 ? 16U : 255U);
            expected[2 * i + 1] = 0x37;
        }
        std::ranges::copy(encoded, expected.begin() + lower_stride);
        std::ranges::copy(upper, expected.begin() + lower_stride + stride);

        const auto previous = current;
        current = pool.put(7, source);
        rejects(PoolFailure::ticket, [&] { (void)pool.read(previous); });
        account(pool, 3, 1, 2 * unit + 34 + encoded.size(), unit + 34 + encoded.size(),
                14 + stride - encoded.size(), unit - lower_stride - stride);
        check(pool.snapshot() == expected && pool.read(low) == lower && pool.read(high) == upper);

        std::array<unsigned char, unit + 2> guarded{};
        guarded.front() = 0x23;
        guarded.back() = 0xd4;
        const auto out = Buffer(guarded).subspan(1, unit);
        for (std::size_t i = 0; i < unit; ++i) out[i] = static_cast<unsigned char>(source[i] ^ 255U);
        pool.copy_page_into(current, out);
        check(std::ranges::equal(out, source) && guarded.front() == 0x23 && guarded.back() == 0xd4);
    }
}

// The minimum can fit in 15 slabs but either same-shape target needs 16.
// Thus an exact-capacity tie reaches the real capacity check, not just the floor.
void conditional_same_geometry_pressure() {
    constexpr std::size_t unit = 4096, small_stride = 48;
    const auto packed_bytes = [](std::size_t runs, unsigned char seed) {
        Bytes wire;
        for (std::size_t k = 0; k < runs; ++k) {
            const auto first = (k * unit + runs - 1) / runs;
            const auto last = ((k + 1) * unit + runs - 1) / runs;
            wire.push_back(static_cast<unsigned char>(last - first));
            wire.push_back(static_cast<unsigned char>((k & 1U) ^ seed));
        }
        return wire;
    };
    for (const bool raw : {true, false}) {
        OwnedPool pool;
        std::array<OwnedPool::Ticket, 16> key{};
        std::array<Bytes, 16> input{};
        input[0] = alternating(raw ? 4096U : 2025U);
        for (std::size_t slot = 1; slot < 15; ++slot) {
            input[slot].resize(unit);
            for (std::size_t i = 0; i < unit; ++i)
                input[slot][i] = static_cast<unsigned char>((i + slot) & 255U);
        }
        input[15] = Bytes(unit, 0x71);
        for (std::size_t i = 0; i < key.size(); ++i) key[i] = pool.put(i, input[i]);

        const auto form = [&](View first, std::size_t stride, std::size_t bytes) {
            Bytes expected(bytes);
            std::ranges::copy(first, expected.begin());
            auto offset = stride;
            for (std::size_t i = 1; i < 15; ++i) {
                std::ranges::copy(input[i], Buffer(expected).subspan(offset, unit).begin());
                offset += unit;
            }
            const auto last = Buffer(expected).subspan(offset, small_stride);
            for (std::size_t i = 0; i < 17; ++i) {
                last[2 * i] = static_cast<unsigned char>(i < 16 ? 255U : 16U);
                last[2 * i + 1] = 0x71;
            }
            return expected;
        };
        const auto original_stride = raw ? unit : std::size_t{4064};
        const auto initial_wire = raw ? input[0] : packed_bytes(2025, 0);
        const auto initial = form(initial_wire, original_stride, 16 * unit);
        const auto before = pool.ledger();
        const auto old = key[0];
        check(before.live == 16 && before.capacity - before.spare == 16 * unit &&
              pool.snapshot() == initial);
        auto replacement = alternating(raw ? 4096U : 2031U);
        for (auto& b : replacement) b = static_cast<unsigned char>(b ^ 0x74U);
        const auto slot_bytes = raw ? replacement : packed_bytes(2031, 0x74);
        const auto strict_tie = sizeof(OwnedPool) + 16 * unit;
        rejects(PoolFailure::not_smaller, [&] {
            (void)pool.put_below(0, replacement, sizeof(OwnedPool) + 15 * unit);
        });
        rejects(PoolFailure::not_smaller, [&] { (void)pool.put_below(0, replacement, strict_tie); });
        check(pool.snapshot() == initial && pool.ledger().retained() == before.retained());
        for (std::size_t i = 0; i < key.size(); ++i) check(pool.read(key[i]) == input[i]);

        // A spare-bearing implementation still runs the normal staged path.
        // On no-spare storage, the current exact vector fits by one byte.
        const auto budget = before.spare == 0 ? strict_tie + 1U :
            (std::numeric_limits<std::size_t>::max)();
        key[0] = pool.put_below(0, replacement, budget);
        check(pool.snapshot() == form(slot_bytes, original_stride, 16 * unit));
        if (before.spare == 0) check(pool.ledger().retained() == strict_tie);
        check(pool.read(key[0]) == replacement);
        rejects(PoolFailure::ticket, [&] { (void)pool.read(old); });
        for (std::size_t i = 1; i < key.size(); ++i) check(pool.read(key[i]) == input[i]);

        // A changed stripe must repack; the old-size RAW arm can also shrink
        // below its old capacity. Use a generous fallback budget here so this
        // case does not assume a particular replacement allocator capacity.
        const auto changed = raw ? Bytes(unit, 0) : alternating(2034);
        const auto changed_wire = raw ? [&] {
            Bytes w(34);
            for (std::size_t i = 0; i < 17; ++i) w[2 * i] = static_cast<unsigned char>(i < 16 ? 255U : 16U);
            return w;
        }() : packed_bytes(2034, 0);
        const auto changed_stride = raw ? small_stride : std::size_t{4080};
        const auto changed_size = raw ? 15 * unit : 16 * unit;
        const auto before_change = key[0];
        key[0] = pool.put_below(0, changed, (std::numeric_limits<std::size_t>::max)());
        check(pool.snapshot() == form(changed_wire, changed_stride, changed_size) &&
              pool.read(key[0]) == changed);
        rejects(PoolFailure::ticket, [&] { (void)pool.read(before_change); });
        for (std::size_t i = 1; i < key.size(); ++i) check(pool.read(key[i]) == input[i]);
    }
}

// Revisit the original bytes after raw and packed replacements. A refused write
// preserves every live ticket; a committed write never revives older tickets.
void copy_page_epochs() {
    constexpr std::array<std::size_t, 4> order{3, 0, 2, 1};
    using Tickets = std::array<OwnedPool::Ticket, order.size()>;
    std::array<Bytes, order.size()> expected{};
    std::array<Tickets, 3> saved{};
    Tickets live{};
    OwnedPool pool;
    const auto make_page = [](std::size_t slot, std::size_t kind) {
        Bytes bytes(4096);
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            const auto pattern = kind == 0 ? 0U : kind == 1 ? i : i / 31;
            bytes[i] = static_cast<unsigned char>((pattern + 17 * slot + 91 * kind) % 256);
        }
        return bytes;
    };
    const auto check_live = [&] {
        for (auto slot : order) {
            const auto& wanted = expected[slot];
            Bytes guarded(wanted.size() + 2, 0x7d);
            auto out = Buffer(guarded).subspan(1, wanted.size());
            for (std::size_t i = 0; i < out.size(); ++i)
                out[i] = static_cast<unsigned char>(~wanted[i]);
            pool.copy_page_into(live[slot], out);
            check(guarded.front() == 0x7d && guarded.back() == 0x7d);
            check(std::ranges::equal(out, wanted) && pool.read(live[slot]) == wanted);
        }
    };
    for (auto slot : order) {
        expected[slot] = make_page(slot, 0);
        live[slot] = pool.put(slot, expected[slot]);
    }
    check_live();
    for (std::size_t epoch = 0; epoch < saved.size(); ++epoch) {
        for (auto slot : order) {
            const auto before = pool.snapshot();
            const auto charge = pool.ledger().retained();
            const auto next = make_page(slot, (epoch + 1) % 3);
            rejects(PoolFailure::not_smaller, [&] { (void)pool.put_below(slot, next, 0); });
            check(pool.snapshot() == before && pool.ledger().retained() == charge);
            check_live();
            saved[epoch][slot] = live[slot];
            live[slot] = pool.put(slot, next);
            expected[slot] = next;
            check_live();
        }
    }
    for (auto slot : order) check(expected[slot] == make_page(slot, 0));
    for (const auto& epoch : saved) for (const auto& stale : epoch) {
        Bytes untouched(4096, 0xa5);
        rejects(PoolFailure::ticket, [&] { pool.copy_page_into(stale, untouched); });
        check(std::ranges::all_of(untouched, [](unsigned char ch) { return ch == 0xa5; }));
    }
}

void report(const char* name, const OwnedPool& pool) {
    const auto a = pool.ledger();
    check(std::printf("OWNED_POOL_V2 %s live=%zu raw=%zu candidates=%zu payload=%zu "
                      "record_pad=%zu slab_pad=%zu spare=%zu capacity=%zu index=%zu "
                      "descriptors=%zu control=%zu retained=%zu ticket=%zu\n",
                      name, a.live, a.raw, a.candidates, a.payload, a.record_pad, a.slab_pad,
                      a.spare, a.capacity, a.index, a.descriptors, a.control, a.retained(),
                      sizeof(OwnedPool::Ticket)) > 0);
}

void batches() {
    OwnedPool pool;
    const Bytes zero(4096);
    const auto ramp = make_input(fixtures[1]);
    std::array<OwnedPool::Ticket, 16> keys{};
    for (std::size_t i = keys.size(); i != 0; --i) keys[i - 1] = pool.put(i - 1, zero);
    for (const auto& key : keys) check(pool.read(key) == zero);
    account(pool, 16, 0, 544, 544, 224, 3328);
    Bytes layout(4096);
    for (std::size_t i = 0; i < keys.size(); ++i) {
        // Each zero page: sixteen full 255-byte runs then one run of 16.
        for (std::size_t p = 0; p < 16; ++p) layout[48 * i + 2 * p] = 255;
        layout[48 * i + 32] = 16;
    }
    check(pool.snapshot() == layout);
    report("zero", pool);

    keys[0] = pool.put(0, ramp);
    check(pool.read(keys[0]) == ramp);
    for (std::size_t i = 1; i < keys.size(); ++i) check(pool.read(keys[i]) == zero);
    account(pool, 16, 1, 8702, 4606, 210, 3376);
    layout.erase(layout.begin(), layout.begin() + 48);
    layout.insert(layout.begin(), ramp.begin(), ramp.end());
    layout.resize(8192);
    check(pool.snapshot() == layout);
    report("mixed", pool);

    for (std::size_t i = 1; i < keys.size(); ++i) keys[i] = pool.put(i, ramp);
    for (const auto& key : keys) check(pool.read(key) == ramp);
    account(pool, 16, 16, 131072, 65536, 0, 0);
    check(pool.snapshot() == make_input(fixtures[3]));
    check(pool.ledger().retained() > 65536);
    report("raw", pool);
}

void threshold() {
    constexpr std::size_t raw_bytes = 16 * 4096;
    const Bytes zero(4096);
    const auto ramp = make_input(fixtures[1]);
    OwnedPool pool;
    std::array<OwnedPool::Ticket, 16> keys{};
    for (std::size_t i = 0; i < keys.size(); ++i) {
        keys[i] = pool.put(i, i < 2 ? zero : ramp);
    }

    // Slot 0 grows and shrinks in front of every other record. Check all
    // predecessor tickets and reconstruct the full slab, not only the total.
    const auto verify = [&](std::size_t zeros) {
        Bytes layout;
        for (std::size_t i = 0; i < keys.size(); ++i) {
            const bool zero_here = i == 1 || (i == 0 && zeros == 2);
            check(pool.read(keys[i]) == (zero_here ? zero : ramp));
            if (zero_here) {
                Bytes record(48);
                for (std::size_t p = 0; p < 16; ++p) record[p * 2] = 255;
                record[32] = 16;
                layout.insert(layout.end(), record.begin(), record.end());
            } else {
                layout.insert(layout.end(), ramp.begin(), ramp.end());
            }
        }
        if (zeros == 2) {
            account(pool, 16, 14, 114756, 57412, 28, 4000);
            layout.resize(15 * 4096);
        } else {
            check(zeros == 1);
            account(pool, 16, 15, 122914, 61474, 14, 4048);
            layout.resize(raw_bytes);
        }
        check(pool.snapshot() == layout);
    };
    const auto refuse = [&](const Bytes& replacement, std::size_t bound, std::size_t zeros) {
        const auto before = pool.snapshot();
        const auto charge = pool.ledger().retained();
        rejects(PoolFailure::not_smaller, [&] { (void)pool.put_below(0, replacement, bound); });
        check(pool.snapshot() == before && pool.ledger().retained() == charge);
        verify(zeros);
    };

    verify(2);
    const auto lower = pool.ledger().retained();
    check(lower < raw_bytes);
    report("cliff14", pool);
    refuse(ramp, raw_bytes, 2);
    refuse(ramp, 0, 2); // No unsigned subtraction from an insufficient bound.
    const auto original = keys[0];
    keys[0] = pool.put(0, ramp); // Unconditional admission for comparison.
    rejects(PoolFailure::ticket, [&] { (void)pool.read(original); });
    verify(1);
    check(pool.ledger().retained() > raw_bytes);
    report("cliff15", pool);

    refuse(zero, lower, 1); // Even a smaller candidate must beat the bound.
    const auto larger = keys[0];
    keys[0] = pool.put_below(0, zero, lower + 1);
    check(pool.ledger().retained() == lower);
    verify(2);
    rejects(PoolFailure::ticket, [&] { (void)pool.read(original); });
    rejects(PoolFailure::ticket, [&] { (void)pool.read(larger); });

    // Sixteen local gains of 16 bytes cannot remove one whole slab.
    Bytes narrow, pairs, expected;
    for (std::size_t k = 0; k < 2040; ++k) {
        const auto count = static_cast<unsigned char>(k < 16 ? 3 : 2);
        const auto value = static_cast<unsigned char>(k % 2);
        narrow.insert(narrow.end(), count, value);
        pairs.push_back(count);
        pairs.push_back(value);
    }
    for (std::size_t i = 0; i < keys.size(); ++i) {
        keys[i] = pool.put(i, narrow);
        expected.insert(expected.end(), pairs.begin(), pairs.end());
    }
    expected.resize(raw_bytes);
    for (const auto& key : keys) check(pool.read(key) == narrow);
    account(pool, 16, 0, 65280, 65280, 0, 256);
    check(pool.snapshot() == expected && pool.ledger().retained() > raw_bytes);
    report("near", pool);
}
// Candidate-only public overlap controls. Exact same helper body as the
// separately admitted directed alias fixture; no new public marker or reader
// grammar. This must be paired with the self-alias-guarded owning header.
namespace pool_alias_contract {
using namespace flitzram::research;
constexpr std::size_t unit=4096,at=unit;
constexpr unsigned char canary=0xb6;
constexpr std::size_t ample=(std::numeric_limits<std::size_t>::max)();
static_assert(std::is_same_v<Buffer::value_type,unsigned char>);
static_assert(static_cast<unsigned>(PoolFailure::index)==0U&&
    static_cast<unsigned>(PoolFailure::unit)==1U&&static_cast<unsigned>(PoolFailure::ticket)==2U&&
    static_cast<unsigned>(PoolFailure::exhausted)==3U&&static_cast<unsigned>(PoolFailure::record)==4U&&
    static_cast<unsigned>(PoolFailure::not_smaller)==5U&&static_cast<unsigned>(PoolFailure::overlap)==6U);
void need(bool ok,const char* why) {if(!ok)throw std::logic_error(why);}
template<class Action>
void refuses(PoolFailure expected,Action action) {
    try{action();}catch(PoolFailure actual){need(actual==expected,"refusal category");return;}
    throw std::logic_error("missing refusal");
}
template<class Pool>
struct Backing {
    static_assert(at%alignof(Pool)==0);
    static_assert(sizeof(Pool)<unit);
    alignas(Pool) unsigned char storage[3U*unit]{};
    Pool* owner;
    Backing() {
        std::fill_n(storage,3U*unit,canary);
        owner=::new (static_cast<void*>(storage+at)) Pool;
    }
    Backing(const Backing&)=delete;
    Backing& operator=(const Backing&)=delete;
    ~Backing(){std::destroy_at(owner);}
    Buffer range(std::size_t first) noexcept {return Buffer{storage}.subspan(first,unit);}
    void reset_outside() noexcept {
        std::fill(storage,storage+at,canary);
        std::fill(storage+at+sizeof(Pool),storage+3U*unit,canary);
    }
    bool outside_except(std::size_t first,std::size_t count) const noexcept {
        if(first>3U*unit||count>3U*unit-first)return false;
        for(std::size_t i=0;i<3U*unit;++i) {
            if(i>=at&&i-at<sizeof(Pool))continue;
            if(i>=first&&i-first<count)continue;
            if(storage[i]!=canary)return false;
        }
        return true;
    }
};
template<class Ledger>
bool same_bill(const Ledger& a,const Ledger& b) noexcept {
    return a.live==b.live&&a.raw==b.raw&&a.candidates==b.candidates&&a.payload==b.payload&&
        a.record_pad==b.record_pad&&a.slab_pad==b.slab_pad&&a.spare==b.spare&&a.capacity==b.capacity&&
        a.index==b.index&&a.descriptors==b.descriptors&&a.control==b.control;
}
template<class Pool>
bool sound_bill(const Pool& p) {
    const auto a=p.ledger();const auto size=p.snapshot().size();
    return a.capacity>=size&&a.spare==a.capacity-size&&
        size==a.payload+a.record_pad+a.slab_pad&&a.retained()==sizeof(Pool)+a.capacity&&
        a.index+a.descriptors+a.control==sizeof(Pool);
}
void default_object_alias() {
    Backing<OwnedPool> backing;
    auto& p=*backing.owner;
    const auto raw=make_input(fixtures[1]);
    const Bytes packed(unit);
    const auto stale=p.put(0,raw);
    auto a=p.put(0,raw);auto b=p.put(1,packed);
    OwnedPool other;const auto foreign=other.put(0,raw);
    const auto snapshot=p.snapshot();const auto ledger=p.ledger();
    need(ledger.live==2U&&ledger.raw==1U&&p.read(a)==raw&&p.read(b)==packed&&sound_bill(p),
        "default prime");
    const auto unchanged=[&] {
        need(p.snapshot()==snapshot&&same_bill(p.ledger(),ledger)&&p.read(a)==raw&&
            p.read(b)==packed&&backing.outside_except(0,0)&&other.read(foreign)==raw,
            "object hold unchanged");
    };
    // These are valid spans of an actual storage-providing live object.
    // They overlap the nested owner but never read/write its representation.
    const std::array<std::size_t,3> starts{at,at-unit+1U,at+sizeof(OwnedPool)-1U};
    for(auto first:starts) {
        auto alias=backing.range(first);
        refuses(PoolFailure::overlap,[&]{p.copy_page_into(a,alias);});unchanged();
        refuses(PoolFailure::overlap,[&]{p.copy_page_into(b,alias);});unchanged();
        refuses(PoolFailure::overlap,[&]{(void)p.put(0,alias);});unchanged();
        refuses(PoolFailure::overlap,[&]{(void)p.put_below(1,alias,0);});unchanged();

        // Exact old index/extent/ticket priority, new overlap ahead of
        // quota and any source scan only after valid public geometry.
        refuses(PoolFailure::index,[&]{(void)p.put(16,alias);});unchanged();
        refuses(PoolFailure::index,[&]{(void)p.put_below(16,alias,0);});unchanged();
        refuses(PoolFailure::unit,[&]{(void)p.put(0,alias.first(unit-1U));});unchanged();
        refuses(PoolFailure::unit,[&]{(void)p.put_below(1,alias.first(unit-1U),0);});unchanged();
        refuses(PoolFailure::ticket,[&]{p.copy_page_into({},alias);});unchanged();
        refuses(PoolFailure::ticket,[&]{p.copy_page_into(foreign,alias);});unchanged();
        refuses(PoolFailure::ticket,[&]{p.copy_page_into(stale,alias);});unchanged();
        refuses(PoolFailure::unit,[&]{p.copy_page_into(a,alias.first(unit-1U));});unchanged();
    }
    const std::array<std::size_t,2> adjacent{at-unit,at+sizeof(OwnedPool)};
    for(auto first:adjacent) {
        for(unsigned which=0;which<2U;++which) {
            backing.reset_outside();auto out=backing.range(first);
            const auto& expected=which==0U?raw:packed;
            p.copy_page_into(which==0U?a:b,out);
            need(std::equal(out.begin(),out.end(),expected.begin(),expected.end())&&
                backing.outside_except(first,unit)&&p.snapshot()==snapshot&&
                same_bill(p.ledger(),ledger)&&p.read(a)==raw&&p.read(b)==packed,"adjacent restore");
        }
    }
    // A real successful source update has its ordinary generation semantics.
    // The full layout is unchanged for the same page. Do not assume the
    // allocator must make a new allocation with precisely the old capacity.
    backing.reset_outside();auto left=backing.range(adjacent[0]);
    std::copy(raw.begin(),raw.end(),left.begin());const auto old_a=a;a=p.put(0,left);
    refuses(PoolFailure::ticket,[&]{(void)p.read(old_a);});
    need(p.read(a)==raw&&p.read(b)==packed&&p.snapshot()==snapshot&&sound_bill(p)&&
        std::equal(left.begin(),left.end(),raw.begin(),raw.end())&&backing.outside_except(adjacent[0],unit),
        "adjacent source raw");
    backing.reset_outside();auto right=backing.range(adjacent[1]);
    std::copy(packed.begin(),packed.end(),right.begin());const auto old_b=b;b=p.put_below(1,right,ample);
    refuses(PoolFailure::ticket,[&]{(void)p.read(old_b);});
    need(p.read(a)==raw&&p.read(b)==packed&&p.snapshot()==snapshot&&sound_bill(p)&&
        std::equal(right.begin(),right.end(),packed.begin(),packed.end())&&backing.outside_except(adjacent[1],unit),
        "adjacent source packed");
}
// The existing private Storage extension is used only as a controlled
// allocation witness; no real public method exposes borrowed pool data.
// Default production in-place memmove/packed scratch source paths are not
// instrumented/altered by this probe. It exercises genuine stable live data
// source admission on the existing custom-Storage repack path.
struct Witness {
    static inline unsigned char* last{};
    static inline std::size_t extent{};
    static inline unsigned scan_calls{},slab_calls{};
    static Bytes slabs(std::size_t n) {
        auto result=pool_detail::Staging::slabs(n);last=result.data();extent=result.size();++slab_calls;
        return result;
    }
    static std::size_t scan(View input,Buffer target) {
        ++scan_calls;return pool_detail::Staging::scan(input,target);
    }
    static void reset_counts() noexcept {scan_calls=slab_calls=0;}
};
struct ForgetWitness {
    ~ForgetWitness(){Witness::last=nullptr;Witness::extent=0;}
};
using ObservedPool=pool_detail::OwnedPool<Witness>;
void stable_data_alias() {
    static_assert(sizeof(ObservedPool)==sizeof(OwnedPool));
    Backing<ObservedPool> backing;ForgetWitness forget;
    auto& p=*backing.owner;
    const auto raw=make_input(fixtures[1]);const Bytes packed(unit);
    const auto a=p.put(0,raw),b=p.put(1,packed);
    const auto snapshot=p.snapshot();const auto ledger=p.ledger();
    need(Witness::last&&Witness::extent==2U*unit&&Witness::extent==snapshot.size()&&
         std::equal(snapshot.begin(),snapshot.end(),Witness::last)&&p.read(a)==raw&&p.read(b)==packed&&
         sound_bill(p),"observed exact allocation");
    Witness::reset_counts();
    const auto unchanged=[&] {
        need(p.snapshot()==snapshot&&same_bill(p.ledger(),ledger)&&p.read(a)==raw&&p.read(b)==packed&&
            Witness::scan_calls==0U&&Witness::slab_calls==0U&&Witness::last&&Witness::extent==snapshot.size()&&
            std::equal(snapshot.begin(),snapshot.end(),Witness::last)&&backing.outside_except(0,0),
            "witness hold unchanged");
    };
    // Explicit no scan/allocation on an object-alias source refusal.
    auto object=backing.range(at);
    refuses(PoolFailure::overlap,[&]{(void)p.put(2,object);});unchanged();
    refuses(PoolFailure::overlap,[&]{(void)p.put_below(2,object,0);});unchanged();
    {
        auto live=Buffer{Witness::last,Witness::extent};
        for(auto first:{std::size_t{0},unit}) {
            auto out=live.subspan(first,unit);
            refuses(PoolFailure::overlap,[&]{p.copy_page_into(a,out);});unchanged();
            refuses(PoolFailure::overlap,[&]{p.copy_page_into(b,out);});unchanged();
        }
    }
    // Hold a real stable source in the separate live vector until the
    // successful replacement. Do not use any former pointer after swap.
    // The padding-rich second slab is a packed candidate; the first slab
    // is the original raw ramp and remains an ordinary raw candidate.
    Bytes from_second;
    const auto c=[&] {
        const auto source=View{Witness::last,Witness::extent}.subspan(unit,unit);
        from_second.assign(source.begin(),source.end());
        need(pool_detail::Staging::scan(source,{})<unit-16U,"stable packed eligibility");
        return p.put(2,source);
    }();
    need(Witness::scan_calls==2U&&Witness::slab_calls==1U&&p.ledger().raw==1U&&
        p.read(a)==raw&&p.read(b)==packed&&p.read(c)==from_second&&sound_bill(p),"stable source packed");
    const auto next_layout=p.snapshot();
    need(Witness::last&&Witness::extent==next_layout.size()&&
        std::equal(next_layout.begin(),next_layout.end(),Witness::last),"new packed allocation");
    Witness::reset_counts();
    const auto d=[&] {
        const auto source=View{Witness::last,Witness::extent}.first(unit);
        need(std::equal(source.begin(),source.end(),raw.begin(),raw.end()),"stable raw source");
        return p.put_below(3,source,ample);
    }();
    need(Witness::scan_calls==1U&&Witness::slab_calls==1U&&p.ledger().raw==2U&&
        p.read(a)==raw&&p.read(b)==packed&&p.read(c)==from_second&&p.read(d)==raw&&sound_bill(p),
        "stable source raw");
    const auto final_layout=p.snapshot();
    need(Witness::last&&Witness::extent==final_layout.size()&&
        std::equal(final_layout.begin(),final_layout.end(),Witness::last)&&backing.outside_except(0,0),
        "new raw allocation");
}
// The passed key is a real live Ticket in a storage-providing array.
// Never inspect its representation; observe ordinary typed ticket behavior
// and canaries only outside the reserved object and admitted destination.
void live_ticket_alias() {
    using Key=OwnedPool::Ticket;
    Backing<Key> backing;
    auto& key=*backing.owner;
    OwnedPool p,other;
    const auto raw=make_input(fixtures[1]);
    const Bytes packed(unit);
    const auto stale=p.put(0,raw);
    const auto a=p.put(0,raw),b=p.put(1,packed);
    const auto foreign=other.put(0,raw);
    const auto snapshot=p.snapshot();const auto ledger=p.ledger();
    need(ledger.live==2U&&ledger.raw==1U&&sound_bill(p),"ticket alias prime");
    const auto unchanged=[&](std::size_t first,std::size_t count) {
        need(p.snapshot()==snapshot&&same_bill(p.ledger(),ledger)&&p.read(a)==raw&&
            p.read(b)==packed&&other.read(foreign)==raw&&backing.outside_except(first,count),
            "ticket alias hold unchanged");
    };
    const std::array<std::size_t,3> starts{at,at-unit+1U,at+sizeof(Key)-1U};
    const std::array<Key,2> valid{a,b};
    for(std::size_t which=0;which<valid.size();++which) {
        key=valid[which];
        const auto& expected=which==0U?raw:packed;
        for(auto first:starts) {
            auto out=backing.range(first);
            auto short_out=first==starts[1]?out.last(unit-1U):out.first(unit-1U);
            refuses(PoolFailure::overlap,[&]{p.copy_page_into(key,out);});
            unchanged(0,0);need(p.read(key)==expected,"live ticket retained after overlap");
            refuses(PoolFailure::unit,[&]{p.copy_page_into(key,short_out);});
            unchanged(0,0);need(p.read(key)==expected,"live ticket retained after extent");
        }
    }
    const std::array<Key,3> invalid{Key{},foreign,stale};
    for(std::size_t which=0;which<invalid.size();++which) {
        key=invalid[which];
        for(auto first:starts) {
            auto out=backing.range(first);
            auto short_out=first==starts[1]?out.last(unit-1U):out.first(unit-1U);
            refuses(PoolFailure::ticket,[&]{p.copy_page_into(key,out);});
            unchanged(0,0);refuses(PoolFailure::ticket,[&]{(void)p.read(key);});
            refuses(PoolFailure::ticket,[&]{p.copy_page_into(key,short_out);});
            unchanged(0,0);refuses(PoolFailure::ticket,[&]{(void)p.read(key);});
            if(which==1U)need(other.read(key)==raw,"foreign ticket retained");
        }
    }
    const std::array<std::size_t,2> adjacent{at-unit,at+sizeof(Key)};
    for(std::size_t which=0;which<valid.size();++which) {
        key=valid[which];
        const auto& expected=which==0U?raw:packed;
        for(auto first:adjacent) {
            backing.reset_outside();auto out=backing.range(first);
            p.copy_page_into(key,out);
            need(std::equal(out.begin(),out.end(),expected.begin(),expected.end())&&
                p.read(key)==expected,"adjacent live-ticket restore");
            unchanged(first,unit);
        }
    }
}
} // namespace pool_alias_contract
} // namespace

int main(int argc, char*[]) {
    if (argc != 1) return 2;
    try {
        admission();
        generations();
        if (!no_trial()) return 5;
        if (!staging()) return 4;
        if (!floor_control()) return 6;
        owned_reads();
        changed_raw_overwrite();
        packed_replacement_stripes();
        conditional_same_geometry_pressure();
        copy_page_epochs();
        batches();
        threshold();
        pool_alias_contract::default_object_alias();
        pool_alias_contract::stable_data_alias();
        pool_alias_contract::live_ticket_alias();
        if (std::puts("OWNED_POOL_V2_OK") < 0 || std::fflush(stdout) != 0) return 3;
        return 0;
    } catch (...) {
        return 1;
    }
}
