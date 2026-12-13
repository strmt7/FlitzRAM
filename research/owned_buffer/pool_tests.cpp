// In-memory developer controls, not a memory or throughput benchmark.
#include "owned_pool.hpp"

#include <array>
#include <cstdio>
#include <limits>
#include <new>
#include <stdexcept>
#include <type_traits>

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

// Count only the two repack stages, not global allocations or allocator frees.
struct Observed : pool_detail::Staging {
    static inline unsigned calls{}, fail{};
    static inline bool spare{};

    static void step(unsigned stage) {
        check(++calls == stage);
        if (fail == stage) throw std::bad_alloc{};
    }
    static void reserve(Bytes& trial, std::size_t n) {
        step(1);
        Staging::reserve(trial, n);
    }
    static Bytes slabs(std::size_t n) {
        step(2);
        auto bytes = Staging::slabs(n);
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
    const auto lower = pool.ledger().retained();
    Observed::calls = 0;
    const auto old = pool.put(0, ramp);
    const auto before = pool.snapshot();
    const auto charge = pool.ledger().retained();
    const auto unchanged = [&] {
        check(pool.snapshot() == before && pool.ledger().retained() == charge);
        check(pool.read(old) == ramp && pool.read(other) == zero);
        account(pool, 2, 1, 8226, 4130, 14, 4048);
    };

    Observed::calls = 0;
    rejects(PoolFailure::index, [&] { (void)pool.put_below(16, {}, 0); });
    unchanged();
    rejects(PoolFailure::unit, [&] { (void)pool.put_below(0, {}, 0); });
    check(!Observed::calls);
    unchanged();

    const auto refuse = [&](const Bytes& input, std::size_t limit) {
        Observed::calls = 0;
        rejects(PoolFailure::not_smaller, [&] { (void)pool.put_below(0, input, limit); });
        unchanged();
        return Observed::calls;
    };
    const auto none = refuse(zero, 0);
    const auto shrink = refuse(zero, sizeof(Pool) + 4096);
    const auto same = refuse(ramp, sizeof(Pool) + 8192);
    Observed::spare = true;
    const auto extra = refuse(ramp, sizeof(Pool) + 8193);
    Observed::spare = false;

    // A potentially admissible shrink can fail in either stage. Never publish it.
    for (unsigned stage : {1U, 2U}) {
        Observed::calls = 0;
        Observed::fail = stage;
        bool failed = false;
        try { (void)pool.put_below(0, zero, lower + 1); }
        catch (const std::bad_alloc&) { failed = true; }
        check(failed && Observed::calls == stage);
        unchanged();
    }
    Observed::fail = Observed::calls = 0;
    const auto back = pool.put_below(0, zero, lower + 1);
    check(pool.read(back) == zero && pool.read(other) == zero);
    rejects(PoolFailure::ticket, [&] { (void)pool.read(old); });

    if (!none && !shrink && same == 1 && extra == 2) return true;
    check(std::fprintf(stderr, "POOL_STAGES zero=%u shrink=%u same=%u spare=%u\n",
                       none, shrink, same, extra) > 0 && std::fflush(stderr) == 0);
    return false;
}

void admission() {
    OwnedPool pool;
    account(pool, 0, 0, 0, 0, 0, 0);
    // Each request is one unit. Every maximal byte run here has length 1..3.
    // Expansion; tie; two sub-block wins lost to rounding; then the
    // first strictly smaller rounded record.
    for (std::size_t runs : {4096U, 2048U, 2047U, 2041U, 2040U}) {
        Bytes input(4096);
        for (std::size_t i = 0; i < input.size(); ++i)
            input[i] = static_cast<unsigned char>((i * runs / 4096) % 2);
        const Bytes before = input;
        const auto key = pool.put(7, input);
        check(before == input && pool.read(key) == before);
        if (runs == 2040) {
            account(pool, 1, 0, 4080, 4080, 0, 16);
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
} // namespace

int main(int argc, char*[]) {
    if (argc != 1) return 2;
    try {
        admission();
        generations();
        if (!staging()) return 4;
        owned_reads();
        batches();
        threshold();
        if (std::puts("OWNED_POOL_V2_OK") < 0 || std::fflush(stdout) != 0) return 3;
        return 0;
    } catch (...) {
        return 1;
    }
}
