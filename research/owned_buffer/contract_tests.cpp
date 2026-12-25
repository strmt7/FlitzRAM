// Deterministic caller tests. No platform codec, clock, files or system state.
#include "owned_pool.hpp"
#include "owned_unit.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <initializer_list>
#include <limits>
#include <stdexcept>

namespace {
using namespace flitzram::research;

void check(bool ok) {
    if (!ok) throw std::logic_error("owned-unit contract");
}

template<class Action>
void rejects(Failure expected, Action action) {
    try { action(); }
    catch (Failure actual) {
        check(actual == expected);
        return;
    }
    throw std::logic_error("expected refusal");
}

std::size_t copy_bytes(View input, Buffer output) {
    check(output.size() >= input.size());
    std::ranges::copy(input, output.begin());
    return input.size();
}

void controls() {
    // Candidate-only default construction: an unconfigured fixture now
    // has deterministic invalid extent and zero pattern, without reading
    // indeterminate scalar members. Never run this on the prior header.
    Fixture missing;
    check(missing.id.empty() && missing.size == 0 &&
          missing.pattern == Pattern::zero && missing.sha256.empty());
    rejects(Failure::unit, [&] { (void)make_input(missing); });
    // The scoped Pattern enum has a fixed int underlying type. These are
    // representable but unconfigured values; a valid unit must not silently
    // become a zero-filled fixture. Unit extent still has first priority.
    static_assert(static_cast<int>(Failure::unit) == 0 &&
                  static_cast<int>(Failure::frame_extent) == 1 &&
                  static_cast<int>(Failure::restore_extent) == 2 &&
                  static_cast<int>(Failure::bytes) == 3 &&
                  static_cast<int>(Failure::input_changed) == 4 &&
                  static_cast<int>(Failure::frame_changed) == 5 &&
                  static_cast<int>(Failure::pattern) == 6);
    for (const int value : {-1, 3, (std::numeric_limits<int>::max)()}) {
        Fixture invalid{"invalid-pattern", 4096, static_cast<Pattern>(value), ""};
        for (const std::size_t n : {std::size_t{4096}, std::size_t{65536}}) {
            invalid.size = n;
            rejects(Failure::pattern, [&] { (void)make_input(invalid); });
        }
        for (const std::size_t n : {std::size_t{0}, std::size_t{4095},
                                       std::size_t{4097}, std::size_t{65537}}) {
            invalid.size = n;
            rejects(Failure::unit, [&] { (void)make_input(invalid); });
        }
    }
    for (const auto& fixture : fixtures) {
        const auto source = make_input(fixture);
        const auto result = round_trip(source, copy_bytes, copy_bytes);
        check(result.frame == source && result.restored == source);
    }
    const auto noise = make_input(fixtures[2]);
    check(noise[0] == 64 && noise[1] == 145 && noise.back() == 245);

    // A complete but larger result must remain visible, not be discarded.
    const Bytes zeros(4096);
    const auto larger = round_trip(zeros, [](View in, Buffer out) {
        const auto n = copy_bytes(in, out);
        check(n < out.size());
        out[n] = 7;
        return n + 1;
    }, [](View in, Buffer out) {
        check(in.size() == out.size() + 1 && in.back() == 7);
        return copy_bytes(in.first(out.size()), out);
    });
    check(larger.frame.size() == 4097 && larger.restored == zeros);

    for (const auto n : {0U, 4095U, 4097U, 65537U}) {
        rejects(Failure::unit, [n] { (void)round_trip(Bytes(n), copy_bytes, copy_bytes); });
    }
    rejects(Failure::frame_extent, [&] {
        (void)round_trip(zeros, [](View, Buffer) { return std::size_t{0}; }, copy_bytes);
    });
    rejects(Failure::frame_extent, [&] {
        (void)round_trip(zeros, [](View, Buffer out) { return out.size() + 1; }, copy_bytes);
    });
    rejects(Failure::restore_extent, [&] {
        (void)round_trip(zeros, copy_bytes, [](View in, Buffer out) { return copy_bytes(in, out) - 1; });
    });
    rejects(Failure::bytes, [&] {
        // Claim the full length but omit one zero. A zero-filled destination would hide this.
        (void)round_trip(zeros, copy_bytes, [](View in, Buffer out) {
            copy_bytes(in.first(in.size() - 1), out);
            return in.size();
        });
    });
    rejects(Failure::bytes, [&] {
        (void)round_trip(noise, copy_bytes, [](View in, Buffer out) {
            const auto n = copy_bytes(in, out);
            out[n / 2] = static_cast<unsigned char>(out[n / 2] ^ 1U);
            return n;
        });
    });
    // Only used with round_trip's mutable private vector copies, never a
    // genuinely const object. Return correct bytes, but dirty the read copy.
    const auto changes_copy = [](View in, Buffer out) {
        const auto n = copy_bytes(in, out);
        auto* owned = const_cast<unsigned char*>(in.data());
        owned[0] = static_cast<unsigned char>(owned[0] ^ 1U);
        return n;
    };
    rejects(Failure::input_changed, [&] { (void)round_trip(noise, changes_copy, copy_bytes); });
    rejects(Failure::frame_changed, [&] { (void)round_trip(noise, copy_bytes, changes_copy); });
    check(noise == make_input(fixtures[2]));
    constexpr auto huge = (std::numeric_limits<std::size_t>::max)();
    static_assert(has_room(4096, 4000, 4064, {8, 16, 7}));
    static_assert(!has_room(4096, 4000, 4064, {8, 16, 8}));
    static_assert(!has_room(4096, 4000, 4096, {}));
    static_assert(!has_room(4096, 4000, 3999, {}));
    static_assert(!has_room(4096, 0, 0, {}));
    static_assert(!has_room(4096, 1, 1, {1, huge, 1}));
}
template<class Action>
void rejects_pool(PoolFailure expected, Action action) {
    try { action(); }
    catch (PoolFailure actual) {
        check(actual == expected);
        return;
    }
    throw std::logic_error("expected pool refusal");
}

struct LateCount : pool_detail::Staging {
    static inline unsigned char last_count{};
    static std::size_t scan(View input, Buffer target) {
        const auto n = Staging::scan(input, target);
        if (!target.empty()) {
            check(n == 34 && target.size() == n && target[n - 2] == 16);
            target[n - 2] = last_count;
        }
        return n;
    }
};

void pool_caller_copy() {
    constexpr std::size_t unit = 4096;
    constexpr unsigned char sentinel = 0xd5;
    std::array<unsigned char, unit + 2> guarded{};
    guarded.fill(sentinel);
    const auto page = Buffer(guarded).subspan(1, unit);
    const auto edges = [&] { check(guarded.front() == sentinel && guarded.back() == sentinel); };

    auto ramp = make_input(fixtures[1]);
    Bytes mixed(unit, 0x37);
    mixed.back() = 0xa1;
    OwnedPool pool;
    const auto raw = pool.put(0, ramp);
    const auto packed = pool.put(1, mixed);
    check(pool.ledger().live == 2 && pool.ledger().raw == 1);

    pool.copy_page_into(raw, page);
    for (std::size_t i = 0; i < page.size(); ++i)
        check(page[i] == static_cast<unsigned char>(i & 255U));
    edges();

    pool.copy_page_into(packed, page);
    const auto original_copy = guarded;
    for (std::size_t i = 0; i < page.size(); ++i)
        check(page[i] == (i + 1 == unit ? 0xa1 : 0x37));
    edges();
    mixed.back() = 0x72;
    const auto fresh = pool.put(1, mixed);
    check(guarded == original_copy);  // Repacking cannot affect the detached copy.

    OwnedPool other;
    const auto foreign = other.put(0, ramp);
    const auto preserve = [&](PoolFailure why, auto action) {
        rejects_pool(why, action);
        check(guarded == original_copy);
    };
    preserve(PoolFailure::ticket, [&] { pool.copy_page_into(packed, page); });
    preserve(PoolFailure::ticket, [&] { pool.copy_page_into(foreign, page); });
    preserve(PoolFailure::unit, [&] { pool.copy_page_into(fresh, page.first(unit - 1)); });
    preserve(PoolFailure::unit, [&] { pool.copy_page_into(fresh, Buffer(guarded).first(unit + 1)); });

    // Alter only the last count of a bounded synthetic constant-page record:
    // zero count, total one short, or total one long. The valid early runs
    // must not change even the first byte of the caller's destination.
    for (const auto last : {0U, 15U, 17U}) {
        pool_detail::OwnedPool<LateCount> fixture_pool;
        LateCount::last_count = static_cast<unsigned char>(last);
        const auto malformed = fixture_pool.put(0, Bytes(unit, 0x44));
        preserve(PoolFailure::record, [&] { fixture_pool.copy_page_into(malformed, page); });
    }

    pool.copy_page_into(fresh, page);
    check(page.back() == 0x72);
    edges();
}

// Exercise the policy boundary as an app-owned caller: a refusal returns
// no ticket, so keep an independent raw page and leave existing content live.
void pool_admission_handoff() {
    constexpr std::size_t unit = 4096;
    constexpr std::size_t edited = 7, neighbor = 15;
    constexpr auto bound = sizeof(OwnedPool) + 2 * unit;
    const auto raw_byte = [](std::size_t i) {
        return static_cast<unsigned char>((29 * i + 17) & 255U);
    };
    const Bytes initial(unit, 0x37), unchanged(unit, 0x14), next(unit, 0xe1);
    Bytes fallback;
    {
        OwnedPool pool;
        const auto other = pool.put(neighbor, unchanged);
        const auto old = pool.put(edited, initial);
        const auto before = pool.snapshot();
        const auto retained = pool.ledger().retained();
        check(retained < bound);
        {
            Bytes request(unit);
            for (std::size_t i = 0; i < unit; ++i) request[i] = raw_byte(i);
            rejects_pool(PoolFailure::not_smaller, [&] {
                // A raw page and the packed neighbor span two slabs, which
                // cannot beat this exclusive quota even before spare capacity.
                (void)pool.put_below(edited, request, bound);
            });
            for (std::size_t i = 0; i < unit; ++i) check(request[i] == raw_byte(i));
            fallback = request;
            std::ranges::fill(request, static_cast<unsigned char>(0));
        }

        std::array<unsigned char, unit + 2> guarded{};
        guarded.fill(0xd5);
        const auto output = Buffer(guarded).subspan(1, unit);
        const auto copy_equals = [&](const auto& ticket, const Bytes& wanted) {
            for (std::size_t i = 0; i < unit; ++i)
                output[i] = static_cast<unsigned char>(wanted[i] ^ 255U);
            pool.copy_page_into(ticket, output);
            check(std::ranges::equal(output, wanted));
            check(guarded.front() == 0xd5 && guarded.back() == 0xd5);
        };
        check(pool.snapshot() == before && pool.ledger().retained() == retained);
        copy_equals(old, initial);
        copy_equals(other, unchanged);

        const auto current = pool.put_below(edited, next, bound);
        const auto after = pool.ledger();
        check(after.retained() < bound && after.live == 2 && after.raw == 0);
        const auto intact = guarded;
        rejects_pool(PoolFailure::ticket, [&] { pool.copy_page_into(old, output); });
        check(guarded == intact);
        copy_equals(current, next);
        copy_equals(other, unchanged);
    }
    // Neither the transient input nor the pool or its tickets are alive here.
    check(fallback.size() == unit);
    for (std::size_t i = 0; i < unit; ++i) check(fallback[i] == raw_byte(i));
}

} // namespace

int main(int argc, char*[]) {
    if (argc != 1) return 2;
    try {
        controls();
        pool_caller_copy();
        pool_admission_handoff();
        if (std::puts("OWNED_UNIT_CONTRACT_OK") < 0 || std::fflush(stdout) != 0) return 3;
        return 0;
    } catch (...) {
        return 1;
    }
}
