// Deterministic caller tests. No platform codec, clock, files or system state.
#include "owned_unit.hpp"

#include <algorithm>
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
} // namespace

int main(int argc, char*[]) {
    if (argc != 1) return 2;
    try {
        controls();
        if (std::puts("OWNED_UNIT_CONTRACT_OK") < 0 || std::fflush(stdout) != 0) return 3;
        return 0;
    } catch (...) {
        return 1;
    }
}
