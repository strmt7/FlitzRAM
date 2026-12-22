// FRM1 row-wire contract. Synthetic app-owned bytes only.
// No Windows APIs, benchmarking, filesystem input, or external codec.
#include "arena.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdio>
#include <span>

namespace {
using frm::Octet;
using Page = std::array<Octet, frm::unit_bytes>;
using Trial = std::array<Octet, 2 * frm::unit_bytes>;
using Wire = std::array<Octet, frm::directory + 16 + frm::unit_bytes>;

constexpr auto row_index = std::size_t{17};
constexpr auto payload = frm::directory + 16;
constexpr Octet trial_canary = 0xd6;
constexpr Octet output_canary = 0xe3;
static_assert(frm::unit_bytes == 4096 && frm::directory == 65536 && frm::stride == 16);

// Independent known answers: offset 0x00010010, slot 17, generation 1.
constexpr std::array<Octet, 16> compact_header{
    0x10, 0x00, 0x01, 0x00,  0x11, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00,  0x24, 0x00, 0x24, 0x00
};
constexpr std::array<Octet, 16> raw_header{
    0x10, 0x00, 0x01, 0x00,  0x11, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00,  0x00, 0x10, 0xf2, 0x0f
};
// 256 bytes of 0x11 => 255 + 1; 3,840 bytes of 0x22 => 15*255 + 15.
constexpr std::array<Octet, 36> compact_record{
    255, 0x11,   1, 0x11, 255, 0x22, 255, 0x22, 255, 0x22, 255, 0x22,
    255, 0x22, 255, 0x22, 255, 0x22, 255, 0x22, 255, 0x22, 255, 0x22,
    255, 0x22, 255, 0x22, 255, 0x22, 255, 0x22, 255, 0x22,  15, 0x22
};

struct Failed { const char* name; };

void check(bool ok, const char* name) {
    if (!ok) throw Failed{name};
}

template<class Action>
void refuses(frm::Fault wanted, Action action, const char* name) {
    try {
        action();
    } catch (frm::Fault got) {
        check(got == wanted, name);
        return;
    }
    throw Failed{name};
}

Page compact_fixture() {
    Page out{};
    out.fill(0x22);
    std::fill_n(out.begin(), 256, static_cast<Octet>(0x11));
    return out;
}

Page boundary_fixture(std::size_t runs) {
    check(runs >= 2039 && runs <= 2041, "test-bounds");
    Page out{};
    const auto first = out.size() - 2 * (runs - 1);
    for (std::size_t i = first; i < out.size(); ++i) {
        out[i] = static_cast<Octet>((1 + (i - first) / 2) & 1);
    }
    return out;
}

frm::Bytes row(frm::Bytes storage) {
    return storage.subspan(row_index * frm::stride, frm::stride);
}

void verify_encoded(const Page& page, const frm::View expected, Trial& scratch) {
    scratch.fill(trial_canary);
    const auto used = frm::run_pairs(frm::View(page), frm::Bytes(scratch));
    check(used == expected.size(), "encoded-length");
    const auto view = frm::View(scratch);
    check(std::ranges::equal(view.first(used), expected), "encoded-golden");
    check(std::ranges::all_of(view.subspan(used), [](Octet x) { return x == trial_canary; }),
          "trial-canary");
    check(frm::run_pairs(frm::View(page)) == used, "count-only-equivalence");

    scratch.fill(trial_canary);
    constexpr std::size_t prefix_limit = 4080;
    const auto target = frm::Bytes(scratch).first(prefix_limit);
    const auto written = used < prefix_limit ? used : prefix_limit;
    check(frm::detail::scan_pairs(frm::View(page), target) == used, "build-trial-count");
    check(std::ranges::equal(frm::View(scratch).first(written), expected.first(written)),
          "build-prefix-golden");
    check(std::ranges::all_of(frm::View(scratch).subspan(written),
          [](Octet x) { return x == trial_canary; }), "build-prefix-canary");
}

void check_header_encoder() {
    std::array<Octet, 16> encoded{};
    const auto dst = frm::Bytes(encoded);
    frm::store(dst.first(4), payload);
    frm::store(dst.subspan(4, 4), row_index);
    frm::store(dst.subspan(8, 4), 1);
    frm::store(dst.subspan(12, 2), 36);
    frm::store(dst.last(2), 36);
    check(encoded == compact_header, "compact-header-endian");
    frm::store(dst.subspan(12, 2), 4096);
    frm::store(dst.last(2), 4082);
    check(encoded == raw_header, "raw-header-endian");
}

void check_boundary(std::size_t runs, Trial& actual, Trial& expected) {
    const auto page = boundary_fixture(runs);
    expected.fill(0);
    expected[0] = static_cast<Octet>(page.size() - 2 * (runs - 1));
    for (std::size_t i = 1; i < runs; ++i) {
        expected[2 * i] = 2;
        expected[2 * i + 1] = static_cast<Octet>(i & 1);
    }
    const auto n = 2 * runs;
    verify_encoded(page, frm::View(expected).first(n), actual);
    const auto packed = runs <= 2040;
    check(frm::rounded(n) == (packed ? 4080u : 4096u), "boundary-placement");
    check(frm::selected_size(n) == (packed ? n : 4096u), "boundary-kind");
}

void check_dense_trial(Trial& actual, Trial& expected) {
    Page page{};
    for (std::size_t i = 0; i < page.size(); ++i) {
        const auto value = static_cast<Octet>(i & 255U);
        page[i] = value;
        expected[2 * i] = 1;
        expected[2 * i + 1] = value;
    }
    verify_encoded(page, frm::View(expected), actual);
    check(frm::selected_size(expected.size()) == page.size(), "dense-raw-kind");
}

void contract() {
    Wire wire{};
    Trial scratch{}, expected{};
    const auto storage = frm::Bytes(wire);
    auto output = Page{};
    const auto compact = compact_fixture();
    const auto raw = boundary_fixture(2041);

    check_header_encoder();
    verify_encoded(compact, frm::View(compact_record), scratch);
    check(frm::selected_size(compact_record.size()) == 36 &&
          frm::rounded(compact_record.size()) == 48, "compact-placement");
    check_boundary(2039, scratch, expected);
    check_boundary(2040, scratch, expected);
    check_boundary(2041, scratch, expected);
    check_dense_trial(scratch, expected);

    // The decode inputs are fixed golden bytes, not this invocation's encoder output.
    std::ranges::copy(compact_header, row(storage).begin());
    std::ranges::copy(compact_record, storage.subspan(payload, 36).begin());
    const auto compact_wire = frm::View(wire).first(payload + 48);
    const auto ce = frm::entry(compact_wire, row_index);
    check(ce.offset == payload && ce.used == 36 && ce.trial == 36, "compact-entry");
    frm::restore(compact_wire, row_index, frm::Bytes(output));
    check(output == compact, "compact-decode");

    std::ranges::copy(raw_header, row(storage).begin());
    std::ranges::copy(raw, storage.subspan(payload, raw.size()).begin());
    const auto raw_wire = frm::View(wire);
    const auto re = frm::entry(raw_wire, row_index);
    check(re.offset == payload && re.used == raw.size() && re.trial == 4082, "raw-entry");
    frm::restore(raw_wire, row_index, frm::Bytes(output));
    check(output == raw, "raw-decode");

    output.fill(output_canary);
    scratch.fill(trial_canary);
    refuses(frm::Fault::geometry,
            [&] { (void)frm::run_pairs(frm::View(compact), frm::Bytes(scratch).first(1)); },
            "reject-wrong-trial-extent");
    check(std::ranges::all_of(scratch, [](Octet x) { return x == trial_canary; }),
          "reject-scratch-unchanged");
    refuses(frm::Fault::geometry,
            [&] { frm::restore(raw_wire, row_index, frm::Bytes(output).first(4095)); },
            "reject-short-output");
    check(std::ranges::all_of(output, [](Octet x) { return x == output_canary; }),
          "reject-output-unchanged");

    row(storage)[8] = 0;  // generation 0 is outside this immutable research profile
    refuses(frm::Fault::entry,
            [&] { frm::restore(raw_wire, row_index, frm::Bytes(output)); },
            "reject-wrong-generation");
    check(std::ranges::all_of(output, [](Octet x) { return x == output_canary; }),
          "reject-stale-row-unchanged");

    std::ranges::copy(compact_header, row(storage).begin());
    std::ranges::copy(compact_record, storage.subspan(payload, 36).begin());
    storage[payload] = 0;  // zero-count default must fail rather than invent bytes
    refuses(frm::Fault::decode,
            [&] { frm::restore(compact_wire, row_index, frm::Bytes(output)); },
            "reject-empty-first-run");
    check(std::ranges::all_of(output, [](Octet x) { return x == output_canary; }),
          "reject-first-run-unchanged");
}

void split_contract() {
    Wire wire{};
    const auto storage = frm::Bytes(wire);
    std::ranges::copy(compact_header, row(storage).begin());
    std::ranges::copy(compact_record, storage.subspan(payload, 36).begin());
    const auto input = frm::View(wire).first(payload + 48);
    Page output{};

    // 128 + 128 decodes to the same 256 bytes as the writer's 255 + 1.
    storage[payload] = 128;
    storage[payload + 2] = 128;
    frm::restore(input, row_index, frm::Bytes(output));
    check(output == compact_fixture(), "alternate-split-decode");

    // Eighteen pairs fill this single-value page, but its canonical cost is 17.
    // Report the trial fault only after the accepted counts filled the destination.
    for (std::size_t at = 1; at < compact_record.size(); at += 2)
        storage[payload + at] = 0x11;
    output.fill(output_canary);
    refuses(frm::Fault::decode,
            [&] { frm::restore(input, row_index, frm::Bytes(output)); },
            "reject-redundant-split");
    check(std::ranges::all_of(output, [](Octet x) { return x == 0x11; }),
          "reject-redundant-split-full-output");
}
} // namespace

int main(int argc, char**) {
    if (argc != 1) return 2;
    try {
        contract();
        split_contract(); // Additional invariant; the frozen stdout describes the original wire vectors.
    } catch (const Failed& f) {
        std::fprintf(stderr, "FRM1 wire contract failed: %s\n", f.name);
        return 3;
    } catch (...) {
        return 4;
    }
    return std::puts("FRM1_WIRE1_OK rows=2 packed=36 boundary=4080/4082 rejects=4") < 0 ||
           std::fflush(stdout) != 0 ? 5 : 0;
}
