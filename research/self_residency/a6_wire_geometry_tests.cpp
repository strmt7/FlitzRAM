// Original A6a portable geometry fixture. No codec, native, target or RAM metric.
#include "a6_wire_geometry.hpp"

#include <bit>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace {
namespace w = flitz::research::self_residency::wire;
using w::Byte;
using w::Choice;
using w::Digest;
using w::Mutable;
using w::Status;
using w::View;
using Bytes = std::vector<Byte>;
constexpr auto N = w::kBlock;
constexpr auto H = w::kHeader;
constexpr auto E = w::kEntry;
constexpr auto P = w::kPage;
std::size_t checks = 0U, neutral_refused = 0U, extra_refused = 0U;
void check(bool good) {
    ++checks;
    if (!good)
        throw std::runtime_error("A6a exact geometry control mismatch");
}
void reject(Status got, Status expected, bool neutral = true) {
    check(got == expected && got != Status::ok);
    if (neutral)
        ++neutral_refused;
    else
        ++extra_refused;
}

// Independent fixture-only FIPS 180-4 SHA-256. No dynamic padding allocation
// and no reliance on any compression or envelope function.
using Words = std::array<std::uint32_t, 8U>;
constexpr std::array<std::uint32_t, 64U> K{
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};
void sha_block(Words& h, View b) noexcept {
    std::array<std::uint32_t, 64U> a{};
    for (std::size_t i = 0U; i < 16U; ++i) {
        const auto j = i * 4U;
        a[i] = (std::to_integer<std::uint32_t>(b[j]) << 24U) | (std::to_integer<std::uint32_t>(b[j + 1U]) << 16U) |
               (std::to_integer<std::uint32_t>(b[j + 2U]) << 8U) | std::to_integer<std::uint32_t>(b[j + 3U]);
    }
    for (std::size_t i = 16U; i < a.size(); ++i) {
        const auto x = a[i - 15U], y = a[i - 2U];
        a[i] = a[i - 16U] + (std::rotr(x, 7) ^ std::rotr(x, 18) ^ (x >> 3U)) + a[i - 7U] +
               (std::rotr(y, 17) ^ std::rotr(y, 19) ^ (y >> 10U));
    }
    auto v = h;
    for (std::size_t i = 0U; i < K.size(); ++i) {
        const auto p = (std::rotr(v[4], 6) ^ std::rotr(v[4], 11) ^ std::rotr(v[4], 25));
        const auto c = (v[4] & v[5]) ^ (~v[4] & v[6]);
        const auto t = v[7] + p + c + K[i] + a[i];
        const auto q = (std::rotr(v[0], 2) ^ std::rotr(v[0], 13) ^ std::rotr(v[0], 22));
        const auto m = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
        v = {t + q + m, v[0], v[1], v[2], v[3] + t, v[4], v[5], v[6]};
    }
    for (std::size_t i = 0U; i < h.size(); ++i)
        h[i] += v[i];
}
bool hash(View b, Digest& result) noexcept {
    if (b.size() > w::kRegionMax)
        return false;
    Words h{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU, 0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    std::size_t p = 0U;
    while (b.size() - p >= 64U) {
        sha_block(h, b.subspan(p, 64U));
        p += 64U;
    }
    std::array<Byte, 128U> last{};
    const auto remain = b.size() - p;
    std::ranges::copy(b.subspan(p), last.begin());
    last[remain] = Byte{0x80};
    const std::size_t extent = remain <= 55U ? 64U : 128U;
    const auto bits = static_cast<std::uint64_t>(b.size()) * 8U;
    for (unsigned j = 0U; j < 8U; ++j)
        last[extent - 1U - j] = static_cast<Byte>((bits >> (j * 8U)) & 255U);
    sha_block(h, View{last}.first(64U));
    if (extent == 128U)
        sha_block(h, View{last}.subspan(64U));
    for (std::size_t i = 0U; i < h.size(); ++i)
        for (unsigned j = 0U; j < 4U; ++j)
            result[i * 4U + j] = static_cast<Byte>((h[i] >> ((3U - j) * 8U)) & 255U);
    return true;
}
std::string hex(View b) {
    constexpr std::string_view chars = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2U);
    for (const auto x : b) {
        auto n = std::to_integer<unsigned>(x);
        out.push_back(chars[n / 16U]);
        out.push_back(chars[n % 16U]);
    }
    return out;
}
Digest digest(View b) {
    Digest d{};
    check(hash(b, d));
    return d;
}
std::string sha(View b) {
    return hex(digest(b));
}
// Independent little-endian fixture serialization, never calls detail::*.
void put(Mutable b, std::size_t at, std::uint32_t x) {
    check(at <= b.size() && b.size() - at >= 4U);
    for (std::size_t i = 0U; i < 4U; ++i) {
        b[at + i] = static_cast<Byte>(x % 256U);
        x /= 256U;
    }
}
std::uint32_t get(View b, std::size_t at) {
    check(at <= b.size() && b.size() - at >= 4U);
    std::uint32_t n = 0U;
    for (std::size_t i = 4U; i != 0U; --i)
        n = n * 256U + std::to_integer<std::uint32_t>(b[at + i - 1U]);
    return n;
}
Byte expected_byte(std::size_t s, std::size_t i) noexcept {
    return static_cast<Byte>(((i % 256U) * 37U + (i / 256U) * 19U + s * 17U) % 256U);
}
Bytes source(std::size_t s) {
    Bytes out(N);
    for (std::size_t i = 0U; i < N; ++i)
        out[i] = static_cast<Byte>((i * 37U + (i >> 8U) * 19U + s * 17U) & 255U);
    return out;
}
Bytes raw(std::uint32_t s) {
    auto b = source(s);
    Bytes out(H + N);
    check(w::raw_frame(b, s, hash, out) == Status::ok);
    return out;
}
void fix_header(Mutable packet) {
    put(packet, 60U, w::crc32c(View{packet}.first(60U)));
}
std::size_t round_page(std::size_t n) {
    return ((n + P - 1U) / P) * P;
}
void entry(Mutable region, std::size_t slot, std::size_t offset, std::size_t extent) {
    put(region, slot * E, static_cast<std::uint32_t>(offset));
    put(region, slot * E + 4U, static_cast<std::uint32_t>(extent));
    put(region, slot * E + 8U, static_cast<std::uint32_t>(slot));
    put(region, slot * E + 12U, 1U);
}
Bytes one_packet(View packet) {
    Bytes out(round_page(E + packet.size()));
    entry(out, 0U, E, packet.size());
    std::ranges::copy(packet, Mutable{out}.subspan(E).begin());
    return out;
}
struct Pack {
    Bytes region;
    std::array<Digest, w::kMaxSlots> expected{};
    std::size_t slots = 0U, used = 0U;
};
Pack pack(std::size_t slots) {
    Pack out{};
    out.slots = slots;
    out.used = slots * (E + H + N);
    out.region.resize(round_page(out.used));
    auto p = slots * E;
    for (std::size_t slot = 0U; slot < slots; ++slot) {
        auto b = source(slot);
        out.expected[slot] = digest(b);
        entry(out.region, slot, p, H + N);
        check(w::raw_frame(b, static_cast<std::uint32_t>(slot), hash, Mutable{out.region}.subspan(p, H + N)) ==
              Status::ok);
        p += H + N;
    }
    check(p == out.used);
    return out;
}
std::span<const Digest> expected(const Pack& p) {
    return std::span<const Digest>{p.expected}.first(p.slots);
}
struct FrameKat {
    std::uint32_t slot;
    std::string_view source, header, wire;
    std::uint32_t crc, hcrc;
};
constexpr std::array<FrameKat, 4U> frames{
    {{0U, "a7b868f83a24973d0e06691d577105a7c22b49802678a4520dedeb31a6998788",
      "464c54525352303100000100000001000000000000000000a7b868f83a24973d0e06691d577105a7c22b49802678a4520dedeb31a6998788"
      "1e1953abed8301e1",
      "9ab6afbe2f22ca527635fc72e33ac7e6005b6b314015d594c163ff4c46f7184e", 0xab53191eU, 0xe10183edU},
     {1U, "47dd8ea61afb52de23b571d53e4af22d57eb982178a549abdc916ba8788a1bf6",
      "464c5452535230310000010000000100000000000100000047dd8ea61afb52de23b571d53e4af22d57eb982178a549abdc916ba8788a1bf6"
      "56fd238778a4c1b0",
      "33a5da78244e257070b16983e4acf65adb0702898118eb81b80ffba8bb5ad38c", 0x8723fd56U, 0xb0c1a478U},
     {7U, "ab35de853b536e1a9bda72d73810e8636354b45390e8074f14eb07c171eec8fe",
      "464c54525352303100000100000001000000000007000000ab35de853b536e1a9bda72d73810e8636354b45390e8074f14eb07c171eec8fe"
      "499161c40b71ca09",
      "b7257f2c72abf9b7d7317413f3486c01571d6f04ae34adc48660b5c2fda199b3", 0xc4619149U, 0x09ca710bU},
     {255U, "c067f0965fbf66844979d4eaf293ea1d03780b7e4654c6c3b6429b0cb81d25da",
      "464c545253523031000001000000010000000000ff000000c067f0965fbf66844979d4eaf293ea1d03780b7e4654c6c3b6429b0cb81d25da"
      "a4ba9caaca7c5166",
      "56b11be4f4a8810cfe2d7d09677d8b206eccc2958401496fb8f58e4c45808c18", 0xaa9cbaa4U, 0x66517ccaU}}};
struct PackKat {
    std::size_t slots, used, allocated;
    std::string_view sha;
};
constexpr std::array<PackKat, 3U> packs{
    {{1U, 65616U, 69632U, "0275c5708d2962943b8bd5888a8ae1e8666d5685234c670dab7586fe6e21938c"},
     {2U, 131232U, 135168U, "3a0c23ca00d01af6c848d6fe56b1a5c925122bfc047a09fc8d6ae4627b92f89c"},
     {8U, 524928U, 528384U, "7c144dd86a751cef3bb538a1089f61ce86a861d658787bbba2bef63ff69fd473"}}};
struct ReadKat {
    std::size_t slots, start, count;
    std::string_view sha;
};
constexpr std::array<ReadKat, 13U> reads{
    {{1U, 0U, 1U, "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"},
     {1U, 65535U, 1U, "7c5bd2d144fdde498406edcb9fe60ce65b0dfa5f2dd7a7617f505e3d46d68bdb"},
     {1U, 0U, 65536U, "a7b868f83a24973d0e06691d577105a7c22b49802678a4520dedeb31a6998788"},
     {2U, 0U, 1U, "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"},
     {2U, 131071U, 1U, "19152ddfba193b5b09fcb80d1bba5248f36027c06e81670db5a7146fb654d4ec"},
     {2U, 0U, 65536U, "a7b868f83a24973d0e06691d577105a7c22b49802678a4520dedeb31a6998788"},
     {2U, 65523U, 65536U, "3a269b800b6d2b151876578016933f43731c01cd4112e49295e9392aae5222c4"},
     {2U, 65535U, 2U, "c9d23145151563cd5e71ef10294a7a40ffc1fe72f70e2fcc067494c9100ffd2b"},
     {8U, 0U, 1U, "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"},
     {8U, 524287U, 1U, "8a8de823d5ed3e12746a62ef169bcf372be0ca44f0a1236abc35df05d96928e1"},
     {8U, 0U, 65536U, "a7b868f83a24973d0e06691d577105a7c22b49802678a4520dedeb31a6998788"},
     {8U, 65523U, 65536U, "3a269b800b6d2b151876578016933f43731c01cd4112e49295e9392aae5222c4"},
     {8U, 65535U, 2U, "c9d23145151563cd5e71ef10294a7a40ffc1fe72f70e2fcc067494c9100ffd2b"}}};
struct PriceKat {
    std::uint32_t old_body, new_body;
    std::size_t old_sum, new_sum, old_packed, new_packed, old_selected, selected;
    Choice old_choice, choice;
};
constexpr std::array<PriceKat, 6U> prices{
    {{65536U, 65536U, 16793600U, 16793600U, 16797696U, 16797696U, 16777216U, 16777216U, Choice::raw, Choice::raw},
     {65456U, 65456U, 16773120U, 16773120U, 16777216U, 16777216U, 16777216U, 16777216U, Choice::raw, Choice::raw},
     {65456U, 65440U, 16773120U, 16769024U, 16777216U, 16773120U, 16777216U, 16773120U, Choice::raw, Choice::lc},
     {65440U, 65439U, 16769024U, 16768768U, 16773120U, 16773120U, 16773120U, 16773120U, Choice::old, Choice::old},
     {65440U, 65424U, 16769024U, 16764928U, 16773120U, 16769024U, 16773120U, 16769024U, Choice::old, Choice::lc},
     {1U, 1U, 16640U, 16640U, 24576U, 24576U, 24576U, 24576U, Choice::old, Choice::old}}};

void raw_and_pack_kats() {
    constexpr std::array<Byte, 9U> crc_test{Byte{'1'}, Byte{'2'}, Byte{'3'}, Byte{'4'}, Byte{'5'},
                                            Byte{'6'}, Byte{'7'}, Byte{'8'}, Byte{'9'}};
    check(w::crc32c(crc_test) == 0xe3069283U);
    check(sha({}) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    constexpr std::array<Byte, 3U> abc{Byte{'a'}, Byte{'b'}, Byte{'c'}};
    check(sha(abc) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    for (const auto& k : frames) {
        auto plain = source(k.slot);
        auto f = raw(k.slot);
        w::FrameMeta m{};
        check(w::inspect_frame(f, k.slot, m) == Status::ok);
        check(m.ordinal == k.slot && m.arm == 0U && m.body == N && m.digest == digest(plain));
        check(sha(plain) == k.source && hex(View{f}.first(H)) == k.header && sha(f) == k.wire);
        check(get(f, 56U) == k.crc && get(f, 60U) == k.hcrc);
        check(std::ranges::equal(View{f}.subspan(H), plain));
    }
    w::Workspace work{};
    for (const auto& k : packs) {
        auto p = pack(k.slots);
        w::Geometry g{};
        check(w::inspect_region(p.region, p.slots, g) == Status::ok);
        check(g == w::Geometry{k.slots, k.used, k.allocated} && p.used == k.used);
        check(sha(p.region) == k.sha);
        w::Reader r;
        check(r.admit(p.region, p.slots, expected(p), hash, nullptr, work) == Status::ok);
        for (const auto& x : reads) {
            if (x.slots != p.slots)
                continue;
            Bytes b(x.count, Byte{0x7d});
            check(r.read(x.start, b, work) == Status::ok);
            check(sha(b) == x.sha);
            bool same = true;
            for (std::size_t i = 0U; i < b.size(); ++i) {
                const auto at = x.start + i;
                same = same && b[i] == expected_byte(at / N, at % N);
            }
            check(same);
        }
        r.retire();
        check(!r.admitted());
    }
}
void price_kats() {
    std::array<std::uint32_t, w::kMaxSlots> old{}, next{};
    w::Price output{};
    for (const auto& k : prices) {
        old.fill(k.old_body);
        next.fill(k.new_body);
        check(w::strict_price(w::kMaxSlots, old, next, true, output) == Status::ok);
        check(output == w::Price{w::kRawMax, k.old_sum, k.new_sum, k.old_packed, k.new_packed, k.old_selected,
                                 k.selected, k.old_choice, k.choice});
    }
    auto prior = output;
    old.fill(65440U);
    next.fill(65441U);
    reject(w::strict_price(w::kMaxSlots, old, next, true, output), Status::price_body);
    check(output == prior);
    old.fill(0U);
    next.fill(0U);
    reject(w::strict_price(w::kMaxSlots, old, next, true, output), Status::price_body);
    old.fill(static_cast<std::uint32_t>(N));
    next = old;
    reject(w::strict_price(w::kMaxSlots, old, next, false, output), Status::old_unadmitted);
    reject(w::strict_price(w::kMaxSlots, std::span<const std::uint32_t>{old}.first(255U), next, true, output),
           Status::price_roster);
    // Noninteger JS control has no representation in the typed C++ input API;
    // a uint32_t out-of-domain surrogate remains a real directed refusal.
    old[0] = std::numeric_limits<std::uint32_t>::max();
    next[0] = 1U;
    reject(w::strict_price(w::kMaxSlots, old, next, true, output), Status::price_body);
    check(output == prior);
}
void frame_refusals() {
    const auto seed = raw(0U);
    const auto want = std::array<Digest, 1U>{digest(source(0U))};
    const w::FrameMeta prior{77U, 99U, 123U, {}};
    auto frame_bad = [&](auto change, Status status, bool fix = true) {
        auto f = seed;
        change(f);
        if (fix)
            fix_header(f);
        auto m = prior;
        reject(w::inspect_frame(f, 0U, m), status);
        check(m == prior);
    };
    frame_bad([](Bytes& f) { f[0] ^= Byte{1}; }, Status::magic);
    frame_bad([](Bytes& f) { f[60] ^= Byte{1}; }, Status::header_crc, false);
    frame_bad([](Bytes& f) { put(f, 8U, static_cast<std::uint32_t>(N - 1U)); }, Status::identity);
    frame_bad([](Bytes& f) { put(f, 20U, 1U); }, Status::identity);
    frame_bad([](Bytes& f) { put(f, 16U, 18U); }, Status::arm);
    frame_bad([](Bytes& f) { put(f, 12U, 0U); }, Status::body_extent);
    frame_bad([](Bytes& f) { put(f, 12U, static_cast<std::uint32_t>(N + 1U)); }, Status::body_extent);
    frame_bad([](Bytes& f) { put(f, 12U, static_cast<std::uint32_t>(N - 1U)); }, Status::body_extent);
    frame_bad([](Bytes& f) { put(f, 16U, 17U); }, Status::strict_arm);
    frame_bad([](Bytes& f) { f[H] ^= Byte{1}; }, Status::body_crc);
    auto wrong = seed;
    wrong[24] ^= Byte{1};
    fix_header(wrong);
    w::Workspace work{};
    w::Reader r;
    auto wrong_region = one_packet(wrong);
    reject(r.admit(wrong_region, 1U, want, hash, nullptr, work), Status::source_digest);
    check(!r.admitted());
    auto m = prior;
    reject(w::inspect_frame(View{seed}.first(H), 0U, m), Status::frame_extent);
    auto too_long = seed;
    too_long.push_back(Byte{0});
    reject(w::inspect_frame(too_long, 0U, m), Status::frame_extent);
    check(m == prior);
    // Two compressed inert metadata samples MUST remain unadmitted without a
    // canonical donor decoder. Mutate independently, never claim a codec body.
    auto make_inert = [&](std::size_t n) {
        auto f = seed;
        f.resize(H + n);
        put(f, 12U, static_cast<std::uint32_t>(n));
        put(f, 16U, 17U);
        put(f, 56U, w::crc32c(View{f}.subspan(H)));
        fix_header(f);
        return f;
    };
    auto inert = make_inert(N - 1U);
    check(w::inspect_frame(inert, 0U, m) == Status::ok && m.arm == 17U);
    auto region = one_packet(inert);
    reject(r.admit(region, 1U, want, hash, nullptr, work), Status::decoder_missing);
    auto short_region = one_packet(make_inert(1U));
    w::Geometry g{};
    check(w::inspect_region(short_region, 1U, g) == Status::ok && g.used == 81U);
    reject(r.admit(short_region, 1U, want, hash, nullptr, work), Status::decoder_missing);
    check(!r.admitted());
    short_region.resize(short_region.size() + P);
    reject(w::inspect_region(short_region, 1U, g), Status::final_extent);
}
void directory_refusals() {
    const auto p = pack(2U);
    const w::Geometry prior{99U, 77U, 88U};
    auto g = prior;
    reject(w::inspect_region({}, 1U, g), Status::geometry);
    check(g == prior);
    auto bad = [&](auto change, Status status) {
        auto b = p.region;
        change(b);
        auto out = prior;
        reject(w::inspect_region(b, 2U, out), status);
        check(out == prior);
    };
    bad([](Bytes& b) { put(b, 0U, static_cast<std::uint32_t>(E * 2U - 1U)); }, Status::directory_contiguous);
    bad([](Bytes& b) { put(b, 0U, static_cast<std::uint32_t>(E * 2U + 1U)); }, Status::directory_contiguous);
    bad([](Bytes& b) { put(b, E, get(b, 0U)); }, Status::directory_contiguous);
    bad([](Bytes& b) { put(b, E + 8U, 0U); }, Status::directory_identity);
    bad([](Bytes& b) { put(b, 12U, 2U); }, Status::directory_identity);
    bad([](Bytes& b) { put(b, 4U, 0U); }, Status::directory_range);
    bad([](Bytes& b) { put(b, 4U, static_cast<std::uint32_t>(H + N + 1U)); }, Status::directory_range);
    bad([](Bytes& b) { put(b, 4U, static_cast<std::uint32_t>(H + N - 1U)); }, Status::body_extent);
    bad([&](Bytes& b) { b[p.used] = Byte{1}; }, Status::final_padding);
    bad([](Bytes& b) { b.resize(b.size() + P); }, Status::geometry);
    bad([](Bytes& b) { b.pop_back(); }, Status::geometry);
    reject(w::inspect_region(p.region, 3U, g), Status::range);
    check(g == prior);
    w::Reader r;
    w::Workspace work{};
    check(r.admit(p.region, p.slots, expected(p), hash, nullptr, work) == Status::ok);
    std::array<Byte, 2U> b{Byte{7}, Byte{8}};
    const auto original = b;
    reject(r.read(2U * N - 1U, b, work), Status::range);
    Bytes large(N + 1U, Byte{0x73});
    const auto large_original = large;
    reject(r.read(0U, large, work), Status::range);
    // size_t prevents a negative offset representation. Maximum typed offset
    // is the actual directed out-of-range surrogate.
    reject(r.read(std::numeric_limits<std::size_t>::max(), b, work), Status::range);
    reject(r.read(0U, {}, work), Status::range);
    check(b == original && large == large_original);
    r.retire();
}

std::size_t cancel_calls = 0U, cancel_at = 0U, decoder_calls = 0U;
bool cancel() noexcept {
    ++cancel_calls;
    return cancel_calls >= cancel_at;
}
bool hash_fail(View, Digest& d) noexcept {
    d.fill(Byte{0x11});
    return false;
}
bool fail_decode(std::uint32_t, View, std::span<Byte, N> output) noexcept {
    ++decoder_calls;
    output[0] = Byte{0x12};
    return false;
}
bool wrong_decode(std::uint32_t, View, std::span<Byte, N> output) noexcept {
    ++decoder_calls;
    std::fill(output.begin(), output.end(), Byte{0});
    return true;
}
void ownership_controls() {
    static_assert(!std::is_copy_constructible_v<w::Reader> && !std::is_move_constructible_v<w::Reader>);
    static_assert(sizeof(w::Reader) <= 128U && sizeof(w::Workspace) == 131072U);
    static_assert(w::kRawMax == 16777216U && w::kRegionMax == 16797696U);
    w::Workspace work{};
    auto p = pack(2U);
    w::Reader r;
    std::array<Byte, 2U> b{Byte{7}, Byte{8}}, old = b;
    reject(r.read(0U, b, work), Status::not_admitted, false);
    check(b == old);
    cancel_calls = 0U;
    cancel_at = 1U;
    reject(r.admit(p.region, p.slots, expected(p), hash, nullptr, work, cancel), Status::cancelled, false);
    check(!r.admitted());
    reject(r.admit(p.region, p.slots, expected(p), hash_fail, nullptr, work), Status::hash_failed, false);
    check(!r.admitted());
    const auto reader_rep = std::as_bytes(std::span<const w::Reader, 1U>{&r, 1U});
    reject(r.admit(reader_rep, 2U, expected(p), hash, nullptr, work), Status::alias, false);
    check(!r.admitted());
    check(r.admit(p.region, p.slots, expected(p), hash, nullptr, work) == Status::ok);
    reject(r.admit(p.region, p.slots, expected(p), hash, nullptr, work), Status::dirty, false);
    check(r.admitted());
    auto full_before = sha(p.region);
    reject(r.read(0U, Mutable{p.region}.first(2U), work), Status::alias, false);
    check(sha(p.region) == full_before);
    reject(r.read(0U, Mutable{work.stage}.first(2U), work), Status::alias, false);
    auto expected_before = p.expected;
    reject(r.read(0U, std::as_writable_bytes(std::span<Digest>{p.expected}).first(2U), work), Status::alias, false);
    check(p.expected == expected_before);
    reject(r.read(0U, std::as_writable_bytes(std::span<w::Reader, 1U>{&r, 1U}).first(2U), work), Status::alias, false);
    check(r.admitted());
    // Cancellation after a private first-fragment stage leaves destination
    // unchanged and keeps previously admitted immutable source authoritative.
    cancel_calls = 0U;
    cancel_at = 4U;
    reject(r.read(N - 1U, b, work, cancel), Status::cancelled, false);
    check(b == old && r.admitted());
    check(r.read(N - 1U, b, work) == Status::ok && b[0] == expected_byte(0U, N - 1U) && b[1] == expected_byte(1U, 0U));
    // Directed nonconforming same-thread mutation, not concurrent safety:
    // touched second body CRC fails and the first staged fragment is private.
    const std::size_t second = get(p.region, E);
    p.region[second + H] ^= Byte{1};
    b = old;
    reject(r.read(N - 1U, b, work), Status::body_crc, false);
    check(b == old);
    p.region[second + H] ^= Byte{1};
    check(sha(p.region) == full_before);
    r.retire();
    check(!r.admitted());
    reject(r.read(0U, b, work), Status::not_admitted, false);
    check(b == old);

    auto plain = source(0U);
    auto f = raw(0U);
    const auto f_before = f;
    reject(w::raw_frame(View{f}.first(N), 0U, hash, f), Status::alias, false);
    check(f == f_before);
    reject(w::raw_frame(plain, 0U, hash_fail, f), Status::hash_failed, false);
    check(f == f_before);
    cancel_calls = 0U;
    cancel_at = 2U;
    reject(w::raw_frame(plain, 0U, hash, f, cancel), Status::cancelled, false);
    check(f == f_before);
    w::Geometry g{1U, 2U, 3U};
    const auto g_before = g;
    reject(w::inspect_region(std::as_bytes(std::span<const w::Geometry, 1U>{&g, 1U}), 1U, g), Status::alias, false);
    check(g == g_before);
    w::FrameMeta m{1U, 2U, 3U, {}};
    const auto m_before = m;
    reject(w::inspect_frame(std::as_bytes(std::span<const w::FrameMeta, 1U>{&m, 1U}), 0U, m), Status::alias, false);
    check(m == m_before);

    // Inert arm17 metadata cannot become a real LC frame. Both a failing
    // partial writer and a complete wrong writer are refused, caller pristine.
    f.resize(H + 1U);
    put(f, 12U, 1U);
    put(f, 16U, 17U);
    put(f, 56U, w::crc32c(View{f}.subspan(H)));
    fix_header(f);
    const auto inert = one_packet(f);
    const auto one = std::array<Digest, 1U>{digest(plain)};
    decoder_calls = 0U;
    reject(r.admit(inert, 1U, one, hash, fail_decode, work), Status::decoder_failed, false);
    check(!r.admitted() && decoder_calls == 1U && b == old);
    reject(r.admit(inert, 1U, one, hash, wrong_decode, work), Status::source_digest, false);
    check(!r.admitted() && decoder_calls == 2U && b == old);
}
}  // namespace

int main() {
    raw_and_pack_kats();
    frame_refusals();
    directory_refusals();
    price_kats();
    ownership_controls();
    check(neutral_refused == 38U && extra_refused == 19U);
    std::cout << "A6A_WIRE_GEOMETRY_OK raw4 packed3 rows11 reads13 inert2 neutral_refused=" << neutral_refused
              << " extra_refused=" << extra_refused
              << " prices6 typed_noninteger_offset=1 no_compressed_accept=1 max_region=" << w::kRegionMax
              << " workspace=" << sizeof(w::Workspace) << " checks=" << checks
              << " codec=NO native=NO corpus=NO device=NO metric=NO\n";
    return 0;
}
