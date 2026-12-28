// Original directed inert record/standard SHA tests. No real codec/device/owner.
#include "owned_v3_record.hpp"
#include "owned_v2_record.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {
namespace r = flitz::research::app_owned_v3::record;
namespace old = flitz::research::app_owned_v2::record;
namespace d = flitz::research::app_owned_v2::digest;
using r::Byte;
using r::Mutable;
using r::View;
using Bytes = std::vector<Byte>;
std::size_t checks = 0U, refused = 0U, calls = 0U, full_reads = 0U, slice_reads = 0U;
std::atomic_bool* seam = nullptr;
void check(bool good) {
    ++checks;
    if (!good)
        throw std::runtime_error("V3 record directed mismatch");
}
std::string hex(View input) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(2U * input.size());
    for (auto v : input) {
        const auto n = std::to_integer<unsigned>(v);
        out.push_back(digits[n >> 4U]);
        out.push_back(digits[n & 15U]);
    }
    return out;
}
std::string sha(View b) {
    const auto v = d::sha256(b);
    check(v.has_value());
    return hex(*v);
}
Bytes pattern(std::size_t n, unsigned mul, unsigned seed) {
    Bytes out(n);
    for (std::size_t i = 0U; i < n; ++i)
        out[i] = static_cast<Byte>((i * mul + seed) & 255U);
    return out;
}
Bytes wire_body(std::size_t n, r::Codec codec, unsigned seed) {
    auto out = pattern(n, 11U, seed);
    const auto& magic = codec == r::Codec::jl ? r::jl_magic : (codec == r::Codec::jt ? r::jt_magic : r::js_magic);
    std::ranges::copy(magic, out.begin());
    out[8U] = static_cast<Byte>(seed);
    return out;
}
std::size_t inert_primary(View input, Mutable output, const std::atomic_bool&) {
    ++calls;
    if (input.size() < 9U)
        return 0U;
    const auto salt = std::to_integer<unsigned>(input[8U]);
    for (std::size_t i = 0U; i < output.size(); ++i)
        output[i] = static_cast<Byte>((i * 13U + salt) & 255U);
    return output.size();
}
std::size_t inert_independent(View input, Mutable output, const std::atomic_bool&) {
    ++calls;
    if (input.size() < 9U)
        return 0U;
    unsigned value = std::to_integer<unsigned>(input[8U]);
    for (auto& b : output) {
        b = static_cast<Byte>(value);
        value = (value + 13U) % 256U;
    }
    return output.size();
}
std::size_t short_decoder(View, Mutable out, const std::atomic_bool&) {
    ++calls;
    if (!out.empty())
        out.front() = Byte{0x77U};
    return out.size() - 1U;
}
std::size_t wrong_decoder(View, Mutable out, const std::atomic_bool&) {
    ++calls;
    std::ranges::fill(out, Byte{0x11U});
    return out.size();
}
std::size_t throwing_decoder(View, Mutable, const std::atomic_bool&) {
    ++calls;
    throw std::runtime_error("inert callback");
}
std::size_t cancel_decoder(View input, Mutable out, const std::atomic_bool& stop) {
    const auto n = inert_primary(input, out, stop);
    if (seam != nullptr)
        seam->store(true, std::memory_order_release);
    return n;
}
template <r::Codec Codec> bool admitted_magic(View input) {
    const auto& wanted = Codec == r::Codec::jl ? r::jl_magic : (Codec == r::Codec::jt ? r::jt_magic : r::js_magic);
    return input.size() >= wanted.size() && std::ranges::equal(input.first(wanted.size()), wanted);
}
template <r::Codec Codec> std::size_t guarded_primary(View input, Mutable output, const std::atomic_bool& stop) {
    if (!admitted_magic<Codec>(input)) {
        ++calls;
        return 0U;
    }
    return inert_primary(input, output, stop);
}
template <r::Codec Codec> std::size_t guarded_independent(View input, Mutable output, const std::atomic_bool& stop) {
    if (!admitted_magic<Codec>(input)) {
        ++calls;
        return 0U;
    }
    return inert_independent(input, output, stop);
}
constexpr r::Decoders inert{{guarded_primary<r::Codec::jl>, guarded_independent<r::Codec::jl>},
                            {guarded_primary<r::Codec::jt>, guarded_independent<r::Codec::jt>},
                            {guarded_primary<r::Codec::js>, guarded_independent<r::Codec::js>}};
struct ShaTest {
    std::size_t n;
    bool abc;
    std::string_view wanted;
};
constexpr std::array<ShaTest, 8U> sha_cases{
    {{0U, false, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
     {3U, true, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
     {55U, false, "3904ac4e18abecf4265e4a6d2b90381697804c134ac75cef8737b56eabf53776"},
     {56U, false, "abbaba13e6e30ce62615b7f1fdcf0aaa30a6cda7e71fa7a00a3f1627afd19051"},
     {63U, false, "4260f4c3b5f769f1a57957007ae3e4a285ecdfec7c55956204b0084411b6c705"},
     {64U, false, "d801524cf855f9f15d06e4c69e380a1f7ed872736f3766e693f72b21a25b910e"},
     {65U, false, "1705e377fba4daeb60a0f56e79754f0851085f856278c151e7f13718a45508e2"},
     {65536U, false, "b8d2543cb5061ac23b5a939480f1955749d9885b42f7b1eb364a32cdec982410"}}};
struct Fixture {
    std::size_t logical, body;
    r::Codec codec;
    unsigned seed;
    std::uint32_t body_crc, header_crc;
    std::string_view source_sha, body_sha, wire_sha, header_hex;
};
constexpr std::array<Fixture, 8U> fixtures{{{129U, 92U, r::Codec::jl, 7U, 959717856U, 2337642500U,
                                             "07780ed5a9c7be22ecc1ce1ba1e5432a7b8bfd61a2f43d67cd06622d96e0e90e",
                                             "4dadd88717abf04055e6686376a805d33a7ebc42189276658171e4fcf565153a",
                                             "d2b502a89370492d0b6eb2f60cef7536322bd2c50580039cd5427cc653376d82",
                                             "464c545253523033810000005c000000010000000000000007780ed5a9c7be22ecc1ce1ba"
                                             "1e5432a7b8bfd61a2f43d67cd06622d96e0e90ee02134390498558b"},
                                            {97U, 76U, r::Codec::jt, 41U, 3129142916U, 3434563402U,
                                             "875db155db3bdab14ea53f050fb2b6a6ec894cd32e7cd7215d2580a84de06011",
                                             "9a5266d99f3efe63472189a89a0c92b33e6a2e6638f06fea9d3026d9e205a751",
                                             "eedcdf7756dafe100b9b6a1bb9c8d9a76905c6075c4a43cc5ecfbae3ba603aec",
                                             "464c545253523033610000004c0000000200000000000000875db155db3bdab14ea53f050"
                                             "fb2b6a6ec894cd32e7cd7215d2580a84de0601184ee82ba4a47b7cc"},
                                            {77U, 76U, r::Codec::jt, 3U, 2553445225U, 954777466U,
                                             "0d2d9a2c139d7c7b92b51c886165ce2fe80283f870763cac00ee3c7924e30fca",
                                             "041efcb8626d8da3c902a9c879bbac8a684c63a20e07c4f151d06339ed3bdd99",
                                             "e325d0c2031f4a4dd13d49278bd51ea86bbddd96affb023c238690b435f5a102",
                                             "464c5452535230334d0000004c00000002000000000000000d2d9a2c139d7c7b92b51c886"
                                             "165ce2fe80283f870763cac00ee3c7924e30fca697b32987abfe838"},
                                            {65536U, 1024U, r::Codec::jl, 129U, 269130139U, 3403522092U,
                                             "e9ee2cf99f81ea7d4f24e2bb0969e717d0fc9d5dcfaecb78ef8302f9d082bfa4",
                                             "75e8e05b059f23c17ad547c3fe923d41268f994c8de44f6afcacdf95c4fcf858",
                                             "06c6b0be0c6b0ad73c145c27f8e5842e5ef2ca4a3dec9d88d87b47a1c05015d5",
                                             "464c54525352303300000100000400000100000000000000e9ee2cf99f81ea7d4f24e2bb0"
                                             "969e717d0fc9d5dcfaecb78ef8302f9d082bfa49b990a102ca0ddca"},
                                            {65536U, 65535U, r::Codec::jt, 255U, 1617968306U, 2910273989U,
                                             "dbe04b134a9280f58c545ed8f42c8d95205cc4094c89fdddb664ed7ebfb4c08f",
                                             "f8fa785c6a261feca864fa2bcb5b8a64e15551c241188b8f38f35d28045e3e6c",
                                             "f1ecab4a5e70d8a5f2a50f610247045e084cf3316f1bb119bbe99d0cdde7708d",
                                             "464c54525352303300000100ffff00000200000000000000dbe04b134a9280f58c545ed8f"
                                             "42c8d95205cc4094c89fdddb664ed7ebfb4c08fb23c7060c54177ad"},
                                            {93U, 92U, r::Codec::js, 5U, 3618017220U, 753929726U,
                                             "ff83ff45352dcf74132072da8cfdd16bda3d8b30c6c456a30d95f4fa259511d9",
                                             "ff857a15ef2bea64af560c6ef30b2d236bbbead9d29f80bc739a1e3f9d3c842a",
                                             "a1ba25c2950ab3e54dc8772873ae0607e19fde4666234826e3fc038fd8d5c4c9",
                                             "464c5452535230335d0000005c0000000300000000000000ff83ff45352dcf74132072da8"
                                             "cfdd16bda3d8b30c6c456a30d95f4fa259511d9c48fa6d7fe0df02c"},
                                            {1025U, 96U, r::Codec::js, 17U, 3925378037U, 2148630092U,
                                             "61841238d642caeabfff9415b48bf9a06f13ca28f1d130c99ef755193fc356c0",
                                             "12d7aba395791b36dc60d400e5530492e0b72fe59ff1f6519ba7dadadbcd5b03",
                                             "784f7887b4facf070efbe4aa7664f22249ba10f085489bda57d20869ce39f99e",
                                             "464c5452535230330104000060000000030000000000000061841238d642caeabfff9415b"
                                             "48bf9a06f13ca28f1d130c99ef755193fc356c0f583f8e94c7e1180"},
                                            {65536U, 65535U, r::Codec::js, 73U, 3960034337U, 2596292213U,
                                             "7b3f45510e80f4ce7ad710a4855eaec7090f647ed2f1d6301a16d14d59d6ef3c",
                                             "109c7ec4694713c1aa5ffd3f760315abcfca4a42044e0a42888bced5b36bdb6b",
                                             "eca3170ca2ca1879e27f60409b9cdc4cf99a9b339d7fcddfd3ad0d6ea17f5ee6",
                                             "464c54525352303300000100ffff000003000000000000007b3f45510e80f4ce7ad710a48"
                                             "55eaec7090f647ed2f1d6301a16d14d59d6ef3c215409ec7546c09a"}}};
struct Formed {
    Bytes source, body, wire;
    r::Meta meta;
};
void sha_controls() {
    for (const auto& test : sha_cases) {
        auto bytes = pattern(test.n, 29U, 17U);
        if (test.abc)
            bytes = {Byte{'a'}, Byte{'b'}, Byte{'c'}};
        check(sha(bytes) == test.wanted);
    }
    check(!d::sha256(Bytes(d::maximum + 1U)));
    const std::array<Byte, 9U> digits{Byte{'1'}, Byte{'2'}, Byte{'3'}, Byte{'4'}, Byte{'5'},
                                      Byte{'6'}, Byte{'7'}, Byte{'8'}, Byte{'9'}};
    check(r::detail::crc(digits) == 0xe3069283U);
}
Formed form_case(const Fixture& f, r::Workspace& work, const std::atomic_bool& stop) {
    Formed result{
        pattern(f.logical, 13U, f.seed), wire_body(f.body, f.codec, f.seed), Bytes(r::fixed + f.body, Byte{0x33U}), {}};
    check(sha(result.source) == f.source_sha && sha(result.body) == f.body_sha);
    const auto before = calls;
    check(r::form(result.source, f.codec, result.body, result.wire, inert, work, stop) == r::Status::ok);
    check(calls == before + 2U);
    check(sha(result.wire) == f.wire_sha && hex(View{result.wire}.first(r::fixed)) == f.header_hex);
    check(r::detail::get(result.wire, 56U) == f.body_crc && r::detail::get(result.wire, 60U) == f.header_crc);
    const auto parsed = r::inspect(result.wire);
    check(parsed.status == r::Status::ok && parsed.meta.logical == f.logical && parsed.meta.body == f.body &&
          parsed.meta.codec == f.codec && hex(parsed.meta.digest) == f.source_sha);
    result.meta = parsed.meta;
    return result;
}
void reads(const Formed& f, r::Workspace& work, const std::atomic_bool& stop) {
    const auto before = calls;
    Bytes all(f.source.size(), Byte{0x44U});
    check(r::read_into(f.wire, f.meta, 0U, all, inert, work, stop) == r::Status::ok && all == f.source);
    ++full_reads;
    const auto offset = f.source.size() / 3U, size = f.source.size() / 2U;
    Bytes part(size, Byte{0x55U});
    check(r::read_into(f.wire, f.meta, offset, part, inert, work, stop) == r::Status::ok &&
          std::ranges::equal(part, View{f.source}.subspan(offset, size)));
    ++slice_reads;
    std::array<Byte, 1U> last{};
    check(r::read_into(f.wire, f.meta, f.source.size() - 1U, last, inert, work, stop) == r::Status::ok &&
          last.front() == f.source.back());
    ++slice_reads;
    check(calls == before + 6U);
}
void repair_header(Bytes& b) {
    r::detail::put(b, 60U, r::detail::crc(View{b}.first(60U)));
}
void repair_body(Bytes& b) {
    r::detail::put(b, 56U, r::detail::crc(View{b}.subspan(r::fixed)));
    repair_header(b);
}
void expect_wire(const Formed& f, View corrupt, r::Status wanted, r::Workspace& work, const std::atomic_bool& stop) {
    const auto before = calls;
    Bytes output(f.source.size(), Byte{0xb6U});
    const Bytes unchanged = output;
    check(r::inspect(corrupt).status == wanted);
    check(r::read_into(corrupt, f.meta, 0U, output, inert, work, stop) == wanted && output == unchanged &&
          calls == before);
    ++refused;
}
void geometry_controls(const Formed& f, r::Workspace& work, const std::atomic_bool& stop) {
    expect_wire(f, View{f.wire}.first(63U), r::Status::extent, work, stop);
    auto x = f.wire;
    x.resize(r::maximum_record + 1U);
    expect_wire(f, x, r::Status::extent, work, stop);
    x = f.wire;
    x[7U] = Byte{'1'};
    expect_wire(f, x, r::Status::magic, work, stop);
    x = f.wire;
    x[24U] ^= Byte{1U};
    expect_wire(f, x, r::Status::header_crc, work, stop);
    x = f.wire;
    r::detail::put(x, 8U, 0U);
    repair_header(x);
    expect_wire(f, x, r::Status::identity, work, stop);
    x = f.wire;
    r::detail::put(x, 8U, 65537U);
    repair_header(x);
    expect_wire(f, x, r::Status::identity, work, stop);
    x = f.wire;
    r::detail::put(x, 20U, 1U);
    repair_header(x);
    expect_wire(f, x, r::Status::identity, work, stop);
    x = f.wire;
    r::detail::put(x, 16U, 0U);
    repair_header(x);
    expect_wire(f, x, r::Status::codec, work, stop);
    x = f.wire;
    r::detail::put(x, 16U, 4U);
    repair_header(x);
    expect_wire(f, x, r::Status::codec, work, stop);
    x = f.wire;
    r::detail::put(x, 12U, 0U);
    repair_header(x);
    expect_wire(f, x, r::Status::body_extent, work, stop);
    x = f.wire;
    r::detail::put(x, 8U, static_cast<std::uint32_t>(f.meta.body));
    repair_header(x);
    expect_wire(f, x, r::Status::body_extent, work, stop);
    x = f.wire;
    x.pop_back();
    r::detail::put(x, 12U, static_cast<std::uint32_t>(f.meta.body - 1U));
    repair_body(x);
    expect_wire(f, x, r::Status::body_extent, work, stop);
    x = f.wire;
    x.push_back(Byte{0U});
    expect_wire(f, x, r::Status::body_extent, work, stop);
    x = f.wire;
    x[r::fixed] ^= Byte{1U};
    repair_body(x);
    expect_wire(f, x, r::Status::body_magic, work, stop);
    x = f.wire;
    x[r::fixed + 8U] ^= Byte{1U};
    expect_wire(f, x, r::Status::body_crc, work, stop);
}
void read_controls(const Formed& f, r::Workspace& work, std::atomic_bool& stop) {
    Bytes output(f.source.size(), Byte{0x66U});
    const Bytes unchanged = output;
    auto expect = [&](View wire, r::Meta meta, std::size_t offset, Mutable out, r::Decoders set, r::Status wanted,
                      std::size_t expected_calls) {
        const auto before = calls;
        check(r::read_into(wire, meta, offset, out, set, work, stop) == wanted && output == unchanged &&
              calls == before + expected_calls);
        ++refused;
    };
    expect(f.wire, f.meta, f.meta.logical, output, inert, r::Status::extent, 0U);
    expect(f.wire, f.meta, 1U, output, inert, r::Status::extent, 0U);
    expect(f.wire, f.meta, 0U, Mutable{}, inert, r::Status::extent, 0U);
    auto meta = f.meta;
    ++meta.logical;
    expect(f.wire, meta, 0U, output, inert, r::Status::identity, 0U);
    meta = f.meta;
    meta.digest[0U] ^= Byte{1U};
    expect(f.wire, meta, 0U, output, inert, r::Status::source_digest, 0U);
    auto set = inert;
    set.jl.primary = nullptr;
    expect(f.wire, f.meta, 0U, output, set, r::Status::decoder_missing, 0U);
    set = inert;
    set.jl.independent = set.jl.primary;
    expect(f.wire, f.meta, 0U, output, set, r::Status::decoder_missing, 0U);
    set = inert;
    set.jl.primary = short_decoder;
    expect(f.wire, f.meta, 0U, output, set, r::Status::decoder_failed, 1U);
    set = inert;
    set.jl.independent = throwing_decoder;
    expect(f.wire, f.meta, 0U, output, set, r::Status::decoder_failed, 2U);
    set = inert;
    set.jl.independent = wrong_decoder;
    expect(f.wire, f.meta, 0U, output, set, r::Status::decoded_bytes, 2U);
    auto x = f.wire;
    x[r::fixed + 8U] ^= Byte{1U};
    repair_body(x);
    check(r::inspect(x).status == r::Status::ok);
    expect(x, f.meta, 0U, output, inert, r::Status::source_digest, 2U);
    auto changed = pattern(f.meta.logical, 13U, std::to_integer<unsigned>(x[r::fixed + 8U]));
    const auto new_hash = d::sha256(changed);
    check(new_hash.has_value());
    std::ranges::copy(*new_hash, x.begin() + 24);
    repair_header(x);
    expect(x, f.meta, 0U, output, inert, r::Status::source_digest, 0U);
    const auto accepted = r::inspect(x);
    check(accepted.status == r::Status::ok &&
          r::read_into(x, accepted.meta, 0U, output, inert, work, stop) == r::Status::ok && output == changed &&
          output != f.source);
    output = unchanged;
    stop.store(true, std::memory_order_release);
    expect(f.wire, f.meta, 0U, output, inert, r::Status::cancelled, 0U);
    stop.store(false, std::memory_order_release);
    seam = &stop;
    set = inert;
    set.jl.primary = cancel_decoder;
    expect(f.wire, f.meta, 0U, output, set, r::Status::cancelled, 1U);
    seam = nullptr;
    stop.store(false, std::memory_order_release);
    x = f.wire;
    expect(x, f.meta, 0U, Mutable{x}.first(1U), inert, r::Status::alias, 0U);
    expect(f.wire, f.meta, 0U, Mutable{work.primary}.first(1U), inert, r::Status::alias, 0U);
    check(x == f.wire);
}
void form_controls(const Formed& f, r::Workspace& work, std::atomic_bool& stop) {
    Bytes wire(f.wire.size(), Byte{0x33U});
    const Bytes unchanged = wire;
    auto expect = [&](View source, r::Codec codec, View body, Mutable out, r::Decoders set, r::Status wanted,
                      std::size_t expected_calls) {
        const auto before = calls;
        check(r::form(source, codec, body, out, set, work, stop) == wanted && wire == unchanged &&
              calls == before + expected_calls);
        ++refused;
    };
    expect({}, r::Codec::jl, f.body, wire, inert, r::Status::body_extent, 0U);
    expect(Bytes(r::maximum + 1U), r::Codec::jl, f.body, wire, inert, r::Status::body_extent, 0U);
    expect(f.source, static_cast<r::Codec>(4U), f.body, wire, inert, r::Status::codec, 0U);
    expect(f.source, r::Codec::jt, f.body, wire, inert, r::Status::body_magic, 0U);
    expect(f.source, r::Codec::jl, View{f.body}.first(91U), wire, inert, r::Status::body_extent, 0U);
    expect(f.source, r::Codec::jl, f.body, Mutable{wire}.first(wire.size() - 1U), inert, r::Status::extent, 0U);
    expect(View{wire}.first(f.meta.logical), r::Codec::jl, f.body, wire, inert, r::Status::alias, 0U);
    expect(f.source, r::Codec::jl, f.body, Mutable{work.primary}.first(wire.size()), inert, r::Status::alias, 0U);
    auto set = inert;
    set.jl.independent = nullptr;
    expect(f.source, r::Codec::jl, f.body, wire, set, r::Status::decoder_missing, 0U);
    set = inert;
    set.jl.primary = throwing_decoder;
    expect(f.source, r::Codec::jl, f.body, wire, set, r::Status::decoder_failed, 1U);
    set = inert;
    set.jl.independent = short_decoder;
    expect(f.source, r::Codec::jl, f.body, wire, set, r::Status::decoder_failed, 2U);
    set = inert;
    set.jl.primary = wrong_decoder;
    expect(f.source, r::Codec::jl, f.body, wire, set, r::Status::decoded_bytes, 2U);
    auto source = f.source;
    source[0U] ^= Byte{1U};
    expect(source, r::Codec::jl, f.body, wire, inert, r::Status::source_digest, 2U);
    stop.store(true, std::memory_order_release);
    expect(f.source, r::Codec::jl, f.body, wire, inert, r::Status::cancelled, 0U);
    stop.store(false, std::memory_order_release);
    seam = &stop;
    set = inert;
    set.jl.primary = cancel_decoder;
    expect(f.source, r::Codec::jl, f.body, wire, set, r::Status::cancelled, 1U);
    seam = nullptr;
    stop.store(false, std::memory_order_release);
}
void predecessor_controls(const Formed& first, r::Workspace& work, const std::atomic_bool& stop) {
    auto legacy = first.wire;
    legacy[7U] = Byte{'2'};
    repair_header(legacy);
    expect_wire(first, legacy, r::Status::magic, work, stop);
    check(old::inspect(legacy).status == old::Status::ok);
    check(old::inspect(first.wire).status == old::Status::magic);
}
void js_controls(const Formed& f, r::Workspace& work, std::atomic_bool& stop) {
    Bytes output(f.source.size(), Byte{0x77U});
    const Bytes unchanged = output;
    auto expect = [&](r::Decoders set, r::Status wanted, std::size_t expected_calls) {
        const auto before = calls;
        check(r::read_into(f.wire, f.meta, 0U, output, set, work, stop) == wanted && output == unchanged &&
              calls == before + expected_calls);
        ++refused;
    };
    auto set = inert;
    set.js.primary = nullptr;
    expect(set, r::Status::decoder_missing, 0U);
    set = inert;
    set.js.independent = set.js.primary;
    expect(set, r::Status::decoder_missing, 0U);
    set = inert;
    set.js = set.jl;
    expect(set, r::Status::decoder_failed, 1U);
    set = inert;
    set.js.independent = set.jt.independent;
    expect(set, r::Status::decoder_failed, 2U);
    seam = &stop;
    set = inert;
    set.js.primary = cancel_decoder;
    expect(set, r::Status::cancelled, 1U);
    seam = nullptr;
    stop.store(false, std::memory_order_release);
    set = inert;
    set.jl = {};
    set.jt = {};
    const auto before = calls;
    check(r::read_into(f.wire, f.meta, 0U, output, set, work, stop) == r::Status::ok && output == f.source &&
          calls == before + 2U);
    auto x = f.wire;
    x[7U] = Byte{'2'};
    repair_header(x);
    expect_wire(f, x, r::Status::magic, work, stop);
    check(old::inspect(x).status == old::Status::codec && old::inspect(f.wire).status == old::Status::magic);
    x = f.wire;
    r::detail::put(x, 16U, 1U);
    repair_header(x);
    expect_wire(f, x, r::Status::body_magic, work, stop);
    x = f.wire;
    r::detail::put(x, 16U, 2U);
    repair_header(x);
    expect_wire(f, x, r::Status::body_magic, work, stop);
    Bytes wire(f.wire.size(), Byte{0x44U});
    const Bytes prior_wire = wire;
    auto form_expect = [&](View source, View body, r::Decoders dec, r::Status wanted, std::size_t expected_calls) {
        const auto previous = calls;
        check(r::form(source, r::Codec::js, body, wire, dec, work, stop) == wanted && wire == prior_wire &&
              calls == previous + expected_calls);
        ++refused;
    };
    form_expect(f.source, View{f.body}.first(91U), inert, r::Status::body_extent, 0U);
    form_expect(View{f.source}.first(f.body.size()), f.body, inert, r::Status::body_extent, 0U);
    set = inert;
    set.js = set.jl;
    form_expect(f.source, f.body, set, r::Status::decoder_failed, 1U);
}
}  // namespace
int main() {
    sha_controls();
    r::Workspace work{};
    std::atomic_bool stop{false};
    std::size_t logical = 0U, complete = 0U;
    for (const auto& item : fixtures) {
        const auto formed = form_case(item, work, stop);
        reads(formed, work, stop);
        logical += formed.meta.logical;
        complete += formed.wire.size();
    }
    const auto first = form_case(fixtures.front(), work, stop);
    geometry_controls(first, work, stop);
    read_controls(first, work, stop);
    form_controls(first, work, stop);
    predecessor_controls(first, work, stop);
    const auto js = form_case(fixtures[5U], work, stop);
    geometry_controls(js, work, stop);
    js_controls(js, work, stop);
    check(logical == 198029U && complete == 133038U && full_reads == 8U && slice_reads == 16U && refused == 73U &&
          calls == 93U && checks == 255U);
    std::cout << "FLITZRAM_OWNED_V3_RECORD_DIRECTED PASS sha=8 fixtures=8 logical=" << logical
              << " complete=" << complete << " full_reads=" << full_reads << " slice_reads=" << slice_reads
              << " refused=" << refused << " decoder_calls=" << calls << " checks=" << checks
              << " workspace=" << sizeof(work) << " inert=YES codec=NO owner=NO corpus=NO device=NO metric=NO\n";
}
