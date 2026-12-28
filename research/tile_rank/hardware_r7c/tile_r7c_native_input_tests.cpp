// Original invented inert DXBC declaration controls. No executable shader code or OS.
#include "tile_r7c_native_input.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string_view>

namespace {
namespace ni = flitz::research::tile_r7c::native_input;
using ni::Status;
using Body = std::array<std::byte, 52>;
constexpr std::array<std::string_view, 8> expected{"a92ae68b43df4882d9689a6f216b723522a0ecb6893ec6531afb5022e5c7ae41",
                                                   "364aeedf845831490fc603be81c7ad33dabebb63ffbd1434c95eb41b7e8c06eb",
                                                   "b56ae4bd20115be03b6707ecde57893dc807bb6092913a4a426c26efb803698c",
                                                   "c36901197394e019dc52144ca86706a6aa87d6fcd80c3a03dd8668a4d500303f",
                                                   "bdb45207efa7f927792fbae55b13b43b682b1af26462477275c8bcfe76ab6484",
                                                   "2f4bf2f8daf2f5b98e0139cc13b88405b922e726356186279b48f6f89f8e69cc",
                                                   "d0dc98a22e5d2931a32cc18a400c32b7be6668b9ee8258167fcc69f56d3d2513",
                                                   "f1158e319f92ae8879de22362e2a0fd6f8767e5d2701d17a1dd0b8e67ee4a137"};
void put(std::span<std::byte> b, std::size_t at, std::uint32_t x) noexcept {
    for (unsigned j = 0; j < 4U; ++j)
        b[at + j] = static_cast<std::byte>((x >> (8U * j)) & 255U);
}
[[nodiscard]] Body make(std::uint32_t i) noexcept {
    Body b{};
    b[4] = static_cast<std::byte>(i + 1U);
    put(b, 0, ni::dxbc);
    put(b, 20, 1);
    put(b, 24, 52);
    put(b, 28, 1);
    put(b, 32, 36);
    put(b, 36, ni::shex);
    put(b, 40, 8);
    put(b, 44, ni::compute_5_1);
    put(b, 48, 2);
    return b;
}
[[nodiscard]] bool match(const ni::digest::Digest& digest, std::string_view hx) noexcept {
    constexpr std::string_view hex = "0123456789abcdef";
    if (hx.size() != 64U)
        return false;
    for (std::size_t i = 0; i < digest.size(); ++i) {
        const auto v = std::to_integer<unsigned>(digest[i]);
        if (hx[i * 2U] != hex[v >> 4U] || hx[i * 2U + 1U] != hex[v & 15U])
            return false;
    }
    return true;
}
[[nodiscard]] bool change_shape(const Body& good, std::size_t at, std::uint32_t v, Status want) noexcept {
    auto b = good;
    put(b, at, v);
    return ni::shape(b) == want;
}
[[nodiscard]] bool malformed_shape(const Body& b) noexcept {
    if (ni::shape({}) != Status::extent)
        return false;
    if (!change_shape(b, 0, 0, Status::magic) || !change_shape(b, 20, 2, Status::magic) ||
        !change_shape(b, 24, 51, Status::magic))
        return false;
    if (!change_shape(b, 28, 0, Status::directory) || !change_shape(b, 28, 33, Status::directory))
        return false;
    if (!change_shape(b, 32, 32, Status::chunk) || !change_shape(b, 32, 37, Status::chunk) ||
        !change_shape(b, 32, 56, Status::chunk) || !change_shape(b, 40, 0xffffffffU, Status::chunk))
        return false;
    if (!change_shape(b, 36, ni::dxil, Status::shader_kind) ||
        !change_shape(b, 44, 0x00050050U, Status::shader_model) || !change_shape(b, 48, 3, Status::shader_model) ||
        !change_shape(b, 40, 4, Status::shader_kind) || !change_shape(b, 36, 0x54415453U, Status::shader_kind))
        return false;
    std::array<std::byte, 72> pair{};
    put(pair, 0, ni::dxbc);
    put(pair, 20, 1);
    put(pair, 24, 72);
    put(pair, 28, 2);
    put(pair, 32, 40);
    put(pair, 36, 40);
    put(pair, 40, ni::shex);
    put(pair, 44, 8);
    put(pair, 48, ni::compute_5_1);
    put(pair, 52, 2);
    if (ni::shape(pair) != Status::chunk)
        return false;
    put(pair, 36, 56);
    put(pair, 56, ni::shdr);
    put(pair, 60, 8);
    put(pair, 64, ni::compute_5_1);
    put(pair, 68, 2);
    if (ni::shape(pair) != Status::shader_kind)
        return false;
    std::array<std::byte, ni::max_shader_bytes + 1U> too_big{};
    return ni::shape(too_big) == Status::extent;
}
[[nodiscard]] bool malformed_admission(const ni::Approved& good, const Body& body) noexcept {
    auto x = good;
    x.vendor = 0;
    if (ni::admit(x) != Status::device_identity)
        return false;
    x = good;
    x.device = 65536U;
    if (ni::admit(x) != Status::device_identity)
        return false;
    x = good;
    x.rows[0].width = 256;
    if (ni::admit(x) != Status::role_order)
        return false;
    x = good;
    x.rows[0].stage = 0;
    if (ni::admit(x) != Status::role_order)
        return false;
    x = good;
    --x.rows[0].bytes;
    if (ni::admit(x) != Status::extent)
        return false;
    x = good;
    x.rows[1].body = x.rows[0].body;
    x.rows[1].sha = x.rows[0].sha;
    if (ni::admit(x) != Status::overlap)
        return false;
    x = good;
    x.rows[0].sha[0] ^= std::byte{1};
    if (ni::admit(x) != Status::digest_mismatch)
        return false;
    auto badbody = body;
    put(badbody, 0, 0);
    const auto d = ni::digest::sha256(badbody);
    if (!d)
        return false;
    x = good;
    x.rows[0].body = badbody;
    x.rows[0].sha = *d;
    return ni::admit(x) == Status::magic;
}
}  // namespace

int main() {
    std::array<Body, ni::shader_count> bodies{};
    ni::Approved good{};
    good.vendor = 0x1002U;
    good.device = 1;
    for (std::size_t i = 0; i < bodies.size(); ++i) {
        bodies[i] = make(static_cast<std::uint32_t>(i));
        const auto d = ni::digest::sha256(bodies[i]);
        if (!d || !match(*d, expected[i]) || ni::shape(bodies[i]) != Status::ok)
            return 1;
        good.rows[i] = {i < 4U ? 128U : 256U, static_cast<std::uint32_t>(1U + i % 4U), 52U, *d, bodies[i]};
    }
    if (ni::admit(good) != Status::ok)
        return 2;
    for (std::size_t i = 0; i < good.rows.size(); ++i)
        if (ni::row(good, good.rows[i].width, good.rows[i].stage) != &good.rows[i])
            return 3;
    if (ni::row(good, 64, 1) || ni::row(good, 128, 0))
        return 4;
    if (!malformed_shape(bodies[0]) || !malformed_admission(good, bodies[0]))
        return 5;
    std::printf("RAM_R7C_DXBC_MANIFEST_INERT roles=8 logical=416 profile_hashes=8 shape_refused=18 admission_refused=8 "
                "lookup_refused=2 compiled_shader=NO device=NO\n");
    return 0;
}
