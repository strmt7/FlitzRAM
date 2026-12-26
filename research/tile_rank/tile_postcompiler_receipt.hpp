// Original private postcompiler receipt model. Owned FLITZ expression only;
// existing tile parser lineage and standard algorithms remain separately scoped.
// No device, shader execution, provider, signature, title or shipping authority.
#pragma once

#include "tile_dxil_shape.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <initializer_list>
#include <new>
#include <optional>
#include <span>
#include <string_view>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

namespace flitz::research::tile_postcompiler {

using Byte = std::uint8_t;
using Bytes = std::span<const Byte>;
using U32 = std::uint32_t;
using Digest = std::array<Byte, 32>;
inline constexpr std::size_t count = 8;
inline constexpr std::size_t listing_cap = 4u * 1024u * 1024u;
inline constexpr std::size_t input_cap = tile_dxil::container_cap + listing_cap;
inline constexpr std::size_t historical_bytes = 273543u;
inline constexpr std::size_t synthetic_cap = 65536u;

struct Profile {
    U32 width{}, stage{};
    constexpr bool operator==(const Profile&) const = default;
};
constexpr Profile profile_at(std::size_t i) noexcept {
    if (i >= count)
        return {};
    return {i < 4u ? 128u : 256u, static_cast<U32>(1u + i % 4u)};
}
constexpr bool valid(Profile p) noexcept {
    return (p.width == 128u || p.width == 256u) && p.stage >= 1u && p.stage <= 4u;
}

consteval Digest hex(std::string_view text) {
    if (text.size() != 64u)
        throw "digest width";
    Digest out{};
    auto digit = [](char c) consteval -> Byte {
        if (c >= '0' && c <= '9')
            return static_cast<Byte>(c - '0');
        if (c >= 'a' && c <= 'f')
            return static_cast<Byte>(c - 'a' + 10);
        throw "digest digit";
    };
    for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<Byte>((digit(text[2u * i]) << 4u) | digit(text[2u * i + 1u]));
    return out;
}
constexpr bool nonzero(const Digest& x) noexcept {
    return std::any_of(x.begin(), x.end(), [](Byte v) { return v != 0u; });
}

namespace digest_detail {
inline constexpr std::array<U32, 64> k{
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};
class Sha256 {
  public:
    bool push(Bytes bytes) noexcept {
        if (bytes.size() > listing_cap + 64u - total_)
            return false;
        total_ += bytes.size();
        for (auto v : bytes) {
            buffer_[used_++] = v;
            if (used_ == buffer_.size()) {
                compress();
                used_ = 0;
            }
        }
        return true;
    }
    Digest finish() noexcept {
        const auto bits = static_cast<std::uint64_t>(total_) * 8u;
        buffer_[used_++] = 0x80u;
        if (used_ > 56u) {
            std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(used_), buffer_.end(), Byte{});
            compress();
            used_ = 0;
        }
        std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(used_), buffer_.begin() + 56, Byte{});
        for (unsigned i = 0; i < 8u; ++i)
            buffer_[63u - i] = static_cast<Byte>(bits >> (8u * i));
        compress();
        Digest answer{};
        for (std::size_t i = 0; i < state_.size(); ++i)
            for (unsigned p = 0; p < 4u; ++p)
                answer[4u * i + p] = static_cast<Byte>(state_[i] >> (24u - 8u * p));
        return answer;
    }

  private:
    static U32 sum0(U32 v) noexcept {
        return std::rotr(v, 2) ^ std::rotr(v, 13) ^ std::rotr(v, 22);
    }
    static U32 sum1(U32 v) noexcept {
        return std::rotr(v, 6) ^ std::rotr(v, 11) ^ std::rotr(v, 25);
    }
    static U32 sigma0(U32 v) noexcept {
        return std::rotr(v, 7) ^ std::rotr(v, 18) ^ (v >> 3u);
    }
    static U32 sigma1(U32 v) noexcept {
        return std::rotr(v, 17) ^ std::rotr(v, 19) ^ (v >> 10u);
    }
    void compress() noexcept {
        std::array<U32, 64> w{};
        for (std::size_t i = 0; i < 16u; ++i) {
            for (unsigned p = 0; p < 4u; ++p)
                w[i] = (w[i] << 8u) | U32{buffer_[4u * i + p]};
        }
        for (std::size_t i = 16u; i < w.size(); ++i)
            w[i] = sigma1(w[i - 2u]) + w[i - 7u] + sigma0(w[i - 15u]) + w[i - 16u];
        auto a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        auto e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (std::size_t i = 0; i < w.size(); ++i) {
            const U32 t = h + sum1(e) + ((e & f) ^ (~e & g)) + k[i] + w[i];
            const U32 u = sum0(a) + ((a & b) | (c & (a | b)));
            h = g;
            g = f;
            f = e;
            e = d + t;
            d = c;
            c = b;
            b = a;
            a = t + u;
        }
        const std::array<U32, 8> result{a, b, c, d, e, f, g, h};
        for (std::size_t i = 0; i < state_.size(); ++i)
            state_[i] += result[i];
    }
    std::array<U32, 8> state_{0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                              0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    std::array<Byte, 64> buffer_{};
    std::size_t total_{}, used_{};
};
}  // namespace digest_detail

inline std::optional<Digest> hash(Bytes bytes, bool git_blob = false) noexcept {
    if (bytes.size() > listing_cap)
        return {};
    digest_detail::Sha256 engine;
    if (git_blob) {
        std::array<char, 32> chars{'b', 'l', 'o', 'b', ' '};
        auto q = std::to_chars(chars.data() + 5, chars.data() + chars.size() - 1, bytes.size());
        if (q.ec != std::errc{})
            return {};
        *q.ptr = '\0';
        const auto n = static_cast<std::size_t>(q.ptr - chars.data()) + 1u;
        std::array<Byte, 32> prefix{};
        for (std::size_t i = 0; i < n; ++i)
            prefix[i] = static_cast<Byte>(chars[i]);
        if (!engine.push(Bytes{prefix}.first(n)))
            return {};
    }
    if (!engine.push(bytes))
        return {};
    return engine.finish();
}
struct Identity {
    std::size_t bytes{};
    Digest strong{}, native{};
    constexpr bool operator==(const Identity&) const = default;
};
inline std::optional<Identity> identify(Bytes bytes) noexcept {
    const auto strong = hash(bytes), native = hash(bytes, true);
    if (!strong || !native)
        return {};
    return Identity{bytes.size(), *strong, *native};
}
struct RowPin {
    Profile role{};
    Identity body{}, listing{};
    tile_dxil::Shape shape{};
    constexpr bool operator==(const RowPin&) const = default;
};
using Rows = std::array<RowPin, count>;

// Immutable observed metadata from R7 R3, not shader binary bodies.
inline constexpr Rows historical{
    RowPin{Profile{128u, 1u},
           Identity{6244u, hex("c432423e2d9220f09fa4081fc4f7a17c63856611e83313e5b9e4d88a739b0e66"),
                    hex("ae4e2c060b3a35b7e924a89f3de65eac4824a76a0761a85a4867cf344be651f1")},
           Identity{21850u, hex("cd73d23b5810d723a59c22fc3762fdeb3abdaf4bbdd82716c08d3b812f72ab8b"),
                    hex("c59a1b4f78abfc024f6acbf68b7b5a643f256f91c2d7b1a09cfa907f4d7fbd23")},
           tile_dxil::Shape{128u, 1u, 2u, 4u, 7u, 248u, 2368u, 3420u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 248u},
                                                           tile_dxil::Part{364u, 2392u}, tile_dxil::Part{2764u, 20u},
                                                           tile_dxil::Part{2792u, 3444u}}}},
    RowPin{Profile{128u, 2u},
           Identity{6280u, hex("6e6421f8207fa0ef1b7dafa7965b69365defb0e8ff474884a04f3d6f4386301b"),
                    hex("29bbeef2a30076e518937d77fb9e61b9bf2a2ab8fe801becbc793a5a7144d196")},
           Identity{22620u, hex("f1b593139ec64eb04a04a5369bd5acd2c5bd6ccfbcfcd52979eb2dfaa4ad86f2"),
                    hex("494fe76807e90115a5d5d3c6356dd39caae73a582c815dca69bb9304c9f53fb7")},
           tile_dxil::Shape{128u, 2u, 2u, 3u, 6u, 224u, 2340u, 3508u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 224u},
                                                           tile_dxil::Part{340u, 2364u}, tile_dxil::Part{2712u, 20u},
                                                           tile_dxil::Part{2740u, 3532u}}}},
    RowPin{Profile{128u, 3u},
           Identity{5772u, hex("1f6aad22f510c256c55bd8b3981a1e7a9ebbfb10765a5924e33df29a9c921c8e"),
                    hex("27fa3a6672b91a04fc0ddba4d753fbbcc3bc01b58b07c4d6d4290ae8d3ce0361")},
           Identity{18481u, hex("1e846c23af4ac6a3c95f761b1646c03aa3abfd11bf057075aa010f4f30b42db5"),
                    hex("6470f232301f2af999657ab0967d0c218f9379922686e708a49ac67d998343e1")},
           tile_dxil::Shape{128u, 3u, 2u, 2u, 5u, 200u, 2284u, 3080u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 200u},
                                                           tile_dxil::Part{316u, 2308u}, tile_dxil::Part{2632u, 20u},
                                                           tile_dxil::Part{2660u, 3104u}}}},
    RowPin{Profile{128u, 4u},
           Identity{9192u, hex("f3851790cc520285587eeee5191b0fca2ec84dea2d04ba5eb2e55b8be09f374d"),
                    hex("fd5e2f128227f05cdc0bf4f7320e76dda45e311da133e8d7e010d3d3f5c5b68f")},
           Identity{46372u, hex("95ad11505a897eda0f8c093149f81ae65fe3cbee1a167e6ab3fcb091b553e789"),
                    hex("81652f43cc511bdc9fe0ba271c1fe8d3d08a5b464d649738069b7cc71f28a5c6")},
           tile_dxil::Shape{128u, 4u, 11u, 3u, 15u, 440u, 2660u, 5884u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 440u},
                                                           tile_dxil::Part{556u, 2684u}, tile_dxil::Part{3248u, 20u},
                                                           tile_dxil::Part{3276u, 5908u}}}},
    RowPin{Profile{256u, 1u},
           Identity{6244u, hex("b860e89c3025e5af460664f4a2c332106270bae11e6d01c734a1a897a67014a3"),
                    hex("11bd8376927b36f5e5b58c7c9e67c9cbb0b4ef54f356fe82fcb99f33ea0ccb16")},
           Identity{21837u, hex("bd54563b1a4edacbc2d902458bb409be18c868e14a1a927bc53b33c3876730a5"),
                    hex("8a34c18c99919c3083fb3b6943cd1cc8724d2787192f183e19db824b8da02c2b")},
           tile_dxil::Shape{256u, 1u, 2u, 4u, 7u, 248u, 2368u, 3420u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 248u},
                                                           tile_dxil::Part{364u, 2392u}, tile_dxil::Part{2764u, 20u},
                                                           tile_dxil::Part{2792u, 3444u}}}},
    RowPin{Profile{256u, 2u},
           Identity{6272u, hex("9852f773d6ff172438ac42b5284746a1127913b59cf64a86551a8b32fdbd5f53"),
                    hex("a8f0eba153ef92fd9a1fbc6e12f43e3a8852e54e24ef7b980f0ba9fafc4ba0a1")},
           Identity{22597u, hex("5d26eeaa14ac7f0d8980a3e41aea4fd73953e1977c06b3fc3dad64e3358c05ca"),
                    hex("77e9b17805f426c23351fefcd94d728db18f6e590b454e94879f79e22fbfa667")},
           tile_dxil::Shape{256u, 2u, 2u, 3u, 6u, 224u, 2340u, 3500u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 224u},
                                                           tile_dxil::Part{340u, 2364u}, tile_dxil::Part{2712u, 20u},
                                                           tile_dxil::Part{2740u, 3524u}}}},
    RowPin{Profile{256u, 3u},
           Identity{5764u, hex("6c484b2c7a7019ae310c8762079ed3c492144191ffe9ab9a5233314ad6f84d9c"),
                    hex("b90febc6dddcdc7fcb0459538c621e9a45f31238abede9383c69e293526d476c")},
           Identity{18465u, hex("e372cefa9a3bcfec0134b804e25c88fdcfd5ca0f777918a786aa1f31ba129994"),
                    hex("332028d91c8cd3f545ad8d25cf610af880d3a46c0c0b03913cb24dd12709de91")},
           tile_dxil::Shape{256u, 3u, 2u, 2u, 5u, 200u, 2284u, 3072u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 200u},
                                                           tile_dxil::Part{316u, 2308u}, tile_dxil::Part{2632u, 20u},
                                                           tile_dxil::Part{2660u, 3096u}}}},
    RowPin{Profile{256u, 4u},
           Identity{9192u, hex("7a8552a8d33ec45af6ae10e5b08a4bc781a8cfcea351602a0f6e956bb368e718"),
                    hex("d207a34512c396d29369370f6b5290fdb97aba75103e6d9e6266395675e1897a")},
           Identity{46361u, hex("0fd27393d5ea19f9ac6aa0566cac3556c89eb71cc4a757793ff4e344f78104e6"),
                    hex("0ec088fa39e059fbb2ca683c0cbe51490e00f70beef2cd139594a2736b7d8e0a")},
           tile_dxil::Shape{256u, 4u, 11u, 3u, 15u, 440u, 2660u, 5884u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 440u},
                                                           tile_dxil::Part{556u, 2684u}, tile_dxil::Part{3248u, 20u},
                                                           tile_dxil::Part{3276u, 5908u}}}},
};
static_assert(historical.size() == count);
static_assert([] {
    std::size_t n = 0;
    for (const auto& r : historical)
        n += r.body.bytes + r.listing.bytes;
    return n == historical_bytes;
}());

struct Input {
    Profile role{};
    Bytes body{}, listing{};
};
using Inputs = std::array<Input, count>;
enum class Status {
    ready,
    manifest,
    role,
    extent,
    overlap,
    digest,
    shape,
    allocation,
    state,
    order,
    api,
    operation,
    provider_result,
    reflection,
    repeat
};
enum class Scope { synthetic, historical_receipt, retired };
namespace detail {
struct Range {
    std::uintptr_t first{}, last{};
};
inline std::optional<Range> range(Bytes b) noexcept {
    if (b.empty() || !b.data())
        return {};
    const auto p = reinterpret_cast<std::uintptr_t>(b.data());
    if (b.size() > std::numeric_limits<std::uintptr_t>::max() - p)
        return {};
    return Range{p, p + static_cast<std::uintptr_t>(b.size())};
}
constexpr bool overlap(Range a, Range b) noexcept {
    return a.first < b.last && b.first < a.last;
}
constexpr bool row_pin_ok(const RowPin& r, std::size_t i) noexcept {
    return r.role == profile_at(i) && r.body.bytes > 0u && r.body.bytes <= tile_dxil::container_cap &&
           r.listing.bytes > 0u && r.listing.bytes <= listing_cap && nonzero(r.body.strong) && nonzero(r.body.native) &&
           nonzero(r.listing.strong) && nonzero(r.listing.native) && r.shape.lanes == r.role.width &&
           r.shape.stage == r.role.stage;
}
inline Status prevalidate(const Rows& pins, const Inputs& inputs, std::size_t cap) noexcept {
    if (cap == 0u || cap > count * input_cap)
        return Status::manifest;
    std::array<Range, count * 2u> ranges{};
    std::size_t used = 0, total = 0;
    for (std::size_t i = 0; i < count; ++i) {
        const auto& p = pins[i];
        const auto& x = inputs[i];
        if (!row_pin_ok(p, i))
            return Status::manifest;
        if (x.role != p.role)
            return Status::role;
        if (x.body.size() != p.body.bytes || x.listing.size() != p.listing.bytes || x.body.size() > cap - total)
            return Status::extent;
        total += x.body.size();
        if (x.listing.size() > cap - total)
            return Status::extent;
        total += x.listing.size();
        for (Bytes b : {x.body, x.listing}) {
            const auto v = range(b);
            if (!v)
                return Status::extent;
            for (std::size_t k = 0; k < used; ++k)
                if (overlap(ranges[k], *v))
                    return Status::overlap;
            ranges[used++] = *v;
        }
    }
    return total == cap ? Status::ready : Status::extent;
}
inline Status check(const RowPin& p, Bytes body, Bytes listing) noexcept {
    const auto a = identify(body), b = identify(listing);
    if (!a || !b || *a != p.body || *b != p.listing)
        return Status::digest;
    const auto shape = tile_dxil::observe(body, p.role.width, p.role.stage);
    if (shape.status != tile_dxil::Status::observed_shape || shape.shape != p.shape)
        return Status::shape;
    return Status::ready;
}
}  // namespace detail

struct Admission;
class Snapshot final {
  public:
    Snapshot(const Snapshot&) = delete;
    Snapshot& operator=(const Snapshot&) = delete;
    Snapshot(Snapshot&& x) noexcept : pins_(x.pins_), data_(std::move(x.data_)), scope_(x.scope_) {
        x.scope_ = Scope::retired;
    }
    Snapshot& operator=(Snapshot&&) = delete;
    // Returned pointers/spans are borrowed only from this live owning object.
    // Never retain them across move, retire or destruction.
    Scope scope() const noexcept {
        return scope_;
    }
    const RowPin* pin(std::size_t i) const noexcept {
        return scope_ != Scope::retired && i < count ? &pins_[i] : nullptr;
    }
    Bytes body(std::size_t i) const noexcept {
        return scope_ != Scope::retired && i < count ? Bytes{data_[i].body} : Bytes{};
    }
    Bytes listing(std::size_t i) const noexcept {
        return scope_ != Scope::retired && i < count ? Bytes{data_[i].listing} : Bytes{};
    }
    bool repeat(std::size_t i) const noexcept {
        const auto* p = pin(i);
        return p && detail::check(*p, body(i), listing(i)) == Status::ready;
    }
    void retire() noexcept {
        scope_ = Scope::retired;
        for (auto& x : data_) {
            std::vector<Byte>{}.swap(x.body);
            std::vector<Byte>{}.swap(x.listing);
        }
    }

  private:
    struct Owned {
        std::vector<Byte> body{}, listing{};
    };
    Rows pins_{};
    std::array<Owned, count> data_{};
    Scope scope_{Scope::retired};
    explicit Snapshot(const Rows& pins, Scope scope) noexcept : pins_(pins), scope_(scope) {}
    friend Admission admit_impl(const Rows&, const Inputs&, std::size_t, Scope);
};
struct Admission {
    Status status{Status::state};
    std::optional<Snapshot> snapshot{};
};
// The synthetic scope is intentionally explicit and can never become historical.
// All live caller ranges must be valid and immutable during this bounded copy.
inline Admission admit_impl(const Rows& pins, const Inputs& inputs, std::size_t cap, Scope scope) {
    if ((scope != Scope::synthetic && scope != Scope::historical_receipt) ||
        (scope == Scope::synthetic && cap > synthetic_cap) ||
        (scope == Scope::historical_receipt && (pins != historical || cap != historical_bytes)))
        return {Status::manifest, {}};
    const auto pre = detail::prevalidate(pins, inputs, cap);
    if (pre != Status::ready)
        return {pre, {}};
    for (std::size_t i = 0; i < count; ++i) {
        const auto status = detail::check(pins[i], inputs[i].body, inputs[i].listing);
        if (status != Status::ready)
            return {status, {}};
    }
    Snapshot out(pins, scope);
    try {
        for (std::size_t i = 0; i < count; ++i) {
            out.data_[i].body.assign(inputs[i].body.begin(), inputs[i].body.end());
            out.data_[i].listing.assign(inputs[i].listing.begin(), inputs[i].listing.end());
        }
    } catch (const std::bad_alloc&) {
        return {Status::allocation, {}};
    } catch (const std::length_error&) {
        return {Status::allocation, {}};
    }
    for (std::size_t i = 0; i < count; ++i)
        if (!out.repeat(i))
            return {Status::repeat, {}};
    return {Status::ready, std::optional<Snapshot>{std::move(out)}};
}
inline Admission admit_historical(const Inputs& inputs) {
    return admit_impl(historical, inputs, historical_bytes, Scope::historical_receipt);
}
inline Admission admit_synthetic(const Rows& pins, const Inputs& inputs, std::size_t cap) {
    return admit_impl(pins, inputs, cap, Scope::synthetic);
}

enum class Name : U32 {
    none,
    tile_control,
    input_order,
    rank_values,
    lane_digit,
    lane_before,
    tile_histogram,
    tile_status,
    tile_before,
    bin_total,
    bin_status,
    bin_base,
    base_status,
    output_order,
    destination_by_input,
    scatter_status,
    ordinal_count,
    tile_count,
    key_offset,
    digit_shift,
    table_count,
    lane_count,
    reserved0,
    reserved1
};
enum class Kind : U32 { none, cbuffer, srv, uav };
struct Binding {
    Name name{};
    Kind kind{};
    U32 slot{}, space{}, bind_count{}, stride{};
    constexpr bool operator==(const Binding&) const = default;
};
struct Field {
    Name name{};
    U32 offset{}, bytes{};
    bool scalar_uint{};
    constexpr bool operator==(const Field&) const = default;
};
struct Reflection {
    bool compute{};
    U32 shader_major{}, shader_minor{}, x{}, y{}, z{}, binding_count{}, cbuffer_bytes{}, field_count{};
    std::array<Binding, 15> bindings{};
    std::array<Field, 8> fields{};
    constexpr bool operator==(const Reflection&) const = default;
};
constexpr Reflection expected_reflection(Profile p) noexcept {
    if (!valid(p))
        return {};
    Reflection r{};
    r.compute = true;
    r.shader_major = 6u;
    r.x = p.width;
    r.y = 1u;
    r.z = 1u;
    r.cbuffer_bytes = 32u;
    r.field_count = 8u;
    constexpr std::array<Name, 8> names{Name::ordinal_count, Name::tile_count, Name::key_offset, Name::digit_shift,
                                        Name::table_count,   Name::lane_count, Name::reserved0,  Name::reserved1};
    for (U32 i = 0; i < names.size(); ++i)
        r.fields[i] = {names[i], 4u * i, 4u, true};
    r.bindings[r.binding_count++] = {Name::tile_control, Kind::cbuffer, 0u, 0u, 1u, 0u};
    auto append = [&](Kind kind, std::initializer_list<Name> list) constexpr noexcept {
        U32 slot = 0;
        for (auto n : list)
            r.bindings[r.binding_count++] = {n, kind, slot++, 0u, 1u, 4u};
    };
    switch (p.stage) {
    case 1:
        append(Kind::srv, {Name::input_order, Name::rank_values});
        append(Kind::uav, {Name::lane_digit, Name::lane_before, Name::tile_histogram, Name::tile_status});
        break;
    case 2:
        append(Kind::srv, {Name::tile_histogram, Name::tile_status});
        append(Kind::uav, {Name::tile_before, Name::bin_total, Name::bin_status});
        break;
    case 3:
        append(Kind::srv, {Name::bin_total, Name::bin_status});
        append(Kind::uav, {Name::bin_base, Name::base_status});
        break;
    case 4:
        append(Kind::srv, {Name::input_order, Name::rank_values, Name::lane_digit, Name::lane_before,
                           Name::tile_histogram, Name::tile_before, Name::bin_total, Name::bin_base, Name::tile_status,
                           Name::bin_status, Name::base_status});
        append(Kind::uav, {Name::output_order, Name::destination_by_input, Name::scatter_status});
        break;
    default:
        break;
    }
    return r;
}

// Pure synthetic observation model. Native API authenticity and actual
// ownership/retirement must be established by a separate authorized worker.
struct Validation {
    Profile role{};
    Identity body{}, listing{}, result{};
    U32 validator_flags{};
    std::int32_t api_status{-1}, operation_status{-1};
    bool api_known{}, operation_known{}, result_known{}, input_repeat{}, reflection_known{};
    std::size_t diagnostic_bytes{};
    Reflection reflection{};
};
enum class LedgerState { receiving, complete, hold, retired };
class Ledger final {
  public:
    explicit Ledger(Snapshot&& snapshot) noexcept : snapshot_(std::move(snapshot)) {
        if (snapshot_.scope() == Scope::retired)
            fail(Status::state);
    }
    Ledger(const Ledger&) = delete;
    Ledger& operator=(const Ledger&) = delete;
    LedgerState state() const noexcept {
        return state_;
    }
    Status status() const noexcept {
        return status_;
    }
    Scope scope() const noexcept {
        return snapshot_.scope();
    }
    std::size_t accepted() const noexcept {
        return next_;
    }
    bool record(const Validation& v) noexcept {
        if (state_ == LedgerState::hold || state_ == LedgerState::retired)
            return false;
        if (state_ != LedgerState::receiving || next_ >= count)
            return fail(Status::state);
        const auto* p = snapshot_.pin(next_);
        if (!p || v.role != p->role || v.body != p->body || v.listing != p->listing)
            return fail(Status::order);
        if (!snapshot_.repeat(next_) || !v.input_repeat)
            return fail(Status::repeat);
        if (!v.api_known || v.api_status != 0 || v.validator_flags != 0u)
            return fail(Status::api);
        if (!v.operation_known || v.operation_status != 0 || v.diagnostic_bytes != 0u)
            return fail(Status::operation);
        if (!v.result_known || v.result != p->body)
            return fail(Status::provider_result);
        if (!v.reflection_known || v.reflection != expected_reflection(p->role))
            return fail(Status::reflection);
        ++next_;
        if (next_ == count) {
            for (std::size_t i = 0; i < count; ++i)
                if (!snapshot_.repeat(i))
                    return fail(Status::repeat);
            state_ = LedgerState::complete;
        }
        return true;
    }
    void retire() noexcept {
        snapshot_.retire();
        state_ = LedgerState::retired;
    }

  private:
    bool fail(Status value) noexcept {
        if (state_ != LedgerState::hold)
            status_ = value;
        state_ = LedgerState::hold;
        return false;
    }
    Snapshot snapshot_;
    LedgerState state_{LedgerState::receiving};
    Status status_{Status::ready};
    std::size_t next_{};
};

}  // namespace flitz::research::tile_postcompiler
