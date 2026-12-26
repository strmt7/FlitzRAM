// Private original synthetic-only postcompiler receipt controls.
// No historical DXIL byte construction, native provider, GPU/device or runtime.
#include "tile_postcompiler_receipt.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <string>
#include <vector>

namespace t = flitz::research::tile_postcompiler;
using t::Byte;
using t::hex;
using t::Identity;
using t::Profile;
using t::RowPin;
using t::U32;
namespace tile_dxil = flitz::research::tile_dxil;
using Bytes = std::vector<Byte>;

[[noreturn]] void stop(const char* role) {
    std::fprintf(stderr, "tile-postcompiler HOLD %s\n", role);
    std::exit(1);
}
void need(bool pass, const char* role) {
    if (!pass)
        stop(role);
}

constexpr t::Rows synthetic{
    RowPin{Profile{128u, 1u},
           Identity{464u, hex("e4e445ff36442216ac1674703266d7b44b82a178e9811ca2a7bc9648f6caa8d4"),
                    hex("d5310ac01c4fbdaa68e9faf86cce34af9f95aa5b1474fcd2090ef0b4c02ea78b")},
           Identity{26u, hex("dbd77549385a9f861421b0764e30a74e203733647bc4850301c5a0b7ba22d537"),
                    hex("1f2849c7cf8c1e0106966f59256f820ddc5113ff66721d4f8d0dfc4b9c45d288")},
           tile_dxil::Shape{128u, 1u, 2u, 4u, 7u, 248u, 4u, 4u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 248u},
                                                           tile_dxil::Part{364u, 28u}, tile_dxil::Part{400u, 20u},
                                                           tile_dxil::Part{428u, 28u}}}},
    RowPin{Profile{128u, 2u},
           Identity{440u, hex("1d130a90d548756157529ab96b0434cc7b79f552e9a8f5622ddaf65e8a1419e6"),
                    hex("22da6586d9f09b2bffe2e28479c19f348bfef74250d99c890c1193ccddc3ff79")},
           Identity{26u, hex("4f7a0f1889775adec9ba742afbfbb77ec4cd00e76c2e7f80d3f3f528df6bb8b3"),
                    hex("188ec182c42e3b61511c614be874a4b552931f2428bd9a00e7d347fff83bee3e")},
           tile_dxil::Shape{128u, 2u, 2u, 3u, 6u, 224u, 4u, 4u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 224u},
                                                           tile_dxil::Part{340u, 28u}, tile_dxil::Part{376u, 20u},
                                                           tile_dxil::Part{404u, 28u}}}},
    RowPin{Profile{128u, 3u},
           Identity{416u, hex("e14ab51d50cbd92467bbabbdb904548e7637299b5017a523c9caec9844f9c43e"),
                    hex("87500480a55f4e5bf1e2ebf17e6921779ccae7f5f018bc81ddc87d7089dc9a1a")},
           Identity{26u, hex("4286506f91a2558bc0919f99f6252da62e856d4944b3c42cbab03af665e5c544"),
                    hex("9aed1a38426c6473cbaf4404b7f33b3b48783cadf30d46fe2a2512d8ddd0ce83")},
           tile_dxil::Shape{128u, 3u, 2u, 2u, 5u, 200u, 4u, 4u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 200u},
                                                           tile_dxil::Part{316u, 28u}, tile_dxil::Part{352u, 20u},
                                                           tile_dxil::Part{380u, 28u}}}},
    RowPin{Profile{128u, 4u},
           Identity{656u, hex("383c96d599bf85f0f2622daae5886f966b3d0798b07f4d4281bf909fbfdb5610"),
                    hex("2d8e0716db9a387103e7b89b2cd70bb0c11b90ea8eeef6182fc35740e3f71d5e")},
           Identity{26u, hex("29233b16e391e8d8a3a604cf3974dc05a6fbcc4f891708d416e8208416d739aa"),
                    hex("bc17c7bcd9aa48fc3bee8e4b4718ed4c5dddcafb4ca78e5e2ac8666a989f3b34")},
           tile_dxil::Shape{128u, 4u, 11u, 3u, 15u, 440u, 4u, 4u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 440u},
                                                           tile_dxil::Part{556u, 28u}, tile_dxil::Part{592u, 20u},
                                                           tile_dxil::Part{620u, 28u}}}},
    RowPin{Profile{256u, 1u},
           Identity{464u, hex("3c0421a1b3170a248da93ef275ea7e8166f1efc6175f20a8fbd197e65be4b4e2"),
                    hex("51133dd1a38b308502ccae01b3e609bcb6fee00825f712866824d6383841bd66")},
           Identity{26u, hex("3b21eb085a0cfc84449aed2f9f0295c53944b9cfb8c956301c0b8b3cbe8b4e64"),
                    hex("877f73fb4fca6bfb1aadf30a88873af655bc5a6261025de891f9751e05683b4d")},
           tile_dxil::Shape{256u, 1u, 2u, 4u, 7u, 248u, 4u, 4u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 248u},
                                                           tile_dxil::Part{364u, 28u}, tile_dxil::Part{400u, 20u},
                                                           tile_dxil::Part{428u, 28u}}}},
    RowPin{Profile{256u, 2u},
           Identity{440u, hex("373a874e1d5c83f20e24308e8ed972d6fdfdf6b5b780d622ec351cc5df6f4c8a"),
                    hex("75020aad9992298ab6c83efe374f89480608920458a1c3544c5cc732b85f3b4e")},
           Identity{26u, hex("822fc6a94327e4110161de66abad157685e5d98ebb68500214d5529385ca2990"),
                    hex("f1a8cf20cd067a498a38e0fdd88607c7a6fcc10e8da938fcc5f9da6759e78241")},
           tile_dxil::Shape{256u, 2u, 2u, 3u, 6u, 224u, 4u, 4u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 224u},
                                                           tile_dxil::Part{340u, 28u}, tile_dxil::Part{376u, 20u},
                                                           tile_dxil::Part{404u, 28u}}}},
    RowPin{Profile{256u, 3u},
           Identity{416u, hex("ddecb90404630d081bf38e0ed9abb0f1beab250acd3be7006e54c4063fdf8ecf"),
                    hex("570f7f63febd94b3a447b5bbdce78c64aa628be3148217d45dd10a968a71fc94")},
           Identity{26u, hex("91b1871d840a297712f79c4e5b8f3705298caa702b935e5f75d5a5ea6768e051"),
                    hex("d81bf80912062e53c0dff5482e67839737fd82a67dd2e04ca02208462cfb44eb")},
           tile_dxil::Shape{256u, 3u, 2u, 2u, 5u, 200u, 4u, 4u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 200u},
                                                           tile_dxil::Part{316u, 28u}, tile_dxil::Part{352u, 20u},
                                                           tile_dxil::Part{380u, 28u}}}},
    RowPin{Profile{256u, 4u},
           Identity{656u, hex("e6dd13e097c46bd36061e7b4c18bca23fe47666f717971b320cd3a805670b8ba"),
                    hex("347045d9cdf277b4444bb3b18887e3a64c5f24419e241b8a185ecb5b8971aa1a")},
           Identity{26u, hex("21ad6f29697c1a78e3a2b9c309cc20d2ec947e06d0941ebc379d327b0b6101be"),
                    hex("b6462b854e4f3c5d1458e1bc2d8f974bdee11fa6c9d2ce26af65971ef1685760")},
           tile_dxil::Shape{256u, 4u, 11u, 3u, 15u, 440u, 4u, 4u,
                            std::array<tile_dxil::Part, 7>{tile_dxil::Part{60u, 8u}, tile_dxil::Part{76u, 8u},
                                                           tile_dxil::Part{92u, 8u}, tile_dxil::Part{108u, 440u},
                                                           tile_dxil::Part{556u, 28u}, tile_dxil::Part{592u, 20u},
                                                           tile_dxil::Part{620u, 28u}}}},
};
constexpr std::size_t synthetic_bytes = 4160u;

void word(Bytes& b, U32 x) {
    for (unsigned i = 0; i < 4u; ++i)
        b.push_back(static_cast<Byte>(x >> (8u * i)));
}
Bytes words(std::initializer_list<U32> list) {
    Bytes out;
    for (auto v : list)
        word(out, v);
    return out;
}
void tag(Bytes& b, std::string_view x) {
    for (char c : x)
        b.push_back(static_cast<Byte>(c));
}
void set_word(Bytes& b, std::size_t at, U32 x) {
    need(at <= b.size() && b.size() - at >= 4u, "fixture bounded patch");
    for (unsigned i = 0; i < 4u; ++i)
        b[at + i] = static_cast<Byte>(x >> (8u * i));
}
void binding(Bytes& b, U32 type, U32 kind, U32 slot) {
    auto x = words({type, 0u, slot, slot, kind, 0u});
    b.insert(b.end(), x.begin(), x.end());
}
Bytes fixture(t::Profile p) {
    const auto r = t::expected_reflection(p);
    U32 srv = 0, uav = 0;
    for (const auto& x : r.bindings) {
        srv += static_cast<U32>(x.kind == t::Kind::srv);
        uav += static_cast<U32>(x.kind == t::Kind::uav);
    }
    Bytes psv = words({52u, 0u, 0u, 0u, 0u, 0u, 0xffffffffu, 5u, 0u, 0u, p.width, 1u, 1u, 1u, 1u + srv + uav, 24u});
    binding(psv, 2u, 13u, 0u);
    for (U32 i = 0; i < srv; ++i)
        binding(psv, 5u, 12u, i);
    for (U32 i = 0; i < uav; ++i)
        binding(psv, 8u, 12u, i);
    word(psv, 8u);
    constexpr std::array<Byte, 8> entry{0u, 'm', 'a', 'i', 'n', 0u, 0u, 0u};
    psv.insert(psv.end(), entry.begin(), entry.end());
    word(psv, 0u);
    const auto frame = words({0x50060u, 7u, 0x4c495844u, 0x100u, 16u, 4u, 0xdec04342u});
    auto hash = words({0u});
    for (unsigned i = 0; i < 16u; ++i)
        hash.push_back(static_cast<Byte>(i + 1u + p.stage));
    const std::array<Bytes, 7> parts{words({0u, 0u}), words({0u, 8u}), words({0u, 8u}), psv, frame, hash, frame};
    constexpr std::array<std::string_view, 7> tags{"SFI0", "ISG1", "OSG1", "PSV0", "STAT", "HASH", "DXIL"};
    Bytes out;
    tag(out, "DXBC");
    for (unsigned i = 1; i <= 16u; ++i)
        out.push_back(static_cast<Byte>(i));
    word(out, 1u);
    word(out, 0u);
    word(out, 7u);
    out.resize(60u, Byte{});
    for (std::size_t i = 0; i < parts.size(); ++i) {
        set_word(out, 32u + 4u * i, static_cast<U32>(out.size()));
        tag(out, tags[i]);
        word(out, static_cast<U32>(parts[i].size()));
        out.insert(out.end(), parts[i].begin(), parts[i].end());
    }
    set_word(out, 24u, static_cast<U32>(out.size()));
    return out;
}
Bytes listing(t::Profile p) {
    const std::string text = "synthetic-listing-L" + std::to_string(p.width) + "-S" + std::to_string(p.stage) + "\n";
    Bytes out;
    tag(out, text);
    return out;
}
struct Fixtures {
    std::array<Bytes, t::count> bodies{}, listings{};
    Fixtures() {
        for (std::size_t i = 0; i < t::count; ++i) {
            bodies[i] = fixture(t::profile_at(i));
            listings[i] = listing(t::profile_at(i));
            need(t::identify(bodies[i]) == synthetic[i].body && t::identify(listings[i]) == synthetic[i].listing,
                 "independent wire oracle");
        }
    }
    t::Inputs views() const noexcept {
        t::Inputs v{};
        for (std::size_t i = 0; i < t::count; ++i)
            v[i] = {t::profile_at(i), bodies[i], listings[i]};
        return v;
    }
};
std::size_t hash_known() {
    struct Vector {
        std::size_t bytes;
        t::Digest strong, native;
    };
    constexpr std::array<Vector, 8> vectors{
        Vector{0u, t::hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
               t::hex("473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813")},
        Vector{1u, t::hex("4a64a107f0cb32536e5bce6c98c393db21cca7f4ea187ba8c4dca8b51d4ea80a"),
               t::hex("f43d881a9f28cb58aba5cbe5380be6e83535e057e7502bec65de4cd3859c16e5")},
        Vector{55u, t::hex("c096925d8ee622ec75c396b1712bcb599952e05c2cd1f3e33032514893edbc83"),
               t::hex("1631b3a8fe86699d9728a5b0bff4ba7960d26580a5a330931987e60d5face547")},
        Vector{56u, t::hex("4e3bd718369bf855312b6fae0e874c697a5c910c0270ebab390f15872a7878a5"),
               t::hex("edfffc7482ca2d64bc2d008f00926bcd4c1a795d9085a65a9f51ef93f57c1c20")},
        Vector{63u, t::hex("e5e8e5e7481532428a3d324d4163fe92fea5f52e85fbe33abfa5aa9235c5addf"),
               t::hex("da759996e00a2dd6083a493015ca171b3e8b3038f93a972e7639b3634c5c786f")},
        Vector{64u, t::hex("f616afd08efb65e91c7fa856fff5e2b991980c5b3fbdffb81f1e4d9dbdb509d7"),
               t::hex("364aee4209998258a22fe8ba47af6444f1faca84f4bdf992a14fa1c1f4702554")},
        Vector{65u, t::hex("8ce44bf6e55d58f6f5fa326e9fa574cf8fd80adcaf299d4b2f93e9b7414a9821"),
               t::hex("e3cefbf1bd27b6eb6a9c86fed64e2abfe9fd1c712123247169f69320acab1815")},
        Vector{4096u, t::hex("12f51875c1545afac5b3bd4b3fd5131a9ed9f50ff248b84b01986d0934716f68"),
               t::hex("567a13467f6df6f3f84d9b38decb33f1d550955a8b7032072b513a02c145d2de")},
    };
    for (const auto& x : vectors) {
        Bytes data(x.bytes);
        for (std::size_t i = 0; i < data.size(); ++i)
            data[i] = static_cast<Byte>((31u * i + 17u) & 255u);
        need(t::hash(data) == x.strong && t::hash(data, true) == x.native, "hash KAT boundary");
    }
    const Bytes abc{'a', 'b', 'c'};
    need(t::hash(abc) == t::hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "FIPS abc");
    Bytes too_large(t::listing_cap + 1u);
    need(!t::identify(too_large), "digest extent");
    return vectors.size() + 1u;
}
t::Snapshot ready(const Fixtures& f) {
    auto admission = t::admit_synthetic(synthetic, f.views(), synthetic_bytes);
    need(admission.status == t::Status::ready && admission.snapshot.has_value(), "synthetic ready");
    return std::move(*admission.snapshot);
}
std::size_t rejected(const Fixtures& f) {
    std::size_t n = 0;
    auto expect = [&](t::Admission x, t::Status e) {
        need(x.status == e && !x.snapshot, "exact admission refusal");
        ++n;
    };
    auto in = f.views();
    expect(t::admit_historical(in), t::Status::extent);
    expect(t::admit_impl(synthetic, in, synthetic_bytes, t::Scope::historical_receipt), t::Status::manifest);
    expect(t::admit_impl(synthetic, in, synthetic_bytes, static_cast<t::Scope>(9)), t::Status::manifest);
    expect(t::admit_synthetic(synthetic, in, t::synthetic_cap + 1u), t::Status::manifest);
    expect(t::admit_synthetic(synthetic, in, synthetic_bytes - 1u), t::Status::extent);
    expect(t::admit_synthetic(synthetic, in, synthetic_bytes + 1u), t::Status::extent);
    in[1].role = in[0].role;
    expect(t::admit_synthetic(synthetic, in, synthetic_bytes), t::Status::role);
    in = f.views();
    in[0].body = in[0].body.first(in[0].body.size() - 1u);
    expect(t::admit_synthetic(synthetic, in, synthetic_bytes), t::Status::extent);
    in = f.views();
    in[0].listing = {};
    expect(t::admit_synthetic(synthetic, in, synthetic_bytes), t::Status::extent);
    in = f.views();
    in[4].body = in[0].body;
    expect(t::admit_synthetic(synthetic, in, synthetic_bytes), t::Status::overlap);
    in = f.views();
    in[0].listing = in[0].body.first(in[0].listing.size());
    expect(t::admit_synthetic(synthetic, in, synthetic_bytes), t::Status::overlap);
    in = f.views();
    in[1].listing = in[0].listing;
    expect(t::admit_synthetic(synthetic, in, synthetic_bytes), t::Status::overlap);
    auto pins = synthetic;
    pins[0].body.strong = {};
    expect(t::admit_synthetic(pins, f.views(), synthetic_bytes), t::Status::manifest);
    pins = synthetic;
    pins[0].body.native[0] ^= 1u;
    expect(t::admit_synthetic(pins, f.views(), synthetic_bytes), t::Status::digest);
    pins = synthetic;
    pins[0].listing.strong[0] ^= 1u;
    expect(t::admit_synthetic(pins, f.views(), synthetic_bytes), t::Status::digest);
    pins = synthetic;
    pins[0].shape.psv_bytes += 4u;
    expect(t::admit_synthetic(pins, f.views(), synthetic_bytes), t::Status::shape);
    in = f.views();
    auto changed = f.bodies[0];
    changed[0] ^= 1u;
    in[0].body = changed;
    expect(t::admit_synthetic(synthetic, in, synthetic_bytes), t::Status::digest);
    auto invalid = synthetic;
    invalid[0].body = *t::identify(changed);
    expect(t::admit_synthetic(invalid, in, synthetic_bytes), t::Status::shape);
    in = f.views();
    changed = f.listings[0];
    changed[0] ^= 1u;
    in[0].listing = changed;
    expect(t::admit_synthetic(synthetic, in, synthetic_bytes), t::Status::digest);
    return n;
}
t::Validation observation(std::size_t i) {
    const auto& p = synthetic[i];
    t::Validation r{};
    r.role = p.role;
    r.body = p.body;
    r.listing = p.listing;
    r.result = p.body;
    r.api_status = 0;
    r.operation_status = 0;
    r.api_known = true;
    r.operation_known = true;
    r.result_known = true;
    r.input_repeat = true;
    r.reflection_known = true;
    r.reflection = t::expected_reflection(p.role);
    return r;
}
std::size_t validation_refusals(const Fixtures& f) {
    std::size_t n = 0;
    for (std::size_t case_id = 0; case_id < 31u; ++case_id) {
        t::Ledger ledger(ready(f));
        auto r = observation(0);
        auto expected = t::Status::reflection;
        switch (case_id) {
        case 0:
            r.role = t::profile_at(1);
            expected = t::Status::order;
            break;
        case 1:
            r.body.native[0] ^= 1u;
            expected = t::Status::order;
            break;
        case 2:
            r.listing.strong[0] ^= 1u;
            expected = t::Status::order;
            break;
        case 3:
            r.input_repeat = false;
            expected = t::Status::repeat;
            break;
        case 4:
            r.api_known = false;
            expected = t::Status::api;
            break;
        case 5:
            r.api_status = 1;
            expected = t::Status::api;
            break;
        case 6:
            r.validator_flags = 1u;
            expected = t::Status::api;
            break;
        case 7:
            r.validator_flags = 2u;
            expected = t::Status::api;
            break;
        case 8:
            r.validator_flags = 4u;
            expected = t::Status::api;
            break;
        case 9:
            r.operation_known = false;
            expected = t::Status::operation;
            break;
        case 10:
            r.operation_status = 1;
            expected = t::Status::operation;
            break;
        case 11:
            r.diagnostic_bytes = 1u;
            expected = t::Status::operation;
            break;
        case 12:
            r.result_known = false;
            expected = t::Status::provider_result;
            break;
        case 13:
            r.result.native[0] ^= 1u;
            expected = t::Status::provider_result;
            break;
        case 14:
            r.result.bytes += 1u;
            expected = t::Status::provider_result;
            break;
        case 15:
            r.reflection_known = false;
            break;
        case 16:
            r.reflection.compute = false;
            break;
        case 17:
            r.reflection.shader_major = 5u;
            break;
        case 18:
            r.reflection.shader_minor = 1u;
            break;
        case 19:
            r.reflection.x = 256u;
            break;
        case 20:
            r.reflection.y = 2u;
            break;
        case 21:
            r.reflection.z = 2u;
            break;
        case 22:
            r.reflection.binding_count += 1u;
            break;
        case 23:
            r.reflection.cbuffer_bytes = 36u;
            break;
        case 24:
            r.reflection.field_count = 7u;
            break;
        case 25:
            r.reflection.bindings[1].name = t::Name::lane_digit;
            break;
        case 26:
            r.reflection.bindings[1].kind = t::Kind::uav;
            break;
        case 27:
            r.reflection.bindings[1].slot = 1u;
            break;
        case 28:
            r.reflection.bindings[1].space = 1u;
            break;
        case 29:
            r.reflection.bindings[1].bind_count = 2u;
            break;
        case 30:
            r.reflection.bindings[1].stride = 8u;
            break;
        default:
            stop("case id");
        }
        need(!ledger.record(r) && ledger.state() == t::LedgerState::hold && ledger.status() == expected &&
                 ledger.accepted() == 0u,
             "typed first hold");
        need(!ledger.record(observation(0)) && ledger.status() == expected && ledger.accepted() == 0u,
             "sticky no successor");
        ++n;
    }
    for (std::size_t i = 0; i < 4u; ++i) {
        t::Ledger ledger(ready(f));
        auto r = observation(0);
        if (i == 0u)
            r.reflection.fields[1].offset = 0u;
        if (i == 1u)
            r.reflection.fields[1].bytes = 8u;
        if (i == 2u)
            r.reflection.fields[1].scalar_uint = false;
        if (i == 3u)
            r.reflection.bindings[14].name = t::Name::rank_values;
        need(!ledger.record(r) && ledger.status() == t::Status::reflection && !ledger.record(observation(0)),
             "extra field refusal");
        ++n;
    }
    t::Ledger sequence(ready(f));
    need(sequence.record(observation(0)) && sequence.accepted() == 1u && !sequence.record(observation(2)) &&
             sequence.status() == t::Status::order && !sequence.record(observation(1)) && sequence.accepted() == 1u,
         "order sticky");
    return n + 1u;
}
std::size_t ownership(Fixtures& f) {
    auto snapshot = ready(f);
    need(snapshot.scope() == t::Scope::synthetic && snapshot.body(0).data() != f.bodies[0].data() &&
             snapshot.listing(0).data() != f.listings[0].data(),
         "owned copy");
    f.bodies[0][0] ^= 1u;
    f.listings[0][0] ^= 1u;
    need(snapshot.repeat(0), "source copy independent");
    f.bodies[0][0] ^= 1u;
    f.listings[0][0] ^= 1u;
    auto moved = std::move(snapshot);
    need(snapshot.scope() == t::Scope::retired && snapshot.body(0).empty() && !snapshot.repeat(0) && moved.repeat(0),
         "move no stale authority");
    moved.retire();
    need(moved.scope() == t::Scope::retired && moved.listing(0).empty() && !moved.pin(0), "known retire");
    t::Ledger ledger(ready(f));
    for (std::size_t i = 0; i < t::count; ++i)
        need(ledger.record(observation(i)), "synthetic row approval");
    need(ledger.state() == t::LedgerState::complete && ledger.accepted() == 8u && ledger.scope() == t::Scope::synthetic,
         "no historical authority");
    need(!ledger.record(observation(0)) && ledger.status() == t::Status::state, "no successor after complete");
    ledger.retire();
    need(ledger.state() == t::LedgerState::retired && ledger.scope() == t::Scope::retired &&
             !ledger.record(observation(0)),
         "retired no successor");
    return 7u;
}
int main() {
    Fixtures f;
    need(t::historical_bytes == 273543u && t::count == 8u, "historical geometry");
    constexpr std::array<U32, 4> counts{7u, 6u, 5u, 15u};
    for (std::size_t i = 0; i < t::count; ++i) {
        const auto r = t::expected_reflection(t::profile_at(i));
        need(t::historical[i].role == t::profile_at(i) && r.binding_count == counts[i % 4u] &&
                 r.binding_count == t::historical[i].shape.binding_count && r.fields[7].offset == 28u,
             "reflection profile geometry");
    }
    const auto kats = hash_known();
    const auto refused = rejected(f);
    const auto typed = validation_refusals(f);
    const auto own = ownership(f);
    need(kats == 9u && refused == 19u && typed == 36u && own == 7u, "control census");
    std::printf("FLITZ_TILE_POSTCOMPILER_R9_A PASS historical_rows=8 historical_bytes=273543 synthetic_rows=8 "
                "synthetic_bytes=4160 hash_kat=%zu admission_refusals=%zu typed_refusals=%zu ownership=%zu native=NO "
                "validator=NO reflection=NO device=NO\n",
                kats, refused, typed, own);
}
