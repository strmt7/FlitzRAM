// Original CR-JS standalone synthetic exact work/byte and cold controls.
// No full CR frame, nonblind development data, natural, product or device.
#include "cr_joint_schedule_oracle.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
namespace js = flitz::research::cr_joint_schedule;
namespace ox = flitz::research::cr_joint_schedule::oracle;
using js::Bytes;
using js::Fault;
using js::Geometry;
using js::Work;
void check(bool good) {
    if (!good)
        throw std::runtime_error("CR-JS synthetic fixture mismatch");
}
struct Kat {
    std::string_view id;
    std::size_t n, c, literal;
    std::uint32_t bits;
    std::string_view hex;
    Work work;
};
constexpr std::array<Kat, 7U> kats{
    {{"one-overlap", 9U, 1U, 1U, 43U, "992000000000", {3U, 9U, 6U, 3U, {5U, 4U, 0U}, {0U, 0U, 0U, 0U}, 1U, 85U, 128U}},
     {"zero-run",
      20U,
      2U,
      5U,
      52U,
      "a4e3c000000000",
      {5U, 17U, 11U, 6U, {5U, 4U, 9U}, {0U, 0U, 0U, 0U}, 3U, 85U, 170U}},
     {"max-run",
      65536U,
      1U,
      65532U,
      68U,
      "8ffff1a31000000000",
      {3U, 35U, 19U, 16U, {4U, 22U, 8U}, {0U, 0U, 0U, 0U}, 3U, 85U, 170U}},
     {"max-match",
      65536U,
      1U,
      1U,
      69U,
      "9fffdfff0800000000",
      {3U, 35U, 19U, 16U, {6U, 29U, 0U}, {0U, 0U, 0U, 0U}, 1U, 85U, 128U}},
     {"max-count",
      65536U,
      16383U,
      4U,
      254U,
      "8000000000000000000000000000000000000000000000000000fbe400000000",
      {32767U, 32773U, 32770U, 3U, {209U, 6U, 5U}, {62U, 62U, 62U, 62U}, 5U, 85U, 255U}},
     {"alternating",
      24551U,
      256U,
      7271U,
      3239U,
      "c14cf799eef0e981495278f0bcc2282a44a7c3c47420cc6a3d9325debf701213c28247dac7f9f53cd85c8d1ccc22c36843f220389c8e1ef2"
      "1755be3c803430a7b823182df810dc614d5a50ea977f00ed9e35dab0edb5ecd40e57ae3406c95fdf8cf04ad42392a7f21c5748e38e41a805"
      "a5e172837c9d248233d23a4c8b31f05a8c663d0496db463db1e4d48f8ea39cc64b5941902a50b0bd3b4b9f4e58defbee571b0138fdd486c0"
      "dd6d7991fbd6b8dde1f8158c72547a010be7c48d8dd23c139f082d0cbbcb3df1400e99157167c2ef12cb58b1ad871066b1dc20d5b48d0edd"
      "5ed4d38f2bce4615395f3f407bbc8d20298c94819f38a9a5e222506bb0527f3a37361344955a5b76d96dee19028d5b08c229cd7b5b776f65"
      "c2cff3b59a884b5566ee456cbbbb1f2aab2dbe90d06ae51fda42c58d7f874fe211a630eca0485dec57d92152bddbafee179953de80e6386a"
      "aee080d6fe2ef9183f104e8718c499734524e73fbc3e10f14b5a5d134218859de71519ba0921b96f4b55a915869015455a28c8f7cced2a9e"
      "433fd9530cf91d7c5000000000",
      {513U, 5023U, 2768U, 2255U, {909U, 850U, 1446U}, {0U, 0U, 0U, 0U}, 8U, 5U, 247U}},
     {"powers",
      8223U,
      13U,
      4086U,
      298U,
      "83d4dc8541b3995fa4fed0973f729c5201eb9c9e8bae5c8f6d527fd5449c7718b64000000000",
      {27U, 297U, 162U, 135U, {70U, 51U, 143U}, {0U, 0U, 0U, 0U}, 9U, 41U, 200U}}}};
struct Raw {
    Geometry g;
    Bytes control, length;
};
Raw inputs(std::size_t ordinal) {
    std::vector<std::uint32_t> runs, qs;
    switch (ordinal) {
    case 0U:
        runs = {1U, 0U};
        qs = {4U};
        break;
    case 1U:
        runs = {2U, 0U, 3U};
        qs = {0U, 7U};
        break;
    case 2U:
        runs = {1U, 65531U};
        qs = {0U};
        break;
    case 3U:
        runs = {1U, 0U};
        qs = {65531U};
        break;
    case 4U:
        runs.resize(16384U);
        runs.front() = 1U;
        runs.back() = 3U;
        qs.resize(16383U);
        break;
    case 5U:
        runs.push_back(3U);
        for (std::uint32_t i = 0U; i < 256U; ++i) {
            runs.push_back(i % 11U == 0U ? 0U : (i * 17U) % 64U);
            qs.push_back((i * 31U) % 128U);
        }
        break;
    case 6U:
        runs = {1U, 0U, 1U, 2U, 3U, 7U, 15U, 31U, 63U, 127U, 255U, 511U, 1023U, 2047U};
        qs = {0U, 1U, 2U, 3U, 7U, 15U, 31U, 63U, 127U, 255U, 511U, 1023U, 2047U};
        break;
    default:
        throw std::runtime_error("fixed fixture ordinal");
    }
    check(runs.size() == qs.size() + 1U);
    Raw r{};
    r.g.count = qs.size();
    for (auto v : runs) {
        r.g.n += v;
        r.g.literals += v;
        do {
            const auto part = v % 128U;
            v /= 128U;
            r.control.push_back(static_cast<std::byte>(part + (v ? 128U : 0U)));
        } while (v);
    }
    r.length.resize(2U * qs.size());
    for (std::size_t i = 0U; i < qs.size(); ++i) {
        const auto v = qs[i];
        r.g.n += 4U + v;
        r.length[i] = static_cast<std::byte>(v % 256U);
        r.length[qs.size() + i] = static_cast<std::byte>(v / 256U);
    }
    return r;
}
unsigned nibble(char c) {
    check((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    return c <= '9' ? static_cast<unsigned>(c - '0') : 10U + static_cast<unsigned>(c - 'a');
}
Bytes from_hex(std::string_view x) {
    check(x.size() % 2U == 0U);
    Bytes out(x.size() / 2U);
    for (std::size_t i = 0U; i < out.size(); ++i)
        out[i] = static_cast<std::byte>(16U * nibble(x[2U * i]) + nibble(x[2U * i + 1U]));
    return out;
}
template <class F> void refuse(F f, Fault why) {
    bool seen = false;
    try {
        f();
    } catch (const js::Refusal& error) {
        check(error.why() == why);
        seen = true;
    }
    check(seen);
}
template <class F, class G> void paired(F a, G b, Fault why, std::size_t& count) {
    refuse(a, why);
    refuse(b, why);
    ++count;
}
void exhaustive_integers() {
    for (std::uint32_t v = 0U; v <= 65536U; ++v) {
        std::array<bool, 32U> a{}, b{};
        std::size_t na = 0U, nb = 0U;
        const auto wa = js::detail::emit_integer(v, [&](bool, unsigned, unsigned, bool bit) {
            check(na < a.size());
            a[na++] = bit;
        });
        const auto wb = ox::independent::integer_write(v, [&](bool, unsigned, unsigned, bool bit) {
            check(nb < b.size());
            b[nb++] = bit;
        });
        check(wa == wb && na == nb && a == b && na == (wa == 16U ? 32U : 2U * wa + 1U));
        std::size_t pa = 0U, pb = 0U;
        const auto x = js::detail::take_integer([&](bool, unsigned, unsigned) {
            check(pa < na);
            return b[pa++];
        });
        const auto y = ox::independent::integer_read([&](bool, unsigned, unsigned) {
            check(pb < nb);
            return a[pb++];
        });
        check(x == y && x.first == v && x.second == wa && pa == na && pb == nb);
        if (v == 65536U) {
            check(wa == 16U && na == 32U && a.back());
            for (std::size_t i = 0U; i < 16U; ++i)
                check(a[i]);
            for (std::size_t i = 16U; i < 31U; ++i)
                check(!a[i]);
        }
    }
}
}  // namespace

int main() {
    try {
        exhaustive_integers();
        std::size_t logical = 0U, control_total = 0U, length_total = 0U, payload_total = 0U, refused = 0U,
                    count_only = 0U;
        for (std::size_t k = 0U; k < kats.size(); ++k) {
            const auto& expected = kats[k];
            const auto raw = inputs(k);
            check(raw.g.n == expected.n && raw.g.count == expected.c && raw.g.literals == expected.literal);
            const auto body = from_hex(expected.hex);
            const auto a = js::encode(raw.g, raw.control, raw.length, body.size(), js::named_bytes);
            const auto b = ox::encode(raw.g, raw.control, raw.length, body.size(), js::named_bytes);
            check(a.retained && b.retained && a.bits == expected.bits && b.bits == expected.bits && a.payload == body &&
                  b.payload == body && a.work == expected.work && b.work == expected.work);
            const auto x = js::decode(raw.g, b.payload, b.bits, js::named_bytes);
            const auto y = ox::decode(raw.g, a.payload, a.bits, js::named_bytes);
            check(x.control == raw.control && x.length == raw.length && y.control == raw.control &&
                  y.length == raw.length && x.work == expected.work && y.work == expected.work);
            for (const auto cap : {std::size_t{0U}, body.size() - 1U}) {
                const auto p = js::encode(raw.g, raw.control, raw.length, cap, js::named_bytes);
                const auto q = ox::encode(raw.g, raw.control, raw.length, cap, js::named_bytes);
                check(!p.retained && !q.retained && p.payload.empty() && q.payload.empty() && p.bits == a.bits &&
                      q.bits == a.bits && p.work == a.work && q.work == a.work && p.payload.capacity() <= cap &&
                      q.payload.capacity() <= cap);
                ++count_only;
            }
            auto dirty = body;
            dirty.back() |= std::byte{1U};
            paired([&] { (void)js::decode(raw.g, dirty, a.bits, js::named_bytes); },
                   [&] { (void)ox::decode(raw.g, dirty, a.bits, js::named_bytes); }, Fault::bits, refused);
            logical += raw.g.n;
            control_total += raw.control.size();
            length_total += raw.length.size();
            payload_total += body.size();
        }
        const auto emit = [](bool, unsigned, unsigned, bool) {};
        paired([&] { (void)js::detail::emit_integer(65537U, emit); },
               [&] { (void)ox::independent::integer_write(65537U, emit); }, Fault::geometry, refused);
        {
            // 16 continuation ones, 16 low bits spelling 2: u=65538, reject.
            std::array<bool, 32U> malformed{};
            for (std::size_t i = 0U; i < 16U; ++i)
                malformed[i] = true;
            malformed[30U] = true;
            auto p = std::size_t{0U}, q = std::size_t{0U};
            paired(
                [&] {
                    (void)js::detail::take_integer([&](bool, unsigned, unsigned) {
                        check(p < malformed.size());
                        return malformed[p++];
                    });
                },
                [&] {
                    (void)ox::independent::integer_read([&](bool, unsigned, unsigned) {
                        check(q < malformed.size());
                        return malformed[q++];
                    });
                },
                Fault::geometry, refused);
        }
        const auto r = inputs(0U);
        const auto wire = from_hex(kats[0U].hex);
        auto refuse_raw = [&](Geometry g, const Bytes& control, const Bytes& length, std::size_t cap,
                              std::size_t budget, Fault f) {
            paired([&] { (void)js::encode(g, control, length, cap, budget); },
                   [&] { (void)ox::encode(g, control, length, cap, budget); }, f, refused);
        };
        refuse_raw({0U, 1U, 1U}, r.control, r.length, 32U, js::named_bytes, Fault::geometry);
        refuse_raw({9U, 0U, 1U}, r.control, r.length, 32U, js::named_bytes, Fault::geometry);
        refuse_raw({9U, 3U, 1U}, r.control, r.length, 32U, js::named_bytes, Fault::geometry);
        refuse_raw({9U, 1U, 0U}, r.control, r.length, 32U, js::named_bytes, Fault::geometry);
        refuse_raw({9U, 1U, std::numeric_limits<std::size_t>::max()}, r.control, r.length, 32U, js::named_bytes,
                   Fault::geometry);
        refuse_raw({65536U, 16384U, 1U}, r.control, r.length, 32U, js::named_bytes, Fault::geometry);
        refuse_raw(r.g, Bytes{std::byte{0x81U}, std::byte{0U}, std::byte{0U}}, r.length, 32U, js::named_bytes,
                   Fault::control);
        refuse_raw(r.g, Bytes{std::byte{0x81U}, std::byte{0x80U}, std::byte{0x80U}}, r.length, 32U, js::named_bytes,
                   Fault::control);
        refuse_raw(r.g, Bytes{std::byte{1U}, std::byte{0U}, std::byte{0U}}, r.length, 32U, js::named_bytes,
                   Fault::coverage);
        refuse_raw(r.g, Bytes{std::byte{0U}, std::byte{1U}}, r.length, 32U, js::named_bytes, Fault::coverage);
        refuse_raw(r.g, r.control, Bytes{std::byte{0U}}, 32U, js::named_bytes, Fault::geometry);
        refuse_raw(r.g, r.control, Bytes{std::byte{255U}, std::byte{255U}}, 32U, js::named_bytes, Fault::coverage);
        refuse_raw(r.g, r.control, r.length, js::max_n + 1U, js::named_bytes, Fault::budget);
        refuse_raw(r.g, r.control, r.length, 32U, js::named_bytes - 1U, Fault::budget);
        paired([&] { (void)js::decode(r.g, wire, 33U, js::named_bytes); },
               [&] { (void)ox::decode(r.g, wire, 33U, js::named_bytes); }, Fault::bits, refused);
        paired([&] { (void)js::decode(r.g, wire, 1000U, js::named_bytes); },
               [&] { (void)ox::decode(r.g, wire, 1000U, js::named_bytes); }, Fault::bits, refused);
        paired([&] { (void)js::decode({9U, 1U, 2U}, wire, kats[0U].bits, js::named_bytes); },
               [&] { (void)ox::decode({9U, 1U, 2U}, wire, kats[0U].bits, js::named_bytes); }, Fault::coverage, refused);
        const std::atomic_bool stop{true};
        paired([&] { (void)js::encode(r.g, r.control, r.length, 32U, js::named_bytes, &stop); },
               [&] { (void)ox::encode(r.g, r.control, r.length, 32U, js::named_bytes, &stop); }, Fault::cancelled,
               refused);
        paired([&] { (void)js::decode(r.g, wire, kats[0U].bits, js::named_bytes, &stop); },
               [&] { (void)ox::decode(r.g, wire, kats[0U].bits, js::named_bytes, &stop); }, Fault::cancelled, refused);
        std::printf("CR_JS_SCHEDULE_OK cases=7 integer_bijections=65537 logical=%zu control=%zu length=%zu "
                    "payload=%zu count_only=%zu paired_refused=%zu model=%zu named=%zu cold=YES independent=YES "
                    "frame=NO development=NO natural=NO device=NO\n",
                    logical, control_total, length_total, payload_total, count_only, refused, js::model_bytes,
                    js::named_bytes);
        return 0;
    } catch (...) {
        std::fprintf(stderr, "CR_JS_SCHEDULE_HOLD\n");
        return 78;
    }
}
