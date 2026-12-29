// Original invented fixed-two FileID/owner-transfer contract; no native APIs.
#include "file_owner.hpp"
#include "fixture.hpp"
#include "owned_v2_sha256.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>

namespace fo = flitz::research::fixed2_file_owner;
namespace fx = fo::fixture;
namespace dig = flitz::research::app_owned_v2::digest;
namespace {
std::uint32_t checks = 0U;
[[noreturn]] void fail(std::string_view label) {
    std::fprintf(stderr,"FIXED2_FILE_OWNER_HOLD %.*s\n",
                 static_cast<int>(label.size()),label.data());
    std::exit(78);
}
void need(bool good, std::string_view label) {
    ++checks;
    if (!good) fail(label);
}

struct Buffer {
    std::array<std::uint8_t, 64U> bytes{};
    std::size_t extent{};
    [[nodiscard]] fo::View view() const noexcept { return {bytes.data(),extent}; }
};
[[nodiscard]] unsigned nibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<unsigned>(c-'0');
    if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c-'a')+10U;
    fail("HEX");
}
[[nodiscard]] Buffer decode_hex(std::string_view s) {
    Buffer out{};
    if ((s.size() & 1U) != 0U || s.size()/2U > out.bytes.size()) fail("HEX_EXTENT");
    out.extent = s.size()/2U;
    for (std::size_t i = 0U; i < out.extent; ++i)
        out.bytes[i] = static_cast<std::uint8_t>((nibble(s[2U*i])<<4U) | nibble(s[2U*i+1U]));
    return out;
}
struct BundleOwner {
    Buffer id, standard, attribute;
    explicit BundleOwner(fx::HexBundle raw)
        : id(decode_hex(raw.id)), standard(decode_hex(raw.standard)),
          attribute(decode_hex(raw.attribute)) {}
    [[nodiscard]] fo::Bundle view() const noexcept {
        return {id.view(),standard.view(),attribute.view()};
    }
};

class Fake final : public fo::Ops {
public:
    explicit Fake(fx::Fault fault) noexcept : fault_(fault) {}
    [[nodiscard]] fo::Scope scope() const noexcept {
        const bool root = fault_ == fx::Fault::root_close_2 ||
                          fault_ == fx::Fault::root_close_0 ||
                          fault_ == fx::Fault::root_query_unknown;
        return {fault_ != fx::Fault::gate, root,
                fault_ != fx::Fault::pretransfer_refused &&
                fault_ != fx::Fault::raw_close_unknown};
    }
    fo::Raw open(bool root) noexcept override {
        event('O');
        if (root != scope().root) good_ = false;
        if (fault_ == fx::Fault::open_invalid) return {true,fo::invalid_handle};
        if (fault_ == fx::Fault::open_zero) return {true,0U};
        if (fault_ == fx::Fault::open_unknown) return {false,raw_token};
        return {true,raw_token};
    }
    fo::Handoff safe(std::uint64_t raw, bool owns_handle) noexcept override {
        event('H');
        if (raw != raw_token || !owns_handle || scope().root) good_ = false;
        if (fault_ == fx::Fault::safe_ctor_unknown) return {false,safe_token,raw_token};
        if (fault_ == fx::Fault::safe_ctor_wrong) return {true,safe_token,raw_token+1U};
        return {true,safe_token,raw_token};
    }
    fo::Handoff stream(std::uint64_t token) noexcept override {
        event('S');
        if (token != safe_token || scope().root) good_ = false;
        if (fault_ == fx::Fault::stream_ctor_unknown) return {false,stream_token,safe_token};
        if (fault_ == fx::Fault::stream_wrong) return {true,stream_token,safe_token+1U};
        return {true,stream_token,safe_token};
    }
    fo::Boolean addref(std::uint64_t token) noexcept override {
        event('+');
        if (token != safe_token || scope().root) good_ = false;
        if (fault_ == fx::Fault::addref_false) return {true,false};
        if (fault_ == fx::Fault::addref_unknown_false) return {false,false};
        if (fault_ == fx::Fault::addref_unknown_true) return {false,true};
        return {true,true};
    }
    fo::Raw dangerous(std::uint64_t token) noexcept override {
        event('G');
        if (token != safe_token || scope().root) good_ = false;
        return {true,fault_ == fx::Fault::raw_mismatch ? raw_token+1U : raw_token};
    }
    fo::Boolean query(std::uint64_t raw, bool root) noexcept override {
        event('Q');
        if (raw != raw_token || root != scope().root) good_ = false;
        if (fault_ == fx::Fault::query_unknown || fault_ == fx::Fault::root_query_unknown)
            return {false,false};
        if (fault_ == fx::Fault::query_refused) return {true,false};
        return {true,true};
    }
    fo::Repeat repeat(std::uint64_t raw, bool root) noexcept override {
        event('R');
        if (raw != raw_token || root != scope().root) good_ = false;
        if (fault_ == fx::Fault::repeat_unknown) return {false,true,true};
        if (fault_ == fx::Fault::same_held_id_contradiction) return {true,false,true};
        if (fault_ == fx::Fault::repeat_changed) return {true,true,false};
        return {true,true,true};
    }
    fo::Natural release(std::uint64_t token) noexcept override {
        event('-');
        if (token != safe_token || released_ || scope().root) good_ = false;
        released_ = true;
        return {fault_ != fx::Fault::ref_release_unknown};
    }
    fo::Dispose dispose(std::uint64_t stream_arg, std::uint64_t safe_arg) noexcept override {
        event('D');
        if (stream_arg != stream_token || safe_arg != safe_token || disposed_ ||
            !released_ || scope().root) good_ = false;
        disposed_ = true;
        if (fault_ == fx::Fault::dispose_unknown) return {false,false};
        if (fault_ == fx::Fault::dispose_not_closed) return {true,false};
        return {true,true};
    }
    fo::RawClose close_raw(std::uint64_t raw) noexcept override {
        event('X');
        if (raw != raw_token || raw_closed_ || (!scope().root && scope().pretransfer))
            good_ = false;
        raw_closed_ = true;
        if (fault_ == fx::Fault::raw_close_unknown) return {false,0};
        if (fault_ == fx::Fault::root_close_0) return {true,0};
        return {true,2}; // nonzero BOOL, not a requirement for exactly one.
    }
    [[nodiscard]] bool okay() const noexcept { return good_; }
    [[nodiscard]] std::string_view trace() const noexcept { return {trace_.data(),used_}; }
    [[nodiscard]] std::uint32_t events() const noexcept { return events_; }
private:
    static constexpr std::uint64_t raw_token = 41U, safe_token = 72U, stream_token = 93U;
    void append(char c) noexcept {
        if (used_ >= trace_.size()) { good_ = false; return; }
        trace_[used_++] = c;
    }
    void event(char c) noexcept {
        ++events_;
        if (used_ != 0U) append(' ');
        append(c);
    }
    fx::Fault fault_;
    std::array<char,128U> trace_{};
    std::size_t used_{};
    std::uint32_t events_{};
    bool good_{true}, released_{}, disposed_{}, raw_closed_{};
};
void simple_row(std::string& row, std::string_view label, std::string_view kind,
                fo::Shape status) {
    row += "{\"name\":\""; row += label; row += "\",\"kind\":\""; row += kind;
    row += "\",\"expected\":\""; row += fo::name(status); row += "\"}\n";
}
void life_row(std::string& row, std::string_view label, fo::Receipt r, std::string_view trace) {
    row += "{\"name\":\""; row += label; row += "\",\"kind\":\"lifecycle\",\"expected\":{\"status\":\"";
    row += fo::name(r.status); row += "\",\"trace\":\""; row += trace;
    row += "\",\"held\":"; row += r.held ? "true" : "false";
    row += ",\"rawOwner\":\""; row += fo::name(r.raw_owner);
    row += "\",\"safeOwner\":\""; row += fo::name(r.safe_owner);
    row += "\",\"ref\":\""; row += fo::name(r.ref);
    row += "\",\"closeRaw\":"; row += std::to_string(r.close_raw);
    row += ",\"managedDispose\":"; row += std::to_string(r.managed_dispose);
    row += "}}\n";
}
[[nodiscard]] std::string hex(const dig::Digest& input) {
    constexpr std::string_view alphabet = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (std::byte b : input) {
        const auto v = std::to_integer<unsigned>(b);
        out += alphabet[v>>4U]; out += alphabet[v&15U];
    }
    return out;
}
} // namespace

int main() {
    static_assert(!std::is_copy_constructible_v<fo::Graph>);
    static_assert(!std::is_move_constructible_v<fo::Graph>);
    std::string rows;
    rows.reserve(8631U);
    for (const fx::GeometryCase& c : fx::geometry) {
        const BundleOwner raw(c.raw);
        const auto r = fo::parse(raw.view(),c.root);
        need(fo::name(r.status) == c.expected && r.valid == c.valid &&
             r.facts == c.facts,c.name);
        simple_row(rows,c.name,"geometry",r.status);
    }
    for (const fx::PairCase& c : fx::pairs) {
        const BundleOwner first(c.first), again(c.again);
        const auto r = fo::compare(first.view(),again.view(),false);
        need(fo::name(r) == c.expected,c.name);
        simple_row(rows,c.name,"pair",r);
    }
    for (const fx::CohortCase& c : fx::cohorts) {
        const auto r = fo::cohort(std::span<const fo::RoleIdentity>{c.rows.data(),c.count});
        need(fo::name(r) == c.expected,c.name);
        simple_row(rows,c.name,"cohort",r);
    }
    std::uint32_t held = 0U, raw_closed = 0U, managed_closed = 0U;
    for (const fx::LifeCase& c : fx::lifecycle) {
        fo::Graph graph;
        Fake fake(c.fault);
        const auto r = graph.run(fake.scope(),fake);
        const auto& e = c.expected;
        need(fake.okay(),c.name);
        need(fo::name(r.status) == e.status && r.held == e.held &&
             fo::name(r.raw_owner) == e.raw_owner && fo::name(r.safe_owner) == e.safe_owner &&
             fo::name(r.ref) == e.ref && r.close_raw == e.close_raw &&
             r.managed_dispose == e.managed_dispose,c.name);
        need(fake.trace() == e.trace,c.name);
        const auto calls = fake.events();
        need(graph.run(fake.scope(),fake) == r && fake.events() == calls &&
             fake.trace() == e.trace,c.name);
        if (r.held) ++held;
        raw_closed += r.close_raw; managed_closed += r.managed_dispose;
        life_row(rows,c.name,r,fake.trace());
    }
    const auto sha = dig::sha256(std::as_bytes(std::span<const char>{rows.data(),rows.size()}));
    need(rows.size() == 8631U && sha.has_value() &&
         hex(*sha) == "7ccc5ea57dc58ed5f2cee33f1728e9dbd3bfe24469d5dce109a1a694af6e6dcf","ROWS");
    need(fx::geometry.size() == 27U && fx::pairs.size() == 11U && fx::cohorts.size() == 6U &&
         fx::lifecycle.size() == 26U && held == 19U && raw_closed == 2U &&
         managed_closed == 3U,"TOTALS");
    std::printf("RAM_FIXED2_FILE_OWNER_FAKE_R0 geometry=%zu pairs=%zu cohorts=%zu lifecycle=%zu "
                "held=%u rawKnown=%u managedKnown=%u checks=%u rowBytes=%zu rowSha=%s "
                "native=NO fileid=INVENTED stock=NO loader=NO trust=NO\n",
                fx::geometry.size(),fx::pairs.size(),fx::cohorts.size(),fx::lifecycle.size(),
                held,raw_closed,managed_closed,checks,rows.size(),hex(*sha).c_str());
}
