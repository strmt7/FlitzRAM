// Original synchronous fake transport. Only the exact frozen fault table
// drives invented returned facts; it does not supply graph decisions.
#pragma once
#include "fixed7_graph.hpp"
#include "fixed7_fixture_shapes.hpp"
#include "fixed7_fixture_composition.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace flitz::research::fixed7_bridge::fixture {
struct Event {
    std::array<char,12U> text{};
    std::size_t extent{};
    void add(char item) noexcept {
        if (extent < text.size()) text[extent++] = item;
    }
    [[nodiscard]] std::string_view view() const noexcept { return {text.data(),extent}; }
};
[[nodiscard]] constexpr char phase_letter(Phase phase) noexcept {
    switch (phase) {
    case Phase::initial: return 'I';
    case Phase::named: return 'N';
    case Phase::final: return 'F';
    }
    return '?';
}
[[nodiscard]] Event event(std::string_view prefix) noexcept {
    Event out{};
    for (const char c : prefix) out.add(c);
    return out;
}
[[nodiscard]] Event event(char prefix, Role role) noexcept {
    Event out{};
    out.add(prefix); out.add(':'); out.add(phase_letter(role.phase));
    out.add(static_cast<char>('0'+role.ordinal));
    return out;
}
[[nodiscard]] Event record_event(Role role, RecordClass kind) noexcept {
    auto out = event('Q',role); out.add(':');
    switch (kind) {
    case RecordClass::id: out.add('1'); out.add('8'); break;
    case RecordClass::standard: out.add('1'); break;
    case RecordClass::attribute: out.add('9'); break;
    }
    return out;
}
[[nodiscard]] Event reading_event(Role role, std::uint8_t pass) noexcept {
    auto out = event("R:"); out.add(static_cast<char>('0'+role.ordinal));
    out.add(':'); out.add(static_cast<char>('0'+pass)); return out;
}
[[nodiscard]] constexpr std::uint8_t nibble(char value) noexcept {
    return static_cast<std::uint8_t>(value >= 'a' ? value-'a'+10 : value-'0');
}
[[nodiscard]] constexpr std::uint8_t byte_of(std::string_view text, std::size_t at) noexcept {
    return static_cast<std::uint8_t>(nibble(text[at*2U])*16U+nibble(text[at*2U+1U]));
}
template<class Range>
void put(Range& into, std::size_t at, std::uint64_t value, std::size_t width) noexcept {
    for (std::size_t i = 0U; i < width; ++i)
        into[at+i] = static_cast<std::uint8_t>((value>>(8U*i))&255U);
}
class Fake final : public Ops {
public:
    explicit Fake(const Case& plan) noexcept : plan_(plan) {}
    [[nodiscard]] bool exact() const noexcept {
        if (invalid_) return false;
        for (std::size_t i=0U; i<plan_.count; ++i)
            if (!used_[i]) return false;
        return true;
    }
    [[nodiscard]] std::span<const Event> trace() const noexcept {
        return {events_.data(),event_count_};
    }
    fo::Boolean gate(bool final) noexcept override {
        const auto f=note(event(final ? "G1" : "G0"));
        require(f==FaultKind::none || f==FaultKind::known);
        return {true,f!=FaultKind::known};
    }
    fo::Raw scratch_alloc(std::size_t extent) noexcept override {
        require(extent==24U && !scratch_);
        const auto f=note(event("S"));
        require(f==FaultKind::none || f==FaultKind::unknown);
        scratch_=true;
        return {f==FaultKind::none,700U};
    }
    fo::Natural scratch_free(std::uint64_t token) noexcept override {
        require(token==700U && scratch_);
        const auto f=note(event("E"));
        require(f==FaultKind::none || f==FaultKind::unknown);
        if (f==FaultKind::none) scratch_=false;
        return {f==FaultKind::none};
    }
    fo::Raw open(Role role) noexcept override {
        require(role.phase!=Phase::final && role.ordinal<5U && scratch_);
        const auto index=slot_index(role);
        require(index<opened_.size() && !opened_[index]);
        if (index>=opened_.size()) return {};
        const auto f=note(event('O',role));
        if (f==FaultKind::invalid) return {true,fo::invalid_handle};
        if (f==FaultKind::zero) return {true,0U};
        if (f==FaultKind::alias) return {true,100U};
        require(f==FaultKind::none || f==FaultKind::unknown);
        opened_[index]=true;
        return {f==FaultKind::none,raw_for(role)};
    }
    fo::Boolean pretransfer(Role role,std::uint64_t raw) noexcept override {
        require(role.original() && !role.root() && raw==raw_for(role) && owns_raw(role));
        const auto f=note(event('X',role));
        require(f==FaultKind::none || f==FaultKind::known);
        return {true,f!=FaultKind::known};
    }
    fo::Handoff safe(Role role,std::uint64_t raw,bool owns) noexcept override {
        require(role.original() && !role.root() && raw==raw_for(role) && owns && owns_raw(role));
        const auto i=static_cast<std::size_t>(role.ordinal);
        if(i>=safe_.size()) return {};
        require(!safe_[i] && !transferred_[i]);
        const auto f=note(event('H',role));
        require(f==FaultKind::none || f==FaultKind::unknown || f==FaultKind::wrong);
        if(f==FaultKind::none) { transferred_[i]=true; safe_[i]=true; }
        return {f!=FaultKind::unknown,safe_for(role),raw+(f==FaultKind::wrong?1U:0U)};
    }
    fo::Handoff stream(Role role,std::uint64_t token) noexcept override {
        const auto i=static_cast<std::size_t>(role.ordinal);
        if(i>=safe_.size()) { require(false); return {}; }
        require(safe_[i] && !stream_[i] && token==safe_for(role));
        const auto f=note(event('T',role));
        require(f==FaultKind::none || f==FaultKind::unknown || f==FaultKind::wrong);
        if(f==FaultKind::none) stream_[i]=true;
        return {f!=FaultKind::unknown,stream_for(role),token+(f==FaultKind::wrong?1U:0U)};
    }
    fo::Boolean addref(Role role,std::uint64_t token) noexcept override {
        const auto i=static_cast<std::size_t>(role.ordinal);
        if(i>=safe_.size()) { require(false); return {}; }
        require(safe_[i] && stream_[i] && !ref_[i] && token==safe_for(role));
        const auto f=note(event('+',role));
        require(f==FaultKind::none || f==FaultKind::unknown || f==FaultKind::false_value);
        if(f==FaultKind::none) ref_[i]=true;
        return {f!=FaultKind::unknown,f==FaultKind::none};
    }
    fo::Raw dangerous(Role role,std::uint64_t token) noexcept override {
        const auto i=static_cast<std::size_t>(role.ordinal);
        if(i>=safe_.size()) { require(false); return {}; }
        require(safe_[i] && ref_[i] && token==safe_for(role));
        const auto f=note(event('B',role));
        require(f==FaultKind::none || f==FaultKind::wrong);
        return {true,raw_for(role)+(f==FaultKind::wrong?1U:0U)};
    }
    RecordCall record(Role role,std::uint64_t raw,std::uint64_t scratch,
                      RecordClass kind,std::size_t extent) noexcept override {
        require(scratch_ && scratch==700U && raw==raw_for(role) && owns_raw(role));
        require(extent==record_extent(kind));
        const auto f=note(record_event(role,kind));
        require(f==FaultKind::none || f==FaultKind::known || f==FaultKind::unknown);
        RecordCall out{f!=FaultKind::unknown,true,f==FaultKind::known?0:1,extent,{}};
        const auto mutation=peek(event('K',role));
        if(kind==RecordClass::id) {
            put(out.bytes,0U,0x1122334455667788ULL+(mutation==FaultKind::volume?1U:0U),8U);
            out.bytes[8U]=static_cast<std::uint8_t>(
                mutation==FaultKind::alias ? 1U : role.ordinal+1U+
                (mutation==FaultKind::identity?10U:0U));
            out.bytes[23U]=17U;
        } else if (kind==RecordClass::standard) {
            const auto n=extent_for(role);
            put(out.bytes,0U,n,8U); put(out.bytes,8U,n,8U);
            put(out.bytes,16U,role.ordinal==4U?2U:1U,4U);
            out.bytes[20U]=mutation==FaultKind::shape?1U:0U;
            out.bytes[21U]=role.root()?1U:0U;
        } else if (kind==RecordClass::attribute) {
            put(out.bytes,0U,role.root()?16U:128U,4U);
        } else require(false);
        return out;
    }
    void observe(LogicalEvent kind,Role role) noexcept override {
        const auto f=note(event(kind==LogicalEvent::typed_join?'K':'P',role));
        if(kind==LogicalEvent::typed_join)
            require(f==FaultKind::none || f==FaultKind::shape || f==FaultKind::volume ||
                    f==FaultKind::alias || f==FaultKind::identity);
        else require(f==FaultKind::none || f==FaultKind::shape || f==FaultKind::changed);
    }
    DescriptorCall descriptor(Role role,std::uint64_t raw,std::uint32_t object,
                              std::uint32_t info) noexcept override {
        require(!descriptor_active_ && raw==raw_for(role) && owns_raw(role) &&
                object==1U && info==7U);
        const auto f=note(event('A',role));
        descriptor_token_=1000U+descriptor_attempt_++;
        active_role_=role;
        if(f==FaultKind::error_null) return {true,true,5U,0U};
        if(f==FaultKind::success_null) return {true,true,0U,0U};
        require(f==FaultKind::none || f==FaultKind::error_pointer || f==FaultKind::unknown);
        descriptor_active_=true;
        return {f!=FaultKind::unknown,true,f==FaultKind::error_pointer?5U:0U,descriptor_token_};
    }
    fo::Boolean descriptor_valid(Role role,std::uint64_t token) noexcept override {
        descriptor_check(role,token);
        const auto f=note(event('V',role));
        require(f==FaultKind::none || f==FaultKind::invalid || f==FaultKind::unknown);
        return {f!=FaultKind::unknown,f!=FaultKind::invalid};
    }
    LengthCall descriptor_length(Role role,std::uint64_t token) noexcept override {
        descriptor_check(role,token);
        const auto f=note(event('L',role));
        require(f==FaultKind::none || f==FaultKind::short_read || f==FaultKind::large ||
                f==FaultKind::unknown);
        const auto n=f==FaultKind::short_read?19U:(f==FaultKind::large?65537U:116U);
        return {f!=FaultKind::unknown,true,n};
    }
    CopyCall descriptor_copy(Role role,std::uint64_t token,
                             std::span<std::uint8_t> output) noexcept override {
        descriptor_check(role,token);
        require(output.size()==116U);
        const auto f=note(event('C',role));
        require(f==FaultKind::none || f==FaultKind::unknown);
        if(output.size()!=116U) return {};
        for(std::size_t i=0U;i<output.size();++i)
            output[i]=byte_of(acl_cases[0U].hex,i);
        const auto mutation=peek(event('P',role));
        if(mutation==FaultKind::shape) output[0U]=2U;
        if(mutation==FaultKind::changed) output[80U]=0x88U;
        return {f==FaultKind::none,true,output.size()};
    }
    fo::Raw descriptor_free(Role role,std::uint64_t token) noexcept override {
        descriptor_check(role,token);
        const auto f=note(event('F',role));
        require(f==FaultKind::none || f==FaultKind::nonzero || f==FaultKind::unknown);
        if(f==FaultKind::none) descriptor_active_=false;
        return {f!=FaultKind::unknown,f==FaultKind::none?0U:token};
    }
    fo::Boolean begin_read(Role role,std::uint8_t pass,std::uint64_t token,
                           std::uint64_t extent) noexcept override {
        require(!read_active_ && role.original() && !role.root() && owns_raw(role) &&
                token==stream_for(role) && extent==extent_for(role) && pass<3U);
        const auto f=note(reading_event(role,pass));
        require(f==FaultKind::none || f==FaultKind::known || f==FaultKind::changed ||
                f==FaultKind::unknown);
        if(f==FaultKind::known || f==FaultKind::unknown) return {f==FaultKind::known,false};
        read_active_=true; read_role_=role; read_cursor_=0U; read_position_seen_=false;
        read_changed_=f==FaultKind::changed;
        return {true,true};
    }
    ReadValue read_piece(Role role,std::uint64_t token,
                         std::span<std::uint8_t> output) noexcept override {
        require(read_active_ && role==read_role_ && token==stream_for(role));
        const auto extent=extent_for(role);
        if(read_cursor_>extent) { require(false); return {}; }
        if(read_cursor_==extent) {
            require(read_position_seen_ && output.size()==1U);
            read_active_=false; return {true,true,0};
        }
        const auto remain=extent-read_cursor_;
        const auto n=remain<read_chunk?remain:read_chunk;
        require(output.size()==n && !read_position_seen_);
        if(output.size()!=n) return {};
        for(std::size_t i=0U;i<output.size();++i) {
            const auto at=read_cursor_+i;
            output[i]=static_cast<std::uint8_t>((role.ordinal*31U+at*17U+3U)&255U);
            if(read_changed_ && at+1U==extent)
                output[i]=static_cast<std::uint8_t>(output[i]^1U);
        }
        read_cursor_+=n;
        return {true,true,static_cast<std::int64_t>(n)};
    }
    PositionCall read_position(Role role,std::uint64_t token) noexcept override {
        require(read_active_ && role==read_role_ && token==stream_for(role) &&
                read_cursor_==extent_for(role) && !read_position_seen_);
        read_position_seen_=true;
        return {true,true,static_cast<std::int64_t>(read_cursor_)};
    }
    fo::Natural release(Role role,std::uint64_t token) noexcept override {
        const auto i=static_cast<std::size_t>(role.ordinal);
        if(i>=ref_.size()) { require(false); return {}; }
        require(ref_[i] && safe_[i] && stream_[i] && token==safe_for(role));
        const auto f=note(event('-',role));
        require(f==FaultKind::none || f==FaultKind::unknown);
        if(f==FaultKind::none) ref_[i]=false;
        return {f==FaultKind::none};
    }
    fo::Dispose dispose(Role role,std::uint64_t token,std::uint64_t safe_token) noexcept override {
        const auto i=static_cast<std::size_t>(role.ordinal);
        if(i>=ref_.size()) { require(false); return {}; }
        require(!ref_[i] && safe_[i] && stream_[i] && transferred_[i] &&
                token==stream_for(role) && safe_token==safe_for(role));
        const auto f=note(event('D',role));
        require(f==FaultKind::none || f==FaultKind::false_value || f==FaultKind::unknown);
        if(f==FaultKind::none) { safe_[i]=false; stream_[i]=false; opened_[i]=false; }
        return {f!=FaultKind::unknown,f==FaultKind::none};
    }
    fo::RawClose close_raw(Role role,std::uint64_t raw) noexcept override {
        const auto i=slot_index(role);
        if(i>=opened_.size() || role.ordinal>=transferred_.size()) { require(false); return {}; }
        require(owns_raw(role) && raw==raw_for(role) &&
                (role.phase==Phase::named || !transferred_[role.ordinal]));
        const auto f=note(event('Z',role));
        require(f==FaultKind::none || f==FaultKind::zero || f==FaultKind::unknown);
        if(f==FaultKind::none) opened_[i]=false;
        return {f!=FaultKind::unknown,f==FaultKind::zero?0:1};
    }
private:
    void require(bool condition) noexcept { invalid_=invalid_ || !condition; }
    [[nodiscard]] FaultKind peek(Event key) const noexcept {
        for(std::size_t i=0U;i<plan_.count;++i)
            if(plan_.faults[i].event==key.view()) return plan_.faults[i].value;
        return FaultKind::none;
    }
    [[nodiscard]] FaultKind note(Event key) noexcept {
        if(event_count_>=events_.size()) { require(false); return FaultKind::unknown; }
        events_[event_count_++]=key;
        for(std::size_t i=0U;i<plan_.count;++i)
            if(plan_.faults[i].event==key.view()) {
                require(!used_[i]); used_[i]=true; return plan_.faults[i].value;
            }
        return FaultKind::none;
    }
    [[nodiscard]] static std::size_t slot_index(Role role) noexcept {
        return role.ordinal+(role.phase==Phase::named?5U:0U);
    }
    [[nodiscard]] static std::uint64_t raw_for(Role role) noexcept {
        return role.ordinal+(role.phase==Phase::named?200U:100U);
    }
    [[nodiscard]] static std::uint64_t safe_for(Role role) noexcept { return 300U+role.ordinal; }
    [[nodiscard]] static std::uint64_t stream_for(Role role) noexcept { return 400U+role.ordinal; }
    [[nodiscard]] static std::size_t extent_for(Role role) noexcept {
        return role.root()?0U:(role.ordinal==3U?1024U:2048U);
    }
    [[nodiscard]] bool owns_raw(Role role) const noexcept {
        const auto i=slot_index(role);
        return i<opened_.size() && opened_[i];
    }
    void descriptor_check(Role role,std::uint64_t token) noexcept {
        require(descriptor_active_ && token==descriptor_token_ && role==active_role_);
    }
    const Case& plan_;
    std::array<Event,256U> events_{};
    std::array<bool,2U> used_{};
    std::array<bool,10U> opened_{};
    std::array<bool,5U> transferred_{},safe_{},stream_{},ref_{};
    std::size_t event_count_{},descriptor_attempt_{},read_cursor_{};
    std::uint64_t descriptor_token_{};
    Role active_role_{},read_role_{};
    bool invalid_{},scratch_{},descriptor_active_{},read_active_{},
         read_position_seen_{},read_changed_{};
};
} // namespace flitz::research::fixed7_bridge::fixture
