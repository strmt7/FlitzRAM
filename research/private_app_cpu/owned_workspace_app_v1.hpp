// Original bounded app-owned workspace console controller and transport.
// Opt-in only. This is not a RAM drive, system-memory manager or Store release.
#pragma once
#include "owned_buffer_workspace_v1.hpp"
#include "owned_clean_phrase/owned_v2_sha256.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>

namespace flitz::research::private_v1_owned_app {
namespace ob=flitz::research::private_v1_owned_buffer;
namespace w=ob::w;
namespace c=ob::c;
namespace p=ob::p;
namespace ws=ob::ws;
namespace digest=flitz::research::app_owned_v2::digest;
using Byte=ob::Byte;
inline constexpr std::uint64_t native_base_reserve=1073741824ULL;
inline constexpr std::size_t shell_outer=262144U,frame_limit=65536U;
inline constexpr ob::Config app_config{native_base_reserve+shell_outer,100ULL,10ULL};
inline constexpr std::uint64_t effective_reserve=app_config.base_reserve+ob::total_outer;
static_assert(effective_reserve==1075576832ULL&&ws::line_limit==32832U&&ws::command_limit==128U);
inline constexpr std::string_view mode="--owned-workspace";
[[nodiscard]] inline bool explicit_mode(int argc,std::string_view argument) noexcept {
    return argc==2&&argument==mode;
}
inline constexpr std::string_view banner=
    "RAM_APP_OWNED_WORKSPACE_V1 volatile=YES slots=8 slotBytes=16384 commands=128\n"
    "RAM_APP_NOTICE process_exit_may_lose_all_data=YES explicit_close=REQUIRED ram_drive=NO system_ram=NO\n"
    "RAM_APP_COMMANDS NEW STATUS PUT REPLACE READ BATCH EXPORT ERASE CLOSE\n";
inline constexpr std::string_view complete_message="RAM_APP_COMPLETE close=KNOWN volatile=YES\n";
enum class ReadKind : std::uint8_t { byte,eof,error,unknown };
struct ReadByte {ReadKind kind{ReadKind::unknown};unsigned char value{};};
enum class Reason : std::uint8_t {
    none,alias,repeated,configuration,input_eof,input_error,line_limit,command_limit,
    owner_hold,owner_contradiction,retired_without_close,stop_requested,output
};
enum class Exit : std::uint8_t { complete=0,hold=78,output=79 };
struct RunReceipt {
    Exit code{Exit::hold};
    Reason reason{Reason::configuration};
    std::size_t commands{},frames{},writes{},flushes{};
    bool confirmed_close{},completed{};
    bool operator==(const RunReceipt&) const noexcept=default;
};
[[nodiscard]] inline std::string_view reason_name(Reason r) noexcept {
    switch(r){
    case Reason::alias:return "alias";
    case Reason::repeated:return "repeated";
    case Reason::configuration:return "configuration";
    case Reason::input_eof:return "input_eof";
    case Reason::input_error:return "input_error";
    case Reason::line_limit:return "line_limit";
    case Reason::command_limit:return "command_limit";
    case Reason::owner_hold:return "owner_hold";
    case Reason::owner_contradiction:return "owner_contradiction";
    case Reason::retired_without_close:return "retired_without_close";
    case Reason::stop_requested:return "stop_requested";
    case Reason::output:return "output";
    default:return "none";
    }
}
[[nodiscard]] inline std::string_view status_name(ob::Status s) noexcept {
    switch(s){
    case ob::Status::syntax:return "syntax";
    case ob::Status::alias:return "alias";
    case ob::Status::busy:return "busy";
    case ob::Status::configuration:return "configuration";
    case ob::Status::retired:return "retired";
    case ob::Status::held:return "held";
    case ob::Status::stale:return "stale";
    case ob::Status::cancelled:return "cancelled";
    case ob::Status::worker_result:return "worker_result";
    case ob::Status::exported:return "exported";
    case ob::Status::export_refused:return "export_refused";
    case ob::Status::export_empty:return "export_empty";
    case ob::Status::export_state:return "export_state";
    default:return {};
    }
}
struct Frame {
    std::array<char,frame_limit> bytes{};
    std::size_t used{};
    bool okay{true};
    void append(std::string_view v) noexcept {
        if(!okay||used>bytes.size()||v.size()>bytes.size()-used){okay=false;return;}
        std::copy(v.begin(),v.end(),bytes.begin()+static_cast<std::ptrdiff_t>(used));used+=v.size();
    }
    void number(std::uint64_t v) noexcept {
        if(!okay||used>bytes.size()){okay=false;return;}
        auto* const first=bytes.data()+used;
        const auto result=std::to_chars(first,bytes.data()+bytes.size(),v);
        if(result.ec!=std::errc{}){okay=false;return;}
        used+=static_cast<std::size_t>(result.ptr-first);
    }
    template<class T> void field(std::string_view name,T value) noexcept {
        append(name);number(static_cast<std::uint64_t>(value));
    }
    void hex(std::span<const Byte> raw) noexcept {
        constexpr std::string_view digits="0123456789abcdef";
        if(!okay||used>bytes.size()||raw.size()>(bytes.size()-used)/2U){okay=false;return;}
        for(Byte v:raw){
            const auto b=std::to_integer<unsigned>(v);
            bytes[used++]=digits[b>>4U];bytes[used++]=digits[b&15U];
        }
    }
    [[nodiscard]] std::string_view view() const noexcept {
        return okay?std::string_view(bytes.data(),used):std::string_view{};
    }
};
[[nodiscard]] inline bool blank(std::span<const Byte> v) noexcept {
    return std::all_of(v.begin(),v.end(),[](Byte b) noexcept{return b==Byte{};});
}
[[nodiscard]] inline bool render(const ob::Intent& intent,const ob::Reply& r,
                                 std::size_t ordinal,Frame& out) noexcept {
    using Act=ob::Action;using S=ob::Status;using C=c::Status;
    const auto name=status_name(r.status);
    if(!out.okay||out.used!=0U||ordinal==0U||ordinal>ws::command_limit||name.empty()||
       r.status==S::alias||r.status==S::busy||r.preview_size>r.bytes.size()||
       r.export_size>r.bytes.size()||(r.preview_size!=0U&&r.export_size!=0U))return false;
    const auto extent=r.preview_size+r.export_size;
    if(!blank(std::span<const Byte>(r.bytes).subspan(extent)))return false;
    const bool joined=r.status==S::worker_result&&r.worker_seen&&r.owner_known&&r.cursor_known&&
        !r.held&&r.gate==p::Status::child_result;
    const bool observed=joined&&r.child==C::observed&&intent.action==Act::status;
    const bool restored=joined&&r.child==C::restored&&
        (intent.action==Act::read||intent.action==Act::batch);
    const bool exported=r.status==S::exported&&intent.action==Act::export_slot&&r.worker_seen&&
        r.owner_known&&r.owner_open&&r.cursor_known&&!r.held&&r.child==C::restored&&
        r.gate==p::Status::child_result;
    if((r.preview_size!=0U)!=restored||(r.export_size!=0U)!=exported||
       (!observed&&!std::all_of(r.rows.begin(),r.rows.end(),[](const auto& v) noexcept{
            return v==ob::SlotSummary{};
       })))return false;
    const bool totals=joined&&(r.child==C::created||r.child==C::observed||r.child==C::committed||
                               r.child==C::restored||r.child==C::closed);
    if(!totals&&(r.occupied!=0U||r.logical!=0U||r.named_retained!=0U))return false;
    if(observed)for(std::size_t i=0U;i<r.rows.size();++i){
        const auto& row=r.rows[i];
        out.append("RAM_APP_SLOT");out.field(" ordinal=",ordinal);out.field(" index=",i);
        out.field(" occupied=",row.occupied);out.field(" revision=",row.revision);
        out.field(" logical=",row.logical);out.field(" wire=",row.wire);out.field(" codec=",row.codec_id);
        out.append("\n");
    }
    if(extent!=0U){
        const auto data=std::span<const Byte>(r.bytes).first(extent);
        const auto sha=digest::sha256(data);
        if(!sha)return false;
        out.append("RAM_APP_DATA");out.field(" ordinal=",ordinal);
        out.append(exported?" kind=export":" kind=preview");out.field(" bytes=",extent);
        out.append(" sha256=");out.hex(*sha);out.append(" hex=");out.hex(data);out.append("\n");
    }
    out.append("RAM_APP_RESULT");out.field(" ordinal=",ordinal);out.append(" status=");out.append(name);
    out.field(" admitted=",r.admitted);out.field(" workerSeen=",r.worker_seen);
    out.field(" worker=",r.worker_status);out.field(" child=",r.child);out.field(" gate=",r.gate);
    out.field(" generation=",r.generation);out.field(" ownerKnown=",r.owner_known);out.field(" ownerOpen=",r.owner_open);
    out.field(" cursorKnown=",r.cursor_known);out.field(" cursor=",r.cursor.sequence);out.field(" retired=",r.retired);
    out.field(" held=",r.held);out.field(" degraded=",r.degraded);out.field(" stop=",r.stop_seen);
    out.field(" counts=",r.counts.worker);out.field(",",r.counts.start);out.field(",",r.counts.sample);
    out.field(",",r.counts.tick);out.field(",",r.counts.controller);out.field(",",r.counts.retire);
    out.field(" chunks=",r.chunk_attempts);out.field("/",r.chunk_complete);out.field(" totalsKnown=",totals);
    out.field(" occupied=",r.occupied);out.field(" logical=",r.logical);out.field(" named=",r.named_retained);
    out.field(" preview=",r.preview_size);out.field(" export=",r.export_size);
    out.append("\nRAM_APP_END");out.field(" ordinal=",ordinal);out.append("\n");
    return out.okay;
}
// The caller retains sampler, console owner and transport while this synchronous
// session runs. No destructor supplies an explicit retirement receipt.
// On HOLD/stream failure there is no implicit CLOSE, retry, fallback or successor.
template<class Sampler> class ConsoleSession final {
  public:
    explicit ConsoleSession(Sampler& sampler) noexcept: sampler_(sampler),workspace_(sampler,app_config) {}
    ConsoleSession(const ConsoleSession&)=delete;ConsoleSession& operator=(const ConsoleSession&)=delete;
    ConsoleSession(ConsoleSession&&)=delete;ConsoleSession& operator=(ConsoleSession&&)=delete;
    ~ConsoleSession() noexcept=default;
    template<class Transport> [[nodiscard]] RunReceipt run(Transport& io,const std::atomic_bool& stop) noexcept {
        static_assert(noexcept(io.read())&&noexcept(io.write(std::string_view{}))&&noexcept(io.flush()));
        static_assert(std::is_same_v<decltype(io.read()),ReadByte>&&
                      std::is_same_v<decltype(io.write(std::string_view{})),std::size_t>&&
                      std::is_same_v<decltype(io.flush()),bool>);
        // Named shell allowance includes the stable transport, one input line,
        // frame, public stored receipt and temporary copy plus fixed overhead.
        // Old facade's independent accounting remains unchanged.
        static_assert(sizeof(ConsoleSession)-sizeof(ob::OwnedBufferWorkspaceV1<Sampler>)+
            sizeof(Transport)+ws::line_limit+sizeof(Frame)+sizeof(ob::Reply)+65536U<=shell_outer);
        using w::detail::object_bytes;
        using w::detail::overlaps;
        const std::array<w::detail::View,4U> ranges{object_bytes(*this),object_bytes(sampler_),
            object_bytes(io),object_bytes(stop)};
        for(std::size_t i=0U;i<ranges.size();++i)for(std::size_t j=0U;j<i;++j)
            if(overlaps(ranges[i],ranges[j]))return {Exit::hold,Reason::alias};
        w::detail::Lock lock(entered_);
        if(!lock.held||started_)return {Exit::hold,Reason::repeated};
        started_=true;
        RunReceipt receipt{};
        Frame frame{};
        const auto emit=[&](std::string_view v) noexcept {
            if(v.empty())return false;
            ++receipt.writes;
            if(io.write(v)!=v.size())return false;
            ++receipt.flushes;return io.flush();
        };
        const auto output_failed=[&]() noexcept {
            receipt.code=Exit::output;receipt.reason=Reason::output;return receipt;
        };
        const auto hold=[&](Reason why) noexcept {
            frame.used=0U;frame.okay=true;
            frame.append("RAM_APP_HOLD reason=");frame.append(reason_name(why));
            frame.append(" close=NOT_CONFIRMED volatile=YES\n");
            if(!frame.okay||!emit(frame.view()))return output_failed();
            receipt.code=Exit::hold;receipt.reason=why;return receipt;
        };
        if(!ob::plan_config(app_config).valid)return hold(Reason::configuration);
        if(!emit(banner))return output_failed();
        std::array<char,ws::line_limit> line{};
        for(std::size_t ordinal=1U;ordinal<=ws::command_limit;++ordinal){
            if(w::detail::stopped(stop))return hold(Reason::stop_requested);
            std::size_t size=0U;
            bool pending_cr=false;
            for(;;){
                // Stop between synchronous reads; an already-blocked read is not interruptible here.
                if(w::detail::stopped(stop))return hold(Reason::stop_requested);
                const auto input=io.read();
                if(input.kind==ReadKind::eof&&input.value==0U)return hold(Reason::input_eof);
                if(input.kind!=ReadKind::byte)return hold(Reason::input_error);
                // A successfully returned byte is not permission to consume a stopped command.
                if(w::detail::stopped(stop))return hold(Reason::stop_requested);
                if(input.value==static_cast<unsigned char>('\n'))break;
                if(pending_cr)return hold(Reason::input_error);
                if(input.value==static_cast<unsigned char>('\r')){pending_cr=true;continue;}
                if(size==line.size())return hold(Reason::line_limit);
                line[size++]=static_cast<char>(input.value);
            }
            const auto input=std::string_view(line.data(),size);
            const auto intent=ob::parse(input);
            ++receipt.commands;
            const auto status=workspace_.dispatch(input,last_,stop);
            if(status==ob::Status::alias||status==ob::Status::busy||status!=last_.status)
                return hold(Reason::owner_contradiction);
            const bool closed=intent.action==ob::Action::close&&status==ob::Status::worker_result&&
                last_.admitted==ob::commerce::Admission::owned_retirement_only&&last_.worker_seen&&
                last_.worker_status==w::Status::closed&&last_.owner_known&&!last_.owner_open&&
                last_.cursor_known&&last_.retired&&!last_.held;
            frame.used=0U;frame.okay=true;
            if(!render(intent,last_,ordinal,frame))return hold(Reason::owner_contradiction);
            if(closed)receipt.confirmed_close=true;
            if(!emit(frame.view()))return output_failed();
            ++receipt.frames;
            if(last_.held||status==ob::Status::held)return hold(Reason::owner_hold);
            if(closed){
                if(!emit(complete_message))return output_failed();
                receipt.code=Exit::complete;receipt.reason=Reason::none;receipt.completed=true;return receipt;
            }
            if(last_.retired)return hold(Reason::retired_without_close);
            if(w::detail::stopped(stop))return hold(Reason::stop_requested);
        }
        return hold(Reason::command_limit);
    }
  private:
    Sampler& sampler_;
    ob::OwnedBufferWorkspaceV1<Sampler> workspace_;
    std::atomic_flag entered_{};
    bool started_{};
    ob::Reply last_{};
};
} // namespace flitz::research::private_v1_owned_app
