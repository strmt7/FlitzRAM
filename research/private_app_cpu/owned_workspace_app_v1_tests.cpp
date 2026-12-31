// Original concrete app runner controls: actual maintained facade/codec,
// invented synchronous pressure and bounded in-memory stream only.
#include "owned_workspace_app_v1.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace app=flitz::research::private_v1_owned_app;
namespace ob=app::ob;
namespace n=ob::n;
namespace p=ob::p;
using Byte=ob::Byte;
namespace {
std::size_t checks{};
std::string_view context="configuration";
void need(bool good,int line) {
    ++checks;
    if(!good){
        (void)std::fprintf(stderr,"RAM_APP_CONSOLE_HOLD line=%d check=%zu context=%.*s\n",
            line,checks,static_cast<int>(context.size()),context.data());
        std::exit(78);
    }
}
#define NEED(...) need((__VA_ARGS__),__LINE__)
constexpr std::string_view primary_input=R"INPUT(NEW
PUT 0 0 1f
PUT 1 4 6363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363
STATUS
READ 2 4 255 2
BATCH 2 0 0 1 4 0 2
EXPORT 2 4
ERASE 2 0 CONFIRM
STATUS
CLOSE 3 CONFIRM_VOLATILE
STATUS
)INPUT";
constexpr std::string_view primary_expected=R"RESULT(RAM_APP_OWNED_WORKSPACE_V1 volatile=YES slots=8 slotBytes=16384 commands=128
RAM_APP_NOTICE process_exit_may_lose_all_data=YES explicit_close=REQUIRED ram_drive=NO system_ram=NO
RAM_APP_COMMANDS NEW STATUS PUT REPLACE READ BATCH EXPORT ERASE CLOSE
RAM_APP_RESULT ordinal=1 status=worker_result admitted=2 workerSeen=1 worker=9 child=15 gate=2 generation=0 ownerKnown=1 ownerOpen=1 cursorKnown=1 cursor=1 retired=0 held=0 degraded=0 stop=0 counts=1,1,1,1,1,0 chunks=0/0 totalsKnown=1 occupied=0 logical=0 named=65536 preview=0 export=0
RAM_APP_END ordinal=1
RAM_APP_RESULT ordinal=2 status=worker_result admitted=2 workerSeen=1 worker=9 child=17 gate=2 generation=1 ownerKnown=1 ownerOpen=1 cursorKnown=1 cursor=2 retired=0 held=0 degraded=0 stop=0 counts=1,0,1,1,1,0 chunks=0/0 totalsKnown=1 occupied=1 logical=1 named=65601 preview=0 export=0
RAM_APP_END ordinal=2
RAM_APP_RESULT ordinal=3 status=worker_result admitted=2 workerSeen=1 worker=9 child=17 gate=2 generation=2 ownerKnown=1 ownerOpen=1 cursorKnown=1 cursor=3 retired=0 held=0 degraded=0 stop=0 counts=1,0,1,1,1,0 chunks=0/0 totalsKnown=1 occupied=2 logical=258 named=65766 preview=0 export=0
RAM_APP_END ordinal=3
RAM_APP_SLOT ordinal=4 index=0 occupied=1 revision=1 logical=1 wire=65 codec=0
RAM_APP_SLOT ordinal=4 index=1 occupied=0 revision=0 logical=0 wire=0 codec=0
RAM_APP_SLOT ordinal=4 index=2 occupied=0 revision=0 logical=0 wire=0 codec=0
RAM_APP_SLOT ordinal=4 index=3 occupied=0 revision=0 logical=0 wire=0 codec=0
RAM_APP_SLOT ordinal=4 index=4 occupied=1 revision=2 logical=257 wire=165 codec=1
RAM_APP_SLOT ordinal=4 index=5 occupied=0 revision=0 logical=0 wire=0 codec=0
RAM_APP_SLOT ordinal=4 index=6 occupied=0 revision=0 logical=0 wire=0 codec=0
RAM_APP_SLOT ordinal=4 index=7 occupied=0 revision=0 logical=0 wire=0 codec=0
RAM_APP_RESULT ordinal=4 status=worker_result admitted=1 workerSeen=1 worker=9 child=16 gate=2 generation=2 ownerKnown=1 ownerOpen=1 cursorKnown=1 cursor=3 retired=0 held=0 degraded=0 stop=0 counts=1,0,0,0,1,0 chunks=0/0 totalsKnown=1 occupied=2 logical=258 named=65766 preview=0 export=0
RAM_APP_END ordinal=4
RAM_APP_DATA ordinal=5 kind=preview bytes=2 sha256=355b1bbfc96725cdce8f4a2708fda310a80e6d13315aec4e5eed2a75fe8032ce hex=6363
RAM_APP_RESULT ordinal=5 status=worker_result admitted=1 workerSeen=1 worker=9 child=18 gate=2 generation=2 ownerKnown=1 ownerOpen=1 cursorKnown=1 cursor=4 retired=0 held=0 degraded=0 stop=0 counts=1,0,1,1,1,0 chunks=0/0 totalsKnown=1 occupied=2 logical=258 named=65766 preview=2 export=0
RAM_APP_END ordinal=5
RAM_APP_DATA ordinal=6 kind=preview bytes=3 sha256=c768f498d3eac8213331a897ba08d870ea9dea44b57f01ae17a1cefe31b2f6c2 hex=1f6363
RAM_APP_RESULT ordinal=6 status=worker_result admitted=1 workerSeen=1 worker=9 child=18 gate=2 generation=2 ownerKnown=1 ownerOpen=1 cursorKnown=1 cursor=5 retired=0 held=0 degraded=0 stop=0 counts=1,0,1,1,1,0 chunks=0/0 totalsKnown=1 occupied=2 logical=258 named=65766 preview=3 export=0
RAM_APP_END ordinal=6
RAM_APP_DATA ordinal=7 kind=export bytes=257 sha256=a76381a76b5d3069cde3a22ac82239c9d65e8a510d6077f5de826c9d9cd094f3 hex=6363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363
RAM_APP_RESULT ordinal=7 status=exported admitted=1 workerSeen=1 worker=9 child=18 gate=2 generation=2 ownerKnown=1 ownerOpen=1 cursorKnown=1 cursor=7 retired=0 held=0 degraded=0 stop=0 counts=3,0,2,2,3,0 chunks=2/2 totalsKnown=0 occupied=0 logical=0 named=0 preview=0 export=257
RAM_APP_END ordinal=7
RAM_APP_RESULT ordinal=8 status=worker_result admitted=3 workerSeen=1 worker=9 child=17 gate=2 generation=3 ownerKnown=1 ownerOpen=1 cursorKnown=1 cursor=7 retired=0 held=0 degraded=0 stop=0 counts=1,0,0,0,1,0 chunks=0/0 totalsKnown=1 occupied=1 logical=257 named=65701 preview=0 export=0
RAM_APP_END ordinal=8
RAM_APP_SLOT ordinal=9 index=0 occupied=0 revision=0 logical=0 wire=0 codec=0
RAM_APP_SLOT ordinal=9 index=1 occupied=0 revision=0 logical=0 wire=0 codec=0
RAM_APP_SLOT ordinal=9 index=2 occupied=0 revision=0 logical=0 wire=0 codec=0
RAM_APP_SLOT ordinal=9 index=3 occupied=0 revision=0 logical=0 wire=0 codec=0
RAM_APP_SLOT ordinal=9 index=4 occupied=1 revision=2 logical=257 wire=165 codec=1
RAM_APP_SLOT ordinal=9 index=5 occupied=0 revision=0 logical=0 wire=0 codec=0
RAM_APP_SLOT ordinal=9 index=6 occupied=0 revision=0 logical=0 wire=0 codec=0
RAM_APP_SLOT ordinal=9 index=7 occupied=0 revision=0 logical=0 wire=0 codec=0
RAM_APP_RESULT ordinal=9 status=worker_result admitted=1 workerSeen=1 worker=9 child=16 gate=2 generation=3 ownerKnown=1 ownerOpen=1 cursorKnown=1 cursor=7 retired=0 held=0 degraded=0 stop=0 counts=1,0,0,0,1,0 chunks=0/0 totalsKnown=1 occupied=1 logical=257 named=65701 preview=0 export=0
RAM_APP_END ordinal=9
RAM_APP_RESULT ordinal=10 status=worker_result admitted=3 workerSeen=1 worker=10 child=19 gate=2 generation=3 ownerKnown=1 ownerOpen=0 cursorKnown=1 cursor=7 retired=1 held=0 degraded=0 stop=0 counts=1,0,0,0,1,1 chunks=0/0 totalsKnown=1 occupied=0 logical=0 named=0 preview=0 export=0
RAM_APP_END ordinal=10
RAM_APP_COMPLETE close=KNOWN volatile=YES
)RESULT";
constexpr std::string_view max_sha="acb3de796e410990019f55747313a418e7daee4e4c990e5d7cce6e9516826ca5";
struct Sampler {
    std::string_view choices{};
    std::size_t used{},starts{},ticks{},retires{};
    std::uint64_t sequence{};
    n::Lifecycle start(std::uint64_t bracket,const std::atomic_bool& stop) noexcept {
        ++starts;NEED(bracket==10U&&!stop.load(std::memory_order_seq_cst));
        return {n::Status::ready,n::Uncertain::none};
    }
    n::Observation sample(const std::atomic_bool& stop) noexcept {
        NEED(used<choices.size()&&!stop.load(std::memory_order_seq_cst));
        const auto mode=choices[used++];
        NEED(mode=='C'||mode=='P'||mode=='U');
        if(mode=='U')return {n::Status::ownership_unknown,n::Uncertain::high,{},0U};
        ++sequence;
        return {n::Status::observed,n::Uncertain::none,
            {mode=='P'?p::Level::pressure:p::Level::clear,sequence,20ULL*sequence,2147483648ULL,2147483648ULL},
            20ULL*sequence+2ULL};
    }
    n::Tick read_tick(const std::atomic_bool& stop) noexcept {
        ++ticks;NEED(!stop.load(std::memory_order_seq_cst));
        return {n::Status::tick,n::Uncertain::none,20ULL*sequence+3ULL};
    }
    n::Lifecycle retire() noexcept {
        ++retires;return {n::Status::retired,n::Uncertain::none};
    }
};
struct Owner {
    Sampler sampler;
    app::ConsoleSession<Sampler> console;
    std::atomic_bool stop{false};
    explicit Owner(std::string_view choices) noexcept:sampler{choices},console(sampler){}
};
struct MemoryIo {
    std::string_view input;
    std::span<char> output;
    std::size_t input_used{},output_used{},reads{},writes{},flushes{};
    std::size_t error_at{(std::numeric_limits<std::size_t>::max)()},short_write{},bad_flush{};
    std::atomic_bool* stop_on_read{};
    std::size_t stop_at_read{};
    [[nodiscard]] app::ReadByte read() noexcept {
        ++reads;
        if(stop_on_read!=nullptr&&reads==stop_at_read)stop_on_read->store(true,std::memory_order_seq_cst);
        if(input_used==error_at)return {app::ReadKind::error,0U};
        if(input_used==input.size())return {app::ReadKind::eof,0U};
        return {app::ReadKind::byte,static_cast<unsigned char>(input[input_used++])};
    }
    [[nodiscard]] std::size_t write(std::string_view v) noexcept {
        ++writes;
        const auto n=writes==short_write?v.size()-1U:v.size();
        NEED(output_used<=output.size()&&n<=output.size()-output_used);
        std::copy_n(v.begin(),n,output.begin()+static_cast<std::ptrdiff_t>(output_used));
        output_used+=n;return n;
    }
    [[nodiscard]] bool flush() noexcept {++flushes;return flushes!=bad_flush;}
    [[nodiscard]] std::string_view view() const noexcept {return {output.data(),output_used};}
};
void counts(const Owner& o,std::size_t starts,std::size_t used,std::size_t ticks,std::size_t retires) {
    NEED(o.sampler.starts==starts&&o.sampler.used==used&&o.sampler.ticks==ticks&&o.sampler.retires==retires);
}
void reply(const app::RunReceipt& r,const MemoryIo& io,app::Exit code,app::Reason reason,
           std::size_t commands,std::size_t frames,std::size_t writes,std::size_t flushes,bool closed) {
    NEED(r==app::RunReceipt{code,reason,commands,frames,writes,flushes,closed,code==app::Exit::complete});
    NEED(io.writes==writes&&io.flushes==flushes);
    NEED((code==app::Exit::complete)==io.view().ends_with(app::complete_message));
}
std::string hex(std::span<const Byte> raw) {
    constexpr std::string_view digits="0123456789abcdef";
    std::string value;
    value.reserve(raw.size()*2U);
    for(Byte b:raw){
        const auto n=std::to_integer<unsigned>(b);
        value.push_back(digits[n>>4U]);value.push_back(digits[n&15U]);
    }
    return value;
}
std::size_t occurrences(std::string_view text,std::string_view needle) {
    std::size_t n=0U,offset=0U;
    while((offset=text.find(needle,offset))!=std::string_view::npos){++n;offset+=needle.size();}
    return n;
}
constexpr std::string_view hold_input="RAM_APP_HOLD reason=input_eof close=NOT_CONFIRMED volatile=YES\n";
void require_repeat(Owner& o,MemoryIo& io) {
    const auto reads=io.reads,writes=io.writes,flushes=io.flushes;
    const auto before=o.sampler;
    NEED(o.console.run(io,o.stop)==app::RunReceipt{app::Exit::hold,app::Reason::repeated}&&
         io.reads==reads&&io.writes==writes&&io.flushes==flushes&&
         o.sampler.sequence==before.sequence&&o.sampler.choices==before.choices&&
         o.sampler.used==before.used&&o.sampler.starts==before.starts&&
         o.sampler.ticks==before.ticks&&o.sampler.retires==before.retires);
}
void primary() {
    context="primary";
    Owner o("CCCCCCC");
    std::array<char,131072U> output{};
    MemoryIo io{primary_input,output};
    const auto r=o.console.run(io,o.stop);
    reply(r,io,app::Exit::complete,app::Reason::none,10U,10U,12U,12U,true);
    NEED(io.view()==primary_expected&&io.input_used==641U&&io.reads==641U);
    counts(o,1U,7U,7U,1U);
    require_repeat(o,io);
}
void primary_crlf() {
    context="F15";std::string input;
    for(char ch:primary_input){
        if(ch=='\n')input.push_back('\r');
        input.push_back(ch);
    }
    Owner o("CCCCCCC");
    std::array<char,131072U> storage{};MemoryIo io{input,storage};
    const auto r=o.console.run(io,o.stop);
    reply(r,io,app::Exit::complete,app::Reason::none,10U,10U,12U,12U,true);
    NEED(io.view()==primary_expected&&io.input_used==651U&&io.reads==651U);
    counts(o,1U,7U,7U,1U);
}
void maximum() {
    context="max";
    std::vector<Byte> bytes(16384U);
    for(std::size_t i=0U;i<bytes.size();++i)bytes[i]=static_cast<Byte>((i*151U+17U+(i/141U)*23U)&255U);
    const auto hash=app::digest::sha256(bytes);
    NEED(hash.has_value()&&hex(*hash)==max_sha);
    const auto body=hex(bytes);
    const auto input=std::string("NEW\nPUT 0 0 ")+body+"\nEXPORT 1 0\nCLOSE 1 CONFIRM_VOLATILE\nUNTOUCHED\n";
    const std::string choices(66U,'C');Owner o(choices);
    std::array<char,131072U> storage{};MemoryIo io{input,storage};
    const auto r=o.console.run(io,o.stop);
    reply(r,io,app::Exit::complete,app::Reason::none,4U,4U,6U,6U,true);
    const auto data=std::string("RAM_APP_DATA ordinal=3 kind=export bytes=16384 sha256=")+std::string(max_sha)+" hex="+body+"\n";
    NEED(io.view().find(data)!=std::string_view::npos&&occurrences(io.view(),"RAM_APP_DATA")==1U&&
         io.view().find("named=66158")!=std::string_view::npos&&
         io.view().find("counts=65,0,64,64,65,0 chunks=64/64")!=std::string_view::npos&&
         io.view().find("cursor=66")!=std::string_view::npos&&io.input_used==input.size()-10U);
    counts(o,1U,66U,66U,1U);
}
void faults() {
    context="F01";
    NEED(app::explicit_mode(2,"--owned-workspace")&&!app::explicit_mode(1,"")&&
         !app::explicit_mode(2,"--self-test")&&!app::explicit_mode(3,"--owned-workspace"));
    std::array<char,131072U> storage{};
    {
        context="F02";static Owner o("");MemoryIo io{"",storage};
        const auto r=o.console.run(io,o.stop);reply(r,io,app::Exit::hold,app::Reason::input_eof,0U,0U,2U,2U,false);
        NEED(io.reads==1U&&io.view().ends_with(hold_input));counts(o,0U,0U,0U,0U);
    }
    {
        context="F03";static Owner o("C");MemoryIo io{"NEW\n",storage};
        const auto r=o.console.run(io,o.stop);reply(r,io,app::Exit::hold,app::Reason::input_eof,1U,1U,3U,3U,false);
        NEED(io.reads==5U&&io.view().ends_with(hold_input)&&io.view().find("ownerOpen=1")!=std::string_view::npos);
        counts(o,1U,1U,1U,0U);
    }
    {
        context="F04";static Owner o("");const std::string input(app::ws::line_limit+1U,'X');
        MemoryIo io{input,storage};const auto r=o.console.run(io,o.stop);
        reply(r,io,app::Exit::hold,app::Reason::line_limit,0U,0U,2U,2U,false);
        NEED(io.reads==app::ws::line_limit+1U&&io.input_used==io.reads);counts(o,0U,0U,0U,0U);
    }
    {
        context="F05";Owner o("");const auto input=std::string(app::ws::line_limit,'X')+"\nCLOSE 0 CONFIRM_VOLATILE\nUNTOUCHED\n";
        MemoryIo io{input,storage};const auto r=o.console.run(io,o.stop);
        reply(r,io,app::Exit::complete,app::Reason::none,2U,2U,4U,4U,true);
        NEED(occurrences(io.view(),"status=syntax")==1U&&io.input_used==input.size()-10U);
        counts(o,0U,0U,0U,0U);
    }
    {
        context="F06";static Owner o("");std::string input;
        for(std::size_t i=0U;i<128U;++i)input+="BAD\n";
        input+="CLOSE 0 CONFIRM_VOLATILE\n";
        MemoryIo io{input,storage};const auto r=o.console.run(io,o.stop);
        reply(r,io,app::Exit::hold,app::Reason::command_limit,128U,128U,130U,130U,false);
        NEED(io.input_used==512U&&io.reads==512U&&occurrences(io.view(),"status=syntax")==128U);
        counts(o,0U,0U,0U,0U);
    }
    {
        context="F07";static Owner o("U");MemoryIo io{"NEW\nSTATUS\n",storage};
        const auto r=o.console.run(io,o.stop);reply(r,io,app::Exit::hold,app::Reason::owner_hold,1U,1U,3U,3U,false);
        NEED(io.input_used==4U&&io.view().find("status=held")!=std::string_view::npos);
        counts(o,1U,1U,0U,0U);require_repeat(o,io);
    }
    {
        context="F08";Owner o("CP");MemoryIo io{"NEW\nPUT 0 0 1f\nSTATUS\nCLOSE 0 CONFIRM_VOLATILE\n",storage};
        const auto r=o.console.run(io,o.stop);reply(r,io,app::Exit::complete,app::Reason::none,4U,4U,6U,6U,true);
        NEED(io.view().find("child=12 gate=13 generation=0")!=std::string_view::npos&&
             io.view().find("ordinal=3 index=0 occupied=0")!=std::string_view::npos&&
             io.view().find("RAM_APP_DATA")==std::string_view::npos);
        counts(o,1U,2U,2U,1U);
    }
    {
        context="F09";static Owner o("");MemoryIo io{"NEW\n",storage};io.short_write=1U;
        reply(o.console.run(io,o.stop),io,app::Exit::output,app::Reason::output,0U,0U,1U,0U,false);
        NEED(io.reads==0U&&io.output_used==app::banner.size()-1U);counts(o,0U,0U,0U,0U);
    }
    {
        context="F10";static Owner o("C");MemoryIo io{"NEW\nSTATUS\n",storage};io.short_write=2U;
        reply(o.console.run(io,o.stop),io,app::Exit::output,app::Reason::output,1U,0U,2U,1U,false);
        NEED(io.reads==4U&&io.view().find("ownerOpen=1")!=std::string_view::npos&&!io.view().ends_with("\n"));
        counts(o,1U,1U,1U,0U);
    }
    {
        context="F11";static Owner o("C");MemoryIo io{"NEW\nSTATUS\n",storage};io.bad_flush=2U;
        reply(o.console.run(io,o.stop),io,app::Exit::output,app::Reason::output,1U,0U,2U,2U,false);
        NEED(io.reads==4U&&io.view().ends_with("RAM_APP_END ordinal=1\n"));counts(o,1U,1U,1U,0U);
    }
    {
        context="F12";static Owner o("");MemoryIo io{"NEW\n",storage};io.error_at=2U;
        reply(o.console.run(io,o.stop),io,app::Exit::hold,app::Reason::input_error,0U,0U,2U,2U,false);
        NEED(io.reads==3U&&io.input_used==2U);counts(o,0U,0U,0U,0U);
    }
    {
        context="F14";Owner o("");MemoryIo io{"EXPORT_ONCE 0 0\nADVANCED 1\nCLOSE 0 CONFIRM_VOLATILE\n",storage};
        reply(o.console.run(io,o.stop),io,app::Exit::complete,app::Reason::none,3U,3U,5U,5U,true);
        NEED(occurrences(io.view(),"status=syntax")==2U);counts(o,0U,0U,0U,0U);
    }
}
void binary_faults() {
    std::array<char,131072U> storage{};
    {
        context="F16";Owner o("");const auto input=std::string(app::ws::line_limit,'X')+"\r\nCLOSE 0 CONFIRM_VOLATILE\r\nUNTOUCHED\n";
        MemoryIo io{input,storage};const auto r=o.console.run(io,o.stop);
        reply(r,io,app::Exit::complete,app::Reason::none,2U,2U,4U,4U,true);
        NEED(occurrences(io.view(),"status=syntax")==1U&&io.input_used==input.size()-10U);
        counts(o,0U,0U,0U,0U);
    }
    {
        context="F17";static Owner o("");MemoryIo io{"NE\rW\nSTATUS\n",storage};
        const auto r=o.console.run(io,o.stop);
        reply(r,io,app::Exit::hold,app::Reason::input_error,0U,0U,2U,2U,false);
        NEED(io.reads==4U&&io.input_used==4U);counts(o,0U,0U,0U,0U);
    }
    {
        context="F18";Owner o("");MemoryIo io{"NE\x1a" "W\nCLOSE 0 CONFIRM_VOLATILE\n",storage};
        const auto r=o.console.run(io,o.stop);
        reply(r,io,app::Exit::complete,app::Reason::none,2U,2U,4U,4U,true);
        NEED(occurrences(io.view(),"status=syntax")==1U&&io.input_used==io.input.size());
        counts(o,0U,0U,0U,0U);
    }
    {
        context="F19";static Owner o("");MemoryIo io{"NEW\r",storage};
        const auto r=o.console.run(io,o.stop);
        reply(r,io,app::Exit::hold,app::Reason::input_eof,0U,0U,2U,2U,false);
        NEED(io.reads==5U&&io.input_used==4U);counts(o,0U,0U,0U,0U);
    }
    {
        context="F20";static Owner o("");MemoryIo io{"NEW\r\r\nSTATUS\n",storage};
        const auto r=o.console.run(io,o.stop);
        reply(r,io,app::Exit::hold,app::Reason::input_error,0U,0U,2U,2U,false);
        NEED(io.reads==5U&&io.input_used==5U);counts(o,0U,0U,0U,0U);
    }
}
void input_stop_faults() {
    std::array<char,131072U> storage{};
    const auto early=[&](Owner& o,std::string_view input,std::size_t cut,std::size_t consumed,
                         app::Reason reason=app::Reason::stop_requested,std::size_t error_at=(std::numeric_limits<std::size_t>::max)()) {
        MemoryIo io{input,storage};io.error_at=error_at;
        if(cut==0U)o.stop.store(true,std::memory_order_seq_cst);
        else{io.stop_on_read=&o.stop;io.stop_at_read=cut;}
        const auto r=o.console.run(io,o.stop);
        reply(r,io,app::Exit::hold,reason,0U,0U,2U,2U,false);
        NEED(io.reads==cut&&io.input_used==consumed&&o.stop.load(std::memory_order_seq_cst));
        std::string expected(app::banner);expected.append("RAM_APP_HOLD reason=");
        expected.append(app::reason_name(reason));expected.append(" close=NOT_CONFIRMED volatile=YES\n");
        NEED(io.view()==expected);counts(o,0U,0U,0U,0U);require_repeat(o,io);
    };
    {context="S01";static Owner o("");early(o,"NEW\nSTATUS\n",0U,0U);}
    {context="S02";static Owner o("");early(o,"NEW\nSTATUS\n",1U,1U);}
    {context="S03";static Owner o("");early(o,"NEW\nSTATUS\n",4U,4U);}
    {context="S04";static Owner o("");early(o,"NEW\r\nSTATUS\n",4U,4U);}
    {context="S05";static Owner o("");early(o,"NEW\r\nSTATUS\n",5U,5U);}
    {context="S06";static Owner o("");const std::string input(app::ws::line_limit+1U,'X');
     early(o,input,app::ws::line_limit,app::ws::line_limit);}
    {context="S07";static Owner o("");const std::string input(app::ws::line_limit+1U,'X');
     early(o,input,app::ws::line_limit+1U,app::ws::line_limit+1U);}
    {context="S08";static Owner o("");early(o,"NE\rW\nSTATUS\n",4U,4U);}
    {context="S09";static Owner o("");early(o,"NE",3U,2U,app::Reason::input_eof);}
    {context="S10";static Owner o("");early(o,"NEW\n",3U,2U,app::Reason::input_error,2U);}
    const auto retained=[&](Owner& o,std::string_view input,std::size_t cut) {
        MemoryIo io{input,storage};io.stop_on_read=&o.stop;io.stop_at_read=cut;
        const auto r=o.console.run(io,o.stop);
        reply(r,io,app::Exit::hold,app::Reason::stop_requested,2U,2U,4U,4U,false);
        NEED(io.reads==cut&&io.input_used==cut&&o.stop.load(std::memory_order_seq_cst));
        constexpr std::string_view end="RAM_APP_END ordinal=2\n";
        const auto at=primary_expected.find(end);NEED(at!=std::string_view::npos);
        std::string expected(primary_expected.substr(0U,at+end.size()));
        expected.append("RAM_APP_HOLD reason=stop_requested close=NOT_CONFIRMED volatile=YES\n");
        NEED(io.view()==expected);counts(o,1U,2U,2U,0U);require_repeat(o,io);
    };
    {context="S11";static Owner o("CC");
     retained(o,"NEW\nPUT 0 0 1f\nSTATUS\nCLOSE 1 CONFIRM_VOLATILE\n",16U);}
    {context="S12";static Owner o("CC");
     constexpr std::string_view prefix="NEW\nPUT 0 0 1f\nCLOSE 1 CONFIRM_VOLATILE\n";
     retained(o,"NEW\nPUT 0 0 1f\nCLOSE 1 CONFIRM_VOLATILE\nSTATUS\n",prefix.size());}
}
} // namespace
int main() {
    NEED(app::effective_reserve==1075576832ULL&&ob::plan_config(app::app_config).valid&&
         ob::plan_config(app::app_config).effective_reserve==app::effective_reserve);
    primary();maximum();faults();primary_crlf();binary_faults();
    const auto prior_checks=checks;
    input_stop_faults();
    (void)std::printf("RAM_APP_OWNED_WORKSPACE_R0 PASS primaryCommands=10 primaryBytes=262 maxCommands=4 maxBytes=16384 faults=20 checks=%zu native=NO realPressure=NO userData=NO default=UNCHANGED\n",prior_checks);
    (void)std::printf("RAM_APP_OWNED_WORKSPACE_INPUT_STOP_R1 PASS cases=12 checks=%zu cooperative=YES native=NO realPressure=NO userData=NO default=UNCHANGED\n",checks-prior_checks);
}
