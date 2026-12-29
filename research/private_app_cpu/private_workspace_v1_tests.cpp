// Original frozen internal private-workspace authored controls.
#include "private_workspace_v1.hpp"
#include "owned_clean_phrase/owned_v2_sha256.hpp"
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
#include "common_block_store/block_store_v1_test_probe.hpp"
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <span>
#include <string>
#include <string_view>

namespace w=flitz::research::private_v1_workspace;
namespace digest=flitz::research::app_owned_v2::digest;
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
namespace f=w::store::fixture;
#endif
namespace {
std::size_t checks=0U;
void need(bool ok) {
    ++checks;
    if(!ok){(void)std::fprintf(stderr,"RAM_WORKSPACE_TEST_HOLD ordinal=%zu\n",checks);std::exit(78);}
}
struct Syntax {std::string_view line;bool valid;};
constexpr Syntax syntax_rows[]{
    {std::string_view{"NEW",3U},true},
    {std::string_view{"STATUS",6U},true},
    {std::string_view{"PUT 0 0 00",10U},true},
    {std::string_view{"REPLACE 18446744073709551615 7 ff",33U},true},
    {std::string_view{"READ 0 7 0 16384",16U},true},
    {std::string_view{"BATCH 2 0 1 3 2 0 4",19U},true},
    {std::string_view{"ERASE 0 4 CONFIRM",17U},true},
    {std::string_view{"CLOSE 5 CONFIRM_VOLATILE",24U},true},
    {std::string_view{"BATCH 0 0 0 1 1 0 1 2 0 1 3 0 1 4 0 1 5 0 1 6 0 1 7 0 1",55U},true},
    {std::string_view{"",0U},false},
    {std::string_view{" NEW",4U},false},
    {std::string_view{"NEW ",4U},false},
    {std::string_view{"new",3U},false},
    {std::string_view{"NEW 0",5U},false},
    {std::string_view{"STATUS 1",8U},false},
    {std::string_view{"PUT 00 0 00",11U},false},
    {std::string_view{"PUT 18446744073709551616 0 00",29U},false},
    {std::string_view{"PUT -1 0 00",11U},false},
    {std::string_view{"PUT +1 0 00",11U},false},
    {std::string_view{"PUT 0 8 00",10U},false},
    {std::string_view{"PUT 0 0 0",9U},false},
    {std::string_view{"PUT 0 0 FF",10U},false},
    {std::string_view{"PUT 0 0 xy",10U},false},
    {std::string_view{"PUT 0 0 00 00",13U},false},
    {std::string_view{"PUT 0  0 00",11U},false},
    {std::string_view{"PUT\x09""0 0 00",10U},false},
    {std::string_view{"PUT 0 0 00\x0d""",11U},false},
    {std::string_view{"PUT 0 0 00\x00""",11U},false},
    {std::string_view{"REPLACE 1 0",11U},false},
    {std::string_view{"READ 1 0 0 0",12U},false},
    {std::string_view{"READ 1 0 16384 1",16U},false},
    {std::string_view{"READ 1 0 16383 2",16U},false},
    {std::string_view{"READ 1 0 1 16384",16U},false},
    {std::string_view{"READ 1 0 0 16385",16U},false},
    {std::string_view{"BATCH 1",7U},false},
    {std::string_view{"BATCH 1 0 0",11U},false},
    {std::string_view{"BATCH 1 1 0 1 1 1 1",19U},false},
    {std::string_view{"BATCH 1 2 0 1 1 0 1",19U},false},
    {std::string_view{"BATCH 1 0 0 1 8 0 1",19U},false},
    {std::string_view{"BATCH 1 0 0 0",13U},false},
    {std::string_view{"ERASE 0 0",9U},false},
    {std::string_view{"ERASE 0 0 confirm",17U},false},
    {std::string_view{"CLOSE 0",7U},false},
    {std::string_view{"CLOSE 0 CONFIRM",15U},false},
    {std::string_view{"CLOSE 0 CONFIRM_VOLATILE EXTRA",30U},false},
    {std::string_view{"STATUS\xc2""\xa0""",8U},false},
    {std::string_view{"PUT 0 0 \xef""\xbc""\x90""\xef""\xbc""\x90""",14U},false},
};
struct Step {std::string_view line;w::Status status;bool stop;std::uint64_t generation;
             std::size_t logical,retained;std::string_view preview;};
constexpr Step steps[]{
    {std::string_view{"STATUS",6U},w::Status::state,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"PUT 0 0 00",10U},w::Status::state,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"NEW",3U},w::Status::cancelled,true,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"NEW",3U},w::Status::created,false,0U,0U,65536U,std::string_view{"",0U}},
    {std::string_view{"STATUS",6U},w::Status::observed,false,0U,0U,65536U,std::string_view{"",0U}},
    {std::string_view{"NEW",3U},w::Status::state,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"PUT 1 0 00",10U},w::Status::stale,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"PUT 0 2 000102ff",16U},w::Status::committed,false,1U,4U,65604U,std::string_view{"",0U}},
    {std::string_view{"PUT 1 2 00",10U},w::Status::occupied,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"REPLACE 1 4 00",14U},w::Status::empty,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"READ 0 2 0 1",12U},w::Status::stale,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"READ 1 2 1 3",12U},w::Status::restored,false,1U,4U,65604U,std::string_view{"0102ff",6U}},
    {std::string_view{"READ 1 2 4 1",12U},w::Status::extent,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"PUT 1 0 6162636465",18U},w::Status::committed,false,2U,9U,65673U,std::string_view{"",0U}},
    {std::string_view{"STATUS",6U},w::Status::observed,false,2U,9U,65673U,std::string_view{"",0U}},
    {std::string_view{"BATCH 2 0 1 3 2 0 4",19U},w::Status::restored,false,2U,9U,65673U,std::string_view{"626364000102ff",14U}},
    {std::string_view{"BATCH 2 2 0 1 0 0 1",19U},w::Status::syntax,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"BATCH 2 0 0 1 7 0 1",19U},w::Status::empty,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"REPLACE 2 2 ff00",16U},w::Status::cancelled,true,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"REPLACE 2 2 ff00",16U},w::Status::committed,false,3U,7U,65671U,std::string_view{"",0U}},
    {std::string_view{"READ 3 2 0 2",12U},w::Status::restored,false,3U,7U,65671U,std::string_view{"ff00",4U}},
    {std::string_view{"ERASE 2 0 CONFIRM",17U},w::Status::stale,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"ERASE 3 7 CONFIRM",17U},w::Status::empty,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"ERASE 3 0 CONFIRM",17U},w::Status::committed,false,4U,2U,65602U,std::string_view{"",0U}},
    {std::string_view{"PUT 4 7 <MAX>",13U},w::Status::committed,false,5U,16386U,82050U,std::string_view{"",0U}},
    {std::string_view{"STATUS",6U},w::Status::observed,false,5U,16386U,82050U,std::string_view{"",0U}},
    {std::string_view{"READ 5 7 16380 4",16U},w::Status::restored,false,5U,16386U,82050U,std::string_view{"bf7f00c0",8U}},
    {std::string_view{"BATCH 5 2 0 2 7 16380 4",23U},w::Status::restored,false,5U,16386U,82050U,std::string_view{"ff00bf7f00c0",12U}},
    {std::string_view{"CLOSE 4 CONFIRM_VOLATILE",24U},w::Status::stale,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"CLOSE 5 CONFIRM_VOLATILE",24U},w::Status::closed,false,5U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"STATUS",6U},w::Status::state,false,0U,0U,0U,std::string_view{"",0U}},
    {std::string_view{"NEW",3U},w::Status::state,false,0U,0U,0U,std::string_view{"",0U}},
};
constexpr char digits[]="0123456789abcdef";
bool exact_hex(std::span<const w::Byte> bytes,std::string_view expected) {
    if(expected.size()!=2U*bytes.size()) return false;
    for(std::size_t i=0U;i<bytes.size();++i) {
        const auto v=std::to_integer<unsigned>(bytes[i]);
        if(expected[2U*i]!=digits[v>>4U]||expected[2U*i+1U]!=digits[v&15U]) return false;
    }
    return true;
}
bool blank_rows(const w::Reply& reply) {
    return std::all_of(reply.rows.begin(),reply.rows.end(),[](w::SlotSummary r){return r==w::SlotSummary{};});
}
bool blank_preview_tail(const w::Reply& reply) {
    if(reply.preview_size>reply.preview.size()) return false;
    return std::all_of(reply.preview.begin()+static_cast<std::ptrdiff_t>(reply.preview_size),
        reply.preview.end(),[](w::Byte b){return b==w::Byte{};});
}
void blank(const w::Reply& reply) {
    need(reply.generation==0U&&reply.occupied==0U&&reply.logical==0U&&reply.named_retained==0U&&
        reply.preview_size==0U&&blank_rows(reply)&&blank_preview_tail(reply));
}
std::string max_command() {
    std::array<w::Byte,w::max_each> data{};
    for(std::size_t i=0U;i<4096U;++i) {
        data[4U*i]=static_cast<w::Byte>(0x80U|(i&63U));
        data[4U*i+1U]=static_cast<w::Byte>(0x40U|((i>>6U)&63U));
        data[4U*i+2U]=w::Byte{};data[4U*i+3U]=w::Byte{0xc0};
    }
    const auto sha=digest::sha256(data);
    need(sha.has_value()&&exact_hex(*sha,"2b20799b561c6714f9031e7df066daadeccecffbd458de3aa5f7bef17ff3d818"));
    std::array<std::uint32_t,w::max_each-3U> grams{};
    for(std::size_t i=0U;i<grams.size();++i) {
        for(std::size_t j=0U;j<4U;++j)
            grams[i]=grams[i]*256U+std::to_integer<std::uint32_t>(data[i+j]);
    }
    std::sort(grams.begin(),grams.end());
    need(std::adjacent_find(grams.begin(),grams.end())==grams.end());
    std::string command="PUT 4 7 ";
    command.reserve(command.size()+2U*data.size());
    for(const auto b:data) {
        const auto v=std::to_integer<unsigned>(b);
        command.push_back(digits[v>>4U]);command.push_back(digits[v&15U]);
    }
    need(w::parse(command).op==w::Op::put);
    need(w::parse(command+"00").op==w::Op::invalid);
    return command;
}
void rows(const w::Reply& reply) {
    std::array<w::SlotSummary,w::slots> expected{};
    if(reply.generation==2U) {
        expected[0]={true,2U,5U,69U,w::codec::Codec::raw};
        expected[2]={true,1U,4U,68U,w::codec::Codec::raw};
    } else if(reply.generation==5U) {
        expected[2]={true,3U,2U,66U,w::codec::Codec::raw};
        expected[7]={true,5U,16384U,16448U,w::codec::Codec::raw};
    } else need(reply.generation==0U);
    need(reply.rows==expected);
    need(reply.occupied==static_cast<std::size_t>(std::count_if(expected.begin(),expected.end(),
        [](w::SlotSummary r){return r.occupied;})));
}
void forged() {
    w::Session session;w::Reply reply{};std::atomic_bool stop{false};
    const auto invalid=[&](const w::Command& c) {
        need(session.dispatch(c,reply,stop)==w::Status::syntax);blank(reply);
    };
    auto c=w::parse("CLOSE 0 CONFIRM_VOLATILE");c.confirmed=false;invalid(c);
    c=w::parse("ERASE 0 0 CONFIRM");c.confirmed=false;invalid(c);
    c=w::parse("PUT 0 0 00");c.size=0U;invalid(c);
    c=w::parse("PUT 0 0 00");c.data[1]=w::Byte{1};invalid(c);
    c=w::parse("READ 0 0 16383 1");c.size=2U;invalid(c);
    c=w::parse("BATCH 0 0 0 1");c.ranges[1]={1U,0U,1U};invalid(c);
    c=w::Command{};c.op=static_cast<w::Op>(255U);invalid(c);
}
std::size_t probe() {
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
    std::atomic_bool stop{false},final_stop{false},retire{true};
    w::Session session;w::Reply reply{};
    need(session.dispatch(w::parse("NEW"),reply,stop)==w::Status::created);
    need(session.dispatch(w::parse("PUT 0 0 000102ff"),reply,stop)==w::Status::committed);
    f::arm(1U,nullptr,false);
    need(session.dispatch(w::parse("REPLACE 1 0 ff00"),reply,stop)==w::Status::child_refused);
    need(reply.child==w::store::Status::allocation);blank(reply);
    need(f::observe().allocations==1U);f::clear();
    need(session.dispatch(w::parse("READ 1 0 0 4"),reply,stop)==w::Status::restored);
    need(reply.generation==1U&&exact_hex(std::span<const w::Byte>{reply.preview}.first(reply.preview_size),"000102ff"));
    f::arm(0U,&final_stop,false);
    need(session.dispatch(w::parse("REPLACE 1 0 ff00"),reply,final_stop)==w::Status::cancelled);
    need(f::observe().stop_injected&&final_stop.load(std::memory_order_seq_cst));blank(reply);f::clear();
    need(session.dispatch(w::parse("READ 1 0 0 4"),reply,stop)==w::Status::restored);
    need(reply.generation==1U&&exact_hex(std::span<const w::Byte>{reply.preview}.first(reply.preview_size),"000102ff"));
    need(session.dispatch(w::parse("CLOSE 1 CONFIRM_VOLATILE"),reply,retire)==w::Status::closed);
    return 2U;
#else
    return 0U;
#endif
}
} // namespace
int main() {
    std::size_t valid=0U;
    for(const auto& row:syntax_rows) {
        const auto command=w::parse(row.line);
        need((command.op!=w::Op::invalid)==row.valid);
        if(row.valid)++valid;
        else need(!command.confirmed&&command.generation==0U&&command.index==0U&&command.offset==0U&&
            command.size==0U&&command.count==0U&&std::all_of(command.data.begin(),command.data.end(),
                [](w::Byte b){return b==w::Byte{};}));
    }
    need(std::size(syntax_rows)==47U&&valid==9U);
    const auto long_command=max_command();
    w::Session session;w::Reply reply{};
    std::size_t created=0U,committed=0U,observed=0U,restored=0U,closed=0U,refused=0U,preview_bytes=0U;
    for(const auto& step:steps) {
        const auto command=w::parse(step.line=="PUT 4 7 <MAX>"?std::string_view{long_command}:step.line);
        std::atomic_bool stop{step.stop};
        const auto result=session.dispatch(command,reply,stop);
        need(result==step.status&&result==reply.status&&reply.generation==step.generation&&
             reply.logical==step.logical&&reply.named_retained==step.retained);
        need(reply.preview_size<=reply.preview.size()&&
             exact_hex(std::span<const w::Byte>{reply.preview}.first(reply.preview_size),step.preview)&&blank_preview_tail(reply));
        if(result==w::Status::observed){++observed;rows(reply);}
        else need(blank_rows(reply));
        if(result==w::Status::created)++created;
        else if(result==w::Status::committed)++committed;
        else if(result==w::Status::restored){++restored;preview_bytes+=reply.preview_size;}
        else if(result==w::Status::closed)++closed;
        else if(result!=w::Status::observed){++refused;blank(reply);}
    }
    forged();
    const auto faults=probe();
    need(std::size(steps)==32U&&created==1U&&committed==5U&&observed==3U&&restored==5U&&
         closed==1U&&refused==17U&&preview_bytes==22U);
    const int written=std::printf("RAM_WORKSPACE_INTERNAL_TEST syntax=47 accept=9 refuse=38 lifecycle=32 "
        "commits=5 observed=3 reads=5 rejects=17 preview=22 unique4=16381 forged=7 faults=%zu checks=%zu "
        "named=34078720 pressure=NO files=NO device=NO\n",faults,checks);
    return written>0&&std::fflush(stdout)==0?0:79;
}
