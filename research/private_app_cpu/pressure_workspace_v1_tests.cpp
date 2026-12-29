// Original frozen pressure-workspace controls on invented advisory samples.
// No OS read, real pressure observation, direct fallback or product activation.
#include "pressure_workspace_v1.hpp"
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
#include <string_view>

namespace w=flitz::research::private_v1_pressure_workspace;
namespace p=w::pressure;
namespace s=w::store;
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
namespace f=s::fixture;
#endif
namespace {
std::size_t checks=0U;
void need(bool good) {
    ++checks;
    if(!good){(void)std::fprintf(stderr,"RAM_PRESSURE_WORKSPACE_TEST_HOLD ordinal=%zu\n",checks);std::exit(78);}
}
constexpr w::Config config{1048576ULL,10ULL};
constexpr std::uint64_t reserve=1572864ULL;
struct ConfigRow {w::Config input;bool valid;std::uint64_t reserve;};
constexpr ConfigRow configs[]{
    {{0ULL,1ULL},false,0ULL},
    {{1048575ULL,1ULL},false,0ULL},
    {{1048576ULL,0ULL},false,0ULL},
    {{1048576ULL,1ULL},true,1572864ULL},
    {{1048576ULL,1000ULL},true,1572864ULL},
    {{1048576ULL,1001ULL},false,0ULL},
    {{17179344896ULL,10ULL},true,17179869184ULL},
    {{17179344897ULL,10ULL},false,0ULL},
    {{9007199254740991ULL,1ULL},false,0ULL},
};
struct Step {
    std::string_view line;w::Advisory advisory;bool stop;w::Status want;p::Status gate;
    bool consumed,called,retiring;std::size_t stage,charge;p::Cursor cursor;
    std::uint64_t generation;std::size_t occupied,logical,named;std::string_view preview;
};
constexpr Step steps[]{
    {"NEW",{false,{p::Level::unavailable,0ULL,0ULL,0ULL,0ULL},0ULL},false,w::Status::sample_required,p::Status::request,false,false,false,0U,0U,{0ULL,0ULL,0ULL},0ULL,0U,0U,0U,""},
    {"NEW",{true,{p::Level::clear,1ULL,10ULL,33173752ULL,33173752ULL},10ULL},true,w::Status::cancelled,p::Status::cancelled,false,false,false,0U,0U,{0ULL,0ULL,0ULL},0ULL,0U,0U,0U,""},
    {"NEW",{true,{p::Level::pressure,1ULL,10ULL,33173752ULL,33173752ULL},10ULL},false,w::Status::sample_refused,p::Status::pressure,true,true,false,65536U,131072U,{1ULL,10ULL,10ULL},0ULL,0U,0U,0U,""},
    {"NEW",{true,{p::Level::clear,1ULL,10ULL,33173752ULL,33173752ULL},11ULL},false,w::Status::sample_refused,p::Status::sample_stale,false,false,false,0U,0U,{1ULL,10ULL,10ULL},0ULL,0U,0U,0U,""},
    {"NEW",{true,{p::Level::clear,2ULL,9ULL,33173752ULL,33173752ULL},11ULL},false,w::Status::sample_refused,p::Status::sample_stale,false,false,false,0U,0U,{1ULL,10ULL,10ULL},0ULL,0U,0U,0U,""},
    {"NEW",{true,{p::Level::clear,2ULL,10ULL,33173752ULL,33173752ULL},9ULL},false,w::Status::sample_refused,p::Status::sample_invalid,false,false,false,0U,0U,{1ULL,10ULL,10ULL},0ULL,0U,0U,0U,""},
    {"NEW",{true,{p::Level::clear,2ULL,10ULL,1703935ULL,1703936ULL},20ULL},false,w::Status::sample_refused,p::Status::physical,true,true,false,65536U,131072U,{2ULL,10ULL,20ULL},0ULL,0U,0U,0U,""},
    {"NEW",{true,{p::Level::clear,3ULL,10ULL,33173752ULL,33173752ULL},19ULL},false,w::Status::sample_refused,p::Status::sample_stale,false,false,false,0U,0U,{2ULL,10ULL,20ULL},0ULL,0U,0U,0U,""},
    {"NEW",{true,{p::Level::clear,3ULL,11ULL,1703936ULL,1703935ULL},21ULL},false,w::Status::sample_refused,p::Status::commit,true,true,false,65536U,131072U,{3ULL,11ULL,21ULL},0ULL,0U,0U,0U,""},
    {"NEW",{true,{p::Level::clear,3ULL,11ULL,33173752ULL,33173752ULL},21ULL},false,w::Status::sample_refused,p::Status::sample_stale,false,false,false,0U,0U,{3ULL,11ULL,21ULL},0ULL,0U,0U,0U,""},
    {"NEW",{true,{p::Level::clear,4ULL,20ULL,33173752ULL,33173752ULL},19ULL},false,w::Status::sample_refused,p::Status::sample_invalid,false,false,false,0U,0U,{3ULL,11ULL,21ULL},0ULL,0U,0U,0U,""},
    {"NEW",{true,{p::Level::clear,4ULL,20ULL,33173752ULL,33173752ULL},31ULL},false,w::Status::sample_refused,p::Status::sample_stale,false,false,false,0U,0U,{3ULL,11ULL,21ULL},0ULL,0U,0U,0U,""},
    {"NEW",{true,{p::Level::clear,4ULL,21ULL,1703936ULL,1703936ULL},21ULL},false,w::Status::created,p::Status::child_result,true,true,false,65536U,131072U,{4ULL,21ULL,21ULL},0ULL,0U,0U,65536U,""},
    {"STATUS",{true,{p::Level::clear,5ULL,22ULL,33173752ULL,33173752ULL},22ULL},false,w::Status::sample_unexpected,p::Status::request,false,false,false,0U,0U,{4ULL,21ULL,21ULL},0ULL,0U,0U,0U,""},
    {"STATUS",{false,{p::Level::unavailable,0ULL,0ULL,0ULL,0ULL},0ULL},false,w::Status::observed,p::Status::child_result,false,false,false,0U,0U,{4ULL,21ULL,21ULL},0ULL,0U,0U,65536U,""},
    {"PUT 0 2 000102ff",{true,{p::Level::unavailable,5ULL,22ULL,33173752ULL,33173752ULL},22ULL},false,w::Status::sample_refused,p::Status::pressure,true,true,false,31338244U,31403784U,{5ULL,22ULL,22ULL},0ULL,0U,0U,0U,""},
    {"PUT 0 2 000102ff",{true,{p::Level::clear,5ULL,22ULL,33173752ULL,33173752ULL},23ULL},false,w::Status::sample_refused,p::Status::sample_stale,false,false,false,0U,0U,{5ULL,22ULL,22ULL},0ULL,0U,0U,0U,""},
    {"PUT 0 2 000102ff",{true,{p::Level::clear,6ULL,23ULL,32976647ULL,32976648ULL},23ULL},false,w::Status::sample_refused,p::Status::physical,true,true,false,31338244U,31403784U,{6ULL,23ULL,23ULL},0ULL,0U,0U,0U,""},
    {"PUT 0 2 000102ff",{true,{p::Level::clear,7ULL,24ULL,32976648ULL,32976648ULL},24ULL},false,w::Status::committed,p::Status::child_result,true,true,false,31338244U,31403784U,{7ULL,24ULL,24ULL},1ULL,1U,4U,65604U,""},
    {"PUT 1 2 00",{true,{p::Level::clear,8ULL,25ULL,33173752ULL,33173752ULL},25ULL},false,w::Status::occupied,p::Status::request,false,false,false,0U,0U,{7ULL,24ULL,24ULL},0ULL,0U,0U,0U,""},
    {"READ 0 2 0 1",{true,{p::Level::clear,8ULL,25ULL,33173752ULL,33173752ULL},25ULL},false,w::Status::stale,p::Status::request,false,false,false,0U,0U,{7ULL,24ULL,24ULL},0ULL,0U,0U,0U,""},
    {"READ 1 2 0 1",{false,{p::Level::unavailable,0ULL,0ULL,0ULL,0ULL},0ULL},false,w::Status::sample_required,p::Status::request,false,false,false,0U,0U,{7ULL,24ULL,24ULL},0ULL,0U,0U,0U,""},
    {"READ 1 2 1 3",{true,{p::Level::clear,8ULL,25ULL,11835271ULL,11835271ULL},25ULL},false,w::Status::restored,p::Status::child_result,true,true,false,10196868U,10262407U,{8ULL,25ULL,25ULL},1ULL,1U,4U,65604U,"0102ff"},
    {"PUT 1 0 6162636465",{true,{p::Level::clear,9ULL,26ULL,32976720ULL,32976720ULL},26ULL},false,w::Status::committed,p::Status::child_result,true,true,false,31338315U,31403856U,{9ULL,26ULL,26ULL},2ULL,2U,9U,65673U,""},
    {"BATCH 2 0 1 3 7 0 1",{true,{p::Level::clear,10ULL,27ULL,33173752ULL,33173752ULL},27ULL},false,w::Status::empty,p::Status::request,false,false,false,0U,0U,{9ULL,26ULL,26ULL},0ULL,0U,0U,0U,""},
    {"BATCH 2 0 1 3 2 0 4",{true,{p::Level::clear,10ULL,27ULL,11835416ULL,11835416ULL},27ULL},false,w::Status::restored,p::Status::child_result,true,true,false,10196945U,10262552U,{10ULL,27ULL,27ULL},2ULL,2U,9U,65673U,"626364000102ff"},
    {"ERASE 2 0 CONFIRM",{true,{p::Level::clear,11ULL,28ULL,33173752ULL,33173752ULL},28ULL},false,w::Status::sample_unexpected,p::Status::request,false,false,false,0U,0U,{10ULL,27ULL,27ULL},0ULL,0U,0U,0U,""},
    {"ERASE 2 0 CONFIRM",{false,{p::Level::unavailable,0ULL,0ULL,0ULL,0ULL},0ULL},false,w::Status::committed,p::Status::child_result,false,true,true,65673U,0U,{10ULL,27ULL,27ULL},3ULL,1U,4U,65604U,""},
    {"CLOSE 3 CONFIRM_VOLATILE",{true,{p::Level::clear,11ULL,28ULL,33173752ULL,33173752ULL},28ULL},false,w::Status::sample_unexpected,p::Status::request,false,false,false,0U,0U,{10ULL,27ULL,27ULL},0ULL,0U,0U,0U,""},
    {"CLOSE 3 CONFIRM_VOLATILE",{false,{p::Level::unavailable,0ULL,0ULL,0ULL,0ULL},0ULL},true,w::Status::cancelled,p::Status::cancelled,false,false,false,0U,0U,{10ULL,27ULL,27ULL},0ULL,0U,0U,0U,""},
    {"CLOSE 3 CONFIRM_VOLATILE",{false,{p::Level::unavailable,0ULL,0ULL,0ULL,0ULL},0ULL},false,w::Status::closed,p::Status::child_result,false,true,true,0U,0U,{10ULL,27ULL,27ULL},3ULL,0U,0U,0U,""},
    {"STATUS",{false,{p::Level::unavailable,0ULL,0ULL,0ULL,0ULL},0ULL},false,w::Status::state,p::Status::request,false,false,false,0U,0U,{10ULL,27ULL,27ULL},0ULL,0U,0U,0U,""},
};
constexpr char digits[]="0123456789abcdef";
bool exact_hex(std::span<const w::Byte> bytes,std::string_view wanted) {
    if(wanted.size()!=2U*bytes.size())return false;
    for(std::size_t i=0U;i<bytes.size();++i) {
        const auto v=std::to_integer<unsigned>(bytes[i]);
        if(wanted[i*2U]!=digits[v>>4U]||wanted[i*2U+1U]!=digits[v&15U])return false;
    }
    return true;
}
bool blank_rows(const w::Reply& r) {
    return std::all_of(r.rows.begin(),r.rows.end(),[](w::SlotSummary v){return v==w::SlotSummary{};});
}
bool blank_tail(const w::Reply& r) {
    if(r.preview_size>r.preview.size())return false;
    return std::all_of(r.preview.begin()+static_cast<std::ptrdiff_t>(r.preview_size),r.preview.end(),
        [](w::Byte b){return b==w::Byte{};});
}
void blank(const w::Reply& r) {
    need(r.generation==0U&&r.occupied==0U&&r.logical==0U&&r.named_retained==0U&&
        r.preview_size==0U&&blank_rows(r)&&blank_tail(r));
}
void empty_receipt(const p::Receipt& r) {
    need(r.status==p::Status::request&&r.child==s::Status::record&&r.stage==0U&&r.charge==0U&&
         r.sequence==0U&&!r.consumed&&!r.child_invoked&&!r.retiring);
}
bool positive(w::Status v) {
    return v==w::Status::created||v==w::Status::observed||v==w::Status::committed||
        v==w::Status::restored||v==w::Status::closed;
}
s::Status expected_child(w::Status v) {
    switch(v) {
    case w::Status::created:return s::Status::created;
    case w::Status::committed:return s::Status::committed;
    case w::Status::restored:return s::Status::restored;
    case w::Status::closed:return s::Status::closed;
    default:return s::Status::record;
    }
}
w::Advisory clear(std::uint64_t seq) {
    return {true,{p::Level::clear,seq,seq,reserve+w::maximum_put_charge,
                  reserve+w::maximum_put_charge},seq};
}
void shape_controls() {
    std::atomic_bool stop{false};w::Reply reply{};
    {
        w::Session invalid({1048575ULL,10ULL});
        need(invalid.dispatch(w::workspace::parse("NEW"),clear(1U),reply,stop)==w::Status::configuration);
        need(!reply.operation_called&&reply.cursor==p::Cursor{});blank(reply);empty_receipt(reply.receipt);
    }
    w::Session session(config);
    auto malformed=w::Advisory{};malformed.sample.sequence=1U;
    need(session.dispatch(w::workspace::parse("NEW"),malformed,reply,stop)==w::Status::sample_unexpected);
    need(!reply.operation_called&&reply.cursor==p::Cursor{});blank(reply);
    need(session.dispatch(w::workspace::parse("STATUS"),{},reply,stop)==w::Status::state);blank(reply);
    auto forged=w::workspace::parse("CLOSE 0 CONFIRM_VOLATILE");forged.confirmed=false;
    need(!w::workspace::canonical_command(forged));
    need(session.dispatch(forged,{},reply,stop)==w::Status::syntax);blank(reply);
    malformed=clear(1U);malformed.sample.level=static_cast<p::Level>(255U);
    need(session.dispatch(w::workspace::parse("NEW"),malformed,reply,stop)==w::Status::sample_refused);
    need(reply.gate==p::Status::sample_invalid&&!reply.operation_called&&reply.cursor==p::Cursor{});blank(reply);
    need(session.dispatch(w::workspace::parse("NEW"),clear(1U),reply,stop)==w::Status::created);
    need(reply.receipt.consumed&&reply.cursor==p::Cursor{1U,1U,1U});
    malformed=w::Advisory{};malformed.now_ms=1U;
    need(session.dispatch(w::workspace::parse("STATUS"),malformed,reply,stop)==w::Status::sample_unexpected);
    need(!reply.operation_called&&reply.cursor==p::Cursor{1U,1U,1U});blank(reply);
    need(session.dispatch(w::workspace::parse("CLOSE 0 CONFIRM_VOLATILE"),{},reply,stop)==w::Status::closed);
    need(reply.operation_called&&reply.receipt.retiring&&!reply.receipt.consumed&&
         reply.cursor==p::Cursor{1U,1U,1U});
}
std::size_t late_read_controls() {
#if defined(FLITZ_PRIVATE_V1_PRESSURE_WORKSPACE_TEST_PROBE)
    std::atomic_bool initial{false},late{false},fresh{false},retire{false};
    w::Reply reply{};w::Session session(config);
    const auto read=w::workspace::parse("READ 1 0 0 4");
    const auto sample=clear(3U);
    need(session.dispatch(w::workspace::parse("NEW"),clear(1U),reply,initial)==w::Status::created);
    need(session.dispatch(w::workspace::parse("PUT 0 0 000102ff"),clear(2U),reply,initial)==w::Status::committed);
    // Preflight refusal precedes hook; the borrowed pointer must not survive.
    need(w::fixture::dispatch_late_read_stop(session,w::workspace::parse("READ 0 0 0 4"),sample,
         reply,late)==w::Status::stale);
    need(!late.load(std::memory_order_seq_cst)&&!reply.operation_called&&reply.cursor==p::Cursor{2U,2U,2U});
    blank(reply);empty_receipt(reply.receipt);
    need(w::fixture::dispatch_late_read_stop(session,read,sample,reply,late)==w::Status::cancelled);
    need(late.load(std::memory_order_seq_cst)&&reply.operation_called&&reply.gate==p::Status::cancelled&&
         reply.receipt.status==p::Status::cancelled&&reply.receipt.child==s::Status::record&&
         reply.receipt.stage==0U&&reply.receipt.charge==0U&&reply.receipt.sequence==0U&&
         !reply.receipt.consumed&&!reply.receipt.child_invoked&&!reply.receipt.retiring&&
         reply.cursor==p::Cursor{2U,2U,2U});blank(reply);
    need(session.dispatch(w::workspace::parse("STATUS"),{},reply,fresh)==w::Status::observed);
    need(reply.generation==1U&&reply.occupied==1U&&reply.logical==4U&&reply.named_retained==65604U&&
         reply.cursor==p::Cursor{2U,2U,2U}&&reply.rows[0].occupied&&reply.rows[0].revision==1U&&
         !reply.operation_called&&reply.preview_size==0U&&blank_tail(reply));
    need(session.dispatch(read,sample,reply,fresh)==w::Status::restored);
    need(!fresh.load(std::memory_order_seq_cst)&&late.load(std::memory_order_seq_cst)&&
         reply.generation==1U&&reply.cursor==p::Cursor{3U,3U,3U}&&reply.receipt.consumed&&
         reply.receipt.child_invoked&&reply.receipt.child==s::Status::restored&&reply.receipt.sequence==3U&&
         reply.preview_size==4U&&exact_hex(std::span<const w::Byte>{reply.preview}.first(4U),"000102ff")&&
         blank_tail(reply));
    need(session.dispatch(w::workspace::parse("CLOSE 1 CONFIRM_VOLATILE"),{},reply,retire)==w::Status::closed);
    need(reply.operation_called&&reply.receipt.retiring&&!reply.receipt.consumed&&
         reply.cursor==p::Cursor{3U,3U,3U}&&late.load(std::memory_order_seq_cst));
    return 1U;
#else
    return 0U;
#endif
}
std::size_t probe() {
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
    std::atomic_bool stop{false},final_stop{false},retirement{false};w::Reply reply{};
    w::Session session(config);
    need(session.dispatch(w::workspace::parse("NEW"),clear(1U),reply,stop)==w::Status::created);
    need(session.dispatch(w::workspace::parse("PUT 0 0 000102ff"),clear(2U),reply,stop)==w::Status::committed);
    f::arm(1U,nullptr,false);
    need(session.dispatch(w::workspace::parse("REPLACE 1 0 ff00"),clear(3U),reply,stop)==w::Status::child_refused);
    need(reply.gate==p::Status::child_result&&reply.operation_called&&reply.receipt.child==s::Status::allocation&&
         reply.receipt.consumed&&reply.receipt.sequence==3U&&reply.cursor==p::Cursor{3U,3U,3U});blank(reply);
    need(f::observe().allocations==1U);f::clear();
    need(session.dispatch(w::workspace::parse("REPLACE 1 0 ff00"),clear(3U),reply,stop)==w::Status::sample_refused);
    need(reply.gate==p::Status::sample_stale&&!reply.operation_called&&reply.cursor==p::Cursor{3U,3U,3U});blank(reply);
    need(session.dispatch(w::workspace::parse("READ 1 0 0 4"),clear(4U),reply,stop)==w::Status::restored);
    need(reply.generation==1U&&reply.cursor==p::Cursor{4U,4U,4U}&&
         exact_hex(std::span<const w::Byte>{reply.preview}.first(reply.preview_size),"000102ff"));
    f::arm(0U,&final_stop,false);
    need(session.dispatch(w::workspace::parse("REPLACE 1 0 ff00"),clear(5U),reply,final_stop)==w::Status::cancelled);
    need(reply.gate==p::Status::child_result&&reply.operation_called&&reply.receipt.child==s::Status::cancelled&&
         reply.receipt.consumed&&reply.cursor==p::Cursor{5U,5U,5U}&&f::observe().stop_injected&&
         final_stop.load(std::memory_order_seq_cst));blank(reply);f::clear();
    need(session.dispatch(w::workspace::parse("REPLACE 1 0 ff00"),clear(5U),reply,stop)==w::Status::sample_refused);
    need(reply.gate==p::Status::sample_stale&&!reply.operation_called&&reply.cursor==p::Cursor{5U,5U,5U});blank(reply);
    need(session.dispatch(w::workspace::parse("READ 1 0 0 4"),clear(6U),reply,stop)==w::Status::restored);
    need(reply.generation==1U&&reply.cursor==p::Cursor{6U,6U,6U}&&
         exact_hex(std::span<const w::Byte>{reply.preview}.first(reply.preview_size),"000102ff"));
    need(session.dispatch(w::workspace::parse("CLOSE 1 CONFIRM_VOLATILE"),{},reply,final_stop)==w::Status::cancelled);
    need(!reply.operation_called&&reply.cursor==p::Cursor{6U,6U,6U});blank(reply);
    // Distinct new operation stop; the old monotonic requested flag remains true.
    need(session.dispatch(w::workspace::parse("CLOSE 1 CONFIRM_VOLATILE"),{},reply,retirement)==w::Status::closed);
    need(reply.operation_called&&reply.receipt.retiring&&!reply.receipt.consumed&&
         reply.cursor==p::Cursor{6U,6U,6U}&&final_stop.load(std::memory_order_seq_cst));
    return 2U;
#else
    return 0U;
#endif
}
} // namespace
int main() {
    std::size_t config_valid=0U;
    for(const auto& row:configs) {
        const auto pplan=w::plan_policy(row.input);
        need(pplan.valid==row.valid);
        if(row.valid) {
            ++config_valid;
            need(pplan.effective==p::Policy{row.reserve,w::maximum_put_charge,row.input.max_age_ms});
        }else need(pplan.effective==p::Policy{});
    }
    need(std::size(configs)==9U&&config_valid==3U);
    w::Session session(config);w::Reply reply{};
    std::size_t consumed=0U,called=0U,accepted=0U,preview=0U,failed_create=0U;
    for(const auto& row:steps) {
        const auto command=w::workspace::parse(row.line);
        need(w::workspace::canonical_command(command));
        std::atomic_bool stop{row.stop};
        const auto result=session.dispatch(command,row.advisory,reply,stop);
        need(result==row.want&&result==reply.status&&reply.gate==row.gate&&reply.cursor==row.cursor);
        need(reply.operation_called==row.called&&reply.generation==row.generation&&
             reply.occupied==row.occupied&&reply.logical==row.logical&&reply.named_retained==row.named);
        need(reply.preview_size<=reply.preview.size()&&exact_hex(
             std::span<const w::Byte>{reply.preview}.first(reply.preview_size),row.preview)&&blank_tail(reply));
        if(row.called) {
            ++called;
            const auto& r=reply.receipt;
            const auto child=expected_child(row.want);
            need(r.status==row.gate&&r.stage==row.stage&&r.charge==row.charge&&r.consumed==row.consumed&&
                 r.sequence==(row.consumed?row.advisory.sample.sequence:0U)&&r.retiring==row.retiring&&
                 r.child==child&&r.child_invoked==(child!=s::Status::record));
        }else empty_receipt(reply.receipt);
        if(row.consumed)++consumed;
        if(row.consumed&&command.op==w::workspace::Op::create&&row.want==w::Status::sample_refused)++failed_create;
        if(positive(result)){++accepted;preview+=reply.preview_size;}
        else blank(reply);
        if(result==w::Status::observed)need(reply.occupied==0U&&blank_rows(reply));
        else need(blank_rows(reply));
    }
    need(std::size(steps)==32U&&consumed==10U&&called==12U&&accepted==8U&&preview==10U&&failed_create==3U);
    shape_controls();
    const auto faults=probe();
    const auto late=late_read_controls();
    const int written=std::printf("RAM_PRESSURE_WORKSPACE_TEST configs=9 config_valid=3 steps=32 consumed=10 called=12 "
        "accepted=8 failed_create_consumed=3 preview=10 shape=8 faults=%zu late_read=%zu checks=%zu "
        "reserve_outer=524288 invented_advisory=YES actual_pressure=NO direct_fallback=NO device=NO\n",
        faults,late,checks);
    return written>0&&std::fflush(stdout)==0?0:79;
}
