// Original invented-data contract for the app-owned volatile workspace.
// Actual maintained WorkerCore/controller/codec; invented sampler only.
// No native operation, user content, provider, driver, product runtime or Store.
#include "owned_buffer_workspace_v1.hpp"
#if defined(FLITZ_RAM_RAW_SLOT_RECOVERY_DEV) && defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
#include "common_block_store/block_store_v1_test_probe.hpp"
#endif
#include "owned_clean_phrase/owned_v2_sha256.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace ob=flitz::research::private_v1_owned_buffer;
namespace w=ob::w;
namespace c=ob::c;
namespace p=ob::p;
namespace n=ob::n;
namespace ws=ob::ws;
namespace digest=flitz::research::app_owned_v2::digest;
using S=ob::Status;
using A=ob::commerce::Admission;
using Byte=ob::Byte;
namespace {
std::size_t checks{};
std::string_view context="configuration";
void need(bool good,int line) {
    ++checks;
    if(!good){
        (void)std::fprintf(stderr,"RAM_OWNED_BUFFER_HOLD line=%d check=%zu context=%.*s\n",
            line,checks,static_cast<int>(context.size()),context.data());
        std::exit(78);
    }
}
#define NEED(...) need((__VA_ARGS__),__LINE__)

struct ConfigRow {ob::Config input;bool valid;std::uint64_t effective;};
constexpr ConfigRow configs[]{
    {{1048575ULL,10ULL,5ULL},false,0ULL},
    {{1048576ULL,10ULL,5ULL},true,2621440ULL},
    {{17178296320ULL,1000ULL,1000ULL},true,17179869184ULL},
    {{17178296321ULL,10ULL,5ULL},false,0ULL},
    {{1048576ULL,0ULL,1ULL},false,0ULL},
    {{1048576ULL,1001ULL,5ULL},false,0ULL},
    {{1048576ULL,10ULL,0ULL},false,0ULL},
    {{1048576ULL,10ULL,11ULL},false,0ULL},
    {{1048576ULL,1ULL,1ULL},true,2621440ULL},
};
struct Lexical {std::string_view line;ob::Action action;A admitted;};
constexpr Lexical lexicals[]{
    {"NEW",ob::Action::create,A::ordinary_new},
    {"STATUS",ob::Action::status,A::ordinary_existing},
    {"PUT 0 0 00",ob::Action::put,A::ordinary_new},
    {"REPLACE 1 7 ff",ob::Action::replace,A::ordinary_new},
    {"READ 2 0 0 1",ob::Action::read,A::ordinary_existing},
    {"BATCH 2 0 0 1 1 0 2",ob::Action::batch,A::ordinary_existing},
    {"ERASE 1 0 CONFIRM",ob::Action::erase,A::owned_retirement_only},
    {"CLOSE 0 CONFIRM_VOLATILE",ob::Action::close,A::owned_retirement_only},
    {"EXPORT 0 0",ob::Action::export_slot,A::ordinary_existing},
    {"EXPORT 18446744073709551615 7",ob::Action::export_slot,A::ordinary_existing},
    {"",ob::Action::invalid,A::invalid},
    {" EXPORT 1 0",ob::Action::invalid,A::invalid},
    {"EXPORT 1 0 ",ob::Action::invalid,A::invalid},
    {"EXPORT  1 0",ob::Action::invalid,A::invalid},
    {"export 1 0",ob::Action::invalid,A::invalid},
    {"EXPORT 01 0",ob::Action::invalid,A::invalid},
    {"EXPORT 1 00",ob::Action::invalid,A::invalid},
    {"EXPORT 18446744073709551616 0",ob::Action::invalid,A::invalid},
    {"EXPORT 1 8",ob::Action::invalid,A::invalid},
    {"EXPORT 1 -1",ob::Action::invalid,A::invalid},
    {"EXPORT 1 0 extra",ob::Action::invalid,A::invalid},
    {"EXPORT\t1 0",ob::Action::invalid,A::invalid},
    {"EXPORT",ob::Action::invalid,A::invalid},
    {"ADVANCED 1",ob::Action::invalid,A::invalid},
    {"ERASE 1 0",ob::Action::invalid,A::invalid},
    {"CLOSE 0",ob::Action::invalid,A::invalid},
    {"READ 1 0 0 0",ob::Action::invalid,A::invalid},
    {"BATCH 1 1 0 1 0 0 1",ob::Action::invalid,A::invalid},
    {"PUT 0 0 AB",ob::Action::invalid,A::invalid},
};
struct PayloadSpec {std::size_t size;std::string_view kind;std::size_t mul,add,band,band_add;
    std::string_view motif,hash;};
constexpr PayloadSpec payloads[]{
    {1U,"literal",0U,0U,0U,0U,"7f","620bfdaa346b088fb49998d92f19a7eaf6bfc2fb0aee015753966da1028cb731"},
    {255U,"linear",73U,41U,0U,0U,"","b5ea95e97adb9fb578d3f3bbd8ffda06f234dae2c2555867c0ede53730ad37be"},
    {256U,"linear",197U,19U,0U,0U,"","951e182dbaa32bf0d354e085862d9111cd105fff93bc928e3a0d6e7789f1ea28"},
    {257U,"linear",73U,29U,0U,0U,"","f509df9072dd72618663b15f5659f6ff25309990740e3b9d353dba27eb772d2c"},
    {513U,"motif",0U,0U,0U,0U,"000102ff5aa57f","95f803852601170461b160ea9ca56fbd9a6fbe13cac0cb0c0b70a52e4a304d69"},
    {16384U,"mixed",73U,31U,251U,11U,"","157e8ef5e44c88c66a8c2f7afe847bf58c578594523caf2df3fcdc9cdc9cbf1a"},
};
struct Step {
    std::string_view line;
    int payload;
    std::string_view samples,trace;
    bool prestop,unknown_retire,busy;
    A admitted;S status;bool worker_seen;w::Status worker;c::Status child;p::Status gate;
    ob::Counts counts;
    std::uint64_t cursor,generation;
    bool owner,owner_known,cursor_known,retired,held,degraded,stop_final;
    std::size_t chunk_attempts,chunk_complete,scratch,output;
    std::string_view hash;
};
constexpr Step scenario_0[]{
    {"BAD",-1,"","",false,false,false,
     A::invalid,S::syntax,false,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},0ULL,0ULL,false,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"STATUS",-1,"","",false,false,false,
     A::ordinary_existing,S::worker_result,true,w::Status::controller_result,c::Status::state,p::Status::request,
     {1U,0U,0U,0U,1U,0U},0ULL,0ULL,false,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"NEW",-1,"O","SOT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::sample_refused,p::Status::physical,
     {1U,1U,1U,1U,1U,0U},1ULL,0ULL,false,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"NEW",-1,"E","OT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::created,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},2ULL,0ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"PUT 0 0",0,"C","OT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},3ULL,1ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 1 0",-1,"C","OT",false,false,false,
     A::ordinary_existing,S::exported,true,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {2U,0U,1U,1U,2U,0U},4ULL,1ULL,true,true,true,false,false,false,false,
     1U,1U,0U,1U,"620bfdaa346b088fb49998d92f19a7eaf6bfc2fb0aee015753966da1028cb731"},
    {"READ 1 0 0 257",-1,"","",false,false,false,
     A::ordinary_existing,S::worker_result,true,w::Status::preview_limit,c::Status::syntax,p::Status::request,
     {1U,0U,0U,0U,0U,0U},4ULL,1ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"PUT 1 1",3,"C","OT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},5ULL,2ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 1 1",-1,"","",false,false,false,
     A::ordinary_existing,S::stale,false,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},5ULL,2ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 2 7",-1,"","",false,false,false,
     A::ordinary_existing,S::export_empty,true,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},5ULL,2ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 2 1",-1,"CC","OTOT",false,false,false,
     A::ordinary_existing,S::exported,true,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {3U,0U,2U,2U,3U,0U},7ULL,2ULL,true,true,true,false,false,false,false,
     2U,2U,0U,257U,"f509df9072dd72618663b15f5659f6ff25309990740e3b9d353dba27eb772d2c"},
    {"BATCH 2 0 0 1 1 255 2",-1,"C","OT",false,false,false,
     A::ordinary_existing,S::worker_result,true,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},8ULL,2ULL,true,true,true,false,false,false,false,
     0U,0U,0U,3U,"369261bcb59e4405e4a14b8bbe44958655bb28728bcb6289a69f6eb39d6f6ed4"},
    {"PUT 2 2",5,"C","OT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},9ULL,3ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 3 2",-1,"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC","OTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOTOT",false,false,false,
     A::ordinary_existing,S::exported,true,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {65U,0U,64U,64U,65U,0U},73ULL,3ULL,true,true,true,false,false,false,false,
     64U,64U,0U,16384U,"157e8ef5e44c88c66a8c2f7afe847bf58c578594523caf2df3fcdc9cdc9cbf1a"},
    {"REPLACE 3 1",2,"C","OT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},74ULL,4ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 4 1",-1,"C","OT",false,false,false,
     A::ordinary_existing,S::exported,true,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {2U,0U,1U,1U,2U,0U},75ULL,4ULL,true,true,true,false,false,false,false,
     1U,1U,0U,256U,"951e182dbaa32bf0d354e085862d9111cd105fff93bc928e3a0d6e7789f1ea28"},
    {"PUT 4 3",1,"C","OT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},76ULL,5ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 5 3",-1,"C","OT",false,false,false,
     A::ordinary_existing,S::exported,true,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {2U,0U,1U,1U,2U,0U},77ULL,5ULL,true,true,true,false,false,false,false,
     1U,1U,0U,255U,"b5ea95e97adb9fb578d3f3bbd8ffda06f234dae2c2555867c0ede53730ad37be"},
    {"ERASE 5 0 CONFIRM",-1,"","",false,false,false,
     A::owned_retirement_only,S::worker_result,true,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},77ULL,6ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"STATUS",-1,"","",false,false,false,
     A::ordinary_existing,S::worker_result,true,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},77ULL,6ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"CLOSE 6 CONFIRM_VOLATILE",-1,"","R",false,false,false,
     A::owned_retirement_only,S::worker_result,true,w::Status::closed,c::Status::closed,p::Status::child_result,
     {1U,0U,0U,0U,1U,1U},77ULL,6ULL,false,true,true,true,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"STATUS",-1,"","",false,false,false,
     A::invalid,S::retired,false,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},77ULL,6ULL,false,true,true,true,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
};
constexpr Step scenario_1[]{
    {"NEW",-1,"C","SOT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::created,p::Status::child_result,
     {1U,1U,1U,1U,1U,0U},1ULL,0ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"PUT 0 0",4,"C","OT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},2ULL,1ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 1 0",-1,"CP","OTOT",false,false,false,
     A::ordinary_existing,S::export_refused,true,w::Status::controller_result,c::Status::sample_refused,p::Status::pressure,
     {3U,0U,2U,2U,3U,0U},4ULL,1ULL,true,true,true,false,false,false,false,
     2U,1U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 1 0",-1,"CCC","OTOTOT",false,false,false,
     A::ordinary_existing,S::exported,true,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {4U,0U,3U,3U,4U,0U},7ULL,1ULL,true,true,true,false,false,false,false,
     3U,3U,0U,513U,"95f803852601170461b160ea9ca56fbd9a6fbe13cac0cb0c0b70a52e4a304d69"},
    {"CLOSE 1 CONFIRM_VOLATILE",-1,"","R",false,false,false,
     A::owned_retirement_only,S::worker_result,true,w::Status::closed,c::Status::closed,p::Status::child_result,
     {1U,0U,0U,0U,1U,1U},7ULL,1ULL,false,true,true,true,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
};
constexpr Step scenario_2[]{
    {"NEW",-1,"C","SOT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::created,p::Status::child_result,
     {1U,1U,1U,1U,1U,0U},1ULL,0ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"PUT 0 0",4,"C","OT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},2ULL,1ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 1 0",-1,"","",true,false,false,
     A::ordinary_existing,S::cancelled,false,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},2ULL,1ULL,true,true,true,false,false,false,true,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 1 0",-1,"CL","OTO",false,false,false,
     A::ordinary_existing,S::cancelled,true,w::Status::cancelled,c::Status::syntax,p::Status::request,
     {3U,0U,2U,1U,2U,0U},3ULL,1ULL,true,true,true,false,false,false,true,
     2U,1U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 1 0",-1,"CCC","OTOTOT",false,false,false,
     A::ordinary_existing,S::exported,true,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {4U,0U,3U,3U,4U,0U},7ULL,1ULL,true,true,true,false,false,false,false,
     3U,3U,0U,513U,"95f803852601170461b160ea9ca56fbd9a6fbe13cac0cb0c0b70a52e4a304d69"},
    {"CLOSE 1 CONFIRM_VOLATILE",-1,"","R",false,false,false,
     A::owned_retirement_only,S::worker_result,true,w::Status::closed,c::Status::closed,p::Status::child_result,
     {1U,0U,0U,0U,1U,1U},7ULL,1ULL,false,true,true,true,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
};
constexpr Step scenario_3[]{
    {"NEW",-1,"C","SOT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::created,p::Status::child_result,
     {1U,1U,1U,1U,1U,0U},1ULL,0ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"PUT 0 0",4,"C","OT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},2ULL,1ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 1 0",-1,"CU","OTO",false,false,false,
     A::ordinary_existing,S::held,true,w::Status::held,c::Status::syntax,p::Status::request,
     {3U,0U,2U,1U,2U,0U},3ULL,1ULL,true,true,true,false,true,false,false,
     2U,1U,256U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"CLOSE 1 CONFIRM_VOLATILE",-1,"","",false,false,false,
     A::invalid,S::held,false,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},3ULL,1ULL,true,true,true,false,true,false,false,
     0U,0U,256U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"STATUS",-1,"","",false,false,false,
     A::invalid,S::held,false,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},3ULL,1ULL,true,true,true,false,true,false,false,
     0U,0U,256U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
};
constexpr Step scenario_4[]{
    {"NEW",-1,"C","SOT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::created,p::Status::child_result,
     {1U,1U,1U,1U,1U,0U},1ULL,0ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"PUT 0 0",4,"C","OT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},2ULL,1ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 1 0",-1,"CM","OTO",false,false,false,
     A::ordinary_existing,S::export_refused,true,w::Status::sampler_failed,c::Status::syntax,p::Status::request,
     {3U,0U,2U,1U,2U,0U},3ULL,1ULL,true,true,true,false,false,true,false,
     2U,1U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 1 0",-1,"","",false,false,false,
     A::ordinary_existing,S::export_state,false,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},3ULL,1ULL,true,true,true,false,false,true,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"STATUS",-1,"","",false,false,false,
     A::ordinary_existing,S::worker_result,true,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},3ULL,1ULL,true,true,true,false,false,true,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"CLOSE 1 CONFIRM_VOLATILE",-1,"","R",false,false,false,
     A::owned_retirement_only,S::worker_result,true,w::Status::closed,c::Status::closed,p::Status::child_result,
     {1U,0U,0U,0U,1U,1U},3ULL,1ULL,false,true,true,true,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
};
constexpr Step scenario_5[]{
    {"CLOSE 0 CONFIRM_VOLATILE",-1,"","",false,false,false,
     A::owned_retirement_only,S::worker_result,true,w::Status::closed,c::Status::syntax,p::Status::request,
     {1U,0U,0U,0U,0U,0U},0ULL,0ULL,false,true,true,true,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"NEW",-1,"","",false,false,false,
     A::invalid,S::retired,false,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},0ULL,0ULL,false,true,true,true,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
};
constexpr Step scenario_6[]{
    {"NEW",-1,"P","SOT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::sample_refused,p::Status::pressure,
     {1U,1U,1U,1U,1U,0U},1ULL,0ULL,false,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"CLOSE 0 CONFIRM_VOLATILE",-1,"","R",false,false,false,
     A::owned_retirement_only,S::worker_result,true,w::Status::closed,c::Status::syntax,p::Status::request,
     {1U,0U,0U,0U,0U,1U},1ULL,0ULL,false,true,true,true,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
};
constexpr Step scenario_7[]{
    {"NEW",-1,"C","SOT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::created,p::Status::child_result,
     {1U,1U,1U,1U,1U,0U},1ULL,0ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"PUT 0 0",4,"C","OT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},2ULL,1ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 1 0",-1,"CCC","OTOTOT",false,false,false,
     A::ordinary_existing,S::exported,true,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {4U,0U,3U,3U,4U,0U},5ULL,1ULL,true,true,true,false,false,false,false,
     3U,3U,0U,513U,"95f803852601170461b160ea9ca56fbd9a6fbe13cac0cb0c0b70a52e4a304d69"},
    {"CLOSE 1 CONFIRM_VOLATILE",-1,"","R",false,true,false,
     A::owned_retirement_only,S::held,true,w::Status::held,c::Status::closed,p::Status::child_result,
     {1U,0U,0U,0U,1U,1U},5ULL,1ULL,false,true,true,false,true,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"STATUS",-1,"","",false,false,false,
     A::invalid,S::held,false,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},5ULL,1ULL,false,true,true,false,true,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
};
constexpr Step scenario_8[]{
    {"NEW",-1,"C","SOT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::created,p::Status::child_result,
     {1U,1U,1U,1U,1U,0U},1ULL,0ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"PUT 0 0",4,"C","OT",false,false,false,
     A::ordinary_new,S::worker_result,true,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},2ULL,1ULL,true,true,true,false,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"EXPORT 1 0",-1,"CCC","OTOTOT",false,false,true,
     A::ordinary_existing,S::exported,true,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {4U,0U,3U,3U,4U,0U},5ULL,1ULL,true,true,true,false,false,false,false,
     3U,3U,0U,513U,"95f803852601170461b160ea9ca56fbd9a6fbe13cac0cb0c0b70a52e4a304d69"},
    {"CLOSE 1 CONFIRM_VOLATILE",-1,"","R",false,false,false,
     A::owned_retirement_only,S::worker_result,true,w::Status::closed,c::Status::closed,p::Status::child_result,
     {1U,0U,0U,0U,1U,1U},5ULL,1ULL,false,true,true,true,false,false,false,
     0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
};
constexpr std::array<std::span<const Step>,9U> scenarios{std::span<const Step>{scenario_0},std::span<const Step>{scenario_1},std::span<const Step>{scenario_2},std::span<const Step>{scenario_3},std::span<const Step>{scenario_4},std::span<const Step>{scenario_5},std::span<const Step>{scenario_6},std::span<const Step>{scenario_7},std::span<const Step>{scenario_8}};

constexpr char digits[]="0123456789abcdef";
unsigned nibble(char ch) noexcept {
    if(ch>='0'&&ch<='9')return static_cast<unsigned>(ch-'0');
    if(ch>='a'&&ch<='f')return 10U+static_cast<unsigned>(ch-'a');
    return 256U;
}
std::string hex(std::span<const Byte> bytes) {
    std::string out;
    out.reserve(bytes.size()*2U);
    for(Byte byte:bytes){
        const auto v=std::to_integer<unsigned>(byte);
        out.push_back(digits[v>>4U]);out.push_back(digits[v&15U]);
    }
    return out;
}
std::string sha(std::span<const Byte> bytes) {
    const auto value=digest::sha256(bytes);
    NEED(value.has_value());
    return hex(*value);
}
std::vector<Byte> payload(PayloadSpec spec) {
    std::vector<Byte> out(spec.size);
    for(std::size_t i=0U;i<out.size();++i){
        std::size_t value{};
        if(spec.kind=="literal"||spec.kind=="motif"){
            const auto offset=2U*(i%(spec.motif.size()/2U));
            value=nibble(spec.motif[offset])*16U+nibble(spec.motif[offset+1U]);
        }else{
            value=i*spec.mul+spec.add;
            if(spec.kind=="mixed")value+=(i/spec.band)*spec.band_add;
        }
        out[i]=static_cast<Byte>(value&255U);
    }
    return out;
}
struct FakeSampler {
    std::uint64_t sequence{};
    std::string_view choices{};
    std::size_t used{},trace_used{},busy_calls{};
    std::array<char,130U> trace{};
    bool unknown_retire{};
    std::atomic_bool* current_stop{};
    void* context_ptr{};
    void(*during_first)(void*){};
    void event(char value) {
        NEED(trace_used<trace.size());trace[trace_used++]=value;
    }
    n::Lifecycle start(std::uint64_t bracket,const std::atomic_bool& stop) noexcept {
        event('S');NEED(bracket==5U&&!stop.load(std::memory_order_seq_cst));
        return {n::Status::ready,n::Uncertain::none};
    }
    n::Observation sample(const std::atomic_bool& stop) noexcept {
        event('O');NEED(used<choices.size()&&!stop.load(std::memory_order_seq_cst)&&current_stop==&stop);
        if(used==0U&&during_first!=nullptr){++busy_calls;during_first(context_ptr);}
        const char mode=choices[used++];
        if(mode=='U')return {n::Status::ownership_unknown,n::Uncertain::high,{},0U};
        if(mode=='M')return {n::Status::memory_failure,n::Uncertain::none,{},0U};
        ++sequence;
        auto availability=34222328ULL;
        if(mode=='O')availability=2228224ULL;
        if(mode=='E')availability=2752512ULL;
        if(mode=='L')current_stop->store(true,std::memory_order_seq_cst);
        return {n::Status::observed,n::Uncertain::none,
            {mode=='P'?p::Level::pressure:p::Level::clear,sequence,20ULL*sequence,availability,availability},
            20ULL*sequence+2ULL};
    }
    n::Tick read_tick(const std::atomic_bool& stop) noexcept {
        event('T');NEED(!stop.load(std::memory_order_seq_cst)&&current_stop==&stop);
        return {n::Status::tick,n::Uncertain::none,20ULL*sequence+3ULL};
    }
    n::Lifecycle retire() noexcept {
        event('R');
        return unknown_retire?n::Lifecycle{n::Status::ownership_unknown,n::Uncertain::both}:
            n::Lifecycle{n::Status::retired,n::Uncertain::none};
    }
};
using Core=ob::OwnedBufferWorkspaceV1<FakeSampler>;
static_assert(!std::is_copy_constructible_v<Core>&&!std::is_move_constructible_v<Core>&&
              ob::max_worker_calls==65U&&ob::max_chunks==64U);
struct FixtureOwner {
    FakeSampler sampler{};
    Core core;
    FixtureOwner() noexcept:core(sampler,{1048576ULL,10ULL,5ULL}){}
};
// Compare every declared semantic member, not the object representation.
// Padding may be indeterminate and is not part of this custody contract.
bool same_reply(const ob::Reply& a,const ob::Reply& b) noexcept {
    return a.status==b.status&&a.admitted==b.admitted&&a.worker_seen==b.worker_seen&&
        a.worker_status==b.worker_status&&a.child==b.child&&a.gate==b.gate&&
        a.owner_known==b.owner_known&&a.owner_open==b.owner_open&&a.cursor_known==b.cursor_known&&
        a.retired==b.retired&&a.held==b.held&&a.degraded==b.degraded&&a.stop_seen==b.stop_seen&&
        a.cursor==b.cursor&&a.generation==b.generation&&a.counts==b.counts&&
        a.chunk_attempts==b.chunk_attempts&&a.chunk_complete==b.chunk_complete&&
        a.preview_size==b.preview_size&&a.export_size==b.export_size&&a.private_scratch==b.private_scratch&&
        a.occupied==b.occupied&&a.logical==b.logical&&a.named_retained==b.named_retained&&
        a.rows==b.rows&&a.bytes==b.bytes;
}
void busy_probe(void* owner) {
    auto& core=*static_cast<Core*>(owner);
    ob::Reply reply{};reply.generation=99U;reply.bytes[5]=Byte{0xa5};
    const ob::Reply before=reply;
    std::atomic_bool stop{false};
    NEED(core.dispatch("STATUS",reply,stop)==S::busy&&same_reply(reply,before));
}
void alias_probe(FixtureOwner& fixture) {
    ob::Reply reply{};reply.generation=43U;reply.bytes[0]=Byte{0x53};
    const ob::Reply before=reply;
    const auto* view=reinterpret_cast<const char*>(reply.bytes.data());
    std::atomic_bool stop{false};
    NEED(fixture.core.dispatch(std::string_view{view,1U},reply,stop)==S::alias&&
         same_reply(reply,before)&&fixture.sampler.trace_used==0U);
}
struct Slot {std::vector<Byte> data;std::uint64_t revision{};};
struct Aggregate {
    ob::Counts calls{};
    std::size_t steps{},attempted{},complete{},exports{},export_bytes{},preview_bytes{},held{},retired{},busy{};
};
void add(ob::Counts& dest,ob::Counts from) noexcept {
    dest.worker+=from.worker;dest.start+=from.start;dest.sample+=from.sample;
    dest.tick+=from.tick;dest.controller+=from.controller;dest.retire+=from.retire;
}
void run_step(FixtureOwner& fixture,const Step& expected,std::span<const std::vector<Byte>> input,
              std::array<Slot,ws::slots>& model,Aggregate& aggregate) {
    context=expected.line;
    std::atomic_bool stop{expected.prestop};
    auto& sampler=fixture.sampler;
    sampler.choices=expected.samples;sampler.used=0U;sampler.trace_used=0U;
    sampler.unknown_retire=expected.unknown_retire;sampler.current_stop=&stop;
    sampler.context_ptr=&fixture.core;sampler.during_first=expected.busy?busy_probe:nullptr;
    const auto previous_busy=sampler.busy_calls;
    auto line=std::string(expected.line);
    if(expected.payload>=0){
        line.push_back(' ');line+=hex(input[static_cast<std::size_t>(expected.payload)]);
    }
    ob::Reply reply{};reply.generation=999U;reply.bytes.fill(Byte{0xa5});
    const auto actual=fixture.core.dispatch(line,reply,stop);
    sampler.current_stop=nullptr;sampler.during_first=nullptr;sampler.context_ptr=nullptr;
    NEED(actual==expected.status&&reply.status==expected.status&&reply.admitted==expected.admitted&&
         reply.worker_seen==expected.worker_seen&&reply.worker_status==expected.worker&&
         reply.child==expected.child&&reply.gate==expected.gate);
    NEED(reply.counts==expected.counts&&sampler.used==sampler.choices.size()&&
         std::string_view(sampler.trace.data(),sampler.trace_used)==expected.trace&&
         sampler.busy_calls-previous_busy==(expected.busy?1U:0U));
    NEED(reply.cursor==p::Cursor{expected.cursor,expected.cursor*20ULL,
         expected.cursor==0U?0ULL:expected.cursor*20ULL+3ULL}&&reply.generation==expected.generation&&
         reply.owner_open==expected.owner&&reply.owner_known==expected.owner_known&&
         reply.cursor_known==expected.cursor_known&&reply.retired==expected.retired&&
         reply.held==expected.held&&reply.degraded==expected.degraded&&
         reply.stop_seen==expected.stop_final&&stop.load(std::memory_order_seq_cst)==expected.stop_final);
    NEED(reply.chunk_attempts==expected.chunk_attempts&&reply.chunk_complete==expected.chunk_complete&&
         reply.private_scratch==expected.scratch);
    const auto output=std::span<const Byte>(reply.bytes).first(expected.output);
    NEED(reply.export_size==(expected.status==S::exported?expected.output:0U)&&
         reply.preview_size==(expected.status==S::exported?0U:expected.output)&&
         sha(output)==expected.hash&&std::all_of(reply.bytes.begin()+static_cast<std::ptrdiff_t>(expected.output),
             reply.bytes.end(),[](Byte byte){return byte==Byte{};}));
    if(expected.status==S::exported){
        const auto index=static_cast<std::size_t>(expected.line.back()-'0');
        NEED(index<model.size()&&std::ranges::equal(output,model[index].data));
    }else if(expected.output!=0U){
        // Sole frozen ordinary BATCH has three exact owned bytes.
        const std::array<Byte,3U> bytes{model[0].data[0],model[1].data[255],model[1].data[256]};
        NEED(expected.line=="BATCH 2 0 0 1 1 255 2"&&std::ranges::equal(output,bytes));
    }
    if(expected.child==c::Status::committed){
        if(expected.payload>=0){
            const auto index=static_cast<std::size_t>(expected.line.back()-'0');
            model[index]={input[static_cast<std::size_t>(expected.payload)],expected.generation};
        }else{
            const auto first=expected.line.find(' ');
            const auto second=expected.line.find(' ',first+1U);
            const auto index=static_cast<std::size_t>(expected.line[second+1U]-'0');
            model[index]={};
        }
    }
    if(expected.line=="STATUS"&&expected.child==c::Status::observed){
        for(std::size_t i=0U;i<model.size();++i){
            const auto& row=reply.rows[i];
            NEED(row.occupied==!model[i].data.empty()&&row.revision==model[i].revision&&
                 row.logical==model[i].data.size());
        }
    }else NEED(std::all_of(reply.rows.begin(),reply.rows.end(),[](const ob::SlotSummary& row){
        return row==ob::SlotSummary{};
    }));
    if(expected.retired&&!expected.owner)for(auto& slot:model)slot={};
    add(aggregate.calls,reply.counts);++aggregate.steps;
    aggregate.attempted+=reply.chunk_attempts;aggregate.complete+=reply.chunk_complete;
    if(reply.export_size!=0U){++aggregate.exports;aggregate.export_bytes+=reply.export_size;}
    aggregate.preview_bytes+=reply.preview_size;
    if(reply.held)++aggregate.held;
    if(reply.retired)++aggregate.retired;
    if(expected.busy)++aggregate.busy;
}
void join_controls() {
    context="pure_join";
    constexpr p::Cursor before{2ULL,40ULL,43ULL};
    constexpr ob::detail::Totals anchor{1U,513U,66113U};
    w::Reply base_status{};
    base_status.status=w::Status::controller_result;base_status.controller_status=c::Status::observed;
    base_status.gate=p::Status::child_result;base_status.owner_open=true;base_status.generation=1ULL;
    base_status.cursor=before;base_status.controller_called=true;
    base_status.occupied=1U;base_status.logical=513U;base_status.named_retained=66113U;
    base_status.rows[0]={true,1ULL,513U,577U,w::codec::Codec::raw};
    auto base_read=base_status;
    base_read.controller_status=c::Status::restored;base_read.cursor={3ULL,60ULL,63ULL};
    base_read.sample_called=true;base_read.tick_called=true;base_read.rows={};
    base_read.preview_size=1U;base_read.preview[0]=Byte{0x7f};
    std::size_t accepted=0U,refused=0U;
    const auto check_join=[&](std::string_view label,const w::Reply& raw,bool read,bool accept){
        context=label;
        const auto result=read?ob::detail::read_join(raw,1ULL,before,anchor,1U):
                               ob::detail::status_join(raw,1ULL,before);
        NEED(result==accept);
        if(result)++accepted;else ++refused;
    };
    {auto raw=base_status;
     check_join("status_exact",raw,false,true);}
    {auto raw=base_read;
     check_join("read_exact",raw,true,true);}
    {auto raw=base_read;raw.status=w::Status::sampler_failed;
     check_join("read_wrong_worker_status",raw,true,false);}
    {auto raw=base_read;raw.controller_status=c::Status::observed;
     check_join("read_wrong_child",raw,true,false);}
    {auto raw=base_read;raw.gate=p::Status::physical;
     check_join("read_wrong_gate",raw,true,false);}
    {auto raw=base_read;raw.owner_known=false;
     check_join("read_owner_unknown",raw,true,false);}
    {auto raw=base_read;raw.owner_open=false;
     check_join("read_owner_closed",raw,true,false);}
    {auto raw=base_read;raw.all_retired=true;
     check_join("read_retired",raw,true,false);}
    {auto raw=base_read;raw.cursor_known=false;
     check_join("read_cursor_unknown",raw,true,false);}
    {auto raw=base_read;raw.generation=2U;
     check_join("read_generation_drift",raw,true,false);}
    {auto raw=base_read;raw.cursor.sequence=2ULL;
     check_join("read_cursor_reuse",raw,true,false);}
    {auto raw=base_read;raw.cursor.measured_ms=39ULL;
     check_join("read_measured_regression",raw,true,false);}
    {auto raw=base_read;raw.cursor.now_ms=42ULL;
     check_join("read_now_regression",raw,true,false);}
    {auto raw=base_read;raw.cursor.measured_ms=64ULL;
     check_join("read_measured_after_now",raw,true,false);}
    {auto raw=base_read;raw.sample_called=false;
     check_join("read_missing_sample",raw,true,false);}
    {auto raw=base_read;raw.tick_called=false;
     check_join("read_missing_tick",raw,true,false);}
    {auto raw=base_read;raw.controller_called=false;
     check_join("read_missing_controller",raw,true,false);}
    {auto raw=base_read;raw.start_called=true;
     check_join("read_extra_start",raw,true,false);}
    {auto raw=base_read;raw.retire_called=true;
     check_join("read_extra_retire",raw,true,false);}
    {auto raw=base_read;raw.preview_size=0U;
     check_join("read_short",raw,true,false);}
    {auto raw=base_read;raw.preview_size=2U;
     check_join("read_excess",raw,true,false);}
    {auto raw=base_read;raw.preview[1U]=Byte{0x01};
     check_join("read_bad_tail",raw,true,false);}
    {auto raw=base_read;raw.logical=514U;
     check_join("read_total_changed",raw,true,false);}
    {auto raw=base_read;raw.rows[0U]={true,1ULL,513U,577U,w::codec::Codec::raw};
     check_join("read_nonblank_row",raw,true,false);}
    {auto raw=base_status;raw.sample_called=true;
     check_join("status_sample",raw,false,false);}
    {auto raw=base_status;raw.cursor.sequence=3ULL;
     check_join("status_cursor_changed",raw,false,false);}
    {auto raw=base_status;raw.preview_size=1U;
     check_join("status_nonzero_preview",raw,false,false);}
    {auto raw=base_status;raw.preview[0U]=Byte{0x7f};
     check_join("status_nonzero_tail",raw,false,false);}
    {auto raw=base_status;raw.owner_known=false;
     check_join("status_owner_unknown",raw,false,false);}
    {auto raw=base_status;raw.generation=2U;
     check_join("status_gen_changed",raw,false,false);}
    {auto raw=base_status;raw.rows[0U].revision=2U;
     check_join("status_row_revision_future",raw,false,false);}
    {auto raw=base_status;raw.rows[0U].logical=16385U;
     check_join("status_row_size_over",raw,false,false);}
    {auto raw=base_status;raw.occupied=2U;
     check_join("status_total_mismatch",raw,false,false);}
    {auto raw=base_status;raw.rows[0U].occupied=false;
     check_join("status_slot_unoccupied_nonblank",raw,false,false);}
    NEED(accepted==2U&&refused==32U);
}
#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
using RR=ob::RecoveryReply;using RQ=ob::RecoveryRequest;
using W=w::Status;using C=c::Status;
constexpr auto wr=S::worker_result;constexpr auto wc=W::controller_result;
constexpr auto ex=A::ordinary_existing;constexpr auto nw=A::ordinary_new;
constexpr ob::Counts put{1,0,1,1,1,0},sample{1,0,1,0,0,0},zero{};
constexpr std::array<Byte,1> one_byte{Byte{0x7f}};
struct RecTest {
    FixtureOwner owner{};
    std::atomic_bool stop{false},later{false};
    ob::Counts counts{};
    std::string trace{};
    void bind(std::string_view input,std::atomic_bool& flag){
        auto& f=owner.sampler;f.choices=input;f.used=0U;f.trace_used=0U;f.current_stop=&flag;
    }
    void check(const ob::Reply& r,S status,W worker,C child,A admission,ob::Counts calls,
               std::uint64_t gen,std::uint64_t seq,std::string_view events){
        auto& f=owner.sampler;
        NEED(r.status==status&&r.worker_status==worker&&r.child==child&&r.admitted==admission&&
            r.worker_seen==(calls.worker!=0U)&&r.counts==calls&&r.generation==gen&&
            r.cursor==p::Cursor{seq,20ULL*seq,seq==0U?0ULL:20ULL*seq+3ULL}&&r.owner_known&&r.cursor_known&&
            f.used==f.choices.size()&&std::string_view(f.trace.data(),f.trace_used)==events);
        add(counts,r.counts);trace+=events;
        if(!r.held){f.current_stop=nullptr;f.context_ptr=nullptr;f.during_first=nullptr;f.choices={};}
    }
    ob::Reply line(std::string_view cmd,std::string_view input,std::string_view events,
        C child,A admission,ob::Counts calls,std::uint64_t gen,std::uint64_t seq,bool fresh=false){
        auto& flag=fresh?later:stop;bind(input,flag);ob::Reply r{};
        const auto status=child==C::restored?S::exported:wr;
        NEED(owner.core.dispatch(cmd,r,flag)==status);
        check(r,status,child==C::closed?W::closed:wc,child,admission,calls,gen,seq,events);
        return r;
    }
    void open(){const auto r=line("NEW","C","SOT",C::created,nw,{1,1,1,1,1,0},0,1);
        NEED(r.owner_open&&!r.held&&!r.retired);}
    ob::Reply status(std::uint64_t gen,std::uint64_t seq,bool fresh=false){
        return line("STATUS","","",C::observed,ex,{1,0,0,0,1,0},gen,seq,fresh);
    }
    void close(std::uint64_t gen,std::uint64_t seq,bool fresh=false){
        const auto r=line("CLOSE "+std::to_string(gen)+" CONFIRM_VOLATILE","","R",
            C::closed,A::owned_retirement_only,{1,0,0,0,1,1},gen,seq,fresh);
        NEED(r.retired&&!r.owner_open&&!r.held);
    }
    void empty(std::uint64_t seq,bool fresh=false){
        auto r=status(0,seq,fresh);NEED(r.occupied==0U&&r.logical==0U&&r.named_retained==w::store::fixed_named);
        close(0,seq,fresh);
    }
};
RQ req_for(digest::View raw,std::uint64_t gen=0,std::size_t slot=0){
    const auto h=digest::sha256(raw);NEED(h.has_value());return {gen,slot,raw,*h};
}
enum RecFlag : unsigned {checked=1,matched=2,held=4,degraded=8,retained=16,stopped_flag=32};
RR recover(RecTest& f,const RQ& req,std::string_view input,std::string_view events,
    S status,W worker,C child,A admit,ob::Counts calls,std::uint64_t gen,std::uint64_t seq,unsigned flags=3){
    f.bind(input,f.stop);RR r{};r.common.bytes.fill(Byte{0xa5});
    NEED(f.owner.core.recover_slot(req,r,f.stop)==status);
    const auto& o=r.common;f.check(o,status,worker,child,admit,calls,gen,seq,events);
    const auto gate=child==C::sample_refused?p::Status::pressure:
        (child==C::committed||child==C::child_refused||child==C::cancelled)?p::Status::child_result:p::Status::request;
    NEED(o.gate==gate&&o.held==bool(flags&held)&&o.degraded==bool(flags&degraded)&&
        o.stop_seen==bool(flags&stopped_flag)&&r.digest_checked==bool(flags&checked)&&
        r.digest_match==bool(flags&matched)&&r.command_retained==bool(flags&retained)&&
        r.retained_extent==((flags&retained)?1U:0U)&&o.preview_size==0U&&o.export_size==0U&&
        std::all_of(o.bytes.begin(),o.bytes.end(),[](Byte b){return b==Byte{};})&&
        std::all_of(o.rows.begin(),o.rows.end(),[](const ob::SlotSummary& row){return row==ob::SlotSummary{};}));
    return r;
}
#if !defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
struct RecPin {std::size_t n;std::string_view raw,chunks;};
constexpr RecPin pins[]{
    {1U,"620bfdaa346b088fb49998d92f19a7eaf6bfc2fb0aee015753966da1028cb731","71cbc9ab23fe6e8047fbfbb0f7e292df51c033063fd70d051013f76e0e72555d"},
    {255U,"b5ea95e97adb9fb578d3f3bbd8ffda06f234dae2c2555867c0ede53730ad37be","4fdad506f25379fdde13387354618097c559132d384ed2609694920d8451b8e7"},
    {256U,"951e182dbaa32bf0d354e085862d9111cd105fff93bc928e3a0d6e7789f1ea28","2feedc1c14ca87e1c77194ace0e8f2914fb7f937b6ee03a6c7f2d17e4394d89e"},
    {257U,"f509df9072dd72618663b15f5659f6ff25309990740e3b9d353dba27eb772d2c","6039b839f801577f79be1e6309e8c153a14c59ba40320ff56355c258cab464dd"},
    {4096U,"a0d4f8766bad232f1c50d48b7b23b0adb49b48dab5a170d0a14cd6d7aaff8c81","c839d0f15023d864d6aacf0bda96f3a320e3a4c6d90f3be1cd3bf254264be06a"},
    {16383U,"e199c0027462fba0410e00e8915fe6be9c8bf7dd651d8c2b62645dfc03b87be7","41cd823a85c59fcb636af276a17f2e482eaaf5f9160c57b0c86077ef3db6af57"},
    {16384U,"8db27a1acf9ec8d3c827202786c5be4d4d425293b96b05f0c9370ed3871614e9","34f98ecc30cc835e44a344b93bdb738f392f79d5bf98d4bf8a5db8bfd4c6f812"},
    {16384U,"5647aae13e1158654742e91322310ace1e77cfe707d1cfc7583f409600f0c255","55301aaa7bb1d11d8d20e60f1851993f5d9743f1b0fef12c5e20d9f133891d7b"},
};
std::vector<Byte> rec_data(std::size_t s){
    std::vector<Byte> b(pins[s].n);std::uint32_t x=s==4U?74001U:74002U;
    constexpr unsigned motif[]{0,1,2,255,90,165,127};
    for(std::size_t i=0;i<b.size();++i){
        std::size_t v=127U;
        switch(s){
        case 1:v=73U*i+41U;break;
        case 2:v=197U*i+19U;break;
        case 3:v=73U*i+29U;break;
        case 4:case 6:x^=x<<13U;x^=x>>17U;x^=x<<5U;v=x;break;
        case 5:v=73U*i+31U+11U*(i/251U);break;
        case 7:v=motif[i%7U];break;
        default:break;
        }
        b[i]=static_cast<Byte>(v&255U);
    }
    return b;
}
void export_raw(RecTest& f,digest::View input,std::size_t slot,std::uint64_t base,bool frozen){
    const auto k=(input.size()+255U)/256U;std::string trace;
    for(std::size_t i=0;i<k;++i)trace+="OT";
    auto r=f.line("EXPORT 1 "+std::to_string(slot),std::string(k,'C'),trace,C::restored,ex,
        {1U+k,0,k,k,1U+k,0},1,base+k);
    const auto actual=digest::View{r.bytes}.first(input.size());
    NEED(r.export_size==input.size()&&r.chunk_attempts==k&&r.chunk_complete==k&&
        std::ranges::equal(actual,input)&&std::all_of(r.bytes.begin()+static_cast<std::ptrdiff_t>(input.size()),
        r.bytes.end(),[](Byte b){return b==Byte{};}));
    if(frozen){
        std::array<Byte,2048> hashes{};
        for(std::size_t i=0;i<k;++i){
            const auto part=digest::sha256(actual.subspan(256U*i,(std::min)(std::size_t{256U},input.size()-256U*i)));
            NEED(part.has_value());std::copy(part->begin(),part->end(),hashes.begin()+static_cast<std::ptrdiff_t>(32U*i));
        }
        NEED(sha(actual)==pins[slot].raw&&sha(digest::View{hashes}.first(32U*k))==pins[slot].chunks);
    }
}
void positive_recovery(){
    for(std::size_t s=0;s<8U;++s){
        auto raw=rec_data(s);NEED(sha(raw)==pins[s].raw);
        const auto req=req_for(raw,0,s);const auto k=(raw.size()+255U)/256U;
        ob::Reply baseline{};
        for(bool typed:{false,true}){
            RecTest f{};f.open();NEED(f.status(0,1).occupied==0U);
            ob::Reply mutation{};
            if(typed)mutation=recover(f,req,"C","OT",wr,wc,C::committed,ex,put,1,2).common;
            else mutation=f.line("PUT 0 "+std::to_string(s)+" "+hex(raw),"C","OT",C::committed,nw,put,1,2);
            const auto summary=f.status(1,2);
            NEED(summary.occupied==1U&&summary.logical==raw.size()&&summary.rows[s].revision==1U&&
                summary.named_retained==w::store::fixed_named+summary.rows[s].wire&&
                mutation.occupied==summary.occupied&&mutation.logical==summary.logical&&
                mutation.named_retained==summary.named_retained);
            if(typed)NEED(same_reply(summary,baseline));else baseline=summary;
            export_raw(f,raw,s,2,true);f.close(1,2U+k);
            std::string trace="S";for(std::size_t i=0;i<2U+k;++i)trace+="OT";trace+="R";
            NEED(f.counts==ob::Counts{6U+k,1,2U+k,2U+k,6U+k,1}&&f.trace==trace&&sha(raw)==pins[s].raw);
        }
    }
}
bool same_rec(const RR& a,const RR& b){
    return same_reply(a.common,b.common)&&a.digest_checked==b.digest_checked&&a.digest_match==b.digest_match&&
        a.command_retained==b.command_retained&&a.retained_extent==b.retained_extent;
}
void nested_recover(void* q){
    constexpr std::array<Byte,1> raw{Byte{0xc3}};const auto req=req_for(raw);RR r{};
    r.common.generation=99U;r.digest_match=true;const auto before=r;std::atomic_bool stop{false};
    NEED(static_cast<Core*>(q)->recover_slot(req,r,stop)==S::busy&&same_rec(r,before));
}
void controls_recovery(){
    constexpr auto ns=W::syntax;constexpr auto cs=C::syntax;constexpr auto inv=A::invalid;
    constexpr S before[]{S::syntax,S::syntax,S::syntax,S::stale,S::digest_mismatch,S::cancelled,S::recovery_state};
    for(std::size_t i=0;i<7U;++i){
        RecTest f{};if(i!=6U)f.open();auto req=req_for(one_byte);
        std::array<Byte,ws::max_each+1U> over{};
        switch(i){case 0:req.raw={};break;case 1:req.raw=over;break;case 2:req.slot=8U;break;
            case 3:req.generation=1;break;case 4:req.expected[0]^=Byte{1};break;
            case 5:f.stop.store(true);break;default:break;}
        const auto r=recover(f,req,"","",before[i],ns,cs,i<3U?inv:ex,zero,0,i==6U?0U:1U,
            i==4U?checked:i==5U?stopped_flag:0U);NEED(r.common.owner_open==(i!=6U));
        if(i!=6U)f.empty(1,i==5U);
    }
    const auto req=req_for(one_byte);
    {RecTest f{};f.open();auto saved=f.line("PUT 0 0 7f","C","OT",C::committed,nw,put,1,2);
     auto different=rec_data(1);const auto other=req_for(different,1);
     (void)recover(f,other,"C","OT",wr,wc,C::occupied,ex,put,1,2);
     const auto observed=f.status(1,2);
     NEED(observed.logical==1U&&observed.occupied==1U&&observed.named_retained==saved.named_retained&&
         observed.rows[0].revision==1U);export_raw(f,one_byte,0,3,false);f.close(1,4);}
    {RecTest f{};f.open();
     (void)recover(f,req,"P","OT",wr,wc,C::sample_refused,ex,put,0,2);
     NEED(f.status(0,2).occupied==0U);
     (void)recover(f,req,"C","OT",wr,wc,C::committed,ex,put,1,3);
     export_raw(f,one_byte,0,3,false);f.close(1,4);}
    {RecTest f{};f.open();
     (void)recover(f,req,"M","O",wr,W::sampler_failed,cs,ex,sample,0,1,3U|degraded);
     (void)recover(f,req,"","",S::recovery_state,ns,cs,ex,zero,0,1,degraded);f.empty(1);}
    // No mutation or explicit cleanup of the held graph/token after unknown.
    {static RecTest f;f.open();(void)recover(f,req,"U","O",S::held,W::held,cs,ex,sample,0,1,3U|held|retained);
     constexpr std::array<Byte,1> other{Byte{0xc3}};const auto next=req_for(other);RR r{};
     NEED(f.owner.core.recover_slot(next,r,f.later)==S::held&&r.common.held&&r.common.admitted==inv&&
         !r.common.worker_seen&&r.common.counts==zero&&!r.digest_checked&&r.command_retained&&
         r.retained_extent==1U&&f.owner.sampler.trace_used==1U);}
    {RecTest f{};f.open();f.owner.sampler.context_ptr=&f.owner.core;f.owner.sampler.during_first=nested_recover;
     (void)recover(f,req,"C","OT",wr,wc,C::committed,ex,put,1,2);
     NEED(f.owner.sampler.busy_calls==1U);f.close(1,2);}
    {RecTest f{};f.open();RQ a=req;RR r{};r.common.generation=99;r.command_retained=true;
     const auto before_reply=r;using w::detail::object_bytes;
     const std::array<w::detail::View,5> aliases{object_bytes(a),object_bytes(f.owner.core),
        object_bytes(f.owner.sampler),object_bytes(r),object_bytes(f.stop)};
     for(const auto v:aliases){a.raw=v.first(1);NEED(f.owner.core.recover_slot(a,r,f.stop)==S::alias&&
         same_rec(r,before_reply)&&f.owner.sampler.sequence==1U);}f.empty(1);}
    {RecTest f{};f.open();f.close(0,1);const auto r=recover(f,req,"","",S::retired,ns,cs,inv,zero,0,1,0);
     NEED(r.common.retired&&!r.common.owner_open);}
    {RecTest f{};f.open();(void)recover(f,req,"L","O",wr,W::cancelled,cs,ex,sample,0,1,3U|stopped_flag);
     f.empty(1,true);}
}
void recovery_checks(){
    context="digest_bound_recovery";positive_recovery();controls_recovery();
    (void)std::printf("RAM_TYPED_RAW_RECOVERY_R0 PASS pairs=8 raw=54016 chunks=213 controls=22 probe=NO native=NO persistence=NO\n");
}
#else
void recovery_checks(){
    context="digest_bound_recovery_probe";
    for(std::size_t i=0;i<2U;++i){
        RecTest f{};f.open();const auto req=req_for(one_byte);
        w::store::fixture::arm(i==0U?1U:0U,i==0U?nullptr:&f.stop,false);
        (void)recover(f,req,"C","OT",wr,wc,i==0U?C::child_refused:C::cancelled,ex,put,0,2,
            i==0U?3U:3U|stopped_flag);
        const auto o=w::store::fixture::observe();
        NEED(o.allocations==(i==0U?1U:3U)&&o.stop_injected==(i!=0U)&&!o.busy_seen);
        w::store::fixture::clear();f.empty(2,i!=0U);
    }
    (void)std::printf("RAM_TYPED_RAW_RECOVERY_R0_PROBE PASS controls=2 native=NO persistence=NO\n");
}
#endif
#endif
} // namespace
int main() {
    std::size_t valid=0U;
    for(const auto& row:configs){
        const auto plan=ob::plan_config(row.input);
        NEED(plan.valid==row.valid&&plan.effective_reserve==row.effective);
        if(plan.valid)++valid;
    }
    NEED(valid==3U);
    context="lexical";
    std::size_t admitted=0U;
    for(const auto& row:lexicals){
        const auto intent=ob::parse(row.line);
        NEED(intent.action==row.action&&ob::admission(intent.action)==row.admitted);
        if(intent.action!=ob::Action::invalid)++admitted;
    }
    NEED(admitted==10U);
    context="payload";
    std::array<std::vector<Byte>,6U> input{};
    for(std::size_t i=0U;i<input.size();++i){
        input[i]=payload(payloads[i]);NEED(input[i].size()==payloads[i].size&&sha(input[i])==payloads[i].hash);
    }
    join_controls();
    // Invented graphs all remain live until normal isolated process terminal.
    // C++ process-local object destruction is NOT a native retirement receipt.
    std::array<FixtureOwner,9U> owners{};
    context="alias";
    alias_probe(owners[0]);
    Aggregate aggregate{};
    for(std::size_t i=0U;i<scenarios.size();++i){
        std::array<Slot,ws::slots> model{};
        for(const auto& step:scenarios[i])run_step(owners[i],step,input,model,aggregate);
    }
    context="aggregate";
    NEED(aggregate.calls==ob::Counts{137U,8U,110U,107U,131U,7U}&&aggregate.steps==57U&&
        aggregate.attempted==89U&&aggregate.complete==85U&&aggregate.exports==9U&&
        aggregate.export_bytes==19205U&&aggregate.preview_bytes==3U&&aggregate.held==5U&&
        aggregate.retired==9U&&aggregate.busy==1U);
    (void)std::printf("RAM_OWNED_BUFFER_R0_OK configs=9 valid=3 lexical=29 admitted=10 scenarios=9 steps=57 worker=137 start=8 sample=110 tick=107 controller=131 retire=7 chunks=89/85 exports=9 exportBytes=19205 previewBytes=3 held=5 retired=9 join=34/2/32 alias=1 busy=1 checks=%zu native=NO store=NO\n",checks);
#ifdef FLITZ_RAM_RAW_SLOT_RECOVERY_DEV
    recovery_checks();
#endif
    return 0;
}
