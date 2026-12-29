// Original separate invented long-sequence differential contract for the volatile
// owned-buffer facade. Prior 970 controls are unchanged and exercised separately.
// No native pressure, physical memory, timed result, secure erasure or Store claim.
// Both builds use this exact same fixture against exact old or prefix-clear header.
#include "owned_buffer_workspace_v1.hpp"
#include "owned_clean_phrase/owned_v2_sha256.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <iterator>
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
        (void)std::fprintf(stderr,"RAM_OWNED_BUFFER_LEDGER_HOLD line=%d check=%zu context=%.*s\n",
            line,checks,static_cast<int>(context.size()),context.data());
        std::exit(78);
    }
}
#define NEED(...) need((__VA_ARGS__),__LINE__)

struct Payload {
    std::string_view id;
    std::size_t size;
    std::string_view kind;
    std::size_t byte,mul,add,band,band_add;
    std::string_view motif,hash;
};
constexpr Payload payloads[]{
    {"A0",1U,"constant",31U,0U,0U,0U,0U,"","ffe679bb831c95b67dc17819c63c5090d221aac6f4c7bf530f594ab43d21fa1e"},
    {"A1",17U,"motif",0U,0U,0U,0U,0U,"010300ff1181","565ff6eaef7ad70d4f65210716abaf78f5dec033452b6a9023bde9407262bc65"},
    {"A2",255U,"linear",0U,77U,21U,0U,0U,"","e99e3f7e4fede836b69a1a1f8aa404b1518bec586a56a42563f1b51d8f9866f3"},
    {"A3",256U,"mixed",0U,143U,17U,133U,23U,"","91015a9346bd785fd1001768d58558c75cec280b7e521aec612215ec59852ac4"},
    {"A4",257U,"constant",99U,0U,0U,0U,0U,"","a76381a76b5d3069cde3a22ac82239c9d65e8a510d6077f5de826c9d9cd094f3"},
    {"A5",513U,"motif",0U,0U,0U,0U,0U,"010700ff1185","70f2b5e41c6b9b5a7627bde6cbf1e22cf94d2960ba16b54ebb6ac9b270345526"},
    {"A6",1024U,"linear",0U,85U,25U,0U,0U,"","490549f21d9cf0904fe2f27d09f60e3fc9c683a767446175c3e1df2c73a413fb"},
    {"A7",16384U,"mixed",0U,151U,17U,141U,23U,"","acb3de796e410990019f55747313a418e7daee4e4c990e5d7cce6e9516826ca5"},
    {"B0",2U,"motif",0U,0U,0U,0U,0U,"020200ff1280","50cff72c8e550546d661ec235431888fb2f9f7bada40c17020d47f6ccc117aae"},
    {"B1",31U,"linear",0U,75U,31U,0U,0U,"","16ffc76457268da39771c4d6348f91b79e5c8396c876258dd98b5fb284b32d62"},
    {"B2",256U,"mixed",0U,141U,24U,131U,26U,"","53217eaf24e5407353c8da4a13b2e1fb94fef7c56bf736b074453799537e74aa"},
    {"B3",257U,"constant",125U,0U,0U,0U,0U,"","067765450010775364135e59597181d7a2693dbee5efae4e62084bbd1bed18e3"},
    {"B4",513U,"motif",0U,0U,0U,0U,0U,"020600ff1284","81205fbbcc7660bb7ae1e0a240002fc43ab44a78cef30a8ccf12029286a513ab"},
    {"B5",769U,"linear",0U,83U,35U,0U,0U,"","455b601e52881cc88eac593b5a6dbb984f9c25ea0615333982f4ec9f9f10c282"},
    {"B6",1025U,"mixed",0U,149U,24U,139U,26U,"","5c377f450d376dfeee56452023902e77cd3ce847d78e990343ee6f229a4cd573"},
    {"B7",2049U,"constant",193U,0U,0U,0U,0U,"","393796ebac820215ed35487dfc12e7450adb8d84bc38a9c33fd1dcc7eb9593e5"},
    {"C0",3U,"linear",0U,73U,41U,0U,0U,"","a289268859314e402f735fe649eb219a6e76560c0e546fa610b199a2c058f430"},
    {"C1",18U,"mixed",0U,139U,31U,129U,29U,"","d1b4277c99b54759cbd5cc62b93e89d944f89915036c3c3471f31afbaec177ff"},
    {"C2",33U,"constant",151U,0U,0U,0U,0U,"","fa114feaf4c6e97eb5426c31e341b7488bd07aaae675246bcda234bb523314f9"},
    {"C3",258U,"motif",0U,0U,0U,0U,0U,"030500ff1383","57b8c56526581d0380338bc4cc782e29009abb26ce3ad1c053f33093be1b0cf7"},
};
struct State {
    std::uint64_t generation,cursor,sampler;
    bool owner,retired;
    std::size_t ledger;
};
struct Segment {int payload;std::size_t offset,length;};
struct Slot {int payload;std::uint64_t revision;};
struct Step {
    std::string_view name,line;
    int payload;
    bool stop,clear;
    A admitted;
    S status;
    w::Status worker;
    c::Status child;
    p::Status gate;
    ob::Counts counts;
    State before,after;
    std::size_t old_clear,new_clear,consumed,chunks,preview,exported,occupied,logical;
    std::string_view output_hash;
    std::size_t segment_count;
    Segment segments[ws::slots];
    Slot slots[ws::slots];
};
constexpr Step steps[]{
    {"create","NEW",-1,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::created,p::Status::child_result,
     {1U,1U,1U,1U,1U,0U},
     {0ULL,0ULL,0ULL,false,false,0U},
     {0ULL,1ULL,1ULL,true,false,1U},
     65U,0U,1U,0U,0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"empty-status","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {0ULL,1ULL,1ULL,true,false,1U},
     {0ULL,1ULL,1ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"fill-0","PUT 0 0",0,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {0ULL,1ULL,1ULL,true,false,1U},
     {1ULL,2ULL,2ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,1U,1U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"fill-status-0","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {1ULL,2ULL,2ULL,true,false,1U},
     {1ULL,2ULL,2ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,1U,1U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"fill-1","PUT 1 1",1,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {1ULL,2ULL,2ULL,true,false,1U},
     {2ULL,3ULL,3ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,2U,18U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"fill-status-1","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {2ULL,3ULL,3ULL,true,false,1U},
     {2ULL,3ULL,3ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,2U,18U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"fill-2","PUT 2 2",2,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {2ULL,3ULL,3ULL,true,false,1U},
     {3ULL,4ULL,4ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,3U,273U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"fill-status-2","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {3ULL,4ULL,4ULL,true,false,1U},
     {3ULL,4ULL,4ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,3U,273U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"fill-3","PUT 3 3",3,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {3ULL,4ULL,4ULL,true,false,1U},
     {4ULL,5ULL,5ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,4U,529U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"fill-status-3","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {4ULL,5ULL,5ULL,true,false,1U},
     {4ULL,5ULL,5ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,4U,529U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"fill-4","PUT 4 4",4,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {4ULL,5ULL,5ULL,true,false,1U},
     {5ULL,6ULL,6ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,5U,786U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"fill-status-4","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {5ULL,6ULL,6ULL,true,false,1U},
     {5ULL,6ULL,6ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,5U,786U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"fill-5","PUT 5 5",5,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {5ULL,6ULL,6ULL,true,false,1U},
     {6ULL,7ULL,7ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,6U,1299U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{-1,0ULL},{-1,0ULL}}},
    {"fill-status-5","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {6ULL,7ULL,7ULL,true,false,1U},
     {6ULL,7ULL,7ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,6U,1299U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{-1,0ULL},{-1,0ULL}}},
    {"fill-6","PUT 6 6",6,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {6ULL,7ULL,7ULL,true,false,1U},
     {7ULL,8ULL,8ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,7U,2323U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{-1,0ULL}}},
    {"fill-status-6","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {7ULL,8ULL,8ULL,true,false,1U},
     {7ULL,8ULL,8ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,7U,2323U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{-1,0ULL}}},
    {"fill-7","PUT 7 7",7,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {7ULL,8ULL,8ULL,true,false,1U},
     {8ULL,9ULL,9ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,8U,18707U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"fill-status-7","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {8ULL,9ULL,9ULL,true,false,1U},
     {8ULL,9ULL,9ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,8U,18707U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"export-one","EXPORT 8 0",-1,false,true,A::ordinary_existing,S::exported,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {2U,0U,1U,1U,2U,0U},
     {8ULL,9ULL,9ULL,true,false,1U},
     {8ULL,10ULL,10ULL,true,false,2U},
     65U,1U,1U,1U,0U,1U,8U,18707U,"ffe679bb831c95b67dc17819c63c5090d221aac6f4c7bf530f594ab43d21fa1e",1U,
     {{0,0U,1U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"export-max64","EXPORT 8 7",-1,false,true,A::ordinary_existing,S::exported,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {65U,0U,64U,64U,65U,0U},
     {8ULL,10ULL,10ULL,true,false,2U},
     {8ULL,74ULL,74ULL,true,false,65U},
     65U,2U,64U,64U,0U,16384U,8U,18707U,"acb3de796e410990019f55747313a418e7daee4e4c990e5d7cce6e9516826ca5",1U,
     {{7,0U,16384U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"status-after-max","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {8ULL,74ULL,74ULL,true,false,65U},
     {8ULL,74ULL,74ULL,true,false,1U},
     65U,65U,0U,0U,0U,0U,8U,18707U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"partial-read","READ 8 6 17 31",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {8ULL,74ULL,74ULL,true,false,1U},
     {8ULL,75ULL,75ULL,true,false,1U},
     65U,1U,1U,0U,31U,0U,8U,18707U,"eab058aaf336d089fa1831c11346272ccb773b1203c16292c5a5d08288676d52",1U,
     {{6,17U,31U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"batch-three","BATCH 8 1 0 17 4 10 23 6 7 31",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {8ULL,75ULL,75ULL,true,false,1U},
     {8ULL,76ULL,76ULL,true,false,1U},
     65U,1U,1U,0U,71U,0U,8U,18707U,"20b46ce4dd4cdf1131f8ecabf9416c9d7605e48829d2224ffbc7ab6cdbd42a2e",3U,
     {{1,0U,17U},{4,10U,23U},{6,7U,31U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"status-after-reads","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {8ULL,76ULL,76ULL,true,false,1U},
     {8ULL,76ULL,76ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,8U,18707U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"syntax-known","BAD",-1,false,true,A::invalid,S::syntax,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},
     {8ULL,76ULL,76ULL,true,false,1U},
     {8ULL,76ULL,76ULL,true,false,0U},
     65U,1U,0U,0U,0U,0U,8U,18707U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"stale-export","EXPORT 7 7",-1,false,true,A::ordinary_existing,S::stale,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},
     {8ULL,76ULL,76ULL,true,false,0U},
     {8ULL,76ULL,76ULL,true,false,0U},
     65U,0U,0U,0U,0U,0U,8U,18707U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"stale-read","READ 7 2 0 1",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::stale,c::Status::syntax,p::Status::request,
     {1U,0U,0U,0U,0U,0U},
     {8ULL,76ULL,76ULL,true,false,0U},
     {8ULL,76ULL,76ULL,true,false,1U},
     65U,0U,0U,0U,0U,0U,8U,18707U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"preview-over","READ 8 6 0 257",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::preview_limit,c::Status::syntax,p::Status::request,
     {1U,0U,0U,0U,0U,0U},
     {8ULL,76ULL,76ULL,true,false,1U},
     {8ULL,76ULL,76ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,8U,18707U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"occupied-put","PUT 8 0",8,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::occupied,p::Status::request,
     {1U,0U,1U,1U,1U,0U},
     {8ULL,76ULL,76ULL,true,false,1U},
     {8ULL,76ULL,77ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,8U,18707U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"prestop-replace","REPLACE 8 7",15,true,true,A::ordinary_new,S::cancelled,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},
     {8ULL,76ULL,77ULL,true,false,1U},
     {8ULL,76ULL,77ULL,true,false,0U},
     65U,1U,0U,0U,0U,0U,8U,18707U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"status-after-refusals","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {8ULL,76ULL,77ULL,true,false,0U},
     {8ULL,76ULL,77ULL,true,false,1U},
     65U,0U,0U,0U,0U,0U,8U,18707U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{7,8ULL}}},
    {"replace-7","REPLACE 8 7",15,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {8ULL,76ULL,77ULL,true,false,1U},
     {9ULL,78ULL,78ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,8U,4372U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{6,7ULL},{15,9ULL}}},
    {"replace-6","REPLACE 9 6",14,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {9ULL,78ULL,78ULL,true,false,1U},
     {10ULL,79ULL,79ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,8U,4373U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{14,10ULL},{15,9ULL}}},
    {"replace-pair-status-6","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {10ULL,79ULL,79ULL,true,false,1U},
     {10ULL,79ULL,79ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,8U,4373U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{5,6ULL},{14,10ULL},{15,9ULL}}},
    {"replace-5","REPLACE 10 5",13,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {10ULL,79ULL,79ULL,true,false,1U},
     {11ULL,80ULL,80ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,8U,4629U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{4,5ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"replace-4","REPLACE 11 4",12,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {11ULL,80ULL,80ULL,true,false,1U},
     {12ULL,81ULL,81ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,8U,4885U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{12,12ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"replace-pair-status-4","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {12ULL,81ULL,81ULL,true,false,1U},
     {12ULL,81ULL,81ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,8U,4885U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{3,4ULL},{12,12ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"replace-3","REPLACE 12 3",11,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {12ULL,81ULL,81ULL,true,false,1U},
     {13ULL,82ULL,82ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,8U,4886U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{2,3ULL},{11,13ULL},{12,12ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"replace-2","REPLACE 13 2",10,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {13ULL,82ULL,82ULL,true,false,1U},
     {14ULL,83ULL,83ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,8U,4887U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{10,14ULL},{11,13ULL},{12,12ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"replace-pair-status-2","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {14ULL,83ULL,83ULL,true,false,1U},
     {14ULL,83ULL,83ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,8U,4887U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{1,2ULL},{10,14ULL},{11,13ULL},{12,12ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"replace-1","REPLACE 14 1",9,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {14ULL,83ULL,83ULL,true,false,1U},
     {15ULL,84ULL,84ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,8U,4901U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{0,1ULL},{9,15ULL},{10,14ULL},{11,13ULL},{12,12ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"replace-0","REPLACE 15 0",8,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {15ULL,84ULL,84ULL,true,false,1U},
     {16ULL,85ULL,85ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,8U,4902U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{8,16ULL},{9,15ULL},{10,14ULL},{11,13ULL},{12,12ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"replace-pair-status-0","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {16ULL,85ULL,85ULL,true,false,1U},
     {16ULL,85ULL,85ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,8U,4902U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{8,16ULL},{9,15ULL},{10,14ULL},{11,13ULL},{12,12ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"erase-0","ERASE 16 0 CONFIRM",-1,false,true,A::owned_retirement_only,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {16ULL,85ULL,85ULL,true,false,1U},
     {17ULL,85ULL,85ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,7U,4900U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{9,15ULL},{10,14ULL},{11,13ULL},{12,12ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"erase-status-0","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {17ULL,85ULL,85ULL,true,false,1U},
     {17ULL,85ULL,85ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,7U,4900U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{9,15ULL},{10,14ULL},{11,13ULL},{12,12ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"erase-2","ERASE 17 2 CONFIRM",-1,false,true,A::owned_retirement_only,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {17ULL,85ULL,85ULL,true,false,1U},
     {18ULL,85ULL,85ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,6U,4644U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{9,15ULL},{-1,0ULL},{11,13ULL},{12,12ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"erase-status-2","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {18ULL,85ULL,85ULL,true,false,1U},
     {18ULL,85ULL,85ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,6U,4644U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{9,15ULL},{-1,0ULL},{11,13ULL},{12,12ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"erase-4","ERASE 18 4 CONFIRM",-1,false,true,A::owned_retirement_only,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {18ULL,85ULL,85ULL,true,false,1U},
     {19ULL,85ULL,85ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,5U,4131U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{9,15ULL},{-1,0ULL},{11,13ULL},{-1,0ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"erase-status-4","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {19ULL,85ULL,85ULL,true,false,1U},
     {19ULL,85ULL,85ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,5U,4131U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{9,15ULL},{-1,0ULL},{11,13ULL},{-1,0ULL},{13,11ULL},{14,10ULL},{15,9ULL}}},
    {"erase-6","ERASE 19 6 CONFIRM",-1,false,true,A::owned_retirement_only,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {19ULL,85ULL,85ULL,true,false,1U},
     {20ULL,85ULL,85ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,4U,3106U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{9,15ULL},{-1,0ULL},{11,13ULL},{-1,0ULL},{13,11ULL},{-1,0ULL},{15,9ULL}}},
    {"erase-status-6","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {20ULL,85ULL,85ULL,true,false,1U},
     {20ULL,85ULL,85ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,4U,3106U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{9,15ULL},{-1,0ULL},{11,13ULL},{-1,0ULL},{13,11ULL},{-1,0ULL},{15,9ULL}}},
    {"empty-export","EXPORT 20 0",-1,false,true,A::ordinary_existing,S::export_empty,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {20ULL,85ULL,85ULL,true,false,1U},
     {20ULL,85ULL,85ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,4U,3106U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{9,15ULL},{-1,0ULL},{11,13ULL},{-1,0ULL},{13,11ULL},{-1,0ULL},{15,9ULL}}},
    {"empty-read","READ 20 2 0 1",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::empty,p::Status::request,
     {1U,0U,1U,1U,1U,0U},
     {20ULL,85ULL,85ULL,true,false,1U},
     {20ULL,85ULL,86ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,4U,3106U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{9,15ULL},{-1,0ULL},{11,13ULL},{-1,0ULL},{13,11ULL},{-1,0ULL},{15,9ULL}}},
    {"status-after-empty","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {20ULL,85ULL,86ULL,true,false,1U},
     {20ULL,85ULL,86ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,4U,3106U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{9,15ULL},{-1,0ULL},{11,13ULL},{-1,0ULL},{13,11ULL},{-1,0ULL},{15,9ULL}}},
    {"reuse-0","PUT 20 0",16,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {20ULL,85ULL,86ULL,true,false,1U},
     {21ULL,87ULL,87ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,5U,3109U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{16,21ULL},{9,15ULL},{-1,0ULL},{11,13ULL},{-1,0ULL},{13,11ULL},{-1,0ULL},{15,9ULL}}},
    {"reuse-2","PUT 21 2",17,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {21ULL,87ULL,87ULL,true,false,1U},
     {22ULL,88ULL,88ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,6U,3127U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{16,21ULL},{9,15ULL},{17,22ULL},{11,13ULL},{-1,0ULL},{13,11ULL},{-1,0ULL},{15,9ULL}}},
    {"reuse-4","PUT 22 4",18,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {22ULL,88ULL,88ULL,true,false,1U},
     {23ULL,89ULL,89ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,7U,3160U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{16,21ULL},{9,15ULL},{17,22ULL},{11,13ULL},{18,23ULL},{13,11ULL},{-1,0ULL},{15,9ULL}}},
    {"reuse-6","PUT 23 6",19,false,true,A::ordinary_new,S::worker_result,w::Status::controller_result,c::Status::committed,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {23ULL,89ULL,89ULL,true,false,1U},
     {24ULL,90ULL,90ULL,true,false,1U},
     65U,1U,1U,0U,0U,0U,8U,3418U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{16,21ULL},{9,15ULL},{17,22ULL},{11,13ULL},{18,23ULL},{13,11ULL},{19,24ULL},{15,9ULL}}},
    {"status-after-reuse","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {24ULL,90ULL,90ULL,true,false,1U},
     {24ULL,90ULL,90ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,8U,3418U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{16,21ULL},{9,15ULL},{17,22ULL},{11,13ULL},{18,23ULL},{13,11ULL},{19,24ULL},{15,9ULL}}},
    {"batch-eight","BATCH 24 0 0 3 1 23 8 2 10 8 3 249 8 4 25 8 5 761 8 6 250 8 7 2041 8",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {1U,0U,1U,1U,1U,0U},
     {24ULL,90ULL,90ULL,true,false,1U},
     {24ULL,91ULL,91ULL,true,false,1U},
     65U,1U,1U,0U,59U,0U,8U,3418U,"73c11845bc2b7cf7c872ed1c2f2056d922e08970b9add66691a81ea9bd2b62df",8U,
     {{16,0U,3U},{9,23U,8U},{17,10U,8U},{11,249U,8U},{18,25U,8U},{13,761U,8U},{19,250U,8U},{15,2041U,8U}},
     {{16,21ULL},{9,15ULL},{17,22ULL},{11,13ULL},{18,23ULL},{13,11ULL},{19,24ULL},{15,9ULL}}},
    {"export-boundary-two","EXPORT 24 3",-1,false,true,A::ordinary_existing,S::exported,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {3U,0U,2U,2U,3U,0U},
     {24ULL,91ULL,91ULL,true,false,1U},
     {24ULL,93ULL,93ULL,true,false,3U},
     65U,1U,2U,2U,0U,257U,8U,3418U,"067765450010775364135e59597181d7a2693dbee5efae4e62084bbd1bed18e3",1U,
     {{11,0U,257U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{16,21ULL},{9,15ULL},{17,22ULL},{11,13ULL},{18,23ULL},{13,11ULL},{19,24ULL},{15,9ULL}}},
    {"export-nine","EXPORT 24 7",-1,false,true,A::ordinary_existing,S::exported,w::Status::controller_result,c::Status::restored,p::Status::child_result,
     {10U,0U,9U,9U,10U,0U},
     {24ULL,93ULL,93ULL,true,false,3U},
     {24ULL,102ULL,102ULL,true,false,10U},
     65U,3U,9U,9U,0U,2049U,8U,3418U,"393796ebac820215ed35487dfc12e7450adb8d84bc38a9c33fd1dcc7eb9593e5",1U,
     {{15,0U,2049U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{16,21ULL},{9,15ULL},{17,22ULL},{11,13ULL},{18,23ULL},{13,11ULL},{19,24ULL},{15,9ULL}}},
    {"status-before-close","STATUS",-1,false,true,A::ordinary_existing,S::worker_result,w::Status::controller_result,c::Status::observed,p::Status::child_result,
     {1U,0U,0U,0U,1U,0U},
     {24ULL,102ULL,102ULL,true,false,10U},
     {24ULL,102ULL,102ULL,true,false,1U},
     65U,10U,0U,0U,0U,0U,8U,3418U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{16,21ULL},{9,15ULL},{17,22ULL},{11,13ULL},{18,23ULL},{13,11ULL},{19,24ULL},{15,9ULL}}},
    {"stale-erase","ERASE 23 0 CONFIRM",-1,false,true,A::owned_retirement_only,S::worker_result,w::Status::stale,c::Status::syntax,p::Status::request,
     {1U,0U,0U,0U,0U,0U},
     {24ULL,102ULL,102ULL,true,false,1U},
     {24ULL,102ULL,102ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,8U,3418U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{16,21ULL},{9,15ULL},{17,22ULL},{11,13ULL},{18,23ULL},{13,11ULL},{19,24ULL},{15,9ULL}}},
    {"stale-close","CLOSE 23 CONFIRM_VOLATILE",-1,false,true,A::owned_retirement_only,S::worker_result,w::Status::stale,c::Status::syntax,p::Status::request,
     {1U,0U,0U,0U,0U,0U},
     {24ULL,102ULL,102ULL,true,false,1U},
     {24ULL,102ULL,102ULL,true,false,1U},
     65U,1U,0U,0U,0U,0U,8U,3418U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{16,21ULL},{9,15ULL},{17,22ULL},{11,13ULL},{18,23ULL},{13,11ULL},{19,24ULL},{15,9ULL}}},
    {"close","CLOSE 24 CONFIRM_VOLATILE",-1,false,true,A::owned_retirement_only,S::worker_result,w::Status::closed,c::Status::closed,p::Status::child_result,
     {1U,0U,0U,0U,1U,1U},
     {24ULL,102ULL,102ULL,true,false,1U},
     {24ULL,102ULL,102ULL,false,true,1U},
     65U,1U,0U,0U,0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"post-retired-status","STATUS",-1,false,false,A::invalid,S::retired,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},
     {24ULL,102ULL,102ULL,false,true,1U},
     {24ULL,102ULL,102ULL,false,true,1U},
     0U,0U,0U,0U,0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
    {"post-retired-new","NEW",-1,false,false,A::invalid,S::retired,w::Status::syntax,c::Status::syntax,p::Status::request,
     {0U,0U,0U,0U,0U,0U},
     {24ULL,102ULL,102ULL,false,true,1U},
     {24ULL,102ULL,102ULL,false,true,1U},
     0U,0U,0U,0U,0U,0U,0U,0U,"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",0U,
     {{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U},{-1,0U,0U}},
     {{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL},{-1,0ULL}}},
};
static_assert(std::size(payloads)==20U&&std::size(steps)==68U&&ws::slots==8U&&ob::max_worker_calls==65U);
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
std::vector<Byte> make_payload(const Payload& spec) {
    NEED(spec.size>0U&&spec.size<=ws::max_each);
    std::vector<Byte> out(spec.size);
    for(std::size_t i=0U;i<out.size();++i){
        std::size_t value{};
        if(spec.kind=="constant")value=spec.byte;
        else if(spec.kind=="motif"){
            NEED(!spec.motif.empty()&&spec.motif.size()%2U==0U);
            const auto o=2U*(i%(spec.motif.size()/2U));
            value=nibble(spec.motif[o])*16U+nibble(spec.motif[o+1U]);
        }else{
            NEED(spec.kind=="linear"||spec.kind=="mixed");
            value=i*spec.mul+spec.add;
            if(spec.kind=="mixed"){
                NEED(spec.band>0U);
                value+=(i/spec.band)*spec.band_add;
            }
        }
        out[i]=static_cast<Byte>(value&255U);
    }
    return out;
}

// Exact existing ordinary clear sampler semantics, separate bounded complete
// trace for this long harness. No actual OS pressure/sampler transport.
struct LongSampler {
    std::uint64_t sequence{};
    std::array<char,206U> trace{};
    std::size_t used{};
    const std::atomic_bool* current_stop{};
    void event(char value) {
        NEED(used<trace.size());trace[used++]=value;
    }
    n::Lifecycle start(std::uint64_t bracket,const std::atomic_bool& stop) noexcept {
        event('S');NEED(bracket==5U&&current_stop==&stop&&!stop.load(std::memory_order_seq_cst));
        return {n::Status::ready,n::Uncertain::none};
    }
    n::Observation sample(const std::atomic_bool& stop) noexcept {
        event('O');NEED(current_stop==&stop&&!stop.load(std::memory_order_seq_cst));
        ++sequence;
        return {n::Status::observed,n::Uncertain::none,
            {p::Level::clear,sequence,20ULL*sequence,34222328ULL,34222328ULL},20ULL*sequence+2ULL};
    }
    n::Tick read_tick(const std::atomic_bool& stop) noexcept {
        event('T');NEED(current_stop==&stop&&!stop.load(std::memory_order_seq_cst));
        return {n::Status::tick,n::Uncertain::none,20ULL*sequence+3ULL};
    }
    n::Lifecycle retire() noexcept {
        event('R');NEED(current_stop!=nullptr&&!current_stop->load(std::memory_order_seq_cst));
        return {n::Status::retired,n::Uncertain::none};
    }
};
using Core=ob::OwnedBufferWorkspaceV1<LongSampler>;
static_assert(!std::is_copy_constructible_v<Core>&&!std::is_move_constructible_v<Core>);
void add(ob::Counts& dest,ob::Counts from) noexcept {
    dest.worker+=from.worker;dest.start+=from.start;dest.sample+=from.sample;
    dest.tick+=from.tick;dest.controller+=from.controller;dest.retire+=from.retire;
}
p::Cursor expected_cursor(std::uint64_t seq) noexcept {
    return {seq,20ULL*seq,seq==0ULL?0ULL:20ULL*seq+3ULL};
}
bool known_typed_state(const ob::Reply& reply,const State& expected) noexcept {
    return reply.owner_known&&reply.cursor_known&&!reply.held&&!reply.degraded&&
        reply.generation==expected.generation&&reply.cursor==expected_cursor(expected.cursor)&&
        reply.owner_open==expected.owner&&reply.retired==expected.retired;
}
template<class E> unsigned ordinal(E value) noexcept {return static_cast<unsigned>(value);}
void emit_reply(const Step& expected,const ob::Reply& r,std::string_view output_hash) {
    // All declared scalar fields and every slot field are serialized exactly,
    // with no padding comparison. The full fixed bytes array is independently
    // compared to the frozen literal-derived expected array before this line.
    std::cout<<"ROW "<<expected.name<<" "<<ordinal(r.status)<<" "<<ordinal(r.admitted)<<" "<<r.worker_seen
        <<" "<<ordinal(r.worker_status)<<" "<<ordinal(r.child)<<" "<<ordinal(r.gate)
        <<" "<<r.owner_known<<" "<<r.owner_open<<" "<<r.cursor_known<<" "<<r.retired
        <<" "<<r.held<<" "<<r.degraded<<" "<<r.stop_seen<<" "<<r.cursor.sequence
        <<" "<<r.cursor.measured_ms<<" "<<r.cursor.now_ms<<" "<<r.generation
        <<" "<<r.counts.worker<<" "<<r.counts.start<<" "<<r.counts.sample<<" "<<r.counts.tick
        <<" "<<r.counts.controller<<" "<<r.counts.retire
        <<" "<<r.chunk_attempts<<" "<<r.chunk_complete<<" "<<r.preview_size<<" "<<r.export_size
        <<" "<<r.private_scratch<<" "<<r.occupied<<" "<<r.logical<<" "<<r.named_retained;
    for(const auto& row:r.rows)std::cout<<" "<<row.occupied<<" "<<row.revision
        <<" "<<row.logical<<" "<<row.wire<<" "<<ordinal(row.codec_id);
    std::cout<<" "<<output_hash<<"\n";
}
struct Aggregate {
    ob::Counts calls{};
    std::size_t clear{},old_clear{},new_clear{},chunks{},exports{},exported{},preview{},mutations{},statuses{};
};
} // namespace
int main() {
    const auto config=ob::plan_config({1048576ULL,10ULL,5ULL});
    NEED(config.valid&&config.effective_reserve==2621440ULL);
    std::array<std::vector<Byte>,std::size(payloads)> input{};
    for(std::size_t i=0U;i<input.size();++i){
        context=payloads[i].id;input[i]=make_payload(payloads[i]);
        NEED(input[i].size()==payloads[i].size&&sha(input[i])==payloads[i].hash);
    }
    LongSampler sampler{};Core core(sampler,{1048576ULL,10ULL,5ULL});
    ob::Reply previous{};
    std::size_t ledger_used=0U;
    Aggregate aggregate{};
    for(const auto& expected:steps){
        context=expected.name;
        NEED(known_typed_state(previous,expected.before)&&sampler.sequence==expected.before.sampler&&
            ledger_used==expected.before.ledger);
        NEED(expected.clear==(!previous.held&&!previous.retired));
        if(expected.clear){
            NEED(expected.old_clear==ob::max_worker_calls&&expected.new_clear==ledger_used);
            ++aggregate.clear;aggregate.old_clear+=ob::max_worker_calls;aggregate.new_clear+=ledger_used;
            ledger_used=0U;
        }else NEED(expected.old_clear==0U&&expected.new_clear==0U);
        std::string line(expected.line);
        if(expected.payload>=0){
            const auto index=static_cast<std::size_t>(expected.payload);
            NEED(index<input.size());line.push_back(' ');line+=hex(input[index]);
        }
        NEED(line.size()<=ws::line_limit);
        std::atomic_bool stop{expected.stop};
        const auto old_trace=sampler.used;
        sampler.current_stop=&stop;
        ob::Reply reply{};reply.generation=999U;reply.bytes.fill(Byte{0xa5});
        const auto status=core.dispatch(line,reply,stop);
        sampler.current_stop=nullptr;
        NEED(status==expected.status&&reply.status==expected.status&&reply.admitted==expected.admitted&&
             reply.worker_seen==(expected.counts.worker!=0U)&&reply.worker_status==expected.worker&&
             reply.child==expected.child&&reply.gate==expected.gate);
        NEED(reply.counts==expected.counts);
        NEED(reply.counts.worker<=ob::max_worker_calls-ledger_used);
        ledger_used+=reply.counts.worker;
        NEED(ledger_used==expected.after.ledger&&known_typed_state(reply,expected.after)&&
             sampler.sequence==expected.after.sampler&&reply.stop_seen==expected.stop&&
             stop.load(std::memory_order_seq_cst)==expected.stop);
        NEED((expected.consumed==0U?expected.after.cursor==expected.before.cursor:
              expected.after.cursor>expected.before.cursor&&expected.after.cursor==expected.after.sampler));
        std::string expected_trace;
        NEED(expected.counts.sample==expected.counts.tick&&expected.counts.start<=1U&&expected.counts.retire<=1U);
        if(expected.counts.start!=0U)expected_trace.push_back('S');
        for(std::size_t i=0U;i<expected.counts.sample;++i)expected_trace+="OT";
        if(expected.counts.retire!=0U)expected_trace.push_back('R');
        NEED(sampler.used>=old_trace&&sampler.used-old_trace==expected_trace.size()&&
             std::string_view(sampler.trace.data()+static_cast<std::ptrdiff_t>(old_trace),expected_trace.size())==expected_trace);
        NEED(reply.chunk_attempts==expected.chunks&&reply.chunk_complete==expected.chunks&&
             reply.preview_size==expected.preview&&reply.export_size==expected.exported&&reply.private_scratch==0U);
        std::array<Byte,ws::max_each> exact_bytes{};
        std::size_t offset=0U;
        NEED(expected.segment_count<=ws::slots);
        for(std::size_t i=0U;i<expected.segment_count;++i){
            const auto& segment=expected.segments[i];
            NEED(segment.payload>=0&&static_cast<std::size_t>(segment.payload)<input.size());
            const auto& bytes=input[static_cast<std::size_t>(segment.payload)];
            NEED(segment.length>0U&&segment.offset<=bytes.size()&&segment.length<=bytes.size()-segment.offset&&
                 offset<=exact_bytes.size()&&segment.length<=exact_bytes.size()-offset);
            std::copy_n(bytes.begin()+static_cast<std::ptrdiff_t>(segment.offset),segment.length,
                        exact_bytes.begin()+static_cast<std::ptrdiff_t>(offset));
            offset+=segment.length;
        }
        NEED(offset==expected.preview+expected.exported&&reply.bytes==exact_bytes);
        const auto output_hash=sha(std::span<const Byte>(reply.bytes).first(offset));
        NEED(output_hash==expected.output_hash);
        std::size_t occupied=0U,logical=0U,named=w::store::fixed_named;
        const bool observed=expected.status==S::worker_result&&expected.child==c::Status::observed;
        for(std::size_t i=0U;i<ws::slots;++i){
            const auto& model=expected.slots[i];const auto& row=reply.rows[i];
            if(model.payload>=0){
                const auto k=static_cast<std::size_t>(model.payload);NEED(k<input.size()&&model.revision!=0U);
                ++occupied;logical+=input[k].size();
                if(observed){
                    NEED(row.occupied&&row.revision==model.revision&&row.logical==input[k].size()&&
                         row.wire>w::codec::fixed&&row.wire<=w::codec::fixed+row.logical);
                    const bool raw=row.codec_id==w::codec::Codec::raw;
                    NEED(raw||row.codec_id==w::codec::Codec::js||row.codec_id==w::codec::Codec::jl||
                         row.codec_id==w::codec::Codec::jt||row.codec_id==w::codec::Codec::jr_literal||
                         row.codec_id==w::codec::Codec::jr_tail);
                    NEED(raw?row.wire==w::codec::fixed+row.logical:row.wire<w::codec::fixed+row.logical);
                    named+=row.wire;
                }else NEED(row==ob::SlotSummary{});
            }else NEED(model.revision==0U&&row==ob::SlotSummary{});
        }
        NEED(occupied==expected.occupied&&logical==expected.logical);
        const bool project=expected.status==S::worker_result&&
            (expected.child==c::Status::created||expected.child==c::Status::committed||
             expected.child==c::Status::observed||expected.child==c::Status::restored);
        if(project){
            NEED(reply.occupied==occupied&&reply.logical==logical&&
                reply.named_retained>=w::store::fixed_named+occupied*(w::codec::fixed+1U)&&
                reply.named_retained<=w::store::fixed_named+occupied*w::codec::fixed+logical);
            if(observed)NEED(reply.named_retained==named);
        }else NEED(reply.occupied==0U&&reply.logical==0U&&reply.named_retained==0U);
        emit_reply(expected,reply,output_hash);
        add(aggregate.calls,reply.counts);aggregate.chunks+=reply.chunk_attempts;
        if(reply.export_size!=0U)++aggregate.exports;
        aggregate.exported+=reply.export_size;aggregate.preview+=reply.preview_size;
        if(reply.child==c::Status::committed)++aggregate.mutations;
        if(observed)++aggregate.statuses;
        previous=reply;
    }
    context="final";
    NEED(aggregate.clear==66U&&aggregate.old_clear==4290U&&aggregate.new_clear==138U&&
        aggregate.calls==ob::Counts{139U,1U,102U,102U,135U,1U});
    NEED(aggregate.chunks==76U&&aggregate.exports==4U&&aggregate.exported==18691U&&
         aggregate.preview==161U&&aggregate.mutations==24U&&aggregate.statuses==23U);
    NEED(sampler.used==206U&&sampler.sequence==102ULL&&previous.retired&&!previous.owner_open&&
         previous.generation==24ULL&&previous.cursor==expected_cursor(102ULL)&&ledger_used==1U);
    // The modeled assignment counts are dispatch-entry typed assignments only.
    // The unchanged per-worker reset is counted separately; no timing or memory
    // write/secure erase statement is inferred from this source recurrence.
    std::cout<<"RAM_OWNED_BUFFER_LEDGER_PREFIX_OK steps=68 payloads=20 clear=66 oldEntry=4290 newEntry=138"
        <<" oldBoth=4429 newBoth=277 worker=139 sample=102 tick=102 chunks=76 exports=4"
        <<" exportBytes=18691 preview=161 finalGen=24 finalCursor=102 retired=1 checks="<<checks
        <<" timing=NO secureErase=NO native=NO\n";
    std::cout.flush();
    if(!std::cout.good())return 78;
    return 0;
}
