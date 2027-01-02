// Original explicit Win32 session for private-app advisory observations.
// No allocation, wait, memory-pressure manipulation, fallback or loader.
#include "win32_pressure_session_v1.hpp"
#if !defined(_WIN32) || !defined(_WIN64) || !defined(_M_X64) || !defined(_MSC_VER)
#error Win32 pressure session requires the separately qualified MSVC x64 profile
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <memoryapi.h>
#include <sysinfoapi.h>
#include <handleapi.h>
#include <functional>
#include <limits>
#include <span>
#include <type_traits>

namespace flitz::research::private_v1_win32_pressure {
namespace {
static_assert(std::is_same_v<HANDLE,void*>);
static_assert(sizeof(BOOL)==4U&&sizeof(DWORD)==4U&&sizeof(DWORDLONG)==8U);
static_assert(sizeof(MEMORYSTATUSEX)==64U);
static_assert(std::is_same_v<BOOL,int>);
struct Unlock final {
    std::atomic_flag& flag;
    ~Unlock() noexcept {flag.clear(std::memory_order_release);}
};
[[nodiscard]] bool stopped(const std::atomic_bool& stop) noexcept {
    return stop.load(std::memory_order_seq_cst);
}
[[nodiscard]] bool valid_handle(void* h) noexcept {
    return h!=nullptr&&h!=INVALID_HANDLE_VALUE;
}
[[nodiscard]] bool memory_shape(const MEMORYSTATUSEX& m) noexcept {
    return m.dwLength==sizeof(MEMORYSTATUSEX)&&m.dwMemoryLoad<=100U&&
           m.ullTotalPhys!=0U&&m.ullAvailPhys<=m.ullTotalPhys&&
           m.ullTotalPageFile!=0U&&m.ullAvailPageFile<=m.ullTotalPageFile&&
           m.ullTotalVirtual!=0U&&m.ullAvailVirtual<=m.ullTotalVirtual&&
           m.ullAvailExtendedVirtual==0U;
}
} // namespace

bool Win32PressureSessionV1::aliases(const std::atomic_bool& stop) const noexcept {
    const auto owner=std::as_bytes(std::span<const Win32PressureSessionV1>(this,1U));
    const auto token=std::as_bytes(std::span<const std::atomic_bool>(&stop,1U));
    const auto less=std::less<const std::byte*>{};
    return less(owner.data(),token.data()+token.size())&&
           less(token.data(),owner.data()+owner.size());
}

Uncertain Win32PressureSessionV1::unknown_slots() const noexcept {
    unsigned mask=0U;
    for(std::size_t i=0U;i<slots_.size();++i){
        if(slots_[i].owner==Owner::reserved||slots_[i].owner==Owner::uncertain)
            mask|=1U<<i;
    }
    if(mask==0U&&phase_==Phase::unknown)mask=3U;
    return static_cast<Uncertain>(mask);
}

bool Win32PressureSessionV1::ready_exact() noexcept {
    if(phase_!=Phase::ready)return false;
    bool exact=true;
    for(auto& slot:slots_){
        if(slot.owner!=Owner::owned||!valid_handle(slot.value)){
            slot.owner=Owner::uncertain;exact=false;
        }
    }
    if(slots_[0].value==slots_[1].value){
        slots_[0].owner=slots_[1].owner=Owner::uncertain;exact=false;
    }
    if(!exact)phase_=Phase::unknown;
    return exact;
}

Lifecycle Win32PressureSessionV1::retire_locked(Status terminal) noexcept {
    if(phase_==Phase::unknown)return {Status::ownership_unknown,unknown_slots()};
    // Complete preflight before the first close. A contradictory graph is
    // sticky; never close another owner after encountering uncertainty.
    for(auto& slot:slots_){
        if((slot.owner==Owner::owned&&!valid_handle(slot.value))||
           (slot.owner!=Owner::owned&&slot.owner!=Owner::empty&&slot.owner!=Owner::closed)||
           ((slot.owner==Owner::empty||slot.owner==Owner::closed)&&slot.value!=nullptr)){
            slot.owner=Owner::uncertain;phase_=Phase::unknown;
        }
    }
    if(slots_[0].owner==Owner::owned&&slots_[1].owner==Owner::owned&&slots_[0].value==slots_[1].value){
        slots_[0].owner=slots_[1].owner=Owner::uncertain;phase_=Phase::unknown;
    }
    if(phase_==Phase::unknown)return {Status::ownership_unknown,unknown_slots()};
    for(std::size_t next=slots_.size();next!=0U;--next){
        auto& slot=slots_[next-1U];
        if(slot.owner!=Owner::owned)continue;
        // Retain the identity before the call; no destructor/second attempt.
        slot.owner=Owner::uncertain;
        phase_=Phase::unknown;
        BOOL result=FALSE;
        try {result=::CloseHandle(slot.value);} catch (...) {
            return {Status::ownership_unknown,unknown_slots()};
        }
        if(result==FALSE)return {Status::ownership_unknown,unknown_slots()};
        slot.value=nullptr;slot.owner=Owner::closed;phase_=Phase::failed;
    }
    phase_=Phase::retired;
    return {terminal,Uncertain::none};
}

Lifecycle Win32PressureSessionV1::start(std::uint64_t maximum_bracket_ms,const std::atomic_bool& stop) noexcept {
    if(aliases(stop))return {Status::alias};
    if(busy_.test_and_set(std::memory_order_acquire))return {Status::busy};
    const Unlock unlock{busy_};
    if(phase_==Phase::unknown)return {Status::ownership_unknown,unknown_slots()};
    if(phase_!=Phase::cold)return {Status::state};
    if(maximum_bracket_ms==0U||maximum_bracket_ms>1000U)return {Status::config};
    phase_=Phase::opening;
    maximum_bracket_ms_=maximum_bracket_ms;
    if(stopped(stop))return retire_locked(Status::start_cancelled);
    for(std::size_t i=0U;i<slots_.size();++i){
        auto& slot=slots_[i];
        // The native result is stored directly in the caller's reserved graph
        // before any result classification or possible successor operation.
        slot.owner=Owner::reserved;phase_=Phase::unknown;
        try {
            slot.value=::CreateMemoryResourceNotification(i==0U?LowMemoryResourceNotification:HighMemoryResourceNotification);
        } catch (...) {
            slot.owner=Owner::uncertain;
            return {Status::ownership_unknown,unknown_slots()};
        }
        if(slot.value==nullptr){
            slot.owner=Owner::empty;phase_=Phase::opening;
            return retire_locked(Status::start_failed);
        }
        if(!valid_handle(slot.value)){
            slot.owner=Owner::uncertain;return {Status::ownership_unknown,unknown_slots()};
        }
        if(i!=0U&&slot.value==slots_[0].value){
            slots_[0].owner=slot.owner=Owner::uncertain;
            return {Status::ownership_unknown,unknown_slots()};
        }
        slot.owner=Owner::owned;phase_=Phase::opening;
        if(stopped(stop))return retire_locked(Status::start_cancelled);
    }
    phase_=Phase::ready;return {Status::ready,Uncertain::none};
}

Status Win32PressureSessionV1::query(std::size_t index,int& condition) noexcept {
    auto& slot=slots_[index]; // only fixed internal ordinals 0/1
    condition=-1;
    // An ambiguous return/exception may invalidate precisely this held slot;
    // mark it unknown before the call, restoring known only on a classifiable
    // return. GetLastError is the immediate next API on a zero result.
    slot.owner=Owner::uncertain;phase_=Phase::unknown;
    BOOL result=FALSE;
    DWORD error=ERROR_SUCCESS;
    try {
        result=::QueryMemoryResourceNotification(slot.value,&condition);
        if(result==FALSE)error=::GetLastError();
    } catch (...) {
        return Status::ownership_unknown;
    }
    if(result==FALSE&&error==ERROR_INVALID_HANDLE)return Status::ownership_unknown;
    slot.owner=Owner::owned;phase_=Phase::ready;
    if(result==FALSE)return Status::query_failure;
    if(condition!=0&&condition!=1)return Status::query_shape;
    return Status::observed;
}

Observation Win32PressureSessionV1::fail_sample(Status status) noexcept {
    if(phase_==Phase::unknown)return {Status::ownership_unknown,unknown_slots()};
    // No continuation or retry after a started sample fails. A known graph
    // remains explicitly retireable. All failure payload fields stay default.
    phase_=Phase::failed;
    return {status};
}

Observation Win32PressureSessionV1::sample(const std::atomic_bool& stop) noexcept {
    if(aliases(stop))return {Status::alias};
    if(busy_.test_and_set(std::memory_order_acquire))return {Status::busy};
    const Unlock unlock{busy_};
    if(!ready_exact())return phase_==Phase::unknown?
        Observation{Status::ownership_unknown,unknown_slots()}:Observation{Status::state};
    if(sequence_==(std::numeric_limits<std::uint64_t>::max)())return {Status::exhausted};
    if(stopped(stop))return {Status::cancelled_before_contact};
    const std::uint64_t begin=::GetTickCount64();
    if(begin<last_end_)return fail_sample(Status::clock);
    std::array<int,2> before{},after{};
    auto read_pair=[&](std::array<int,2>& pair) noexcept {
        for(std::size_t i=0U;i<pair.size();++i){
            if(stopped(stop))return Status::cancelled;
            const auto result=query(i,pair[i]);
            if(result!=Status::observed)return result;
        }
        return Status::observed;
    };
    const auto first=read_pair(before);
    if(first!=Status::observed)return fail_sample(first);
    if(stopped(stop))return fail_sample(Status::cancelled);
    MEMORYSTATUSEX memory{};
    memory.dwLength=static_cast<DWORD>(sizeof(memory));
    if(::GlobalMemoryStatusEx(&memory)==FALSE)return fail_sample(Status::memory_failure);
    if(!memory_shape(memory))return fail_sample(Status::memory_shape);
    const auto second=read_pair(after);
    if(second!=Status::observed)return fail_sample(second);
    if(stopped(stop))return fail_sample(Status::cancelled);
    const std::uint64_t end=::GetTickCount64();
    if(end<begin)return fail_sample(Status::clock);
    if(end-begin>maximum_bracket_ms_)return fail_sample(Status::age);
    if(stopped(stop))return fail_sample(Status::cancelled);
    auto level=pressure::Level::unavailable;
    if(before==after){
        if(before[0]==0&&before[1]==1)level=pressure::Level::clear;
        else if(before[0]==1&&before[1]==0)level=pressure::Level::pressure;
    }
    // Final stop already linearized. No fallible operation after publication.
    const std::uint64_t next=sequence_+1U;
    const pressure::Sample result{level,next,begin,memory.ullAvailPhys,memory.ullAvailPageFile};
    sequence_=next;last_end_=end;
    return {Status::observed,Uncertain::none,result,end};
}

Tick Win32PressureSessionV1::read_tick(const std::atomic_bool& stop) noexcept {
    if(aliases(stop))return {Status::alias};
    if(busy_.test_and_set(std::memory_order_acquire))return {Status::busy};
    const Unlock unlock{busy_};
    if(!ready_exact())return phase_==Phase::unknown?
        Tick{Status::ownership_unknown,unknown_slots()}:Tick{Status::state};
    if(stopped(stop))return {Status::cancelled_before_contact};
    const std::uint64_t now=::GetTickCount64();
    if(now<last_end_){phase_=Phase::failed;return {Status::clock};}
    if(stopped(stop)){phase_=Phase::failed;return {Status::cancelled};}
    return {Status::tick,Uncertain::none,now};
}

Lifecycle Win32PressureSessionV1::retire() noexcept {
    if(busy_.test_and_set(std::memory_order_acquire))return {Status::busy};
    const Unlock unlock{busy_};
    if(phase_==Phase::unknown)return {Status::ownership_unknown,unknown_slots()};
    if(phase_!=Phase::ready&&phase_!=Phase::failed)return {Status::state};
    return retire_locked(Status::retired);
}
} // namespace flitz::research::private_v1_win32_pressure
