// Original inert test-only model of the prospective Win32 pressure sampler.
// No Windows headers, API, real handles, stock, owner, OS or device operation.
#pragma once
#include "pressure_store_v1.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>

namespace flitz::research::private_v1_pressure_sample_model {
namespace pressure=flitz::research::private_v1_pressure;
enum class Status : std::uint8_t {
    invalid, config, cursor, exhausted, clock, age, query_failure, query_shape,
    ownership_unknown, memory_failure, memory_shape, cancelled, observed,
    busy, start_failed, start_cancelled, ready, retired, sample_failed, state
};
enum class Call : std::uint8_t {
    none, tick_begin, low1, high1, memory, low2, high2, tick_end,
    create_low, create_high, close_low, close_high, query_low, query_high
};
enum class Reply : std::uint8_t { ok, fail, invalid_handle };
enum class Slot : std::uint8_t { none, low, high };
struct Trace {
    std::array<Call,7U> calls{};
    std::size_t count{};
    bool operator==(const Trace&) const noexcept=default;
    [[nodiscard]] bool add(Call call) noexcept {
        if(call==Call::none||count>=calls.size())return false;
        calls[count++]=call;return true;
    }
};
struct Memory {
    std::uint32_t length{},load{};
    std::uint64_t total_physical{},available_physical{},total_commit{},available_commit{};
    std::uint64_t total_virtual{},available_virtual{},extended{};
};
struct Packet {
    std::uint64_t prior_sequence{},prior_end{},maximum_age{},begin{},end{};
    std::array<std::int32_t,2U> before{},after{};
    Memory memory{};
    std::array<Reply,5U> replies{};
    // Synthetic point count only. A negative one means no simulated cancellation.
    std::int32_t stop_after{-1};
};
struct Projection {
    Status status{Status::invalid};
    Trace trace{};
    bool consumed{},hold{};
    Slot unknown_slot{Slot::none};
    pressure::Sample sample{};
    std::uint64_t now{};
};
[[nodiscard]] inline bool memory_shape(Memory m) noexcept {
    return m.length==64U&&m.load<=100U&&m.total_physical!=0U&&
           m.available_physical<=m.total_physical&&m.total_commit!=0U&&
           m.available_commit<=m.total_commit&&m.total_virtual!=0U&&
           m.available_virtual<=m.total_virtual&&m.extended==0U;
}
[[nodiscard]] inline Projection project(Packet p) noexcept {
    Projection out{};
    if(p.maximum_age==0U||p.maximum_age>1000U){out.status=Status::config;return out;}
    if(p.prior_sequence==0U&&p.prior_end!=0U){out.status=Status::cursor;return out;}
    if(p.prior_sequence==(std::numeric_limits<std::uint64_t>::max)()){out.status=Status::exhausted;return out;}
    if(p.stop_after < -1 || p.stop_after > 7)return out;
    auto stop=[&]() noexcept {
        if(p.stop_after>=0&&out.trace.count==static_cast<std::size_t>(p.stop_after)){
            out.status=Status::cancelled;return true;
        }
        return false;
    };
    auto query=[&](Call call,Reply reply,std::int32_t condition,Slot slot) noexcept {
        if(stop())return false;
        if(!out.trace.add(call))return false;
        switch(reply){
        case Reply::invalid_handle:
            out.status=Status::ownership_unknown;out.hold=true;out.unknown_slot=slot;return false;
        case Reply::fail:out.status=Status::query_failure;return false;
        case Reply::ok:break;
        default:out.status=Status::invalid;return false;
        }
        if(condition!=0&&condition!=1){out.status=Status::query_shape;return false;}
        return true;
    };
    if(stop())return out;
    if(!out.trace.add(Call::tick_begin))return out;
    if(p.begin<p.prior_end){out.status=Status::clock;return out;}
    if(!query(Call::low1,p.replies[0],p.before[0],Slot::low)||
       !query(Call::high1,p.replies[1],p.before[1],Slot::high))return out;
    if(stop())return out;
    if(!out.trace.add(Call::memory))return out;
    if(p.replies[2]==Reply::fail){out.status=Status::memory_failure;return out;}
    if(p.replies[2]!=Reply::ok)return out;
    if(!memory_shape(p.memory)){out.status=Status::memory_shape;return out;}
    if(!query(Call::low2,p.replies[3],p.after[0],Slot::low)||
       !query(Call::high2,p.replies[4],p.after[1],Slot::high))return out;
    if(stop())return out;
    if(!out.trace.add(Call::tick_end))return out;
    if(p.end<p.begin){out.status=Status::clock;return out;}
    if(p.end-p.begin>p.maximum_age){out.status=Status::age;return out;}
    if(stop())return out;
    auto level=pressure::Level::unavailable;
    if(p.before==p.after){
        if(p.before[0]==0&&p.before[1]==1)level=pressure::Level::clear;
        else if(p.before[0]==1&&p.before[1]==0)level=pressure::Level::pressure;
    }
    out.status=Status::observed;out.consumed=true;
    out.sample={level,p.prior_sequence+1U,p.begin,p.memory.available_physical,p.memory.available_commit};
    out.now=p.end;
    return out;
}
// Fake labels only. Never reinterpret as a Windows HANDLE or perform an API call.
enum class Label : std::uint8_t { absent, a, b, null_value, invalid };
enum class CloseReply : std::uint8_t { absent, ok, fail };
enum class OwnerState : std::uint8_t { empty, owned, closed, unknown };
struct Script {
    Label low{},high{};
    CloseReply close_low{},close_high{};
    std::int32_t stop_after{-1};
    Slot query_invalid{},query_known_failure{};
    bool retire{},retire_again{},busy{};
};
struct Lifecycle {
    Status status{Status::invalid};
    std::array<OwnerState,2U> slots{};
    Trace trace{};
    bool sample{},hold{};
    Status again{Status::invalid};
};
[[nodiscard]] inline Lifecycle lifecycle(Script s) noexcept {
    Lifecycle out{};
    auto finish=[&](Status status) noexcept {
        out.status=status;out.sample=(status==Status::ready);out.hold=(status==Status::ownership_unknown);
        return out;
    };
    auto retire=[&](Status terminal) noexcept {
        // Reverse exact order; stop on first uncertain close, retain the graph.
        for(std::size_t next=2U;next!=0U;--next){
            const auto i=next-1U;
            if(out.slots[i]!=OwnerState::owned){
                if(out.slots[i]!=OwnerState::empty&&out.slots[i]!=OwnerState::closed)
                    return finish(Status::ownership_unknown);
                continue;
            }
            if(!out.trace.add(i==1U?Call::close_high:Call::close_low))return finish(Status::invalid);
            const auto reply=i==1U?s.close_high:s.close_low;
            if(reply!=CloseReply::ok){out.slots[i]=OwnerState::unknown;return finish(Status::ownership_unknown);}
            out.slots[i]=OwnerState::closed;
        }
        return finish(terminal);
    };
    if(s.busy)return finish(Status::busy);
    if(s.stop_after==0)return finish(Status::start_cancelled);
    if(s.stop_after < -1 || s.stop_after > 2)return finish(Status::invalid);
    const std::array<Label,2U> labels{s.low,s.high};
    for(std::size_t i=0U;i<labels.size();++i){
        if(!out.trace.add(i==0U?Call::create_low:Call::create_high))return finish(Status::invalid);
        const auto label=labels[i];
        if(label==Label::null_value)return retire(Status::start_failed);
        if(label!=Label::a&&label!=Label::b){out.slots[i]=OwnerState::unknown;return finish(Status::ownership_unknown);}
        if(i!=0U&&label==labels[0]){
            out.slots[0]=out.slots[1]=OwnerState::unknown;
            return finish(Status::ownership_unknown);
        }
        out.slots[i]=OwnerState::owned;
        if(s.stop_after>=0&&static_cast<std::size_t>(s.stop_after)==i+1U)return retire(Status::start_cancelled);
    }
    if(s.query_invalid!=Slot::none){
        if(s.query_invalid!=Slot::low&&s.query_invalid!=Slot::high)return finish(Status::invalid);
        if(!out.trace.add(Call::query_low))return finish(Status::invalid);
        if(s.query_invalid==Slot::high&&!out.trace.add(Call::query_high))return finish(Status::invalid);
        out.slots[s.query_invalid==Slot::low?0U:1U]=OwnerState::unknown;
        return finish(Status::ownership_unknown);
    }
    if(s.query_known_failure!=Slot::none){
        if(s.query_known_failure!=Slot::low||!out.trace.add(Call::query_low))return finish(Status::invalid);
        if(!s.retire)return finish(Status::sample_failed);
    }
    if(s.retire){
        auto result=retire(Status::retired);
        if(s.retire_again&&result.status==Status::retired)result.again=Status::state;
        return result;
    }
    return finish(Status::ready);
}
} // namespace flitz::research::private_v1_pressure_sample_model
