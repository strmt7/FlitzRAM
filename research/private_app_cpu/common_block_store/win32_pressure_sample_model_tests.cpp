// Original direct inert pressure sampler model controls. All observations and
// handle labels are invented; no Windows/OS/stock/device operation.
#include "win32_pressure_sample_model.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {
namespace model=flitz::research::private_v1_pressure_sample_model;
namespace pressure=flitz::research::private_v1_pressure;
using model::Status;using model::Call;using model::Trace;using model::Reply;using model::Slot;
using model::Packet;using model::Memory;using model::Projection;
using model::Script;using model::Lifecycle;using model::Label;using model::CloseReply;using model::OwnerState;
struct PacketCase {std::string_view id;Packet input;Projection expected;};
constexpr std::array<PacketCase,69U> packets{{
    {"pair-00-00",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,0},{0,0},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-00-01",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,0},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-00-10",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,0},{1,0},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-00-11",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,0},{1,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-01-00",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,0},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-01-01",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-01-10",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{1,0},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-01-11",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{1,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-10-00",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{1,0},{0,0},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-10-01",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{1,0},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-10-10",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{1,0},{1,0},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::pressure,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-10-11",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{1,0},{1,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-11-00",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{1,1},{0,0},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-11-01",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{1,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-11-10",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{1,1},{1,0},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"pair-11-11",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{1,1},{1,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::unavailable,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"age-config0",
     Packet{4ULL,99ULL,0ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::config,Trace{std::array<Call,7U>{},0U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"age-config1001",
     Packet{4ULL,99ULL,1001ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::config,Trace{std::array<Call,7U>{},0U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"cursor-first-contradiction",
     Packet{0ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::cursor,Trace{std::array<Call,7U>{},0U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"cursor-exhausted",
     Packet{18446744073709551615ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::exhausted,Trace{std::array<Call,7U>{},0U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"seq-last-admitted",
     Packet{18446744073709551614ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,18446744073709551615ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"tick-regression",
     Packet{4ULL,99ULL,20ULL,98ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::clock,Trace{std::array<Call,7U>{Call::tick_begin},1U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"tick-same",
     Packet{4ULL,99ULL,20ULL,99ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,99ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"tick-end-regression",
     Packet{4ULL,99ULL,20ULL,100ULL,99ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::clock,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"age-below",
     Packet{4ULL,99ULL,20ULL,100ULL,119ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,100ULL,4294967296ULL,6442450944ULL},119ULL}},
    {"age-exact",
     Packet{4ULL,99ULL,20ULL,100ULL,120ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,100ULL,4294967296ULL,6442450944ULL},120ULL}},
    {"age-over",
     Packet{4ULL,99ULL,20ULL,100ULL,121ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::age,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"tick-max",
     Packet{4ULL,18446744073709551610ULL,20ULL,18446744073709551611ULL,18446744073709551615ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,18446744073709551611ULL,4294967296ULL,6442450944ULL},18446744073709551615ULL}},
    {"tick-zero-first",
     Packet{0ULL,0ULL,20ULL,0ULL,0ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,1ULL,0ULL,4294967296ULL,6442450944ULL},0ULL}},
    {"length63",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{63U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::memory_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory},4U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"length65",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{65U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::memory_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory},4U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"memory-load101",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,101U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::memory_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory},4U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"phys-total0",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,0ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::memory_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory},4U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"phys-over",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,8589934593ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::memory_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory},4U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"commit-total0",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,0ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::memory_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory},4U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"commit-over",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,17179869185ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::memory_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory},4U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"virtual-total0",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,0ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::memory_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory},4U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"virtual-over",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737488355329ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::memory_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory},4U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"extended-nonzero",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,1ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::memory_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory},4U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"memory-load0",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,0U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"memory-load100",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,100U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"phys-zero",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,0ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,100ULL,0ULL,6442450944ULL},110ULL}},
    {"phys-equal",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,8589934592ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,100ULL,8589934592ULL,6442450944ULL},110ULL}},
    {"commit-zero",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,0ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,100ULL,4294967296ULL,0ULL},110ULL}},
    {"commit-equal",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,17179869184ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,100ULL,4294967296ULL,17179869184ULL},110ULL}},
    {"virtual-zero",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,0ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"virtual-equal",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737488355328ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,100ULL,4294967296ULL,6442450944ULL},110ULL}},
    {"mem-u64max",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,18446744073709551615ULL,18446744073709551615ULL,18446744073709551615ULL,18446744073709551615ULL,18446744073709551615ULL,18446744073709551615ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::observed,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},true,false,Slot::none,pressure::Sample{pressure::Level::clear,5ULL,100ULL,18446744073709551615ULL,18446744073709551615ULL},110ULL}},
    {"low1-known-failure",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::fail,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::query_failure,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1},2U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"low1-invalid-handle",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::invalid_handle,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::ownership_unknown,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1},2U},false,true,Slot::low,pressure::Sample{},0ULL}},
    {"low1-bool-sentinel",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{-2147483648,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::query_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1},2U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"high1-known-failure",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::fail,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::query_failure,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1},3U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"high1-invalid-handle",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::invalid_handle,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::ownership_unknown,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1},3U},false,true,Slot::high,pressure::Sample{},0ULL}},
    {"high1-bool-sentinel",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,-2147483648},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::query_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1},3U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"low2-known-failure",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::fail,Reply::ok},-1},
     Projection{Status::query_failure,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2},5U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"low2-invalid-handle",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::invalid_handle,Reply::ok},-1},
     Projection{Status::ownership_unknown,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2},5U},false,true,Slot::low,pressure::Sample{},0ULL}},
    {"low2-bool-sentinel",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{-2147483648,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::query_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2},5U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"high2-known-failure",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::fail},-1},
     Projection{Status::query_failure,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2},6U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"high2-invalid-handle",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::invalid_handle},-1},
     Projection{Status::ownership_unknown,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2},6U},false,true,Slot::high,pressure::Sample{},0ULL}},
    {"high2-bool-sentinel",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,-2147483648},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},-1},
     Projection{Status::query_shape,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2},6U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"mem-failure",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::fail,Reply::ok,Reply::ok},-1},
     Projection{Status::memory_failure,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory},4U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"stop-0",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},0},
     Projection{Status::cancelled,Trace{std::array<Call,7U>{},0U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"stop-1",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},1},
     Projection{Status::cancelled,Trace{std::array<Call,7U>{Call::tick_begin},1U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"stop-2",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},2},
     Projection{Status::cancelled,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1},2U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"stop-3",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},3},
     Projection{Status::cancelled,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1},3U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"stop-4",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},4},
     Projection{Status::cancelled,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory},4U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"stop-5",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},5},
     Projection{Status::cancelled,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2},5U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"stop-6",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},6},
     Projection{Status::cancelled,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2},6U},false,false,Slot::none,pressure::Sample{},0ULL}},
    {"stop-7",
     Packet{4ULL,99ULL,20ULL,100ULL,110ULL,{0,1},{0,1},Memory{64U,50U,8589934592ULL,4294967296ULL,17179869184ULL,6442450944ULL,140737488355328ULL,140737000000000ULL,0ULL},std::array<Reply,5U>{Reply::ok,Reply::ok,Reply::ok,Reply::ok,Reply::ok},7},
     Projection{Status::cancelled,Trace{std::array<Call,7U>{Call::tick_begin,Call::low1,Call::high1,Call::memory,Call::low2,Call::high2,Call::tick_end},7U},false,false,Slot::none,pressure::Sample{},0ULL}},
}};
struct LifeCase {std::string_view id;Script input;Lifecycle expected;};
constexpr std::array<LifeCase,19U> lifecases{{
    {"low-null",
     Script{Label::null_value,Label::absent,CloseReply::absent,CloseReply::absent,-1,Slot::none,Slot::none,false,false,false},
     Lifecycle{Status::start_failed,std::array<OwnerState,2U>{OwnerState::empty,OwnerState::empty},Trace{std::array<Call,7U>{Call::create_low},1U},false,false,Status::invalid}},
    {"low-invalid",
     Script{Label::invalid,Label::absent,CloseReply::absent,CloseReply::absent,-1,Slot::none,Slot::none,false,false,false},
     Lifecycle{Status::ownership_unknown,std::array<OwnerState,2U>{OwnerState::unknown,OwnerState::empty},Trace{std::array<Call,7U>{Call::create_low},1U},false,true,Status::invalid}},
    {"high-null",
     Script{Label::a,Label::null_value,CloseReply::ok,CloseReply::absent,-1,Slot::none,Slot::none,false,false,false},
     Lifecycle{Status::start_failed,std::array<OwnerState,2U>{OwnerState::closed,OwnerState::empty},Trace{std::array<Call,7U>{Call::create_low,Call::create_high,Call::close_low},3U},false,false,Status::invalid}},
    {"high-null-close-unknown",
     Script{Label::a,Label::null_value,CloseReply::fail,CloseReply::absent,-1,Slot::none,Slot::none,false,false,false},
     Lifecycle{Status::ownership_unknown,std::array<OwnerState,2U>{OwnerState::unknown,OwnerState::empty},Trace{std::array<Call,7U>{Call::create_low,Call::create_high,Call::close_low},3U},false,true,Status::invalid}},
    {"high-invalid",
     Script{Label::a,Label::invalid,CloseReply::absent,CloseReply::absent,-1,Slot::none,Slot::none,false,false,false},
     Lifecycle{Status::ownership_unknown,std::array<OwnerState,2U>{OwnerState::owned,OwnerState::unknown},Trace{std::array<Call,7U>{Call::create_low,Call::create_high},2U},false,true,Status::invalid}},
    {"duplicate",
     Script{Label::a,Label::a,CloseReply::absent,CloseReply::absent,-1,Slot::none,Slot::none,false,false,false},
     Lifecycle{Status::ownership_unknown,std::array<OwnerState,2U>{OwnerState::unknown,OwnerState::unknown},Trace{std::array<Call,7U>{Call::create_low,Call::create_high},2U},false,true,Status::invalid}},
    {"ready",
     Script{Label::a,Label::b,CloseReply::absent,CloseReply::absent,-1,Slot::none,Slot::none,false,false,false},
     Lifecycle{Status::ready,std::array<OwnerState,2U>{OwnerState::owned,OwnerState::owned},Trace{std::array<Call,7U>{Call::create_low,Call::create_high},2U},true,false,Status::invalid}},
    {"retire",
     Script{Label::a,Label::b,CloseReply::ok,CloseReply::ok,-1,Slot::none,Slot::none,true,false,false},
     Lifecycle{Status::retired,std::array<OwnerState,2U>{OwnerState::closed,OwnerState::closed},Trace{std::array<Call,7U>{Call::create_low,Call::create_high,Call::close_high,Call::close_low},4U},false,false,Status::invalid}},
    {"high-close-unknown",
     Script{Label::a,Label::b,CloseReply::ok,CloseReply::fail,-1,Slot::none,Slot::none,true,false,false},
     Lifecycle{Status::ownership_unknown,std::array<OwnerState,2U>{OwnerState::owned,OwnerState::unknown},Trace{std::array<Call,7U>{Call::create_low,Call::create_high,Call::close_high},3U},false,true,Status::invalid}},
    {"low-close-unknown",
     Script{Label::a,Label::b,CloseReply::fail,CloseReply::ok,-1,Slot::none,Slot::none,true,false,false},
     Lifecycle{Status::ownership_unknown,std::array<OwnerState,2U>{OwnerState::unknown,OwnerState::closed},Trace{std::array<Call,7U>{Call::create_low,Call::create_high,Call::close_high,Call::close_low},4U},false,true,Status::invalid}},
    {"stop-before",
     Script{Label::absent,Label::absent,CloseReply::absent,CloseReply::absent,0,Slot::none,Slot::none,false,false,false},
     Lifecycle{Status::start_cancelled,std::array<OwnerState,2U>{OwnerState::empty,OwnerState::empty},Trace{std::array<Call,7U>{},0U},false,false,Status::invalid}},
    {"stop-after-low",
     Script{Label::a,Label::absent,CloseReply::ok,CloseReply::absent,1,Slot::none,Slot::none,false,false,false},
     Lifecycle{Status::start_cancelled,std::array<OwnerState,2U>{OwnerState::closed,OwnerState::empty},Trace{std::array<Call,7U>{Call::create_low,Call::close_low},2U},false,false,Status::invalid}},
    {"stop-after-both",
     Script{Label::a,Label::b,CloseReply::ok,CloseReply::ok,2,Slot::none,Slot::none,false,false,false},
     Lifecycle{Status::start_cancelled,std::array<OwnerState,2U>{OwnerState::closed,OwnerState::closed},Trace{std::array<Call,7U>{Call::create_low,Call::create_high,Call::close_high,Call::close_low},4U},false,false,Status::invalid}},
    {"stop-close-unknown",
     Script{Label::a,Label::absent,CloseReply::fail,CloseReply::absent,1,Slot::none,Slot::none,false,false,false},
     Lifecycle{Status::ownership_unknown,std::array<OwnerState,2U>{OwnerState::unknown,OwnerState::empty},Trace{std::array<Call,7U>{Call::create_low,Call::close_low},2U},false,true,Status::invalid}},
    {"low-sample-invalid",
     Script{Label::a,Label::b,CloseReply::ok,CloseReply::ok,-1,Slot::low,Slot::none,true,false,false},
     Lifecycle{Status::ownership_unknown,std::array<OwnerState,2U>{OwnerState::unknown,OwnerState::owned},Trace{std::array<Call,7U>{Call::create_low,Call::create_high,Call::query_low},3U},false,true,Status::invalid}},
    {"high-sample-invalid",
     Script{Label::a,Label::b,CloseReply::ok,CloseReply::ok,-1,Slot::high,Slot::none,true,false,false},
     Lifecycle{Status::ownership_unknown,std::array<OwnerState,2U>{OwnerState::owned,OwnerState::unknown},Trace{std::array<Call,7U>{Call::create_low,Call::create_high,Call::query_low,Call::query_high},4U},false,true,Status::invalid}},
    {"known-sample-failed-retire",
     Script{Label::a,Label::b,CloseReply::ok,CloseReply::ok,-1,Slot::none,Slot::low,true,false,false},
     Lifecycle{Status::retired,std::array<OwnerState,2U>{OwnerState::closed,OwnerState::closed},Trace{std::array<Call,7U>{Call::create_low,Call::create_high,Call::query_low,Call::close_high,Call::close_low},5U},false,false,Status::invalid}},
    {"no-double-retire",
     Script{Label::a,Label::b,CloseReply::ok,CloseReply::ok,-1,Slot::none,Slot::none,true,true,false},
     Lifecycle{Status::retired,std::array<OwnerState,2U>{OwnerState::closed,OwnerState::closed},Trace{std::array<Call,7U>{Call::create_low,Call::create_high,Call::close_high,Call::close_low},4U},false,false,Status::state}},
    {"busy",
     Script{Label::a,Label::b,CloseReply::absent,CloseReply::absent,-1,Slot::none,Slot::none,true,false,true},
     Lifecycle{Status::busy,std::array<OwnerState,2U>{OwnerState::empty,OwnerState::empty},Trace{std::array<Call,7U>{},0U},false,false,Status::invalid}},
}};
static_assert(sizeof(Trace)<=32U&&sizeof(Packet)<=256U&&sizeof(Projection)<=128U&&
              sizeof(Script)<=64U&&sizeof(Lifecycle)<=64U);
std::size_t checks=0U;
void check(bool value,std::string_view message){
    ++checks;
    if(!value)throw std::runtime_error(std::string(message));
}
[[nodiscard]] bool sample_equal(pressure::Sample a,pressure::Sample b) noexcept {
    return a.level==b.level&&a.sequence==b.sequence&&a.measured_ms==b.measured_ms&&
           a.physical_available==b.physical_available&&a.commit_available==b.commit_available;
}
void check_trace(const Trace& actual,const Trace& expected,std::string_view id){
    check(actual==expected&&actual.count<=actual.calls.size(),id);
    for(std::size_t i=0U;i<actual.calls.size();++i)
        check((i<actual.count)==(actual.calls[i]!=Call::none),"closed trace slots");
}
} // namespace
int main(){
    try{
        std::array<std::size_t,20U> sample_hist{},life_hist{};
        std::array<std::size_t,3U> levels{};
        std::size_t sample_calls=0U,consumed=0U,unknown=0U,life_calls=0U,life_unknown=0U;
        for(const auto& row:packets){
            const auto v=model::project(row.input);
            const auto& e=row.expected;
            check(v.status==e.status&&v.consumed==e.consumed&&v.hold==e.hold&&v.unknown_slot==e.unknown_slot,row.id);
            check_trace(v.trace,e.trace,row.id);
            check(sample_equal(v.sample,e.sample)&&v.now==e.now,row.id);
            const auto status=static_cast<std::size_t>(v.status);
            check(status<sample_hist.size(),"sample status extent");
            ++sample_hist[status];sample_calls+=v.trace.count;
            consumed+=static_cast<std::size_t>(v.consumed);unknown+=static_cast<std::size_t>(v.hold);
            if(v.status==Status::observed){
                const auto level=static_cast<std::size_t>(v.sample.level);
                check(level<levels.size()&&v.consumed&&!v.hold&&v.sample.sequence>row.input.prior_sequence&&
                      v.sample.measured_ms==row.input.begin&&v.now==row.input.end&&
                      v.sample.physical_available==row.input.memory.available_physical&&
                      v.sample.commit_available==row.input.memory.available_commit,"observed exact typed join");
                ++levels[level];
            }else{
                check(!v.consumed&&sample_equal(v.sample,pressure::Sample{})&&v.now==0U,"refusal has no sample");
            }
        }
        const auto sc=[&](Status s){return sample_hist[static_cast<std::size_t>(s)];};
        check(sc(Status::observed)==31U&&sc(Status::config)==2U&&sc(Status::cursor)==1U&&
              sc(Status::exhausted)==1U&&sc(Status::clock)==2U&&sc(Status::age)==1U&&
              sc(Status::memory_shape)==10U&&sc(Status::query_failure)==4U&&
              sc(Status::ownership_unknown)==4U&&sc(Status::query_shape)==4U&&
              sc(Status::memory_failure)==1U&&sc(Status::cancelled)==8U,"sample census");
        check(levels==std::array<std::size_t,3U>{16U,1U,14U}&&sample_calls==352U&&consumed==31U&&unknown==4U,"sample totals");
        for(const auto& row:lifecases){
            const auto v=model::lifecycle(row.input);
            const auto& e=row.expected;
            check(v.status==e.status&&v.slots==e.slots&&v.sample==e.sample&&v.hold==e.hold&&v.again==e.again,row.id);
            check_trace(v.trace,e.trace,row.id);
            const auto status=static_cast<std::size_t>(v.status);
            check(status<life_hist.size(),"lifecycle status extent");
            ++life_hist[status];life_calls+=v.trace.count;life_unknown+=static_cast<std::size_t>(v.hold);
            if(v.hold){
                check(!v.sample&&(v.slots[0]==OwnerState::unknown||v.slots[1]==OwnerState::unknown),"sticky graph retained");
            }
        }
        const auto lc=[&](Status s){return life_hist[static_cast<std::size_t>(s)];};
        check(lc(Status::start_failed)==2U&&lc(Status::ownership_unknown)==9U&&lc(Status::ready)==1U&&
              lc(Status::retired)==3U&&lc(Status::start_cancelled)==3U&&lc(Status::busy)==1U&&
              life_calls==49U&&life_unknown==9U,"lifecycle totals");
        std::cout<<"RAM_WIN32_PRESSURE_SAMPLE_MODEL_PASS samples=69 observed=31 clear=16 pressure=1 unavailable=14 refused=38 calls=352 consumed=31 unknown=4 lifecycles=19 life_calls=49 life_unknown=9 checks="
                 <<checks<<" stock=NO os=NO handles=FAKE actual_pressure=UNASSESSED product=NO\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
