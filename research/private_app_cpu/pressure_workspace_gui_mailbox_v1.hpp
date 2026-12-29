// Original bounded portable pressure workspace mailbox. Actual maintained
// WorkerCore, pure typed intent model. No native thread/GUI/OS operation.
// Caller retains complete nonmoving bridge/sampler graph on uncertainty.
#pragma once
#include "pressure_workspace_gui_model_v1.hpp"
#include "pressure_workspace_worker_v1_detail.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace flitz::research::private_v1_pressure_mailbox {
namespace g=flitz::research::private_v1_pressure_gui;
namespace w=flitz::research::private_v1_pressure_worker;
namespace p=w::pressure;
namespace c=w::controller;
using Byte=w::Byte;
using Command=w::Command;
using Code=g::Code;
enum class ObserveCode : std::uint8_t { observed,busy,alias };
using SlotSummary=w::SlotSummary;
struct Presentation {
    g::View view{};
    std::array<SlotSummary,w::workspace::slots> rows{};
    std::array<Byte,w::preview_bytes_limit> preview{};
    constexpr bool operator==(const Presentation&) const noexcept=default;
};
static_assert(g::worker_outer==w::total_outer&&g::ui_outer==524288U&&
    g::preview_bytes_limit==w::preview_bytes_limit&&g::line_limit==w::workspace::line_limit&&
    g::slots==w::workspace::slots&&g::each==w::workspace::max_each&&g::wire_header==w::codec::fixed&&
    g::fixed_named==w::store::fixed_named);
namespace detail {
[[nodiscard]] inline g::Op op(w::workspace::Op v) noexcept {
    using A=w::workspace::Op;using B=g::Op;
    switch(v){
    case A::create:return B::create;case A::status:return B::status;case A::put:return B::put;
    case A::replace:return B::replace;case A::read:return B::read;case A::batch:return B::batch;
    case A::erase:return B::erase;case A::close:return B::close;
    default:return B::invalid;
    }
}
[[nodiscard]] inline bool worker_status(w::Status v,g::WorkerStatus& out) noexcept {
    using A=w::Status;using B=g::WorkerStatus;
    switch(v){
    case A::syntax:out=B::syntax;break;case A::alias:out=B::alias;break;
    case A::busy:out=B::busy;break;case A::configuration:out=B::configuration;break;
    case A::state:out=B::state;break;case A::stale:out=B::stale;break;
    case A::preview_limit:out=B::preview_limit;break;case A::cancelled:out=B::cancelled;break;
    case A::sampler_failed:out=B::sampler_failed;break;case A::controller_result:out=B::controller_result;break;
    case A::closed:out=B::closed;break;case A::held:out=B::held;break;default:return false;
    }
    return true;
}
[[nodiscard]] inline bool child_status(c::Status v,g::ChildStatus& out) noexcept {
    using A=c::Status;using B=g::ChildStatus;
    switch(v){
    case A::syntax:out=B::syntax;break;case A::alias:out=B::alias;break;
    case A::busy:out=B::busy;break;case A::configuration:out=B::configuration;break;
    case A::state:out=B::state;break;case A::stale:out=B::stale;break;
    case A::occupied:out=B::occupied;break;case A::empty:out=B::empty;break;case A::extent:out=B::extent;break;
    case A::cancelled:out=B::cancelled;break;case A::sample_required:out=B::sample_required;break;
    case A::sample_unexpected:out=B::sample_unexpected;break;case A::sample_refused:out=B::sample_refused;break;
    case A::child_refused:out=B::child_refused;break;case A::quarantined:out=B::quarantined;break;
    case A::created:out=B::created;break;case A::observed:out=B::observed;break;
    case A::committed:out=B::committed;break;case A::restored:out=B::restored;break;
    case A::closed:out=B::closed;break;default:return false;
    }
    return true;
}
[[nodiscard]] inline bool cursor_join(p::Cursor prior,p::Cursor next,std::uint64_t age) noexcept {
    if(next.sequence<prior.sequence)return false;
    if(next.sequence==prior.sequence)return next==prior;
    return next.measured_ms>=prior.measured_ms&&next.now_ms>=prior.now_ms&&
        next.now_ms>=next.measured_ms&&next.now_ms-next.measured_ms<=age;
}
[[nodiscard]] inline bool rows_join(const w::Reply& r) noexcept {
    const bool status=r.status==w::Status::controller_result&&r.controller_status==c::Status::observed;
    if(!status)return std::all_of(r.rows.begin(),r.rows.end(),[](SlotSummary x) noexcept{return x==SlotSummary{};});
    std::size_t count=0U,logical=0U,named=w::store::fixed_named;
    for(const auto& row:r.rows){
        if(!row.occupied){if(row!=SlotSummary{})return false;continue;}
        if(row.revision==0U||row.revision>r.generation||row.logical==0U||row.logical>w::workspace::max_each||
            row.wire<=w::codec::fixed||row.wire>w::codec::fixed+row.logical)return false;
        switch(row.codec_id){
        case w::codec::Codec::raw:if(row.wire!=w::codec::fixed+row.logical)return false;break;
        case w::codec::Codec::js:case w::codec::Codec::jl:case w::codec::Codec::jt:
        case w::codec::Codec::jr_literal:case w::codec::Codec::jr_tail:
            if(row.wire>=w::codec::fixed+row.logical)return false;
            break;
        default:return false;
        }
        ++count;logical+=row.logical;named+=row.wire;
    }
    return count==r.occupied&&logical==r.logical&&named==r.named_retained;
}
[[nodiscard]] inline bool preview_join(const w::Reply& r) noexcept {
    if(r.preview_size>r.preview.size())return false;
    if(r.preview_size!=0U&&(r.status!=w::Status::controller_result||r.controller_status!=c::Status::restored))return false;
    return std::all_of(r.preview.begin()+static_cast<std::ptrdiff_t>(r.preview_size),r.preview.end(),
        [](Byte b) noexcept{return b==Byte{};});
}
[[nodiscard]] inline w::Config worker_config(g::Config input,g::ConfigPlan plan) noexcept {
    if(!plan.valid)return {};
    return {plan.worker_base,input.age,input.bracket};
}
}
template<class Sampler> class Bridge final {
    using Core=w::detail::WorkerCore<Sampler>;
  public:
    // Opaque direct-return receipt. Future native thread owner must also know
    // external thread/transport retirement before presenting this receipt.
    // Portable direct tests do not establish any native thread join.
    class DirectReceipt final {
      public:
        DirectReceipt() noexcept=default;
        DirectReceipt(const DirectReceipt&)=delete;
        DirectReceipt& operator=(const DirectReceipt&)=delete;
        DirectReceipt(DirectReceipt&& other) noexcept:bridge_(other.bridge_),id_(other.id_),live_(other.live_),
            consumed_(other.consumed_) {other.bridge_=nullptr;other.id_=0U;other.live_=false;other.consumed_=false;}
        DirectReceipt& operator=(DirectReceipt&&)=delete;
        ~DirectReceipt() noexcept=default;
        [[nodiscard]] bool live() const noexcept {return live_;}
        [[nodiscard]] std::uint64_t id() const noexcept {return id_;}
      private:
        friend class Bridge;
        explicit DirectReceipt(Bridge* b,std::uint64_t id) noexcept:bridge_(b),id_(id),live_(true){}
        Bridge* bridge_{};std::uint64_t id_{};bool live_{},consumed_{};
    };
    struct RunResult {
        Code code{Code::busy};
        DirectReceipt receipt{};
    };
    explicit Bridge(Sampler& sampler,g::Config config) noexcept:
        sampler_(sampler),config_(config),plan_(g::config_plan(config)),worker_(sampler,detail::worker_config(config,plan_)) {
        static_assert(std::is_nothrow_copy_assignable_v<Command>&&std::is_nothrow_copy_assignable_v<w::Reply>&&
            std::is_nothrow_constructible_v<std::atomic_bool,bool>);
        static_assert(sizeof(Bridge)-sizeof(Core)+sizeof(Command)*2U+sizeof(w::Reply)*2U+
            sizeof(Presentation)*2U+(g::line_limit+1U)*(sizeof(wchar_t)+1U)+(g::preview_bytes_limit*2U+1U)+
            65536U<=g::ui_outer);
    }
    Bridge(const Bridge&)=delete;Bridge& operator=(const Bridge&)=delete;
    Bridge(Bridge&&)=delete;Bridge& operator=(Bridge&&)=delete;
    ~Bridge() noexcept=default;
    [[nodiscard]] Code post(std::string_view line) noexcept {
        if(line.size()>g::line_limit||line.empty())return Code::shape;
        if(alias(std::as_bytes(std::span<const char>{line.data(),line.size()})))return Code::alias;
        w::detail::Lock lock(entered_);if(!lock.held)return Code::busy;
        if(!plan_.valid)return Code::shape;
        const auto phase=model_.view().phase;
        if(phase==g::Phase::held)return Code::held;
        if(phase==g::Phase::retired)return Code::retired;
        if(phase!=g::Phase::ready)return Code::busy;
        const bool ascii=std::all_of(line.begin(),line.end(),[](char x) noexcept {
            return static_cast<unsigned char>(x)<=127U;
        });
        const auto shape=w::workspace::parse(line);
        const auto valid=w::workspace::canonical_command(shape);
        const auto o=detail::op(shape.op);
        const auto preview=valid?w::detail::requested_preview(shape):0U;
        const auto code=model_.submit({o,shape.generation,preview,line.size(),shape.confirmed,ascii,valid,false});
        if(code!=Code::queued)return code;
        // Exact fresh flag object, never reset a previously requested flag.
        if(stop_.has_value())return quarantine_locked();
        stop_.emplace(false);command_=shape;reply_=w::Reply{};
        clear_shown();return code;
    }
    [[nodiscard]] Code cancel(std::uint64_t id) noexcept {
        w::detail::Lock lock(entered_);if(!lock.held)return Code::busy;
        const auto v=model_.view();
        if(v.phase==g::Phase::running&&v.active==id&&ready_id_.load(std::memory_order_acquire)==id)
            return Code::late_ui;
        const auto code=model_.cancel(id);
        if(code==Code::cancel_requested){
            if(!stop_.has_value())return quarantine_locked();
            stop_->store(true,std::memory_order_seq_cst);
        }
        return code;
    }
    [[nodiscard]] Code window_close() noexcept {
        w::detail::Lock lock(entered_);if(!lock.held)return Code::busy;
        return model_.window_close();
    }
    [[nodiscard]] ObserveCode snapshot(Presentation& out) noexcept {
        if(alias(w::detail::object_bytes(out)))return ObserveCode::alias;
        w::detail::Lock lock(entered_);if(!lock.held)return ObserveCode::busy;
        const auto v=model_.view();
        out=shown_;out.view=v;return ObserveCode::observed;
    }
    // Worker-side direct invocation, exactly one claim, no outer lock during
    // actual pressure/codec/controller. No external thread launch in this type.
    [[nodiscard]] RunResult run_one(std::uint64_t id) noexcept {
        const std::atomic_bool* flag=nullptr;
        {
            w::detail::Lock lock(entered_);if(!lock.held)return {Code::busy,{}};
            const auto code=model_.take(id);
            if(code!=Code::running){if(code==Code::held)clear_shown();return {code,{}};}
            if(!stop_.has_value())return {quarantine_locked(),{}};
            flag=&*stop_;
        }
        returned_=worker_.dispatch(command_,reply_,*flag);
        // No subsequent access to command/reply/stop by this invocation.
        ready_id_.store(id,std::memory_order_release);
        return {Code::running,DirectReceipt{this,id}};
    }
    // Caller presents exactly the direct invocation's return receipt and, in a
    // separate future native adapter, must first establish external thread join.
    // Busy leaves receipt live and all custody intact. No forced retirement.
    [[nodiscard]] Code join_returned(DirectReceipt& receipt) noexcept {
        if(alias(w::detail::object_bytes(receipt)))return Code::alias;
        w::detail::Lock lock(entered_);if(!lock.held)return Code::busy;
        const auto v=model_.view();
        if(v.phase==g::Phase::held)return Code::held;
        if(receipt.bridge_!=this||!receipt.live_||receipt.consumed_)return Code::stale_internal;
        if(v.phase!=g::Phase::running||v.active!=receipt.id_||
            ready_id_.load(std::memory_order_acquire)!=receipt.id_)return quarantine_locked();
        g::WorkerStatus ret{},rep{};g::ChildStatus child{};
        const bool valid=detail::worker_status(returned_,ret)&&detail::worker_status(reply_.status,rep)&&
            detail::child_status(reply_.controller_status,child)&&reply_.uncertain==w::native::Uncertain::none&&
            detail::cursor_join(cursor_,reply_.cursor,config_.age)&&detail::rows_join(reply_)&&detail::preview_join(reply_);
        if(!valid){receipt.live_=false;receipt.consumed_=true;return quarantine_locked();}
        const auto facts=g::CompletionFacts{receipt.id_,true,ret,rep,child,reply_.owner_known,reply_.cursor_known,
            reply_.owner_open,reply_.generation,reply_.cursor.sequence,reply_.all_retired,reply_.controller_closed,
            reply_.preview_size,true,child==g::ChildStatus::observed?g::slots:0U,true,
            reply_.occupied,reply_.logical,reply_.named_retained};
        const auto code=model_.complete(facts);
        receipt.live_=false;receipt.consumed_=true;clear_shown();
        if(code!=Code::completion)return code;
        cursor_=reply_.cursor;
        if(child==g::ChildStatus::observed)shown_.rows=reply_.rows;
        if(child==g::ChildStatus::restored)shown_.preview=reply_.preview;
        return code;
    }
    [[nodiscard]] Code acknowledge(std::uint64_t id) noexcept {
        w::detail::Lock lock(entered_);if(!lock.held)return Code::busy;
        const auto v=model_.view();
        if(v.phase==g::Phase::pending&&v.active==id&&(!stop_.has_value()||
            ready_id_.load(std::memory_order_acquire)!=id))return quarantine_locked();
        const auto code=model_.acknowledge(id);
        if(code==Code::joined){
            // Exact known direct return and completion already joined. End
            // this flag lifetime; the next ticket constructs a different one.
            stop_.reset();command_=Command{};reply_=w::Reply{};
        }
        return code;
    }
  private:
    [[nodiscard]] bool alias(w::codec::View v) const noexcept {
        return w::detail::overlaps(w::detail::object_bytes(*this),v)||
            w::detail::overlaps(w::detail::object_bytes(sampler_),v);
    }
    void clear_shown() noexcept {shown_=Presentation{};}
    [[nodiscard]] Code quarantine_locked() noexcept {
        const auto current=model_.view();
        if(current.phase==g::Phase::queued){
            // An impossible active mailbox condition; convert to sticky hold
            // with a deliberately incorrect internal claim, never call worker.
            (void)model_.take(0U);
        }else if(current.phase==g::Phase::running){
            (void)model_.complete(g::CompletionFacts{});
        }else if(current.phase==g::Phase::pending){
            // This branch is unreachable after valid joins; known ownership
            // cannot be silently closed. Force an invalid internal claim.
            (void)model_.take(0U);
        }
        clear_shown();return Code::held;
    }
    Sampler& sampler_;
    g::Config config_{};
    g::ConfigPlan plan_{};
    Core worker_;
    g::Model model_{};
    Command command_{};
    w::Reply reply_{};
    std::optional<std::atomic_bool> stop_{};
    std::atomic_flag entered_{};
    std::atomic<std::uint64_t> ready_id_{};
    w::Status returned_{w::Status::syntax};
    p::Cursor cursor_{};
    Presentation shown_{};
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MAILBOX_TEST_PROBE)
    friend struct MailboxFixtureAccess;
#endif
};
} // namespace flitz::research::private_v1_pressure_mailbox
