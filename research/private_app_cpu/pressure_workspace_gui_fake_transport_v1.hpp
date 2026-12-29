// Original retained fake-Ops transport adapter for the portable GUI mailbox.
// No OS calls, actual thread creation, HWND, pressure generation or native proof.
// External sampler and Ops must outlive the nonmoving retained graph. A HOLD
// requires the caller to retain the entire graph, not perform destructor cleanup.
#pragma once
#include "pressure_workspace_gui_mailbox_v1.hpp"
#include "pressure_workspace_gui_native_transport_policy_v1.hpp"
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

namespace flitz::research::private_v1_fake_transport {
namespace m=flitz::research::private_v1_pressure_mailbox;
namespace g=m::g;
namespace w=m::w;
namespace n=flitz::research::private_v1_native_transport;
inline constexpr std::uint64_t transport_outer=131072U;
inline constexpr std::uint64_t total_outer=transport_outer+g::total_outer;
static_assert(total_outer==1703936U&&g::reserve_max>total_outer);
struct Plan {
    bool valid{};
    std::uint64_t gui_base{},worker_base{},effective{};
};
[[nodiscard]] constexpr Plan plan(g::Config input) noexcept {
    if(input.base<g::reserve_min||input.base>g::reserve_max-total_outer)return {};
    const auto gui=g::config_plan({input.base+transport_outer,input.age,input.bracket});
    if(!gui.valid)return {};
    return {true,input.base+transport_outer,gui.worker_base,gui.effective};
}
struct Start {std::uint64_t handle{};std::uint32_t thread{};};
struct Identity {bool okay{};std::uint32_t thread{},process{};};
struct Exit {bool okay{};std::uint32_t code{};};
using Entry=std::uint32_t(*)(void*) noexcept;
enum class Code : std::uint8_t {
    queued,running,start_refused,busy_refused,pending,busy_cell,busy_join,busy_ack_view,
    completion,ack_pending,joined,retired,held,wrong_owner,stale,busy,alias,refused,
    retry_required,no_effect,cancel_requested,late
};
struct PublicView {
    Code code{Code::busy};
    std::uint64_t ticket{};
    bool transport_known_closed{},worker_known{};
    m::Presentation presentation{};
};
namespace detail {
[[nodiscard]] inline g::Config bridge_config(g::Config input,Plan p) noexcept {
    return p.valid?g::Config{p.gui_base,input.age,input.bracket}:g::Config{};
}
}
// Ops methods are a separately reviewed transport abstraction, not native
// authority. This profile's fake Ops publishes an invented start/identity/
// wait/exit/close result and can invoke the fixed entry synchronously.
template<class Sampler,class Ops> class Graph final {
    using Bridge=m::Bridge<Sampler>;
    using Receipt=typename Bridge::DirectReceipt;
    struct Cell {
        Bridge* bridge{};
        std::uint64_t ticket{},attempt{};
        std::atomic_flag claimed{};
        std::atomic_bool published{},duplicate{};
        n::CellKind kind{n::CellKind::unknown};
        bool worker_called{};
        std::optional<Receipt> receipt{};
        void prepare(Bridge& b,std::uint64_t id,std::uint64_t number) noexcept {
            bridge=&b;ticket=id;attempt=number;kind=n::CellKind::unknown;worker_called=false;
            published.store(false,std::memory_order_relaxed);
            duplicate.store(false,std::memory_order_relaxed);
            claimed.clear(std::memory_order_relaxed);
        }
    };
  public:
    Graph(Sampler& sampler,Ops& ops,g::Config input,n::Owner owner) noexcept:
        sampler_(sampler),ops_(ops),owner_(owner),plan_(plan(input)),
        bridge_(sampler,detail::bridge_config(input,plan_)),policy_(owner) {
        static_assert(sizeof(Graph)-sizeof(Bridge)+sizeof(Ops)+
            2U*sizeof(m::Presentation)+65536U<=transport_outer);
    }
    Graph(const Graph&)=delete;Graph& operator=(const Graph&)=delete;
    Graph(Graph&&)=delete;Graph& operator=(Graph&&)=delete;
    ~Graph() noexcept=default;
    [[nodiscard]] Code post(n::Owner owner,std::string_view line) noexcept {
        if(w::detail::overlaps(w::detail::object_bytes(*this),std::as_bytes(std::span<const char>{line.data(),line.size()}))||
            w::detail::overlaps(w::detail::object_bytes(sampler_),std::as_bytes(std::span<const char>{line.data(),line.size()}))||
            w::detail::overlaps(w::detail::object_bytes(ops_),std::as_bytes(std::span<const char>{line.data(),line.size()})))return Code::alias;
        w::detail::Lock lock(entered_);if(!lock.held)return Code::busy;
        if(held_)return Code::held;
        if(owner!=owner_)return Code::wrong_owner;
        if(!plan_.valid)return Code::refused;
        const auto v=policy_.internal_view();
        if(v.phase==n::Phase::retired)return Code::retired;
        if(v.phase!=n::Phase::ready)return Code::busy;
        if(v.last==n::max_counter||cell_.receipt.has_value()||raw_.handle!=0U)return hold();
        const auto result=bridge_.post(line);
        if(result!=g::Code::queued){
            if(result==g::Code::held)return hold();
            if(result==g::Code::busy)return Code::busy;
            if(result==g::Code::alias)return Code::alias;
            return Code::refused;
        }
        m::Presentation snapshot{};
        if(bridge_.snapshot(snapshot)!=m::ObserveCode::observed||
            snapshot.view.phase!=g::Phase::queued||snapshot.view.active!=v.last+1U||
            policy_.queue(owner,snapshot.view.active)!=n::Code::queued)return hold();
        ticket_=snapshot.view.active;known_closed_=false;worker_known_=false;
        joined_view_=false;ack_returned_=false;shown_=m::Presentation{};
        shown_.view.generation=snapshot.view.generation;shown_.view.cursor=snapshot.view.cursor;
        shown_.view.owner=snapshot.view.owner;shown_.view.owner_known=false;
        shown_.view.cursor_known=false;shown_.view.active=ticket_;shown_.view.phase=g::Phase::queued;
        return Code::queued;
    }
    [[nodiscard]] Code cancel(n::Owner owner,std::uint64_t ticket) noexcept {
        w::detail::Lock lock(entered_);if(!lock.held)return Code::busy;
        if(held_)return Code::held;
        const auto decision=policy_.cancel(owner,ticket);
        if(decision==n::Code::wrong_owner)return Code::wrong_owner;
        if(decision==n::Code::stale_ui)return Code::stale;
        if(decision==n::Code::late_ui)return Code::late;
        if(decision!=n::Code::cancel_intent)return hold();
        const auto result=bridge_.cancel(ticket);
        if(result==g::Code::cancel_requested)return Code::cancel_requested;
        if(result==g::Code::late_ui)return Code::late;
        if(result==g::Code::busy)return Code::busy;
        return hold();
    }
    [[nodiscard]] Code launch(n::Owner owner,std::uint64_t ticket,bool retry) noexcept {
        w::detail::Lock lock(entered_);if(!lock.held)return Code::busy;
        if(held_)return Code::held;
        const auto decision=policy_.launch(owner,ticket,retry);
        switch(decision){
        case n::Code::wrong_owner:return Code::wrong_owner;
        case n::Code::stale_ui:return Code::stale;
        case n::Code::retry_required:return Code::retry_required;
        case n::Code::no_effect:return Code::no_effect;
        case n::Code::busy:return Code::busy;
        case n::Code::launch_once:break;
        default:return hold();
        }
        if(raw_.handle!=0U||cell_.receipt.has_value())return hold();
        const auto v=policy_.internal_view();
        cell_.prepare(bridge_,ticket,v.attempt);
        known_closed_=false;
        // Exact cell exists before any start. The raw returned slot is retained
        // before any interpretation, even an inconsistent or zero result.
        raw_=ops_.start(&entry,&cell_);
        const auto code=policy_.start_result({facts(),raw_.handle,raw_.thread});
        if(code==n::Code::start_refused){
            if(cell_.claimed.test(std::memory_order_acquire)||
                cell_.published.load(std::memory_order_acquire)||
                cell_.duplicate.load(std::memory_order_acquire))return hold();
            return Code::start_refused;
        }
        if(code!=n::Code::running)return hold();
        return Code::running;
    }
    [[nodiscard]] Code poll(n::Owner owner,std::uint64_t ticket) noexcept {
        w::detail::Lock lock(entered_);if(!lock.held)return Code::busy;
        if(held_)return Code::held;
        if(owner!=owner_)return Code::wrong_owner;
        if(ticket==0U||ticket_!=ticket)return Code::stale;
        auto v=policy_.internal_view();
        if(v.phase==n::Phase::retired)return Code::retired;
        if(v.phase==n::Phase::start_refused)return Code::start_refused;
        if(v.phase==n::Phase::busy_refused)return Code::busy_refused;
        if(v.phase==n::Phase::running){
            if(raw_.handle==0U||raw_.handle!=v.handle)return hold();
            const auto before=ops_.identity(raw_.handle);
            if(policy_.identity({facts(),raw_.handle,before.thread,before.process,before.okay},false)!=n::Code::wait_ready)return hold();
            const auto waited=policy_.wait_result({facts(),raw_.handle,ops_.wait_zero(raw_.handle)});
            if(waited==n::Code::pending)return Code::pending;
            if(waited!=n::Code::signaled)return hold();
            const auto after=ops_.identity(raw_.handle);
            if(policy_.identity({facts(),raw_.handle,after.thread,after.process,after.okay},true)!=n::Code::exit_ready)return hold();
            const auto exited=ops_.exit_code(raw_.handle);
            if(policy_.exit_result({facts(),raw_.handle,exited.okay,exited.code})!=n::Code::cell_ready)return hold();
            v=policy_.internal_view();
        }
        if(v.phase==n::Phase::cell_ready){
            if(raw_.handle==0U||raw_.handle!=v.handle||
                !cell_.published.load(std::memory_order_acquire)||
                cell_.duplicate.load(std::memory_order_acquire)||
                cell_.bridge!=&bridge_||cell_.ticket!=ticket||cell_.attempt!=v.attempt)return hold();
            m::Presentation observed{};
            const auto snap=bridge_.snapshot(observed);
            if(snap==m::ObserveCode::busy)return Code::busy_cell;
            if(snap!=m::ObserveCode::observed||observed.view.active!=ticket)return hold();
            n::BridgePhase phase=n::BridgePhase::unknown;
            if(observed.view.phase==g::Phase::queued)phase=n::BridgePhase::queued;
            if(observed.view.phase==g::Phase::running)phase=n::BridgePhase::running;
            if(observed.view.phase==g::Phase::held)phase=n::BridgePhase::held;
            const bool live=cell_.receipt.has_value()&&cell_.receipt->live();
            const auto id=live?cell_.receipt->id():0U;
            if(policy_.cell_result({facts(),raw_.handle,true,cell_.ticket,cell_.attempt,cell_.kind,
                live,id,live,phase,cell_.worker_called})!=n::Code::close_ready)return hold();
            if(policy_.authorize_close(facts(),raw_.handle)!=n::Code::close_once)return hold();
            const auto closed=ops_.close(raw_.handle);
            const auto result=policy_.close_result({facts(),raw_.handle,closed});
            if(result!=n::Code::busy_refused&&result!=n::Code::join_ready)return hold();
            known_closed_=true;raw_=Start{};
            if(result==n::Code::busy_refused)return Code::busy_refused;
            v=policy_.internal_view();
        }
        if(v.phase==n::Phase::join_ready){
            if(!known_closed_||raw_.handle!=0U||!cell_.receipt.has_value()||!cell_.receipt->live()||
                policy_.authorize_join(facts(),cell_.receipt->id())!=n::Code::join_once)return hold();
            const auto result=bridge_.join_returned(*cell_.receipt);
            n::Join join=n::Join::unknown;
            if(result==g::Code::busy)join=n::Join::busy;
            else if(result==g::Code::completion)join=n::Join::completion;
            else if(result==g::Code::held)join=n::Join::held;
            const auto decision=policy_.join_result({facts(),join,cell_.receipt->live()});
            if(decision==n::Code::join_busy)return Code::busy_join;
            if(decision!=n::Code::await_ack)return hold();
            v=policy_.internal_view();
        }
        if(v.phase==n::Phase::await_ack){
            if(joined_view_)return Code::completion;
            m::Presentation observed{};
            const auto snap=bridge_.snapshot(observed);
            if(snap==m::ObserveCode::busy)return Code::busy_join;
            if(snap!=m::ObserveCode::observed||observed.view.phase!=g::Phase::pending||
                observed.view.active!=ticket||!observed.view.owner_known||!observed.view.cursor_known||
                !known_closed_||!cell_.receipt.has_value()||cell_.receipt->live())return hold();
            shown_=observed;worker_known_=true;joined_view_=true;return Code::completion;
        }
        if(v.phase==n::Phase::acking){
            if(!ack_returned_||!joined_view_||!known_closed_)return hold();
            m::Presentation observed{};
            const auto snap=bridge_.snapshot(observed);
            if(snap==m::ObserveCode::busy)return Code::busy_ack_view;
            if(snap!=m::ObserveCode::observed||observed.view.active!=0U||
                (observed.view.phase!=g::Phase::ready&&observed.view.phase!=g::Phase::retired)||
                observed.view.flags!=observed.view.retired_flags||
                !observed.view.owner_known||!observed.view.cursor_known||
                observed.view.owner!=shown_.view.owner||observed.view.generation!=shown_.view.generation||
                observed.view.cursor!=shown_.view.cursor)return hold();
            const bool retired=observed.view.phase==g::Phase::retired;
            if(policy_.ack_result({facts(),n::Ack::joined,retired})!=n::Code::joined)return hold();
            // The one actual ack and independent known presentation are complete.
            cell_.receipt.reset();shown_=observed;ack_returned_=false;joined_view_=false;ticket_=0U;
            return retired?Code::retired:Code::joined;
        }
        return Code::busy;
    }
    [[nodiscard]] Code acknowledge(n::Owner owner,std::uint64_t ticket) noexcept {
        w::detail::Lock lock(entered_);if(!lock.held)return Code::busy;
        if(held_)return Code::held;
        if(owner!=owner_)return Code::wrong_owner;
        if(ticket==0U||ticket_!=ticket)return Code::stale;
        if(ack_returned_)return Code::ack_pending;
        if(!joined_view_||!worker_known_)return Code::busy;
        if(policy_.authorize_ack(facts())!=n::Code::ack_once)return hold();
        const auto result=bridge_.acknowledge(ticket);
        if(result==g::Code::busy){
            if(policy_.ack_result({facts(),n::Ack::busy,false})!=n::Code::ack_busy)return hold();
            return Code::busy;
        }
        if(result!=g::Code::joined)return hold();
        // Observation is a separate phase; busy observation cannot replay ack.
        ack_returned_=true;return Code::ack_pending;
    }
    [[nodiscard]] PublicView view(n::Owner owner) noexcept {
        w::detail::Lock lock(entered_);if(!lock.held)return {Code::busy};
        if(owner!=owner_)return {Code::wrong_owner};
        const auto phase=policy_.internal_view().phase;
        const auto code=held_?Code::held:phase==n::Phase::retired?Code::retired:
            phase==n::Phase::ready?Code::joined:joined_view_?Code::completion:Code::running;
        return {code,ticket_,known_closed_,worker_known_,shown_};
    }
  private:
    [[nodiscard]] n::Facts facts() const noexcept {
        const auto v=policy_.internal_view();return {owner_,v.ticket,v.attempt};
    }
    [[nodiscard]] Code hold() noexcept {
        held_=true;worker_known_=false;shown_.preview={};shown_.rows={};
        shown_.view.owner=false;shown_.view.owner_known=false;shown_.view.cursor_known=false;
        shown_.view.preview=0U;shown_.view.rows=0U;shown_.view.phase=g::Phase::held;
        shown_.view.last_result=g::ResultLabel::held;return Code::held;
    }
    static std::uint32_t entry(void* opaque) noexcept {
        auto& cell=*static_cast<Cell*>(opaque);
        if(cell.claimed.test_and_set(std::memory_order_acq_rel)){
            cell.duplicate.store(true,std::memory_order_release);return n::held_exit;
        }
        if(cell.bridge==nullptr||cell.ticket==0U||cell.attempt==0U)return n::held_exit;
        auto result=cell.bridge->run_one(cell.ticket);
        std::uint32_t rc=n::held_exit;
        if(result.code==g::Code::running&&result.receipt.live()&&result.receipt.id()==cell.ticket){
            cell.receipt.emplace(std::move(result.receipt));cell.worker_called=true;cell.kind=n::CellKind::direct;rc=n::direct_exit;
        }else if(result.code==g::Code::busy&&!result.receipt.live()){
            cell.kind=n::CellKind::busy;rc=n::busy_exit;
        }else{
            // A live opaque receipt is never discarded on disagreement.
            if(result.receipt.live())cell.receipt.emplace(std::move(result.receipt));
            cell.kind=n::CellKind::held;
        }
        cell.published.store(true,std::memory_order_release);return rc;
    }
    Sampler& sampler_;Ops& ops_;n::Owner owner_{};Plan plan_{};
    Bridge bridge_;
    n::Policy policy_;
    Cell cell_{};
    Start raw_{};
    std::atomic_flag entered_{};
    std::uint64_t ticket_{};
    bool held_{},known_closed_{},worker_known_{},joined_view_{},ack_returned_{};
    m::Presentation shown_{};
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_FAKE_TRANSPORT_TEST_PROBE)
    friend struct TransportFixtureAccess;
#endif
};
} // namespace flitz::research::private_v1_fake_transport
