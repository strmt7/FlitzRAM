// Original private native-shaped API transport experiment. The only API
// implementation in this prospective profile is invented; no OS call, thread,
// HANDLE, HWND, pressure generation or native qualification.
#pragma once
#include "pressure_workspace_gui_fake_transport_v1.hpp"
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace flitz::research::private_v1_native_shaped {
namespace t=flitz::research::private_v1_fake_transport;
namespace n=t::n;
namespace g=t::g;
namespace w=t::w;
inline constexpr std::uint64_t stack_reserve=2097152U;
inline constexpr std::uint64_t fixed_allowance=65536U;
inline constexpr std::uint64_t additional=stack_reserve+fixed_allowance;
inline constexpr std::uint64_t total_outer=additional+t::total_outer;
static_assert(additional==2162688U&&total_outer==3866624U&&g::reserve_max>total_outer);
struct Plan {
    bool valid{};
    std::uint64_t graph_base{},effective{};
    constexpr bool operator==(const Plan&) const noexcept=default;
};
[[nodiscard]] constexpr Plan plan(g::Config c) noexcept {
    if(c.base<g::reserve_min||c.base>g::reserve_max-total_outer)return {};
    const auto prior=t::plan({c.base+additional,c.age,c.bracket});
    if(!prior.valid)return {};
    return {true,c.base+additional,prior.effective};
}
// The fake return distinguishes unobserved/contradictory return from documented
// exact zero/no-entry. Actual Windows adaptation is a separate qualification.
struct RawStart {
    std::uint64_t handle{};
    std::uint32_t thread{};
    bool returned{},known_no_entry{};
};
using Callback=std::uint32_t(*)(void*,std::uint64_t) noexcept;
enum class Phase : std::uint8_t {idle,starting,no_entry,running,wait_ready,signaled,
    exit_ready,cell_ready,closing,known_closed,held};
struct NativeHistory {
    std::uint64_t attempts{},callbacks{},returns{},close_attempts{},known_closes{};
    constexpr bool operator==(const NativeHistory&) const noexcept=default;
};
namespace detail {
template<class Api> class Ops final {
    struct Cell {
        Api* api{};
        t::Entry entry{};
        void* context{};
        n::Owner expected{};
        std::uint64_t epoch{};
        std::atomic_bool armed{},published{},anomaly{},duplicate{};
        std::atomic_flag claimed{};
        n::Owner observed{};
        std::uint32_t result{};
        // Only one callback per valid attempt can increment these. Epoch may
        // never wrap, so actual valid callbacks/returns cannot wrap either.
        std::atomic<std::uint64_t> callbacks{},returns{};
        void prepare(Api& a,t::Entry e,void* p,n::Owner owner,std::uint64_t attempt) noexcept {
            api=&a;entry=e;context=p;expected=owner;epoch=attempt;
            observed={};result=0U;published.store(false,std::memory_order_relaxed);
            duplicate.store(false,std::memory_order_relaxed);
            claimed.clear(std::memory_order_relaxed);
            // Anomaly is sticky for the entire graph, never reset.
            armed.store(true,std::memory_order_release);
        }
        [[nodiscard]] bool run_claimed(std::uint64_t attempt) noexcept {
            // Unarmed callback never inspects the mutable ordinary fields.
            if(!armed.load(std::memory_order_acquire)){
                anomaly.store(true,std::memory_order_release);return false;
            }
            if(claimed.test_and_set(std::memory_order_acq_rel)){
                duplicate.store(true,std::memory_order_release);
                anomaly.store(true,std::memory_order_release);return false;
            }
            if(attempt!=epoch||epoch==0U||api==nullptr||entry==nullptr||context==nullptr){
                anomaly.store(true,std::memory_order_release);return false;
            }
            n::Owner actual{};
            try {actual=api->entry_identity();}
            catch(...){anomaly.store(true,std::memory_order_release);return false;}
            if(actual.thread==0U||actual.thread==expected.thread||actual.process!=expected.process){
                anomaly.store(true,std::memory_order_release);return false;
            }
            observed=actual;
            callbacks.fetch_add(1U,std::memory_order_acq_rel);
            result=entry(context); // Existing Graph owns its own exact receipt.
            returns.fetch_add(1U,std::memory_order_acq_rel);
            return true;
        }
        [[nodiscard]] std::uint32_t finish(std::uint64_t attempt) noexcept {
            if(!armed.load(std::memory_order_acquire)||!claimed.test(std::memory_order_acquire)||
                attempt!=epoch||published.load(std::memory_order_acquire)||
                anomaly.load(std::memory_order_acquire)){
                anomaly.store(true,std::memory_order_release);return n::held_exit;
            }
            published.store(true,std::memory_order_release);
            return result;
        }
        [[nodiscard]] static std::uint32_t invoke(void* pointer,std::uint64_t attempt) noexcept {
            if(pointer==nullptr)return n::held_exit;
            auto& cell=*static_cast<Cell*>(pointer);
            if(!cell.run_claimed(attempt))return n::held_exit;
            return cell.finish(attempt);
        }
    };
  public:
    Ops(Api& api,n::Owner owner) noexcept:api_(api),owner_(owner){}
    Ops(const Ops&)=delete;Ops& operator=(const Ops&)=delete;
    Ops(Ops&&)=delete;Ops& operator=(Ops&&)=delete;
    ~Ops() noexcept=default; // Explicit graph retention, never automatic close.
    [[nodiscard]] bool uncertain() const noexcept {
        return phase_==Phase::held||cell_.anomaly.load(std::memory_order_acquire);
    }
    [[nodiscard]] NativeHistory history() const noexcept {
        // A return is release-sequenced after its callback increment. Read
        // returns first, then callbacks; never present returns > callbacks.
        const auto returns=cell_.returns.load(std::memory_order_acquire);
        const auto callbacks=cell_.callbacks.load(std::memory_order_acquire);
        return {epoch_,callbacks,returns,close_attempts_,known_closes_};
    }
    [[nodiscard]] bool last_known_close() const noexcept {return last_known_close_;}
    [[nodiscard]] t::Start start(t::Entry callback,void* context) noexcept {
        if(uncertain()||owner_.thread==0U||owner_.process==0U||callback==nullptr||context==nullptr||
            (phase_!=Phase::idle&&phase_!=Phase::no_entry&&phase_!=Phase::known_closed)||
            raw_.handle!=0U||raw_.thread!=0U||cell_.armed.load(std::memory_order_acquire)||
            epoch_==n::max_counter){hold();return {};}
        ++epoch_;phase_=Phase::starting;close_attempted_=false;last_known_close_=false;
        cell_.prepare(api_,callback,context,owner_,epoch_);
        if(cell_.anomaly.load(std::memory_order_acquire)){hold();return {};}
        try {
            // Fake-only epoch argument records the exact prepublished attempt.
            // A real _beginthreadex supplies only the prepublished cell pointer;
            // it must rely on the documented known no-entry/retirement boundary.
            raw_=api_.begin(&Cell::invoke,&cell_,epoch_,stack_reserve,true);
        } catch(...){hold();return {};}
        const t::Start observed{raw_.handle,raw_.thread};
        // Actual returned raw handle/ID retained before interpretation.
        if(!raw_.returned||cell_.anomaly.load(std::memory_order_acquire)){
            hold();return observed;
        }
        if(raw_.handle==0U&&raw_.thread==0U){
            if(!raw_.known_no_entry||cell_.claimed.test(std::memory_order_acquire)||
                cell_.published.load(std::memory_order_acquire)||
                cell_.duplicate.load(std::memory_order_acquire)){
                hold();return observed;
            }
            cell_.armed.store(false,std::memory_order_release);
            phase_=Phase::no_entry;return observed;
        }
        // Never read captured ordinary entry fields before exact signal and
        // acquired publication, even if the callback ran before the return.
        if(raw_.known_no_entry||raw_.handle==0U||raw_.thread==0U||raw_.thread==owner_.thread){
            hold();return observed;
        }
        phase_=Phase::running;return observed;
    }
    [[nodiscard]] t::Identity identity(std::uint64_t handle) noexcept {
        if(!valid(handle)||(phase_!=Phase::running&&phase_!=Phase::signaled)){hold();return {};}
        t::Identity observed{};
        try {observed=api_.identity(handle);}catch(...){hold();return {};}
        if(!observed.okay||observed.thread!=raw_.thread||observed.process!=owner_.process||uncertain()){
            hold();return {false,observed.thread,observed.process};
        }
        phase_=phase_==Phase::running?Phase::wait_ready:Phase::exit_ready;
        return observed;
    }
    [[nodiscard]] n::Wait wait_zero(std::uint64_t handle) noexcept {
        if(!valid(handle)||phase_!=Phase::wait_ready){hold();return n::Wait::unknown;}
        n::Wait observed=n::Wait::unknown;
        try {observed=api_.wait_zero(handle);}catch(...){hold();return n::Wait::unknown;}
        if(uncertain()){hold();return n::Wait::unknown;}
        if(observed==n::Wait::timeout)phase_=Phase::running;
        else if(observed==n::Wait::signal)phase_=Phase::signaled;
        else hold();
        return observed;
    }
    [[nodiscard]] t::Exit exit_code(std::uint64_t handle) noexcept {
        if(!valid(handle)||phase_!=Phase::exit_ready||
            !cell_.published.load(std::memory_order_acquire)||
            !cell_.claimed.test(std::memory_order_acquire)||
            cell_.duplicate.load(std::memory_order_acquire)||
            cell_.observed!=n::Owner{raw_.thread,owner_.process}||cell_.epoch!=epoch_){
            hold();return {};
        }
        t::Exit observed{};
        try {observed=api_.exit_code(handle);}catch(...){hold();return {};}
        if(!observed.okay||observed.code!=cell_.result||
            (observed.code!=n::direct_exit&&observed.code!=n::busy_exit)||uncertain()){
            hold();return {false,observed.code};
        }
        phase_=Phase::cell_ready;return observed;
    }
    [[nodiscard]] bool close(std::uint64_t handle) noexcept {
        // This is reached only by the existing Graph policy's single close
        // authorization, and independently fenced at this exact native slot.
        if(!valid(handle)||phase_!=Phase::cell_ready||close_attempted_){
            hold();return false;
        }
        close_attempted_=true;++close_attempts_;phase_=Phase::closing;
        bool okay=false;
        try {okay=api_.close(handle);}catch(...){hold();return false;}
        if(!okay){hold();return false;}
        // Exact acknowledged handle retirement is historical independent of
        // a later portable Graph/Worker HOLD or unexpected callback anomaly.
        ++known_closes_;last_known_close_=true;raw_={};cell_.armed.store(false,std::memory_order_release);
        phase_=Phase::known_closed;
        if(uncertain()){hold();return false;}
        return true;
    }
  private:
    [[nodiscard]] bool valid(std::uint64_t h) const noexcept {
        return !uncertain()&&h!=0U&&h==raw_.handle&&raw_.thread!=0U;
    }
    void hold() noexcept {phase_=Phase::held;}
    Api& api_;n::Owner owner_{};
    Phase phase_{Phase::idle};
    std::uint64_t epoch_{},close_attempts_{},known_closes_{};
    RawStart raw_{};
    bool close_attempted_{},last_known_close_{};
    Cell cell_{};
#if defined(FLITZ_PRIVATE_V1_NATIVE_SHAPED_TEST_PROBE)
    template<class> friend struct Probe;
#endif
};
#if defined(FLITZ_PRIVATE_V1_NATIVE_SHAPED_TEST_PROBE)
// Distinct test-only seam: direct invented callback delivery around an exact
// begin/known-no-entry boundary, no production hook or real thread.
template<class Api> struct Probe {
    [[nodiscard]] static std::uint32_t unarmed(Ops<Api>& o,std::uint64_t attempt) noexcept {
        return Ops<Api>::Cell::invoke(&o.cell_,attempt);
    }
    [[nodiscard]] static bool claim(void* p,std::uint64_t attempt) noexcept {
        return static_cast<typename Ops<Api>::Cell*>(p)->run_claimed(attempt);
    }
    [[nodiscard]] static std::uint32_t publish(void* p,std::uint64_t attempt) noexcept {
        return static_cast<typename Ops<Api>::Cell*>(p)->finish(attempt);
    }
    static void seed_max(Ops<Api>& o) noexcept {
        if(o.phase_==Phase::idle)o.epoch_=n::max_counter;
    }
    [[nodiscard]] static RawStart raw(const Ops<Api>& o) noexcept{return o.raw_;}
    [[nodiscard]] static Phase phase(const Ops<Api>& o) noexcept{return o.phase_;}
    struct Snapshot {
        RawStart raw{};
        std::uint64_t epoch{};
        bool claim{},published{},duplicate{},anomaly{};
        n::Owner observed{};
        std::uint32_t result{};
        bool close_attempted{},known_close{};
    };
    [[nodiscard]] static Snapshot snapshot(const Ops<Api>& o) noexcept {
        // Only synchronous invented callback fixtures reach this test-only
        // method. Never expose ordinary callback fields in actual UI code.
        const bool published=o.cell_.published.load(std::memory_order_acquire);
        return {o.raw_,o.epoch_,o.cell_.claimed.test(std::memory_order_acquire),
            published,o.cell_.duplicate.load(std::memory_order_acquire),
            o.cell_.anomaly.load(std::memory_order_acquire),o.cell_.observed,
            published?o.cell_.result:0U,o.close_attempted_,o.last_known_close_};
    }
};
#endif
[[nodiscard]] constexpr g::Config graph_config(g::Config c,Plan p) noexcept {
    return p.valid?g::Config{p.graph_base,c.age,c.bracket}:g::Config{};
}
} // namespace detail
struct Confirmed {
    bool known{};
    std::uint64_t ticket{},generation{},cursor{};
    g::ResultLabel result{g::ResultLabel::none};
    constexpr bool operator==(const Confirmed&) const noexcept=default;
};
struct View {
    t::PublicView current{};
    Confirmed historical{};
    NativeHistory native{};
    bool withheld{};
};
enum class Window : std::uint8_t {confirm_close,known_retired,active_wait,held,wrong_owner,busy};
template<class Sampler,class Api> class Session final {
    using Ops=detail::Ops<Api>;
    using Graph=t::Graph<Sampler,Ops>;
  public:
    Session(Sampler& sampler,Api& api,g::Config cfg,n::Owner owner) noexcept:
        sampler_(sampler),api_(api),owner_(owner),plan_(plan(cfg)),ops_(api,owner),
        graph_(sampler,ops_,detail::graph_config(cfg,plan_),owner) {
        static_assert(sizeof(Session)-sizeof(Graph)-sizeof(Ops)+65536U/2U<=fixed_allowance);
    }
    Session(const Session&)=delete;Session& operator=(const Session&)=delete;
    Session(Session&&)=delete;Session& operator=(Session&&)=delete;
    ~Session() noexcept=default;
    [[nodiscard]] t::Code post(std::string_view line) noexcept {
        if(!owner())return t::Code::wrong_owner;
        if(unavailable())return t::Code::held;
        if(!plan_.valid)return t::Code::refused;
        const auto bytes=std::as_bytes(std::span<const char>{line.data(),line.size()});
        if(w::detail::overlaps(w::detail::object_bytes(*this),bytes)||
           w::detail::overlaps(w::detail::object_bytes(api_),bytes)||
           w::detail::overlaps(w::detail::object_bytes(sampler_),bytes))return t::Code::alias;
        return finish(graph_.post(owner_,line));
    }
    [[nodiscard]] t::Code launch(std::uint64_t ticket,bool retry) noexcept {
        if(!owner())return t::Code::wrong_owner;
        if(unavailable())return t::Code::held;
        return finish(graph_.launch(owner_,ticket,retry));
    }
    [[nodiscard]] t::Code poll(std::uint64_t ticket) noexcept {
        if(!owner())return t::Code::wrong_owner;
        if(unavailable())return t::Code::held;
        return finish(graph_.poll(owner_,ticket));
    }
    [[nodiscard]] t::Code acknowledge(std::uint64_t ticket) noexcept {
        if(!owner())return t::Code::wrong_owner;
        if(unavailable())return t::Code::held;
        return finish(graph_.acknowledge(owner_,ticket));
    }
    [[nodiscard]] t::Code cancel(std::uint64_t ticket) noexcept {
        if(!owner())return t::Code::wrong_owner;
        if(unavailable())return t::Code::held;
        return finish(graph_.cancel(owner_,ticket));
    }
    [[nodiscard]] View view() noexcept {
        if(!owner())return {withheld_current(t::Code::wrong_owner),{},{},true};
        if(unavailable())return held_view();
        const auto current=graph_.view(owner_);
        if(current.code==t::Code::held){held_=true;return held_view();}
        observe(current);
        return {current,confirmed_,ops_.history(),false};
    }
    [[nodiscard]] Window window_close() noexcept {
        if(!owner())return Window::wrong_owner;
        if(unavailable())return Window::held;
        const auto current=graph_.view(owner_);
        if(current.code==t::Code::held){held_=true;return Window::held;}
        if(current.code==t::Code::busy)return Window::busy;
        if(current.code==t::Code::retired)return Window::known_retired;
        if(current.code==t::Code::joined&&current.presentation.view.phase==g::Phase::ready)
            return Window::confirm_close;
        return Window::active_wait;
    }
  private:
    [[nodiscard]] bool owner() noexcept {
        // This actual-caller-shaped query is before any access to mutable
        // owner-only state. It is invented in this profile.
        try {return owner_.thread!=0U&&owner_.process!=0U&&api_.caller_identity()==owner_;}
        catch(...){return false;}
    }
    [[nodiscard]] bool unavailable() noexcept {
        if(ops_.uncertain())held_=true;
        return held_;
    }
    void observe(const t::PublicView& v) noexcept {
        const auto& p=v.presentation.view;
        if(v.worker_known&&p.owner_known&&p.cursor_known&&
            (v.code==t::Code::completion||v.code==t::Code::joined||v.code==t::Code::retired)){
            const auto ticket=(std::max)(p.active,p.last);
            if(ticket!=0U&&(!confirmed_.known||ticket>=confirmed_.ticket))
                confirmed_={true,ticket,p.generation,p.cursor,p.last_result};
        }
    }
    [[nodiscard]] t::Code finish(t::Code c) noexcept {
        if(c==t::Code::held){held_=true;return c;}
        if(unavailable())return t::Code::held;
        // Observation cannot replay a worker or ack and does not change a
        // known returned result; a later HOLD never erases confirmed history.
        if(c==t::Code::completion||c==t::Code::joined||c==t::Code::retired)
            observe(graph_.view(owner_));
        return c;
    }
    [[nodiscard]] static t::PublicView withheld_current(t::Code code) noexcept {
        t::PublicView current{code};
        current.presentation.view.phase=g::Phase::held;
        current.presentation.view.owner_known=false;
        current.presentation.view.cursor_known=false;
        current.presentation.view.last_result=g::ResultLabel::held;
        return current;
    }
    [[nodiscard]] View held_view() const noexcept {
        auto current=withheld_current(t::Code::held);
        current.transport_known_closed=ops_.last_known_close();
        return {current,confirmed_,ops_.history(),true};
    }
    Sampler& sampler_;Api& api_;n::Owner owner_{};
    Plan plan_{};
    Ops ops_;
    Graph graph_;
    Confirmed confirmed_{};
    bool held_{};
};
} // namespace flitz::research::private_v1_native_shaped
