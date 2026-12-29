// Original bounded private pressure-workspace intent/presentation model.
// Model facts are internal typed inputs, never external authority. No worker,
// parser, OS, allocation, thread launch, pressure or actual user data here.
// A later separate retained mailbox bridge must validate and supply actual facts.
#pragma once
#include <cstddef>
#include <cstdint>
#include <limits>

namespace flitz::research::private_v1_pressure_gui {
inline constexpr std::uint64_t ui_outer=524288U, worker_outer=1048576U;
inline constexpr std::uint64_t total_outer=ui_outer+worker_outer;
inline constexpr std::uint64_t reserve_min=1048576U, reserve_max=17179869184ULL;
inline constexpr std::size_t line_limit=32832U, preview_bytes_limit=256U, slots=8U;
inline constexpr std::size_t each=16384U, wire_header=64U, fixed_named=65536U;
inline constexpr auto max_ticket=(std::numeric_limits<std::uint64_t>::max)();
static_assert(total_outer==1572864U&&reserve_max>total_outer);
struct Config {
    std::uint64_t base{},age{},bracket{};
};
struct ConfigPlan {
    bool valid{};
    std::uint64_t worker_base{},effective{};
    constexpr bool operator==(const ConfigPlan&) const noexcept=default;
};
[[nodiscard]] constexpr ConfigPlan config_plan(Config c) noexcept {
    if(c.base<reserve_min||c.base>reserve_max-total_outer||c.age==0U||c.age>1000U||
        c.bracket==0U||c.bracket>c.age)return {};
    return {true,c.base+ui_outer,c.base+total_outer};
}
enum class Phase : std::uint8_t { ready,queued,running,pending,retired,held };
enum class Op : std::uint8_t { none,invalid,create,status,put,replace,read,batch,erase,close };
enum class Code : std::uint8_t {
    queued,running,completion,joined,confirm_close,known_retired,cancel_requested,
    stale_ui,late_ui,busy,active_wait,early_ui,held,blocked,shape,alias,
    preview_limit,stale_generation,confirm_required,state,ticket_limit,retired,
    stale_internal
};
enum class Metrics : std::uint8_t { none,prior,current };
enum class WorkerStatus : std::uint8_t { syntax,alias,busy,configuration,state,stale,preview_limit,cancelled,
    sampler_failed,controller_result,closed,held };
enum class ChildStatus : std::uint8_t { syntax,alias,busy,configuration,state,stale,occupied,empty,extent,
    cancelled,sample_required,sample_unexpected,sample_refused,child_refused,quarantined,
    created,observed,committed,restored,closed };
enum class ResultLabel : std::uint8_t { none,held,syntax,cancelled,sampler_failed,created,observed,
    committed,restored,closed,state,occupied,empty,extent,sample_refused,child_refused };
struct Intent {
    Op op{Op::invalid};
    std::uint64_t generation{};
    std::size_t preview{},line{};
    bool confirmed{},ascii{},canonical{},alias{};
};
struct CompletionFacts {
    std::uint64_t id{};
    bool joined{};
    WorkerStatus returned{WorkerStatus::syntax},reply{WorkerStatus::syntax};
    ChildStatus child{ChildStatus::syntax};
    bool owner_known{},cursor_known{},owner{};
    std::uint64_t generation{},cursor{};
    bool all_retired{},controller_closed{};
    std::size_t preview{};
    bool preview_tail_zero{};
    std::size_t rows{};
    bool rows_valid{};
    std::size_t occupied{},logical{},named{};
};
struct View {
    Phase phase{Phase::ready};
    bool owner{},owner_known{true},cursor_known{true};
    std::uint64_t generation{},cursor{};
    bool blocked{};
    std::uint64_t last{},active{};
    Op op{Op::none};
    bool cancel{};
    std::uint64_t flags{},retired_flags{};
    std::size_t preview{},rows{};
    Metrics metrics{Metrics::none};
    std::size_t logical{},named{},occupied{};
    bool result_cancel_requested{};
    ResultLabel last_result{ResultLabel::none};
    constexpr bool operator==(const View&) const noexcept=default;
};
[[nodiscard]] constexpr bool is_op(Op op) noexcept {
    switch(op) {
    case Op::create:case Op::status:case Op::put:case Op::replace:case Op::read:
    case Op::batch:case Op::erase:case Op::close:return true;
    default:return false;
    }
}
[[nodiscard]] constexpr bool sampled(Op op) noexcept {
    return op==Op::create||op==Op::put||op==Op::replace||op==Op::read||op==Op::batch;
}
[[nodiscard]] constexpr bool read_op(Op op) noexcept {return op==Op::read||op==Op::batch;}
[[nodiscard]] constexpr bool confirmed_op(Op op) noexcept {return op==Op::erase||op==Op::close;}
[[nodiscard]] constexpr std::uint64_t next_ticket(std::uint64_t last,Op op) noexcept {
    if(!is_op(op)||last==max_ticket||(last==max_ticket-1U&&op!=Op::close))return 0U;
    return last+1U;
}
namespace detail {
[[nodiscard]] constexpr bool complete_summary(const CompletionFacts& f) noexcept {
    if(f.occupied>slots)return false;
    return f.occupied<=f.logical&&f.logical<=f.occupied*each&&
        f.named>=fixed_named+(wire_header+1U)*f.occupied&&
        f.named<=fixed_named+wire_header*f.occupied+f.logical;
}
[[nodiscard]] constexpr bool zero_summary(const CompletionFacts& f) noexcept {
    return f.occupied==0U&&f.logical==0U&&f.named==0U;
}
[[nodiscard]] constexpr bool blank(const CompletionFacts& f) noexcept {
    return f.preview==0U&&f.rows==0U&&f.preview_tail_zero;
}
[[nodiscard]] constexpr bool ordinary_refusal(ChildStatus child,Op op,bool owner,bool cancel) noexcept {
    switch(child){
    case ChildStatus::state:return op==Op::status&&!owner;
    case ChildStatus::occupied:return op==Op::put&&owner;
    case ChildStatus::empty:return owner&&(op==Op::replace||op==Op::erase||read_op(op));
    case ChildStatus::extent:return owner&&read_op(op);
    case ChildStatus::cancelled:return cancel;
    case ChildStatus::sample_refused:return sampled(op);
    case ChildStatus::child_refused:return op!=Op::status;
    default:return false;
    }
}
[[nodiscard]] constexpr bool preflight_refusal(ChildStatus c) noexcept {
    return c==ChildStatus::state||c==ChildStatus::occupied||c==ChildStatus::empty||c==ChildStatus::extent;
}
[[nodiscard]] constexpr ResultLabel result_label(ChildStatus c) noexcept {
    switch(c){
    case ChildStatus::syntax:return ResultLabel::syntax;
    case ChildStatus::cancelled:return ResultLabel::cancelled;
    case ChildStatus::created:return ResultLabel::created;
    case ChildStatus::observed:return ResultLabel::observed;
    case ChildStatus::committed:return ResultLabel::committed;
    case ChildStatus::restored:return ResultLabel::restored;
    case ChildStatus::closed:return ResultLabel::closed;
    case ChildStatus::state:return ResultLabel::state;
    case ChildStatus::occupied:return ResultLabel::occupied;
    case ChildStatus::empty:return ResultLabel::empty;
    case ChildStatus::extent:return ResultLabel::extent;
    case ChildStatus::sample_refused:return ResultLabel::sample_refused;
    case ChildStatus::child_refused:return ResultLabel::child_refused;
    default:return ResultLabel::none;
    }
}
}
// Pure serial model. A future bridge owns locking, fresh atomic lifetime,
// actual worker receipt and thread/transport. No external authority here.
class Model final {
  public:
    Model() noexcept=default;
    Model(const Model&)=delete;
    Model& operator=(const Model&)=delete;
    Model(Model&&)=delete;
    Model& operator=(Model&&)=delete;
    [[nodiscard]] View view() const noexcept {return v_;}
    [[nodiscard]] Code window_close() const noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(v_.phase==Phase::retired)return Code::known_retired;
        if(v_.phase==Phase::ready)return Code::confirm_close;
        return Code::active_wait;
    }
    [[nodiscard]] Code submit(Intent i) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(v_.phase==Phase::retired)return Code::retired;
        if(v_.phase!=Phase::ready)return Code::busy;
        if(i.alias)return Code::alias;
        if(!i.ascii||!i.canonical||i.line==0U||i.line>line_limit||!is_op(i.op))return Code::shape;
        if((read_op(i.op)&&i.preview==0U)||(!read_op(i.op)&&i.preview!=0U))return Code::shape;
        if(i.preview>preview_bytes_limit)return Code::preview_limit;
        if(confirmed_op(i.op)&&!i.confirmed)return Code::confirm_required;
        if(!confirmed_op(i.op)&&i.confirmed)return Code::shape;
        if(i.op==Op::create||i.op==Op::status){
            if(i.generation!=0U)return Code::shape;
        }else if(i.generation!=v_.generation)return Code::stale_generation;
        if((i.op==Op::create&&v_.owner)||
            (i.op!=Op::create&&i.op!=Op::status&&i.op!=Op::close&&!v_.owner))return Code::state;
        if(v_.blocked&&i.op!=Op::status&&i.op!=Op::close)return Code::blocked;
        const auto id=next_ticket(v_.last,i.op);
        if(id==0U)return Code::ticket_limit;
        if(v_.flags==max_ticket||v_.flags!=v_.retired_flags||v_.active!=0U)return hold();
        requested_=i.preview;pending_retire_=false;v_.phase=Phase::queued;
        v_.last=id;v_.active=id;v_.op=i.op;v_.cancel=false;++v_.flags;
        v_.preview=0U;v_.rows=0U;v_.last_result=ResultLabel::none;v_.result_cancel_requested=false;
        if(v_.metrics==Metrics::current)v_.metrics=Metrics::prior;
        return Code::queued;
    }
    [[nodiscard]] Code take(std::uint64_t id) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(v_.active==0U)return Code::stale_internal;
        if(v_.phase!=Phase::queued||id!=v_.active)return hold();
        v_.phase=Phase::running;return Code::running;
    }
    [[nodiscard]] Code cancel(std::uint64_t id) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(v_.active==0U||id!=v_.active)return Code::stale_ui;
        if(v_.phase==Phase::pending)return Code::late_ui;
        if(v_.phase!=Phase::queued&&v_.phase!=Phase::running)return hold();
        v_.cancel=true;return Code::cancel_requested;
    }
    [[nodiscard]] Code acknowledge(std::uint64_t id) noexcept {
        if(v_.phase==Phase::held)return Code::held;
        if(v_.active==0U||id!=v_.active)return Code::stale_ui;
        if(v_.phase!=Phase::pending)return Code::early_ui;
        if(v_.retired_flags==max_ticket||v_.retired_flags+1U!=v_.flags)return hold();
        ++v_.retired_flags;v_.phase=pending_retire_?Phase::retired:Phase::ready;
        pending_retire_=false;requested_=0U;v_.active=0U;v_.op=Op::none;v_.cancel=false;
        return Code::joined;
    }
    [[nodiscard]] Code complete(CompletionFacts f) noexcept {
        using W=WorkerStatus;
        using C=ChildStatus;
        if(v_.phase==Phase::held)return Code::held;
        if(v_.active==0U)return Code::stale_internal;
        if(v_.phase!=Phase::running||f.id!=v_.active||!f.joined||
            f.returned!=f.reply||!f.owner_known||!f.cursor_known||!f.preview_tail_zero||
            f.returned==W::held||f.cursor<v_.cursor||f.preview>preview_bytes_limit||f.rows>slots)return hold();
        // Copy only private model state after exact typed effect validation.
        auto next=v_;
        const auto op=v_.op;const auto g=v_.generation;const auto cursor=v_.cursor;
        const auto same=f.owner==v_.owner&&f.generation==g;
        const auto active=!f.all_retired&&!f.controller_closed;
        ResultLabel label=ResultLabel::none;
        bool good=false;
        if(f.returned==W::controller_result){
            label=detail::result_label(f.child);
            switch(f.child) {
            case C::created:
                good=op==Op::create&&!v_.owner&&f.owner&&g==0U&&f.generation==0U&&f.cursor>cursor&&active&&
                    detail::blank(f)&&f.occupied==0U&&f.logical==0U&&f.named==fixed_named;
                if(good){next.owner=true;put_summary(next,f);}
                break;
            case C::committed:
                good=v_.owner&&f.owner&&(op==Op::put||op==Op::replace||op==Op::erase)&&g<max_ticket&&
                    f.generation==g+1U&&active&&detail::blank(f)&&detail::complete_summary(f)&&
                    (op==Op::erase?f.cursor==cursor:f.cursor>cursor);
                if(good)put_summary(next,f);
                break;
            case C::observed:
                good=v_.owner&&f.owner&&op==Op::status&&f.generation==g&&f.cursor==cursor&&active&&
                    f.preview==0U&&f.rows==slots&&f.rows_valid&&detail::complete_summary(f);
                if(good){put_summary(next,f);next.rows=f.rows;}
                break;
            case C::restored:
                good=v_.owner&&f.owner&&read_op(op)&&f.generation==g&&f.cursor>cursor&&active&&f.rows==0U&&
                    f.preview>0U&&f.preview==requested_&&f.preview<=f.logical&&detail::complete_summary(f);
                if(good){put_summary(next,f);next.preview=f.preview;}
                break;
            default:
                good=detail::ordinary_refusal(f.child,op,v_.owner,v_.cancel)&&same&&active&&
                    detail::blank(f)&&detail::zero_summary(f)&&
                    ((sampled(op)&&!detail::preflight_refusal(f.child))||f.cursor==cursor);
                break;
            }
        }else if(f.returned==W::closed){
            label=ResultLabel::closed;
            good=op==Op::close&&!f.owner&&f.generation==g&&f.cursor==cursor&&f.all_retired&&
                f.controller_closed==v_.owner&&f.child==(v_.owner?C::closed:C::syntax)&&
                detail::blank(f)&&detail::zero_summary(f);
            if(good){next.owner=false;next.metrics=Metrics::none;next.logical=0U;next.named=0U;next.occupied=0U;}
        }else if(f.returned==W::sampler_failed){
            label=ResultLabel::sampler_failed;
            good=sampled(op)&&same&&f.cursor==cursor&&!f.controller_closed&&detail::blank(f)&&
                detail::zero_summary(f)&&f.child==C::syntax&&
                (!f.all_retired||(op==Op::create&&!v_.owner));
            if(good)next.blocked=true;
        }else if(f.returned==W::cancelled){
            label=ResultLabel::cancelled;
            good=v_.cancel&&same&&f.cursor==cursor&&active&&f.child==C::syntax&&detail::blank(f)&&detail::zero_summary(f);
        }
        if(!good||label==ResultLabel::none)return hold();
        next.phase=Phase::pending;next.generation=f.generation;next.cursor=f.cursor;
        next.last_result=label;next.result_cancel_requested=v_.cancel;
        pending_retire_=f.all_retired;v_=next;return Code::completion;
    }
  private:
    [[nodiscard]] Code hold() noexcept {
        v_.phase=Phase::held;v_.owner_known=false;v_.cursor_known=false;
        v_.preview=0U;v_.rows=0U;
        if(v_.metrics!=Metrics::none)v_.metrics=Metrics::prior;
        v_.last_result=ResultLabel::held;v_.result_cancel_requested=false;
        return Code::held;
    }
    static void put_summary(View& dest,const CompletionFacts& f) noexcept {
        dest.metrics=Metrics::current;dest.occupied=f.occupied;dest.logical=f.logical;dest.named=f.named;
    }
    View v_{};
    std::size_t requested_{};
    bool pending_retire_{};
#if defined(FLITZ_PRIVATE_V1_PRESSURE_GUI_MODEL_TEST_PROBE)
    friend struct ModelFixtureAccess;
#endif
};
static_assert(sizeof(Model)+sizeof(View)*2U+sizeof(Intent)*2U+sizeof(CompletionFacts)*2U+
    (line_limit+1U)*sizeof(wchar_t)+(line_limit+1U)+(preview_bytes_limit*2U+1U)+65536U<=ui_outer);
} // namespace flitz::research::private_v1_pressure_gui
