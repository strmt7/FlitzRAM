// Original separate private-app volatile indexed store. The common codec is not modified.
#include "block_store_v1.hpp"
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
#include "block_store_v1_test_probe.hpp"
#endif
#if defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE)
#include "batch_read_v1_test_probe.hpp"
#endif
#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <limits>
#include <new>
#include <utility>

namespace flitz::research::private_v1_store {
namespace {
using Byte = codec::Byte;
using Owner = std::unique_ptr<Byte[]>;
constexpr auto serial_max = (std::numeric_limits<std::uint64_t>::max)();
struct Slot {
    Owner bytes{};
    Meta meta{};
    std::size_t wire{};
    std::uint64_t revision{};
    [[nodiscard]] View view() const noexcept {
        return wire == 0U ? View{} : View{bytes.get(), wire};
    }
};
using Slots = std::array<Slot, maximum_slots>;
struct Summary {
    std::size_t occupied{}, logical{}, named{fixed_named};
    bool valid{};
};
struct Request {
    std::size_t index{};
    Change change{};
    View bytes{};
    Meta expected{};
};
using Requests = std::array<Request, maximum_edits>;
struct Pending {
    std::size_t index{};
    Slot slot{};
};
using Candidates = std::array<Pending, maximum_edits>;
class Lock final {
  public:
    explicit Lock(std::atomic_flag& flag) noexcept : flag_(flag), held_(!flag_.test_and_set(std::memory_order_acquire)) {}
    ~Lock() noexcept { if (held_) flag_.clear(std::memory_order_release); }
    Lock(const Lock&) = delete;
    Lock& operator=(const Lock&) = delete;
    [[nodiscard]] bool held() const noexcept { return held_; }
  private:
    std::atomic_flag& flag_;
    bool held_;
};
[[nodiscard]] bool stopped(const std::atomic_bool& stop) noexcept {
    return stop.load(std::memory_order_seq_cst);
}
[[nodiscard]] bool intersects(View a, View b) noexcept {
    if (a.empty() || b.empty()) return false;
    const std::less<const void*> less{};
    return less(a.data(), b.data()+b.size()) && less(b.data(), a.data()+a.size());
}
template<class T>
[[nodiscard]] View object_bytes(const T& value) noexcept {
    return std::as_bytes(std::span<const T>{&value, 1U});
}
[[nodiscard]] bool overlaps_slots(View view, const Slots& slots) noexcept {
    for (const auto& slot : slots) {
        if (intersects(view, slot.view())) return true;
    }
    return false;
}
[[nodiscard]] bool meta_shape(const Meta& meta) noexcept {
    return meta.logical > 0U && meta.logical <= codec::maximum && meta.body > 0U &&
           meta.body <= meta.logical && static_cast<std::uint32_t>(meta.codec) <=
           static_cast<std::uint32_t>(codec::Codec::jr_tail);
}
[[nodiscard]] bool slot_shape(const Slot& slot, std::uint64_t generation) noexcept {
    if (!slot.bytes) return slot.meta == Meta{} && slot.wire == 0U && slot.revision == 0U;
    return meta_shape(slot.meta) && slot.wire == codec::fixed+slot.meta.body &&
           slot.wire <= codec::maximum_wire && slot.revision != 0U && slot.revision <= generation;
}
[[nodiscard]] Summary summarize(const Slots& slots, std::size_t count, std::uint64_t generation,
                                std::size_t limit, bool closed) noexcept {
    if (count == 0U || count > maximum_slots || limit < fixed_named || limit > maximum_retained) return {};
    Summary sum{};
    for (std::size_t i = 0U; i < slots.size(); ++i) {
        const auto& slot = slots[i];
        if (!slot_shape(slot, generation) || ((i >= count || closed) && slot.bytes)) return {};
        if (slot.bytes) {
            ++sum.occupied;
            sum.logical += slot.meta.logical;
            sum.named += slot.wire;
        }
    }
    if (sum.named > limit) return {};
    sum.valid = true;
    return sum;
}
[[nodiscard]] Status codec_status(codec::Status s) noexcept {
    return s == codec::Status::cancelled ? Status::cancelled : Status::codec_failed;
}
[[nodiscard]] bool exact(const Slot& slot) noexcept {
    const auto inspected = codec::inspect(slot.view());
    return inspected.status == codec::Status::ok && inspected.meta == slot.meta;
}
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
struct Probe {
    std::size_t failure{};
    std::atomic_bool* final_stop{};
    bool busy{};
    fixture::Observation observed{};
};
thread_local Probe probe{};
#endif
[[nodiscard]] Owner allocate(std::size_t bytes, const StoreV1& owner) noexcept {
    if (bytes == 0U || bytes > codec::maximum_wire) return {};
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
    ++probe.observed.allocations;
    if (probe.busy) {
        probe.busy = false;
        probe.observed.busy_seen = owner.observe().status == Status::busy;
    }
    if (probe.failure == probe.observed.allocations) return {};
#else
    (void)owner;
#endif
    return Owner{new(std::nothrow) Byte[bytes]};
}
// Dedicated complete private batch output; the old single-block allocator and
// its exact maximum_wire check are unchanged. Only the test profiles inject.
[[nodiscard]] Owner allocate_batch_output(std::size_t bytes,const StoreV1& owner) noexcept {
    if (bytes==0U || bytes>maximum_batch_output) return {};
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
    ++probe.observed.allocations;
    if (probe.busy) {
        probe.busy=false;
        probe.observed.busy_seen=owner.observe().status==Status::busy;
    }
    if (probe.failure==probe.observed.allocations) return {};
#else
    (void)owner;
#endif
    return Owner{new(std::nothrow) Byte[bytes]};
}
#if defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE)
struct BatchProbe {
    std::size_t failure{};
    batch_fixture::Observation observed{};
};
thread_local BatchProbe batch_probe{};
[[nodiscard]] bool batch_decode_allowed() noexcept {
    return ++batch_probe.observed.attempts!=batch_probe.failure;
}
void batch_slice_staged() noexcept { ++batch_probe.observed.completed; }
#else
[[nodiscard]] bool batch_decode_allowed() noexcept { return true; }
void batch_slice_staged() noexcept {}
#endif
void final_probe(const std::atomic_bool& stop) noexcept {
#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
    if (probe.final_stop != nullptr && probe.final_stop == &stop) {
        probe.final_stop->store(true, std::memory_order_seq_cst);
        probe.observed.stop_injected = true;
        probe.final_stop = nullptr;
    }
#else
    (void)stop;
#endif
}
[[nodiscard]] Status form(const Request& req, bool importing, std::uint64_t revision,
                          const StoreV1& owner, const std::atomic_bool& stop, Slot& result) noexcept {
    if (req.change == Change::erase) return Status::committed;
    Owner encoded{};
    View wire{};
    Meta meta{};
    if (importing) {
        wire = req.bytes;
        meta = req.expected;
        const auto inspected = codec::inspect(wire);
        if (inspected.status != codec::Status::ok || inspected.meta != meta) return Status::record;
    } else {
        const auto cap = codec::fixed+req.bytes.size();
        encoded = allocate(cap, owner);
        if (!encoded) return Status::allocation;
        const auto r = codec::encode(req.bytes, Mutable{encoded.get(),cap},codec::encode_named,stop);
        if (r.status != codec::Status::ok) return codec_status(r.status);
        if (!meta_shape(r.meta) || r.meta.logical != req.bytes.size() ||
            r.written != codec::fixed+r.meta.body || r.written > cap) return Status::record;
        meta = r.meta;
        wire = View{encoded.get(),r.written};
        const auto inspected = codec::inspect(wire);
        if (inspected.status != codec::Status::ok || inspected.meta != meta) return Status::record;
    }
    if (stopped(stop)) return Status::cancelled;
    const auto logical = static_cast<std::size_t>(meta.logical);
    auto cold = allocate(logical, owner);
    if (!cold) return Status::allocation;
    const auto cold_status = codec::decode(wire,meta,0U,Mutable{cold.get(),logical},codec::decode_named,stop);
    if (cold_status != codec::Status::ok) return codec_status(cold_status);
    if (!importing && !std::equal(req.bytes.begin(),req.bytes.end(),cold.get())) return Status::record;
    cold.reset();
    if (stopped(stop)) return Status::cancelled;
    auto exact_bytes = allocate(wire.size(), owner);
    if (!exact_bytes) return Status::allocation;
    std::memcpy(exact_bytes.get(),wire.data(),wire.size());
    Slot candidate{std::move(exact_bytes), meta, wire.size(), revision};
    if (!exact(candidate) || !std::equal(wire.begin(),wire.end(),candidate.view().begin())) return Status::record;
    result = std::move(candidate);
    return Status::committed;
}
} // namespace

#if defined(FLITZ_PRIVATE_V1_STORE_TEST_PROBE)
namespace fixture {
void arm(std::size_t fail_ordinal, std::atomic_bool* final_stop, bool probe_busy) noexcept {
    probe = {fail_ordinal,final_stop,probe_busy,{}};
}
Observation observe() noexcept { return probe.observed; }
void clear() noexcept { probe = {}; }
} // namespace fixture
#endif

#if defined(FLITZ_PRIVATE_V1_BATCH_READ_TEST_PROBE)
namespace batch_fixture {
void arm_decode_failure(std::size_t ordinal) noexcept { batch_probe={ordinal,{}}; }
Observation observe() noexcept { return batch_probe.observed; }
void clear_decode() noexcept { batch_probe={}; }
} // namespace batch_fixture
#endif

struct StoreV1::Impl {
    explicit Impl(std::size_t n,std::size_t lim) noexcept : count(n), retained_limit(lim) {}
    mutable std::atomic_flag busy{};
    Slots slots{};
    std::size_t count{}, retained_limit{};
    std::uint64_t generation{};
    bool closed{};
    [[nodiscard]] Summary summary() const noexcept {
        return summarize(slots,count,generation,retained_limit,closed);
    }
    [[nodiscard]] bool aliases(View view, const StoreV1& owner) const noexcept {
        return intersects(view,object_bytes(owner)) || intersects(view,object_bytes(*this)) ||
               overlaps_slots(view,slots);
    }
};
BatchShapePlan plan_read_batch_shape(std::size_t old_named,std::size_t slots,
    std::span<const ReadShape> ranges,std::size_t output) noexcept {
    if (old_named<fixed_named || old_named>maximum_retained || slots==0U ||
        slots>maximum_slots || ranges.empty() || ranges.size()>maximum_batch_ranges) return {};
    std::size_t total=0U,logical=0U,largest=0U;
    for (std::size_t i=0U;i<ranges.size();++i) {
        const auto r=ranges[i];
        if (r.index>=slots || (i!=0U && r.index<=ranges[i-1U].index) ||
            r.logical==0U || r.logical>codec::maximum || r.offset>=r.logical ||
            r.size==0U || r.size>r.logical-r.offset) return {};
        total+=r.size;
        logical+=r.logical;
        largest=(std::max)(largest,r.logical);
    }
    if (total!=output || total>maximum_batch_output) return {};
    return {true,ranges.size(),total,logical,largest,old_named+codec::decode_named+largest+total};
}
StoreV1::StoreV1(std::unique_ptr<Impl> owner) noexcept : impl_(std::move(owner)) {}
StoreV1::~StoreV1() noexcept = default;
Creation StoreV1::create(std::size_t slots,std::size_t retained_limit) noexcept {
    static_assert(sizeof(Impl)+sizeof(StoreV1)+sizeof(Requests)+sizeof(Candidates)+4096U <= fixed_named);
    static_assert(sizeof(ReadRange)<=batch_range_named && maximum_batch_output==524288U);
    static_assert(maximum_retained+codec::decode_named+codec::maximum+maximum_batch_output==27580220U);
    static_assert(sizeof(Impl)+sizeof(StoreV1)+4U*sizeof(BatchReadPlan)+sizeof(BatchRead)+
                  sizeof(std::array<ReadShape,maximum_batch_ranges>)+8192U<=fixed_named);
    static_assert(maximum_retained == 16859136U && maximum_stage == 67108864U);
    static_assert(maximum_retained+maximum_edits*codec::maximum_wire+codec::maximum_wire+
                  codec::maximum+codec::encode_named+codec::decode_named == 48787640U);
    static_assert(maximum_retained+maximum_edits*codec::maximum_wire+codec::maximum+codec::decode_named == 27580732U);
    static_assert(maximum_retained+codec::maximum+codec::decode_named == 27055932U);
    if (slots == 0U || slots > maximum_slots) return {Status::extent};
    if (retained_limit < fixed_named || retained_limit > maximum_retained) return {Status::limits};
    auto impl=std::unique_ptr<Impl>{new(std::nothrow) Impl(slots,retained_limit)};
    if (!impl) return {Status::allocation};
    auto owner=std::unique_ptr<StoreV1>{new(std::nothrow) StoreV1(std::move(impl))};
    if (!owner) return {Status::allocation};
    return {Status::created,std::move(owner)};
}
Info StoreV1::observe() const noexcept {
    const Lock lock(impl_->busy);
    if (!lock.held()) return {Status::busy};
    const auto sum=impl_->summary();
    if (!sum.valid) return {Status::record};
    return {Status::observed,!impl_->closed,impl_->closed,impl_->generation,impl_->count,
            sum.occupied,sum.logical,sum.named,impl_->retained_limit};
}
SlotInfo StoreV1::slot_info(std::uint64_t generation,std::size_t index) const noexcept {
    const Lock lock(impl_->busy);
    if (!lock.held()) return {Status::busy};
    if (impl_->closed) return {Status::state};
    if (generation != impl_->generation) return {Status::stale};
    if (index >= impl_->count) return {Status::extent};
    if (!impl_->summary().valid) return {Status::record};
    const auto& slot=impl_->slots[index];
    if (!slot.bytes) return {Status::empty};
    if (!exact(slot)) return {Status::record};
    return {Status::observed,index,slot.revision,slot.meta,slot.wire};
}
Mutation StoreV1::apply(std::uint64_t generation,std::span<const Edit> edits,std::size_t stage_limit,
                        const std::atomic_bool& stop) noexcept {
    return mutate(generation,edits,{},false,stage_limit,stop);
}
Mutation StoreV1::recover(std::uint64_t generation,std::span<const RecoveryEdit> edits,std::size_t stage_limit,
                          const std::atomic_bool& stop) noexcept {
    return mutate(generation,{},edits,true,stage_limit,stop);
}
Mutation StoreV1::mutate(std::uint64_t generation,std::span<const Edit> edits,
                         std::span<const RecoveryEdit> recovery,bool importing,std::size_t stage_limit,
                         const std::atomic_bool& stop) noexcept {
    const Lock lock(impl_->busy);
    if (!lock.held()) return {Status::busy};
    if (impl_->closed) return {Status::state};
    if (generation != impl_->generation) return {Status::stale};
    if (generation == serial_max) return {Status::exhausted};
    const auto old=impl_->summary();
    if (!old.valid) return {Status::record};
    const auto count=importing?recovery.size():edits.size();
    if (count == 0U || count > maximum_edits || (importing?!edits.empty():!recovery.empty())) return {Status::extent};
    const auto descriptors=importing?std::as_bytes(recovery):std::as_bytes(edits);
    const auto cancellation=object_bytes(stop);
    if (impl_->aliases(descriptors,*this) || impl_->aliases(cancellation,*this) ||
        intersects(descriptors,cancellation)) return {Status::overlap};
    Requests requests{};
    std::size_t lower=old.named,pending_upper=0U,max_temp=0U,max_logical=0U,formed=0U;
    for (std::size_t i=0U;i<count;++i) {
        auto& req=requests[i];
        if (importing) req={recovery[i].index,recovery[i].change,recovery[i].wire,recovery[i].expected};
        else req={edits[i].index,edits[i].change,edits[i].source,{}};
        if (req.index >= impl_->count || (i != 0U && req.index <= requests[i-1U].index)) return {Status::sequence};
        const auto& prior=impl_->slots[req.index];
        lower-=prior.wire;
        if (req.change == Change::erase) {
            if (!req.bytes.empty() || req.expected != Meta{}) return {Status::extent};
            if (!prior.bytes) return {Status::empty};
            continue;
        }
        if (req.change != Change::put) return {Status::sequence};
        if (importing) {
            if (!meta_shape(req.expected) || req.bytes.size() != codec::fixed+req.expected.body ||
                req.bytes.size() > codec::maximum_wire) return {Status::extent};
            lower+=req.bytes.size();pending_upper+=req.bytes.size();
            max_logical=(std::max)(max_logical,static_cast<std::size_t>(req.expected.logical));
        } else {
            if (req.bytes.empty() || req.bytes.size() > codec::maximum) return {Status::extent};
            const auto upper=codec::fixed+req.bytes.size();
            lower+=codec::fixed+1U;pending_upper+=upper;
            max_temp=(std::max)(max_temp,upper);max_logical=(std::max)(max_logical,req.bytes.size());
        }
        ++formed;
    }
    for (std::size_t i=0U;i<count;++i) {
        const auto bytes=requests[i].bytes;
        if (impl_->aliases(bytes,*this) || intersects(bytes,descriptors) || intersects(bytes,cancellation))
            return {Status::overlap};
        for (std::size_t j=0U;j<i;++j) if (intersects(bytes,requests[j].bytes)) return {Status::overlap};
    }
    if (stage_limit > maximum_stage) return {Status::limits};
    if (stopped(stop)) return {Status::cancelled};
    const auto required=old.named+pending_upper+max_logical+max_temp+
        (formed==0U?0U:codec::decode_named+(importing?0U:codec::encode_named));
    if (required > stage_limit) return {Status::staging_quota};
    if (lower > impl_->retained_limit) return {Status::retained_quota};
    Candidates candidates{};
    auto final=old;
    const auto revision=generation+1U;
    for (std::size_t i=0U;i<count;++i) {
        if (stopped(stop)) return {Status::cancelled};
        const auto& req=requests[i];
        auto& pending=candidates[i];
        pending.index=req.index;
        const auto& prior=impl_->slots[req.index];
        const auto status=form(req,importing,revision,*this,stop,pending.slot);
        if (status != Status::committed) return {status};
        if (prior.bytes) {
            --final.occupied;final.logical-=prior.meta.logical;final.named-=prior.wire;
        }
        if (pending.slot.bytes) {
            ++final.occupied;final.logical+=pending.slot.meta.logical;final.named+=pending.slot.wire;
        }
    }
    if (final.named > impl_->retained_limit) return {Status::retained_quota};
    final_probe(stop);
    if (stopped(stop)) return {Status::cancelled};
    // Nothing below can allocate, validate, call a provider or fail.
    for (std::size_t i=0U;i<count;++i) impl_->slots[candidates[i].index]=std::move(candidates[i].slot);
    impl_->generation=revision;
    return {Status::committed,revision,final.occupied,final.logical,final.named,required,count,formed,formed};
}
Status StoreV1::read_into(std::uint64_t generation,std::size_t index,std::size_t offset,Mutable output,
                          std::size_t stage_limit,const std::atomic_bool& stop) const noexcept {
    const Lock lock(impl_->busy);
    if (!lock.held()) return Status::busy;
    if (impl_->closed) return Status::state;
    if (generation != impl_->generation) return Status::stale;
    if (index >= impl_->count) return Status::extent;
    const auto old=impl_->summary();
    if (!old.valid) return Status::record;
    const auto& slot=impl_->slots[index];
    if (!slot.bytes) return Status::empty;
    const auto logical=static_cast<std::size_t>(slot.meta.logical);
    if (output.empty() || offset > logical || output.size() > logical-offset) return Status::extent;
    const auto cancel=object_bytes(stop);
    if (impl_->aliases(output,*this) || impl_->aliases(cancel,*this) || intersects(output,cancel)) return Status::overlap;
    if (stage_limit > maximum_stage) return Status::limits;
    if (stopped(stop)) return Status::cancelled;
    if (old.named+codec::decode_named+logical > stage_limit) return Status::staging_quota;
    // The common decoder still verifies the complete logical source and SHA.
    // Keep the conservative full logical admission above and stage only the slice.
    auto cold=allocate(output.size(),*this);
    if (!cold) return Status::allocation;
    const auto status=codec::decode(slot.view(),slot.meta,offset,Mutable{cold.get(),output.size()},codec::decode_named,stop);
    if (status != codec::Status::ok) return codec_status(status);
    final_probe(stop);
    if (stopped(stop)) return Status::cancelled;
    std::memcpy(output.data(),cold.get(),output.size());
    return Status::restored;
}
BatchReadPlan StoreV1::batch_plan_locked(std::uint64_t generation,
    std::span<const ReadRange> ranges,Mutable output,const std::atomic_bool& stop) const noexcept {
    if (impl_->closed) return {Status::state};
    if (generation!=impl_->generation) return {Status::stale};
    if (ranges.empty() || ranges.size()>maximum_batch_ranges || output.empty() ||
        output.size()>maximum_batch_output) return {Status::extent};
    const auto request=std::as_bytes(ranges);
    const auto cancel=object_bytes(stop);
    if (impl_->aliases(request,*this) || impl_->aliases(output,*this) ||
        impl_->aliases(cancel,*this) || intersects(request,output) ||
        intersects(request,cancel) || intersects(output,cancel)) return {Status::overlap};
    if (stopped(stop)) return {Status::cancelled};
    const auto old=impl_->summary();
    if (!old.valid) return {Status::record};
    BatchReadPlan result{};
    result.owner={Status::observed,true,false,impl_->generation,impl_->count,
                  old.occupied,old.logical,old.named,impl_->retained_limit};
    std::array<ReadShape,maximum_batch_ranges> shape{};
    for (std::size_t i=0U;i<ranges.size();++i) {
        const auto r=ranges[i];
        if (r.index>=impl_->count) return {Status::extent};
        if (i!=0U && r.index<=ranges[i-1U].index) return {Status::sequence};
        const auto& slot=impl_->slots[r.index];
        if (!slot.bytes) return {Status::empty};
        shape[i]={r.index,slot.meta.logical,r.offset,r.size};
        result.request[i]=r;
        result.metadata[i]={Status::observed,r.index,slot.revision,slot.meta,slot.wire};
    }
    const auto measured=plan_read_batch_shape(old.named,impl_->count,
        std::span<const ReadShape>{shape}.first(ranges.size()),output.size());
    if (!measured.valid) return {Status::extent};
    result.status=Status::observed;
    result.count=measured.count;result.output=measured.output;result.logical=measured.logical;
    result.maximum_logical=measured.maximum_logical;result.required_stage=measured.required_stage;
    return result;
}
BatchReadPlan StoreV1::measure_read_batch(std::uint64_t generation,
    std::span<const ReadRange> ranges,Mutable output,const std::atomic_bool& stop) const noexcept {
    const Lock lock(impl_->busy);
    if (!lock.held()) return {Status::busy};
    return batch_plan_locked(generation,ranges,output,stop);
}
BatchRead StoreV1::read_batch_into(std::uint64_t generation,
    std::span<const ReadRange> ranges,Mutable output,BatchReadPlan expected,
    std::size_t stage_limit,const std::atomic_bool& stop) const noexcept {
    const Lock lock(impl_->busy);
    if (!lock.held()) return {Status::busy};
    const auto plan=batch_plan_locked(generation,ranges,output,stop);
    if (plan.status!=Status::observed) return {plan.status};
    if (plan!=expected) return {Status::sequence};
    if (stage_limit>maximum_stage) return {Status::limits};
    if (stage_limit<plan.required_stage) return {Status::staging_quota};
    auto private_output=allocate_batch_output(plan.output,*this);
    if (!private_output) return {Status::allocation};
    std::size_t written=0U;
    for (std::size_t i=0U;i<plan.count;++i) {
        if (stopped(stop)) return {Status::cancelled};
        const auto request=plan.request[i];
        const auto& slot=impl_->slots[request.index];
        const auto logical=static_cast<std::size_t>(slot.meta.logical);
        auto cold=allocate(logical,*this);
        if (!cold) return {Status::allocation};
        if (!batch_decode_allowed()) return {Status::codec_failed};
        const auto status=codec::decode(slot.view(),slot.meta,0U,
            Mutable{cold.get(),logical},codec::decode_named,stop);
        if (status!=codec::Status::ok) return {codec_status(status)};
        if (stopped(stop)) return {Status::cancelled};
        // Every slice and its cumulative output extent were checked in plan.
        std::memcpy(private_output.get()+written,cold.get()+request.offset,request.size);
        written+=request.size;
        batch_slice_staged();
    }
    const auto repeated=batch_plan_locked(generation,ranges,output,stop);
    if (repeated.status==Status::cancelled) return {Status::cancelled};
    if (repeated!=plan || written!=plan.output) return {Status::record};
    const BatchRead result{Status::restored,plan,plan.count,written};
    final_probe(stop);
    if (stopped(stop)) return {Status::cancelled};
    // Nothing below can allocate, validate, call a provider or fail.
    std::memcpy(output.data(),private_output.get(),written);
    return result;
}
Status StoreV1::export_wire(std::uint64_t generation,std::size_t index,Mutable output,
                            std::size_t stage_limit,const std::atomic_bool& stop) const noexcept {
    const Lock lock(impl_->busy);
    if (!lock.held()) return Status::busy;
    if (impl_->closed) return Status::state;
    if (generation != impl_->generation) return Status::stale;
    if (index >= impl_->count) return Status::extent;
    const auto old=impl_->summary();
    if (!old.valid) return Status::record;
    const auto& slot=impl_->slots[index];
    if (!slot.bytes) return Status::empty;
    if (output.size()!=slot.wire) return Status::extent;
    const auto cancel=object_bytes(stop);
    if (impl_->aliases(output,*this) || impl_->aliases(cancel,*this) || intersects(output,cancel)) return Status::overlap;
    if (stage_limit > maximum_stage) return Status::limits;
    if (stopped(stop)) return Status::cancelled;
    if (old.named > stage_limit) return Status::staging_quota;
    if (!exact(slot)) return Status::record;
    final_probe(stop);
    if (stopped(stop)) return Status::cancelled;
    std::memcpy(output.data(),slot.bytes.get(),slot.wire);
    return Status::exported;
}
Status StoreV1::close(std::uint64_t generation) noexcept {
    const Lock lock(impl_->busy);
    if (!lock.held()) return Status::busy;
    if (impl_->closed) return Status::state;
    if (generation != impl_->generation) return Status::stale;
    if (!impl_->summary().valid) return Status::record;
    for (auto& slot : impl_->slots) slot=Slot{};
    impl_->closed=true;
    return Status::closed;
}
} // namespace flitz::research::private_v1_store
