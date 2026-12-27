// Original private synchronous body-sink caller contract controls.
// Separate from the prior frozen twelve; no ratio/retention/device claim.
#include "lc_full_plan_compare_reference.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {
namespace ref = flitz::research::lc_full_plan_reference;
using ref::Bytes;
using ref::View;

enum class Mode { Stable, ThrowAfterStage, AlterOwnSource };
struct InjectedFailure final : std::exception {};
struct BodyStage {
    Bytes prior;
    Bytes chosen;
    std::size_t oldArm{};
    std::size_t chosenArm{};
    bool operator==(const BodyStage&) const = default;
    void swap(BodyStage& other) noexcept {
        prior.swap(other.prior);
        chosen.swap(other.chosen);
        std::swap(oldArm, other.oldArm);
        std::swap(chosenArm, other.chosenArm);
    }
};
struct Context {
    BodyStage stage;
    Bytes* source{};
    Mode mode{};
    unsigned* attempts{};
};
void observe(void* p, const ref::FullRow& row, View prior, View chosen) {
    auto& context = *static_cast<Context*>(p);
    ref::check(context.source != nullptr && context.attempts != nullptr && *context.attempts == 0U);
    ++*context.attempts;
    ref::check(prior.size() + ref::outer == row.old && chosen.size() + ref::outer == row.selected &&
               prior.size() <= context.source->size() && chosen.size() <= prior.size() &&
               ref::sha(prior) == row.old_sha && ref::sha(chosen) == row.new_sha);
    context.stage.prior.assign(prior.begin(), prior.end());
    context.stage.chosen.assign(chosen.begin(), chosen.end());
    context.stage.oldArm = row.incumbent_arm;
    context.stage.chosenArm = row.selected_arm;
    if (context.mode == Mode::ThrowAfterStage)
        throw InjectedFailure{};
    // Directed violation of the caller-immutable source contract: mutate only
    // this fixture's own valid nonconst source, never the borrowed body views.
    if (context.mode == Mode::AlterOwnSource)
        (*context.source)[0U] ^= std::byte{1U};
}
bool stage_then_publish(Bytes& source, BodyStage& destination, Mode mode, unsigned& calls) {
    Context context{{}, &source, mode, &calls};
    try {
        const auto row = ref::compare(source, {&context, observe});
        ref::check(calls == 1U && context.stage.prior.size() + ref::outer == row.old &&
                   context.stage.chosen.size() + ref::outer == row.selected &&
                   ref::sha(context.stage.prior) == row.old_sha && ref::sha(context.stage.chosen) == row.new_sha);
    } catch (const InjectedFailure&) {
        ref::check(mode == Mode::ThrowAfterStage && calls == 1U);
        return false;  // Private BodyStage is retired by RAII, not published.
    } catch (const std::runtime_error&) {
        ref::check(mode == Mode::AlterOwnSource && calls == 1U);
        return false;
    }
    destination.swap(context.stage);  // Sole caller publication after compare returns.
    return true;
}
bool mismatch_refused(const Bytes& source, ref::BodySink sink) {
    try {
        (void)ref::compare(source, sink);
    } catch (const std::runtime_error&) {
        return true;
    }
    return false;
}
}  // namespace

int main() {
    try {
        Bytes source(1024U, std::byte{0U});
        for (std::size_t i = 0U; i < source.size(); ++i)
            source[i] = static_cast<std::byte>((i * 13U + (i >> 5U)) & 255U);
        const auto original = source;
        const BodyStage protectedDestination{{std::byte{9U}, std::byte{8U}, std::byte{7U}},
                                             {std::byte{5U}, std::byte{4U}, std::byte{3U}, std::byte{2U}},
                                             91U,
                                             92U};
        BodyStage published = protectedDestination;
        unsigned calls = 0U;
        Context mismatch{{}, &source, Mode::Stable, &calls};
        ref::check(mismatch_refused(source, {nullptr, observe}) && mismatch_refused(source, {&mismatch, nullptr}) &&
                   calls == 0U && source == original);
        ref::check(!stage_then_publish(source, published, Mode::ThrowAfterStage, calls) && calls == 1U &&
                   source == original && published == protectedDestination);
        calls = 0U;
        ref::check(!stage_then_publish(source, published, Mode::AlterOwnSource, calls) && calls == 1U &&
                   source[0U] == (original[0U] ^ std::byte{1U}) &&
                   std::equal(source.begin() + 1, source.end(), original.begin() + 1) &&
                   published == protectedDestination);
        source = original;
        calls = 0U;
        ref::check(stage_then_publish(source, published, Mode::Stable, calls) && calls == 1U && source == original &&
                   !published.prior.empty() && !published.chosen.empty() &&
                   published.chosen.size() <= published.prior.size() && published.prior.size() <= source.size() &&
                   published.oldArm <= 16U && published.chosenArm <= 17U);
        std::printf("RAM_A6_BODY_SINK_CONTRACT PASS null_pairs=2 throws=1 source_repeat=1 discard=2 positive=1 "
                    "borrowed_views=READ_ONLY ratio=NO retention=NO native=NO device=NO\n");
        return 0;
    } catch (...) {
        std::fprintf(stderr, "RAM_A6_BODY_SINK_CONTRACT HOLD\n");
        return 2;
    }
}
