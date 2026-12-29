# Standalone lane-lag equivalence research

This independent optional correctness route plans representatives of already
existing reversible lane-lag transforms over one fixed 4096-byte page. Candidate
order is unchanged. A fingerprint is only a prefilter; a skipped representative
requires an exact full transformed-byte comparison with an earlier transform.
The selected representative is described by the earliest matching ordinal. The
existing strict complete-size acceptance and tie policy is unchanged.

The direct GNU/Linux C++20 correctness witness covered 13 invented pages,
312 transforms and inverse checks, 226 representatives and 86 ordinary full
comparisons. Forced fingerprint collisions exercised 2642 exact comparisons
and 2556 unequal-byte refusals. The independent invented price controls covered
104 comparisons. The normal and probe tests both passed strict warnings-as-errors
and separate AddressSanitizer/UndefinedBehaviorSanitizer profiles, with identical
output per profile. LeakSanitizer is not qualified.

This source-only route requires an explicit default-off standalone opt-in and
a separately qualified external x64 GNU/Linux build directory. It does not
include the existing owning codec or generate a private owner derivative.
The CMake registration itself has not been executed as part of this receipt.
No natural corpus, actual inner codec, timing, default selection, Windows,
GPU, product format, licensing clearance or distribution claim follows from
these tests. Existing lane-lag research and scalar behavior remain unchanged.
