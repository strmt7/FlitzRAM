# Immutable duplicate-chunk arena (A8 research)

This is an isolated, opt-in correctness experiment for process-owned
immutable adaptive chunks. It is not a FlitzRAM product backend, format
change, OS-wide compression mechanism, kernel or GPU implementation.
The maintained whole-buffer owner, streaming owner, FRM1 representation,
quotas, readback and recovery paths remain unchanged.

## Algorithm and ownership

The candidate admits complete 64 KiB chunks, at most 256 logical chunks
(16 MiB). Each owner has one bounded, inline direct map and one immutable
array of unique owned chunks. There is no shared mutable record, chain,
cross-owner deduplication, or retained raw input.

Eight sampled octets supply only a rejection key. On an equal key, each
reuse decision needs an exact full 65,536-byte comparison with a prior
immutable representative. At most four such probes are admitted per
logical chunk. The scan uses the earliest examined equal record. A fifth
equal-key candidate can be intentionally stored again: the cap is not
a global deduplication guarantee. All retained capacity is counted; only
valid live object and live record spans are considered by alias admission.
Unconstructed spare capacity is charged, not exposed or read.

A replacement privately validates the complete mapping, retained charge,
inclusive staging limit, bounded scratch, and owner invariants before
publication. A failed operation does not transform or partially replace
the previous owner. Reads of at most 64 KiB are staged before outward
copy, with a maximum of two logical chunks. The experiment uses one
serialized owner and read-only admitted source spans.

The only existing-header derivative is generated privately for the test
from the exact canonical buffer header. One added friend grants this
research class access to the unchanged live-record alias guard; the full
body, derivative and inverse are pinned. The canonical source is not
edited, and no generated derivative is distributed.

## Dated direct correctness evidence

On 26 December 2026, the original private candidate was compiled with the
then-qualified x64 GNU/Linux C++20 strict profile and a separate
ASan/UBSan profile (LeakSanitizer disabled). There were two fresh translation
units, twelve ordered first-party dependency entries, two links and six
natural-success direct commands in total. Both fixture streams were exactly
1,842 bytes, SHA-256:

`5bcdb6b11e6fe261420a9f222785cfa31ff769967520c10ce7e6210f50bdf6e0`

The two profiles used the exact same held authored corpus, 69,664,768 bytes
and 1,063 logical chunks, with complete cold reads, directed alias/quota
controls, unchanged source and exact map probes.

The two selected C++ source files were then rendered by the separately
qualified clang-format 23.1.5 executable using the explicit shared ZIP
style, not a change to the RAM repository's default configuration.
Complete token, comment-word/gap and directive rows and a second format
pass were checked on both files. A separate fresh strict and ASan/UBSan
direct regression built those exact selected bodies, not the previous
objects or executables. All six commands retired naturally with empty
stderr. Both profiles reproduced the complete 1,842-byte marker and all
six named retained results below without a data or test change.
The original and formatted runs are separate dated evidence; neither
qualifies a CMake build, a shipping binary or every future toolchain.

The table reports actual **named retained bytes** of the whole same-body
incumbent and the candidate, including owner/chunk object sizes and actual
record capacities. It is not a measurement of private commit, working set,
allocator overhead, physical residency, throughput or latency.

| Authored fixture | Logical / unique chunks | Incumbent | Candidate | Difference |
| --- | ---: | ---: | ---: | ---: |
| Repeated zero | 256 / 1 | 446,480 | 2,024 | 444,456 saved |
| Repeated pattern | 256 / 1 | 774,160 | 3,304 | 770,856 saved |
| Four cyclic chunks | 256 / 4 | 1,101,840 | 17,496 | 1,084,344 saved |
| Distinct compressible | 256 / 256 | 446,480 | 446,744 | 264 more |
| Random distinct | 32 / 32 | 2,128,400 | 2,128,664 | 264 more |
| Same-key cap | 7 / 6 | 12,224 | 10,744 | 1,480 saved |

Four wins and two losses are retained. The all-unique losses are the fixed
additional owner cost, not a bug hidden by selection. This corpus is an
authored correctness cohort, not a representative workload or evidence of
general savings. The test checks thirteen canonical-map controls, one
sample-extent control, eleven typed replacement and eight typed read
controls, late stage and strict quota refusals, exact plus-one admission,
shrink and old-owner cold parity.

The independently specified input identities are in
`fixture-prereg.json`. The complete authored corpus SHA-256 is
`4713804deb91f02c2bcdf7a9b2f11564c92e8cf3695a8060ab02d39912fed96c`.
There is no user data, downloaded corpus, model, timing or physical memory
claim. The separate historical direct receipt records the exact original
source and tested toolchain; it does not qualify every future build.

## Optional standalone reproduction

Use an existing local CMake 3.25+, x64 GNU/Linux C++ toolchain and Python
3.13 or later with Linux pidfd support. The standalone CMake entry is
independent of the main repository build. No supplier install, network
fetch, product build or release is performed by this registration. No
generated binary or corpus is included in the source publication. This new
registration has not yet been executed as a CMake/CTest route; the dated
direct correctness evidence above is distinct.

Select a fresh canonical build directory outside the repository. For example:

```sh
cmake -S research/adaptive_page/dedup -B /path/to/fresh-a8-strict
cmake --build /path/to/fresh-a8-strict
ctest --test-dir /path/to/fresh-a8-strict --output-on-failure -L correctness
```

For the separate sanitizer profile, use a different fresh build directory
and add `-DFLITZ_RAM_A8_SANITIZERS=ON` to configure. The private fixture
directory and sole corpus are created exclusively; use a different fresh
build directory for a second run. No automatic deletion or overwrite is
performed, including after a failure. The generated corpus is exclusively
authored by the test wrapper, checked against every fixture digest and
complete combined digest, and provided through one held descriptor to the
single test process. The wrapper checks the complete historical marker and
both held corpus and executable content observations. A different ABI or
retained-capacity shape reports HOLD rather than claiming historical
equivalence.

The standalone route assumes an isolated ordinary developer build and
valid immutable source ranges. It is not a general executable sandbox,
complete runtime/dependency closure, adversarial path-race guarantee or
production resource-security claim. The test-only source, compiler/runtime
and dependent materials remain subject to their own applicable terms;
no additional title or commercial grant is established here.
