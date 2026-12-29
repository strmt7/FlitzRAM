# Private page lane/lag correctness research

This standalone experiment is separate from the retained adaptive arena,
FRM1, the existing L16P v1 reader/writer, and product defaults. It does not
introduce a shipping format or a retained-memory replacement. All twelve
inputs are authored synthetic 4 KiB pages; there is no user data, model,
held-out corpus, hardware or timing benchmark.

## What is compared

The two independent complete-wire incumbents are:

- W0: the existing restricted word-tier evaluator, with its matching
  temporary tier-owner proof.
- C0: the existing exact compact-surrogate owner record, observed through
  the established owning API. This is the stronger incumbent in this cohort,
  not a weaker substitute.

Both arms try twenty-four reversible lane/lag transforms in a fixed order:
width 2/4/8 bytes, lag 1/2/4/8 rows, and modular byte difference or XOR.
Each trial is priced as a complete candidate, including the 16-byte private
wrapper and the whole existing inner frame. Only strictly smaller complete
wire replaces the current incumbent; ties retain the earliest previous
choice. Every accepted or rejected offer has independently checked geometry
and cold restoration in the authored witness.

The W arm repeats the actual strict incumbent wire cutoff. The C arm
compares already captured, complete, cold-verified inner-owner offers under
the logical complete-wire cut; that is not an inference about the lower
owner's exclusive object-plus-capacity quota. The private wrapper is not
retained inside an owner and complete-wire savings are not named retained
or physical-memory savings. No candidate can alter the incumbent owner.

## Dated verified result

The 25 December 2026 direct x64 GNU/Linux strict and ASan/UBSan
research runs completed all six compile/link/direct commands normally.
They used fresh source/object graphs, exact two linked executables and
fourteen ordered first-party dependency entries. Both complete receipts
were byte-identical (3,754,488 bytes):

    SHA-256 6df25c1447839abd93683e459ba22442501bba848424e2a59cb57e918d918811

The complete source cohort was 49,152 bytes. All 288 forward/inverse
transforms, 288 W offers, 288 C offers, 312 owner cold checks, 624 complete
packet cold checks and 48 winner-quota controls were observed in each
profile. The separate neutral receipt audit checked all 600 wire structures
and independently decoded the 50 raw and 150 run-coded inner frames;
adaptive-frame cold equality is the separately held C++ assertion, not
an independent second adaptive decoder. LeakSanitizer was deliberately
not measured. This does not establish a general compression or speed
advantage, native Windows/GPU execution or allocator residency.

On 26 December 2026, the four selected C++ research source files were
rendered by the separately qualified clang-format 23.1.5 executable
using the explicit shared ZIP style, without changing RAM's default
configuration. The exact measured comparator changes were one
contiguous permutation of eight same-namespace type using declarations,
one permutation of six distinct type using declarations, and two
ordinary adjacent string-literal splits preserving every concatenated
byte. The full selected token, comment-word/gap and directive rows and
all four complete idempotence results were independently inspected.
A separate fresh strict and ASan/UBSan direct regression built exactly
those selected source bodies. All six commands retired naturally with
empty stderr, and both entire 3,754,488-byte receipts matched the
original receipts above byte for byte. The independent neutral audit
also rechecked all source/transform bytes, 600 wire structures and
200 complete raw/run inner frames, with adaptive decode equality from
the actual C++ assertions. The results below therefore also apply to
the exact selected source bodies, but not a CMake or shipping build.

| Page | W0 bytes | W+ bytes | C0 bytes | C+ bytes |
|---:|---:|---:|---:|---:|
| 1 | 64 | 64 | 64 | 64 |
| 2 | 64 | 64 | 64 | 64 |
| 3 | 4112 | 4112 | 4112 | 4112 |
| 4 | 112 | 80 | 96 | 80 |
| 5 | 128 | 96 | 128 | 96 |
| 6 | 576 | 288 | 256 | 256 |
| 7 | 384 | 96 | 256 | 96 |
| 8 | 240 | 240 | 240 | 240 |
| 9 | 1872 | 336 | 1408 | 336 |
| 10 | 448 | 240 | 448 | 192 |
| 11 | 368 | 368 | 224 | 224 |
| 12 | 1168 | 1168 | 1168 | 1168 |
| **Total** | **9536** | **7152** | **8464** | **6928** |

W+ saved 25.0% against its own complete-wire incumbent (6 of 12
strict wins); C+ saved 18.15% against its own stronger incumbent (5
strict wins). W+ versus C0 has 5 wins, 5 ties and 2 losses; do not
substitute that restricted W0 comparison for C0. There were 13 actual
strict W cutoff fits and 275 refusals, all retained in the receipt.
No claim of a universal ratio or production adoption follows.

The fixture rules and neutral digests are recorded in
`fixture-prereg.json` and `neutral-expected-transform-digests.json`.
Complete source SHA-256:

    3449943a7f23e0d2205c7caf94d149187fc0f7d5ffdd04c8ac493129f8d2aa38

Complete 1,179,648-byte ordered transformed-source SHA-256:

    08209d1a8d898462d523d3b44c4d39e94dfae1d19117eab60679e4a053b3f166

## Explicit test-only CMake route

This maintained route is standalone and opt-in; it is not included in
any application or root repository build. The initial dated direct
compiler receipt above predates this CMake registration; the CMake
registration is source-reviewed only until its separate configure/build/
CTest receipt is recorded. Do not equate that source registration with
a successful CMake run.

Use a separately trusted x64 GNU/Linux C++20 development environment
and CMake 3.25 or newer. From the repository root, select a fresh
canonical build directory outside the source tree. No acquisition or
installation is performed by the project.

```sh
build="$(mktemp -d)"
cmake -S research/adaptive_page/lane_lag -B "$build"
cmake --build "$build" --target flitz_ram_lane_lag_research --parallel 1
ctest --test-dir "$build" --output-on-failure
```

For the sanitizer witness use another fresh directory and configure
with `-DFLITZ_RAM_LANE_LAG_SANITIZERS=ON`. Reconfiguration in an already
populated fixture directory is intentionally refused; select a fresh
directory. This test-only route assumes a trusted developer-owned, private
build directory, not a hostile concurrent filesystem or adversarial path
race.

To access the exact existing compact-owner record without making it a
public API, CMake will verify the old canonical owner extent and SHA-256
and create a single known private friend derivative inside that fresh
binary directory. It verifies the complete derivative and exact inverse
and refuses an existing generated role. The canonical owner file is
never modified or cloned into repository source. There is no new owner
or product API, no new supplier dependency, no runtime installation, no
driver or signing operation, and no commercial-rights or title finding.

## Explicit real-provider equivalence correctness witness

The separate optional `FLITZ_RAM_ENABLE_LANE_LAG_EQUIVALENCE_PROVIDER_DEV`
option is disabled by default. When explicitly selected, this existing
standalone research route verifies the exact previously maintained donor
roles and three additional source-role pins, uses the same already checked
private owner derivative inside the external binary directory, and builds
the distinct `flitz_ram_lane_lag_equivalence_provider` correctness target.
The old target, owner and fixture-generation recipe are unchanged.

The direct, separately protected GNU/Linux strict and ASan/UBSan witness
joined 13 invented 4096-byte pages through both actual first-party word and
compact-owner paths. Each old exhaustive arm evaluated 312 transforms;
each equivalence arm evaluated 226 representatives, omitting 86 exact
transformed-byte duplicates. All omitted outputs are justified by exact
byte equality and the matching old exhaustive actual result, not by an
independent invocation of the omitted candidates. The comparison used
strict complete-packet pricing, the same earliest tie policy and an exact
cold verification of every admitted packet and final winner. It included
538 cutoff checks, 590 owner cold checks, 1180 packet cold checks, 104
quota checks, 26 winner joins and 172 duplicate-inner-byte joins. The
strict and sanitizer output receipts matched; LeakSanitizer is unassessed.

The CMake registration itself is a source-only proposal until a separate
configure/build/CTest receipt is obtained. No generated private header is
part of maintained repository source. There is no new owner or product API,
default selection, changed wire format, natural corpus, measured speed,
Windows or GPU qualification, supplier acquisition, licensing clearance or
distribution assurance.
