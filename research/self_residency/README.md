# Private memory after releasing a copy

Does a smaller representation leave less private memory in the process
after the unused copy has been freed? This optional Windows x64 experiment
builds two representations of a 16 MiB input, then keeps **one immutable
copy** per process. Each fixture has its own input, identical in both
modes. Measure current private commit and current private working set
independently. Do not add them.

The [mutable pool](../owned_buffer/README.md#separate-pool-control)
checks updates, tickets and storage accounting for 16 slots. It does not
make this measurement. This control uses 4096 slots, a fixed directory
inside one packed allocation and reads by slot number. It cannot stand in
for the mutable pool, another application or the Windows memory manager.

## Build once

Use a standard account, a reviewed x64 MSVC toolchain and a current
Windows SDK. Use current PowerShell 7 with the reviewed developer
environment for the target. For `/c`, set `$cl` to the verified absolute
compiler path. Verify the headers, include paths and absence of injected
compile options. Record the include trace and the exact object.

Before linking, set `$link` to the verified absolute linker path and verify
the libraries, search paths and absence of injected link options. Link
the exact inspected object. If link is blocked, report compile-only
evidence. Neither step starts the subject.

When `arena.hpp` or `probe.hpp` changes, build both targets separately
as required by the [project instructions](../../AGENTS.md). Run the
Region correctness check. The live arena measurement is opt-in.

### Row-format correctness check

After changing `arena.hpp`, also run this separate test. A change limited
to this test does not require the optional live measurement. Use a new
empty build directory with only [frm1_wire_contract.cpp](frm1_wire_contract.cpp)
and [arena.hpp](arena.hpp). This exercise uses only deterministic synthetic
buffers, not the Windows Compression API, any process's memory counters, or
the Windows memory store. It retains the original encoded-row vectors and adds
a bounded full-arena active-span alias control; neither is an external archive
or a live allocation/residency measurement.

Use the reviewed environment above and set `$kernel32Lib` to the verified
absolute path to `Kernel32.lib` from the current x64 SDK. That archive
provides imports from the Windows kernel API for the C++ build; it is not a copy of
`Kernel32.dll`. No Cabinet, Bcrypt, or Psapi link input is needed.

```powershell
& $cl /nologo /std:c++20 /permissive- /W4 /WX /EHsc /MT /O2 /utf-8 /guard:cf /showIncludes /c /Fofrm1_wire_contract.obj frm1_wire_contract.cpp
if ($LASTEXITCODE -ne 0) { throw 'FRM1 wire compile failed' }
```

Inspect the exact includes and AMD64 object. Then link:

```powershell
& $link /nologo /MACHINE:X64 /SUBSYSTEM:CONSOLE /INCREMENTAL:NO /GUARD:CF /DYNAMICBASE /NXCOMPAT /OUT:frm1_wire_contract.exe frm1_wire_contract.obj $kernel32Lib
if ($LASTEXITCODE -ne 0) { throw 'FRM1 wire link failed' }
```

Verify the exact x64 console image, actual mitigation metadata and
selected runtime before running under normal policy. Run once without
arguments, close stdin, and capture stdout and stderr separately through
EOF (each limited to 2,048 bytes and with a timeout). A blocked launch
is unrun. Require exit 0, empty stderr and this exact line ending in
CRLF (61 bytes; SHA-256
`e888969c110610d15e84566607f7def865125df0afed0755047bb42f69fa9c8d`):

```text
FRM1_WIRE1_OK rows=2 packed=36 boundary=4080/4082 rejects=4
```

The frozen marker describes the original fixed little-endian rows, a run split
at 255, independent compact and raw restoration, and the switch from packed to
raw when 16-byte placement ties. The original disjoint decoder contract also
still admits the equivalent 128+128 split and preserves its pre-existing late
redundant-split refusal after the complete destination was populated. No new
strong-output guarantee is asserted for those disjoint malformed records.

Before emitting the same marker, the active-span test additionally requires
all six scan alias refusals, six build alias refusals, nine restore alias
refusals and the existing geometry/entry/output priority checks. It verifies
adjacent positive scan/restore cases, immutable full input and arena guards,
and two complete independent 16 MiB solid-input / 262,144-byte arena builds
where only the **unused** tail of the scratch allocation intersects another
legitimate role. Only the active 4,080-byte build scratch prefix is used as
scratch. All active input/output/scratch intersections are refused before
encoding or destination writes; valid live caller byte spans are required.
No claim is made for invalid pointers, stale lifetimes, or secure erasure.
This adds bounded temporary synthetic buffers to this row-contract test, not
retained RAM, a measurement of compression speed, or process residency.
The Region and optional live-arena native qualification below remain separate.

### Region correctness check

Use a new empty build directory outside the checkout with only
[region_tests.cpp](region_tests.cpp), [probe.hpp](probe.hpp) and
[arena.hpp](arena.hpp). The shared header still requires the current SDK's
EX2 declarations and PSAPI v2 at compile time. The no-argument test uses
a fake page provider, so its run does not require the live EX2 counter,
host page-size or clock qualifications below.

```powershell
& $cl /nologo /std:c++20 /permissive- /W4 /WX /EHsc /MT /O2 /showIncludes /c /Foregion_tests.obj region_tests.cpp
if ($LASTEXITCODE -ne 0) { throw 'region control compile failed' }
```

Check the include trace and object before running the separate link:

```powershell
& $link /nologo /INCREMENTAL:NO /OUT:region_tests.exe region_tests.obj
if ($LASTEXITCODE -ne 0) { throw 'region control link failed' }
```

Check the exact x64 console image before running it. Keep normal
protections; record a blocked launch as unrun. Run `region_tests.exe`
with no arguments as an ordinary user in a fresh workspace. Close stdin
and retain separate complete stdout and stderr plus the actual exit code.
Require exit zero, empty stderr, all five source-defined rows (`null`,
`query`, `query_cleanup`, `release`, `success`) in order with the exact
fault, state and call fields. Then check the five transition rows in order:
`acquire_query` (`AqF`), `touch_query` (`AQqF`), `release_query` (`AQqF`),
`retry_null` (`aAQQF`), and `reuse` (`AQQFAQQF`). Each requires `ok=1`;
the final line must be `REGION_CONTROLS_OK`. Lowercase `q` means a query
failed: byte access must be revoked, and destruction makes one cleanup
attempt (`F` for success, `f` for failure). The explicit release failure
row expects `AQQf`, with no second release in the destructor. `active=0`
and `size=0` do not prove the allocation was freed.
A marker alone is not a pass. These are mock correctness cases, not a
memory measurement or a release check.

### Arena build and live measurement

In a separate new, otherwise empty build directory outside the checkout,
place only [arena_controls.cpp](arena_controls.cpp), [arena.hpp](arena.hpp)
and [probe.hpp](probe.hpp).

```powershell
& $cl /nologo /std:c++20 /permissive- /W4 /WX /EHsc /MT /O2 /showIncludes /c /Foarena_controls.obj arena_controls.cpp
if ($LASTEXITCODE -ne 0) { throw 'arena control compile failed' }
```

Check the include trace and object before running the separate link:

```powershell
& $link /nologo /INCREMENTAL:NO /OUT:arena_controls.exe arena_controls.obj Bcrypt.lib
if ($LASTEXITCODE -ne 0) { throw 'arena control link failed' }
```

Record the versions, include trace and source and output hashes. Confirm
the x64 console image and ordinary user context before running it. Inspect
its normal and delayed imports. In this profile expect only named
Kernel32 imports and `BCryptHash` from Bcrypt, with no delay loads.
Keep the executable and dependencies unchanged throughout.
Neither the build nor a successful control qualifies a product.

The build still needs the SDK declarations. These runtime requirements
apply only to the separate opt-in launch:

The live arena measurement requires
[GetProcessMemoryInfo](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getprocessmemoryinfo)
with [PROCESS_MEMORY_COUNTERS_EX2](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters_ex2),
a 4096-byte page and a high-resolution performance counter. Do not
substitute an older structure or turn unavailable values into zero.

## Inputs and byte oracle

There is no random seed. Slot `i` and run `k` are zero-based. The value of
a run is `(i + k * (1 + 2 * floor(i / 256))) mod 256`. Each slot expands
to 4096 bytes. Use these three fixtures in order:

1. `near`: every slot starts with 16 runs of three bytes, then 2024 runs
   of two. The index consumes the whole reduction.
2. `ramp`: every run is one byte. The packed layout keeps raw records
   and still pays for the index.
3. `m15`: each slot divisible by 16 uses 16 runs of 255 and one of 16.
   The other 15 slots in each group use the ramp.

A trial counts each run as a count and a value. Use its encoded bytes only
when the length rounded up to 16 bytes is strictly below 4096. Otherwise
store the original slot. The build counts the full trial but stages at most
4,080 pair bytes in scratch. The index's full trial count and the selected
record bytes, alignment and layout are unchanged. The packed allocation starts with a 65,536-byte
index of offsets, slot numbers, fixed generations and two lengths.
There is no separate array of caller tickets. The raw allocation uses
fixed offsets. Both have zero direct spare in these fixtures.

| Fixture | Trial total | Selected bytes | Record pad | Packed with index | Both plus build scratch |
| --- | ---: | ---: | ---: | ---: | ---: |
| near | 16711680 | 16711680 | 0 | 16777216 | 33566720 |
| ramp | 33554432 | 16777216 | 0 | 16842752 | 33632256 |
| m15 | 31465984 | 15737344 | 3584 | 15806464 | 32595968 |

These are **layout expectations**, not measurements. The trial total is
work across all slots, not a live allocation. The maximum simultaneous
arena and scratch request is 33,632,256 bytes per subject; process and
supervisor overhead are additional. The control verifies offsets, padding,
generation, all restorations, five witness pairs and complete SHA-256
values against the constants in `arena_controls.cpp`.

## Capture one series

Use the same binary under one uninterrupted supervisor on the same host
and boot. Arguments are exactly the fixture and the retained mode, for
example `near raw`. For each fixture above run **raw, packed, packed, raw**
in four fresh processes. Finish that block before the next fixture.
This is 12 launches, never concurrent. Other source fixtures (`short`
and `m14`) are outside this protocol.

- Use a fresh empty working directory, temporary directory and disposable
  profile per process. Use the absolute image path, closed stdin and
  separate byte pipes. Preserve normal protections. Check current health
  and adequate physical and commit headroom before and after each run.
  Avoid competing work and do not induce system pressure.
- Bound each process and both stream drains to 30 seconds and 4096 bytes
  per stream. Require exit zero, both EOFs and empty stderr. Keep process
  identity, actual arguments, timings, hashes and all bytes. Require a
  unique PID, directory and launch record for each subject. Ensure clean
  termination, unchanged inputs, empty scratch and a valid record before
  starting another. On any failure stop; do not replace a bad sample.
- Require nine ASCII lines with CRLF, including the final line ending:
  fixture, mode and both hashes; accounting; page, granularity and clock
  frequency; five snapshots in the order below; then `FRM1_CONTROL_OK`.
  Match every field to the source format. Check the hashes and accounting
  for the requested role, including `held`, `owners=48` and `timeline=424`.
  A marker alone is not a pass.

| Row | Sampling point |
| --- | --- |
| B | Warm-up complete, temporary warm allocation released |
| X | Raw and packed verified, both and 12288 bytes of scratch touched |
| S | Other allocation and scratch released, every surviving page retouched |
| R | All slots read in order `(4051*j + 17) mod 4096`, digest verified, 4096-byte read buffer live |
| T | Read buffer and survivor released, before printing |

Preserve integer precision. Check clock order within and across processes,
strictly later starts after prior exits, constant page geometry and
frequency, nondecreasing CPU times and lifetime peaks, current values
within those peaks and private working set no larger than total working
set. Require positive private commit and private working set, commit
covering the live ranges and no unset EX2 fields. Reject the unsigned
64-bit maximum for private commit, private working set or shared commit.
`private_commit` is PrivateUsage; `private_ws` is PrivateWorkingSetSize.
Both cover the subject process, not just the requested regions. X is a
snapshot, not a peak. Touching a page cannot guarantee it stays resident.
Lifetime peaks cannot isolate the highest private resident footprint of
these ranges.

## Compare without hiding the controls

Keep all absolute values and signed changes X-B, S-B, X-S, R-S and T-B.
For **each private counter separately**, pair the first packed with
the first raw run, then the second packed with the last raw run. Let dY
mean packed minus raw at stage Y in that pair. The main comparison is
dS-dB. Keep all five contrasts: dS, dS-dB, dS-dX, dS-dT and dR-dB.

Use the largest absolute value among these 48 terms as a sensitivity
threshold, not a confidence interval. Keep all signed terms, never an
average of the two orders:

- T-B in every process (12 terms).
- The change in S-B between repeats of the same mode and fixture (6).
- dB, dX, dX-dB, dT and dR-dS in every pair (30).

Require X above both S and R, and both above B and T, in every process.
Every `near` contrast must lie within the threshold. Every `ramp` contrast
must be strictly above it. Only then classify `m15` as lower or higher
if every contrast in both orders clears the threshold on that same side.
Otherwise report inconclusive. Preserve any disagreement between counters;
only give a joint direction when both agree.

Keep [research records](../../AGENTS.md) private. This experiment does not
measure mutable updates, sustained pressure, retrieval latency or savings
across a system. A favorable fixture cannot establish those claims.

## Separate A5 application-owned self-residency witness

The optional `adaptive_arena_self_residency.cpp` uses the maintained
`AnchoredAdaptiveArena` rather than the immutable FRM1 layout. It compares
one retained raw 16 MiB private Region with one actual A5 retained compressed
arena in a fresh ordinary x64 process. The two fixed authored bodies are all
zero and deterministic adjacent near-identical page pairs. These are not
external data or claims about all workloads.

Both modes warm the same existing allocator, codec, self-counter and SHA
paths and retain one common, page-exact scratch mapping. The complete input
has a fixed independently computed SHA-256. Before releasing the original
Region, the owned mode verifies every byte of the candidate directly against
that still-held input and the deterministic oracle. After the retention
transition both modes independently verify every byte in reverse chunk order,
all 255 adjacent chunk crossings, the final byte, and output canaries. The
owned mode must release its raw Region successfully before retention; the raw
mode retains it until after this check. Neither mode locks, trims, advises or
adjusts its working set, and neither observes another process.

The five self-only EX2 observations are baseline (B), verified input (I),
retained representation (R), completed post-retention readback (C), and
representation retired (D). Private commit, current private working set,
working set, peaks and shared commit are individually reported; they are
not added. No assumption is made that releasing heap objects returns all
allocator pages to the system. The separate named retained charge, which
includes actual A5 record capacities, is not a process memory counter.

The planned balanced qualification is fresh processes in fixed blocks:
zero raw/owned/owned/raw; near owned/raw/raw/owned; zero owned/raw/raw/owned;
near raw/owned/owned/raw. Compile and link once only after the selected
standard Windows toolchain and exact SDK/runtime inputs are qualified. Every
process must retire normally with complete matching byte/control rows. A
blocked toolchain, launch, counter or read is a HOLD, not a result; no fallback
or policy change. The source does not establish a native result until these
actuals are completed. No whole-system memory, hardware GPU, throughput,
commercial distribution or Smart App Control qualification follows.

### Standard public-hosted stock qualification

The manual `flitz-adaptive-arena-self-residency` workflow is owner-only on the
exact current standard Windows x64 stock image. Its
`measure_self_residency` Boolean defaults to false. The build-only path holds
and checks the exact source and stock tool/library roles, compiles one
ordinary AMD64 object, and links one private unsigned console witness with
an embedded asInvoker manifest. The seven explicit static library inputs include the fixed, not yet
observed Windows SDK Bcrypt import archive (bounded to 4 MiB). The embedded
manifest keeps the ordinary protected SDK resource/manifest helper roles;
only the LINK child receives the fixed compiler-bin, SDK-bin and System32
PATH. The six additional linker roles have exact independently retained
identities from the successful same standard image WARP build-only
observation, including its distinct SDK-bin servicingcommon body. Each
must be held and re-admitted with the exact current role, ordinary valid
signature/normal chain, and nominal PE geometry. The fixed SDK midlrtmd
placement and same-bin servicingcommon are mandatory. The private A6
build is not yet observed. This is not a complete loader or implicit
child-process identity claim. No download, installation, artifact
publication, policy change or signing is requested.

A subsequent, separately authorized runtime request requires the same
fresh current build and exact protected kernel32 and bcrypt runtime-role
identities with ordinary normal signature chains. Every one of the sixteen
fixed fresh processes must have a known natural zero exit, both complete
streams, the exact whole source digest, complete readback/canary controls,
and all five self-only counter rows. The comparison uses four signed paired
C-minus-B differences per fixture, independently for private commit and
current private working set. All paired values, extrema and exact medians
are reported separately; negative values are retained. The default does
not launch the generated witness. No whole-OS memory reduction, GPU,
throughput or Smart App Control qualification is inferred.

## A6-LC portable outer wire geometry (A6a)

This separate original research component does not change the earlier A5/A6
native witness or a product default. `a6_wire_geometry.hpp` implements a
portable 64-byte `FLTRSR01` research header and a bounded 16-byte directory
entry, a typed metadata-only inspection, strict complete/page-rounded price
controls and a single-owner borrowed immutable reader. The reader admits
all slots cold, then checks the directory and touched frames before staged
publication. Caller-owned bytes and the expected digest roster must remain
alive, immutable and serialized. A private scratch pair is exactly 131,072
bytes; there is no retained packet or per-slot heap index in this reader.
No external decoder is accepted by the standalone fixture; injected failing
or incorrect decoders and inert compressed metadata controls must refuse.

The closed synthetic fixture `a6_wire_geometry_tests.cpp` uses four exact raw
frame identities, three packed regions (11 rows), 13 full/cross-boundary reads,
two inert compressed metadata controls, 38 equivalent directed refusals and
19 additional dirty/alias/cancellation/injected-decoder refusals. Six strict
page-price controls keep the previous representation on ties and never rescue
an unadmitted predecessor. The exact native-size geometry maximum is
16,797,696 bytes, not a measured retained allocation. The portable strict
C++20 and ASan/UBSan fixture result is identical, with 400 checks; leak checking
is not included because the managed test platform does not qualify it. No
compression codec, compressed-frame acceptance, natural corpus, native
process, GPU, system-memory counter or device measurement is implied.

Reproduce the standalone source fixture with a separately qualified C++20
compiler, exact two-source include closure and strict warnings. The original
verified Linux engineering command used GCC 14.2.0 with `-std=c++20 -Wall
-Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror -O2` and
an independent ASan/UBSan run. The two chosen formatted source bodies have
SHA-256 `48e9dfc36cc7c727ffb2a6abe62a2a1142004198f85883296638c111e8313927` and
`96343c834c9b5a3825dc38ab9fd8d82702aef5477bde1d76b85c523fe8dadbc2`; the selected strict and ASan/UBSan regression independently returned natural
zero and the same exact stdout SHA-256
`fd3b417bf44a9909c94586055094622fde8ee86131436dd2717a3e0fb37d6eef`.
This does not qualify any Windows
loader/runtime or redistribution rights.

A future A6-LC experiment separates producer and retention evidence: exact
preproduced complete old/LC envelopes, independently verified against the
original synthetic fixture, may be consumed by an application-owned native
witness only after the actual decoder and process/stock gates. The complete
producer encoder's named allocation cap remains unproved. Native private
commit and private working set are distinct self-only measurements; no
sum, whole-OS memory reduction or AMD acceleration claim is made here.

## A6 private producer component

`a6_private_producer_reference.hpp` binds the existing original complete-price
comparison callback to two private bounded frame builders. One selected
representation is not allowed to rescue an unadmitted predecessor; earlier
ties and the complete 64-byte frame header, 16-byte directory entry and
4 KiB page price are preserved. The separate producer would allocate two
worst-case 16,797,696-byte spools; resizing a vector does not establish a
smaller retained capacity. No measured native retention or total encoder heap
bound follows.

The exact component fixture `a6_private_producer_component_tests.cpp`
verified four original generator KATs, two standard SHA-256 KATs, one raw
geometry identity, one compressed component and one complete prior/new
comparison for a fixed 65,536-byte zero block. Four separate old/new cold
region checks reproduce the original bytes, a repaired outer CRC over a
damaged underlying frame is refused, three dirty decoder refusals preserve
the caller destination, and the full producer cancellation is refused before
admission. This is component evidence only: the full 16 MiB zero/near
producer, retained region, ratio, native counters, natural corpus, GPU,
whole-system memory compressor, installer, Store and redistribution rights
remain unassessed here.

The exact selected formatted header and test SHA-256 are respectively
`6362bca44286070a6e04b34b577d2a30331e6c9bf887c2904e86b7b1edf85b2e`
and `0ba60f2f6e48568338d7a877a5846c521e0f33c4d625e11ba65eb3587090cee0`.
Selected strict C++20 and independent ASan/UBSan regression each completed
naturally with zero diagnostics, the exact 62-role (61 + 5 dependencies,
normalized union 62) original reference closure and identical 231-byte
stdout SHA-256
`0dc5af9969fdac9c8f42772e78e558b6151ceb39e3d5fb73abbadabda545ea9a`.
Leak checking is not included on the managed platform.

Reproduce this research-only fixture with a separately qualified C++20
compiler using GCC 14.2.0 strict warnings as above and a separate
`src/core/rans_block.cpp` translation unit. Use the same exact maintained
complete-price reference include roots and immutable prior donor identity
references recorded in
[`../decimal_lane/t21_lc_fixed_synthetic_full_plan_comparison.md`](../decimal_lane/t21_lc_fixed_synthetic_full_plan_comparison.md).
Donor body acquisition and redistribution are separate gates, not implied
by those references. Do not mix the component source test with later full
producer or native retention evidence. The two new conventional roles are
explicitly UNASSESSED by the restricted ordinary direct Clang route; its
seven TUs and twelve selected material roles are unchanged.

## A6 fixed full-zero private producer and independent parent geometry

The fixed 16 MiB all-zero research trial now has a genuine private Linux
producer result. The ordinary `produce_full` path still performs every
original fresh cold decoder pass. Its factored
`prepare_unverified_full` stage is explicitly unadmitted (`allCold=false`);
the new `a6_full_zero_producer.cpp` uses that stage only for the fixed-zero
trial. After one exact full 64 KiB codec comparison, every ordinal/header,
CRC and digest and the entire repeated payload are independently joined.
Four genuine decoder paths (old/new primary and independent) and all 2,048
reader admission/read uses pass; those reader uses check the entire
identical payload and copy exactly the separately decoded zero block.
This is **not** 2,048 fresh decoder invocations and is not a cache for
arbitrary or nonzero input. Raw reader paths are counted separately.

For the exact generated 16,777,216 logical bytes, each complete old and
new frame roster is 44,032 bytes and each page-rounded packed region is
49,152 bytes (256 frames, arm 3, 108-byte body each). The exact same
old/new region SHA-256 is
`3d3378ebe72a7f18be4dde4cfa14c610adf2afc511e078f203cf73030a28a382`.
The strict price keeps OLD on this tie: there is no new codec ratio win.
Both producer vector capacities remain 16,797,696 bytes; packed extent
is not retained native allocation. The exact 39,836-byte manifest SHA-256
is `a7aaa3a72823f3c12b55bf9253bf99bcae23a56437df606afee86b8b2c039975`.
No generated artifact is distributed.

The initial uncached full trial reached its explicit 330-second wall
limit and produced no accepted artifact or ratio. The narrow fixed-zero
equivalence revision completed naturally with all eight phase markers,
known direct retirement, complete outputs and independent readback.
Its final formatted CLI was compiled and linked with the exact same fixed
GCC 14.2.0 flags and 62-source dependency closure; the 623,968-byte binary
was byte-identical to the successfully executed binary, SHA-256
`e98ae29d860375ffbe1265a2ef22a0eebf0c011e7160b3884aca23565dc6ceae`.
No unchanged rerun/timing or product throughput claim is made. The changed
header's strict and ASan/UBSan component regressions retained the exact
231-byte prior marker; full producer ASan is not claimed under the
512 MiB virtual address limit (and leak checks are not qualified).

The original maintained Linux-only `a6_full_zero_verify.py` independently
checks the three exact role files in an owner-selected private working
directory, without arguments or arbitrary role paths. It requires the
closed role roster, mode, owner, held ordinary descriptor, exact bytes and
EOF, CRC, repeated payload equality, strict page price, cold receipt
counts, exactly known close and repeat. Nonblocking fixed-role opens
avoid waiting on a leaf changed to a FIFO before the regular-file check;
this is not a general hostile-path-race or codec proof. The independent
`a6_full_zero_verify_tests.py` generates three inert synthetic geometries
and 22 directed refusals and checks the exact nonblocking source-open
contract. The selected protected Python fixture passes; the separately
protected read-only verifier over the existing exact artifacts produces
the identical 1,204-byte prior independent receipt SHA-256
`ee12ab909d72412e53ac45c269053618688628c7f00860bf9b704b14033219c5`.
It does not itself execute a compression decoder.

Reproduce only in a new private synthetic trial directory with exact
qualified compiler/runtime and complete immutable reference closure as
above. The producer compiles `a6_full_zero_producer.cpp` and
`src/core/rans_block.cpp` separately with the strict prior C++20 warnings,
then links the same two object roles. Invoke the fixed-argument producer
without arguments under its explicit 512 MiB virtual-address, 300/301 CPU
second, file-size and external wall limits; existing output roles refuse.
The Python verifier is invoked without arguments from that exact private
directory with `python3 -I -S -B` and the selected script; the pure test
runs the selected test script separately. No ordinary product target,
default codec, packaging, native residency, whole-system memory, natural
corpus, device/GPU or redistribution claim follows. The new C++ TU remains
UNASSESSED in the restricted ordinary Clang route; selected seven TUs and
twelve material roles are unchanged.
