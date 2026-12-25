# Owned-buffer correctness experiment

Can a decoder recover every input byte from the bytes the encoder actually
returned? This is a Windows 11, x64, user-mode developer control. It reads
no user data. It has no system-memory hooks or deployment dependencies.

## Which control to use

1. `contract_tests.cpp` exercises the codec-independent caller with a copy
   operation and a deliberately expanding representation. It rejects invalid
   sizes, incorrect reported lengths, an omitted final zero and a changed byte.
   A default-constructed fixture has empty labels, size zero and the zero
   pattern; the input constructor refuses this unconfigured unit extent.
   The input constructor also rejects an unconfigured pattern with the typed
   `Failure::pattern` before allocating a fixture; invalid unit extent takes
   priority. The maintained control exercises six valid-unit invalid-pattern
   refusals and twelve invalid-unit priority cases. These candidate-only
   checks do not change the explicit authored fixtures, existing failure
   ordinals or the contract output marker.
   Its storage examples include a one-byte win, a tie and an overflow trap.
2. `xpress_smoke.cpp` exercises Microsoft's [Compression API](https://learn.microsoft.com/en-us/windows/win32/api/compressapi/nf-compressapi-createcompressor)
   with `COMPRESS_ALGORITHM_XPRESS` in buffer mode, not `COMPRESS_RAW` or
   `COMPRESS_ALGORITHM_XPRESS_HUFF`. It closes the compressor, copies the
   entire [encoded buffer](https://learn.microsoft.com/en-us/windows/win32/api/compressapi/nf-compressapi-compress),
   and opens a fresh [decompressor](https://learn.microsoft.com/en-us/windows/win32/api/compressapi/nf-compressapi-decompress).
   XPRESS is a comparison control only. Neither its format nor performance
   identifies the algorithm used in the Windows compressed-memory store.

3. [The pool control](#separate-pool-control) tests replacement, ticket
   invalidation and the accounting for sixteen owned slots. It uses a small
   run counter, not Windows compression.

4. The [optional sparse-owner control](#optional-sparse-owner-control) checks
   raw and packed groups across map creation and destruction.

5. The [optional owner observation](#optional-owner-observation) samples
   process-private memory with the same map fully populated.

The first two checks operate on process-owned vectors. The decoder gets only the
stored representation and an output span with the expected size. The caller
initializes each destination byte to the complement of the original, then
requires the exact length and compares every byte. It also checks that the
input and the frame were not modified. Scratch space is limited to
`2 * n + 4096` bytes as an experiment policy, not a universal codec bound.
A failure is reported, never replaced with a successful copy.

### Reproduce the inputs

These synthetic fixtures are generated locally, in the order below.
The 4 KiB unit is an experiment size, not an assumption about OS pages.
See `fixtures` in `owned_unit.hpp` for the complete SHA-256 values.

| ID | Bytes | Generation |
| --- | ---: | --- |
| zero4k | 4096 | All zero |
| ramp4k | 4096 | Zero-based index modulo 256 |
| noise4k | 4096 | Seed 0x6d2b79f5; for each byte apply unsigned 32-bit xorshift left 13, right 17, left 5, then emit the high byte |
| ramp64k | 65536 | Zero-based index modulo 256 |

### Build and check

Work as a standard user in a fresh empty directory. In a reviewed x64 MSVC
environment with a current Windows SDK, set `$src` to the absolute directory
containing these sources and `$cl` to the verified absolute path of the x64
`cl.exe`. Check the linker, libraries, includes and build options as well:
an absolute compiler path alone does not establish the rest of the toolchain.
Record the exact versions. These are local development checks. An
unavailable or unqualified LLVM-MinGW kit does not block the reviewed MSVC
route. Do not change Windows protections to run a check: if policy blocks
launch, record the test as blocked, not passed.

Signing, Smart App Control acceptance, and the redistribution rights and
notices for the actual shipping artifact are separate release checks. Neither
this build nor the optional LLVM experiment substitutes for them.

#### Contract quick check

Start here for an owned-buffer caller change. This target does not need
the XPRESS executable, `Cabinet.lib` or `Bcrypt.lib`. In PowerShell 7:

```powershell
& $cl /nologo /std:c++20 /permissive- /EHsc /W4 /WX /O2 /MT /utf-8 "$src\contract_tests.cpp" /Focontract_tests.obj /Fecontract_tests.exe
if ($LASTEXITCODE -ne 0) { throw 'contract build failed' }
```

Check the built image before running it. Run `contract_tests.exe` without
arguments in its own fresh workspace, with stdin closed. Preserve the
original stdout and stderr separately through EOF and the native exit code.
Do not merge streams or pass them through a text console. After a completed
bounded capture, use the existing reader:

```powershell
& "$src\check_owned_result.ps1" -Case Contract -Stdout $stdoutBytes -Stderr $stderrBytes -ExitCode $code
```

It requires exit zero, empty stderr and the exact `OWNED_UNIT_CONTRACT_OK`
line with CRLF. A successful build alone is not a test pass. Still run the
other controls affected by your change; see [Capture validation](#capture-validation).

#### XPRESS comparison

Select this separate check for changes that affect the XPRESS comparison.
Use its own fresh build and run workspace and the same reviewed MSVC toolset.

```powershell
& $cl /nologo /std:c++20 /permissive- /EHsc /W4 /WX /O2 /MT /utf-8 "$src\xpress_smoke.cpp" /Foxpress_smoke.obj /Fexpress_smoke.exe /link Cabinet.lib Bcrypt.lib
if ($LASTEXITCODE -ne 0) { throw 'XPRESS build failed' }
```

Check the image before running it without arguments. Keep stdin closed,
both original output streams separate through EOF and the actual exit
code. The complete hex frames need up to 384 KiB of stdout; reject
overflow or truncation. Use `XpressBufferV1` in
[Capture validation](#capture-validation). A passing probe prints one
`XPRESS_BUFFER_V1` row per fixture followed by `XPRESS_BUFFER_OK cases=4`.
Require exit zero and empty stderr. Retain the complete rows,
not just the marker. Check IDs and sizes against the table, validate both
input and restored [SHA-256](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcrypthash)
values against the fixtures, and independently decode each `frame_hex` into
exactly `stored` bytes and verify its SHA-256. Include expanding results.

### Interpretation

Record the [research evidence](../../AGENTS.md) separately, including the
source and tool versions, input and output bytes, hardware, platform, CPU
path, elapsed time and peak resources. Do not publish host logs. The smoke
run retains copies for validation; its peak usage is not storage efficiency.

`stored` includes the full buffer-mode representation. `capacity` reports
the retained vector's capacity in bytes, not allocator or OS consumption.
`has_room` illustrates a strict storage test after charging capacity plus
disjoint descriptor, index and allocation overhead. It does not measure any
of those costs. A memory benefit needs a separate controlled-pressure trial
with net residency, commit, working set, CPU and retrieval latency including
the tail. This smoke run cannot establish a speedup or memory savings.

## Separate pool control

`pool_tests.cpp` checks placement, not codec quality. It uses no XPRESS,
external library or Windows API. One writer owns sixteen logical slots of
4096 bytes and replaces one whole slot at a time. A ticket identifies the
originating pool, slot and generation. It must not outlive the pool.
Repacking keeps tickets to other slots valid but invalidates the old ticket
to the replaced slot, even if its bytes later return. The counter cannot
wrap. Reads return owned copies, not pointers into a movable allocation.
This is a single-threaded model, not concurrency or persistence support.

The control counts every two-byte (count, value) pair, splitting identical
runs at 255. If the count in bytes rounded up to 16 is **strictly** below
4096, a second scan writes the pairs directly into the replacement record.
Otherwise it copies the original bytes. Neither path reserves a trial vector.
Length 4096 means raw; a shorter record contains pairs. A count mismatch
during emission, allocation failure or decoding error is never a raw win.
Writes normally build a compact replacement in slot order before committing.
With no spare capacity, a default write may reuse an existing record when
both pages are raw, or when both are packed and their aligned lengths match.
A conditional reuse checks the unchanged actual capacity before writing. Other
records stay at the same offsets; only the replaced slot gets a new ticket.
The last slab is zero-padded to a multiple of 4096. Neither rounding rule
asserts a particular alignment of the allocation or a Windows page size.

Build in a fresh directory using the same environment and source variable
as above. The pool control requires only its two local headers.

```powershell
& $cl /nologo /std:c++20 /permissive- /EHsc /W4 /WX /O2 /MT /utf-8 "$src\pool_tests.cpp" /Fopool_tests.obj /Fepool_tests.exe
if ($LASTEXITCODE -ne 0) { throw 'pool build failed' }
```

The first three `OWNED_POOL_V2` rows cover these states. The first two
fixtures above supply the bytes. Mixed means slot 0 is the ramp; slots
1 through 15 are zero. Raw means every slot is the ramp. Each state must
restore all sixteen slots and match the complete independently constructed
packed layout, including padding.

| State | Raw slots | Run candidates (B) | Stored payload (B) | Record padding (B) | Final slab padding (B) |
| --- | ---: | ---: | ---: | ---: | ---: |
| zero | 0 | 544 | 544 | 224 | 3328 |
| mixed | 1 | 8702 | 4606 | 210 | 3376 |
| raw | 16 | 131072 | 65536 | 0 | 0 |

Require these rows, the three boundary rows below, then `OWNED_POOL_V2_OK`,
zero exit and no stderr. The existing output and reader grammar do not
change. The maintained test additionally exercises 14 directed object
alias refusals, four actual live data allocation output alias refusals,
24 earlier index/extent/ticket priority controls, four adjacent restores,
two adjacent source admissions, and stable live data source admission for
one raw and one packed repack candidate. The controlled `Storage` extension
witnesses its actual live allocation for the latter tests, not a new public
borrowed view or measured allocator result. Exact old tickets, complete
packed snapshots, restored pages, canaries and named charges are checked on
refusal. Valid source admissions retain ordinary generation semantics.
A separate live-ticket placement control checks six directed destination
alias refusals on actual raw/packed keys, six extent-priority and eighteen
invalid-ticket-priority refusals with live key storage, and four adjacent
independent restores. The supplied key remains usable (or remains the same
kind of refused key), all packed bytes and named charges unchanged, and
only the admitted destination may change; canaries outside the key and
destination are checked without inspecting the key's representation.
Use the exact paired guarded header and maintained fixture; do not invoke
these directed aliases with an unpatched historical owner.
`candidates` is an alternative byte count, not another retained copy.
`capacity` adds actual vector spare bytes to payload and both paddings.
`retained` adds the full owner object once: offset index, remaining slot
descriptors (including their padding), and control bytes. This charges the
whole directory even for one slot. One caller ticket's size is separate.
These counts exclude allocator headers, caller data and transient copies,
including simultaneous old and new slabs during replacement. They are not
peak, commit or net resident memory measurements. A single compressed unit
still needs one slab plus metadata; an all-raw pool costs more than its inputs.

### Whole-pool admission

In the owning API, valid caller input must not intersect the live pool's
own object storage. The existing stable source path in its separate live
byte allocation remains supported: in-place raw replacement is overlap-safe,
packed replacement consumes the complete input before changing backing bytes,
and repack copies from the still-live source before swapping. The independent
writable destination for `copy_page_into` must intersect neither the owner
object, its live byte allocation, nor the actual supplied live ticket.
These checks occur after the old index or ticket and extent validation,
before source scan, selected record read,
quota selection or output mutation. An overlap is reported as
`PoolFailure::overlap` (existing enum values are unchanged). The scope is
valid spans and live serialized owner/ticket lifetimes; only the supplied
ticket can be checked, not arbitrary unrelated caller objects. It is not a
forged pointer, arbitrary-memory, secure erase or OS-wide security guarantee.

`put_below(slot, input, exclusive)` requires the **entire proposed pool**
(owner object plus the resulting vector's actual capacity) to cost strictly
less than `exclusive` bytes. An exact tie fails with
`PoolFailure::not_smaller`.
After validating the request, reject it before counting runs if even one
slab cannot fit. If the limit could rule out a full pool, also check the
minimum replacement beside the **other** occupied records. A constant
4096-byte page needs 17 pairs (34 bytes, rounded to 48). Add those 48 bytes
to the other records' rounded sizes, round the sum to whole slabs and charge
the owner once. With fourteen raw neighbors, a record rounded to 4064 bytes
plus 48 spills into slab 16. At 4048 plus 48, slab 15 fills exactly.

This check can reject, never admit. If the bound permits the minimum, count
the input and check the actual rounded size before allocation. Before committing,
check the actual capacity, including spare bytes if a replacement was allocated.
A no-spare reuse checks the existing capacity and does not request a replacement.
The bound does not limit temporary memory. Unconditional `put` remains available.

The control checks the old trial reservation hook, counts scans and slab
requests, forces spare capacity and simulates a failed slab allocation.
It also tests output bounds and counts one pair short or long. Refusals must
preserve both tickets, packed bytes and accounting. These checks do not
measure allocator behavior, speed or resident memory.

| State | Raw slots | Run candidates (B) | Stored payload (B) | Record padding (B) | Final slab padding (B) |
| --- | ---: | ---: | ---: | ---: | ---: |
| cliff14 | 14 | 114756 | 57412 | 28 | 4000 |
| cliff15 | 15 | 122914 | 61474 | 14 | 4048 |
| near | 0 | 65280 | 65280 | 0 | 256 |

Start with two zero slots followed by fourteen ramps. Replacing slot 0
with a ramp shifts every later record and needs a sixteenth slab. Refuse
that update at 65536 bytes and again at zero; then allow it via `put`.
When shrinking back, reject a bound equal to the original measured charge
and accept one byte more. The test expects equal capacities for equal slab
sizes and a first charge below 65536. After **each** refusal, verify all
sixteen predecessor tickets, decoded bytes, packed layout and accounting.
Only a committed update invalidates the old ticket for that slot.

For `near`, every slot contains 2040 alternating runs starting at zero:
the first sixteen have length three and the rest length two. Each slot
saves 16 bytes, but the 256-byte aggregate reduction releases no slab.
For sixteen full slots the number of slabs removed is the sum of all
post-rounding reductions divided by 4096, rounded down. Check actual
capacity and object costs separately.

A move between fifteen and sixteen slabs needs both vectors at once:
at least 126976 bytes of slab storage. That lower bound excludes the
directory copy and any validation snapshots. Caller tickets are separate
(16 live tickets cost 16 times the reported ticket size). Neither the
admission check nor the retained totals include those external costs,
allocator bookkeeping or peak working memory.

### Optional LLVM-MinGW pool lab

Select this local Windows 11 x64 research check explicitly. It builds the
same three pool sources, not a new product, and adds no prerequisite to the
MSVC route. The source has no XPRESS or Win32 calls; the executable still
uses the selected toolchain runtime and Windows imports.

To reproduce this profile, use an already admitted
[LLVM-MinGW 20261215 x64 UCRT kit](https://github.com/mstorsjo/llvm-mingw/releases/tag/20261215)
(Clang/LLD 23.1.8) and reviewed PowerShell Core. Verify the three exact
source files (`pool_tests.cpp`, `owned_pool.hpp` and `owned_unit.hpp`),
compiler/linker, config, headers and reachable libraries.
Bind absolute local variables: `$src` for the source directory, `$kitBin` for
the kit's `bin` directory, `$clang` for its `x86_64-w64-mingw32-clang++.exe`
and `$lld` for its `ld.lld.exe`. Work in a fresh empty `$buildCwd` with a
separate fresh `$out`. Use only the reviewed include, config and library
search scope, without ambient include or library overrides. Do not install
or alter a tool to make this check pass.

Set the PowerShell filesystem location to verified `$buildCwd` before the
compile and dry plan. Recheck that same working directory before the
actual link; the config-directory options do not set it.

```powershell
$obj = Join-Path $out 'lab.obj'
$dep = Join-Path $out 'lab.d'
$exe = Join-Path $out 'flitzram-owned-lab.exe'
$common = @("--config-user-dir=$buildCwd", "--config-system-dir=$kitBin", '-v', '-fno-lto')
$compile = $common + @('-std=c++20', '-O2', '-g0', '-DNDEBUG', '-march=x86-64',
                      '-mguard=cf', '-MD', '-MF', $dep, '-c', "$src\pool_tests.cpp", '-o', $obj)
& $clang @compile
if ($LASTEXITCODE -ne 0) { throw 'LLVM PoolV2 compile failed' }
$link = $common + @('-g0', '-stdlib=libc++', '--rtlib=compiler-rt', '--unwindlib=libunwind',
    '-fuse-ld=lld', "--ld-path=$lld", '-static', '-mconsole', '-mguard=cf', $obj, '-lucrt',
    '-Xlinker', '--threads=1', '-Xlinker', '--fatal-warnings', '-Xlinker', '--verbose',
    '-Xlinker', '--Xlink=-demangle:no', '-Xlinker', '--strip-all',
    '-Xlinker', "--Xlink=-linkreprofullpathrsp:$out\link.inputs.rsp",
    '-Xlinker', "-Map=$out\lab.lldmap", '-Xlinker', "--Xlink=-map:$out\lab.map",
    '-Xlinker', "--reproduce=$out\link.repro.tar", '-o', $exe)
& $clang @link -Xlinker '-###'
if ($LASTEXITCODE -ne 0) { throw 'LLVM PoolV2 link plan failed' }
```

Check the actual dependency file and planned inputs before the link. Use
unambiguous paths without whitespace for this narrow plan readout; do not
execute the printed text. The forwarded `-###` prints the link plan only.
GNU `--strip-all` keeps the default DWARF link mode out even when compilation
used `-g0`. After the plan is verified, run `& $clang @link` once and
require exit zero.
Inspect the actual same-run inputs and the non-debug x64 console image;
bind its SHA-256 to this run. An earlier image digest is not a build oracle.

In a fresh empty launch directory, use a reviewed ordinary non-elevated
Windows process runner with the exact image, closed stdin and no app-local
DLLs and an inbox-only child search path. Bound each retained stream to
2048 bytes with a timeout; require both EOFs and the natural exit code,
or stop. With no user arguments, require
exit zero, empty stderr and [PoolV2 capture acceptance](#capture-validation).
Only after that passes, run once with the extra argument `unexpected`.
It must exit 2 with both streams empty. Do not retry a refusal or change
Windows policy. The stock PowerShell reader verifies completed byte
captures; it is not a process runner.

Keep the run inputs, raw logs, maps and reproducer archive private. A
shareable summary can name the source, image digest and gate outcomes
without machine paths. This user-mode lab is not a release or a Smart
App Control, memory-savings or speed result.

## Capture validation

[check_owned_result.ps1](check_owned_result.ps1) checks a **completed**
contract, XPRESS or pool capture. It does not build, launch, read files or
supervise a process. Pass the original stdout and stderr as byte
arrays and the observed exit code as an integer. For example, after a
bounded capture of `pool_tests.exe` in PowerShell 7:

```powershell
& "$src\check_owned_result.ps1" -Case PoolV2 -Stdout $stdoutBytes -Stderr $stderrBytes -ExitCode $code
```

Use `-Case Contract` for `contract_tests.exe`. For historical captures only,
`-Case Pool` requires three `OWNED_POOL_V1` rows and `OWNED_POOL_OK`.
Choose the profile from the known producer before checking the bytes. Do
not retry a refusal under another profile. `PoolV2` requires all six rows
and the new final line. It also requires `cliff14` to cost strictly less
than 65536 bytes after charging spare capacity and the owner object.

Success returns `$true`; any mismatch throws. Require ASCII with CRLF and
a final line ending. Contract and pool output stay limited to 2048 bytes.
Pool validation checks all states and fields in order, both accounting
identities and the common layout, allowing reported spare capacity.

For `xpress_smoke.exe`, use its own completed capture:

```powershell
& "$src\check_owned_result.ps1" -Case XpressBufferV1 -Stdout $stdoutBytes -Stderr $stderrBytes -ExitCode $code
```

This profile requires four ordered buffer-mode rows and their final line.
It checks fixture identities, lengths and hashes, requires capacity to cover
stored bytes and hashes each distinct frame reconstructed from hex. The
four scratch limits total 172032 bytes. Hex doubles that to 344064 bytes.
Allowing up to 20 decimal digits for capacity, the other row bytes including
CRLF cost at most 340, 340, 341 and 344. The 26-byte final line brings the
reader limit to 345455 bytes, within the 384 KiB capture allowance.

The reader **does not decompress** XPRESS frames. Its synthetic tests use
arbitrary bytes. No profile authenticates a producer or supplies missing
EOF evidence. Keep the native byte checks and independent restore separate.

Run the [reader tests](test_owned_result.ps1) with
`& "$src\test_owned_result.ps1"` in a reviewed Windows x64 PowerShell 7
session. They use only in-memory examples, including a nonzero exit, extra
stderr, changed field order, a marker without data, a mixed version,
inconsistent totals and a tie at the admission boundary. A reader
change requires these tests; a native change also requires the
affected native controls and validation of their actual output.

## Optional sparse-owner control

Build [u1_control.cpp](u1_control.cpp) separately to compare raw groups
(`A`) with the [pool](#separate-pool-control) (`P`). Both restore 547
synthetic 4096-byte pages and a 3081-byte tail before, during and after
the lifetime of a sparse map. The test reads all 272 map keys, including
absent keys that must yield fresh zero pages. It checks ticket lifetimes,
invalid inputs, detached copies, packed bytes, padding and accounting.
No external data, Windows codec or memory probe is involved.

Use the [same x64 build checks](#build-and-check) and a fresh directory.
Only this source, [u1_owners.hpp](u1_owners.hpp), `owned_pool.hpp` and
`owned_unit.hpp` are needed from the repository. Static assertions reject
unsupported object layouts before execution.

```powershell
& $cl /nologo /std:c++20 /permissive- /EHsc /W4 /WX /O2 /MT /utf-8 "$src\u1_control.cpp" /Fou1_control.obj /Feu1_control.exe
if ($LASTEXITCODE -ne 0) { throw 'sparse-owner build failed' }
```

After checking the image, run `u1_control.exe` without arguments, with
stdin closed. Capture both streams separately through EOF (2048 bytes
maximum each). Require exit zero, empty stderr and exactly these ASCII
lines, each ending in CRLF, including the last (359 bytes total). This
is a separate expectation, not a `PoolV2` or other reader profile.

```text
A|1|548|1913|271|547|1|2262065|5344|0|0
P|1|548|1913|271|308|1|1287601|5472|0|0
A|16|563|1913|256|547|16|2262065|67144|0|0
P|16|563|1913|256|308|9|1287601|38600|0|0
A|17|564|1913|255|547|17|2262065|71416|0|0
P|17|564|1913|255|308|10|1287601|43000|0|0
A|272|819|1913|0|547|272|2262065|1124296|0|0
P|272|819|1913|0|308|153|1287601|639048|0|0
OK FRU1C1
```

Columns: arm, present map pages, writes, reads, absent reads, text slabs,
map slabs, nominal text bytes, nominal map bytes, extra text capacity and
extra map capacity in bytes. Counts exclude separate negative checks and
snapshots. Each row reads the 547 text pages three times and all map keys
once. Tail comparisons are separate.

Nominal counts include whole slabs, group objects, tickets, and either the
tail vector and its payload or the 1072-byte map directory. They exclude
outer wrappers, allocator overhead and temporary copies. Nonzero spare
capacity means the output differs from this profile. Preserve it without
assuming a restore failure. These totals do not measure residency or speed.

## Optional owner observation

Does the difference in owner layout also show up in the process's private
commit or private working set? [u1_observe.cpp](u1_observe.cpp) uses the
[sparse-owner fixture](#optional-sparse-owner-control) with all map keys
present. It observes one implementation per process, not the Windows store.

### Test the comparison

Run the [wire tests](check_u1_observe.py) in this directory with a reviewed
Python interpreter supporting `zip(strict=True)`. Set `$python` to its
absolute path in PowerShell.

```powershell
& $python -I -B -S check_u1_observe.py
if ($LASTEXITCODE -ne 0) { throw 'wire tests failed' }
```

For this Windows check, require exit status 0, zero stderr bytes, and exactly
43 raw stdout bytes: `FRUM1 WIRE_MODEL_ONLY invalid=46 panels=8` followed by
CRLF. Capture the bytes before text decoding or newline normalization. Record
which interpreter was used. This validates the synthetic observation schema;
it does not start the observer or measure live memory.

### Build separately

Use the [x64 build checks](#build-and-check) and set `$link` to the verified
absolute linker path. In a fresh empty directory place six unmodified files
side by side: [u1_observe.cpp](u1_observe.cpp), [u1_owners.hpp](u1_owners.hpp),
[owned_pool.hpp](owned_pool.hpp), [owned_unit.hpp](owned_unit.hpp),
[probe.hpp](../self_residency/probe.hpp) and [arena.hpp](../self_residency/arena.hpp).

```powershell
& $cl /nologo /std:c++20 /permissive- /W4 /WX /EHsc /MT /O2 /utf-8 /showIncludes /c /Fou1_observe.obj u1_observe.cpp
if ($LASTEXITCODE -ne 0) { throw 'observer compile failed' }
```

Check the full include trace and object before linking.

```powershell
& $link /nologo /INCREMENTAL:NO /OUT:u1_observe.exe u1_observe.obj Bcrypt.lib
if ($LASTEXITCODE -ne 0) { throw 'observer link failed' }
```

### Collect an opt-in series

Verify the image, imports and dependencies. Use one reviewed supervisor,
one image and one boot for six fresh processes in sequence. C is a second
raw control; only the supervisor distinguishes it from A.

| Role | A | P | C | C | P | A |
| --- | --- | --- | --- | --- | --- | --- |
| Sole argument | raw | packed | raw | raw | packed | raw |

Apply the [isolation and clock checks](../self_residency/README.md#capture-one-series),
not that experiment's arguments, order, records or comparison. Keep normal
protections. Stop on any refusal, Job membership, uncertainty, missing
evidence or drift. Preserve failed attempts; never replace a sample.

- Avoid competing work and induced pressure. Approve 192 MiB for one
  active child. It checks cumulative requests (128 MiB), entry private
  commit (below 48 MiB) and peak growth (requests plus 16 MiB). These
  limits screen the experiment, not the OS. Review overhead separately.
- Check health twice before and twice after each child: CPU at most 50%,
  processor queue at most 8, over 65 GiB free disk. After allowing 3088 MiB
  for supervision, keep available RAM more than 192 MiB above the larger of
  16 GiB and one quarter of visible RAM. Keep free commit more than 192 MiB
  above one quarter of the commit limit after the same allowance. These
  roomy-host guards do not qualify low-memory PCs or behavior under pressure.
- Start each half's three children in its first 60 seconds. Finish each
  half within 180 seconds, both within 360. Use below-normal priority and
  closed stdin. Require under 30 seconds per child, separate 4096-byte
  pipe limits, both EOFs, exit zero and empty stderr.
- Verify each full capture before advancing: nine ASCII lines ending in
  CRLF, including the last. Expect entry commit, layout, geometry, five
  samples and `FRUM1_OK`. Reject stdout longer than 1647 bytes for raw
  or 1663 for packed. A marker alone is not a pass.

### Read the records

Check every restored byte. Each owner covers 547 text and 272 map pages
of 4096 bytes, a 3081-byte tail and a 1072-byte directory.

| Sample | State |
| --- | --- |
| B | After warm-up, before creating the owners |
| X | All 819 writes committed |
| S | Every page restored and verified in ascending order |
| R | Reverse sweep verified, an extra detached copy of page zero live |
| T | Owners and returned pages destroyed, before printing |

The layout line lists the mode, groups, raw pages, trial and payload bytes,
record and slab padding, capacity, group and ticket bytes, directory, tail,
wrappers, owner total, cumulative backing and cumulative requests. The
owner total includes capacity and metadata, not allocator overhead or
transient copies. Cumulative counts include retired storage. Neither is
process memory usage.

After independent verification, pass the six original stdout streams in
order as a tuple of `bytes` to `panel()` in [the module](check_u1_observe.py).
It checks record structure and arithmetic, not provenance or process status.
Keep private commit and private working set separate. Total working set is
a wider diagnostic. Lifetime peaks do not give a private resident peak.

For each private field compare S and R both directly and relative to each
process's own B. Take the largest magnitude among a 4096-byte floor, six
T minus B differences, two P minus A baseline differences and twelve
same-role contrasts between halves. Check A minus C at baseline and in
all four forms in each half. If any magnitude exceeds that threshold,
report a failed control for that field. Otherwise all eight P minus A
contrasts must lie strictly beyond it on the same side to give a direction.
Ties and disagreements are unresolved. Record both outcomes. Keep results
and host details out of Git. This series cannot establish stable residency,
system-wide savings, speed or performance under pressure.
