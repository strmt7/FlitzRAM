# Experimental adaptive owned-page controls

This opt-in experiment encodes and restores 4,096-byte buffers owned by the
calling application. It is not a Windows memory-compression replacement,
a pager hook, a driver, an archive importer, or a release. It does not change
the default OwnedPool, FRM1, or their Windows controls. An application must
explicitly choose one of the experimental owned-page encoding entry points.

## Choose encoder effort

`OwnedAdaptivePage::put_below` tries one explicit mode and transform. The
optional `put_tier_below` accepts `Quality::base`, `quick`, `balanced`, or
`deep`. These try ordered prefixes of 0, 1, 3, or 10 adaptive offers after
the same ordinary RAW and RLE candidates. The prefixes describe encoder work,
not a promise of different output sizes. When rounded record sizes tie, the
earlier bytes win. A higher effort can therefore produce an identical record.

The level is not serialized. Every level uses the same private L16P v1
envelope and restores the entire page with the same decoder. Each accepted
record is independent of every other page. If a later trial overwrote
workspace, the writer replays the winning offer against the bound that
preceded it. It does not keep a second candidate record or replay against
an equal winning size.

The bound is exclusive and uses the retained owner plus the resulting
allocation's actual capacity. It is not a bound on disposable encode/decode
workspace, temporary allocator behavior, working set or private commit.
The source and scratch/output spans follow the documented ownership and
aliasing rules. A failed operation does not publish a new record. Decoder
scratch may change on a refused restore, but the caller output does not.

For this owning class, a valid input span, decoder output or applicable
scratch storage must also be disjoint from the live owner's own object
storage as well as its retained record allocation. A recognized operation
with both correct extent and recognized profile refuses owner overlap
before the source, scratch or output bytes are accessed, before quota
selection or ownership changes. Exactly adjacent valid spans remain legal.
The contract assumes valid caller spans and live objects; it is not a
forged-pointer, arbitrary-memory, secure erasure or OS security guarantee.

Within one synchronous adaptive offer pass on the same immutable page, the
first valid offer initializes both full entropy sink arrays. Later offers
may initialize only strictly bounded sink prefixes, preserving the same
winner and record bytes. The disposable tails may retain earlier contents;
this is not secure erasure or permission to expose them across ownership
boundaries. The caller still supplies the same scratch type and extent for
the adaptive path.

For an explicitly higher-effort research choice,
`put_expanded_deep_below(page, work, history, exclusive)` first admits the
ordinary deep profile under the same retained quota. If that baseline
refuses, expansion does not rescue it. Only then may the optional four-slot
history search replace it with a strictly smaller complete wire and
strictly smaller actual retained vector capacity. Equal choices retain
the original incumbent. The caller supplies a distinct disposable
`HistoryExtra` in addition to the existing encoder scratch; neither
scratch is retained by the page. The caller must independently budget
the temporary baseline, candidate and old owner plus all scratch, not
just the final retained quota. The record uses the same envelope and
decoder, with no new tag. Existing `put_tier_below` choices and ordinary
deep behavior remain unchanged. This is an application-owned research
path, not an operating-system memory or speed guarantee.

For a separate explicit higher-effort research choice,
`put_surrogate_deep_below(page, work, history, parse, exclusive)` first
admits the existing expanded deep (four-slot) profile under the same
strict retained bound. A refused baseline is not rescued. Only an
admitted adaptive incumbent receives one additional fixed integer-cost
shortest parse of its exact mode and transform; RAW and RLE skip this
parse. Immutable-page match history is independent of the selected token
path, and a bounded range-min recurrence chooses a deterministic route
under a defined surrogate (twice the front-bit count plus twice the
literal-tree/push count, not the exact arithmetic-coded entropy cost).
The common writer still measures the real complete aligned record. A
candidate replaces the incumbent only when both the complete aligned
wire and actual retained vector capacity are strictly smaller; equality
and expected lack of benefit preserve the admitted incumbent. Internal
record/plan errors remain errors and preserve the original owner.

The caller supplies distinct disposable `ParseScratch` in addition to
`EncodeScratch` and `HistoryExtra`. Its arrays contain 16,384 match
table bytes, 16,384 decision bytes and 4,096 range-tree bytes (36,864
logical array bytes). These arrays, both baseline/candidate owners and
the old owner are transient caller-budgeted storage, not retained page
charge. As before, valid disjoint callers are required; the scratch is
not securely erased. No new decoder tag, envelope or default quality
change is made. This optional application-owned research choice is not
an OS, peak/RSS, physical memory, throughput or GPU claim.

A separately frozen held check used 13 complete nonoverlapping 4,096-byte
pages (53,248 input bytes) from a frozen corpus of all six original C++
source files under `research/adaptive_page` at historical commit
`e2bcf78b4a0b6312efdf4ca3b39106875ca5114b64178702a667abc9668f6eeb`.
Five files contributed complete pages; the sixth was shorter than one
page. The selection excluded incomplete trailing pages, without padding
or retuning the fixed weight-two candidate. The strict and ASan/UBSan
portable runs produced identical complete outputs. Total aligned wire
was 24,192 bytes for ordinary deep, 23,280 for expanded deep and 22,672
for the optional surrogate (608 bytes, 2.6117%, below expanded deep).
All 13 held pages had strictly smaller complete wire and retained
vector capacity than expanded deep, with zero ties, base skips or
trial refusals. The observed retained capacities equalled wire sizes
for this cohort; including the 24-byte named owner per page, the
separate aggregate retained charges were 24,504, 23,592 and 22,984
bytes. Independent readback verified all 39 complete records and
restored pages, 53,248 match-table words and 6,767 selected route
steps. These results concern only this historical source-page cohort;
they establish neither a general compression ratio nor throughput,
allocator peak, OS residency, native Windows or GPU behavior.

The same deterministic surrogate is also available through the explicit
`put_compact_surrogate_deep_below(page, work, history, compact_parse, exclusive)`
research API. Supply a distinct disposable `CompactParseScratch`. Its
predecessor array stores two 12-bit positions in three octets, using a
distinct missing-position sentinel. The writer recovers at most the same
four nearest admitted bucket predecessors and recomputes their bounded
prefix matches as needed. The same transform, integer surrogate, tie
order, common writer, strict complete record and actual capacity
comparison, no-rescue baseline, and decoder grammar are preserved.

Once the complete compact route passes the existing source-content,
length and surrogate-cost checks, the compact writer reuses a prefix of
the now-dead range-tree words for the selected copy witnesses. Each
32-bit witness records the exact selected position, longest admitted
source position, selected length and prior action. At most 1,023 such
copies fit in a page: a copy cannot start at byte zero, and every copy
covers at least four bytes. Emission walks those ordered witnesses and
the same decision bytes rather than reconstructing copy matches again.
The checked full route is still required before emission; an ordinary
strict-price sink refusal remains an allowed early exit. This is reuse
of disposable caller-owned words, not scratch authentication, secure
erasure, a new retained record field or a throughput claim. The maintained
compact control also checks the maximum copy count, longest-source
policy for a selected shorter copy, untouched tree suffix and refusal
without publishing a partial witness count.

This alternative names 6,144 predecessor bytes, 16,384 decision bytes
and 4,096 range-tree bytes (26,624 logical array bytes, 10,240 fewer
than the dense parse arrays). The original dense API and its caller
storage are unchanged. These are transient caller-owned array extents,
not retained page charge or a measurement of peak allocations, physical
RAM, RSS, OS reclamation, elapsed time, throughput, or GPU performance.
The caller still budgets all other scratch and concurrent owners. The
compact arrays are not securely erased; valid disjoint callers are
required, and the same extent-before-overlap refusal applies.

A separate opt-in `AdaptivePagePool` composes sixteen application-owned
pages with process-local generation tickets. It does not change the older
packed RAW/RLE pool, the existing owner API, or the page wire. A caller
supplies a distinct `WriterScratch` and an inclusive bound on its named
typed storage (`named_writer_scratch_bytes()`); the independent exclusive
retained bound covers the complete proposed pool, namely its object plus
the sum of the actual record vector capacities. The page-object charge is
already inside the pool object and is not counted twice. A replacement is
encoded into a separate candidate using the existing compact no-rescue
offer, then published only if its actual charge fits. Rejected writes
preserve the old generation, old page, and neighbors. A valid ticket can
restore into exact disjoint caller scratch/output spans or erase its page;
erased or replaced tickets never regain access, and generations do not wrap.
Tickets contain a nonzero monotone owner incarnation, slot and generation,
not an address. The same linked image never issues an incarnation again;
on counter exhaustion new pools refuse writes. Old tickets cannot regain
access after destroying and reconstructing a pool in the same storage.
Tickets are meaningful only within that single linked-image/process
incarnation authority, not across restarts or separately loaded copies. Pool
access is single-threaded or externally serialized, and temporary record
allocations are separate from the named scratch and retained-storage
bounds. This is not a physical peak/RSS guarantee, secure erasure, driver,
system-wide RAM replacement, or performance claim.

For applications that deliberately choose only the ordinary RAW/RLE
alternatives, `put_base_below(page, exclusive)` makes the same base choice
without an `EncodeScratch` argument. `copy_base_page_into(out)` restores a
RAW or RLE record into a full 4,096-byte output without decoder scratch.
A recognized adaptive mode is outside this base-only restore route and
returns `Result::profile` after the common envelope checks; use
`copy_page_into` with its disjoint decoder scratch for the full decoder.
The base-only refusal is not a statement that the adaptive body is valid.
The same strict retained-charge bound, source/owner disjointness and
unchanged old record or output on refusal apply. These calls remove the
requirement for those caller scratch objects on this explicit path, not
an allocator peak, working-set or operating-system memory guarantee.

## Choose a Windows developer session

Use Windows 11 x64, current PowerShell 7 with its standard fresh-temp-directory
API, and a standard-user x64 MSVC Native Tools session with the Windows SDK
initialized. This control uses the ordinary protected Visual Studio and Windows
SDK installation under Windows' Program Files locations, not arbitrary developer
paths. It checks named toolchain roots and access, compiler signatures, and the
actual compiler include trace. It does not install a toolchain or prove every
transitive dependency. If the normal toolchain is unavailable or Windows blocks
a build or program, leave the check unrun. Do not elevate or change protections.

From the repository root, select the current user's ordinary Temp directory:

    pwsh -NoLogo -NoProfile -File ./research/adaptive_page/Test-AdaptivePageControls.ps1 -ScratchRoot $env:TEMP

The runner stages only the six tracked C++ files into a fresh private
subdirectory. It derives one test-only header there from the exact owning
header, for the single tier-witness translation unit. It accepts exact UTF-8
with LF, or the corresponding uniform CRLF checkout representation, and builds
the canonical LF bytes. The real owning header never gains test access.

## Expected results

- Restore contract: two independent translation units, one link, and one
  no-argument run. Expected stdout is
  `adaptive_page_contract cases=10 bytes=40960 holds=8`
  with CRLF (53 bytes) and empty stderr.
- Owning encoder contract: one translation unit, one link, and one no-argument
  run. Expected stdout is
  `adaptive_page_owner cases=12 holds=6 writer_golden=2 restore_holds=2 base_only=2 base_holds=2 base_profile_hold=1 expanded_win=1 expanded_tie=1 expanded_no_rescue=1 expanded_plus=1 self_alias_holds=30 self_alias_adjacent_restore=4 self_alias_adjacent_put=4 surrogate_win=1 surrogate_tie=1 surrogate_no_rescue=1 surrogate_plus=1 surrogate_base_skip=2 surrogate_alias=1 surrogate_extent=1 compact_win=1 compact_tie=1 compact_no_rescue=1 compact_plus=1 compact_base_skip=2 compact_alias=1 compact_extent=1 compact_named=26624`
  with CRLF (524 bytes) and empty stderr. The added base-only controls use
  the explicit no-scratch API, check strict logical equality refusal and
  reject an adaptive record through that base-only restore route. The
  expanded profile uses an independently authored target with a genuine
  strict wire/capacity improvement, an old baseline equality refusal
  despite that opportunity, a baseline-plus-one admission, and an
  incumbent tie on a solid page; all admitted data are restored through
  the public guarded decoder. These are bounded contract controls, not
  a natural workload ratio or a general allocator/performance claim.
  The self-alias controls use only the public owning API on separately
  placed live RAW and expanded adaptive owners. They exercise 30 directed
  overlap refusals, four actual adjacent restores and four adjacent
  source admissions, with guarded complete restored data, unchanged
  owner charge on refusal and no read or write through owner-overlapping
  test spans. Use the exact paired guarded header and fixture; never run
  those directed spans against an unpatched historical owner.
  The explicit surrogate controls use the exact authored binary target and
  16-symbol tie from the known panel, the original authored solid and
  RAW controls, an ordinary-deep strict logical quota refusal and
  retained-plus-one admission. They verify the strict wire/capacity
  improvement, incumbent equal-stripe charge, two base skips with no
  parse-array writes, valid parse-source extent/alias refusal before any
  work or owner mutation, and every admitted complete guarded restore.
  The public fixture does not inspect a private owner or claim wire
  identity from charge alone. Its exact whole-wire controls are
  independently exercised in the separate private known cohort.
  The separate compact controls use the same authored target, tie,
  solid and RAW inputs with the explicit compact API. The public checks
  cover baseline equality refusal, retained-plus-one admission, equal
  aligned incumbent charge, both untouched base skips and valid
  compact-decision-array extent/alias refusal, and guarded complete
  restore. They also check the three logical array extents. They do
  not inspect a private owner or claim whole-wire equality from charge
  alone; the independent private whole-record cohort is the appropriate
  byte-level comparison.


- Tier contract: one translation unit with the temporary test header, one link,
  and one no-argument run. The owned fixture compares 32 whole records and
  restores 131,072 bytes. It observes 14 exact whole-wire ties, 10 strict
  aligned improvements, and nine saved-bound replays with nine matching
  wrong-bound refusals. These are exact controlled fixture results, not
  workload ratios or timing.

The tier verification compares entire actual private owner records against
independently assembled reference bytes, including headers and zero padding. It checks full restores, exact earlier bytes on ties, replay from
the saved incoming bound, rejection of the wrong equal replay bound, and
unchanged retained records on refused writes. Its read-only access to the
serialized record belongs only in the temporary single-translation-unit
fixture copy, never in the owning interface.

A result requires exact stdout and natural process exit and EOF. A successful
fixture is separate from known-file cleanup. If a checked scope remains, the
runner gives its name relative to the scratch directory you selected. Do not
follow or remove an unfamiliar entry. Keep diagnostics local. No native timing,
working-set result, redistribution finding, or release claim follows from
these tests.

## Portable word-page projection (separate opt-in research)

The experimental word-page projection in [word_page.hpp](word_page.hpp)
and [word_fixture.cpp](word_fixture.cpp) is a serial, integer-only
correctness subject. It accepts a typed 4 KiB input owned by the application,
a distinct disposable workspace, and a distinct typed output frame.
The ordered adaptive offers use the same strict earlier-winner policy;
provably impossible trailing offers can be skipped.

This is not a GPU kernel, a new owning allocator, an archive importer,
a Windows hook, or an installed memory-compression product. The output is a
candidate frame, not a retained allocation. The exclusive wire room passed
to the projection excludes separately accounted object and exterior charges.
The actual owning application must independently validate a candidate and its
actual retained capacity before publication. Refusal leaves the output frame
unchanged; disposable workspace may change. The input must remain immutable.
There is no internal concurrency or borrowed-buffer lifetime guarantee.

The fixture uses 8 authored pages at all four tiers and 5 authored causal
pages at the deep tier. It compares all 37 complete proposed serialized
frames, including header and padding, with actual records of the current
owning encoder. Its controlled allocator eligibility check requires the
actual observed vector capacity to equal that record's wire size, not a
general allocator guarantee. It also checks 37 exact-bound refusals,
37 one-byte-inside admissions, 111 guarded whole-page owner restores and
two invalid profile/room refusals. The retained record and output guards
are checked. These are correctness controls, not workload ratios, measured
memory savings, throughput, or GPU results.

This test is not part of the default owning interface or the protected
Windows runner above. Use a disposable ordinary directory and the following
source-only preparation from the repository root with Python 3. It reads
only the four named source files, checks their canonical LF bytes and hashes,
creates a new temporary directory, and derives the temporary single-TU
fixture owner header with one exact friend declaration. The canonical owner
is never modified. The fixture's raw output contains authored synthetic
records; keep actual test diagnostics local.

```python
from hashlib import sha256
from pathlib import Path
from tempfile import mkdtemp

src = Path("research/adaptive_page")
pins = {
    "adaptive_page.hpp": (12476, "8d02556d0cd00b6bb43394550534a43dc2e8e8d671dc27351c2353784ed9c218"),
    "owned_adaptive_page.hpp": (61351, "bd1bd425f2a3a7a1df9634926e346909c4ccc37c94c78c583eac8537491582b2"),
    "word_page.hpp": (14438, "2a372eb1f365e1d7cc5abf5b552fafdd53a4c049384a8beb50654be5e64e512c"),
    "word_fixture.cpp": (12164, "607957883d96e77ff485c7a8d2df76bbe4a7719eb967708a6af2153bf4a200e0"),
}

def checked(name):
    size, digest = pins[name]
    p = src / name
    if not p.is_file() or p.is_symlink():
        raise ValueError("unqualified source")
    with p.open("rb") as f:
        data = f.read(2 * size + 1)
    if len(data) > 2 * size:
        raise ValueError("source extent")
    rest = data.replace(b"\r\n", b"")
    if b"\r" in rest or (b"\r\n" in data and b"\n" in rest):
        raise ValueError("noncanonical line endings")
    data = data.replace(b"\r\n", b"\n")
    data.decode("utf-8", "strict")
    if len(data) != size or sha256(data).hexdigest() != digest:
        raise ValueError("source identity")
    return data

roles = {name: checked(name) for name in pins}
owner = roles.pop("owned_adaptive_page.hpp")
anchor = b"class OwnedAdaptivePage final {\n    std::vector<Octet> record_;"
friend = b"    friend struct PrivateTierFixtureAccess; // Only in the separately admitted single-TU witness copy.\n"
if owner.count(anchor) != 1 or friend in owner:
    raise ValueError("fixture derivation")
at = owner.index(anchor) + len(b"class OwnedAdaptivePage final {\n")
derived = owner[:at] + friend + owner[at:]
if (len(derived) != 61454
        or sha256(derived).hexdigest() != "87f48a8fd5446526a139992116f0abda4cfb798d50db3f567ed595f6747fb036"
        or derived.replace(friend, b"", 1) != owner):
    raise ValueError("fixture identity")
roles["tier_fixture_owner.hpp"] = derived
work = Path(mkdtemp(prefix="flitzram-word-"))
for name, data in roles.items():
    path = work / name
    with path.open("xb") as f:
        f.write(data)
    if path.read_bytes() != data:
        raise ValueError("fixture readback")
print(work)
```

From the printed directory, a supported portable GCC C++20 developer
session can build and run the test:

    g++ -std=c++20 -Wall -Wextra -Wpedantic -Werror -O2 -c word_fixture.cpp -o word_fixture.o
    g++ word_fixture.o -o word_fixture
    ./word_fixture > word.stdout

Use a separate fresh prepared directory for the AddressSanitizer and
UndefinedBehaviorSanitizer configuration:

    g++ -std=c++20 -Wall -Wextra -Wpedantic -Werror -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all -c word_fixture.cpp -o word_fixture.o
    g++ -fsanitize=address,undefined -fno-sanitize-recover=all word_fixture.o -o word_fixture
    ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./word_fixture > word.stdout

Both portable profiles require natural exit 0, empty stderr, and exact
131,836 bytes of stdout (LF), SHA-256
`4b4fb34ab51fb57c2323a75fc47b4c1813a6a974545fe4cdc0fc202ce7d0f2c7`.
The final line is:

    WORD_PAGE portable=37 wire=65056 logical=151552 equal=37 plus=37 restored=111 invalid=2

For the optional diagnostic of both exclusive wire bounds, run the same
prepared binary with its one explicit argument. In the strict directory:

    ./word_fixture --bound-metadata > word.bound.stdout

In the separate sanitizer directory:

    ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ./word_fixture --bound-metadata > word.bound.stdout

This mode retains the original full-wire rows and original marker without
changes, interleaves one additional row per authored case, and ends with a
separate diagnostic marker. Each additional row records the case, tier,
exclusive equal room and its complete nine Result fields, followed by
one-byte-larger exclusive room and its complete nine Result fields.
The fields are status, kind, transform, winner, incoming, used, wire,
front bits and side bits. The selected frame is still independently
checked against the earlier complete owner record. The winning adaptive
trial's incoming cutoff can change without changing the selected rank,
streams or serialized bytes. Of these 37 authored cases, 22 have a changed
incoming cutoff at the tighter legal bound and 15 retain it.

Both diagnostic profiles require natural exit 0, empty stderr, and exact
134,973 bytes of stdout (LF), SHA-256
`26bcb9640e47535625374201b8f89bf5dc6a1aba425ce0a7efc56473f4f252c2`.
The last line is:

    WORD_BOUND_METADATA equal=37 plus=37 changed_incoming=22 same_incoming=15

The original no-argument test and its 131,836-byte receipt remain required
and unchanged. Keep both captures local. This additional check is not a
GPU, native Windows, physical memory, throughput or allocator result.

LeakSanitizer is not covered by the sanitizer configuration. These portable
controls do not qualify MSVC or the protected Windows checks above, a
GPU backend, system memory residency, or a release. Do not remove an
unfamiliar entry from the prepared directory.

## Calibration credit

The fixed A24 model contains 24 numeric coding choices calibrated on public
data. It does not contain or redistribute corpus records. Neither fixture
includes the calibration files; its expected bytes come from authored inputs.

- [Gapminder data](https://www.gapminder.org/data/), credited to Gapminder and
  its original sources as applicable. [Jennifer Bryan's Gapminder data
  documentation](https://jennybc.github.io/gapminder/articles/gapminder.html)
  identifies the underlying data as [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/).
  The retained record identifies the input as Gapminder TSV, with 20
  complete 4 KiB training pages and recorded source SHA-256
  `f74275b4a2f4a7c8e3a09a752f9d6e43d1759d78d5cbfdebaaa3e1a6efc68f78`.
- [IANA Time Zone Database](https://www.iana.org/time-zones/tz-link), Europe
  input: 45 complete 4 KiB training pages and recorded source SHA-256
  `b9c98254bed0773de5b523837cf996f3e88c93258d9c458ce51e69f77929a6c8`.
  IANA describes the database as public-domain data; individual notices still
  apply where specified.

The retained records bind the input identities, not the exact publisher
editions. The repository's [licensing notice](../../LICENSING.md) covers
only the original material designated there; it does not change any rights
or terms of these data sources.

### Opt-in compact predecessor transport

`gpu_compact_predecessor.hpp` provides a portable CPU fallback and whole
readback admission for the existing compact predecessor bytes. Input is
1-32 immutable transformed 4096-octet pages in explicit numeric R32 words;
output/status have independent eight-word guard regions. The complete payload,
status and guards must match before the compact output is exposed, and the
caller must establish immutable disjoint spans and serialization. Named maximum
transport is 395264 bytes; this is not physical allocation, residency or peak.
The standalone C++ contract tests authored controls and accepts exactly three
optional previously observed fixture roles for whole-byte parity with the
existing compact writer. The normal writer still uses its existing path.
No shader, native GPU backend, compiled artifact, hardware, driver, runtime
or retirement is admitted by this control; no automatic GPU use, wire or
ABI/default change, physical savings, or whole-OS memory claim.

### Opt-in D3D12 compute shader source (compile-only control)

`gpu_compact_predecessor.hlsl` is the original integer-only compute source
for the already admitted compact predecessor transport. It uses typed R32
buffers at t0/u0/u1, a 256-thread workgroup and one 16 KiB group-shared table.
It retains the existing sorted chronological predecessor rule, two complete
chunks per lane, all eight-word guards and the portable CPU complete-readback
admission. The caller must supply exact immutable disjoint resources and
validate the complete readback before materialization. No dispatcher is
activated by this source, and the default writer and wire remain unchanged.

The exact source SHA-256 is
`400112e7e335578e8d859de556053bd81d35783951523a523e7728741ad892ed`.
The ordinary Microsoft Windows SDK 10.0.28000.3231 FXC compiler completed the
`cs_5_1` /Ges /WX /O3 compile-only command with exit 0 and empty stderr.
The independently inspected generated 42,304-byte DXBC container has the
compute profile, 256 x 1 x 1 group, typed bindings t0/u0/u1 in space 0 and
16,384 bytes of group-shared storage. This is compiler-output metadata, not
whole shader validation or a device test. The same original source also completed the ordinary SDK DXC 1.9.2602.24
`cs_6_0` -HV 2021 -Ges -WX -O3 compile-only command with exit 0 and empty
stdout/stderr. Its 15,220-byte DXIL container has complete bounded framing,
PSV runtime metadata for 256 x 1 x 1 threads and the same three typed binding
slots, and actual disassembly declares a 4096-element i32 group-shared table.
These are distinct compiler artifacts, not equivalent binary files or actual
GPU data-parity measurements. Neither generated bytecode is included or
distributed here. Native dispatch and actual AMD GPU parity require separate
qualification. No GPU execution, timing,
physical savings, whole-OS memory operation, Smart App Control-on result,
public ABI or default activation is claimed.

### D3D12 native recorder compile-only control

The original Windows-only opt-in recorder and compile witness are separate
from the actual, byte-verified stock FXC SM5.1 and DXC SM6.0 shader builds above.
The recorder source owns a bounded one-shot resource set and records commands
on an explicitly caller-owned open command list. It does not create an
adapter, device, queue or command list, submit, signal, wait, map readback or
establish fence/lifetime authority. The caller must separately qualify those
responsibilities and pass admitted shader bytes.

The manual standard public-hosted compile-only workflow checks the exact
current owner-authorized main, exact prior observed stock Windows image,
ordinary signed stock compiler and bounded nominal dependency paths, then
compiles the witness to a single privately held x64 COFF object with warnings
as errors. No linker, executable, graphics-device action, shader execution or
artifact upload is requested. An image or tool identity change, trust failure,
unknown child retirement or unreviewed output is a HOLD, not a fallback. The
workflow source alone is not evidence that the compile has actually passed.
The actual selected source record must be inspected separately. Neither
ordinary stock trust nor this compile-only gate establishes the complete
loaded graph, redistribution rights, Smart App Control-on compatibility,
native GPU byte equality, timing or compression improvements.
Only exact retired compiler stream lengths and hashes, bounded typed diagnostic
codes and recognized original-source coordinates are reported. Raw compiler
text, SDK source text and raw compiler stream encodings are not published.

### Opt-in atomic multi-page replacement (application-owned)

A fixed batch of one to sixteen distinct slots can be updated by
`put_compact_batch_below` under the caller's existing serialization contract.
Obtain opaque `expect_slot` generation expectations from the same pool,
including for empty slots. Any intervening replacement or erase invalidates
the expectation; other pool incarnations and duplicate slots are refused
before candidate work. Success returns one new restoration ticket per entry
in request order. All affected old tickets become stale together and
unaffected tickets still restore the same bytes. Failure returns no usable
tickets and preserves every prior owner, generation and retained charge.

The caller supplies the existing single reusable writer scratch, an exclusive
aggregate retained-storage budget and an independent inclusive named staging
request limit. `named_batch_stage_request_bytes(count)` counts the fixed
candidate-owner array, up to 4112 requested bytes for each earlier staged
record, and the active compact codec's two overlapping maximum record
requests plus its three nested temporary owner objects. Before each candidate
the implementation checks the remaining named request against already staged
actual record capacities and checks the new capacity before adding it. Old
storage remains live until successful commit, and late failure may overwrite
caller scratch. These figures are not a capacity limit on the nested
allocator requests, a physical peak limit, RSS, allocator overhead or a full
stack-memory measurement. No persistence, power-loss, whole-system RAM
replacement, concurrent access or speed claim is made.

The maintained no-argument owner contract now includes preflight refusals,
late quota rollback after a staged candidate, strict quota equality,
empty-generation invalidation, neighbor validation and maximum reverse
sixteen-slot transactions. Its previous complete output marker is preserved,
and the new assertions execute before that marker.

### Opt-in immutable two-page anchor

`AnchoredAdaptivePagePair` stores exactly two application-owned pages.
The first page is an independent anchor. The target may be represented
by its own existing compact record or by an equal-size XOR residual
against the immutable anchor, also encoded with the existing compact
owner. This is a private in-memory relationship, not a new archive or
page-wire format. There is one hop, no recursive reference or separately
mutable anchor, and the caller serializes access.

The writer prices both actual complete target records with the same
compact codec and charges the pair object plus both selected actual
record capacities. The relative form wins only on a strict total
retained-byte reduction; direct wins a tie. Replacement is committed
only after every candidate and all limits are satisfied. Failure
preserves the prior pair; caller scratch may be dirty on late refusal.
The separate named staging request covers the three outer candidates,
two prior maximum record requests and the existing active nested
compact candidate request. Already completed actual capacities are
checked before starting each candidate, then checked after it.
This is not a hard allocator or physical peak, RSS, or a full-stack
measurement.

Restoring a relative target requires two complete privately decoded
pages and a single XOR into disjoint caller output; no target bytes
are exposed until both restores pass. The independent bounded restore
scratch covers the codec and both page buffers. The caller must keep
the owning object and all supplied spans live and exclusive as required.

The maintained no-argument contract checks identical and one-byte
mutated authored incompressible pages, an exact direct tie, a strict
direct win, complete restoration, named scratch and retained quota
refusals and old-pair preservation. The separate `--anchor-pair` control
reports complete actual retained charges and the named stage/scratch
counts for these same fixed authored cases after all assertions pass.
It does not establish a general compression ratio, a system RAM
replacement, device/native execution, pressure behavior or throughput.

### Opt-in anchored application-owned pool

`AnchoredAdaptivePagePool` owns eight independent anchor/target pairs
(sixteen logical pages). A slot's anchor and target are immutable
together until the pair is replaced. No pair references another pair.
The existing independent direct target and one-hop XOR candidate are
priced through `AnchoredAdaptivePagePair`; no new codec, wire format,
default behavior, cross-slot dependency or decoder is introduced.

An opaque slot expectation identifies the originating pool incarnation
and current generation, including empty slots. Replacement uses the
exact expected slot, and only a successful serialized pair commit
advances the generation and returns a restoration ticket. The same
incarnation allocation helper saturates without wrapping. Erasure
invalidates a live ticket and releases both records; a maximal
generation remains retired. A stale, default or foreign expectation
cannot replace a current pair, and stale or foreign tickets cannot
restore or erase one. The incarnation is process-local to this linked
image and ticket type, not a persistent or cross-process identifier.
The pool is noncopyable and nonmovable. Callers must serialize access.

The exclusive proposed whole-pool retained quota counts the containing
object and every selected live record capacity exactly once. An
individual pair's own inline object is not counted twice. The pair
receives only its remaining quota, translated to its local charge
with checked arithmetic. Every old record remains valid until the
pair's successful nonthrowing replacement; other slots retain their
tickets and data. A late refusal can dirty caller scratch, but not
publish any new pair or generation. Named scratch and staging bounds
are the existing pair's independent inclusive limits. They are not a
guarantee about nested actual allocation peak, allocator overhead,
RSS, or physical memory pressure.

The maintained no-argument contract also checks seven preflight
refusals, late retained quota equality and plus-one replacement,
complete neighbor restores, stale/foreign expectations and tickets,
empty-slot ABA protection, same-address reconstruction, and all eight
pairs filled and erased in reverse slot order. The separate
`--anchor-pool` control reports complete derived retained charge and
named request/scratch counts for these same fixed authored pages.
This is application-owned memory only, not a system-wide RAM or
paging replacement, persistence, crash durability, GPU execution,
throughput or a universal compression ratio.

The anchored pool's maintained assertions are implemented in a separate
`owned_adaptive_anchor_pool_contract.cpp` translation unit and linked with
the existing `owned_adaptive_page_contract.cpp` control. The original
default and `--anchor-pool` paths execute the same assertions, with the
same output markers and codec/pool implementation. Splitting the
first-party test source reduces the size of one compiler input, not a
claim about observed compiler peak, physical RAM, speed or production
resource limits. The maintained portable and separately admitted native
test rosters link both inputs in the fixed order.

The anchored pool also admits a fixed transaction of one to eight complete
pairs through `put_pair_batch_below`. It validates every opaque slot
expectation, duplicate, maximum generation, extent and live descriptor/
input/scratch/old-record overlap before any encoding. Immutable input
spans may be shared. All unmodified old capacity is charged once; replacement
candidates use the same existing pair selector and exact restore contract;
only strict complete pair-charge wins select the relative arm. Every old record
and ticket stays valid until all new pairs fit the exclusive aggregate
quota. Publication consists only of nonthrowing owner moves and generation
updates under the existing caller serialization. Tickets are returned in
request order; refused transactions return no tickets.

The inclusive staging request counts the eight inline temporary pair
objects, two worst-case record requests per earlier candidate and the
complete existing nested pair request. Before each candidate, previously
retained candidate capacities are charged as actually observed and only
remaining staging room is supplied to that pair; after each candidate,
its actual two record capacities are charged before the next. The existing
pool's retained charge remains live until publication and is not included in
the new-stage or final-proposal allowance; named writer scratch has its own
bound. This does not bound allocator metadata, actual nested allocation peaks,
working set or physical memory. Late refusal may dirty only caller scratch.

The maintained no-argument and `--anchor-batch` tests exercise ten exact
preflight refusals, deliberately late quota failure after a first pair
fits, strict equality and plus-one replacement, distinct restored values in
request order, untouched neighbor and old tickets on refusal, empty-slot ABA
and reverse-order eight-pair admission with shared immutable sources and
full capacity census. These are authored app-owned memory controls, not
Windows whole-system RAM compression, persistence, runtime GPU, timing or
physical-memory results.

## Fixed application-owned 64 KiB buffer

The opt-in `AnchoredAdaptiveBuffer` consumes the existing anchored-pair
pool as a fixed-size 64 KiB read/write buffer. All eight pairs are
initialized or replaced atomically. Nonempty byte-range reads restore each
touched complete page into caller-provided private scratch before the
first outward byte. Byte-range writes restore both complete pages of
each touched pair, overlay the requested bytes into writer scratch, and
publish one existing all-or-nothing pool batch. Neighbor bytes and all
previous tickets stay live until the replacement succeeds. The wrapper
owns the tickets; callers never receive raw record views.

The strictly exclusive retained charge counts the entire wrapper object
(including the embedded pool, tickets and padding) and actual retained
record vector capacities once. The full caller-named read or writer
scratch and existing worst-case nested staging request are bounded
separately. Invalid/overflowing ranges, live overlap, insufficient named
scratch or staging, uninitialized access, strict quota refusal and
exhausted or invalid records fail before changing outward data or the
published buffer. A failed operation may dirty scratch. All calls must be
serialized by the application; there is no exposed concurrent or
borrowed-storage API.

The separate maintained `--anchor-buffer` control and the ordinary
owner contract exercise an authored near-identical sixteen-page image,
complete byte oracle, range boundary and cross-pair edits, strict
equal-retained refusal and plus-one success, neighbor preservation,
tail reads/writes and an atomic whole-buffer replacement. It reports
complete actual retained-charge arithmetic and named scratch sizes.
This is an app-owned buffer consumer only. It is not a Windows
system memory or paging replacement, new stored wire format, persistence,
device/GPU execution, latency, throughput, allocator/RSS or physical
memory qualification.

## Bounded application-owned adaptive arena

`AnchoredAdaptiveArena` extends the existing fixed 64 KiB buffer over a
closed array of 1 through 256 chunks (at most 16 MiB logical data). It
borrows no external storage. The application supplies a live immutable
source, one named writer scratch object, a strictly exclusive retained
quota and a separate inclusive named staging bound. One operation builds
an entirely fresh bounded chunk array; the old array remains live until
every candidate chunk and the complete summed actual charge have passed.
Publication consists only of nonthrowing serialized ownership and count
updates. This is whole-arena replacement, not an in-place partial write.

The retained charge includes the arena object, every in-place chunk
object (including its pool and tickets) and actual retained record
capacities exactly once. Before each candidate, staging includes the
old complete retained charge, all new chunk objects, the temporary
array owner, earlier candidate actual capacities and the established
nested full-chunk staging request. No prior capacity is lent to a new
candidate. Separate named read/write scratch is excluded from that
staging value; allocation metadata, allocator rounding, RSS, system
commit and physical-page ownership are not measured by this arithmetic.

A nonempty read may span at most 64 KiB and at most two chunks. It
restores the requested bytes into arena-wide private scratch before
the first outward copy, including all underlying page/record checks.
Bounds and live-span/scratch/record overlap are checked without
borrowing records or exposing tickets. Calls must be serialized;
failed operations may dirty scratch but must not publish the
candidate arena or modify caller output.

The maintained standalone control uses three authored near-identical
chunks, exact reverse-order and cross-chunk byte restoration, strict
equal-retained refusal and plus-one success, a late staging refusal
derived from an independently observed first-chunk capacity, full
maximum 256-chunk (16 MiB) zero-image restoration, and shrink-to-one
rollback/success. Its separate `--prior-buffer` mode invokes the existing
maintained 64 KiB control unchanged. It reports actual retained and named
scratch arithmetic, not physical memory. Existing CPU/FRM1/wire defaults,
storage formats, native runner control scope and application interfaces
are unchanged. This is opt-in process-owned memory, not system-wide memory
compression, paging, persistence, runtime GPU, performance, Windows
resident-memory or Smart App Control qualification.

## Separate software WARP operation ladder

The earlier genuine stock build-and-link-only workflow completed both
shader compilers, the C++ compile and link. The separate software execution
at the progress-instrumented revision then exited with Windows
`0xC0000005` after the first FXC one-page submission, Signal and
SetEventOnCompletion returned and were observed. Its next wait-return
marker was absent. The exact failing action and in-flight completion
remain unassessed; there was no byte readback or software parity result.

This separately authored, nonshipping diagnostic uses a fresh process for
each fixed operation, in monotone order: queue-only fence signal with no
command list; an empty closed list; a complete 16-byte upload/default/
readback copy; an original one-lane typed UAV canary changing exactly word
one while preserving the other three words; the existing one-page DXC
control; and the existing one-page FXC control. Each later stage is
admitted only after complete expected progress and parity, exact natural
direct exit and both original streams ending, repeated held source/tool/
output roles and closed private output census for every earlier stage.

Every software process explicitly chooses the WARP software adapter.
It proves exact fence/event/device results before reading back; unknown
completion refuses without resource unwinding or successor, and no
subsequent process is launched after a failure. The actor never publishes
raw compiler or unknown runtime text, only fixed typed observations.
The separate owner-manual workflow defaults to build/link only. A source
or build pass is not a runtime pass. No hardware adapter, GPU speed,
OS-wide memory, physical residency, complete loader/process tree, Store
release or Smart App Control outcome is implied. Existing CPU/FRM1
formats, product paths, and earlier research witnesses are unchanged.

### Separate DXC-only authored software WARP cohort

The prior exact stock Windows software operation ladder at `ab7689a60c7f71852ec48c05da9d7ccc489a42d25cb18d0faea8cc13ef3b644f` (owner run 51844633818) completed all five build commands and the queue-only, empty-list, four-word copy/fence, original minimal FXC canary and original DXC one-page software witnesses. The latter compared all 1,544 output words, 520 status words and 6,144 compact predecessor bytes to the existing CPU and owner controls. The final original complex FXC one-page process returned an access violation after its accepted fence event, before an observed wait return or readback. The complete ladder therefore held; that outcome does not establish a general FXC defect or an underlying cause. These are ordinary standard hosted software WARP observations, not AMD hardware, timing, SAC, release or retail rights qualification.

The distinct DXC-only cohort does not retry the complex FXC path or invoke FXC. Four separately started fixed synthetic processes select the original `cs_6_0` shader and exact software adapter: one zero page, one periodic page, one deterministic xorshift page and 32 mixed pages covering zero, periodic, xorshift and sparse patterns. Complete CPU transport comparison covers all 35 pages (54,040 output and 18,200 status words, 215,040 compact predecessor bytes). Each page additionally uses the existing CPU-owned adaptive codec and a separate cold restored raw page with adjacent canaries; GPU transport bytes are not injected into that owner. The named local CPU owner quota is exclusive 8,192 bytes per page, not an allocator or physical memory peak limit. All fresh process, stock-tool, complete shader output, exact software adapter, completion and no-successor-on-unknown gates remain required. The distinct workflow defaults to build/link only; software execution requires separate exact owner authorization. No result from this new cohort is asserted until its own exact actual evidence is recorded. No product backend change, hardware inference, speed claim, release asset or private user code deployment follows.

## Fresh-owner incremental 64 KiB admission (A7)

The separate A6 authored self-residency experiment measured a complete
16 MiB raw-versus-owned process cohort after retention and cold restoration.
All four matched pairs per fixture showed lower private commit and private
working set for the owned representation. Median retained private-commit
reductions were 96.44% for zero data and 42.14% for the paired-near data on
that one qualified hosted Windows x64 cohort. The measured temporary commit
peaks were higher for the original whole-buffer admission, particularly for
paired-near data. These are dated fixture-specific measurements, not OS-wide,
GPU, universal memory, production or physical allocation guarantees.

The separate A7 fresh-owner candidate addresses the full raw input copy
without replacing the existing whole-buffer API. A one-shot private
transaction admits an independently expected complete length of 1–256
exact 64 KiB chunks and expected SHA-256 integrity digest; callers submit
one immutable range at a time in exact ascending ordinal order. No source
view is retained. The final target must be genuinely empty, distinct and
serialized. Only after every chunk is privately complete, the digest
matches, its provider is known retired, and all actual record capacities
are re-summed does the candidate publish by nonthrowing ownership transfer.
A refusal or abort discards the private candidate; it cannot change an
existing ready destination or publish a prefix. An expected digest is not
authentication or producer authority.

Strict retained accounting charges the arena and every chunk object once
plus each actual retained record capacity. Inclusive named staging admission
charges the empty destination object, the whole live builder, all reserved
chunk objects, one current 64 KiB input range, final digest temporary,
declared provider-object cap, earlier actual candidate capacities and the
existing whole-chunk nested request. Named writer scratch remains separate.
No full raw source is required by this API, but unrelated caller allocations,
hidden provider or allocator overhead, physical working-set peaks and an
already live owner's replacement peak are not bounded by that named charge.

The separately authored Windows alias binds stock CNG incremental SHA-256,
queries the exact algorithm pseudo handle and bounds the provider-declared
object request to 4096 bytes before creating a provider-owned hash object.
It uses only ordinary hashing and exact own-handle retirement. Unknown
retirement refuses publication and later serialized native admissions in
the linked image; it is not a process-tree or resource-release guarantee.
The portable test-only provider verifies a fixed authored byte roster and
returns independently pinned fixture digests; it is intentionally not a
portable SHA-256, authentication or shipping provider.

Maintained portable strict/sanitizer controls are explicit: exact one-shot
admission, 18 directed ordinary refusals, six fixture-provider refusals,
destructor retirement, strict equal/plus-one retained quota, earlier-capacity
late stage refusal, empty and occupied target custody, mutated source
separation, full reverse cold readback and all cross-chunk boundaries.
The distinct Windows test source uses stock CNG and three public SHA-256
known answers before the same ordinary controls and complete zero/paired
16 MiB fixtures. These are source/test scopes; native incremental CNG,
actual fresh-owner peak comparison and any product integration require
separate genuine results. The existing A6 actor's immutable arena source
pin is mechanically updated for the private friend declaration only; its
prior successful residency measurement remains dated, not rerun here.
Existing FRM1 formats, whole-buffer replacement, readback and default
product paths remain unchanged.

### Separate native incremental integrity contract

The manual `flitz-adaptive-ingest-native-cng` workflow is a nonshipping
x64 stock-compiler qualification of the already maintained
`owned_adaptive_ingest_cng_contract.cpp`. Its default input is build-only.
Explicit owner selection of `execute_native_ingest=true` permits the one
newly built held executable, empty arguments, bounded direct capture, and
only its exact complete authored marker after ordinary stock role, signature,
include, link, PE and manifest gates. It does not execute the AES-GCM
known-answer witness or the separate memory-residency experiment.

The selected test uses the fixed stock CNG incremental SHA-256 provider, three
public known answers, 18 directed ordinary refusals, complete 256-chunk
(16 MiB) zero and paired-near fixtures, short three-chunk fixture, all reverse
cold chunks and cross-chunk/canary controls. The exact expected named
accounting is 446480, 8736784 and 102400 retained bytes respectively under
the selected x64 layout (arena object 16, chunk object 720); a mismatch
is a qualification hold, not an observed result until the distinct native
run passes. The marker's named capacities are not physical allocator peaks.
No user data, authentication, product/key/nonce policy, native driver,
GPU, OS-wide compression, throughput, FIPS validation, SAC-on or retail
distribution claim follows from this route. Existing FRM1 and default
product paths remain unchanged.
