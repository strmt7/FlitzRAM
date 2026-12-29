# Private CPU application ingredient (research only)

This original opt-in harness operates on bounded synthetic process-owned data using the existing anchored adaptive arena. It does not manage system memory, install a driver, access files or user data, activate a default product route, or provide a Windows Store package. No GPU runtime is invoked. The legacy, unopted fixed-argument console exposes the same sealed result only on complete success; it accepts exactly `--self-test`. Any other arguments or no arguments refuse before work with exit 64. No path argument is accepted. A separate explicit internal workspace source profile is described below; the legacy mode and original synthetic GUI remain intact.

The harness exercises three independent initial fixtures (one, two and three 64 KiB chunks), then a replacement of the third fixture. Every accepted cold read is byte-compared with an independent fixture rule, with an outward canary and exact retained charge. Refusal controls preserve the previously selected private state. Cancellation is cooperative at safe checkpoints, and no partial metrics are returned after cancellation or refusal. Neither process memory commit nor working set is measured.

## Selected portable regression

The exact initial R1a source passed separate C++20 strict and ASan/UBSan fixture and console controls on a protected cloud CPU compiler. Both fixture profiles produced the same 165-byte complete marker (SHA256 `437da0e3939fb147d0442cdd3df5f59dcad8b57b1bff8ccf58db2cc705963cb0`); both console profiles produced the same 815-byte complete receipt (SHA256 `fdc3458ccc7b38536096a4478e0cf8ed0e8b80d427c6eef7106c8634b2223b8b`). Each translation unit listed six exact local source/dependency roles. The strict and sanitizer console also refused the fixed no-argument and wrong-argument cases independently; the four invocations exited 64 with the exact same refusal. No leak-sanitizer, Windows, device or timing qualification is claimed.

| Fixed fixture | Logical bytes | Object bytes | Record capacity bytes | Retained bytes | Saved bytes |
|---|---:|---:|---:|---:|---:|
| Solid, one chunk | 65,536 | 736 | 1,024 | 1,760 | 63,776 |
| Paired pages, two chunks | 131,072 | 1,456 | 66,816 | 68,272 | 62,800 |
| Mixed, three chunks | 196,608 | 2,176 | 103,808 | 105,984 | 90,624 |
| Replaced mixed, three chunks | 196,608 | 2,176 | 103,808 | 105,984 | 90,624 |

These are measured, compiler-ABI-specific named logical accounting values for four ordered synthetic rows, not process RSS or general compression ratios. Replacement rows are sequential, not simultaneously retained. The successful run checked 589,824 cumulative logical bytes, 42 successful cold reads spanning 2,228,232 cumulative bytes, eight directed operation refusals and a named input/stage/scratch/result ceiling of 12,910,594 bytes; measured write/read scratch 125,344/143,360 bytes. The separate fixture checked five cancellation controls. No benchmark or allocation superiority is claimed from this selected cohort.

The harness and two standalone direct entry points have no default build target. GUI, Windows stock/ABI/runtime rights, actual private package identity/signing/SAC, and any future Store entitlement provider are separate, unqualified paths. Existing adaptive-page implementation and independent licenses are preserved. See the [licensing scope](../../LICENSING.md).

## Owner view-model controls (G1, research only)

The separate `ram_private_cpu_view_model.hpp` and `ram_private_cpu_view_model_tests.cpp` exercise a noncopyable owner with monotonic generation, explicit launch observations, cancellation and close intent, stale wake-hint refusal, independent retirement/ready/close evidence and sticky unknown lifetime. Four fixed synthetic CPU result rows are checked before the owner can publish any metrics. Neither the model nor its standalone test starts a thread, creates a window, manages system RAM, accesses owner data or invokes a provider.

Fresh strict C++20 and separate ASan/UBSan portable controls each completed six positive groups and 45 directed controls with the same 174-byte marker (SHA256 `4a8f4bebcb8a53c399260531308a42aa48c3c96a30920810b2e18937676eca63`) and seven exact local dependency roles per profile. No Windows/native worker, GUI, device, timing, package or distribution qualification is claimed. No default build target is added.

## Private worker bridge (G2a, research only)

The original `ram_private_cpu_worker_bridge.hpp` and separate `ram_private_cpu_worker_bridge_tests.cpp` bind the existing G1 owner model to a closed nonthrowing observation interface. The portable synthetic observer uses inert integer handles, a single generation, owner/reentry guards, release/acquire completion, exact retirement and one known close before a result. Unknown ownership remains sticky with no retry, successor or forced disposition. The existing fixed CPU harness also runs synchronously on authored synthetic data in the test, not on a thread. Fresh strict C++20 and separate ASan/UBSan profiles each completed six positive groups, 14 sticky unknown cases, two wrong-owner controls, two reentry controls and three synchronous entry cases, with the same 135-byte marker (SHA256 `e558971785c52f1be347be38ce3cc7a323db6e028f4fc0a45acea960dd5b9fc3`) and eight exact local dependency roles per profile.

The separate `ram_private_cpu_worker_win32.hpp` is a source-only Windows x64/ARM64 adapter candidate. It was excluded from those portable builds; neither its native syntax, link, CRT/import/rights nor actual worker/window/lifecycle is qualified. It is not a GUI application, does not manage system RAM or use a device or user data, and adds no default build target or package. Native UI and private package evidence remain separate.

## Private native owner UI candidate (G2b, source only)

The original `ram_private_cpu_gui_win32.cpp` is a private Windows x64/ARM64 owner UI candidate layered over the existing G1 model and G2a worker bridge. Its separate owner guards and fixed Run, Cancel, Close and Status controls queue only finite intents; the worker does not own window handles. The bounded owner message slice, sticky unknown state, known retirement/close gate and exact own window destruction are reviewed source contracts, not actual Windows results. The fixed four authored synthetic rows remain the only work input. No native compiler, link, UI, thread, package or device execution has qualified this candidate. No default target, system RAM replacement, owner-data access, signing, Store submission or distribution is authorized. The prior portable strict and sanitizer proof is preserved; native stock, loader, lifecycle, runtime and rights require separate exact evidence.

## Explicit app-owned volatile dataset session (R1a)

The original `owned_dataset_session.hpp` provides a bounded user-mode dataset
interface over the existing anchored adaptive arena. An application can supply
arbitrary valid caller-owned immutable bytes, from one byte through 16 MiB,
incrementally or by one convenience replacement call. Each 64 KiB candidate
chunk is cold-read and compared, including its zero-padded final tail. A
complete accepted transaction publishes one new generation only; prior data
remains intact on refusal, cancellation or abort. Opaque tickets bind the
live owner birth, attempt and base generation. Exact retained, staging and
scratch quotas are enforced before publication. Raw fallback is allowed if
it fits the explicit retained quota.

Ready generations support bounded cross-chunk random reads and a whole-output
export staged privately before modifying caller output. A close retires only
this session's volatile owned data. Cancellation is cooperative between
bounded operations and is not retroactive after a complete commit. The
session itself has no file path, driver, native API, shared storage, external
provider, device or persistent format. It does not compress another
application's memory, alter Windows memory management, or increase system RAM.

The separate `owned_dataset_session_tests.cpp` used five fixed authored
synthetic fixture rows, not an actual owner's data. Original and selected
formatted source each passed genuine independent strict C++20 and separate
ASan/UBSan controls with the same 243-byte complete marker (SHA256
`4b3c2ff6f45bb38f38f4877514b8a09603381d4c145f309886cfadda56e4376b`).
The selected controls completed 38 positives, 47 refusals, 171 checks,
seven complete exports and seven directed reads, comparing 524,322 bytes.
The five sequential fixture rows total 327,688 logical bytes and 97,512
named retained bytes; these are neither simultaneous live RAM nor a general
compression ratio, RSS or working-set measurement. On the observed compiler
ABI, session and arena objects were 120 and 16 bytes, and exact named write
and read scratch were 399,776 and 208,896 bytes. Both profiles listed six
exact local source dependencies. No leak-sanitizer, GPU, Windows, file I/O,
timing or Store qualification is claimed.

The existing synthetic GUI, worker and default build boundaries remain
unchanged. A user-selected file bridge, native worker/UI integration, runtime
and commercial-delivery rights, package identity/signing and Smart App Control
are separate future qualification. See the [licensing scope](../../LICENSING.md).

## Explicit app-owned data file-bridge controller (R1a)

The original `owned_dataset_file_bridge.hpp` adds a bounded serialized
user-mode controller over the existing volatile compressed dataset. It
connects an explicitly selected source's typed exact held-file observations
to a transactional import, preserving the old generation on failure. The
controller requires exact chunk counts, immutable source identity and stamp,
EOF and known source close before commit. Export reads the same generation,
requires a fresh exclusive private temporary, full checked write and flush,
independent cold equality and EOF, then one held-parent no-replace publication
and exact terminal identity/close. No automatic overwrite, source deletion,
guessed temporary cleanup or retry after uncertainty. Sticky recovery/unknown
records preserve the exact observed ownership rather than granting successor
activity. The first ASCII basename profile deliberately refuses path
separators, ADS, reserved DOS names, trailing dots and ambient native paths.

Two fixed compile-time typed custody profiles are deliberately not
interchangeable: the Windows share-read-only / share-zero requirements and
a separate private synthetic held-fd fixture. A profile mismatch refuses;
no fallback or host authority is derived from these portable observations.
Nonwrapping owner-birth, attempt and selection identity and the underlying
session tickets prevent stale reuse within the serialized process. Named
scratch includes the bounded work and selected typed metadata; there is no
allocator-wide or OS-wide memory claim.

The exact formatted standalone test completed genuine strict GNU C++20 and
separate ASan/UBSan runs with identical markers: eight imports, five exports,
104 refusals, 47 sticky states, 499 checks, 590,370 compared bytes, 27 import
and 38 export fault rows, two profile models. These were **inert authored
byte-vector fixtures**, not native file operations. Selected fixture ABI:
528 extra object bytes; named import scratch 466,136 bytes and export scratch
342,208 bytes. Leak sanitizer was not claimed. A real controlled private
file adapter, Windows-selected paths, native no-replace semantics, physical
storage durability, UI integration, retail packaging, signing and Smart App
Control qualification remain separate. No system-wide RAM, driver, product
default, timing, compression benchmark or Store claim is made.

## Private Linux held-file adapter (R1)

The separate original Linux fixture implements the existing private held-fd
custody profile under a caller-admitted, isolated directory. It is not the
Windows share-mode profile, not an installed file provider, and not wired to
a public CLI, GUI or default build. It verifies ordinary held files and
parent directories with exact device/inode/extent and same-mount metadata,
bounds every read/write and EOF observation, and rechecks the immutable
source before committing the volatile app-owned dataset. Export creates a
fresh exclusive temporary, verifies exact full bytes after flush, performs
one `renameat2(..., RENAME_NOREPLACE)` publication under the held private
parents, and checks final identity and close. Existing targets are never
replaced; unknown or refused ownership is retained, not destructively
cleaned up. Unsupported calls refuse with no fallback. This controlled
private profile does not establish safety against a hostile process sharing
the same UID, arbitrary selection paths, a general filesystem or physical
power loss.

The separately formatted selected C++20 source passed isolated stock GCC
strict warnings and ASan/UBSan (LeakSanitizer disabled for the managed host).
Both actual private fixture processes produced identical full 1,302-byte
typed receipts, SHA-256
`685402243d06f79512da40f3b66c9468776dc7437ed78ba4c1ac21d6fb17ce79`.
Three positive input/output files and two destination-conflict fixtures
completed; 196,712 bytes imported and 196,612 bytes exported, with 786,858
bytes compared, seven read/write/cold observations each, ten EOFs, five
file flushes, six directory flushes, four rename attempts including one
`EEXIST`, twenty known attempt closes and 317 checks. Named session/retained
totals 30,056/35,072 bytes are sequential fixture accounting, not simultaneous
RAM, RSS or a general compression ratio. Independent retained observation
joined all 24 generated fixture files across the two modes (786,868 physical
bytes), including exact positive copies, retained refused temporary bodies,
unchanged destination sentinels and two matching ordered eight-role
dependency closures. No fixture cleanup was performed.

These are real generated files under the isolated **Linux** fixture only.
The prior portable controller remains independent; Windows-selected paths,
native Windows sharing/publish, OS crash/power-loss persistence, product UI,
commercial delivery, Smart App Control and Store admission are still
unqualified. No driver, GPU, system-wide memory, timing or retail claim.

## Exact private CPU engineering source graph and predefine probe

The separate source-only graph control is pinned to historical source revision
`dda4f48c0b6ab93ad08bc47f9e7b0bc161d633098e1c5ed75043d7dd7e83b191`.
The fixed ten tracked source roles (229,065 bytes), nine quoted include
edges, six console roles (181,127 bytes) and nine GUI roles (226,599 bytes)
were observed without invoking a compiler or loader. The original and
selected Python controls each passed nine private pure tests on the exact
source fixture; the selected controls also passed the stock source
formatter and no-fix checks. The fixed GUI remains a synthetic app-owned
CPU fixture, not a general application, system-wide RAM or device backend.

The graph and its test live under `build_graph/`. For a privately admitted
pure test fixture, the two Python files and the ten exact repository source
paths are staged below one fixed private root, with the original relative
paths and exact bytes. This is not a live repository file-custody protocol
or a hosted scanner. A future graph at a new head needs an exact source
rebind; the historical pure result does not authorize the next operation.

The intact `ram_private_cpu_macro_probe.cpp.in` is an inert preprocess-only
template, not an enrolled conventional translation unit. It contains eleven
closed compiler-predefine observations and no includes or definitions.
Only a separately admitted exact stock compiler preprocess invocation may
stage those bytes as a temporary input. Do not compile, link or execute
the template, inject architecture macros, or treat a compatible lexical
macro shape as stock identity, actual ABI, runtime rights, title or a
commercial grant. The existing x64/ARM64 source guard is unchanged.

## Explicit opt-in owned hybrid block correctness witness

This standalone volatile app-owned block first forms and cold-checks the existing Arena incumbent, honors its existing admission and quota, then considers the original tagged-context complete body only under a separate explicit bounded scratch allowance. Selection charges actual retained capacity and owner metadata, is strictly smaller-only, preserves the incumbent on ties, rejects quota rescue, and publishes only the fully cold-verified replacement. Cancellation, changed generations, failed optional allocation and refused reads leave prior state or caller bytes unchanged. This is not system-wide RAM compression, an OS memory provider, a GPU backend, or a new product/default wire format.

The exact four selected original source files passed separate strict GNU 14.2.0 and ASan/UBSan runs. Eight authored synthetic roles totaling 270,848 logical bytes charged 87,936 bytes in the original Arena versus 79,740 selected bytes (8,196 bytes, 9.32% less charged retained capacity); four selected tagged and four retained the original Arena. The witness covered 28 refusals, 57 reads, 554,294 compared bytes and 215 checks. The separate allocation-fault executable links two fixture-only TUs without LTO: the old-only control did not hit the exact 1,704,952-byte optional allocation; two injected failures preserved live and empty owners, followed by a disarmed valid operation, 8,192 compared bytes and 13 checks. ASan/UBSan passed; leak detection was unassessed in the managed tracing environment. These are authored synthetic, app-owned retained-charge results, not natural-corpus compression, throughput, whole-process RSS, native Windows or AMD device results.

The opt-in standalone `owned_hybrid_research/CMakeLists.txt` describes exact 14-source closure, separate main and fault targets, strict or separately selected sanitizer profiles and no install/default target. Its hosted workflow first observes only the existing stock CMake/CTest/GNU files and module tree; an actual CMake configure/build/CTest is a distinct later qualification after exact stock evidence, not claimed by the direct GCC results above. No tool or third-party body is shipped here. All existing source and product routes remain unchanged.

## Independent app-owned static development facade (opt-in)

The original static development API owns one existing hybrid block through a noncopyable, nonmovable opaque session, with nonblocking per-session admission, generation, quota, cancellation, exact read/export and known close. Default policy remains incumbent-only. The tagged path requires explicit opt-in and still retains the previously exact strict complete-charge comparison. The API does not introduce global allocation interception or system-wide compression; caller object lifetime synchronization and valid immutable spans remain required. Reported capacities are named component bytes, not allocator totals, process working set or physical residency.

A separate GNU 14.2.0 x64 source-only CMake root explicitly requires `FLITZ_RAM_ENABLE_HYBRID_STATIC_DEV=ON`, checks all exact 15 roles and emits a static archive of the implementation TU only, with the original synthetic control TU linked to that archive. The old global allocation-hook fixture is not linked. Existing source roots/defaults are unchanged. The actual separately protected strict and ASan/UBSan archive/link/run proof repeated eight previously authored synthetic identities (270,848 B), four explicit tagged/four arena selections, 33 refusals, 54 reads, 611,620 compared bytes and 228 checks; no device, timing, natural corpus, system-residency or Store proof. LeakSanitizer is separately unassessed because the managed ptrace environment refused it; no passing leak claim. The standalone CMake invocation itself remains unassessed until separately qualified; no automatic product target or install/package route.

## Independently authored clean phrase primitives (opt-in correctness)

The original component in `owned_clean_phrase/` removes the need to import the external application-header closure for this isolated mathematical operation. A sorted independent prefix-key chain with explicit comparison budget discovers the ordinary candidate graph. A 16-way hierarchy implements the exact shortest-plan recurrence, deterministic terminal/earliest/longest tie conventions and bounded canonical four-lane raw reconstruction; CRC32C and fixed-width wire helpers are independent. Named per-call planning storage has a maximum 1,847,664 B under the qualified exact-capacity model, not an allocator/RSS bound.

The protected direct GCC 14.2.0 strict and ASan/UBSan controls both passed before and after the exact guarded formatter: 22 fixed synthetic sources (186,407 logical B), 35 phrases, 39,067 graph candidates, 7,434,084 discovery comparisons, 7,412,404 verified bytes, 5,916 exhaustive valid small graphs, 13,876 terminal ties, 3,042 earliest ties, four directed suffix ties, 36 refusals and 103,584 checks. The four exact source files contain only standard-library includes and the original SHA recurrence; no external application donor is in the compiler dependency closure. LeakSanitizer is separately unassessed. These are primitive correctness controls, not a codec, owned retention, timing, natural corpus, product, GPU, physical or system-wide memory proof.

A separate source-only CMake correctness root explicitly requires `FLITZ_RAM_ENABLE_CLEAN_PHRASE_DEV=ON` before any compiler probe, verifies the exact four source roles, emits one isolated test executable under the separately specified GNU 14.2.0 x64 profile, and offers a distinct ASan/UBSan option. CMake invocation and other platforms remain unassessed; the direct actual is not a CMake result. Existing product modes, old data readers and source roots are unchanged. The new conventional roles are enrolled as UNASSESSED for the existing fixed direct Clang observation, not counted as new analyzer coverage.

## Explicit clean generic-first app-owned V3 development owner

This separate opaque noninline owner selects the independently authored clean phrase profile only when `FLITZ_RAM_CLEAN_PHRASE_PROFILE=1`. The absent profile retains the earlier source route. Never combine selected clean and legacy profile instantiations in the same linked target; the V3 implementation is one isolated translation unit and the public development API includes no selected codec internals. Existing hybrid Core, source/default modes and older wire readers remain unchanged. The new `FLTRSR03` outer record has separate closed JS/JL/JT IDs and exact 64 B metadata, two bounded independent cold decoders, separately retained source digest, and no caller mutation before known verification/cancellation admission. The older FLTRSR02 geometry appears only as an exact separate test donor, not a new default or licensed external component.

The immutable ordinary Plan is now independently implemented and was compared on 29 fixed invented cases (337,959 logical B): all exact graph row fields, Plan, raw lane identities, CRC and cold source bytes matched the separate historical comparison route under strict and ASan/UBSan. The clean executable contained no external donor headers. Existing original JS/JL/JT complete frame directed controls also reproduced their exact prior markers using only the selected clean profile. Generic JS receives its own full raw ceiling; JL retains its independent strict generic-literal admission, JT only a verified JL successor. The smallest independently cold complete candidate is considered, JS keeps carrier ties, and the actual old Core retains ownership on a complete named tie or loss. All losing bodies retire, and the previously selected owner remains live until a final verified nonthrowing generation swap. The 17,843,042 B additional stage figure is a conservative named model within the separate 32 MiB per-call admission, not a hard allocator or RSS bound.

The separately protected direct strict and ASan/UBSan V3 owner controls passed two precommitted synthetic rosters with the exact original fixed seven unchanged (151,552 logical B) and eight separately frozen fresh invented sources (194,819 B). Named retained bytes changed 78,895 → 71,100 and 128,956 → 93,147 respectively, with eight strict V3 selections (seven JS, one JT), ten verified offers and no per-case regression. The combined 207,851 → 164,247 named bytes is a 20.9785% reduction in this exact synthetic control cohort, not physical/process/system RAM or natural workload evidence. All 15 sources were restored byte-exact with directed full/slices, both groups repeated a selected record, and live deep owner refusal, cancellation, quota, generation swap, close and old owner controls remained exact: 76 reads, 1,195,550 compared B, 37 refusals, 291 checks. These are engineering correctness/named-capacity data only; no leak, speed, natural corpus, Windows hardware, driver, product, payment or Store qualification is claimed. The previous V2 JL/JT-only private trial produced seven no-offers and is not published as a passed owner.

The separate source-only `owned_v3/CMakeLists.txt` requires `FLITZ_RAM_ENABLE_CLEAN_OWNER_V3_DEV=ON` before any compiler probe, verifies all exact 45 source roles and defines one static development implementation archive, one owner correctness executable, one inert record geometry correctness executable (legacy V2 geometry test-only), and three isolated clean carrier correctness executables. The GNU 14.2.0 x64 direct profile has strict and separately selected ASan/UBSan settings; CMake invocation, archive target build and other platforms remain separately unassessed. No automatic product/default install or package route. The eight new conventional roles are UNASSESSED for the existing fixed direct Clang observation; the direct actual is not analyzer coverage.

## Explicit clean V3 app-owned dataset/ticket lifecycle

The separate noncopyable opaque dataset development owner uses the exact clean V3 block owner without changing either earlier API or product defaults. It admits positive logical datasets of up to 16 MiB (up to 256 ordered blocks of at most 65,536 bytes), with explicit per-operation retained, stage and scratch budgets; the API exposes an exact process-local birth/attempt/generation ticket, not a pointer or a reusable global identity. Subsequent append or commit requires the matched active ticket. A matching refused append or commit, or an explicit matching abort, retires the pending owner, while foreign or stale tickets do not affect it. A busy admission does not enter the operation. A committed generation remains available through a pending replacement and is swapped only after every child has passed independent full cold reconstruction and the retained digest checks. Reads collect and verify complete selected children into private staging before a final bounded caller copy. Close refuses while pending; data remains volatile and requires valid nonoverlapping caller spans and synchronized object lifetime. The separate 32 MiB retained, 96 MiB stage and 1 MiB scratch ceilings are named-capacity admissions under the stated model, not process RSS or a hard general allocator cap.

The protected GNU 14.2.0 strict and ASan/UBSan actual fixed nine invented blocks (eight complete and one 4,097-byte tail, 528,385 logical B) both passed with byte-identical typed receipts. The exact original tagged/Arena incumbent was compared with the explicitly selected clean V3 deep route: 152,300 to 126,020 named retained B (26,280 B, 17.2554% reduction), including the exact 32,880-byte dataset base in both. Seven strict records (six JS, one JT; 22,948 complete record B), two no-offers and no per-case regression; all attempted, no skipped. Exact full and cross-boundary slice restores, old committed-generation preservation during pending/refused operations and matching ticket retirement were verified (16 full/slice reads across both routes, nine old-generation reads, 1,336,487 compared B, 44 refusals, 416 checks). These are synthetic app-owned retained charge results, not natural compression, throughput, process or physical residency, system-wide RAM, Windows/AMD device or commercial performance. Leak detection remains separately unassessed. The exact formatter-selected source repeats this direct proof before enrollment.

A separate source-only `owned_v3_dataset/CMakeLists.txt` requires `FLITZ_RAM_ENABLE_CLEAN_DATASET_V3_DEV=ON` before any compiler probe, verifies the exact 42 source roles, defines a static development archive of the original clean child implementation and dataset implementation and one isolated synthetic test, with the clean profile macro restricted to the child implementation alone. GNU 14.2.0 x64 strict and a separate ASan/UBSan option preserve the directly qualified route; actual CMake configure/build/CTest and other platforms remain unassessed. No default, installation, packaging, driver or Store route. The three new conventional roles are UNASSESSED for the existing fixed direct Clang observation.

## Separate exact suffix/LCP graph verification witness (opt-in)

The original clean phrase verifier first admits all graph row geometry and the same exact conservative logical byte budget, then checks each admitted source match. The existing default still performs its original ascending byte comparison. The separately callable suffix/LCP proof preserves that geometry/refusal precedence and the exact logical work receipt: stable bounded suffix-pair ranking, exact adjacent byte prefixes, then a 16-way minimum range proof with no hash collision or probabilistic acceptance. All suffix scratch owners retire before the unchanged Plan recurrence. The conservative proof-phase maximum is 1,314,820 named bytes within the existing 1,847,664-byte Plan admission, exclusive of the already borrowed source and graph rows; under the exact bounded source model the latter are up to 589,824 visible bytes plus a separate small owner allowance. These are named component bytes, not a hard general allocator cap or RSS.

The protected GNU 14.2.0 strict and ASan/UBSan actual directed proof passed before and after the exact guarded formatter: 2,046 exhaustive binary strings and 186,366 exhaustive checks, 151,544 distinct exhaustive queries, 12 additional fixed invented sources and 997,505 distinct fixed queries, 529,247 actual adjacent byte comparisons, 15 paired geometry/refusal controls, maximum 2,147,450,874 logical verified bytes and 1,914,568 checks. The exact all-size named bound retained a minimum 3,108-byte slack under the same previous Plan formula. The separate test-only fixed22 and fixed29 prior original compatibility witnesses compared both Plan paths and exact raw lane output; all prior typed markers remained byte-identical. No external application donor was in either selected clean compiler closure. The maximum allzero-row proof used its independent exact analytic logical value, not a repeated quadratic baseline run. Leak detection remains separately unassessed.

A separate private explicit suffix-verification compile profile was tested against the absent-profile default on the exact previously fixed nine dataset fixtures. Both strict and ASan/UBSan routes matched the full original dataset typed output byte-for-byte, including all 528,385 logical bytes, exact retained prices, old-generation and ticket controls; the additional source proof was present only in the explicitly selected child compilation. The private owner profile is experimental, not a maintained default or product route, and no owner timing was measured by this parity test.

An independently preregistered exploratory verification-only synthetic timing (five alternating pairs in each of six fixed groups, all 60 logical results exact) found dense allzero 65,536-byte row verification median 1,055,411 to 7,312 microseconds on the measured cloud run, but short periodic matches 1,946 to 7,326 and sparse matches 89 to 4,017 microseconds. The latter two were slower. This is a separate component observation, not a product encode speed, device, throughput or natural-corpus claim. Keep the existing default; conditional selection and discovery acceleration require their own fixed mathematical bound and fresh independently frozen tests, not tuning on these timings or a held-out cohort.

The separate source-only `owned_clean_phrase/suffix_dev/CMakeLists.txt` requires `FLITZ_RAM_ENABLE_CLEAN_SUFFIX_PROOF_DEV=ON` before any compiler probe, verifies exact five source roles and defines only one isolated synthetic test under the same explicit GNU 14.2.0 x64 strict or separately selected ASan/UBSan profile. Existing three original clean/V3/dataset source-only CMake roots repin only the newly factored prior header; their targets and default routes are unchanged. Actual CMake configure/build/CTest and other platforms remain separately unassessed. The three newly enrolled conventional roles remain UNASSESSED for the existing fixed direct Clang observation.

### Separate original compact exact match discovery controls

This explicit research-only route constructs exact compact suffix ranks and adjacent LCP values in 16-bit cells, then an arbitrary-extent iterative binary range minimum tree. It preserves the incumbent discovery candidate chain/order, nearest-match tie, every directed row and logical source-comparison charge. At extents below 2,048 bytes it invokes the unchanged direct path by a fixed structural memory rule, not after allocation failure. At admitted larger extents the named separate discovery payload proof is bounded by the existing discovery allowance; the suffix index retires before the Plan. This does not claim allocator RSS, physical memory, elapsed speed or runtime/default selection. The original source, default discovery and Plan remain unchanged.

The protected GNU 14.2.0 strict and ASan/UBSan directed routes passed the same complete 325-byte marker, including 249,480 arithmetic cases, 462 boundary cases, 393,215 structural intervals with 3,323,523 pieces, 357,760 small and 140,587 large range checks, ten frozen invented source/graph identities (223,233 logical bytes, 1,167,657 candidates and 1,479,642,773 logical comparison charge), 151,531 matched rows, and 17 typed refusals. Maximum modeled named bytes are 1,183,744 with zero minimum slack. The prior fixed22 and fixed29 private parity suites retained their exact complete marker bytes. ASan/UBSan is not a leak-detection or universal lifetime proof. No source corpus, held-out data, timing, codec/owner, physical or device run is inferred.

The separate source-only `owned_clean_phrase/compact_dev/CMakeLists.txt` requires `FLITZ_RAM_ENABLE_CLEAN_COMPACT_DISCOVERY_DEV=ON` before any compiler probe, verifies exact five original roles and defines only one isolated synthetic test under the same GNU 14.2.0 strict or separately selected ASan/UBSan profile. Actual CMake configure/build/CTest remains unassessed. The three newly enrolled conventional roles remain UNASSESSED for the existing fixed direct Clang observation. No default, product, driver or Store route changes.

### Separate conservative explicit suffix verification selector

Only the optional independent selector compares a bounded, source-level named-payload touch estimate for the existing exact suffix/LCP proof against twice the already-admitted old logical source-comparison charge. It performs the unchanged complete extent, shape and logical-budget admission first, selects suffix only at strict greater-than (zero and ties stay direct), invokes exactly one admitted proof, and never rescues an allocation or input failure by changing paths. The old public direct and explicit suffix wrappers keep their exact prior proof semantics. This is a conservative source-level access estimate, not CPU cycles, elapsed time, memory bandwidth, throughput, allocator RSS, measured product acceleration or a new default.

Protected original GNU 14.2.0 strict and ASan/UBSan tests completed with identical complete 337-byte markers for all 65,536 possible extents and fifteen presealed invented source/graph identities (268,829 source bytes): eight direct, five suffix, two geometry refusals before selection; twelve directed controls including both real source mismatches, and three Plan parity checks. Maximum named-payload bound 196,464,208, loop-body upper 59,913,129, prior proof named bytes 1,314,820 and minimum allowance slack 3,108. The prior fixed suffix, primitive22 and clean29 parity outputs stayed byte-exact under the private conditional test route. ASan/UBSan does not establish leak detection, universal lifetime or product/physical/device/corpus performance.

The separate source-only `owned_clean_phrase/selector_dev/CMakeLists.txt` requires `FLITZ_RAM_ENABLE_CLEAN_SUFFIX_SELECTOR_DEV=ON` before any compiler probe, verifies exact five original roles and defines only one isolated synthetic test under the same GNU 14.2.0 strict or separately selected ASan/UBSan profile. Existing clean, suffix, compact, V3 and dataset CMake roots repin only the newly factored prior headers; targets and default routes are unchanged. Actual CMake configure/build/CTest is separately unassessed. The two newly enrolled conventional roles remain UNASSESSED for the existing fixed direct Clang observation.

## Original bounded entropy-proxy alternate Plan

This separate explicit original CPU research candidate preserves the existing
ordinary immutable Graph and minimum raw-lane Plan. An order-one causal
integer Q4 Laplace prefix estimates the literal cost; an exact bounded
dynamic program minimizes that proxy using the existing 16-way minimum tree.
An independent transposed model and packed binary tree reconstruct the same
deterministic Plan, with terminal/earliest-start/longest-match tie rules.
Model storage retires before dynamic programming and tree owners retire
before the result reserve. The conservative selected-array per-call named
maximum is 1,913,204 bytes, not RSS, physical commitment or throughput.

The three formatted original source roles passed isolated GNU 14.2 strict
C++20 and ASan/UBSan, exact five-role quoted closure and identical 285-byte
directed marker SHA-256 `d5a17c22f51fbe6080b3128f04e7bc7f06d84a8c8cce786479279e4d8d0299bd`.
Twelve invented fixed inputs (226,626 logical bytes) changed three Plans;
2,046 exhaustive invented binary inputs (18,434 logical bytes) changed
880 Plans, with 4,092 exact old/new cold raw-lane restorations, four separate
recurrence tie cases, 32 typed refusals and 1,499,124 checks. The alternate
proxy score is never greater than the ordinary Plan's proxy score, while
the ordinary raw-lane objective remains minimal. This is not a complete
compressed frame or actual compression-ratio result. No natural/held-out
or historical corpus, speed, product/default, physical memory, native GPU,
driver or Store claim is established. LeakSanitizer remained unassessed.
The separate explicit development CMake target pins all five source roles;
its configure/build invocation is not yet observed.

## Explicit internal volatile V1 workspace (portable correctness only)

The original `private_workspace_v1.hpp`, `private_workspace_v1.cpp`,
`private_workspace_v1_cli.cpp` and `private_workspace_v1_tests.cpp` provide a
bounded direct command controller over the existing common V1 indexed owner
and batch logical-read contract. The original pure grammar and canonical
command shape now live in `private_workspace_command_v1.hpp` and
`private_workspace_command_v1.cpp`, shared without linking any direct
workspace owner into the separate pressure route. A separate explicitly
compiled console profile accepts
exactly `--workspace` in addition to the unchanged legacy `--self-test`.
Without the explicit compile profile, `--workspace` continues to refuse with
exit 64. The workspace holds at most eight process-owned volatile slots, each
at most 16,384 logical bytes; raw fallback fits the exact retained quota of
197,120 named bytes. A 32 MiB child ceiling and separate 512 KiB conservative
outer allowance bound named requested storage to 34,078,720 bytes, not RSS,
working set, OS resource reservation or a guarantee against load pressure.
This direct internal development route uses **no pressure sample**. Actual
product or GUI enablement requires a separately qualified pressure-admitted
controller and native owner/integration route; no synthetic clear or fallback
from such a route is permitted.

The exact bounded ASCII input grammar uses zero-based slots, canonical decimal
generation/offset/size and lowercase hex data. Explicit commands are `NEW`,
`STATUS`, `PUT g slot hex` (empty only), `REPLACE g slot hex` (occupied only),
`READ g slot offset size`, `BATCH g slot offset size ...` (one through eight
strictly increasing distinct slots), `ERASE g slot CONFIRM` and
`CLOSE g CONFIRM_VOLATILE`. All content vanishes when this process exits; there
is no disk save or file argument. For example, after `NEW`, enter
`PUT 0 2 000102ff`, `READ 1 2 1 3` and `CLOSE 1 CONFIRM_VOLATILE` on separate
lines. The explicit read returns the three verified bytes `0102ff`. Status
rows show scalar revision, named retained and byte counts, never automatically
print content or raw command text. Only explicit READ/BATCH returns preview
bytes. One complete owner generation, no unconfirmed replacement/erase,
private full cold verification and no partial preview are enforced. The
stream is capped at 32,832 characters per LF-terminated line and 128 commands;
EOF/overlong/transport failure without confirmed close is a HOLD, not a
successful close or persistent recovery. Existing data are never overwritten
on ordinary refusal. Unexpected contradictory child observations quarantine
rather than assert rollback. No OS secure wipe or atomic stdout is promised.

Fresh independent GNU C++20 strict and separate ASan/UBSan actual profiles
passed the exact frozen 47 syntax controls (9 accepted/38 refused), 32 lifecycle
steps, five commits, five reads, 17 refusals, 22 preview bytes and seven forged
command controls. Normal/probe had 222/236 checks and 0/2 existing store fault
injections; both profiles produced the same per-profile output under strict and
sanitizers. The independent 16,384-byte fixture had 16,381 distinct four-byte
windows and retained the exact raw wire. The fixed seven-command stream matched
the entire preregistered 1,671-byte output, and four hard transport refusals
plus a syntax-then-confirmed-close stream matched their exact expected output.
The old macro-off/opt-in `--self-test` result remained byte-identical (815 bytes);
macro-off `--workspace` refused as before. No LeakSanitizer, speed, natural
corpus, Windows runtime, owner-data, file, persistence, pressure, device, driver,
SAC, Store, commercial binary or system-wide RAM qualification is claimed.

The original fixed historical source graph and native engineering compile-only
workflow still pin the historical main body and their separately guarded prior
source/parent. They are intentionally unchanged; future native qualification
must rebind the new source graph and actual compiler/import/rights/lifetime
before any new event. The current GUI still exercises its fixed synthetic
worker; keyboard navigation, focus, accessible status, DPI/layout and actual
clean-device Narrator/WACK remain distinct. No default target or distribution
route is enabled by this source addition.

## Explicit advisory pressure workspace (portable correctness only)

The separate `pressure_workspace_v1.hpp` and `pressure_workspace_v1.cpp`
controller accepts the same bounded canonical command shape. It owns only the
existing pressure-admitted V1 store, with no direct-owner or unpressured
fallback. The common pure command parser is separately compiled. No console
or GUI dispatch invokes this controller yet.

The controller requires an explicit advisory sample for NEW, PUT, REPLACE,
READ and BATCH. STATUS, confirmed ERASE and confirmed volatile CLOSE require
the canonical absence of a sample. The separately supplied base reserve
must be from 1 MiB through 16 GiB minus 512 KiB, and the maximum observation
age from 1 through 1,000 ms. The full 512 KiB conservative outer allowance is
added to that reserve. The fixed eight-slot, 16 KiB-per-slot and 197,120-byte
retained ceilings remain unchanged. Named maximum wrapper charges for
mutation, individual read and batch read are 31,600,888, 10,426,684 and
10,672,700 bytes, respectively; these are neither measured working set nor
OS reservation or a guarantee of available memory.

Only the actual pressure store can admit a child operation. A valid consumed
sample remains recorded even when NEW is refused or fails with no owner.
Unconsumed invalid, stale or early-cancelled attempts do not advance the
cursor. A monotonic cancellation request between the controller preflight
and the pressure store's early READ check yields a known refusal with zero
stage/charge and no child or sample consumption. The caller must use a
distinct fresh stop for an explicitly new operation; the old flag is never
reset. READ/BATCH expose only an explicitly requested fully verified preview.
Contradictory owner or receipt states quarantine, not a claimed rollback.
No automatic erase, hidden retry, synthetic clear or persistence is added.

Independent GNU C++20 strict and separate ASan/UBSan actual profiles passed
the frozen nine configuration controls (three valid), 32 lifecycle steps,
10 consumed samples, 12 allocating/retiring wrapper calls, eight accepted
steps, three consumed failed-create attempts, 10 preview bytes and eight
additional shape controls. Normal/probe had 258/297 checks and 0/2 existing
store faults, with the probe additionally exercising the real early READ
receipt at the deterministic test-only stop boundary. Retrying the same
unconsumed sample with a distinct fresh flag restored the prior exact bytes. The
strict and sanitizer output matched per profile. All old direct normal/probe,
legacy self-test and six exact stdin/stdout controls remained byte-identical.
The pressure links used the separate parser object, not the direct workspace
controller, CLI or main object. The test-only injection is excluded from
the normal pressure core and all direct and legacy profiles.

These are invented advisory samples and portable private-owner correctness
tests, not real system pressure, process residency, native Windows, driver,
GPU, persistent storage, commercial binary, product UI, Store or
system-wide RAM qualification. The existing GUI and native pressure-sampler
source are separate, still unqualified for this integration. The standalone
CMake option is default OFF; no CMake/archive actual, installation or default
application path is asserted by this source addition.

## Explicit pressure workspace worker adapter (portable correctness only)

The original internal `pressure_workspace_worker_v1_detail.hpp` ingredient
joins the separate pressure workspace controller and a caller-retained sampler
graph. Its portable correctness fixture uses an invented sampler with the real
maintained controller, indexed store and common codec. The separate concrete
`pressure_workspace_worker_v1_win32.hpp` source owns the declared Win32
sampler and the same adapter, but is not compiled or linked by the portable
test. No existing console, GUI or default application invokes this path.

The adapter adds a separate conservative 512 KiB named outer allowance to
the existing controller's 512 KiB reserve adjustment. The explicitly chosen
base reserve is from 1 MiB through 16 GiB minus 1 MiB. Maximum sample age and
observation bracket are each 1 through 1,000 ms, with bracket no greater than
age. This is a conservative named admission budget, not actual memory use,
physical residency, process working set or an OS reservation. Future UI and
worker thread allocations require their own separately bounded admission.

Only canonical NEW, PUT, REPLACE, READ and BATCH with admissible state and
generation may request one sampler observation and one fresh tick before
the actual controller operation. An observed low or unavailable condition
is never fabricated into a clear condition. The controller's consumed
cursor is distinct from the sampler's increasing observed sequence. A known
late cancellation before the tick discards that sample without advancing the
controller cursor; an explicit new operation has a distinct fresh stop.
No requested stop is reset. A known sampler failure blocks further samples
and erases, while allowing only explicit STATUS and confirmed CLOSE. Unknown
ownership or contradictory typed results hold the complete caller-owned graph
and forbid successors; this is not a claimed rollback or OS cleanup.

The worker's outward preview is limited to 256 bytes total, checked before
sampling. Ordinary status and mutation replies expose only typed scalar
metadata, not raw system memory availability, sampler pointers or native
handles. Low memory alone does not erase any user data. Explicit confirmed
CLOSE retires a known open private owner first, then the sampler; a subsequent
unknown sampler retirement remains a retained graph and is not reported as
all retired. Neither hidden retries nor direct/unpressured fallback is used.

Independent GNU C++20 strict and separate ASan/UBSan actual profiles passed
all 10 configuration controls (three valid), 19 scenarios and 74 frozen
steps against the real maintained controller. The invented sampler observed
18 start calls, 33 sample calls, 25 fresh ticks and seven retirement calls;
the actual controller was called 32 times. Both portable profiles produced
the same output, including 11 preview bytes, one late-stop control, 20 held
step outcomes, 13 known-retired step outcomes and 893 checks. The fixed
fixture graphs remained retained until isolated process terminal, including
the fake unknown cases. The corrected identifier-shadow compile hold is
historical; no warnings were suppressed. No actual native sampler, real
memory observation, driver, GPU, product GUI, persistence, Store,
commercial binary or system-wide RAM qualification is asserted.

The separate standalone option is default OFF and requires the explicit
pressure workspace profile. CMake/archive invocation and the Windows
physical launcher are still unqualified. The concrete Win32 wrapper remains
source-only pending independent exact native compiler, dependency/rights and
worker-lifetime qualification.

## Bounded pressure workspace GUI intent and portable mailbox

This separate research route prepares an eventual user-facing private
workspace without changing the existing synthetic self-test window or
enabling a native UI. It is not system-wide memory compression. The
pure intent model keeps one monotonic operation ticket and reserves the
last representable ticket for an explicit confirmed close. It rejects
busy/stale UI intents without inventing a completion, distinguishes a
late cancellation request from a successful mutation, and never
publishes an uncertain result as current data. Wrong active custody or
inconsistent typed receipts enter a sticky held state. ERASE and CLOSE
remain explicit, not reactions to a pressure event. A bounded preview
of at most 256 bytes is displayed only for a valid restored operation;
named retained bytes are not RSS or guaranteed resident bytes.

The separate portable mailbox uses the actual maintained canonical
parser and pressure worker with an invented sampler. The caller retains
the nonmoving mailbox, its embedded worker core and the external
sampler through any uncertainty. No destructor is an explicit retirement
receipt. A bounded try-lock is released before actual worker work;
a single direct-return receipt is consumed only after the known direct
invocation return. Busy at take, join or acknowledgement is no
completion, retirement or retry of actual work. Each acknowledged
operation ends its own atomic cancellation lifetime; a new ticket
creates a fresh flag rather than resetting an old one. A direct-return
receipt is not proof of an external Windows thread join. The future
native transport must separately establish that authority. No operating
system, driver, native thread, actual pressure or user data is observed.

Dated direct GNU C++20 strict and ASan/UBSan runs on 29 December 2026
completed all four pure-model profiles normally with empty diagnostics.
The normal profile observed 40 scenarios and 217 events, 846 checks;
the separate probe observed all 42 scenarios and 244 events, 589 checks.
The root output bytes were independently identical across strict and
sanitizer modes. The separate portable mailbox also completed all four
profiles normally: 16 scenarios, 61 steps, 43 direct actual worker
invocations, four held outcomes, 17 refused input/control steps, seven
preview bytes, 13 start, 23 sample, 20 tick and 10 retirement calls.
The probe independently joined the 35 actual controller-call flags and
eight deterministic probe controls. No genuine Windows handle, UI
thread or sampler was used. Exact normal and probe stdout digests:

    pure model normal: dc54728c721c9c5f6fd1e90fe7cbc819d99f182221fc4e4f529e4a080d56d108
    pure model probe: 88eb19ac9d28e28d3105edc04fa5808b5006d6bb870a2d2830869a3c041a1068
    mailbox normal: bb0a16d25c44ce926e93f88769a6998ff89349feb7df152a0c4de1b7fe0f54f2
    mailbox probe: eaf4e1d9359f11b2c4eacadab1c840558fb9a2cbd4533d654937a9b74b8a60f5

LeakSanitizer was not qualified. The portable tests forward an
additional 512 KiB named outer allowance above the 1 MiB existing
worker/controller allowance, with the original child charge limit
unchanged. This is not a reservation of physical RAM, process commit,
thread stack or an operating-system safety guarantee. The explicit
CMake source route is not an observed configure/build/CTest, shipping
build, default product control, driver or Store qualification.

## Explicit retained fake transport graph

The separate typed transport policy models only closed owner/attempt
facts. It requires exact identity, wait, signal, identity, exit and
cell observation before one transport close; only a known natural
transport closure admits the opaque portable mailbox receipt.
A later portable worker HOLD cannot retroactively make that closed
transport unknown, nor retire the remaining uncertain graph.

The portable retained fake-Ops graph contains the nonmoving mailbox
and exact per-attempt cell. The external Ops and sampler outlive the
graph. The cell exists before the fake start and contains any live
opaque return receipt; an unexpected raw start or close result is
retained before interpretation. Known no-entry start refusal accepts
only an explicit retry of the same portable ticket and atomic flag
lifetime. A contradictory start or ambiguous closure retains the
complete graph and stops successors, without destructor retirement
authority. Known transport close and portable completion remain
separate. Busy cell or join observation does not replay a completed
handle-close operation; a known portable acknowledgement is followed
by a separate observation and is never replayed merely because that
observation is busy. No implicit close, wait loop on a UI thread,
native thread creation, HWND, driver, system pressure manipulation
or actual user data is involved.

The direct GNU C++20 strict and ASan/UBSan controls on 29 December 2026
completed all four pure typed transport profiles and all four retained
fake-Ops profiles. The fake normal/probe observed 13/15 scenarios,
29/33 steps, 22/27 attempts and fake entries, 21/25 actual portable
mailbox invocations, 14/19 known fake transport closures, 8/8 held
outcomes and four preview bytes per profile. The profiles checked
840/1105 assertions; the separate probe joined 22 actual controller
call flags. Source closure and strict/sanitizer outputs were exact,
with zero diagnostics. Exact normal and probe stdout digests:

    fake transport normal: ccedbfd1f9d2a1ec862519cf77cd307b2e490c77e105a4d2d7b507319a72d69a
    fake transport probe: df3351694709f26ebed34b917928dba3c369fa47e82196ee6e6ae93693256fb7

An additional 128 KiB named outer allowance above the existing
1.5 MiB GUI/worker allowance is private accounting only. It is not a
reservation of physical RAM, process commit, a native stack, or an OS
safety guarantee. The source route is explicit default-off, and the
CMake registration itself is not a configure/build/CTest receipt.
Actual Windows transport, accessibility/UI, native sampler/device,
system-wide RAM compression, persistence, Store and distribution
qualification remain unassessed. LeakSanitizer was not qualified.

## Descending single-write entropy-proxy minima experiment

The separate `owned_clean_phrase/monotone` standalone GNU/Linux research
project is strictly opt-in with `FLITZ_RAM_ENABLE_ENTROPY_PROXY_MONOTONE_DEV`.
It is not a product build, default encoder, compression-level or wire change.
The original entropy-proxy Plan and independent oracle remain unchanged.
The alternate requires each finite radix-16 leaf to be written only once in
descending order, joins the previous subtree minimum with the new leaf, and
computes the exact original range cover once for both the result and count.
Equality and deterministic ordinal ties, verified source/Graph geometry, and
logical Work are preserved; measured joins/cover visits are separate counters.

Protected original/alternate strict and ASan/UBSan witnesses completed for
2,058 exact matched Plans and 2,062 alternate cold checks, including identical
raw-lane bytes for the matched source Plans. The invented tree and abstract
recurrence controls included 32 sizes/tie profiles, 66 recurrence profiles and
11 pre-mutation refusals. The old logical parent-child scans total 14,753,820
and the alternate executed 1,124,988 parent joins for the matched Plan set;
old logical query nodes and alternate traversed cover cells both total
18,520,779. These are operation counts, not elapsed times or machine
instruction counts. No complete-codec, natural-corpus, hardware, pressure,
Store or distribution result follows. LeakSanitizer remains unassessed. The
separate sanitizer option uses ASan/UBSan with leak detection disabled.

## Native-shaped API model for the private pressure workspace

The separately registered optional native-shaped transport model reuses the
maintained portable owner, GUI intent/mailbox and worker, and checks an exact
prepublished callback cell, natural returned receipt, same typed identity,
nonblocking wait, terminal exit, separately known close, and portable join.
The tests retain all ambiguous graphs and do not infer a worker result from
transport close. The new named allowance includes a modeled 2 MiB stack
reservation plus 64 KiB fixed state; it is not an OS allocation or reservation
measurement. A prior invented cap now produces a known write refusal in a
separate exact retained graph, with generation unchanged, consumed advisory
cursor, empty status, and explicit close. Protected strict and ASan/UBSan
normal/probe test output is identical within each profile (303/1,661 checks).
The first sanitizer compile deadline expired before any object/test; a fresh
isolated longer bounded compile and test passed without further source change.
No real Windows API, thread, handle, pressure, GUI display, or user content is
used. This is a separate default-OFF source research route, not a native
application target, system memory manager, driver, signing, Store approval,
product or commercial distribution claim.

## Separate entropy-proxy work-scale routing witness

The standalone `owned_clean_phrase/work_scale` project is default OFF and
requires explicit `FLITZ_RAM_ENABLE_ENTROPY_PROXY_WORK_SCALE_DEV` on x64
GNU/Linux. It is not part of a product build or the existing monotone project.
The original and descending single-write Plan APIs remain unchanged. The
separate wrapper selects exactly one existing path without fallback. Invalid
geometry is delegated to the unchanged original refusal path. For valid row
counts, the guaranteed suffix-tree child-visit reduction is counted exactly;
optional starts and query covers are excluded. The fixed 65,792 operation
count convention first selects the monotone path at logical extent 1,792.
It is not a measured optimal crossover, elapsed time or machine-cost model.

Protected strict and ASan/UBSan witnesses on 29 December 2026 returned exact
identical output for 2,220,941 checks: 2,058 matched routed Plans and cold
controls (2,052 original, six monotone), all 65,536 bounded arithmetic rows,
15 independent brute controls and 11 route shape controls. All previous
2,058 same-Plan and 2,062 alternate cold checks were retained. No default,
wire, complete-codec, natural-corpus, hardware, pressure, Store, commercial
distribution or timing qualification follows. LeakSanitizer remains
unassessed. The registration itself is not a CMake configure/build/CTest
receipt.

The earlier separately paired, invented Plan-only timing study remains
historical, including its sparse-case regression. This count convention was
not fitted to those measurements and does not establish a performance
guarantee.
