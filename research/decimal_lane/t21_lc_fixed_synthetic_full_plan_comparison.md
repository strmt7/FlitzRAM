# T21-LC: causal lag-conditioned context, complete-frame synthetic comparison

Status: research only. No product format, default codec, Store release, operating-system RAM compression, GPU acceleration, speed or broad ratio claim.

## Frozen experiment

The lag-conditioned context bank probes only the fixed first 4,096 bytes (when present) for the fixed lag roster `1, 2, 4, 8, 16, 24, 32, 64, 128, 256, 1024`. Its deterministic bounded screen considers at most two lag choices. The causal arithmetic model reconstructs a byte from already reconstructed output; it never consults future symbols. The primary and independent oracle use distinct interval representations. A strict offer includes the complete frame, its own marker, original and frame checksums, and the same 64-byte outer price. It must beat the unchanged incumbent; ties keep the earlier choice. Refusal never rescues a failed incumbent or mutates caller-owned output. This remains an experimental reader/writer, not a deployed carrier.

Before the full comparison the 12 distinct authored synthetic recipes and strong source identities were frozen. The old comparator builds one exact immutable graph, preserves all earlier complete arms (including the alternate plan and tagged context), then tests the previously frozen RP and RPL offers. Only after the old graph is retired does LC receive the same complete incumbent. All accepted offers have independent byte-exact cold reconstruction. A candidate may take the earlier minimum only if strictly smaller; no count-only candidate is treated as an emitted packet. The gate was aggregate savings of at least 2% against the strongest full old comparator and at least three individual savings of at least 2%.

## Measured exact results

GCC 14.2 C++20 strict warnings-as-errors and a separate ASan/UBSan build and run each completed naturally with exit 0. Both emitted the identical 31,282-byte typed result, SHA-256 `b3020c4154dccab455301e10bdf60456a444912a81a6671f52b89f15d114f724`. The two translation units' dependency lists were exactly 58 and 5, with a 59-file union. Source identities and include closure were repeated after execution. A separately guarded two-pass formatting of the comparator selected the exact 34,638-byte source (SHA-256 `f2329a3d47cbe4fb0015982f37cb712d9fbf0969b33811d4f17546daae16f9b5`); all 8,072 tokens, 22 comments and 26 directives were unchanged. A fresh exact strict and sanitizer regression on the same frozen 12 recipes produced the identical typed result and dependency order. This validates the selected source, not a second cohort or a new metric. ASan/UBSan ran with leak detection disabled because the managed environment had previously refused LeakSanitizer under ptrace; leak testing is unassessed. This is not a timing or device experiment.

| Ordinal | Authored synthetic class | Logical bytes | Prior Plan | Strongest old incl. RP/RPL | Selected complete bytes | Gain bytes |
|---:|---|---:|---:|---:|---:|---:|
| 1 | IID_61K | 61441 | 61505 | 61505 | 61505 | 0 |
| 2 | ZERO_49K | 49157 | 162 | 162 | 162 | 0 |
| 3 | OFF_ROSTER_17 | 65521 | 65585 | 65585 | 65585 | 0 |
| 4 | STRIDE_24_DRIFT | 53249 | 52978 | 51997 | 29058 | 22939 |
| 5 | STRIDE_64_BIT_FLIP | 65536 | 63752 | 63752 | 36874 | 26878 |
| 6 | STRIDE_128_COMPLEMENT | 65519 | 36127 | 36127 | 26436 | 9691 |
| 7 | STRIDE_256_FIELD_DRIFT | 57347 | 57411 | 57411 | 29083 | 28328 |
| 8 | STRIDE_1024_LONG_RECORD | 65536 | 53185 | 53185 | 28281 | 24904 |
| 9 | MIXED_LENGTH_TAG_PAYLOAD | 48001 | 46591 | 46591 | 46591 | 0 |
| 10 | PHASE_SWITCH_8_96 | 65521 | 65585 | 65585 | 57452 | 8133 |
| 11 | LOCAL_TEXTLIKE_FIELDS | 49157 | 9772 | 9772 | 9772 | 0 |
| 12 | TINY_193 | 193 | 257 | 257 | 257 | 0 |
| **Total** | **12** | **646178** | **512910** | **511929** | **391056** | **120873** |

The frozen gate passed: six distinct strict wins, all six at least 2%; six earlier ties and no selected regressions. Aggregate selected complete bytes are 23.6113% smaller than the strongest old aggregate. The wins are concentrated in authored stride and phase-change classes; IID, off-roster, zero, mixed-length, textlike and tiny controls preserve their earlier incumbent. This is a deliberately structured synthetic workload, not evidence that typical files, process pages, or system RAM achieve the same gain. External Zstd, XZ/LZMA and Brotli were not measured on these synthetic recipes here. A separate chronological first-party natural holdout and newly exact stock external baselines are required before considering any product decision. No tuning of these frozen 12 cases is authorized by the result.

The standalone LC directed fixture separately completed in both strict and ASan/UBSan builds: eight raw cases covering 136,340 bytes, nine probe cases covering 31,745 bytes, six score refusals, six strict offers and three no-offers, 11 offered checks, 17 frame refusals, 13 forged pack refusals, two incumbent refusals, three price checks, six dirty-destination checks and two valid object representation alias checks; 235 checks. Its exact 304-byte marker digest is `bd4d77e736ffb047fa9a2e96018a18d53023a258e83d22d1a8de6a0a0f2d103f`. Named maximum standalone budget 1,247,742 bytes and joint additional comparison budget 1,776,126 bytes are conservative requested-storage accounting only, not allocator overhead, RSS or device memory.

## Reproduction boundary

The research comparator uses the existing RAM source graph and a separate exact immutable ZIP research dependency closure. Those donor bodies are neither copied into RAM nor distributed with this result. Retrieve only the authorized original-only bodies from their immutable native Git object IDs, verify each SHA-256 and exact extent before including it in a private staging tree, and refuse missing, extra or changed roles. Do not fetch a mutable branch as a substitute, compile a product target, or acquire a new dependency. In addition to the RAM research includes, the following exact ZIP native blob identities identify the reviewed external source roles.

| ZIP repository path | Bytes | Native Git SHA-1 | SHA-256 |
|---|---:|---|---|
| `tools/research/original_codec_reference/self_phrase_lanes_reference.hpp` | 17792 | `cf30cd5c04aebcedbe0be2ec84f930f1b7d4fb72` | `cd3b5b5ab036776973a3acde78ec6d302457afa205033e1aaa03e004aa46146a` |
| `tools/research/original_codec_reference/self_phrase_match_plan.hpp` | 15472 | `e2f7824bc654856284b4fbb8d5a024d5ce4b8d63` | `db89e701d83f68c5f0a91a817737e507332efb3662d57502c9f6055f92af2a05` |
| `src/gpu/dictionary_matcher.hpp` | 7771 | `6cfdd5c2af7f732df7db413f918e445b16c365f4` | `26ab5afa665294e525123b6585419e34502e1ef7e3fe267a935395be56564574` |
| `src/core/archive_block_types.hpp` | 2834 | `c2ebd4e1213d58d05b5ea4d04bd420e794859ee6` | `b1176334e7662f30be960f0fa4f3c45418f083cdd244b191ac6d3fc05915dbff` |
| `src/gpu/observation_mode.hpp` | 2920 | `9cf70d71748efdc632ce37437618a502c0c18dc3` | `de41bc16576328056105ef80ca4f54b03679d88ae5f27f38dfd0e19a5ae6e1a3` |
| `tools/research/original_codec_reference/direct_context_range_cpu_provider.hpp` | 3597 | `7bc71f820fd10e25f9bfb270aec233dd95c55ca9` | `62c3b02ef282b882a7f387472c80c77fbd3d99d40ccef48b06f82c20f07c1acf` |
| `tools/research/original_codec_reference/direct_context_range_reference.hpp` | 19679 | `40b70307de6bc4cbe360dc17c2dca6b06cc4dc41` | `b35acd566882c4f9028c3b07be56a6d88ddc451e830d38e87a178333d338f552` |
| `tools/research/original_codec_reference/direct_context_reference.hpp` | 7192 | `2b9e877c27d26cb6461880d4944dbcf9fba924ad` | `d1042a9bc9eb06d1263a5075c82c2664ea68e8b3a8106da51cf534e078862e9e` |
| `tools/research/original_codec_reference/direct_atom_reference.hpp` | 8714 | `d5eeb511b4bc77bbab6cf88607c96a239e3dbdcd` | `56e175aec5ed6ffb9a4501bfcb2f854feefbea18db415cbcdee1b8853737fca9` |
| `tools/research/original_codec_reference/original_rans_reference.hpp` | 11770 | `d0926cd216bbf44406f514ae3d36d027f99d5093` | `1d9c68c241e05fe55adf8447e3ff6f84c02fb396babc777dca5c7fb2a5d89e49` |
| `src/core/rans_block.hpp` | 3463 | `f8a698cc402948283d0bfcb53ae16f0ce362dd57` | `7361fb388d71914189ae729e5621087b8c3658a0d908c2395985764104f6b035` |
| `tools/research/original_codec_reference/direct_base_range_reference.hpp` | 14848 | `0045920aa02875398fcee05dec4cfcedd28c1939` | `07192a60c70b222f9844c23b92a81e7a6ad6f0595ee231f597603beb0dc28cb6` |
| `tools/research/original_codec_reference/direct_atom_gap_reference.hpp` | 7938 | `43302d663bef2014ac130d1ddefb03dc25b40b42` | `84f0685354ff28d22cfecee551184d1540173c60841448af65c67fecbff74925` |
| `src/core/private_neutron_rans_encoder.hpp` | 25747 | `ac3cb09314c9e78f5ff2d1ba2b8ac6ac2057d02a` | `4043ae5b368512fd1615baaa4d53023e1da5207446a082a1d09e65c52bb78a12` |
| `src/core/private_neutron_rans_trial.hpp` | 3374 | `f44c5ee3b90dbd7df198038cd5ab6521103d817b` | `4901058068b38f6698dfcefddb3c5dac63994543a56e2bea34e6c145c1965677` |
| `src/core/byte_region.hpp` | 778 | `7985ccb817b4696572c2563cd79434fe5845a33a` | `fcd1039b2bc38f979ff0a820c69b9132158b22cd3d6ad164d1d61b936853abc5` |
| `src/core/resource_limits.hpp` | 3025 | `23dd0bda8ada8d4fae1f69b96d998d5c10e59f23` | `97a33a9222f131bfab0e88d304c0375e6b66e7208bb3c316694941ae0854ddd7` |
| `src/core/result.hpp` | 1417 | `6a2b2875cebda1ebf02d149ed9e5cbd21ff91425` | `6a748a3fd425bebcf034eb02d667e5b8079f781b1c2eb7ebbd87bcfefa464b8d` |
| `tools/research/original_codec_reference/lexical_substitution_reference.hpp` | 12666 | `21ee67754d779051dc244f5b404943d566ff1476` | `a630d94f5bf3dc7effd4fb72dc0921ba2fe773f29270ba7fdcca702e92884acf` |
| `src/core/rans_block.cpp` | 10641 | `49bc947396867e066fc3608a662cfed4f8ab1d84` | `7418d558a861d4845f14882df40690a3d99c31f4f29c99fc3f1ef6a9b245cdcf` |

For the isolated full comparison, use a fresh private writable output directory
outside that read-only 59-role source tree. The actual x64 GNU/Linux compiler
was GCC 14.2.0-19, with the following common strict warning profile and ordered
include roots (relative to the staged source root):

```text
-std=c++20 -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror
-I. -Isrc -Itools/research/original_codec_reference
-Iresearch/decimal_lane/adaptive_context
-Iresearch/decimal_lane/adaptive_surrogate_plan
-Iresearch/decimal_lane/context_rank
-Iresearch/decimal_lane/distance_class
-Iresearch/decimal_lane/distance_tail_stripe
-Iresearch/decimal_lane/semantic_literal
-Iresearch/decimal_lane/tagged_context
-Iresearch/decimal_lane/tail_significance
-Iresearch/decimal_lane/byte_rank_permutation
-Iresearch/decimal_lane/causal_literal_rank
-Iresearch/decimal_lane/lag_context
```

Compile `research/decimal_lane/lag_context/lc_full_plan_compare_tests.cpp` and
`src/core/rans_block.cpp` as two distinct translation units, preserving that
include-root order; use `-MMD -MF <out>/<role>.d -MT <role> -c <source> -o
<out>/<role>.o` for each, and link their two objects. The strict route adds
`-O2`. The separate sanitizer route adds `-O1 -g -fsanitize=address,undefined
-fno-omit-frame-pointer`, with the same sanitizer flags at link time. Run only
the standalone generated fixture with empty stdin in the isolated private
output context, never the product. The measured managed sanitizer route set
`ASAN_OPTIONS=detect_leaks=0:halt_on_error=1` and
`UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`. Its complete quote-include
closure was exactly 59 unique source files, with ordered dependency counts
58 and 5; unexplained extra or absent quoted roles are not equivalent.
The standalone LC source controls use only the three local LC roles and the
same strict/sanitizer warning profiles. No external codec is invoked by these
synthetic fixtures.

The original research reference forms remain independently licensed according to their respective repository provenance. This report does not change any grant or imply rights to third-party material. No supplier body, executable, user file or generated compressed packet is distributed here.

## Maintained complete-price reference and caller contract

The fixed synthetic comparison now uses a shared original research reference.
Only the exact original comparator implementation is factored from the prior
test translation unit. Its complete prior Plan, RP, RPL and LC candidate
ordering, strict earlier tie, source recipes, price and cold checks are
unchanged. The separately authored synchronous private body-sink callback
observes only already verified old and selected complete bodies while they are
alive. The caller must serialize the callback, keep the source immutable and
discard any private staged data if it fails or the source/body repeat refuses.
No borrowed view survives the callback.

| Exact selected role | Bytes | SHA-256 | Git SHA-1 | Git SHA-256 |
| --- | ---: | --- | --- | --- |
| `research/decimal_lane/lag_context/lc_full_plan_compare_reference.hpp` | 25982 | `82efb27a0fee2620993491d72f17b945eb8db9ca42d17e2d528e6e043ef293fb` | `2d443075c20f5ca6816a47f3f986010fd3fc64e3` | `a114ffc6c3baf0b1405f88dd7f49e7fd52e09cfe214eb5b3b7d833e28d8e8396` |
| `research/decimal_lane/lag_context/lc_full_plan_compare_tests.cpp` | 11496 | `9b3f6a8b028043c70a2d3a02e1d65c509cd29f4b6e6a7a19d40e63f07251a632` | `aea2452e58ef52e5d9a00319ebda7fda268f4c8f` | `1e5a876b40cbce925c7f06a1f8b78e6b3f560b585a24c626be9bc829f06447ec` |
| `research/decimal_lane/lag_context/lc_full_plan_sink_contract_tests.cpp` | 5399 | `88cef67fe532c04248da11eb6983850abea801fb1e4dc74cdf47a972a6321fb8` | `1a37a69d589428a7d90be5b3e71254aa84888b92` | `5dc237749ce8e1c4020427b17a19c4bad969b045d05e516038c5c36103de573a` |

For the refactored fixed-twelve regression, the same previously documented
compiler flags/include order apply, with the shared header newly included.
Its exact source closure is 60 unique roles (ordered MMD 59 and 5). The
separate `lc_full_plan_sink_contract_tests.cpp` uses that same include-root
order and the same exact `src/core/rans_block.cpp` second translation unit;
its independent source closure also has 60 roles. The separate caller test
covers null/nonnull pair refusal, a callback throwing after private staging,
a directed mutation of only the fixture's own valid nonconst source followed
by post-source repeat refusal, and one successful sole caller publication.
Both refusal cases retain the exact protected destination. This is not a
claim that an arbitrary hostile callback is safe, nor a native retention,
system RAM, full producer, timing or device result.

The selected formatting regression on the same protected GCC 14.2.0-19
route completed six compile, four link and four standalone run directs
naturally with zero return codes and zero stderr. Both strict and
ASan/UBSan fixed-twelve outputs were exactly 31,282 bytes with SHA-256
`b3020c4154dccab455301e10bdf60456a444912a81a6671f52b89f15d114f724`,
byte-identical to the earlier frozen result. Both separate sink-contract
outputs were exactly 157 bytes with SHA-256
`604c4b5ce3ed9fc33b9de770784449e1eff4059837dac5e9952723bdfa78f56d`,
also byte-identical to their prior original-source checks. The same 61
physical selected-stage source bodies repeated exactly after testing; the
two independent target closures each remained 60. Leak checking was not
assessed because the managed ptrace environment does not support LSan.
No source or threshold was retuned, and no new metric was substituted.
The original source and metric records above remain historical evidence. The new shared header and caller test remain explicitly unassessed
in the restricted ordinary selected Clang source route. Neither the source
refactor nor its tests change a product/default or distribute supplier bodies.
