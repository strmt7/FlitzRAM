# Causal byte-rank research (RP and RPL)

Research-only source and reproducible authored synthetic controls. No production
carrier, default, format migration, GPU kernel, system-wide RAM modification,
Store package or commercial distribution is enabled by these files. All
complete reported prices include their framing overhead. Strict ties retain the
earlier incumbent, malformed input holds, and all selected candidates are
checked by cold scalar decoding against exact original bytes.

## Results and limitations

The byte-rank permutation (RP) maps a byte reversibly into a permutation
conditioned only on already available context. The standalone direct comparison
used 12 distinct authored synthetic rows totaling 638,976 logical bytes. Its
direct-only incumbent was 277,271 complete bytes and the selected arm was
248,962 (28,309 bytes smaller; 10.21%; 9 wins, 7 at least 2%). This was not
the strongest earlier parsing plan. A separate earlier full-plan experiment
used the same fixed RP rows and produced 245,422 -> 240,067 complete bytes
(5,355 bytes, 2.18%; 4 wins, only one at least 2%). Its frozen promotion gate
held. That earlier full-plan executable is not part of this source enrollment;
do not infer a full-plan result from the RP standalone test.

RPL holds the existing immutable match schedule and reconstructs every logical
byte causally, including bytes in overlapping matches. The 14 standalone
directed controls exercise five positive rank-context mode-3 frames, nine
no-offer cases, selector boundaries and strict ties, independent frame/causal/
admission refusals (23/13/4), and old/reverse reader controls (10/5).
Maximum logical row and match count are 65,536 and 16,383. A complete mode-2
positive was not observed in the standalone KATs; the separate full comparison
below observed two complete mode-2 offers.

The new fixed 12-row RPL full comparison generated 655,360 logical bytes from
the source-defined recipes, fixed before results. The strongest prior parsing
plan was compared with the prior direct RP arm, then RPL, all charging complete
wire price. Exact row results (bytes):

| Row | Logical | Prior plan | Strongest old incl. RP | Selected incl. RPL |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 65536 | 65600 | 65600 | 65600 |
| 2 | 32768 | 157 | 157 | 157 |
| 3 | 65536 | 182 | 182 | 182 |
| 4 | 65536 | 18344 | 17875 | 17588 |
| 5 | 32768 | 12773 | 12773 | 12437 |
| 6 | 49152 | 6406 | 6406 | 6406 |
| 7 | 65536 | 18128 | 18128 | 18128 |
| 8 | 65536 | 2604 | 2604 | 2604 |
| 9 | 32768 | 3294 | 3294 | 3294 |
| 10 | 65536 | 2095 | 2095 | 2095 |
| 11 | 49152 | 8937 | 7867 | 7867 |
| 12 | 65536 | 4704 | 4704 | 4704 |
| Total | 655360 | 143224 | 141685 | 141062 |

**Promotion gate HOLD.** RPL reduced the strongest old aggregate by only 623
bytes (0.44%), with two wins and one at least 2%; the fixed gate required at
least 2% aggregate and at least three eligible rows. No retuning these held
rows, no natural corpus claim, no performance claim, and no product/default
promotion. Neither this deterministic synthetic result nor the direct-only
gain establishes superiority against other codecs on natural workloads.

All three selected, formatted research executables were independently
rechecked with strict GCC 14.2 C++20 and AddressSanitizer/UndefinedBehaviorSanitizer
in the protected cloud source fixture. Each completed naturally with empty
stderr and identical prior result bytes:

| Target | Output bytes | SHA-256 |
| --- | ---: | --- |
| RP standalone | 246 | `f8feb59eed950ef00f7a0656348047f4ddbbf26bffa4b830d785c8d82822c0e4` |
| RPL standalone | 291 | `8106b18639b9c31b504b8dde0551650c0e1da69d3b16b6a31df6b5273707010c` |
| RPL full prior-plan comparison | 6269 | `087d48b2d390a19a8febfbb2121c94c74dc7f76e9f87653337f69e5fe171e68d` |

Exact ordered local dependency closures were 8, 34+5 (union 35), and 56+5
(union 57) source roles respectively; the union across all three was 59
including the eight newly authored files. Source/tool identity was rechecked
before and after each lane. LeakSanitizer was not assessed because the managed
platform's tracing restriction made its previous runtime fail; the ASan/UBSan
checks used `detect_leaks=0:halt_on_error=1` and UBSan
`halt_on_error=1:print_stacktrace=1`. No timing or hardware result is inferred.

## Reproduction boundary

RP is self-contained with the existing RAM adaptive/tagged context references.
The other two isolated research tests additionally use existing immutable
FlitzZip reference source roles. Those donor bodies are **not copied** here,
not bundled, not adopted into the product and not granted any new licence.
The 31 existing RAM donor roles match the exact native root at prior commit
`9beafc64e4690df8efe82fe1bd223665ad8207e02dd4978d8431df729533d6b0`;
the eight new authored files are the selected sources here.

For a separately authorized private source overlay, the 20 FlitzZip roles
below give the exact repository-local relative path, native SHA-1 Git blob
identity and strong body SHA-256. All 20 identities were independently
reobserved from immutable GitHub blobs. The reference is not permission to
copy, distribute or otherwise use any body under a conflicting licence.
Existing original, prior historical and third-party grants remain intact.

| FlitzZip role | Bytes | Native Git blob (SHA-1) | Body SHA-256 |
| --- | ---: | --- | --- |
| `src/core/archive_block_types.hpp` | 2834 | `c2ebd4e1213d58d05b5ea4d04bd420e794859ee6` | `b1176334e7662f30be960f0fa4f3c45418f083cdd244b191ac6d3fc05915dbff` |
| `src/core/byte_region.hpp` | 778 | `7985ccb817b4696572c2563cd79434fe5845a33a` | `fcd1039b2bc38f979ff0a820c69b9132158b22cd3d6ad164d1d61b936853abc5` |
| `src/core/private_neutron_rans_encoder.hpp` | 25747 | `ac3cb09314c9e78f5ff2d1ba2b8ac6ac2057d02a` | `4043ae5b368512fd1615baaa4d53023e1da5207446a082a1d09e65c52bb78a12` |
| `src/core/private_neutron_rans_trial.hpp` | 3374 | `f44c5ee3b90dbd7df198038cd5ab6521103d817b` | `4901058068b38f6698dfcefddb3c5dac63994543a56e2bea34e6c145c1965677` |
| `src/core/rans_block.cpp` | 10641 | `49bc947396867e066fc3608a662cfed4f8ab1d84` | `7418d558a861d4845f14882df40690a3d99c31f4f29c99fc3f1ef6a9b245cdcf` |
| `src/core/rans_block.hpp` | 3463 | `f8a698cc402948283d0bfcb53ae16f0ce362dd57` | `7361fb388d71914189ae729e5621087b8c3658a0d908c2395985764104f6b035` |
| `src/core/resource_limits.hpp` | 3025 | `23dd0bda8ada8d4fae1f69b96d998d5c10e59f23` | `97a33a9222f131bfab0e88d304c0375e6b66e7208bb3c316694941ae0854ddd7` |
| `src/core/result.hpp` | 1417 | `6a2b2875cebda1ebf02d149ed9e5cbd21ff91425` | `6a748a3fd425bebcf034eb02d667e5b8079f781b1c2eb7ebbd87bcfefa464b8d` |
| `src/gpu/dictionary_matcher.hpp` | 7771 | `6cfdd5c2af7f732df7db413f918e445b16c365f4` | `26ab5afa665294e525123b6585419e34502e1ef7e3fe267a935395be56564574` |
| `src/gpu/observation_mode.hpp` | 2920 | `9cf70d71748efdc632ce37437618a502c0c18dc3` | `de41bc16576328056105ef80ca4f54b03679d88ae5f27f38dfd0e19a5ae6e1a3` |
| `tools/research/original_codec_reference/direct_atom_gap_reference.hpp` | 7938 | `43302d663bef2014ac130d1ddefb03dc25b40b42` | `84f0685354ff28d22cfecee551184d1540173c60841448af65c67fecbff74925` |
| `tools/research/original_codec_reference/direct_atom_reference.hpp` | 8714 | `d5eeb511b4bc77bbab6cf88607c96a239e3dbdcd` | `56e175aec5ed6ffb9a4501bfcb2f854feefbea18db415cbcdee1b8853737fca9` |
| `tools/research/original_codec_reference/direct_base_range_reference.hpp` | 14848 | `0045920aa02875398fcee05dec4cfcedd28c1939` | `07192a60c70b222f9844c23b92a81e7a6ad6f0595ee231f597603beb0dc28cb6` |
| `tools/research/original_codec_reference/direct_context_range_cpu_provider.hpp` | 3597 | `7bc71f820fd10e25f9bfb270aec233dd95c55ca9` | `62c3b02ef282b882a7f387472c80c77fbd3d99d40ccef48b06f82c20f07c1acf` |
| `tools/research/original_codec_reference/direct_context_range_reference.hpp` | 19679 | `40b70307de6bc4cbe360dc17c2dca6b06cc4dc41` | `b35acd566882c4f9028c3b07be56a6d88ddc451e830d38e87a178333d338f552` |
| `tools/research/original_codec_reference/direct_context_reference.hpp` | 7192 | `2b9e877c27d26cb6461880d4944dbcf9fba924ad` | `d1042a9bc9eb06d1263a5075c82c2664ea68e8b3a8106da51cf534e078862e9e` |
| `tools/research/original_codec_reference/lexical_substitution_reference.hpp` | 12666 | `21ee67754d779051dc244f5b404943d566ff1476` | `a630d94f5bf3dc7effd4fb72dc0921ba2fe773f29270ba7fdcca702e92884acf` |
| `tools/research/original_codec_reference/original_rans_reference.hpp` | 11770 | `d0926cd216bbf44406f514ae3d36d027f99d5093` | `1d9c68c241e05fe55adf8447e3ff6f84c02fb396babc777dca5c7fb2a5d89e49` |
| `tools/research/original_codec_reference/self_phrase_lanes_reference.hpp` | 17792 | `cf30cd5c04aebcedbe0be2ec84f930f1b7d4fb72` | `cd3b5b5ab036776973a3acde78ec6d302457afa205033e1aaa03e004aa46146a` |
| `tools/research/original_codec_reference/self_phrase_match_plan.hpp` | 15472 | `e2f7824bc654856284b4fbb8d5a024d5ce4b8d63` | `db89e701d83f68c5f0a91a817737e507332efb3662d57502c9f6055f92af2a05` |

The exact controlled builds used C++20, `-Wall -Wextra -Wpedantic
-Wconversion -Wsign-conversion -Wshadow -Werror` and strict `-O2`; the
separate sanitized build used `-O1 -g -fsanitize=address,undefined
-fno-omit-frame-pointer`, with the same sanitizer linker option. No LTO,
product target or default feature is added. In the approved private overlay,
the three test translation units are:

- `research/decimal_lane/byte_rank_permutation/byte_rank_tests.cpp`;
- `research/decimal_lane/causal_literal_rank/causal_literal_rank_tests.cpp`,
  with the separate exact FlitzZip `src/core/rans_block.cpp`;
- `research/decimal_lane/causal_literal_rank/rpl_full_plan_compare_tests.cpp`,
  with the same separate `src/core/rans_block.cpp`.

The exact local include roots were the overlay root, `src`,
`tools/research/original_codec_reference`, and the following subdirectories
of `research/decimal_lane`: adaptive_context, adaptive_surrogate_plan,
context_rank, distance_class, distance_tail_stripe, semantic_literal,
tagged_context, tail_significance, byte_rank_permutation, causal_literal_rank.
Compile each TU separately, verify its local dependency roster, and link only
the specified test objects. Cold decoding and negative controls are part of
the source tests. No external data or tool installation is necessary to
recreate the source-defined synthetic rows under an otherwise qualified
compiler and authorized source closure.

The ordinary selected Clang census records these new eight source roles as
UNASSESSED, not as analyzed or automatically certified. The controlled
strict/sanitized test evidence above is a distinct, bounded research result.
