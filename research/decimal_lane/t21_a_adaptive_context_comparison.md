# T21-A adaptive-context research comparison

Date: 2026-12-26. This is standalone CPU research on the same frozen 27
first-party source roles as [T21-C](t21_c_comparison.md) and
[T21-S](t21_s_standard_comparison.md). It is not a shipping FlitzRAM
format, RAM-management feature, Windows build or GPU benchmark.

## What changed

The earlier scalar/CPU self-phrase candidate retains the same match graph,
effort, phrase plan and four raw lane byte sequences. The new original
integer entropy reference replaces only the candidate row representation:
a binary arithmetic stream uses order-zero, previous-byte and hashed
two-previous-byte contexts, with positive counts, bounded deterministic
rescaling and integer weights. Each row begins from a reset predictor. A
row must be strictly smaller than its raw representation to use arithmetic;
the complete candidate must beat the unchanged incumbent to be offered.
The second new candidate uses the same adaptive stream directly on the
source bytes, without the phrase transform.

Each arithmetic code uses an exact 32-bit interval and bounded 64-bit
intermediate arithmetic, a canonical bit count, explicit zero termination
and zero byte padding. The original independently expressed half-open
interval/packed-count oracle and separate frame parser must agree in
complete bytes and exact cold reconstruction. A fixed-size source role
has one common 64-byte outer research carrier in every comparison arm.
The direct adaptive inner frame charges 44 fixed bytes; the four-row
adaptive phrase inner frame charges 92, including its row descriptors
and integrity fields. No implicit free payload or padding is excluded.

The fixed earliest tie order was raw, the previous complete phrase
candidate, direct adaptive, then phrase adaptive. There was no dictionary,
cross-file history, per-file parameter search, corpus substitution,
alternate effort or selection of sample subsets.

## Actual measured result

The 27 roles total 438,660 logical bytes. All 27 are **exploratory for
this successor**, including the previous six chronology-separated roles.
Their preserved group labels below are historical only; those inputs had
already been measured by T21-C and T21-S. A new later-cohort freeze is a
separate future gate, not evidence supplied by this report.

The two adaptive candidates were evaluated per role under strict optimized
C++20 and AddressSanitizer/UndefinedBehaviorSanitizer builds. There were
54 separate natural-zero child executions, each with both streams closed,
the owned group absent, and exact held executable/cwd admission. The two
profiles agreed on complete typed output for every role. All candidates
were checked for complete cold restoration, original phrase-plan parity,
scalar/oracle equality and exact source-body repetition. This evidence is
not an assertion of complete dynamic loader or escaped-descendant closure.
The independent retained check rejoined all 27 rows to the prior complete
T21-C and T21-S receipts, and recomputed every frame price and split.

The fixed high-compression reference results are the already measured
Zstandard 1.5.7 level 22 and XZ Utils/liblzma 5.8.1 level 9e, both
single-threaded as described in T21-S. They were not rerun here.

| Complete bytes | All 27 |
| --- | ---: |
| Raw, including 64 bytes per role | 440,388 |
| Earlier complete baseline | 251,682 |
| Earlier lexical substitution | 219,011 |
| Earlier self-phrase candidate | 153,301 |
| Direct adaptive | 187,779 |
| Adaptive self-phrase candidate | **122,193** |
| Zstandard 22 | **115,369** |
| XZ 9e | **115,556** |

The new adaptive phrase candidate reduces the earlier original complete
size by **31,108 bytes (20.29%)**, with all 27 roles improving.
It is 72.25% smaller than the complete raw baseline,
but is still 6,824 bytes (5.91%) larger than Zstandard and
6,637 bytes (5.74%) larger than XZ. It won or tied **zero of
27** individual roles against either standard reference. The remaining
aggregate reduction needed to reach the prior Zstandard total is
5.58% of this new complete candidate. These are exact
cohort-specific sizes, not an extrapolation to new data or claims of
competitive compression speed.

### Preserved group totals

| Group | Roles | Raw | Prior phrase | Direct adaptive | Adaptive phrase | Zstd 22 | XZ 9e |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Earlier exploratory development | 10 | 155,471 | 54,277 | 66,343 | 43,322 | 41,095 | 40,872 |
| Earlier exploratory prior-held | 11 | 164,413 | 56,979 | 70,313 | 45,048 | 42,208 | 42,600 |
| Earlier 21 subtotal | 21 | 319,884 | 111,256 | 136,656 | 88,370 | 83,303 | 83,472 |
| Later group 1 | 2 | 26,469 | 8,675 | 10,854 | 6,751 | 6,325 | 6,416 |
| Later group 2 | 2 | 43,189 | 15,666 | 18,912 | 12,691 | 12,101 | 12,084 |
| Later group 3 | 2 | 50,846 | 17,704 | 21,357 | 14,381 | 13,640 | 13,584 |
| Later six subtotal | 6 | 120,504 | 42,045 | 51,123 | 33,823 | 32,066 | 32,084 |
| All 27 | 27 | 440,388 | 153,301 | 187,779 | 122,193 | 115,369 | 115,556 |

### Row ledger

All entries are complete bytes, not just entropy payloads. Ordinals are
the immutable T21-C/T21-S roles; see those reports for the cohort scope.
No source bodies, encoded frames or compiler binaries are distributed.

| Role | Logical | Raw | Prior phrase | Direct adaptive | Adaptive phrase | Zstd 22 | XZ 9e |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 6668 | 6732 | 2906 | 3113 | 2230 | 2063 | 2136 |
| 2 | 5112 | 5176 | 2582 | 2570 | 1928 | 1797 | 1864 |
| 3 | 4378 | 4442 | 2293 | 2202 | 1741 | 1619 | 1696 |
| 4 | 4410 | 4474 | 2110 | 2022 | 1549 | 1442 | 1500 |
| 5 | 27490 | 27554 | 9446 | 11531 | 7779 | 7504 | 7284 |
| 6 | 24117 | 24181 | 7664 | 9811 | 6296 | 6084 | 5876 |
| 7 | 23642 | 23706 | 6421 | 8660 | 5099 | 4739 | 4792 |
| 8 | 23676 | 23740 | 6216 | 8992 | 4874 | 4578 | 4620 |
| 9 | 20402 | 20466 | 8343 | 10080 | 6738 | 6421 | 6324 |
| 10 | 14936 | 15000 | 6296 | 7362 | 5088 | 4848 | 4780 |
| 11 | 20935 | 20999 | 8283 | 10175 | 6754 | 6433 | 6392 |
| 12 | 25593 | 25657 | 9449 | 12006 | 7637 | 7285 | 7212 |
| 13 | 10700 | 10764 | 4172 | 4673 | 3270 | 3059 | 3132 |
| 14 | 16060 | 16124 | 5334 | 6537 | 4225 | 3926 | 3996 |
| 15 | 15137 | 15201 | 4942 | 6076 | 3842 | 3560 | 3616 |
| 16 | 17709 | 17773 | 5800 | 7187 | 4608 | 4271 | 4332 |
| 17 | 14717 | 14781 | 4673 | 5742 | 3656 | 3389 | 3392 |
| 18 | 19263 | 19327 | 4920 | 7166 | 3814 | 3508 | 3572 |
| 19 | 17153 | 17217 | 5605 | 7218 | 4448 | 4188 | 4244 |
| 20 | 3976 | 4040 | 2142 | 2076 | 1578 | 1462 | 1512 |
| 21 | 2466 | 2530 | 1659 | 1457 | 1216 | 1127 | 1200 |
| 22 | 11385 | 11449 | 4236 | 4916 | 3334 | 3133 | 3192 |
| 23 | 14956 | 15020 | 4439 | 5938 | 3417 | 3192 | 3224 |
| 24 | 22396 | 22460 | 8387 | 9618 | 6817 | 6505 | 6500 |
| 25 | 20665 | 20729 | 7279 | 9294 | 5874 | 5596 | 5584 |
| 26 | 28239 | 28303 | 10181 | 11981 | 8308 | 7864 | 7816 |
| 27 | 22479 | 22543 | 7523 | 9376 | 6073 | 5776 | 5768 |

### Entropy accounting

| Item | Direct adaptive | Adaptive phrase |
| --- | ---: | ---: |
| Offers | 27 | 27 |
| Logical lane bytes | 438,660 | 204,762 |
| Stored lane bytes | 184,863 | 117,981 |
| Raw lanes | 0 | 0 |
| Arithmetic lanes | 27 | 108 |
| Declared arithmetic bits | 1,478,815 | 943,440 |
| Zero padding bits | 89 | 408 |
| Fixed inner overhead | 1,188 | 2,484 |
| Matched outer overhead | 1,728 | 1,728 |
| Complete bytes | 187,779 | 122,193 |

The previous phrase candidate stored 149,521 lane bytes and charged 2,052
fixed inner bytes. Holding the phrase plan fixed, the new representation
saves 31,540 stored lane bytes while adding 432 fixed inner bytes, for
the observed net complete reduction of 31,108. The direct candidate alone
is still larger than the previous phrase representation. This separates
the entropy representation improvement from a changed match search or
unmatched overhead. Neither candidate changed a product default.

## Evidence scope and next work

The arithmetic core, direct/four-row frame, and independently expressed
oracle each passed separate strict and sanitizer synthetic controls before
the corpus-free measurement-driver compile. The complete comparison then
used 29 exact driver/dependency inputs and both separately compiled
executables; no compiler or supplier was acquired. The retained typed
comparison receipt has SHA-256
`9feaa78caa6fffaa6d747548f4853eee566d9334bbe59de1bb4928dfc00107ce`
(80,226 bytes, empty error stream). Its predecessor receipt digests are
`eaa81eb079a881f4c66f471d8ea6989487dcabe18bfff2cedc3820c9ca9ce2a8`
and `513f060cb11b40586494d843f5da4b855cdc6924f5ff5f28294eb16a7d07f39a`
for T21-C and T21-S respectively. The immutable cohort manifest digest is
`8b39b8a28be3480794f7a62a867be1e712f37af8db2ec6c162d26365dad03031`.

Before any new comparative claim, freeze a distinct future chronology
cohort using source provenance rather than content density, preserve the
complete carrier and strict cold decoder gates, and independently qualify
its admission. A future encoding-parallel design may precompute known
input context probabilities in stable key order, but the arithmetic state
and cold decoder remain sequential within a lane. No GPU dispatch,
hardware result, comparative runtime, RSS, system-memory compression,
Windows/SAC/package, commercial distribution right, or general guarantee
was measured here. No standard codec was copied into the original
candidate and no corpus or third-party artifact is distributed by this
report.
