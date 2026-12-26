# T21-S matched stock codec comparison

Date: 2026-12-26. This is a private, standalone CPU research measurement on
the fixed first-party source cohort in [T21-C](t21_c_comparison.md), not a
shipping FlitzRAM codec, RAM-management feature, Windows build or GPU benchmark.
No external dataset or provider result is included.

## Method

The exact same 27 immutable whole source roles total 438,660 logical bytes:
21 exploratory roles (318,540 bytes) and six later chronological roles (120,120
bytes), with the three later groups unchanged. The corpus identity and prior
measurement were frozen before the T21-S measurement. The newer chronological
subset is not a claim that the source was previously unseen by its authors.
The T21-C baseline, lexical and selected self-phrase lengths below are retained
results for the same source identities; they were not re-executed in T21-S.

Two separate stock command-line encoders were admitted at fixed high-compression
settings, one independent frame or stream per source role. No dictionary,
solid stream, cross-file history, adaptive level, per-file tuning or alternate
codec was used.

- Zstandard 1.5.7: `--format=zstd --ultra -22 --single-thread
  --stream-size=N --check --content-size --stdout --no-progress -`.
- XZ Utils 5.8.1 (liblzma 5.8.1): `--format=xz -9e --threads=1
  --check=crc64 --no-adjust --memlimit-compress=1GiB --stdout -`.

Each complete standard native result includes its own header, blocks, index or
footer as applicable, and checksum. It was charged the same 64-byte outer
research carrier as the raw baseline and the earlier T21-C methods. Accordingly,
the matched comparison is not between a native payload and a complete
competitor archive. One solid stream would have different history, random
access and recovery granularity and is not included in this comparison.

Each candidate passed a closed independent frame-geometry check before a fresh
stock decode. Zstandard admitted one regular content-size/checksummed frame;
XZ admitted one CRC64-check stream, bounded header/index CRC and a single
LZMA2 filter chain. These structural checks are not independent entropy
decoders. The fresh native decoder returned the exact full source byte
sequence and SHA-256; a second encode reproduced the complete native result
byte-for-byte. All 27 raw outer carriers were also checked exactly.

The installed codec versions were first genuinely observed separately with
empty-input version-only invocations. The comparison ran 162 fixed directs
(27 roles, two codecs, encode/decode/second encode each) with held executable
and working-directory descriptors, bounded input/output and CPU/address-space
limits, no fallback after a failed or unknown direct. All completed naturally
with zero return code, both output streams retired, observed process-group
absence, zero stderr and exact same-held stock and source repeats. The parent
accepted aggregate results only after known closure. This is private command
use; complete OS loader closure and commercial distribution rights are not
established. Brotli was not measured because the exact installed CLI was absent;
no substitute was acquired or used.

## Complete-byte results

| Cohort | Roles | Logical | Raw + carrier | Prior T21-C baseline | Prior T21-C lexical | Prior T21-C self-phrase | Zstd -22 | XZ -9e |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| All 27 | 27 | 438,660 | 440,388 | 251,682 | 219,011 | 153,301 | 115,369 | 115,556 |
| Exploratory 21 | 21 | 318,540 | 319,884 | 183,196 | 159,283 | 111,256 | 83,303 | 83,472 |
| Exploratory development 10 | 10 | 154,831 | 155,471 | 88,411 | 77,790 | 54,277 | 41,095 | 40,872 |
| Earlier held 11 | 11 | 163,709 | 164,413 | 94,785 | 81,493 | 56,979 | 42,208 | 42,600 |
| Later six | 6 | 120,120 | 120,504 | 68,486 | 59,728 | 42,045 | 32,066 | 32,084 |
| Later RAM-G1 | 2 | 26,341 | 26,469 | 14,869 | 12,581 | 8,675 | 6,325 | 6,416 |
| Later FS-next-pure | 2 | 43,061 | 43,189 | 25,390 | 22,443 | 15,666 | 12,101 | 12,084 |
| Later ZIP-C3 | 2 | 50,718 | 50,846 | 28,227 | 24,704 | 17,704 | 13,640 | 13,584 |

Over all 27 roles, Zstd and XZ reduce the 440,388-byte complete raw baseline
by 73.80% and 73.76%, respectively (3.817x and 3.811x raw-to-complete ratios).
The earlier original self-phrase result reduced that same baseline by 65.19%.
It remains 32.88% larger than Zstd and 32.66% larger than XZ; equivalently,
Zstd and XZ use 24.74% and 24.62% fewer complete bytes than the original
result. The original method loses to both standards on **every one of the
27 roles**. Zstd is smaller than XZ on 17 roles; XZ is smaller on ten;
there were no ties. The aggregate difference is 187 complete bytes.

The later six roles show the same ordering in aggregate: the original result
is 31.12% larger than Zstd and 31.05% larger than XZ. The independent
per-role complete lengths are preserved below.

| Frozen role ordinal | Logical | Raw | Prior baseline | Prior lexical | Prior self-phrase | Zstd -22 | XZ -9e |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 6,668 | 6,732 | 4,162 | 3,618 | 2,906 | 2,063 | 2,136 |
| 2 | 5,112 | 5,176 | 3,476 | 3,121 | 2,582 | 1,797 | 1,864 |
| 3 | 4,378 | 4,442 | 2,887 | 2,662 | 2,293 | 1,619 | 1,696 |
| 4 | 4,410 | 4,474 | 2,717 | 2,465 | 2,110 | 1,442 | 1,500 |
| 5 | 27,490 | 27,554 | 15,147 | 13,628 | 9,446 | 7,504 | 7,284 |
| 6 | 24,117 | 24,181 | 13,089 | 11,773 | 7,664 | 6,084 | 5,876 |
| 7 | 23,642 | 23,706 | 11,525 | 10,151 | 6,421 | 4,739 | 4,792 |
| 8 | 23,676 | 23,740 | 12,012 | 10,933 | 6,216 | 4,578 | 4,620 |
| 9 | 20,402 | 20,466 | 13,557 | 11,026 | 8,343 | 6,421 | 6,324 |
| 10 | 14,936 | 15,000 | 9,839 | 8,413 | 6,296 | 4,848 | 4,780 |
| 11 | 20,935 | 20,999 | 13,874 | 11,211 | 8,283 | 6,433 | 6,392 |
| 12 | 25,593 | 25,657 | 16,413 | 13,939 | 9,449 | 7,285 | 7,212 |
| 13 | 10,700 | 10,764 | 6,300 | 5,477 | 4,172 | 3,059 | 3,132 |
| 14 | 16,060 | 16,124 | 8,675 | 7,791 | 5,334 | 3,926 | 3,996 |
| 15 | 15,137 | 15,201 | 8,302 | 7,530 | 4,942 | 3,560 | 3,616 |
| 16 | 17,709 | 17,773 | 9,497 | 8,277 | 5,800 | 4,271 | 4,332 |
| 17 | 14,717 | 14,781 | 8,033 | 7,206 | 4,673 | 3,389 | 3,392 |
| 18 | 19,263 | 19,327 | 9,257 | 7,664 | 4,920 | 3,508 | 3,572 |
| 19 | 17,153 | 17,217 | 9,732 | 8,005 | 5,605 | 4,188 | 4,244 |
| 20 | 3,976 | 4,040 | 2,792 | 2,538 | 2,142 | 1,462 | 1,512 |
| 21 | 2,466 | 2,530 | 1,910 | 1,855 | 1,659 | 1,127 | 1,200 |
| 22 | 11,385 | 11,449 | 6,668 | 5,666 | 4,236 | 3,133 | 3,192 |
| 23 | 14,956 | 15,020 | 8,201 | 6,915 | 4,439 | 3,192 | 3,224 |
| 24 | 22,396 | 22,460 | 12,738 | 11,564 | 8,387 | 6,505 | 6,500 |
| 25 | 20,665 | 20,729 | 12,652 | 10,879 | 7,279 | 5,596 | 5,584 |
| 26 | 28,239 | 28,303 | 15,736 | 13,732 | 10,181 | 7,864 | 7,816 |
| 27 | 22,479 | 22,543 | 12,491 | 10,972 | 7,523 | 5,776 | 5,768 |

## Evidence and limits

- Exact frozen cohort manifest SHA-256:
  `8b39b8a28be3480794f7a62a867be1e712f37af8db2ec6c162d26365dad03031`.
- Retained T21-C typed receipt SHA-256:
  `eaa81eb079a881f4c66f471d8ea6989487dcabe18bfff2cedc3820c9ca9ce2a8`.
- T21-S accepted complete typed receipt, 87,854 bytes, SHA-256:
  `513f060cb11b40586494d843f5da4b855cdc6924f5ff5f28294eb16a7d07f39a`.
- Independent retained read repeated all 27 source identities and captures,
  recalculated all 27 raw outer carrier hashes and joined all 162 typed native
  input/output receipts, complete lengths, reference lengths and group totals.
  Native frame bytes were not exported or independently reconstructed.
- [Zstandard frame format (RFC 8878)](https://www.rfc-editor.org/rfc/rfc8878.html)
  and [XZ file-format specification](https://tukaani.org/xz/xz-file-format.txt);
  these are format references, not copied codec implementations.

No source bodies, compressed frames, external codec binaries or code are
distributed here. The data are only these particular first-party source files.
No timing, throughput, RSS, system-memory savings, device, hardware, ranking
against other workloads, product/default activation, licensing grant to external
code, redistribution or universal compression-superiority claim follows.

The result gives a concrete size target for the original research codec:
improve the full-frame overhead and entropy/phrase selection without tuning
the already measured later subset; use a new frozen cohort for future
confirmatory comparisons. Preserve the existing portable/GPU parity and
cold-restoration proofs independently of ratio changes.
