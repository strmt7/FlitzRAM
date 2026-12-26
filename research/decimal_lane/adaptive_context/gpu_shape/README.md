# Original GPU-shaped adaptive probability CPU model

These two exact original C++20 roles are a portable correctness reference,
not HLSL/HIP, real GPU dispatch, shipping codec, default build target or
memory-management feature. The previously published adaptive arithmetic
core and ordered emitter are unchanged.

Known immutable source bytes produce causal bit keys. Fixed byte-aligned
slabs of at most 8192 sites keep the existing bit-history and packed
count tables across slab boundaries. For each of three context orders,
the exact prior stable tile sorter groups sites by key with original
ordinal order retained. A complete permutation/owner inverse and key
rederivation precede disjoint per-key recurrence; equal-key updates
stay chronological. Join exact per-site probability, weight and rescale
receipt before the original ordered arithmetic emitter. The decoder
remains sequential. A coarse synchronous generation ledger rejects
unknown/out-of-order state and never claims actual GPU event retirement.

The original synthetic strict and ASan/UBSan proofs passed 16 cases
across widths128/256, three geometry examples, a known hashed-context
collision, two extreme frequency joins, one exact rescale edge,
33 directed controls and three byte-cap no-offers. Each slab's every
qWord, joined frequency and all 131326 packed count cells matched the
independent chronological scalar walk; both complete encoded streams
and independent cold outputs matched. Exact complete marker SHA-256:
`58122dd864e4dcc9c44846b8bc9a141d10bb5c138a3e9c340476c527cfacdd36`.
The largest named device-shaped logical bound is 1,139,900 bytes
(width128) or 1,135,804 (width256); this explicitly excludes provider,
allocation/copy/host scratch and RSS. The many passes/slab boundaries
are a conservative correctness baseline, not a performance result.

## Exact separate donors

Use the separately published FlitzRAM adaptive core/oracle at commit
`8b2e50f6580a3303fb9a33be041f47579fb2caae24de696aa25c22c4c2d94340`.
The two exact historical FlitzZip donors at commit
`227a10a55faa4282aef14d8f42eda7ef8900192c` remain in their repository:

| Donor | Bytes | SHA-256 |
| --- | ---: | --- |
| `tools/research/original_codec_reference/tile_rank_order.hpp` | 10700 | `1884f1792bed2cfb96f0677e8cc9dc28c749b3ea509e2c823c64d01d192096e1` |
| `tools/research/original_codec_reference/blocksort_reference.hpp` | 6668 | `51fc73086016dfdea3916b37c68f63ce1adbfe00c4579c2229407b1ddd4a8e83` |

These references do not copy donor code or change its provenance or
license. Use an already available exact reviewed source copy and
compiler. The prior strict/sanitizer profiles were GNU g++14 C++20 with
warnings/conversion/shadow diagnostics treated as errors, and separate
optimized and ASan/UBSan compile/link/run. Include this directory, the
exact FlitzRAM adaptive context directory and the historical FlitzZip
original_codec_reference directory. Compile/link only the single
synthetic test TU into a fresh private output directory, retain
dependency and terminal evidence. No automatic fetch/install/build.

No GPU shader, runtime, device, timing, power, Windows, system RAM,
package or Store readiness result is claimed by this model. Future
D3D12/SM5.1 legacy and HIP implementations each require separate
protected tool/driver/resource/dispatch/readback/lifetime proof.
