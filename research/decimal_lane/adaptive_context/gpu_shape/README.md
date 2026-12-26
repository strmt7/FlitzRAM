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

## Original adaptive probability shader and portable host dispatch ledger

The optional five-stage `adaptive_probability_shader.hlsl` implements
fixed 128/256-thread source profiles for causal slab/key extraction,
run ownership, ordered recurrence and probability joining. It uses the
separately preserved four-stage tile-rank radix shader at RAM commit
`03f154a5ce19b0dcffce463c6bab85d11cca6dc48a7a1d0be27bc595c48adff8`
(`research/tile_rank/tile_rank_shader.hlsl`, 16628 bytes,
SHA-256 `54cff934f27854e41280f410a03df72f8eb6c986c5492c0c76e62c0f212c6b99`).
The existing scalar/adaptive donor path and CPU-shaped predecessor above
remain unchanged. The new HLSL is source-only: an independent review
checked ten fixed profiles, eight invalid macro combinations, 36 SRV,
28 UAV and ten CB declarations, all 16,842,495 bounded split-high16
inputs and 3,136,518 valid recurrence observations in a neutral model.
This was not HLSL compilation or shader execution.

`adaptive_shader_dispatch_ledger.hpp` models exact resource roles,
whole dispatch ordering, resource versions, tickets, fences and
known/unknown ownership in portable C++20. An unknown preflight identity
or queue lifetime takes precedence over semantic refusal; unsolicited
record/retire events quarantine the attempt. The model never authorizes
native release by itself; integration must independently verify actual
queue/device/resource identities and terminal outcomes. No forced
termination or retry after unknown custody is implied.

The independently selected, formatted ledger pair was compiled and
run in strict GNU g++14 C++20 and separate ASan/UBSan profiles. All four direct compile/link and run commands (two per profile)
completed naturally with exit 0. Both runs emitted an identical
272-byte marker; all six other streams were empty, and each had the
same exact pair-only project dependency closure. All source hashes were repeated.
The marker was:

```text
FLITZ_ADAPTIVE_SHADER_LEDGER_R1 geometry=8 empty=2 dispatches=9544 groups=275824 roles=32 geometry_refused=14 allocation_refused=10 proposal_refused=33 known_pre=6 unknown_pre=5 record_unknown=11 retirement_unknown=10 semantic_refused=12 ordering=13 provider=NO device=NO
```

Marker SHA-256: `5157a5539629af11a1fc8c771d4e4119d188163b73d7615b4aedbf48e78b15b7`.
The modeled dispatch/group totals span eight geometry cases, not real
GPU work. The separate HLSL source has not been compiled, reflected,
loaded or dispatched. Native D3D12/SM5.1 legacy and any HIP route still
require exact protected toolchain, driver, runtime, capabilities,
resource identity, barriers, execution, readback and ownership proof.
No device throughput, hardware compatibility, system RAM compression,
product/default or Store result is claimed.
