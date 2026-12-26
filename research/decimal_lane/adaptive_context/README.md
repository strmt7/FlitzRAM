# Original adaptive-context standalone research

The exact seven C++20 roles here are the original private arithmetic core,
direct/four-row frame, independently expressed half-open/packed-model oracle,
and their three synthetic test programs used before the
[T21-A exploratory fixed-cohort measurement](../t21_a_adaptive_context_comparison.md).
This is a research reference, not a shipping codec or format, not a default
CMake target, and not a system-memory, GPU, Windows or package implementation.

The arithmetic core and its synthetic test are standalone standard C++20.
The frame and frame-oracle deliberately keep the original FlitzZip
self-phrase lane semantics and require the exact separate historical
FlitzZip source closure below. The old paths are not copied into FlitzRAM,
do not gain a new license or title assertion here, and keep their original
provenance and independently applicable terms. This reference does not
request a new supplier, download a tool, or activate shared code.

## Exact separate historical donor closure

Repository: [strmt7/FlitzZip](https://github.com/strmt7/FlitzZip/tree/8ea3be79ada661718d0e2d363cf7fc21ae2f319c),
commit `8ea3be79ada661718d0e2d363cf7fc21ae2f319c`. The following 18 previously published paths are
the exact dependency closure for the previously tested frame/oracle.
Use a separately reviewed, already available copy only; a different
revision is not the measured input. Every row must match extent and
SHA-256 before use. This table is a provenance pin, not a new rights grant.

| Historical path | Bytes | SHA-256 |
| --- | ---: | --- |
| `tools/research/original_codec_reference/self_phrase_lanes_reference.hpp` | 17792 | `cd3b5b5ab036776973a3acde78ec6d302457afa205033e1aaa03e004aa46146a` |
| `tools/research/original_codec_reference/self_phrase_match_plan.hpp` | 15472 | `db89e701d83f68c5f0a91a817737e507332efb3662d57502c9f6055f92af2a05` |
| `tools/research/original_codec_reference/direct_context_range_cpu_provider.hpp` | 3597 | `62c3b02ef282b882a7f387472c80c77fbd3d99d40ccef48b06f82c20f07c1acf` |
| `src/gpu/dictionary_matcher.hpp` | 7771 | `26ab5afa665294e525123b6585419e34502e1ef7e3fe267a935395be56564574` |
| `tools/research/original_codec_reference/direct_context_range_reference.hpp` | 19679 | `b35acd566882c4f9028c3b07be56a6d88ddc451e830d38e87a178333d338f552` |
| `src/core/private_neutron_rans_encoder.hpp` | 25747 | `4043ae5b368512fd1615baaa4d53023e1da5207446a082a1d09e65c52bb78a12` |
| `src/core/archive_block_types.hpp` | 2834 | `b1176334e7662f30be960f0fa4f3c45418f083cdd244b191ac6d3fc05915dbff` |
| `src/gpu/observation_mode.hpp` | 2920 | `de41bc16576328056105ef80ca4f54b03679d88ae5f27f38dfd0e19a5ae6e1a3` |
| `tools/research/original_codec_reference/direct_context_reference.hpp` | 7192 | `d1042a9bc9eb06d1263a5075c82c2664ea68e8b3a8106da51cf534e078862e9e` |
| `tools/research/original_codec_reference/direct_base_range_reference.hpp` | 14848 | `07192a60c70b222f9844c23b92a81e7a6ad6f0595ee231f597603beb0dc28cb6` |
| `src/core/private_neutron_rans_trial.hpp` | 3374 | `4901058068b38f6698dfcefddb3c5dac63994543a56e2bea34e6c145c1965677` |
| `tools/research/original_codec_reference/direct_atom_reference.hpp` | 8714 | `56e175aec5ed6ffb9a4501bfcb2f854feefbea18db415cbcdee1b8853737fca9` |
| `tools/research/original_codec_reference/direct_atom_gap_reference.hpp` | 7938 | `84f0685354ff28d22cfecee551184d1540173c60841448af65c67fecbff74925` |
| `src/core/byte_region.hpp` | 778 | `fcd1039b2bc38f979ff0a820c69b9132158b22cd3d6ad164d1d61b936853abc5` |
| `src/core/rans_block.hpp` | 3463 | `7361fb388d71914189ae729e5621087b8c3658a0d908c2395985764104f6b035` |
| `src/core/resource_limits.hpp` | 3025 | `97a33a9222f131bfab0e88d304c0375e6b66e7208bb3c316694941ae0854ddd7` |
| `src/core/result.hpp` | 1417 | `6a748a3fd425bebcf034eb02d667e5b8079f781b1c2eb7ebbd87bcfefa464b8d` |
| `tools/research/original_codec_reference/original_rans_reference.hpp` | 11770 | `1d9c68c241e05fe55adf8447e3ff6f84c02fb396babc777dca5c7fb2a5d89e49` |

## Prior synthetic evidence and standalone recipe

The original selected source bodies are unchanged from the private strict
and AddressSanitizer/UndefinedBehaviorSanitizer compile/link/run proofs.
The core has eight golden vectors, eight cap refusals and 22 directed
controls; the frame has six positive cases, four strict no-offers, 21
directed and three old guards; the oracle independently compares nine
streams, three maximum-window controls, six frame results, four absent
offers and six refusals. Each profile returned natural zero with the exact
same typed marker. No corpus was used in those tests.

The prior protected compiler was GNU g++ 14.2.0-19 on a managed Linux host,
using C++20 with warnings treated as errors:

```text
-std=c++20 -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror
```

The strict profile adds `-O2`; the sanitizer profile adds
`-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer`.
Use a fresh private output directory and a separately qualified compiler.
Compile one test translation unit at a time, link/run only its resulting
private synthetic executable, and retain exact dependency and terminal
receipts; do not glob or invoke product targets. The core test needs only
this directory. The frame and oracle tests use the exact three include
roots from the prior stage: the historical FlitzZip `src`,
`tools/research/original_codec_reference` and this adaptive context
directory. There is no automatic fetch, install, build, CTest enrollment
or product integration in this publication.

Prior marker SHA-256 (complete stream, including LF):

- core: `5796281387aa92f9cf07316425442e3f598496f66b0c50e7a3321c8ab8ac3e9c`
- frame: `7aeddaa4beb0a9793406f11bf57ca55bb792a7c7537fe3f748ed5100f7df07a0`
- independent oracle: `41c954435af416d2600e443fd3635b314ecb415da06c3282856aadb77c9c80d2`

The report provides the measured complete comparison and its limitations.
The separate comparison driver, private execution receipts, raw corpus,
encoded frames and binaries are not included here. No hardware, comparative
timing, universal-ratio, commercial distribution, Store readiness or
system-memory claim follows from these sources.
