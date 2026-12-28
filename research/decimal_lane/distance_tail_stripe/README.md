# Distance-tail stripe research reference

This optional, original, synthetic-only C++20 reference rearranges the existing distance-class tail bits by significance plane. It does not change the prior distance tag grammar, distances or phrase decisions. It is not a production codec, an archive format, a GPU implementation or a benchmark result.

The prior distance-class model remains unchanged. Each fresh class has a fixed number of residual bits. The stripe traverses significance planes in descending order and ordinal positions in ascending order, with absent planes skipped. A separate oracle uses independent plane counting and bit indexing, plus the old distance-class semantic check. Both require the exact tag extent, exact declared tail bits, zero padding, canonical nearest previous-four reuse and byte-exact restore. Alternate valid tails can describe other distances; malformed or noncanonical inputs are refused. No general uniqueness claim is made for distinct valid input distances.

Bounded geometry: at most 16,384 tags, 15 residual bits per tag, 245,760 bits / 30,720 bytes of tail. The input distance plane is at most 32,768 bytes. Named logical accounting includes both tails, input plane, tags and fixed arrays (maximum 110,952 bytes); this is not measured RSS, process or device memory.

## Exact synthetic proof

The selected three source roles were formatted against an exact historical development tool/style in isolated private stages. Only measured using-declaration order and one ordinary string-literal adjacency were narrowed before lexical equality and idempotence; the subsequent strict and ASan/UBSan C++20 compilation and test runs both completed successfully.

```
PASS t21_p_distance_tail_stripe synthetic_kat=8 generated=11 max=1 refused=15 crossed=1 valid_alternative=1 max_bits=245760 max_tail=30720 max_named=110952 no_frame=1 no_device=1
```

The exact five local dependency roles were the selected three plus the existing distance-class reference and oracle. The old dependency code is referenced, not copied or relicensed here. Existing source contracts, product defaults and configured tooling remain unchanged. The proof covers synthetic standalone controls only: no full frame, ratio, corpus, comparative speed, hardware, runtime deployment, signature, commercial rights or Store readiness is asserted.

A future full-frame experiment must price the complete carrier and descriptors against an unchanged incumbent, require strict improvement, and independently restore the original logical body before accepting any candidate. Chronological comparisons and any native device route remain separate.

## Complete-frame research successor (T21-P R1c)

The subsequent independent complete-frame experiment adds a private five-row carrier with a distinct magic, explicit native 108-byte framing (24-byte header, five 16-byte descriptors and a 4-byte checksum), prior fixed phrase-plan semantics, and the same absolute-LSB tail stripe. The complete candidate must be strictly smaller than the unchanged incumbent; ties retain the old candidate. The original D reader and grammar are unchanged.

The selected reference, independent oracle and test are the exact idempotent formatter outputs from the measured private controls. The selected full dependency closure includes the earlier published stripe reference/oracle; it is not the earlier unformatted closure. Both strict and ASan/UBSan C++20 compile/link/run completed successfully for all six direct calls across the two profiles, with the same exact ordered 30 dependency roles and the following marker:

```
FLITZ_T21_P_STRIPE_FRAME_R1 full_kat=4 strict=3 tie=1 nooffer=8 old_reader=16 frame_refused=15 paired=30 admission_refused=6 corpus=NO device=NO
```

This is a bounded proof on four presealed synthetic full-frame vectors, strict/tie/no-offer controls and old-reader/refusal paths, not a measured natural-corpus compression improvement. No codec product integration, active formatter or scanning scope expansion, GPU/device execution, performance, signature, commercial rights or Store readiness is asserted. Prior historical standalone proof remains separately scoped; the new complete-frame experiment preserves its original source and donor contracts.

## Explicit original clean phrase profile

The optional `FLITZ_RAM_CLEAN_PHRASE_PROFILE=1` research compile profile selects
only the original bounded owned phrase and wire primitives. The original legacy
branch, exact existing carrier identifiers and default selection remain unchanged.
The standalone opt-in correctness target is
[`../t21_clean_dev/CMakeLists.txt`](../t21_clean_dev/CMakeLists.txt), with the
exact 21 source roles and separate D/P/Q directed tests. Direct x64 GNU 14.2.0
strict and ASan/UBSan runs reproduced all three previous complete directed
markers byte for byte; the CMake invocation, leak detection, hardware and product
performance are not established by that evidence.

A separate private nonblind historical 24-role development comparison used the
same 410,937 logical bytes and immutable original clean Plan. Each D/P/Q complete
carrier totaled 107,120 bytes, with zero strict wins over the stronger retained
JT total of 103,017 bytes. Earlier historical reference totals were Zstandard
102,701 and XZ 102,856 bytes; not freshly measured here. No corpus bodies are
published. These are not held-out, natural-generalization, system-memory,
performance, or product/default claims. The losing D/P/Q alternatives are not
promoted to the stronger selection.
