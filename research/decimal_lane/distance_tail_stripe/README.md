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
