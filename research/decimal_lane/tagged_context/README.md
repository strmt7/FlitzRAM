# Original tagged higher-order bounded context research

This standalone T21-TH experiment augments the existing original integer
adaptive context model with two fixed direct-mapped tagged history banks
(order 3 and order 5). A full tag match is required before using a high-order
cell's prior counts. A different valid tag in the same slot evicts the old
context and starts from positive (1,1) counts, with zero confidence before the
first observation. This intentionally trades finite memory for possible
context loss, not an unbounded dictionary or collision-free hash.

- Maximum logical row: 65,536 bytes; named predictor storage: 1,704,952 bytes.
- Five positive integer count pairs per decision; bounded rescale and fixed
  integer weights; no floating or learned external model.
- Original inclusive arithmetic interval/bit grammar and independent
  half-open packed reference, exact declared bits, explicit suffix and pad,
  canonical cold re-encoding. Strict row means arithmetic body smaller
  than raw row, not a complete archive or carrier win.
- Independent synthetic source and selected strict plus ASan/UBSan tests:
  12 exact row vectors, 12 byte-cap refusals, 5 strict arithmetic row offers
  and 7 raw retentions, two true same-slot tag collision sequences (8
  observations), 5 startup controls, 1 rescale, 8 model refusal calls,
  12 paired refusals, and 12 generated rows. LSan was excluded after a
  managed ptrace restriction, not a leak-free claim. This is a private
  synthetic qualification, not a corpus benchmark.
- No production format ID, decoder registration, default change, package,
  driver, GPU kernel, device execution, performance or general ratio claim.

A future complete frame must pay exact headers/descriptors/checksum and outer
carrier costs, independently cold restore and beat the same previous complete
incumbent strictly. Current published earlier original research and measured
negative results remain unchanged. The predictor recurrence is causal:
encoding may eventually organize known-plaintext updates by physical bank
slot and original bit ordinal, but decode must remain causal within a row.
No GPU speed claim follows from the model.

This is original research source using only existing original project A
reference/oracle donor headers as compile dependencies. It does not import or
redistribute a third-party code/model or corpus. General context mixing and
arithmetic coding are established techniques; no novelty or patent claim.
See the repository licensing and provenance notices for the exact original
source scope and applicable preexisting grants.

## Primary context and scope

The observed research concepts are independent of any upstream implementation:
[StateSMix](https://arxiv.org/abs/2605.02904) on online SSM and sparse
n-gram information; [Midicoth](https://arxiv.org/abs/2603.08771) on sparse
priors/calibration; [Adler and Tang](https://arxiv.org/abs/2601.10678) on
lossless prediction mismatch; [invocation bottlenecks](https://arxiv.org/abs/2611.05871)
on sequential model calls; and the [SigComp study](https://pmc.ncbi.nlm.nih.gov/articles/PMC13817126/)
on quantized nanopore GPU compression. These papers describe different models
and cohorts. Their reported ratios, speeds and hardware behavior are not
evidence for this implementation.
