# FlitzRAM documentation

FlitzRAM is a Windows 11 x64 research project for lossless compression of
buffers an application owns. It is not a product release, a driver, or a
replacement for Windows memory compression.

## Get started

- [Research overview](../README.md#baselines): compare the experiments and
  see what each one does.
- [Owned-buffer controls](../research/owned_buffer/README.md#which-control-to-use):
  start with synthetic data and choose the check for your question.

## Readiness and evidence

- [Capture validation](../research/owned_buffer/README.md#capture-validation):
  check the complete output bytes and exit status; a build alone is not a pass.
- [FRM1 row-format correctness](../research/self_residency/README.md#row-format-correctness-check):
  check the stored representation and exact restoration without live measurement.
- [Optional private-memory comparison](../research/self_residency/README.md#compare-without-hiding-the-controls):
  compare the test process's private memory counters, not system-wide memory.
  Correctness and stored byte counts alone show neither performance nor
  release readiness.

## Development

- [Build and check the owned-buffer experiment](../research/owned_buffer/README.md#build-and-check):
  use the documented targeted control and an isolated output directory.
- [Build the separate self-residency experiment](../research/self_residency/README.md#build-once):
  run the ordinary correctness controls before any opt-in measurement.

## Shared Microsoft Store engineering gates

- [Store entitlement readiness](STORE_ENTITLEMENT_READINESS.md): shared acceptance
  plan for future Store licensing and proposed premium-work controls.
- [Store privacy and data handling](STORE_PRIVACY_READINESS.md): shared
  engineering requirements for product data and release review.

These are engineering requirements, not a Store listing, customer licence,
privacy-compliance claim or release authorization.
