# Private causal context-ranked distance research

This standalone original CPU research transform preserves a previously
validated literal/match schedule. It does not choose a new match parse or
modify an existing product format, codec default, GPU dispatch, package or
system memory. The transform consumes the ordinary control, distance,
length and literal lanes and reconstructs the exact source and original
distance plane.

At each match, the nearest matching one of the four previous distance
positions wins first (duplicate values remain separate positions). Otherwise
the latest eight earlier source positions with the same exact preceding two
bytes are considered. If the distance can be represented by that causal
rank, no distance tail bits are needed. Otherwise the bit width of distance
minus one and its lower bits supply the exact distance. Every reconstructed
literal and matched byte participates. The primary has 65,536 keys and eight
ordinary 16-bit position slots per key (1,048,576 bytes); the independent
oracle uses separate head/previous linked positions (262,144 bytes). No
probabilistic context collisions, external dictionary, or cross-file state.

The closed standalone format geometry is 1–65,536 source bytes, at most
16,384 matches, at most 245,760 declared tail bits and 30,720 tail bytes.
The conservative named array bound is 2,454,532 bytes; this is not RSS,
allocator overhead, stack usage, a physical-memory claim or a throughput
measurement. The complete raw schedule and source bytes are checked before
allocation; both readers refuse noncanonical repeat/rank fallback, malformed
width/control or coverage, unavailable positions, and nonzero final padding.

The selected source passed isolated stock GCC 14 C++20 strict warnings and
ASan/UBSan tests, with LeakSanitizer disabled for the managed host limitation.
Both exact retained test outputs were 176 bytes, SHA-256
`9704f5c99e1d6844a86a3ca31badea09d50d381cd0f630cf7f16f1ff9868bdf7`.
The actual fixture contains 11 authored known-answer cases, 12 generated
schedules, two maximum logical cases, 13 paired encode refusals and 21 paired
decode refusals, complete original and independent cold byte restoration.
The separately formatted selected sources passed the same tests. These are
portable synthetic controls, not measured natural-corpus compression, an
accepted complete carrier, device execution, GPU acceleration or a commercial
product claim. Complete-frame experiments and independently preregistered
comparisons remain separate.
