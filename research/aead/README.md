# Optional stock CNG known-answer witness

This is a nonshipping research-only Windows x64 test, not a shipping
encryption feature, authenticated container format, product key handling,
nonce policy, encryption default or user-data operation. The original
test source uses the stock Microsoft primitive CNG AES-256-GCM provider,
a 96-bit nonce and full 128-bit tag. It admits the provider-declared bounded
key object size and actual 256-bit key length; private candidate output is
not copied outward before exact successful operation and known own key
and algorithm retirement. A failed operation never publishes a candidate
plaintext. An unconfirmed acquisition or retirement cannot authorize
another operation.

The fixed public mathematical values are McGrew and Viega's original GCM
submission to NIST, Appendix B AES-256 cases 13, 14 and 16. The test
contains three encrypt/decrypt known answers and six distinct tampering
refusals (empty tag, nonempty tag, ciphertext, associated data, nonce and
key). It intentionally makes no claim that these public fixed inputs or
their reuse constitute a product nonce policy. The test imports no
supplier cryptographic expression and does not implement AES or GCM.

The separate owner-manual standard hosted workflow defaults to build/link
only. A separately explicit true input permits one bounded fresh direct
current test after exact held compiler, SDK and generated-source gates,
ordinary stock signature chains and link/manifest/nominal import checks.
Its direct runtime scope is the same two protected System32 library
identities observed in the earlier A6 hosted qualification, each with its
exact previously observed normal leaf and complete primary chain. The
complete loader/module graph and provider implementation residency are
unassessed. No owner desktop action, installation, signing, hardware
adapter, GPU acceleration, policy change, FIPS validation, product setup
or artifact upload is requested. A source or build pass is not a native
crypto known-answer result or commercial distribution qualification.
