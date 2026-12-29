# Optional portable fixed-two file-owner contract

This original standalone C++20 witness models a closed set of invented
file-identity, standard-information and attribute-tag records and a
single-owner transfer protocol. It has no Windows API, SafeHandle runtime,
file access, loader, stock binary, trust provider, driver or device calls.
Its inputs are synthetic record bytes and symbolic owner tags; they never
authorize native operations.

The fixture freezes 27 geometry cases, 11 same-held pairs, six five-role
cohorts and 26 lifecycle cases. It distinguishes a known named-reopen
mismatch from an impossible same-held identity change; the latter retains
the owner graph and refuses a successor. A natural false AddRef result
is contradictory and retains uncertainty. For a modeled managed owner,
normal Dispose plus IsClosed is only known managed retirement, not an
observed native CloseHandle BOOL. The raw and managed ownership lanes
are distinct and never authorize duplicate close.

The original portable direct strict and ASan/UBSan profiles passed all
70 invented cases, with 19 held states, two known raw retirements, three
known managed retirements and 150 checks. The complete 8,631-byte canonical
row SHA-256 is
`7ccc5ea57dc58ed5f2cee33f1728e9dbd3bfe24469d5dce109a1a694af6e6dcf`.
The generic diagnostic labels do not change the rows or owner semantics.
No LeakSanitizer, real FileID, native close, Windows toolchain, hardware,
product, default, Store, commercial distribution or physical-resource
claim follows from this portable result.

## Separate engineering registration

The standalone directory has no parent product/default enrollment.
Configuration is explicitly OFF unless
`FLITZ_RAM_ENABLE_FIXED2_FILE_OWNER_DEV=ON` is selected, using a fresh
canonical external build directory that is neither inside nor an ancestor
of the repository, exact x64 GNU/Linux 14.2.0 tools and Ninja, and explicit
separately admitted absolute canonical compiler, make program, linker,
archiver and ranlib paths before C++ language discovery. The separate
`FLITZ_RAM_FIXED2_FILE_OWNER_SANITIZERS` option selects the ASan/UBSan
profile; use a different external build directory for each profile.
The exact four-role source closure is pinned; the SHA helper is the
existing original donor, not a copied new role or a new grant. No CMake
configuration or build is claimed by this source registration. These new
conventional source roles remain UNASSESSED by the restricted ordinary
direct Clang selected profile.
