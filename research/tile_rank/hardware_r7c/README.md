# Original R7c tiny portable stable-rank and inert manifest fixtures

This standalone original C++20 scalar and buffer geometry witness is
independent of the existing tile HLSL scan algorithm. It uses only invented
integer ranks and immutable order arrays, and the unchanged original bounded
SHA-256 helper. The exact existing `../tile_rank_shader.hlsl` is inert context;
nothing here compiles or executes HLSL, Windows, FXC, DXC, a native provider,
driver, device or application compression backend.

The four source fixtures (one ordinal, odd 129, partial 257, and stable ties
256) are checked at widths 128 and 256. The scalar rank counts all preceding
lower digits and same-digit earlier positions, independent of the GPU tree
scan. All 112 role identities and eight control identities match the
independently frozen expected little-endian word bodies. Each fixture checks
its exact role extents, stage read-before-produced / distinct-writer DAG,
disjoint SRV/UAV role bindings and bounded contiguous copy layout, and both
widths produce equal stable output and destination arrays. The maximum all-role
logical extent is 6,772 bytes. The fixed four-stage schedules model 32 dispatches,
162 groups, 30,720 threads and 58,112 total readback bytes (including a separate
final repeat of all roles). These are modeled work quantities, not physical GPU
dispatches, allocations, GPU performance or a compression result.

The direct x64 GNU 14.2.0 strict and ASan/UBSan correctness witness completed
naturally with the exact three translated source roles, no compiler or runtime
diagnostics and identical 158-byte output marker SHA-256
`054f95b1b29c64f4628f4bd34872e2d7d320df68884abdce8e842e7037fa9f76`.
The eight cases, 112+8 hashes and nine directed refusal controls passed.
LeakSanitizer, CMake invocation, native compilation, system RAM, Store and
commercial binary rights remain unassessed.

The separate CMake route is OFF unless explicitly selected. Its path checks are
lexical preflight only; a separately qualified outer physical distinctness and
source/tool custody proof is required before invocation. It requires fresh
external build, exact separately admitted GNU14.2/Ninja/link/archive tooling,
all six exact base source/context roles, two original base correctness
executables and two tests unless the separate compiled-declaration controls
are explicitly selected. GNU strict and separate ASan/UBSan are prospective CMake configurations,
not actual CMake/CTest evidence. Windows is blocked before project until a
separate physical launcher and native route are qualified.

The separate original native-input manifest controls use eight invented inert
52-byte DXBC declaration shapes and independent SHA-256 identities. The strict
and ASan/UBSan direct source witness (also repeated after guarded formatting)
completed naturally with the exact three translated source roles, no compiler
or runtime diagnostics and identical 148-byte output marker SHA-256
`c465e2c530a41a9839b27a654bd5ae6f32ec055196bd4218da7ac4790609da7b`.
All eight identities and 18 shape, eight admission and two lookup refusals
passed. This bounded shape/extent/order/digest contract is not full shader
validation, self-authentication, compiler provenance or device authority;
the invented declarations contain no executable shader program.

The separate native host and owner source roles are prospective only.
Their generated first-party compiled shader input translation unit is absent.
No native host target is included in this standalone CMake route; the source
does not qualify a Windows compiler, GPU dispatch, runtime loader, physical
resource, signing, Store or commercial distribution.

The later physical SM5.1 FXC/D3D12 path must separately qualify exact current
installed tool and rights, GPU adapter/capabilities, closed resource geometry,
known fence/readback/retirement and exact all-stage byte parity against this
fixture. There is no supplier acquisition, driver or security setting change,
device execution, new product/default dispatch, release or distribution claim.

The independently opt-in `FLITZ_RAM_ENABLE_R7C_COMPILED_DECLARATION_DEV` correctness target
(default OFF, within the already opt-in GNU profile above) additionally pins
the two original compiled-declaration source roles. With that option enabled,
there are eight pinned source/context roles, three executables and three tests
when the PE range and WinTrust export declaration options remain OFF.
It checks 68 independently frozen invented DXBC byte sequences: 14 admitted
and 54 refused, 136 repeated observations, 71,779 input bytes, 67 bounded
identity hashes and one pre-hash extent refusal across eight declared roles.
The direct strict and ASan/UBSan witnesses, including both repeated after
qualified formatting, completed naturally with exact four-role dependency
closure, no diagnostics and identical output SHA-256
`d8dfd555c57f5f66b18d1094b7abda776ce495218b791ce20834c2100a7ff3ad`.
This allocation-bounded inspector admits only closed inert DXBC frame,
shader-model and thread-group declaration geometry. It does not interpret
operand semantics, authenticate shader bytes, validate code, establish compiler
provenance, reflection or authorize loading/device execution. The CMake
invocation itself remains unassessed. Existing scalar/native-input controls
and application/default dispatch are unchanged.

The independently opt-in `FLITZ_RAM_ENABLE_R7C_PE_EMBEDDED_RANGE_DEV` correctness target
(default OFF, within the already opt-in GNU profile above) additionally pins
the two original inert PE certificate-table range source roles. With just
this option enabled, there are eight pinned source/context roles, three
executables and three tests; with the compiled-declaration option also enabled
and the WinTrust export declaration option OFF, there are ten pinned roles,
four executables and four tests.
It checks 71 independently preregistered invented PE declaration byte sequences:
11 admitted, 60 typed refusals, 142 repeated observations, 35,916,560 input
bytes and 203,644 selected range bytes. The exact test-only 617 raw and 12 range
bounded chunk identities and independent byte mask were checked. Direct strict
and ASan/UBSan correctness witnesses completed naturally with exact three-role
dependency closure, no diagnostics and identical output SHA-256
`0d422fbe6d58789ebabdee4f5e37eae8a2aaa4f36d6c29f2d71f1dc279de2e2b`.
The allocation-free inspector admits only a narrow contiguous PE32+ x64 file
geometry with one terminal aligned declared certificate table entry. It returns
three inert numeric digest ranges and no digest, DER/PKCS#7 parsing, cryptographic
signature/trust verification, supplier identity, executable validity, loader
or device authority. It does not claim general PE or Authenticode conformance.
No format-clean or CMake/CTest invocation claim is made. Existing profiles,
application/default dispatch, native and stock/tool guards are unchanged.

The independently opt-in
`FLITZ_RAM_ENABLE_R7C_WINTRUST_EXPORT_DECL_DEV` correctness target (default OFF,
within the already opt-in GNU profile above) additionally pins the two
original inert PE export declaration source roles. With just this additional
option enabled, there are eight pinned source/context roles, three
executables and three tests; with all three additional options enabled,
there are twelve pinned roles, five executables and five tests.

It checks 100 independently frozen invented PE declaration byte sequences:
13 admitted, 87 typed refusals, 200 repeated observations and 355,327 input
bytes, with exact raw/native SHA-256 identities, full fixed-three typed
result comparison and zero public result fields on refusal. Direct strict
and ASan/UBSan correctness witnesses completed naturally, with 788 checks,
exact three-role dependency closure, no diagnostics and identical output
SHA-256 `6e84c6f85464e966dddd191bf97be3b8cdbb1a314b0c76c4dd92de59e4b42052`.
Leak sanitizer was not enabled in the explicitly scoped cloud run.

The bounded allocation-free parser checks only conservative PE32+ x64
raw-backed declaration geometry, sorted case-sensitive export names and
three exact named declared executable RVAs, rejecting selected forwarders,
aliases, holes and ambiguous mappings. It does not resolve or call a
function pointer, load a module, validate code, authenticate a library,
verify signatures or providers, or establish commercial rights, actual
Wintrust.dll export identities, native Windows, driver, GPU or Store.
No format-clean or CMake/CTest invocation claim is made. Existing profiles,
application/default dispatch, native and stock/tool guards are unchanged.
