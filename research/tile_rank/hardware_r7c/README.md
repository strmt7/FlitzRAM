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
all six exact source/context roles, two original correctness executables and
two tests. GNU strict and separate ASan/UBSan are prospective CMake configurations,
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
