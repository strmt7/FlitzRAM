# Optional tile-rank postcompiler receipt research

This standalone original C++20 correctness witness is separate from the
FlitzRAM product, the tile shader compile/listing workflow and any device
runtime. It prices no compression format and does not execute HLSL, DXIL,
a GPU kernel, Windows provider, SDK validator or reflection API.

## Scope

Historical metadata pins are from the eight actual stock DXC Shader Model
6.0 compile/listing profiles (width 128 or 256, stage 1 through 4), source
commit `e5f6228268401ca2b8fb837c02ce9d9f6360ec543ecd486a2e51c4c427d67481`,
public run 51925752782. The original source and existing inert shape
reference are unchanged. The historical body and listing receipt rows
total 273,543 bytes; binary bodies were not uploaded or reconstructed.
The historical branch requires exact supplied bodies, complete strong and
Git blob SHA-256 identities, ordered closed profile/shape metadata,
disjoint live caller spans and independent cold re-observation of owned
copies. A historical metadata receipt alone is not admission. The
synthetic scope is explicit and cannot be promoted to historical.

The test builds eight small authored synthetic shape fixtures (4,160
total bytes), independent digest controls, refusal cases and a selected
typed validator/reflection transition model. It does not call native
validation or reflection. Returned snapshot spans are borrowed only from
the live owning object; never retain them across move, retire or destroy.
No prior binary or external corpus is required.

## Separate engineering test

Use a fresh canonical out-of-repository build directory and a suitable
x64 GNU/Linux C++20 toolchain. The root product build does not enroll
this directory. A prospective standalone configuration is:

```sh
cmake -S research/tile_rank -B /absolute/private/tile-receipt-build
cmake --build /absolute/private/tile-receipt-build
ctest --test-dir /absolute/private/tile-receipt-build --output-on-failure
```

For the separate sanitizer witness, create a different fresh external
directory and configure with `-DFLITZ_RAM_TILE_RECEIPT_SANITIZERS=ON`.
The original portable strict and ASan/UBSan direct compiler/link/test
route is the actual evidence; this prospective CMake registration is not
itself a qualified CMake run. LeakSanitizer excluded. Compiler, runtime
and licensing rights are not implied by these engineering controls.

The direct tested source produced exact 224-byte markers in both profiles:
eight historical receipts / 273,543 bytes (metadata only), eight
synthetic complete fixtures / 4,160 bytes, nine hash KATs, 19 admission
refusals, 36 typed refusals and seven ownership controls. The verified
marker SHA-256 was
`a3aecb14645e95188dee98531547717cd4219aca95d0dd7ee1391fab9abc0309`.

No native provider/actual validator or reflection, shader execution,
software WARP or hardware device, GPU performance, physical residency,
publishing/redistribution right, shipping backend or default is claimed.
