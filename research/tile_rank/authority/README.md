# Optional tile native authority sequence model

This standalone original C++20 correctness witness is separate from the
FlitzRAM product, the tile shader compile/listing workflow and any native
runtime. It does not execute HLSL, DXIL, a GPU kernel, Windows provider,
SDK validator/reflection API or load a native provider. All modeled facts
are synthetic and can never authorize a native operation. Historical
R7 compile/listing metadata is reused exactly via the prior PhaseA
receipt reference; this model does not upload or rebuild historical shader
binaries.

The private model records symbolic module/COM object tags and distinct
own-reference serials (no native addresses); exact stage order, version
flags, current row identities, type/extent comparisons, known reverse
retirement and sticky unknown state. A known refusal permits only
previously confirmed own-reference retirement; no subsequent provider
operation. A possible unconfirmed ownership or release blocks further
retirement. A modeled release is not proof of actual object destruction.
Borrowed variable/type metadata is counted, never AddRef/Released.

The selected source direct strict and ASan/UBSan correctness witness
completed three synthetic historical-metadata-only sequences:
224/240/256 events and 72/80/88 own refs acquired and retired; maximum
nine modeled live refs, eight rows/273,543 metadata bytes, 66 resource
descriptors and 64 borrowed metadata pairs per complete cohort.
The 78 first-cause refusals, one known and four unknown drain controls
and 80 no-successor controls passed. Exact marker 254 bytes, SHA-256
`032caf244046510e205788dfe90307769392d9a5b0c409c27ae759bfb8a90e8e`.
These are first-party synthetic transition tests, not actual SDK,
ownership, loader, allocation, validator, reflection or GPU evidence.

## Separate engineering test

Select a fresh canonical out-of-repository build directory and a suitable
x64 GNU/Linux C++20 toolchain. The parent PhaseA standalone and product
do not enroll this subdirectory. Prospective configuration is:

```sh
cmake -S research/tile_rank/authority -B /absolute/private/tile-authority-build
cmake --build /absolute/private/tile-authority-build
ctest --test-dir /absolute/private/tile-authority-build --output-on-failure
```

For the separate sanitizer witness, create a different fresh external
directory and configure with `-DFLITZ_RAM_TILE_AUTHORITY_SANITIZERS=ON`.
The original portable strict and ASan/UBSan direct compiler/link/test
route is the actual evidence; this prospective CMake registration is
not itself a qualified CMake run. LeakSanitizer excluded. Compiler,
runtime and licensing rights are not implied by these engineering controls.
No native authority, actual validator/reflection, shader execution,
software WARP/hardware device, GPU performance, physical residency,
redistribution right, shipping backend or product default is claimed.

### R7b portable queue, fence and bounded readback lifecycle

The original separate `native_queue_readback_lifecycle.hpp` and authored
fixture `native_queue_readback_lifecycle_tests.cpp` model a bounded
single-owner queue operation, without native submission, COM release, Windows
API, DXC or device. A removed-device sentinel is refused before numeric fence
comparison; a known completed value must equal the current expected ordinal,
never a larger stale value. An uncertain execute, signal, wait, map or unmap
sticks to the no-successor/no-release state. A known exact readback comparison
and empty written range unmap alone can admit the modeled safe release permit.
The compact typed-buffer and structured-tile resource schemas remain separate.

The selected portable strict GCC14.2 C++20 and separate ASan/UBSan fixtures
both naturally passed: 36 prior classifier controls, 288 masks, five fence
ordinals, six positive submissions, 37 compared bytes, 17 known refusals,
30 sticky unknowns and 1,323 checks. Both produced the exact 203-byte marker
SHA-256 `ee80232228ddcd6c09d3c21f1ac4c35958101baa74c74472da419c69ad56239b`.
The standalone fixture consists of the two exact local roles only. Use separate
private strict and sanitizer output directories and the same warning profile
as the original portable controls; leak testing is unassessed. This is not a
native queue/driver/device, hardware, timing, physical RAM, Store or shipping
claim. Both new conventional roles are UNASSESSED in the restricted ordinary
selected Clang route.
