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

### R7a Native validator and reflection engineering

The private `tile_native_validator.hpp` core checks the eight exact accepted
postcompiler artifact roles with the stock DXIL validator and reflection API
contract. Its compile-only anchor is a separate original C++ translation unit.
The native reflection inventory includes one real TileControl constant buffer
and exactly the required structured-resource information records, with closed
names, offsets, types and stride; unexpected or absent information holds.
The owned snapshot is consumed before any scope branch.

A separate finite hosted qualification workflow is limited to one authentic
Windows x64 MSVC compile-only direct (`/c /W4 /WX /X /showIncludes`) with
exact source and held stock bodies and five fixed SDK/VC include roots. Any
additional observed stock headers are post-observation, not pre-held loaded
source/runtime proof. The emitted object receives only a targeted ordinary
AMD64 COFF header check. The source addition and workflow configuration are
not a compilation receipt: any native outcome is reported separately after
exact execution. No link, validator invocation, DXC loader, target/device
execution, GPU result, system-wide RAM modification, product activation or
commercial/Store/redistribution right is established here. R7b WARP and real
hardware qualification remain separate. The ordinary selected Clang route
records both new conventional roles as UNASSESSED.

### R7a measured compile-only and R7b portable follow-up

The finite R7a hosted compile-only event at exact main
`ebf8e87fb6fb294476423d38dfc13cf27edf7436928d19003eee18154b660239`
completed naturally with the authentic MSVC direct and known held-source
retirement; 46 stock roles and 268 post-observed headers, one exact ordinary
AMD64 object (169,214 bytes, 616 sections, optional header zero). This is a
compile-only scoped metadata result, not a link, loader, validator, execution,
GPU/device or rights qualification. The new [R7b portable queue/fence/readback
lifecycle witness](authority/README.md#r7b-portable-queue-fence-and-bounded-readback-lifecycle)
passed separate synthetic CPU strict and sanitizer controls. Native WARP and
hardware execution, device memory accounting, product defaults and system RAM
remain distinct later qualification routes.

### Separate R7a same-build compile-link-only lane

The private `tile_native_validator_link_only.cpp` anchor retains the exact
original validator/reflection core through its typed external symbol. It
never invokes that core or any native API, and even an accidental entry
returns a non-success status. The finite owner-selected hosted workflow
plans two exact same-build MSVC compilation directs and one explicit LINK
direct, with retained source/object custody and six fixed /MD archive inputs.
The separate metadata helper checks targeted ordinary AMD64 COFF/directives,
PE/import/manifest and public MAP symbol relations only, not a full parser,
archive member closure, implicit child/loader or runtime validation. The
private output image is never launched; no DXC import library or supplier
body is bundled. Any unknown custody or retirement holds the lane. This
source/configuration is not itself a compile/link receipt; actual outcome
must be separately verified after the exact one-event run. No product,
GPU/device, Store, commercial distribution/signing, system RAM or release
claim. The new anchor remains UNASSESSED in selected ordinary Clang.

### R7a measured link-only image and separated loader metadata

The exact owner-selected hosted event at main
`7dbdd56e5100ca08c686cf905a87fb4f7accbd395643037c452b3627bb07a2bd`
(run 52166155320) completed the two MSVC compilation and one explicit LINK
directs naturally with known dual EOF, caller-reader/process retirement,
56 held stock roles, five exact project roles and 268 post-observed stock
headers. The held AMD64 image was 57,344 bytes with six sections, nine
nominal import DLLs/47 symbols, no delay import, and the scoped asInvoker
manifest and anchor/core MAP evidence. The closed receipt was serialized
after the fixed holder and repeat gates; archive-member and actual loader
closure remained UNASSESSED. The private image was never launched.

A separate N0 source workflow now plans an inert fixed two-provider
metadata observation only, with the historical exact DXC stock identities,
closed direct `DxcCreateInstance` export (no forwarding or alternate
EAT slot alias), 14/10 nominal import names and no delay import. Four
separate System32 runtime candidates are bounded independent same-event
metadata observations, not implied prior exact stock, imported module or
runtime closure. The authored synthetic fixtures exercise two positives
and 26 refusals; their independent geometry oracle is separate from the
hosted PowerShell/stock outcome, which must be acquired and verified from
the one exact admitted event before making an actual claim. No DXC,
validator, loader, target/device execution, GPU timing, system RAM,
product activation, supplier redistribution, Store or release claim.

### R7a N1 static PE candidate graph (separate synthetic scope)

The genuine prior N0 event at main
`287a8f71cac9f20d995aa33f79365ed09ce033ed2670a8c16a82cddf36a315db`
(run 52173254586 / job 161333083506) held 16 exact stock metadata roles,
50 hashes and 21 known certificate-owner closures, with both fixed named
direct provider exports at RVAs 6112 and 5984, no delay import, and 14/10
nominal imports. No module was loaded or callable provider invoked.

The new original inert PE candidate graph modules extend only the pure
bounded byte metadata research: ordinary/delay descriptors, exact
named/ordinal thunk geometry, bounded physical/virtual regions, selected
export slots, forwarder chains and static nominal candidate edges.
Five authored synthetic 8,192-byte images have a fixed independent byte
identity: five reachable candidate roles, seven import symbols, 16
export rows, nine edges and two unresolved API contracts. The prospective
fixed hosted pure route has 27 parser and 27 graph refusal controls; an actual
result must be observed separately from the one exact admitted owner event.
No real provider DLL or Windows dependency body is used by this workflow.

Physical candidate closure is not Windows's actual API-set host,
KnownDLL, SxS, redirection or dynamic dependency resolution. Any later
native loader experiment must separately admit protected stock and its
Microsoft OS trust boundary before initialization can execute, and must
not infer safety retroactively from observed module paths. No loader,
factory, validator, GPU, target, device, product, commercial rights,
system RAM, Store or release claim arises here.

### Fixed partial inert PE candidate relation (separate synthetic-only gate)

The preceding exact hosted inert PE synthetic-only route passed five authored 8,192-byte images, seven import symbols, 16 export rows, nine candidate edges, two unresolved contracts and 27+27 finite refusals under the separately held four managed engine roles. No provider DLL, loader, native target, factory or device ran. Its exact source and historical guarded workflow remain unchanged.

This distinct original partial-relation route adds a fixed three-role authored synthetic subset, with a second separately authored API-forwarder alteration and 12 finite malformed metadata controls. The role order and complete parsed metadata geometry remain fixed. Unknown physical module names and API contracts remain separate unresolved classes; a known physical export mismatch refuses. The prior qualified graph’s synthetic file-identity field is deliberately not copied into a real partial stock observation. This source route runs only the fixed synthetic tests under the exact prior engine4 stock gates, not the ten stock provider/system DLL bodies. Future real inert stock relation is separately admitted over ten predeclared held roles with exact strong body/extent and no import-derived path opens; Windows resolution, native identity and dynamic initialization remain unassessed. No execution of vendor DLLs, GPU, validator, runtime/Store rights or product/default path is authorized by this source gate.

### Fixed prior-stock inert partial graph (separate observation)

The preceding exact hosted partial synthetic route passed three authored 8,192-byte images, five candidate edges and twelve directed refusals under the separately held four managed engine roles. No provider DLL, native loader, target, factory or device ran. Its exact source and historical guarded workflow remain unchanged.

This distinct one-event stock-observation route requires the exact previously measured 16 stock role sizes, strong bodies, version interpretation, ACL/signer metadata and held repeat/known close/postclose. It reads ten **predeclared** provider/system PE bodies (22,283,472 B) from those same holders only, verifies the two prior direct provider exports, and uses the existing inert parser and partial candidate graph in its literal non-synthetic mode. It never opens a dependency-derived path. The graph receipt contains only finite ordered aggregate counts and an exact length-prefixed ordered digest, not raw names or supplier bytes. Unknown physical module names and API contracts remain separate unresolved classes. Parser, identity, known export mismatch or source/stock changes refuse; no dynamic initializer, loader, factory, target, device or rights claim. File identity and actual Windows resolution remain unassessed, and physical closure remains explicitly partial even on a passing observation. No default, installation, redistribution, Store or runtime authority.

### R7c fixed tiny scalar and stage geometry controls

The separate [R7c portable controls](hardware_r7c/README.md) include a scalar
fixture that fixes eight
invented integer cases from an independently specified stable rank oracle,
with the existing HLSL unchanged and inert. The direct GNU strict and
ASan/UBSan correctness witness checks all 112 role and eight control
identities, the exact four-stage dependency/descriptor geometry, 58,112
modeled readback bytes and nine refusal controls. It executes no compiler
for HLSL, native device or provider. The optional physical SM5.1 FXC/D3D12
hardware path and current stock/rights/device/queue qualification are
separate future gates, not an accepted backend or a system RAM result.

The independently fixed eight inert DXBC declaration controls pass direct
GNU strict and ASan/UBSan checks of exact extent, order, digest, declaration
shape and finite refusal geometry. The separate prospective native host and
owner source does not contain a generated compiled-input role or qualify a
Windows compiler, loader, GPU or physical resource; the dormant fixed SDK
metadata source requires its own separate exact event. There is no native
CMake, product/default or device route in these portable controls.

### Optional split16 stable-rank predecessor bridge (portable CPU witness)

The separate `split16_bridge/CMakeLists.txt` research source is explicitly
opt-in and is not included by the default or product build. The original
portable bridge leaves the existing HLSL, tile ledger and scalar reference
unchanged. It makes eight stable nibble passes over two exact 16-bit halves
of the full four-byte key, with chronological ordinal tie order. Every
private intermediate role and inverse is checked by exact cold values
before the next step; a digest is receipt consistency, not authority.
The final predecessor vector matches the maintained independent CPU
stable-byte-radix path, including the tail sentinel and full-key equality,
not half-key collision equality.

The fixed direct GNU strict and ASan/UBSan source witnesses passed the
38 invented profiles (19 source shapes at each width 128 and 256), including
six no-key profiles, 256 passes, 2,271,808 positions and 56,420,608 bytes of
canonical role frames. The probe also refused 34 directed malformed cases.
The checked model's maximum named charge is 5,193,924 bytes; it is not an
allocator overhead, residency, physical memory or device reservation claim.
LeakSanitizer and the CMake-configured route remain unassessed. No hardware
or supplier provider, HLSL compilation, actual GPU dispatch, production
codec selection, performance, corpus, product wire or default change is
established by these controls.

### Optional fixed tiny split16 readback handoff (portable fake custody)

The separately opt-in `split16_bridge/tiny_handoff/CMakeLists.txt` witness
uses the unchanged existing rank bridge and scalar R7c fixture. The explicit
`FLITZ_RAM_ENABLE_SPLIT16_TINY_HANDOFF_DEV` option defaults to OFF. The two
width profiles (128 and 256) are separate processes over the same fixed
invented 260-byte source and 257 stable keys. Each performs eight ordered
nibble passes, four modeled stage submissions per pass, exact full role
comparison and a private copy of the modeled observed output. No next order
is admitted before known stage and resource retirement; the external
receipt is published only after independently known final host retirement.
All native-shaped facts and mapped observations in this witness are invented,
not actual GPU or native handle authority.

The exact direct GNU strict and ASan/UBSan witnesses passed both widths,
including two positive cases, 37 directed cases (seven held, 28 refused and
two terminal successor-blocked) plus seven extra capture/retirement
controls. The positive paths compare a total of 181,632 modeled readback
bytes and match the full independent maintained CPU predecessor chain.
The earlier missing count in order receipt framing was corrected and all
46 cases now pass; the framed identity uses the exact leading LE32 count
and each ordinal. Named charge is 52,524 bytes, not memory residency or an
operating-system reservation. LeakSanitizer and the CMake-configured route
remain unassessed. No HLSL modification, native compile, loader, actual
device, driver, signing, production format, performance, corpus, product
or default qualification follows from this portable result.
