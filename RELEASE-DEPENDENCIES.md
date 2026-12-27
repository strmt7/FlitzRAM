# Release dependency manifest

FlitzRAM currently ships no binary, installer, service, driver or system-memory
integration. This manifest is the release evidence template, not an SBOM for
a product or permission to publish. The first candidate below is the
Windows 11 x64, user-mode FRM1 wire-test exercise, not a production product.

## Source inputs and exclusions

The wire test needs only [frm1_wire_contract.cpp](research/self_residency/frm1_wire_contract.cpp)
and [arena.hpp](research/self_residency/arena.hpp), with a C++20 compiler and
its standard-library headers. Neither file directly needs the Windows SDK,
Cabinet, Bcrypt or Psapi. Build inputs are not a statement about linked code.

Keep these separate from this candidate:

- The Region, arena and optional owner-observation probes in the
  [research controls](research/self_residency/README.md) use shared Windows
  allocation or counter declarations. The Region mock does not measure
  live counters; the arena and owner observations must not substitute older
  counter structures.
- The [XPRESS comparison](research/owned_buffer/README.md) uses public
  Windows Compression and CNG APIs. It is an external research baseline,
  not FRM1 implementation or a release dependency.
- PowerShell and Python capture readers are developer tools. Do not ship
  their runtimes unless a separately reviewed package actually requires them.
- Do not include a driver, installer, SDK, redistributable installer,
  benchmark input, object files, debug files, raw linker maps or unrelated
  research binaries by default.

## Owned-buffer CI files

| Tracked file | Development use |
| --- | --- |
| [Manual Windows workflow](.github/workflows/flitz-owned-buffer-controls.yml) | Checks out the requested main-branch commit and starts the owned-buffer controls. |
| [PowerShell test runner](tools/Test-OwnedBufferControls.ps1) | Builds and runs the Contract and PoolV2 checks in temporary storage and validates their output. |

Neither file is an input to the FRM1 wire-test executable described above.
For a source archive, inventory these files if present. For a binary or
installer, inspect the files actually delivered instead of copying the
checkout inventory. This table does not add files to the express grant in
[LICENSING.md](LICENSING.md) or assign terms to third-party tools.

## Build and binary roles

| Role | Planned boundary | Evidence required |
| --- | --- | --- |
| Original source and documentation | Apply [LICENSING.md](LICENSING.md) only to owned material. The public research grant is not the product's recipient terms. | Verify ownership and authorization for the exact product source, and the grant intended for its recipients. Do not infer a third-party grant. |
| Compiler, linker and headers | A coherent LLVM/Clang/LLD and MinGW-w64 Windows x64 GNU UCRT build is a candidate. Existing MSVC static-CRT research tests are a separate lane. | Record exact tool, header and archive origins and terms. Verify that the builder permits commercial use without a scale cap or mandatory fee. Do not infer builder entitlement from a redistributable grant. |
| Runtime object code | GNU startup and runtime code may be embedded, including code from startup objects, compiler-rt, C++ ABI and standard library, unwind support, and MinGW-w64 libraries. | From the same link, identify selected files or members and which contents the executable retains. Bind each contribution to exact upstream source and applicable license or exception and record required notices, source or other duties. A package license label is not sufficient. |
| Windows import records | Public system ABI imports may refer to UCRT or other Windows components provided by the supported OS. The actual GNU link must prove its import set. | Record normal and delay imports from the final PE; verify that the target supports each module and symbol. An import library, a short COFF import record and the target DLL are distinct. Do not bundle inbox DLLs or add a VC runtime dependency without separate review. |
| Third-party files shipped alongside the app | None are approved by this manifest. | Inventory every actual third-party package file, exact version and digest, role, permissions, notices and source duties. Include files only if both their distribution terms and supported runtime path are verified. |
| Signing and delivery | Unqualified and separate from source and build permission. | Verify the identity, fees and terms of the chosen delivery route. Test the actual signed payload on supported Windows, including Smart App Control. Store package signing does not sign a standalone EXE, MSI or driver. |

Authorities include the [LLVM license and exceptions](https://llvm.org/LICENSE.txt),
the [MinGW-w64 runtime notices](https://github.com/mingw-w64/mingw-w64/blob/38da246f8b5ba7bf4a8c7f01fca63febd2de53a1/COPYING.MinGW-w64-runtime/COPYING.MinGW-w64-runtime.txt),
[Microsoft's tool and runtime terms](https://visualstudio.microsoft.com/license-terms/),
[UCRT deployment guidance](https://learn.microsoft.com/en-us/cpp/windows/universal-crt-deployment),
and [Smart App Control signing guidance](https://learn.microsoft.com/windows/apps/develop/smart-app-control/code-signing-for-smart-app-control).
Use the license texts for the exact selected source and tools, not a moving
landing page or this list as the authority for a specific artifact.

## Required release evidence

- Pin the source tree, compile and link input manifests, exact executables
  and package bytes. Keep raw receipts private and share only sanitized
  summaries. Before building, identify candidate support roles and their
  terms; after building, reconcile what the exact executable retains.
- Record each linked member's logical provider, source release or revision,
  archive hash and member digest and offset when applicable, selected
  symbol, retained section or import identity, and license, notice and
  source obligations. Record zero-size contributions separately. A search
  log or an inbox DLL name does not prove what the linker selected.
- Keep the fresh engineering executable, eventual signed release image and
  package manifests separate. Bind their transitions by digest and verify
  the final package, notices and any source companion.
- Do not describe missing rights or provenance as “not applicable”.
  A zero-fee builder, commercially usable dependencies and recipient terms,
  and a trusted delivery route each need independent evidence. Notices are
  permissible; never omit a required notice to pass this checklist.

## App-owned CPU engineering executable source closure

The later private CPU research entrypoints are separate from the FRM1 wire
test above. They do not form a product or demonstrate system-wide memory
compression. The current console entrypoint is
`research/private_app_cpu/ram_private_cpu_main.cpp`; its private Win32 GUI
counterpart is `research/private_app_cpu/ram_private_cpu_gui_win32.cpp`.
Both run fixed synthetic application-owned buffer controls. The GUI rejects
a nonempty command line; it is not a general file-ingestion application.

Their tracked quoted-include source closure has these ten distinct paths
(five source headers are shared; the console has its own entrypoint, and
the GUI has its own entrypoint and three view/worker headers):

| Role | Exact tracked source |
| --- | --- |
| Shared adaptive codec | `research/adaptive_page/adaptive_page.hpp` |
| Shared bounded arena | `research/adaptive_page/owned_adaptive_arena.hpp` |
| Shared bounded buffer | `research/adaptive_page/owned_adaptive_buffer.hpp` |
| Shared page codec | `research/adaptive_page/owned_adaptive_page.hpp` |
| Shared private fixture harness | `research/private_app_cpu/ram_private_cpu_harness.hpp` |
| Console entrypoint | `research/private_app_cpu/ram_private_cpu_main.cpp` |
| GUI entrypoint | `research/private_app_cpu/ram_private_cpu_gui_win32.cpp` |
| GUI view model | `research/private_app_cpu/ram_private_cpu_view_model.hpp` |
| GUI worker bridge | `research/private_app_cpu/ram_private_cpu_worker_bridge.hpp` |
| GUI Windows worker adapter | `research/private_app_cpu/ram_private_cpu_worker_win32.hpp` |

There are six console and nine GUI transitive tracked quoted-include roles,
ten distinct paths in the union. These are source identities, not an actual
preprocessed or linked dependency graph. Each is named in the conditional
owner-original source scope of [LICENSING.md](LICENSING.md). The paths first
appear after the historical root-license change; this establishes neither
title nor the rights of any inherited expression.

Do not add the independent dataset session, file-bridge model or Linux
private file adapter to either entrypoint by inference. Those controls have
their own source and measured scopes. In particular, Linux fixture results
do not qualify a Windows file adapter. A prospective Windows x64 engineering
build must separately bind the exact C++20 compiler and standard library,
GUI Windows/user-mode APIs, CRT worker startup and user-interface imports,
all selected archive objects and retained sections, and the final PE
normal/delay imports. Use actual build evidence before attributing a
module, member, license or exception. Do not copy SDK/driver/runtime
binaries or developer tools into a package to make the executable start.

No commercial tool or dependency clearance, recipient product EULA,
Windows run, hardware acceleration, system-memory integration, release,
signature or package selection is established by this source list.
