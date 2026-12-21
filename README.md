<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/flitzram-cover-dark.svg">
    <img src="docs/brand/flitzram-cover-light.svg" alt="FlitzRAM logo" width="760">
  </picture>
</p>

<!-- BEGIN FLITZ BADGES -->
[![License: Flitz Noncommercial Source License 1.0; see licensing scope](https://img.shields.io/static/v1?label=License&message=Flitz%20Noncommercial%201.0&color=orange&style=flat)](LICENSING.md)
[![Windows checks](https://img.shields.io/github/actions/workflow/status/strmt7/FlitzRAM/flitz-owned-buffer-controls.yml?branch=main&event=workflow_dispatch&label=Windows%20checks&style=flat)](https://github.com/strmt7/FlitzRAM/actions/workflows/flitz-owned-buffer-controls.yml)
[![Code scanning](https://img.shields.io/github/actions/workflow/status/strmt7/FlitzRAM/flitz-codeql-source.yml?branch=main&event=workflow_dispatch&label=Code%20scanning&style=flat)](https://github.com/strmt7/FlitzRAM/actions/workflows/flitz-codeql-source.yml)
[![Lint](https://img.shields.io/github/actions/workflow/status/strmt7/FlitzRAM/flitz-workflow-lint.yml?branch=main&event=workflow_dispatch&label=Lint&style=flat)](https://github.com/strmt7/FlitzRAM/actions/workflows/flitz-workflow-lint.yml)
[![Dependencies: Dependabot](https://img.shields.io/static/v1?label=Dependencies&message=Dependabot&color=555&style=flat)](https://github.com/strmt7/FlitzRAM/security/dependabot)
[![Commit activity](https://img.shields.io/github/commit-activity/m/strmt7/FlitzRAM?label=Commit%20activity&style=flat)](https://github.com/strmt7/FlitzRAM/commits/main)
<!-- END FLITZ BADGES -->

[Documentation](docs/README.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Licensing](LICENSING.md)

Workflow badges show the latest matching run on `main`, not coverage of every commit. Windows checks, code scanning and workflow lint run on demand.

# FlitzRAM

FlitzRAM is a Windows 11 memory-compression research project. It has no
driver, installer, or system RAM replacement. The first [owned-buffer
experiment](research/owned_buffer/README.md) checks exact restoration of
synthetic data using the public Windows Compression API. XPRESS is a
developer baseline only, not a deployment choice or a claim about what
Windows uses internally. The probe does not change memory settings.

The [pool experiment](research/owned_buffer/README.md#separate-pool-control)
checks replacement and storage accounting for sixteen application-owned
buffers. A replacement can be rejected before publication if the proposed
pool would not fit below an explicit byte limit. The control checks old
tickets and restored bytes after each refusal. Its retained-byte totals
are not measurements of resident memory.

The optional [private-memory experiment](research/self_residency/README.md)
compares two ways to retain the same synthetic input after freeing the
other copy. It samples the process's own private commit and private working
set separately. It does not measure the mutable pool or system-wide savings.

## Baselines

Microsoft's [Xpress specification](https://learn.microsoft.com/openspecs/windows_protocols/ms-xca)
distinguishes plain LZ77 from LZ77 with Huffman coding. The latter uses a
256-byte code-length table. That specification does not identify what the
current Windows compressed-memory store chooses. Historical [Windows 10
forensic analysis](https://dfir.ru/2018/09/08/memory-compression-and-forensics/)
described plain XPRESS, a B+ tree, and 16-byte alignment on the observed
build. The [MemProcFS implementation](https://github.com/ufrisk/MemProcFS/blob/master/vmm/mm/mm_win.c#L1070-L1090)
uses LZ4 for compressed pages from build 26100 (Windows 11 24H2) onward and
XPRESS on its older path. This is observed compatibility evidence, not a
public Microsoft contract or a test of every current build.

Treat LZ4 and Windows's public XPRESS APIs as explicit baselines. Measure
byte-exact results on page-size and larger owned buffers. Compare net memory
saved after metadata, peak commit and working set, CPU use, and median and
tail restore latency. Record the Windows build and the memory-compression
setting; [Get-MMAgent](https://learn.microsoft.com/powershell/module/mmagent/get-mmagent)
can report configuration, not the store's actual algorithm. A standalone
codec result is not proof of system-wide savings. The scope and evidence
rules are in [AGENTS.md](AGENTS.md).

## Licensing

The original material identified in [LICENSING.md](LICENSING.md) is available
under the [Flitz Noncommercial Source License 1.0](LICENSE).
