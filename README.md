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
