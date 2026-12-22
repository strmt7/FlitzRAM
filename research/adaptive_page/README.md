# Experimental adaptive owned-page controls

This opt-in experiment encodes and restores 4,096-byte buffers owned by the
calling application. It is not a Windows memory-compression replacement,
a pager hook, a driver, an archive importer, or a release. It does not change
the default OwnedPool, FRM1, or their Windows controls. An application must
explicitly choose one of the experimental owned-page encoding entry points.

## Choose encoder effort

`OwnedAdaptivePage::put_below` tries one explicit mode and transform. The
optional `put_tier_below` accepts `Quality::base`, `quick`, `balanced`, or
`deep`. These try ordered prefixes of 0, 1, 3, or 10 adaptive offers after
the same ordinary RAW and RLE candidates. The prefixes describe encoder work,
not a promise of different output sizes. When rounded record sizes tie, the
earlier bytes win. A higher effort can therefore produce an identical record.

The level is not serialized. Every level uses the same private L16P v1
envelope and restores the entire page with the same decoder. Each accepted
record is independent of every other page. If a later trial overwrote
workspace, the writer replays the winning offer against the bound that
preceded it. It does not keep a second candidate record or replay against
an equal winning size.

The bound is exclusive and uses the retained owner plus the resulting
allocation's actual capacity. It is not a bound on disposable encode/decode
workspace, temporary allocator behavior, working set or private commit.
The source and scratch/output spans follow the documented ownership and
aliasing rules. A failed operation does not publish a new record. Decoder
scratch may change on a refused restore, but the caller output does not.

## Choose a Windows developer session

Use Windows 11 x64, current PowerShell 7 with its standard fresh-temp-directory
API, and a standard-user x64 MSVC Native Tools session with the Windows SDK
initialized. This control uses the ordinary protected Visual Studio and Windows
SDK installation under Windows' Program Files locations, not arbitrary developer
paths. It checks named toolchain roots and access, compiler signatures, and the
actual compiler include trace. It does not install a toolchain or prove every
transitive dependency. If the normal toolchain is unavailable or Windows blocks
a build or program, leave the check unrun. Do not elevate or change protections.

From the repository root, select the current user's ordinary Temp directory:

    pwsh -NoLogo -NoProfile -File ./research/adaptive_page/Test-AdaptivePageControls.ps1 -ScratchRoot $env:TEMP

The runner stages only the six tracked C++ files into a fresh private
subdirectory. It derives one test-only header there from the exact owning
header, for the single tier-witness translation unit. It accepts exact UTF-8
with LF, or the corresponding uniform CRLF checkout representation, and builds
the canonical LF bytes. The real owning header never gains test access.

## Expected results

- Restore contract: two independent translation units, one link, and one
  no-argument run. Expected stdout is
  `adaptive_page_contract cases=10 bytes=40960 holds=8`
  with CRLF (53 bytes) and empty stderr.
- Owning encoder contract: one translation unit, one link, and one no-argument
  run. Expected stdout is
  `adaptive_page_owner cases=12 holds=6 writer_golden=2 restore_holds=2`
  with CRLF (70 bytes) and empty stderr.

- Tier contract: one translation unit with the temporary test header, one link,
  and one no-argument run. The owned fixture compares 32 whole records and
  restores 131,072 bytes. It observes 14 exact whole-wire ties, 10 strict
  aligned improvements, and nine saved-bound replays with nine matching
  wrong-bound refusals. These are exact controlled fixture results, not
  workload ratios or timing.

The tier verification compares entire actual private owner records against
independently assembled reference bytes, including headers and zero padding. It checks full restores, exact earlier bytes on ties, replay from
the saved incoming bound, rejection of the wrong equal replay bound, and
unchanged retained records on refused writes. Its read-only access to the
serialized record belongs only in the temporary single-translation-unit
fixture copy, never in the owning interface.

A result requires exact stdout and natural process exit and EOF. A successful
fixture is separate from known-file cleanup. If a checked scope remains, the
runner gives its name relative to the scratch directory you selected. Do not
follow or remove an unfamiliar entry. Keep diagnostics local. No native timing,
working-set result, redistribution finding, or release claim follows from
these tests.

## Calibration credit

The fixed A24 model contains 24 numeric coding choices calibrated on public
data. It does not contain or redistribute corpus records. Neither fixture
includes the calibration files; its expected bytes come from authored inputs.

- [Gapminder data](https://www.gapminder.org/data/), credited to Gapminder and
  its original sources as applicable. [Jennifer Bryan's Gapminder data
  documentation](https://jennybc.github.io/gapminder/articles/gapminder.html)
  identifies the underlying data as [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/).
  The retained record identifies the input as Gapminder TSV, with 20
  complete 4 KiB training pages and recorded source SHA-256
  `f74275b4a2f4a7c8e3a09a752f9d6e43d1759d78d5cbfdebaaa3e1a6efc68f78`.
- [IANA Time Zone Database](https://www.iana.org/time-zones/tz-link), Europe
  input: 45 complete 4 KiB training pages and recorded source SHA-256
  `b9c98254bed0773de5b523837cf996f3e88c93258d9c458ce51e69f77929a6c8`.
  IANA describes the database as public-domain data; individual notices still
  apply where specified.

The retained records bind the input identities, not the exact publisher
editions. The repository's [licensing notice](../../LICENSING.md) covers
only the original material designated there; it does not change any rights
or terms of these data sources.
