# OSV release evidence scope

This repository's source-input reader is not a scanner or a runtime SBOM. Run it
only against the exact named release candidate to prepare evidence. It does not
contact a registry, activate a workflow, use credentials, upload a report, or
make a release decision. Existing source/tool alert workflows and any native
build or distribution checks remain unchanged. No response, exit 128 (no packages found), unsupported
input, stale database, missing corpus, and incomplete output all leave findings
unassessed; they never become a count of zero.

A Package URL (PURL) here names a source lineage, not an installed package or a
guarantee that OSV indexes its advisories. Git-derived C/C++ dependencies need
a verified public repository and exact commit and a validated OSV Git range or
appropriate publisher advisory. Do not assign a Rust/PyPI/NuGet ecosystem by
package name similarity. The [GitHub PURL
type](https://github.com/package-url/purl-spec/blob/main/types/github-definition.json)
requires lowercased owner and repository names and accepts a commit or tag.
A GitHub PURL establishes a provenance label, not a directly supported OSV
package ecosystem. For a separately authorized exact Git advisory lookup, bind
an independently verified upstream repository to the actual dependency commit,
use the documented [OSV commit parameter](https://google.github.io/osv.dev/post-v1-query/),
and validate returned affected Git ranges against that same upstream.

For any later real scan, bind source and recipient identity independently from
extractor findings. Record exact package bytes or selected native link members,
developer vs shipped vs host-platform role, publisher origin, actual scanner
artifact digest, extractable package roster and expected ecosystem. Separately
record advisory data source, database digest and publisher snapshot time,
execution time, freshness policy, exact identities and complete response
scope. A local file timestamp, compile-time version macro, release tag alone,
or provider status badge is not proof of installed contents or current
vulnerability coverage. Preserve findings and track root causes; do not inherit
other repositories' suppression or scanner-skipping configuration.

For future usable offline manifest scope, the official
[OSV offline mode](https://google.github.io/osv-scanner/usage/offline-mode/) is
distinct from offline-vulnerability-only mode, which can still contact other
services. Full offline mode does not support Git-commit scans; it is not a
substitute for the separate Git advisory lane. Require a separately qualified
local database and executable; this reader never sends source or SBOM bytes. The
[OSV result contract](https://google.github.io/osv-scanner/output/#return-codes)
distinguishes no packages, errors, findings, and no known match for a selected
package set. These are not interchangeable. This guide adds no workflow.

## FlitzRAM research input map

From the exact candidate checkout root on a POSIX review host with `/usr/bin/git`,
run `python3 tools/release_osv_inputs.py --project FlitzRAM --expected-source FULL_SHA`.
The reader binds the immutable commit and tree, reads only tracked tree metadata
within fixed byte and time limits, and does not follow tracked symlinks or
inspect generated build trees. It does not test the Windows product.
The currently observed source contains no recognized direct OSV manifest and no
vendored code or submodule. No product binary or driver is designated in the
[release dependency manifest](../RELEASE-DEPENDENCIES.md). Therefore a
lockfile-only lane is not applicable to this specific source profile, while
product dependency and vulnerability coverage is unassessed.

| Role | Evidence boundary | Not covered by this capture |
| --- | --- | --- |
| Source manifest and owned-buffer tests | First-party research controls, not a package dependency or SBOM. | No vulnerability scanner execution or release qualification. |
| MSVC and CRT | The [Windows research runner](../tools/Test-OwnedBufferControls.ps1) uses a static MSVC CRT mode; the separate release manifest discusses a possible GNU/UCRT build. | No inference about the final linked archives, copied runtimes, commercial builder terms, or deployed platform. |
| Windows libraries and system imports | SDK import libraries describe the link, not the resident DLL or a package shipped by FlitzRAM. | No guessed OSV/NuGet PURL. Exact final PE imports and resident OS build/version must join separately to official Microsoft advisories. |
| Future vendor, provider or driver dependencies | Admit an exact source and shipping role only when applicable and independently qualified. | No cached historical result or untracked package can satisfy the release role. |

For a Windows-serviced UCRT component, use
[Microsoft's UCRT documentation](https://learn.microsoft.com/en-us/cpp/windows/universal-crt-deployment)
and [Security Update Guide](https://msrc.microsoft.com/update-guide/). A PE
module name, developer SDK, static toolchain member and optional redistributable
are not interchangeable evidence or package identities.
