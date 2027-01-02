# FlitzRAM project instructions

Start with [README.md](README.md). Default to one worker. Any explicit
maintainer exception applies only to its assigned task and worker count. Keep
work disjoint, with one writer per changed scope and one owner per shared host
job.

For prose, check changed claims and links. For code, start the smallest
applicable isolated build and relevant tests as soon as the authorized tools
and fresh fixtures are ready. Check all direct and indirect consumers of
changed headers. Keep release-only gates for release work, and do not hold
independent work when one lane is blocked.

- Run affected [owned-buffer controls](research/owned_buffer/README.md#which-control-to-use):
  `owned_unit.hpp` affects contract, XPRESS and pool; `owned_pool.hpp` affects pool.
- Both headers also feed the optional [sparse-owner control](research/owned_buffer/README.md#optional-sparse-owner-control)
  through `u1_owners.hpp`. Check its own output when building it separately.
- [Validate actual captures](research/owned_buffer/README.md#capture-validation)
  for contract, XPRESS and pool. Reader edits require `test_owned_result.ps1`.
- [Self-residency](research/self_residency/README.md#build-once): after changing
  `arena.hpp` or `probe.hpp`, build `arena_controls.cpp` and
  [region_tests.cpp](research/self_residency/region_tests.cpp) separately.
  Run the region test with no arguments and check every mock case and transition.
  Measurements stay opt-in.
- [FRM1 row-format correctness](research/self_residency/README.md#row-format-correctness-check):
  when `arena.hpp` or `frm1_wire_contract.cpp` changes, build and run this
  separate synthetic wire test. It does not require the opt-in measurement.
- The [optional owner observation](research/owned_buffer/README.md#optional-owner-observation)
  uses all five headers above. Check its build and synthetic wire tests
  separately. A native observation requires separate approval.

Use fresh output directories. Verify fixture identity, restored bytes, complete
output and exit status, not just a marker. On pressure refusal, stop and log it.
Once prior work ends, a new authorized run starts fresh with all checks intact.
Never replace failed samples or merge partial runs.
Record exact source, tool versions, platform and actual results; mark any
unrun checks and keep private logs out of public Git. A build does not prove
test execution. Correctness alone establishes neither memory savings nor speed
and does not authorize release or OS integration. AMD HIP is the preferred and currently approved product GPU compute route.
A future non-HIP compatibility route for older hardware requires separate
authorization, exact output-equivalence, runtime and platform qualification.
Software and compatibility research controls do not establish another product
GPU backend or GPU execution.

- Target future end-user distribution through the Microsoft Store only: a
  free base application and separately approved premium features purchased
  through the Store. No alternative payment integration or direct owner/user
  development-build delivery. Keep new-work premium admission separate from
  existing-data access, integrity, recovery, cancellation and safe completion.
  A customer purchase requires an explicit user action in the official Store
  UI. Development agents must not make purchases, submit or publish without
  explicit maintainer authorization. Historical and engineering package checks
  are not product
  release authorization. Qualification includes exact shipped code, dependency
  rights, package identity/signing and supported Windows with Smart App Control
  enabled; unresolved rights or paid prerequisites remain blocking.

## Legal and licensing research

Before making a legal recommendation or changing licensing, notices,
distribution, or other compliance-sensitive behavior, research the question
against current primary sources. Read the applicable statutes and regulations,
court decisions, regulator guidance, exact license text, or platform terms
as appropriate. Do not rely on remembered rules, summaries, or license
labels as the authority.

For public software and cross-border decisions, check the relevant European
and U.S. rules and compare other materially relevant jurisdictions. Scope
the comparison to where the project, parties, or distribution are affected.
Record the sources, versions or effective dates, and why they apply.
Distinguish verified facts from interpretation and identify material gaps.
Do not declare worldwide compliance. Obtain qualified review before acting
on a consequential unresolved legal question.

## Binary release and Git authority

Use the [release dependency manifest](RELEASE-DEPENDENCIES.md) to separate
builder entitlement, linked runtime rights, inbox imports and package files.
Document each role before treating a commercial release path as qualified.

A compile, test or import list alone does not establish redistribution
rights. For a release, bind the actual build source, linked objects, imports
and applicable notices to the exact executable. Distinguish embedded code
from import records and Windows components that are not being shipped.
Do not reuse link evidence from a different executable.

Verify a fresh non-debug release image. Stripping an existing executable
alone does not verify its contents. Keep engineering images, debug files
and private build records out of public payloads. Before release, verify
the signing transition and read back the exact signed package files,
matching notices and any required source companion. Qualify those same files
on supported Windows with the required Smart App Control checks.

### Security release checks

Before a release, review the complete Dependabot update and vulnerability
inventories. Record the repository and manifest coverage and reconcile affected
versions against the candidate's actual dependency graph. Review successful
Code Scanning and DeepSource runs for the exact candidate commit; record the
scan scope and all result pages. A missing, incomplete, or stale report is
not a clean result. Keep routine commit checks targeted and refresh the full
inventories at useful development checkpoints and before release.

Fix root causes and verify the affected paths. Do not dismiss, suppress,
disable, or relabel findings to satisfy the gate. If code scanning has a
genuinely unresolvable finding, keep it open and document its exact scope
and residual risk for separate maintainer approval before release. If
DeepSource reports quota exhaustion, record the evidence and any missing
results. Do not report that DeepSource passed.

Forward changes do not authorize a history rewrite, ref deletion or
release publication. Obtain separate explicit maintainer approval for those
actions; do not assume a ref change alters existing grants.

### GitHub access, attribution, and publication

- Use the authenticated official GitHub connector for ordinary published
  development commits and other remote writes, including branch updates. Verify
  the official current head, intended paths, and applicable checks first. Let
  the connector set author and committer. Verify both on the actual commit against the
  maintainer's approved GitHub identity, as well as the exact parent and tree,
  before advancing the ref. Use an expected-head update with force disabled
  and read the resulting ref back. Do not substitute an AI or automation identity
  for the maintainer, fabricate attribution, or reassign a genuine contributor,
  coauthor, provider-owned bot, or signature. Stop on an unexpected identity.
- Prefer the connector for GitHub reads. Use an official, current, qualified
  authenticated GitHub CLI read only when the connector cannot provide the
  specific necessary evidence and the read is authorized. Do not use another
  route to bypass an access denial, missing authorization, or hosted gate.
  Report the specific missing capability. Keep credentials, private paths,
  and account data out of repository files, Git configuration, and logs.
- Local Git inspection, offline source and graph verification, builds, tests,
  and required scanners remain part of the ordinary workflow. Verify-only
  synthetic Git graphs and fixture commits stay local and do not move a public
  ref. Connector publication does not replace local verification. If a
  necessary operation is blocked, stop that operation while independent
  authorized work continues.
- History rewrites, ref deletions, tag or release changes, and exceptional
  publication paths require separate explicit maintainer approval. Explain
  why the ordinary connector path cannot perform the exact operation without
  loss. Before any authorized rewrite, retain a verified recovery copy and
  commit map; check every intended tree, parent order, message, timestamp,
  and attribution; use an expected-head lease. Keep historical test evidence
  bound to its original commits. A ref or identity change does not change
  prior license grants.

Ordinary RAM research and exact owned-buffer verification remain separate from any release. This rule does not authorize OS integration or human-visible ref publication while the maintainer's review is on hold.

## Canonical checkout lifecycle

Maintain one canonical checkout per Flitz repository per host, with durable Windows data
on E:. Prefer read-only access or isolated build directories; use short-lived, explicitly
owned linked worktrees only when genuinely needed for concurrent changes. Do not create
redundant clones or backup repositories by default. Before cleanup, prove identity,
ownership, inactivity, commit reachability, and preservation of staged, untracked, ignored
and recovery data. Use non-force Git operations; never blindly delete or prune unique or
active work. Keep main protected; retire merged topic branches after verification,
preserve open PRs and provenance. Base decisions on current official sources and actual
repository evidence.

For persistent FlitzRAM work, register the exact primary SHA-1 checkout of
`main`, its canonical root and common Git directory, remote and current
source identity. Reuse it for inspection; keep durable Windows workspaces,
tools, source snapshots, evidence, corpus data and results under the project's
E: root. NVMe is for bounded active performance scratch only when justified.
A disposable hosted CI checkout is a separate runner input, not a persistent
desktop checkout. No implicit synchronization in a read-only preflight.

A necessary linked worktree must have a unique owned path, starting commit,
task, owner, lease and explicit terminal/retirement conditions. Prefer a
detached exact revision for verification; integrate through the normal
protected main path. Invented local Git fixtures remain separate, without
remote integration. Before retirement, rejoin literal root/common-directory
identity, linked metadata, active processes and leases, refs and reflogs,
tracked/index state, untracked and ignored data, and alternate object-store
dependencies. Keep unknown or divergent state. Preserve the existing
authorization boundaries for ref changes; no blanket force, prune, garbage
collection, hard reset or destructive cleaning. Verify the exact terminal
retirement and record it; partial or unknown retirement is not success.

Derive current source pins in dependency-first order from the exact final
prospective bytes, then independently rejoin every current reverse consumer,
including workflow, actor, manifest and guard pins. A stale or missing current
edge blocks publication. Keep historical pins and actuals separate. This does
not change the ordinary non-force Git publication rule above.

## Shared development tools (mandatory)

FlitzZip, FlitzFS, FlitzRAM and FlitzSound use the same mandatory development tool roles.
These are development requirements, not product runtime dependencies.

- Caveman and CocoIndex are mandatory. Apply the Caveman concise internal
  communication method on every task; preserve exact evidence, negation,
  safety and technical detail, and use normal clear public prose. A reviewed
  prompt-only profile does not require a hook, external service or runtime.
- Use the latest independently qualified, pinned local CocoIndex Code profile
  first for broad conceptual code navigation. Bind its reviewed provider and
  private cache to the current source, limit results, retain actual-use and
  freshness evidence, and confirm matches against the source. Direct source
  reads and exact searches such as `rg` remain authoritative for identifiers,
  paths, counts and technical claims. Never overwrite another repository's
  registration, credentials or index.
- Use an independently qualified, pinned self-hosted Crawl4AI profile first
  for supported web-page reading and crawling. Use documented upstream
  configuration, robots checks, finite limits and URL, status, text, version and
  digest evidence. Search remains available for discovery; use exact native
  transports for API, package, source and license bytes. Search snippets are
  not evidence. Do not use an external LLM, personal account or
  browser profile, stealth, challenge or access-control bypass to obtain research content.
- Missing, blocked, unqualified or unsupported tools must be recorded as
  a specific HOLD, not a successful invocation, waiver or removal. Use a
  permitted direct primary-source or exact-search alternative after a
  measured unavailable or unsupported result, retain the failed evidence
  and continue unaffected work. Do not rerun endlessly or infer authority
  from an unavailable tool.
- Where a required profile is absent, establish the exact latest publisher
  candidate, its dependency closure, license and zero-fee eligibility before
  proposing the repository-local integration. Keep the currently qualified
  version distinct from a newer unqualified candidate. Provisioning,
  acquisition, automatic hooks and shared caches require their own authorized
  scope; no implicit install, paid prerequisite, product redistribution,
  license bypass or deletion of an existing development tool is authorized
  by this rule. Preserve prior source grants and independent build/test lanes.

## Research scope

Keep experiments in user mode and use only buffers they allocate and own.
Do not patch or hook the kernel, install drivers, replace the Windows
compressed store, read live memory of other processes, capture
machine-wide memory dumps, change protection or memory-compression settings,
or ship an unsupported system integration. Use public APIs, isolated
fixtures and verifiable, versioned baselines.

Before choosing an architecture, replacement, or other medium or large
technical change, check current primary documentation and the relevant
upstream release source. Read the exact license text for any candidate code
or dependency. Corroborate important claims with maintainer discussions or
reputable tested reports where available. Record baselines, exact versions,
Windows and hardware applicability, and unresolved assumptions. Compare the
shortlist against a representative Windows owned-buffer workload and the
existing baseline before claiming qualification; mark any unrun checks.
Routine, low-risk edits keep the existing scoped checks without a fresh
alternatives review.

[FlitzZip](https://github.com/strmt7/FlitzZip) makes and restores archives; it owns the FLZIP
format and its compatibility tests. [FlitzFS](https://github.com/strmt7/FlitzFS) is a separately
qualified compressed filesystem that owns its disk format, mount semantics,
and recovery. [FlitzRAM](https://github.com/strmt7/FlitzRAM) studies lossless,
application-owned Windows memory buffers, not a system-memory replacement.

Share research questions, independently reviewed lossless test vectors,
benchmark and provenance conventions, and hardware-neutral interfaces when
measurements justify them. Do not copy one product's implementation into
another, borrow a license by implication, or add an automatic cross-repository
fetch or a shared runtime dependency. A future shared component needs its
own ownership, license, version, tests, and explicit approval. Keep the
products buildable and testable independently.

For each research run, retain the input manifest and SHA-256, license and
exact versions, Windows build and hardware, backend and residency, unit
size, complete output bytes, elapsed time, peak resources, and independent
exact restore. Benchmark drivers must name their boundary: archive
create/restore; filesystem I/O, metadata and recovery; or owned-buffer
compression and retrieval. Archives count the full index and footer;
filesystems include recovery and read/write amplification; memory experiments
count net resident savings and tail latency under controlled pressure. RAM
staging for an archive test is not a memory-compression experiment. Do not
pool these results or transfer a claim without a matching experiment. Keep logs and
fixtures with sensitive, local or commercial-use-restricted data out of
public Git. Do not open GitHub issues unless the maintainer explicitly asks.
