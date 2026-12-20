# Shared Flitz security evidence

This contract applies to FlitzZip, FlitzFS and FlitzRAM. The matrix is the union
of the reviewed repository definitions, not a requirement to install every tool
on every runner. The dated local section records observations separately. This
contract does not activate a workflow, disable an existing check, approve a
release, or certify a product.

## Four evidence fields, not one badge

| Field | What to record |
| --- | --- |
| **Defined** | A workflow/configuration and its exact revision, trigger, inputs, actor/rule pins and mode; or candidate, not tracked, or unknown. A managed service can be configured outside the tree, so an absent file does not establish that the service is off. |
| **Run** | A provider or runner record for the exact revision and admitted mode, with run, attempt, named job and terminal result. Say skipped, incomplete or unavailable when applicable. A newer commit does not inherit this observation. |
| **Provider processed** | Where applicable, a verified provider record for the same result and scope. For SARIF, bind the producer/attempt and report to the upload identifier, then bind the processed analysis to that identifier, commit/ref, tool and category. An upload or green job alone is insufficient. Use not applicable only for a lane with no provider result by design. |
| **Actual findings or advisories** | Record authenticated positive evidence, or zero only from a fresh, complete query for the stated scope. Distinguish findings, advisory occurrences, distinct advisories and proposed update PRs. Record date, scope, coverage, completion and observed quota/access state. A partial positive stays positive; skip, stale evidence, timeout, denied access, parse failure, missing or incomplete data remain unknown, not zero. |

Record these evidence fields separately. Use the same identity tuple for every
observation: repository, exact commit and
tree, input and eligible target scope, trigger/mode, direct pins, effective
engine/rules/database where relevant, and run/attempt. Bind package evidence to
the actual output digests separately. An Action commit does not identify its
nested executable, database, container or rules. Preserve the SHA pin; record a
verified publisher version and ecosystem coordinate separately where needed.

## Baseline union by scope

| Lane | FlitzZip | FlitzFS | FlitzRAM |
| --- | --- | --- | --- |
| Native product checks and C++ CodeQL | Windows CPU and HIP-host build-traced CodeQL; keep the two categories. | Native CI and a separately defined C++ CodeQL no-build lane. | C++ CodeQL no-build. No product build or recipient claim from this lane. |
| Actions/Python CodeQL and workflow checks | Actions CodeQL; actionlint and zizmor in the security workflow. Shared Python-only addition is a candidate. | Shared manual Actions/Python CodeQL and workflow lint defined. | Shared manual Actions/Python CodeQL and workflow lint defined. |
| Dependabot updates and actual alerts | Update configuration; alert coverage and actual open state are separate. | Same distinction; update configuration is tracked. | Same distinction; update configuration is tracked. |
| PR dependency delta | Stock dependency-review workflow. Only the base-to-head graph delta. | Shared delta lane not tracked in the reviewed tree. | Shared delta lane not tracked in the reviewed tree. |
| Dependency inputs and graph | Stock scanner-environment dependency submission; not the source roster or product dependencies. | Read-only tracked dependency input inventory, separate from the existing dependency/tool audit. | Same read-only input inventory; research dependency declarations are not a resolved graph. |
| Source SBOM | Stock Syft source job, separate from dependency submission. | Bounded source-only Syft candidate; not an observed scanner. | Same candidate; not an observed scanner. |
| Vulnerability scanners | Stock Trivy filesystem, Grype filesystem and OSV dependency lanes. Trivy has additional configured classes; do not identify their result with an advisory inventory. | No shared counterparts tracked in the reviewed tree. Preserve existing audit/CI. | No shared counterparts tracked in the reviewed tree. |
| Source analyzers | Stock Semgrep and DevSkim. | Semgrep source convention is a candidate; no matched Semgrep/DevSkim run asserted. | Same candidate boundary. |
| Secrets | Stock Gitleaks history and working tree, and TruffleHog history. A checkout is not proof of all refs or all objects consumed. | Separate SHA-1 history candidate only; unproved coverage stays held. | SHA-256 history not yet qualified. Never render this as a skipped pass or imply equivalence from another repository. |
| Scorecard and DeepSource | Stock OSSF Scorecard; separately documented DeepSource integration. Scorecard is not a vulnerability inventory; live DeepSource evidence is separate. | No corresponding Scorecard job in reviewed tree; DeepSource status unknown. | No corresponding Scorecard job in reviewed tree; DeepSource status unknown. |

No-build C++ CodeQL analyzes source without tracing the repository's native
build. It does not attest targets, generated headers, effective compiler macros,
linked dependencies or HIP device code. Ordinary native CI verifies only the
jobs it runs and does not create a build-traced CodeQL database. For traced
native evidence, record the actual runner image, compiler/SDK, requested and
observed targets and effective compile definitions with each configuration. A
runner label or cache option is a request, not proof of those inputs. Keep ZIP's
CPU and HIP-host configurations separate. Do not copy the HIP CodeQL mode to a
repository without its own admitted HIP build; a HIP-host database is not a
GPU execution or device-kernel analysis result.

Inventory, an SBOM's recognized components, a resolver graph, a built image's
linked/mapped modules and redistributed contents are different evidence. Do not
relabel source or development tools as recipient runtime. Dependabot alerts
are not generated for SHA-pinned Actions, and a PR dependency delta is not a
whole-repository inventory. Report each scanner's real observed scope, not the
sum of other tools' checks.

## Adoption, privacy and release

- Preserve every existing scanner, trigger, mode, permissions policy and genuine
  finding. Add small lanes for a demonstrated gap; never copy suppressions,
  ignore lists, review decisions or elevated token scopes from another repo. Do
  not run untrusted PR code under write credentials. Qualify new lanes by manual
  run on the approved default branch under existing protection. Consider a
  schedule only by separate approval and avoid redundant runs.
- The new shared summary contains only reviewed cohort IDs, scope, counts and
  finite dispositions. Do not publish raw scanner output, diagnostic logs,
  SARIF/report bodies, source text, detection values, file locations from
  findings, local paths or credentials in this summary. Existing authorized provider/SARIF/report handling stays
  unchanged; this contract grants no upload or provider write.
- If separately approved, a new security evidence gate applies only to actual
  product publication, not every commit. It must precede the first release or tag
  mutation, including replacement deletion, and bind current authenticated
  evidence to the tested commit and exact output digests. Missing, stale,
  unsupported or quota-limited evidence is held. An exception is reviewable only
  if existing policy permits it and explicit approval identifies the exact
  subject, scope and validity. Do not infer approval or waive an actual open
  finding. This document changes no existing checks, adds no device requirement,
  and does not restrict authorized scans before a release.
- Track supported upstream changes for exact pins. Do not promote an older
  scanner, a new unqualified release, or a parser-only fixture as completed
  coverage. Refresh publisher identity and actor closure at adoption, not by
  copying a version into workflow YAML.

References: [GitHub Dependabot alerts](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-alerts),
[dependency review](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review),
[code-scanning API](https://docs.github.com/en/rest/code-scanning/code-scanning?apiVersion=2022-11-28),
and [Actions security practices](https://docs.github.com/en/actions/reference/security/secure-use).

## Local evidence: FlitzRAM

Evidence reviewed **2026-12-20 UTC**. Source snapshot: [exact repository tree](https://github.com/strmt7/FlitzRAM/tree/c2c75802c83d458db7fa21a8bd2c8d2cb6e489de09201f86633b7407f2bd5e2b). The run and provider statements below apply only to this snapshot and review date.

- **Defined:** Preserve [Dependabot updates](https://github.com/strmt7/FlitzRAM/blob/c2c75802c83d458db7fa21a8bd2c8d2cb6e489de09201f86633b7407f2bd5e2b/.github/dependabot.yml)
  and the manual [source CodeQL](https://github.com/strmt7/FlitzRAM/blob/c2c75802c83d458db7fa21a8bd2c8d2cb6e489de09201f86633b7407f2bd5e2b/.github/workflows/flitz-codeql-source.yml)
  (Actions, Python and Windows C++ no-build),
  [workflow lint](https://github.com/strmt7/FlitzRAM/blob/c2c75802c83d458db7fa21a8bd2c8d2cb6e489de09201f86633b7407f2bd5e2b/.github/workflows/flitz-workflow-lint.yml) and
  [dependency input inventory](https://github.com/strmt7/FlitzRAM/blob/c2c75802c83d458db7fa21a8bd2c8d2cb6e489de09201f86633b7407f2bd5e2b/.github/workflows/flitz-dependency-inventory.yml).
  This scope does not define a product, runtime or Store recipient.
- **Native profile:** The Windows C++ job is configured no-build; it does not
  select a product target, establish compiler definitions or trace a HIP build.
  Existing native research is not evidence that the CodeQL job ran that work.
- **Run:** The [selected dependency-input inventory](https://github.com/strmt7/FlitzRAM/actions/runs/50676896579)
  succeeded at this exact revision. It uses the repository's SHA-256 Git object
  format and does not resolve dependencies or check advisories. Earlier CodeQL on
  a different commit is not current-revision run evidence.
- **Provider processed / actual findings:** Neither a joined current Code Scanning
  analysis nor a complete current advisory inventory is asserted. Bounded source
  SBOM and the Semgrep source convention are candidates; SHA-256 secret-history
  coverage remains unqualified and cannot be inferred from SHA-1 examples.
