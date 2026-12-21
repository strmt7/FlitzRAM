# Security Policy

## Supported revisions

FlitzRAM is a research project without a supported driver, installer or
system-memory product. Security fixes target the current `main` branch.

## Report privately

Report potentially exploitable flaws privately through [GitHub private vulnerability reporting](https://github.com/strmt7/FlitzRAM/security/advisories/new). Do not put vulnerability details, credentials, private paths or user data in public issues, discussions or pull requests.

Include the affected commit or build, relevant platform and configuration, observed impact, and a small non-sensitive reproducible example when safe. Keep original data intact. Coordinate public disclosure with the maintainer after review.

## Security scope

- Application-owned buffer boundaries: incorrect bounds or lengths,
  exact restore failures, malformed representation handling, ownership and
  ticket lifetime across mutations and refusal.
- Isolation of the research harness and its synthetic inputs. Access to
  other processes, unexpected system changes or unapproved data capture
  are security-relevant deviations, not supported features.
- Build dependencies, captured evidence, GitHub workflows and credentials.

Windows XPRESS is a comparison baseline. The experiments do not establish
which codec Windows uses for system memory, product compatibility, speed
or resident memory savings. See the [owned-buffer guide](research/owned_buffer/README.md)
and [repository rules](AGENTS.md).

## Verification and release policy

Fix the affected boundary and test exact bytes, output size and refusal
behavior on the relevant paths. Keep original receipts private; distinguish
configured checks, completed checks and provider-processed results as
described in the [security evidence guide](docs/security-reviews/flitz-shared-source-assurance.md).
Missing, stale, incomplete or quota-skipped coverage is not a pass.
Keep any future binary review, dependency rights and signing separate from
research correctness.
