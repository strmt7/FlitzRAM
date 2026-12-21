# Contributing to FlitzRAM

FlitzRAM is a Windows 11 x64 research project for lossless, application-owned
buffers. It is not a replacement for Windows memory compression and does
not install a driver or inspect other processes.

## Report a bug or security issue

For an ordinary report requested by the maintainer, include the exact
revision, platform, expected and observed behavior, and a small synthetic
fixture or a complete evidence summary without private data. Do not open a
GitHub issue without the maintainer's request. Report suspected security
issues privately as described in [SECURITY.md](SECURITY.md).

## Set up development

Read the [project overview](README.md) and [repository rules](AGENTS.md).
Use a reviewed x64 MSVC environment and suitable Windows SDK. Follow the
[owned-buffer control guide](research/owned_buffer/README.md#which-control-to-use)
or [self-residency build guide](research/self_residency/README.md#build-once)
for the exact source roles and commands. No optional index or crawler is required.

## Prepare a contribution

Run the smallest affected control and the other direct consumers of any
changed header. Use fresh owned directories and synthetic, application-owned
data. Check complete original output and exit status; verify exact restored
bytes, not just a success marker. Measurements, live observation and
unsupported system integration are not implied by a correctness test.

## Review and publication

State the exact source, toolchain, platform and actual result. Keep local
logs, raw process evidence, credentials and private data out of Git. Separate
Windows from portable or hosted evidence. Consult the
[release dependency manifest](RELEASE-DEPENDENCIES.md) for any future binary
proposal; research checks do not authorize packaging, releases or history edits.
