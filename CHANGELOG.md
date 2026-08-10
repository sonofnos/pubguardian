# Changelog

## 0.1.10 — 2026-08-03

### Added

- `--ignore-package <name>` — suppress all findings (CVEs, health, license,
  constraints) for a package. Repeatable. The CycloneDX SBOM still lists the
  package; only alerts are silenced.

### Fixed

- Metadata outages no longer fabricate abandoned-package findings; scans now
  report unavailable metadata as a non-blocking health note after retries.
- Dual-licensed packages are evaluated as alternatives, so a compatible SPDX
  license option is no longer reported as a policy violation.
- CVSS 3.0/3.1 vector scores from OSV are classified correctly for CI gates.
- CycloneDX output includes all locked dependency sources and dependency edges
  discovered from `dart pub deps --json`.

## 0.1.9 — 2026-08-02

### Changed

- Retargeted pub.dev topics to improve search discovery: `security`, `cve`,
  `sbom`, `supply-chain`, `cli`.

### Added

- Agent skill (`skills/pubguardian/SKILL.md`) so AI coding assistants
  (Claude Code, Codex, Cursor, Antigravity) can run scans via the `skills` CLI.
- Release automation: version tags now build native binaries for
  Linux/macOS/Windows and publish GitHub releases.
- `v1` GitHub tag for the GitHub Action (`sonofnos/pubguardian@v1`).

## 0.1.8 — 2026-08-02

### Added

- Official GitHub Action (`action.yml`) — run scans from a 3-line workflow.
- pre-commit hook (`.pre-commit-hooks.yaml`) to block commits with
  vulnerable dependencies.
- Makefile and Dockerfile for `make`-based workflows and containerised scans.
- README sections documenting the GitHub Action, pre-commit, Docker, and
  Makefile usage.

## 0.1.7 — 2026-08-02

### Changed

- README now documents cross-platform global `bin` PATH setup for macOS/Linux
  (bash/zsh), Windows PowerShell, and Windows cmd.

## 0.1.6 — 2026-08-02

### Changed

- Bumped GitHub Actions to non-deprecated versions in CI and docs:
  `actions/checkout@v5`, `codecov/codecov-action@v5`,
  `actions/upload-artifact@v5`, `github/codeql-action/upload-sarif@v4`.

## 0.1.5 — 2026-08-02

### Fixed

- CVE gate examples (GitHub Actions / GitLab / README) now use `--skip-health`
  so the gate fails only on HIGH+ CVEs, not abandoned-package health findings.

## 0.1.4 — 2026-08-02

### Fixed

- Crash on every `scan` invocation: the `help` option wasn't registered on the
  scan subcommand parser. `pubguardian scan` now works, and `scan --help` shows
  the scan usage.
- `--version` now reports the actual release version.

## 0.1.3 — 2026-08-02

### Fixed

- Replaced outdated Apache-2.0 license text with the exact canonical text so
  pub.dev's license detection recognizes it.

## 0.1.2 — 2026-08-02

### Fixed

- Restored canonical Apache-2.0 license text so pub.dev recognizes it.
- Shortened pubspec description to satisfy the 180-character limit.

## 0.1.1 — 2026-08-02

### Fixed

- Corrected package repository URL to `sonofnos/pubguardian`.
- Completed public API documentation for all public members.
- Fixed missing trailing comma in CycloneDX formatter.

## 0.1.0 — 2026-08-02

Initial release.

### Added

- CVE scanning via OSV.dev batch API — batches of 100, exponential-backoff retries,
  full CVSS severity classification (CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN).
- License compliance — SPDX identifiers from deps.dev API, three policies:
  `commercial` (default), `strict`, `permissiveOnly`.
- Abandoned and discontinued package detection with configurable threshold.
- Loose version-constraint warnings — `any`, `*`, open-ended ranges, pre-1.0 carets.
- Four output formats: `text` (coloured terminal), `json`, `sarif` (SARIF 2.1.0),
  `cyclonedx` (CycloneDX 1.6 SBOM). All formats support `--output <file>`.
- `--min-severity`, `--ignore`, `--skip-health`, `--skip-license`,
  `--skip-constraints`, `--exit-zero` CLI flags.
- GitHub Actions CI — stable + beta matrix, SARIF upload to GHAS,
  CycloneDX SBOM artifact, and a strict CVE-gate step.
