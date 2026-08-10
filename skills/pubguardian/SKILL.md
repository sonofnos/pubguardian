---
name: pubguardian
description: Scan Dart and Flutter projects for supply-chain security issues. Use when the user wants to check the dependencies in pubspec.lock for known CVEs, license-compliance problems, or abandoned packages; to enforce a security gate in CI; or to generate a CycloneDX 1.6 SBOM or a SARIF 2.1.0 report for a Dart or Flutter app. Do not use for projects that use other package managers such as npm, pip, cargo, or Go modules.
license: Apache-2.0
---

# pubguardian

pubguardian is a supply-chain security scanner for Dart and Flutter. It reads
`pubspec.lock`, queries OSV.dev for known vulnerabilities and deps.dev for
license data, then reports CVEs, license-compliance issues, abandoned
packages, and out-of-date dependency constraints.

## When to use

- Check a Dart/Flutter project's dependencies for known CVEs before a release.
- Enforce a security gate in CI so a build fails on findings above a severity
  threshold.
- Generate a CycloneDX 1.6 SBOM for a Dart or Flutter app.
- Produce SARIF 2.1.0 output to upload to GitHub or GitLab code scanning.
- Audit the licenses of direct and transitive dependencies.

## When not to use

- Projects that use package managers other than pub (npm, pip, cargo, Go
  modules, etc.).
- Projects without a `pubspec.lock` file.

## Installation

```bash
dart pub global activate pubguardian
```

## Run a scan

Run from the directory containing `pubspec.yaml` and `pubspec.lock`:

```bash
# Human-readable summary
pubguardian scan

# JSON for scripting
pubguardian scan --format json

# SARIF 2.1.0 for GitHub/GitLab code scanning
pubguardian scan --format sarif --output results.sarif

# CycloneDX 1.6 SBOM
pubguardian scan --format cyclonedx --output sbom.cdx.json

# Fail when any CVE at HIGH severity or above is found
pubguardian scan --min-severity high
```

## Exit codes

- `0`: scan completed with no findings above the threshold, or `--exit-zero`
  was passed.
- Non-zero: findings above the severity threshold and `--exit-zero` was not
  passed.

## Common flags

- `--exit-zero`: always exit with code 0 (use in non-blocking CI jobs).
- `--min-severity <level>`: lowest severity that fails the gate
  (`low`, `medium`, `high`, `critical`).
- `--ignore <id>`: suppress a specific CVE/GHSA ID. Repeatable.
- `--ignore-package <name>`: suppress all findings for a package
  (CVEs, health, license, constraints). Repeatable.
- `--skip-health`, `--skip-license`, `--skip-constraints`: disable specific
  analyzers.
- `--format text|json|sarif|cyclonedx`: output format.
- `--output <file>`: write results to a file.

## GitHub Action

`sonofnos/pubguardian@v1` runs the scan from a workflow. See
https://github.com/sonofnos/pubguardian for inputs (`args`,
`working-directory`, `version`).
