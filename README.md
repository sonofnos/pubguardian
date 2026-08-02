# pub_guard

[![pub version](https://img.shields.io/pub/v/pub_guard)](https://pub.dev/packages/pub_guard)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

**pub_guard** scans your Dart and Flutter project's dependencies for security
vulnerabilities, bad licenses, abandoned packages, and risky version constraints
— all from a single command.

Run it locally before a release, or drop it into CI to block on findings.

---

## What it catches

| Check | What triggers it |
|---|---|
| **CVEs** | Your locked packages matched against the OSV.dev advisory database |
| **Bad licenses** | GPL, AGPL, SSPL (and more, depending on your policy) |
| **Abandoned packages** | No pub.dev release in over a year |
| **Discontinued packages** | Publisher officially marked it discontinued |
| **Risky constraints** | `any`, `*`, open-ended `>=x.y.z`, pre-1.0 carets |

---

## Quick start

Install globally and run it from your project root:

```bash
dart pub global activate pub_guard
pub_guard scan
```

That's it. It reads your `pubspec.lock` and `pubspec.yaml` automatically.

> Make sure `~/.pub-cache/bin` is in your `PATH`:
> ```bash
> export PATH="$PATH:$HOME/.pub-cache/bin"
> ```

---

## What the output looks like

```
pub_guard  —  my_app 1.0.0
────────────────────────────────────────────────────────────────

CVE / Advisory Findings
────────────────────────────────────────────────────────────────

http 0.13.0 (direct)
  [CRITICAL] GHSA-4rgh-jx4f-qfcq · CVE-2024-12345
  Request smuggling via malformed headers
  Fix: upgrade to 0.13.6 or later
  https://osv.dev/vulnerability/GHSA-4rgh-jx4f-qfcq

License Compliance Findings
────────────────────────────────────────────────────────────────

some_gpl_package 2.0.0 (transitive)
  [STRONG-COPYLEFT] GPL-3.0-only
  Requires derivative works to also be licensed as GPL-3.0-only.

Package Health Findings
────────────────────────────────────────────────────────────────

  ✖ flutter_legacy 0.3.0
    Package is officially discontinued. Replacement: flutter_new.

  ⚠ old_helper 1.2.0
    No release in 847 days (2.3 years). Latest on pub.dev: 1.2.0.

Constraint Warnings
────────────────────────────────────────────────────────────────

  [HIGH]    shared_prefs: "any"
    Accepts any version. Pin to a range like "^2.0.0".

────────────────────────────────────────────────────────────────
Summary
────────────────────────────────────────────────────────────────
  Packages scanned        38
  CVE / advisories        1
  License violations      1
  Health issues           2
  Constraint warnings     1
```

Exit code is `1` when any CVE finding, license error, HIGH health issue, or HIGH constraint warning is present — so it blocks CI automatically.

---

## Common commands

```bash
# Scan and show everything
pub_guard scan

# Only care about HIGH and CRITICAL CVEs (good for blocking CI)
pub_guard scan --min-severity high

# Skip the pub.dev network calls — faster, works offline
pub_guard scan --skip-health

# Strict mode: flag LGPL and MPL-2.0 as well
pub_guard scan --license-policy strict

# Suppress a known false-positive
pub_guard scan --ignore GHSA-xxxx-yyyy-zzzz

# Output SARIF for GitHub Advanced Security
pub_guard scan --format sarif --output results.sarif

# Generate a CycloneDX SBOM
pub_guard scan --format cyclonedx --output sbom.cdx.json

# Output structured JSON for scripting
pub_guard scan --format json
```

---

## All options

```
pub_guard scan [options]

-l, --lockfile          pubspec.lock path          (default: pubspec.lock)
-p, --pubspec           pubspec.yaml path           (default: pubspec.yaml)
-f, --format            text | json | sarif | cyclonedx   (default: text)
-o, --output            Write output to a file instead of stdout
    --min-severity      critical | high | medium | low | unknown
    --license-policy    commercial | strict | permissiveOnly
    --abandoned-days    Days without a release before flagging  (default: 365)
-i, --ignore            Suppress a CVE/GHSA ID. Can be repeated.
    --skip-health       Skip pub.dev health checks
    --skip-license      Skip license analysis
    --skip-constraints  Skip constraint analysis
    --exit-zero         Always exit 0, even when findings exist
```

---

## License policies explained

You pick how strict the license check should be:

| Policy | What gets flagged |
|---|---|
| `commercial` *(default)* | GPL-2/3, AGPL-3, SSPL — copyleft that affects commercial products |
| `strict` | Everything above plus LGPL, MPL-2.0, EUPL-1.2 |
| `permissiveOnly` | Anything that isn't MIT, Apache-2.0, BSD, ISC, or Unlicense |

```bash
# Use strict mode if you're shipping a closed-source product
pub_guard scan --license-policy strict
```

---

## Adding it to CI

### GitHub Actions — block the build on HIGH+ CVEs

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: dart-lang/setup-dart@v1

  - name: Install pub_guard
    run: dart pub global activate pub_guard

  - name: Block on HIGH/CRITICAL CVEs
    run: pub_guard scan --min-severity high
```

### GitHub Actions — full setup with SARIF + SBOM

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: dart-lang/setup-dart@v1

  - name: Install pub_guard
    run: dart pub global activate pub_guard

  # Scan and upload findings to GitHub's Security tab
  - name: Scan (SARIF)
    run: pub_guard scan --format sarif --output results.sarif --exit-zero

  - name: Upload to GitHub Advanced Security
    uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: results.sarif

  # Generate a software bill of materials and keep it as an artifact
  - name: Generate SBOM
    run: pub_guard scan --format cyclonedx --output sbom.cdx.json --exit-zero

  - uses: actions/upload-artifact@v4
    with:
      name: sbom
      path: sbom.cdx.json

  # Hard gate — fails the build if any HIGH or CRITICAL CVE is found
  - name: CVE gate
    run: pub_guard scan --min-severity high --skip-license --skip-constraints
```

### GitLab CI

```yaml
security-scan:
  script:
    - dart pub global activate pub_guard
    - pub_guard scan --format sarif --output gl-sast-report.sarif --exit-zero
  artifacts:
    reports:
      sast: gl-sast-report.sarif
```

---

## Using it as a library

pub_guard exposes its full pipeline if you want to integrate scanning
into your own tooling:

```dart
import 'package:pub_guard/pub_guard.dart';

void main() async {
  final runner = Runner();

  final result = await runner.run(
    const ScanConfig(
      minSeverity: Severity.high,
      licensePolicy: LicensePolicy.commercial,
    ),
    onStatus: print,
  );

  runner.close();

  final report = result.report;
  print('${report.totalVulnerabilities} CVEs across ${report.totalPackages} packages');

  for (final pkg in report.vulnerablePackages) {
    for (final v in pkg.vulnerabilities) {
      print('${pkg.name}: ${v.id} (${v.severity.name})');
    }
  }
}
```

---

## How it works under the hood

1. Reads `pubspec.lock` — gets the exact resolved version of every hosted dependency.
2. Sends them to `api.osv.dev/v1/querybatch` in batches of 100. Retries on transient errors.
3. Hits `pub.dev/api/packages/{name}` to check if each package is discontinued or stale.
4. Calls `api.deps.dev` to get the SPDX license identifier for each package (pub.dev doesn't expose this in its API).
5. Runs the licence, health, and constraint checks in-process.
6. Prints or writes the result in whichever format you asked for.

---

## License

Apache 2.0 — see [LICENSE](LICENSE).
