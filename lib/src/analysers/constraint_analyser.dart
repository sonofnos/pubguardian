library;

import '../models/package_health.dart';

/// Checks pubspec.yaml version constraints for patterns that invite breakage.
///
/// Only looks at direct dependencies — transitive deps don't have
/// user-authored constraints to warn about.
class ConstraintAnalyser {
  /// Creates a [ConstraintAnalyser].
  const ConstraintAnalyser();

  /// Returns a list of [ConstraintFinding]s for loose constraints.
  ///
  /// Findings are sorted worst-first (HIGH → MEDIUM → LOW).
  List<ConstraintFinding> analyse(List<PackageHealth> packages) {
    final findings = <ConstraintFinding>[];

    for (final pkg in packages) {
      if (!pkg.isDirect) continue;
      final raw = pkg.constraintRaw;
      if (raw == null) continue;

      final finding = _check(pkg.name, raw.trim());
      if (finding != null) findings.add(finding);
    }

    const order = ['HIGH', 'MEDIUM', 'LOW'];
    findings
        .sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));

    return findings;
  }

  ConstraintFinding? _check(String name, String raw) {
    // 'any' or '*' — no constraint at all.
    if (raw == 'any' || raw == '*') {
      return ConstraintFinding(
        packageName: name,
        constraintRaw: raw,
        issue: 'Accepts any version. Pin to a range like "^1.0.0".',
        severity: 'HIGH',
      );
    }

    // >=0.0.0 — same problem written differently.
    if (RegExp(r'^>=?\s*0\.0\.0\s*$').hasMatch(raw)) {
      return ConstraintFinding(
        packageName: name,
        constraintRaw: raw,
        issue: '"$raw" has no upper bound and accepts everything. '
            'Use a caret constraint instead.',
        severity: 'HIGH',
      );
    }

    // ^0.0.x — caret only covers patches for 0.0.x, and every patch can be
    // breaking under semver initial-dev conventions.
    if (RegExp(r'^\^0\.0\.\d').hasMatch(raw)) {
      return ConstraintFinding(
        packageName: name,
        constraintRaw: raw,
        issue: '"$raw" — 0.0.x packages can break on any patch. '
            'Pin the exact version or watch the changelog closely.',
        severity: 'MEDIUM',
      );
    }

    // ^0.x.y — pre-1.0, minor bumps are fair game for breaking changes.
    if (RegExp(r'^\^0\.\d+\.\d').hasMatch(raw)) {
      return ConstraintFinding(
        packageName: name,
        constraintRaw: raw,
        issue: '"$raw" is pre-1.0 — minor releases may be breaking. '
            'Check the changelog before upgrading.',
        severity: 'LOW',
      );
    }

    // >=x.y.z with no < clause — will pick up the next major automatically.
    if (raw.startsWith('>=') && !raw.contains('<')) {
      return ConstraintFinding(
        packageName: name,
        constraintRaw: raw,
        issue: '"$raw" has no upper bound. '
            'Add one to avoid accidental major upgrades, '
            'e.g. "$raw <${_nextMajor(raw)}".',
        severity: 'MEDIUM',
      );
    }

    return null;
  }

  // Given a lower bound like ">=2.3.0" return the next major "3.0.0".
  String _nextMajor(String raw) {
    final match = RegExp(r'(\d+)').firstMatch(raw);
    if (match == null) return '1.0.0';
    final major = int.tryParse(match.group(1)!) ?? 0;
    return '${major + 1}.0.0';
  }
}
