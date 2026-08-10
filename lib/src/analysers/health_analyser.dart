library;

import '../models/package_health.dart';

/// Flags packages that are abandoned, discontinued, or well behind latest.
class HealthAnalyser {
  /// Creates a [HealthAnalyser] with the given [abandonedThresholdDays].
  const HealthAnalyser({this.abandonedThresholdDays = 365});

  /// Days without a release before a package is flagged as abandoned.
  final int abandonedThresholdDays;

  /// Returns a list of [HealthFinding]s for unhealthy packages.
  ///
  /// Findings are sorted worst-first (HIGH → MEDIUM → LOW).
  List<HealthFinding> analyse(List<PackageHealth> packages) {
    final findings = <HealthFinding>[];

    for (final pkg in packages) {
      if (pkg.metadataStatus != PackageMetadataStatus.available) {
        findings.add(
          HealthFinding(
            packageName: pkg.name,
            version: pkg.resolvedVersion,
            kind: HealthFindingKind.metadataUnavailable,
            severity: 'LOW',
            message: pkg.metadataStatus == PackageMetadataStatus.notFound
                ? 'Package metadata was not found; freshness and discontinuation could not be checked.'
                : 'Package metadata was unavailable; freshness and discontinuation could not be checked.',
            daysSinceLastPublish: null,
          ),
        );
        continue;
      }
      // Discontinued takes priority — skip the abandoned check for the same pkg.
      if (pkg.isDiscontinued) {
        findings.add(
          HealthFinding(
            packageName: pkg.name,
            version: pkg.resolvedVersion,
            kind: HealthFindingKind.discontinued,
            severity: 'HIGH',
            message: pkg.replacedBy != null
                ? 'Package is discontinued. Replacement: ${pkg.replacedBy}.'
                : 'Package is officially discontinued with no stated replacement.',
            replacedBy: pkg.replacedBy,
            daysSinceLastPublish: pkg.daysSinceLastPublish,
          ),
        );
        continue;
      }

      if (pkg.isAbandoned(thresholdDays: abandonedThresholdDays)) {
        final days = pkg.daysSinceLastPublish!;
        final years = (days / 365).toStringAsFixed(1);
        findings.add(
          HealthFinding(
            packageName: pkg.name,
            version: pkg.resolvedVersion,
            kind: HealthFindingKind.abandoned,
            // >730 days is HIGH — SDK compatibility becomes a real risk at that point.
            severity: days > 730 ? 'HIGH' : 'MEDIUM',
            message: 'No release in $days days ($years years). '
                'Latest on pub.dev: ${pkg.latestVersion}.',
            daysSinceLastPublish: days,
          ),
        );
      }

      if (pkg.isMajorVersionBehind) {
        findings.add(
          HealthFinding(
            packageName: pkg.name,
            version: pkg.resolvedVersion,
            kind: HealthFindingKind.majorVersionBehind,
            severity: 'LOW',
            message:
                '${pkg.resolvedVersion} is pinned but ${pkg.latestVersion} '
                'is available — at least one major version behind.',
            daysSinceLastPublish: pkg.daysSinceLastPublish,
          ),
        );
      }
    }

    const order = ['HIGH', 'MEDIUM', 'LOW'];
    findings
        .sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));

    return findings;
  }
}

/// The kind of health issue found for a package.
enum HealthFindingKind {
  /// pub.dev marks this package discontinued
  discontinued,

  /// no release for longer than [abandonedThresholdDays]
  abandoned,

  /// locked version is at least one major behind latest
  majorVersionBehind,

  /// Freshness metadata could not be retrieved, so no health judgement was made.
  metadataUnavailable,
}

/// A single health finding for a package.
class HealthFinding {
  /// Creates a [HealthFinding].
  const HealthFinding({
    required this.packageName,
    required this.version,
    required this.kind,
    required this.severity,
    required this.message,
    required this.daysSinceLastPublish,
    this.replacedBy,
  });

  /// Package name.
  final String packageName;

  /// Locked version.
  final String version;

  /// What kind of health issue this is.
  final HealthFindingKind kind;

  /// `'HIGH'`, `'MEDIUM'`, or `'LOW'`
  final String severity;

  /// Human-readable description of the issue.
  final String message;

  /// Days since the package was last published.
  final int? daysSinceLastPublish;

  /// Only set for discontinued findings when a successor package is named.
  final String? replacedBy;

  /// Maps [severity] to a SARIF level (`error`/`warning`/`note`).
  String get sarifLevel => switch (severity) {
        'HIGH' => 'error',
        'MEDIUM' => 'warning',
        _ => 'note',
      };

  /// Serialises this finding to a JSON map.
  Map<String, dynamic> toJson() => {
        'package': packageName,
        'version': version,
        'kind': kind.name,
        'severity': severity,
        'message': message,
        if (daysSinceLastPublish != null)
          'daysSinceLastPublish': daysSinceLastPublish,
        if (replacedBy != null) 'replacedBy': replacedBy,
      };
}
