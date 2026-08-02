library;

import '../models/package_health.dart';

/// Flags packages that are abandoned, discontinued, or well behind latest.
class HealthAnalyser {
  const HealthAnalyser({this.abandonedThresholdDays = 365});

  final int abandonedThresholdDays;

  List<HealthFinding> analyse(List<PackageHealth> packages) {
    final findings = <HealthFinding>[];

    for (final pkg in packages) {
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
        final years = (pkg.daysSinceLastPublish / 365).toStringAsFixed(1);
        findings.add(
          HealthFinding(
            packageName: pkg.name,
            version: pkg.resolvedVersion,
            kind: HealthFindingKind.abandoned,
            // >730 days is HIGH — SDK compatibility becomes a real risk at that point.
            severity: pkg.daysSinceLastPublish > 730 ? 'HIGH' : 'MEDIUM',
            message:
                'No release in ${pkg.daysSinceLastPublish} days ($years years). '
                'Latest on pub.dev: ${pkg.latestVersion}.',
            daysSinceLastPublish: pkg.daysSinceLastPublish,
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
}

class HealthFinding {
  const HealthFinding({
    required this.packageName,
    required this.version,
    required this.kind,
    required this.severity,
    required this.message,
    required this.daysSinceLastPublish,
    this.replacedBy,
  });

  final String packageName;
  final String version;
  final HealthFindingKind kind;

  /// `'HIGH'`, `'MEDIUM'`, or `'LOW'`
  final String severity;
  final String message;
  final int daysSinceLastPublish;

  /// Only set for discontinued findings when a successor package is named.
  final String? replacedBy;

  String get sarifLevel => switch (severity) {
        'HIGH' => 'error',
        'MEDIUM' => 'warning',
        _ => 'note',
      };

  Map<String, dynamic> toJson() => {
        'package': packageName,
        'version': version,
        'kind': kind.name,
        'severity': severity,
        'message': message,
        'daysSinceLastPublish': daysSinceLastPublish,
        if (replacedBy != null) 'replacedBy': replacedBy,
      };
}
