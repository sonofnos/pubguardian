library;

import 'package_health.dart';
import 'vulnerability.dart';

/// The complete output of a single pubguardian scan run.
class ScanReport {
  /// Creates a [ScanReport].
  const ScanReport({
    required this.projectName,
    required this.projectVersion,
    required this.scannedAt,
    required this.cveResults,
    required this.healthResults,
    required this.constraintFindings,
    required this.skippedPackages,
  });

  /// Project name from pubspec.yaml.
  final String projectName;

  /// Project version from pubspec.yaml.
  final String projectVersion;

  /// When the scan was executed.
  final DateTime scannedAt;

  /// One entry per scanned package — may have an empty vulnerabilities list.
  final List<PackageVulnerabilities> cveResults;

  /// Health metadata (empty when `--skip-health`).
  final List<PackageHealth> healthResults;

  /// Version-constraint warnings from [ConstraintAnalyser].
  final List<ConstraintFinding> constraintFindings;

  /// git/path/sdk deps — can't be scanned via OSV.dev.
  final List<String> skippedPackages;

  /// Total number of packages scanned.
  int get totalPackages => cveResults.length;

  /// Packages that have at least one vulnerability.
  List<PackageVulnerabilities> get vulnerablePackages =>
      cveResults.where((r) => r.isVulnerable).toList();

  /// Sum of all vulnerabilities across all packages.
  int get totalVulnerabilities =>
      cveResults.fold(0, (s, r) => s + r.vulnerabilities.length);
}
