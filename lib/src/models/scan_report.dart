library;

import '../lockfile/lockfile_parser.dart';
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
    this.ignoredPackages = const {},
    this.allPackages = const [],
    this.dependencyGraph = const {},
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

  /// Package names suppressed from findings (see `--ignore-package`).
  ///
  /// The SBOM inventory is unaffected — ignored packages still appear as
  /// components, only their findings are suppressed.
  final Set<String> ignoredPackages;

  /// Every locked package, including git/path/sdk packages omitted from OSV.
  final List<LockedPackage> allPackages;

  /// Dependency names by package name, collected from `dart pub deps --json`.
  final Map<String, List<String>> dependencyGraph;

  /// Total number of packages scanned.
  int get totalPackages => cveResults.length;

  /// Packages that have at least one vulnerability and are not ignored.
  List<PackageVulnerabilities> get vulnerablePackages => cveResults
      .where((r) => r.isVulnerable && !ignoredPackages.contains(r.name))
      .toList();

  /// Sum of all vulnerabilities across all packages.
  ///
  /// Includes ignored packages — used by the SBOM which mirrors the full
  /// dependency tree.
  int get totalVulnerabilities =>
      cveResults.fold(0, (s, r) => s + r.vulnerabilities.length);

  /// Vulnerabilities reported to the user, excluding ignored packages.
  int get reportableVulnerabilities => cveResults.fold(
        0,
        (s, r) =>
            s +
            (ignoredPackages.contains(r.name) ? 0 : r.vulnerabilities.length),
      );
}
