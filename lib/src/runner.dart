import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:yaml/yaml.dart';

import 'analysers/constraint_analyser.dart';
import 'analysers/health_analyser.dart';
import 'analysers/license_analyser.dart';
import 'lockfile/lockfile_parser.dart';
import 'models/package_health.dart';
import 'models/scan_report.dart';
import 'models/severity.dart';
import 'models/vulnerability.dart';
import 'osv/osv_client.dart';
import 'pubdev/pubdev_client.dart';

/// All the knobs for a single scan run.
class ScanConfig {
  /// Creates a [ScanConfig] with sensible defaults.
  const ScanConfig({
    this.lockfilePath = 'pubspec.lock',
    this.pubspecPath = 'pubspec.yaml',
    this.minSeverity = Severity.unknown,
    this.ignoredIds = const {},
    this.ignoredPackages = const {},
    this.licensePolicy = LicensePolicy.commercial,
    this.abandonedThresholdDays = 365,
    this.skipHealthCheck = false,
    this.skipLicenseCheck = false,
    this.skipConstraintCheck = false,
  });

  /// Path to pubspec.lock.
  final String lockfilePath;

  /// Path to pubspec.yaml.
  final String pubspecPath;

  /// Minimum CVE severity to report.
  final Severity minSeverity;

  /// CVE / GHSA IDs to suppress from output and exit-code decisions.
  final Set<String> ignoredIds;

  /// Package names to suppress all findings for (CVEs, health, license,
  /// constraints). The SBOM still lists them — this only silences alerts.
  final Set<String> ignoredPackages;

  /// License compliance policy to enforce.
  final LicensePolicy licensePolicy;

  /// Days without a release before flagging a package as abandoned.
  final int abandonedThresholdDays;

  /// Skip pub.dev + deps.dev calls — useful offline or when only CVEs matter.
  final bool skipHealthCheck;

  /// Skip license compliance analysis.
  final bool skipLicenseCheck;

  /// Skip version constraint analysis.
  final bool skipConstraintCheck;
}

/// What you get back from [Runner.run].
class ScanResult {
  /// Creates a [ScanResult].
  const ScanResult({
    required this.report,
    required this.licenseFindings,
    required this.healthFindings,
  });

  /// The full scan report.
  final ScanReport report;

  /// License policy violations found during the scan.
  final List<LicenseFinding> licenseFindings;

  /// Health issues found during the scan.
  final List<HealthFinding> healthFindings;
}

/// Runs the full scan pipeline and returns a [ScanResult].
///
/// Steps:
///   1. Parse pubspec.lock.
///   2. CVE scan via OSV.dev.
///   3. Fetch health metadata from pub.dev + deps.dev.
///   4. Run license, health, and constraint analysers.
///   5. Bundle into a [ScanReport].
class Runner {
  /// Inject a custom [PubDevClient] or OSV query function to mock network
  /// calls in tests.
  Runner({
    PubDevClient? pubDevClient,
    Future<List<PackageVulnerabilities>> Function(List<LockedPackage>)?
        osvQuery,
  })  : _pubDev = pubDevClient ?? PubDevClient(),
        _osvQuery = osvQuery ?? queryOsv;

  final PubDevClient _pubDev;
  final Future<List<PackageVulnerabilities>> Function(List<LockedPackage>)
      _osvQuery;

  /// Runs the full scan pipeline and returns a [ScanResult].
  ///
  /// [onStatus] is called with human-readable progress messages.
  Future<ScanResult> run(
    ScanConfig config, {
    void Function(String msg)? onStatus,
  }) async {
    final lockfile = parseLockfile(config.lockfilePath);
    final (projectName, projectVersion, constraintMap) =
        _parsePubspec(config.pubspecPath);

    final packages = lockfile.hostedPackages;
    final skipped =
        lockfile.skippedPackages.map((p) => '${p.name} (${p.source})').toList();

    if (packages.isEmpty) {
      return ScanResult(
        report: ScanReport(
          projectName: projectName,
          projectVersion: projectVersion,
          scannedAt: DateTime.now(),
          cveResults: const [],
          healthResults: const [],
          constraintFindings: const [],
          skippedPackages: skipped,
          ignoredPackages: config.ignoredPackages,
          allPackages: [
            ...lockfile.hostedPackages,
            ...lockfile.skippedPackages,
          ],
        ),
        licenseFindings: const [],
        healthFindings: const [],
      );
    }

    // CVE scan.
    const batchSize = 100;
    final totalBatches = (packages.length / batchSize).ceil();
    onStatus?.call(
      'Scanning ${packages.length} packages against OSV.dev'
      '${totalBatches > 1 ? ' in $totalBatches batches' : ''}...',
    );
    final cveResults = await _osvQuery(packages);
    onStatus?.call('CVE scan complete.');

    // Health fetch.
    List<PackageHealth> healthResults;
    if (config.skipHealthCheck) {
      healthResults = const [];
    } else {
      onStatus?.call(
        'Fetching health metadata for ${packages.length} packages...',
      );
      healthResults = await _pubDev.fetchHealth(
        packages,
        constraintMap: constraintMap,
        onProgress: (done, total) =>
            onStatus?.call('  pub.dev: $done / $total...'),
      );
      onStatus?.call('Health fetch complete.');
    }

    final constraintFindings = (config.skipConstraintCheck
            ? <ConstraintFinding>[]
            : const ConstraintAnalyser().analyse(healthResults))
        .where((f) => !config.ignoredPackages.contains(f.packageName))
        .toList();

    // License check needs health data — skip both together if health is off.
    final licenseFindings = (config.skipLicenseCheck || config.skipHealthCheck)
        ? <LicenseFinding>[]
        : LicenseAnalyser(policy: config.licensePolicy).analyse(healthResults);
    licenseFindings
        .removeWhere((f) => config.ignoredPackages.contains(f.packageName));

    final healthFindings = (config.skipHealthCheck
            ? <HealthFinding>[]
            : HealthAnalyser(
                abandonedThresholdDays: config.abandonedThresholdDays,
              ).analyse(healthResults))
        .where((f) => !config.ignoredPackages.contains(f.packageName))
        .toList();

    final report = ScanReport(
      projectName: projectName,
      projectVersion: projectVersion,
      scannedAt: DateTime.now(),
      cveResults: cveResults,
      healthResults: healthResults,
      constraintFindings: constraintFindings,
      skippedPackages: skipped,
      ignoredPackages: config.ignoredPackages,
      allPackages: [...lockfile.hostedPackages, ...lockfile.skippedPackages],
      dependencyGraph: await _loadDependencyGraph(config.pubspecPath),
    );

    return ScanResult(
      report: report,
      licenseFindings: licenseFindings,
      healthFindings: healthFindings,
    );
  }

  Future<Map<String, List<String>>> _loadDependencyGraph(
    String pubspecPath,
  ) async {
    try {
      final result = await Process.run(
        'dart',
        ['pub', 'deps', '--json'],
        workingDirectory: File(pubspecPath).absolute.parent.path,
      ).timeout(const Duration(seconds: 15));
      if (result.exitCode != 0) return const {};
      final json = jsonDecode(result.stdout as String) as Map<String, dynamic>;
      final packages = json['packages'] as List? ?? const [];
      return {
        for (final entry in packages.cast<Map>())
          if (entry['name'] is String)
            entry['name'] as String:
                ((entry['dependencies'] as List?) ?? const [])
                    .whereType<String>()
                    .toList(),
      };
    } on ProcessException catch (_) {
      return const {};
    } on TimeoutException catch (_) {
      return const {};
    } on FormatException catch (_) {
      return const {};
    }
  }

  /// Closes the underlying HTTP client.
  void close() => _pubDev.close();

  // Pull name, version, and dependency constraints from pubspec.yaml.
  // Returns safe defaults if the file is missing or malformed.
  (String, String, Map<String, String?>) _parsePubspec(String path) {
    final file = File(path);
    if (!file.existsSync()) return ('unknown', '0.0.0', {});

    try {
      final yaml = loadYaml(file.readAsStringSync()) as YamlMap;
      final name = (yaml['name'] as String?) ?? 'unknown';
      final version = (yaml['version'] as String?) ?? '0.0.0';

      final constraints = <String, String?>{};
      for (final section in const ['dependencies', 'dev_dependencies']) {
        final deps = yaml[section];
        if (deps is! YamlMap) continue;
        for (final entry in deps.entries) {
          final pkgName = entry.key as String;
          final value = entry.value;
          if (value is String) {
            constraints[pkgName] = value;
          } else if (value is YamlMap) {
            // e.g. http: {version: '^1.0.0', hosted: ...}
            constraints[pkgName] = value['version'] as String?;
          } else {
            constraints[pkgName] = null;
          }
        }
      }

      return (name, version, constraints);
    } on FormatException {
      return ('unknown', '0.0.0', {});
    }
  }
}
