import 'dart:convert';
import 'dart:io';

import 'package:pubguardian/src/formatters/json_formatter.dart';
import 'package:pubguardian/src/formatters/sarif_formatter.dart';
import 'package:pubguardian/src/lockfile/lockfile_parser.dart';
import 'package:pubguardian/src/models/license_info.dart';
import 'package:pubguardian/src/models/package_health.dart';
import 'package:pubguardian/src/models/severity.dart';
import 'package:pubguardian/src/models/vulnerability.dart';
import 'package:pubguardian/src/pubdev/pubdev_client.dart';
import 'package:pubguardian/src/runner.dart';
import 'package:test/test.dart';

class _FakePubDev extends PubDevClient {
  _FakePubDev(this.health);

  final List<PackageHealth> health;

  @override
  Future<List<PackageHealth>> fetchHealth(
    List<LockedPackage> packages, {
    Map<String, String?> constraintMap = const {},
    void Function(int done, int total)? onProgress,
  }) async =>
      health;
}

PackageHealth _health({
  required String name,
  DateTime? lastPublish,
  LicenseInfo? license,
  String? constraint,
}) =>
    PackageHealth(
      name: name,
      resolvedVersion: '1.0.0',
      latestVersion: '1.0.0',
      latestPublished: lastPublish ?? DateTime(2026, 7, 1),
      isDiscontinued: false,
      replacedBy: null,
      license: license ?? LicenseInfo.unknown(),
      repositoryUrl: null,
      constraintRaw: constraint,
      isDirect: true,
    );

PackageVulnerabilities _vulnPkg(String name) => PackageVulnerabilities(
      name: name,
      version: '1.0.0',
      isDirect: true,
      vulnerabilities: [
        Vulnerability(
          id: 'GHSA-$name',
          summary: 'CVE in $name',
          severity: Severity.critical,
          fixedVersion: '1.0.1',
          aliases: const [],
          detailsUrl: 'https://osv.dev/vulnerability/GHSA-$name',
        ),
      ],
    );

void main() {
  late Directory tmpDir;
  late String lockPath;
  late String pubspecPath;

  setUp(() {
    tmpDir = Directory.systemTemp.createTempSync('pubguardian_ignore_');
    lockPath = '${tmpDir.path}/pubspec.lock';
    pubspecPath = '${tmpDir.path}/pubspec.yaml';
    File(lockPath).writeAsStringSync('''
packages:
  pkg_a:
    dependency: "direct main"
    source: hosted
    version: "1.0.0"
  pkg_b:
    dependency: "direct main"
    source: hosted
    version: "1.0.0"
  ignored_pkg:
    dependency: "direct main"
    source: hosted
    version: "1.0.0"
sdks:
  dart: ">=3.0.0 <4.0.0"
''');
    File(pubspecPath).writeAsStringSync('''
name: test_app
version: 1.0.0
dependencies:
  pkg_a: ^1.0.0
  pkg_b: ^1.0.0
  ignored_pkg: any
''');
  });

  tearDown(() => tmpDir.deleteSync(recursive: true));

  Future<ScanResult> runScan({Set<String> ignoredPackages = const {}}) async {
    final health = [
      _health(name: 'pkg_a', lastPublish: DateTime(2000)),
      _health(
        name: 'ignored_pkg',
        lastPublish: DateTime(2000),
        license: LicenseInfo.fromString(
          'GPL-3.0-only',
          source: LicenseSource.pubspec,
        ),
        constraint: 'any',
      ),
      _health(
        name: 'pkg_b',
        license: LicenseInfo.fromString('MIT', source: LicenseSource.pubspec),
      ),
    ];
    final runner = Runner(
      pubDevClient: _FakePubDev(health),
      osvQuery: (_) async => [
        _vulnPkg('pkg_a'),
        _vulnPkg('ignored_pkg'),
        const PackageVulnerabilities(
          name: 'pkg_b',
          version: '1.0.0',
          isDirect: true,
          vulnerabilities: [],
        ),
      ],
    );
    try {
      return await runner.run(
        ScanConfig(
          lockfilePath: lockPath,
          pubspecPath: pubspecPath,
          ignoredPackages: ignoredPackages,
        ),
      );
    } finally {
      runner.close();
    }
  }

  test('ignored package is excluded from vulnerablePackages', () async {
    final result = await runScan(ignoredPackages: {'ignored_pkg'});
    final names = result.report.vulnerablePackages.map((r) => r.name).toList();
    expect(names, ['pkg_a']);
  });

  test('ignored package is excluded from health findings', () async {
    final result = await runScan(ignoredPackages: {'ignored_pkg'});
    final names = result.healthFindings.map((f) => f.packageName).toList();
    expect(names, ['pkg_a']);
  });

  test('ignored package is excluded from license findings', () async {
    final result = await runScan(ignoredPackages: {'ignored_pkg'});
    expect(result.licenseFindings, isEmpty);
  });

  test('ignored package is excluded from constraint findings', () async {
    final result = await runScan(ignoredPackages: {'ignored_pkg'});
    expect(result.report.constraintFindings, isEmpty);
  });

  test('ignored package still counts toward the SBOM inventory', () async {
    final result = await runScan(ignoredPackages: {'ignored_pkg'});
    expect(result.report.totalVulnerabilities, 2);
    expect(result.report.reportableVulnerabilities, 1);
    expect(result.report.totalPackages, 3);
  });

  test('without ignoring, the package is reported everywhere', () async {
    final result = await runScan();
    expect(result.report.vulnerablePackages, hasLength(2));
    expect(
      result.healthFindings.map((f) => f.packageName),
      contains('ignored_pkg'),
    );
    expect(result.licenseFindings, hasLength(1));
    expect(result.report.constraintFindings, hasLength(1));
  });

  test('JSON summary uses reportable (non-ignored) counts', () async {
    final result = await runScan(ignoredPackages: {'ignored_pkg'});
    final json = jsonDecode(
      formatJson(
        result.report,
        licenseFindings: result.licenseFindings,
        healthFindings: result.healthFindings,
      ),
    ) as Map<String, dynamic>;
    final summary = json['summary'] as Map<String, dynamic>;
    expect(summary['totalVulnerabilities'], 1);
    expect(summary['vulnerablePackages'], 1);
    final vulns = json['vulnerabilities'] as List;
    expect(
      vulns.map((v) => (v as Map)['name']),
      isNot(contains('ignored_pkg')),
    );
  });

  test('SARIF omits rules and results for the ignored package', () async {
    final result = await runScan(ignoredPackages: {'ignored_pkg'});
    final sarif = jsonDecode(
      SarifFormatter().format(
        result.report,
        toolVersion: 'test',
        licenseFindings: result.licenseFindings,
        healthFindings: result.healthFindings,
        ignoredPackages: result.report.ignoredPackages,
      ),
    ) as Map<String, dynamic>;
    final run = (sarif['runs'] as List).first as Map<String, dynamic>;
    final driver =
        (run['tool'] as Map<String, dynamic>)['driver'] as Map<String, dynamic>;
    final ruleIds = (driver['rules'] as List)
        .map((r) => (r as Map<String, dynamic>)['id'] as String)
        .toList();
    final resultIds = (run['results'] as List)
        .map((r) => (r as Map<String, dynamic>)['ruleId'] as String)
        .toList();

    expect(ruleIds, contains('GHSA-pkg_a'));
    expect(ruleIds, isNot(contains('GHSA-ignored_pkg')));
    expect(resultIds, contains('GHSA-pkg_a'));
    expect(resultIds, isNot(contains('GHSA-ignored_pkg')));
  });
}
