import 'dart:convert';

import 'package:pubguardian/src/analysers/health_analyser.dart';
import 'package:pubguardian/src/analysers/license_analyser.dart';
import 'package:pubguardian/src/formatters/sarif_formatter.dart';
import 'package:pubguardian/src/models/license_info.dart';
import 'package:pubguardian/src/models/package_health.dart';
import 'package:pubguardian/src/models/scan_report.dart';
import 'package:pubguardian/src/models/severity.dart';
import 'package:pubguardian/src/models/vulnerability.dart';
import 'package:test/test.dart';

PackageVulnerabilities _vulnPkg(
  String name,
  List<Vulnerability> vulns, {
  bool isDirect = true,
}) =>
    PackageVulnerabilities(
      name: name,
      version: '1.0.0',
      isDirect: isDirect,
      vulnerabilities: vulns,
    );

Vulnerability _vuln(String id, Severity sev) => Vulnerability(
      id: id,
      summary: 'Test vulnerability $id',
      severity: sev,
      fixedVersion: '1.0.1',
      aliases: ['CVE-2024-99999'],
      detailsUrl: 'https://osv.dev/vulnerability/$id',
    );

ScanReport _report({
  List<PackageVulnerabilities> cveResults = const [],
  List<ConstraintFinding> constraintFindings = const [],
}) =>
    ScanReport(
      projectName: 'test_app',
      projectVersion: '1.0.0',
      scannedAt: DateTime(2024, 7, 1),
      cveResults: cveResults,
      healthResults: const [],
      constraintFindings: constraintFindings,
      skippedPackages: const [],
    );

void main() {
  final fmt = SarifFormatter();

  Map<String, dynamic> decode(String s) =>
      jsonDecode(s) as Map<String, dynamic>;

  Map<String, dynamic> firstRun(String s) =>
      (decode(s)['runs'] as List).first as Map<String, dynamic>;

  group('schema compliance', () {
    test('output is valid JSON', () {
      expect(
        () => decode(
          fmt.format(
            _report(),
            toolVersion: '0.1.0',
            licenseFindings: const [],
            healthFindings: const [],
          ),
        ),
        returnsNormally,
      );
    });

    test('correct schema and version', () {
      final sarif = decode(
        fmt.format(
          _report(),
          toolVersion: '0.1.0',
          licenseFindings: const [],
          healthFindings: const [],
        ),
      );
      expect(
        sarif[r'$schema'],
        'https://json.schemastore.org/sarif-2.1.0.json',
      );
      expect(sarif['version'], '2.1.0');
    });

    test('tool driver has correct name and version', () {
      final run = firstRun(
        fmt.format(
          _report(),
          toolVersion: '1.2.3',
          licenseFindings: const [],
          healthFindings: const [],
        ),
      );
      final driver = (run['tool'] as Map<String, dynamic>)['driver']
          as Map<String, dynamic>;
      expect(driver['name'], 'pubguardian');
      expect(driver['version'], '1.2.3');
    });

    test('results array present when no findings', () {
      final run = firstRun(
        fmt.format(
          _report(),
          toolVersion: '0.1.0',
          licenseFindings: const [],
          healthFindings: const [],
        ),
      );
      expect((run['results'] as List), isEmpty);
    });
  });

  group('CVE results', () {
    test('emits one result per vulnerability', () {
      final report = _report(
        cveResults: [
          _vulnPkg('pkg', [
            _vuln('GHSA-aaaa-1111-2222', Severity.critical),
            _vuln('GHSA-bbbb-3333-4444', Severity.high),
          ]),
        ],
      );
      final run = firstRun(
        fmt.format(
          report,
          toolVersion: '0.1.0',
          licenseFindings: const [],
          healthFindings: const [],
        ),
      );
      expect((run['results'] as List).length, 2);
    });

    test('critical maps to level "error"', () {
      final report = _report(
        cveResults: [
          _vulnPkg('pkg', [_vuln('GHSA-crit', Severity.critical)]),
        ],
      );
      final run = firstRun(
        fmt.format(
          report,
          toolVersion: '0.1.0',
          licenseFindings: const [],
          healthFindings: const [],
        ),
      );
      final result = (run['results'] as List).first as Map<String, dynamic>;
      expect(result['level'], 'error');
    });

    test('medium maps to level "warning"', () {
      final report = _report(
        cveResults: [
          _vulnPkg('pkg', [_vuln('GHSA-med', Severity.medium)]),
        ],
      );
      final run = firstRun(
        fmt.format(
          report,
          toolVersion: '0.1.0',
          licenseFindings: const [],
          healthFindings: const [],
        ),
      );
      final result = (run['results'] as List).first as Map<String, dynamic>;
      expect(result['level'], 'warning');
    });

    test('each result has partialFingerprints', () {
      final report = _report(
        cveResults: [
          _vulnPkg('pkg', [_vuln('GHSA-fp', Severity.high)]),
        ],
      );
      final run = firstRun(
        fmt.format(
          report,
          toolVersion: '0.1.0',
          licenseFindings: const [],
          healthFindings: const [],
        ),
      );
      final result = (run['results'] as List).first as Map<String, dynamic>;
      final fp = result['partialFingerprints'] as Map<String, dynamic>;
      expect(fp.containsKey('primaryLocationLineHash'), isTrue);
    });
  });

  group('license results', () {
    test('emits LIC-COPYLEFT result', () {
      final licenseFindings = [
        const LicenseFinding(
          packageName: 'gpl_pkg',
          version: '1.0.0',
          license: LicenseInfo(
            spdxId: 'GPL-3.0-only',
            risk: LicenseRisk.strongCopyleft,
            source: LicenseSource.pubspec,
          ),
          isDirect: true,
          issue: 'GPL copyleft.',
        ),
      ];
      final run = firstRun(
        fmt.format(
          _report(),
          toolVersion: '0.1.0',
          licenseFindings: licenseFindings,
          healthFindings: const [],
        ),
      );
      final result = (run['results'] as List).firstWhere(
        (r) => (r as Map<String, dynamic>)['ruleId'] == 'LIC-COPYLEFT',
      ) as Map<String, dynamic>;
      expect(result['level'], 'error');
    });
  });

  group('health results', () {
    test('emits HEALTH-DISCONTINUED result', () {
      const healthFindings = [
        HealthFinding(
          packageName: 'dead_pkg',
          version: '1.0.0',
          kind: HealthFindingKind.discontinued,
          severity: 'HIGH',
          message: 'Discontinued.',
          daysSinceLastPublish: 400,
        ),
      ];
      final run = firstRun(
        fmt.format(
          _report(),
          toolVersion: '0.1.0',
          licenseFindings: const [],
          healthFindings: healthFindings,
        ),
      );
      final result = (run['results'] as List).firstWhere(
        (r) => (r as Map<String, dynamic>)['ruleId'] == 'HEALTH-DISCONTINUED',
      ) as Map<String, dynamic>;
      expect(result['level'], 'error');
    });
  });

  group('rules catalogue', () {
    test('one rule per unique CVE ID', () {
      final report = _report(
        cveResults: [
          _vulnPkg('pkg1', [_vuln('GHSA-1111-2222-3333', Severity.high)]),
          _vulnPkg('pkg2', [_vuln('GHSA-4444-5555-6666', Severity.medium)]),
        ],
      );
      final run = firstRun(
        fmt.format(
          report,
          toolVersion: '0.1.0',
          licenseFindings: const [],
          healthFindings: const [],
        ),
      );
      final driver = (run['tool'] as Map<String, dynamic>)['driver']
          as Map<String, dynamic>;
      final ruleIds = (driver['rules'] as List)
          .map((r) => (r as Map<String, dynamic>)['id'] as String)
          .toSet();
      expect(ruleIds.contains('GHSA-1111-2222-3333'), isTrue);
      expect(ruleIds.contains('GHSA-4444-5555-6666'), isTrue);
    });
  });

  group('constraint findings', () {
    test('emits CONSTR-HIGH result for "any" constraint', () {
      final report = _report(
        constraintFindings: const [
          ConstraintFinding(
            packageName: 'risky_dep',
            constraintRaw: 'any',
            issue: 'Accepts any version.',
            severity: 'HIGH',
          ),
        ],
      );
      final run = firstRun(
        fmt.format(
          report,
          toolVersion: '0.1.0',
          licenseFindings: const [],
          healthFindings: const [],
        ),
      );
      final results = run['results'] as List;
      final constr = results.firstWhere(
        (r) => (r as Map<String, dynamic>)['ruleId'] == 'CONSTR-HIGH',
      ) as Map<String, dynamic>;
      expect(constr['level'], 'error');
      expect(
        (constr['message'] as Map<String, dynamic>)['text'],
        contains('risky_dep'),
      );
    });

    test('CONSTR-HIGH rule appears in driver rules', () {
      final report = _report(
        constraintFindings: const [
          ConstraintFinding(
            packageName: 'pkg',
            constraintRaw: 'any',
            issue: 'Unconstrained.',
            severity: 'HIGH',
          ),
        ],
      );
      final run = firstRun(
        fmt.format(
          report,
          toolVersion: '0.1.0',
          licenseFindings: const [],
          healthFindings: const [],
        ),
      );
      final driver = (run['tool'] as Map<String, dynamic>)['driver']
          as Map<String, dynamic>;
      final ruleIds = (driver['rules'] as List)
          .map((r) => (r as Map<String, dynamic>)['id'] as String)
          .toSet();
      expect(ruleIds.contains('CONSTR-HIGH'), isTrue);
    });

    test('CONSTR-MEDIUM maps to level "warning"', () {
      final report = _report(
        constraintFindings: const [
          ConstraintFinding(
            packageName: 'pkg',
            constraintRaw: '>=1.0.0',
            issue: 'No upper bound.',
            severity: 'MEDIUM',
          ),
        ],
      );
      final run = firstRun(
        fmt.format(
          report,
          toolVersion: '0.1.0',
          licenseFindings: const [],
          healthFindings: const [],
        ),
      );
      final results = run['results'] as List;
      final constr = results.firstWhere(
        (r) => (r as Map<String, dynamic>)['ruleId'] == 'CONSTR-MEDIUM',
      ) as Map<String, dynamic>;
      expect(constr['level'], 'warning');
    });
  });
}
