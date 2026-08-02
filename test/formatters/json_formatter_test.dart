import 'dart:convert';

import 'package:pubguardian/src/formatters/json_formatter.dart';
import 'package:pubguardian/src/models/package_health.dart';
import 'package:pubguardian/src/models/scan_report.dart';
import 'package:pubguardian/src/models/severity.dart';
import 'package:pubguardian/src/models/vulnerability.dart';
import 'package:test/test.dart';

ScanReport _emptyReport() => ScanReport(
      projectName: 'my_app',
      projectVersion: '1.0.0',
      scannedAt: DateTime(2024),
      cveResults: const [],
      healthResults: const [],
      constraintFindings: const [],
      skippedPackages: const [],
    );

ScanReport _reportWithVuln() => ScanReport(
      projectName: 'my_app',
      projectVersion: '1.0.0',
      scannedAt: DateTime(2024),
      cveResults: [
        const PackageVulnerabilities(
          name: 'http',
          version: '1.0.0',
          isDirect: true,
          vulnerabilities: [
            Vulnerability(
              id: 'GHSA-test-1234-5678',
              summary: 'Test vuln',
              severity: Severity.high,
              fixedVersion: '1.0.1',
              aliases: [],
              detailsUrl: 'https://osv.dev/vulnerability/GHSA-test-1234-5678',
            ),
          ],
        ),
        const PackageVulnerabilities(
          name: 'clean',
          version: '2.0.0',
          isDirect: false,
          vulnerabilities: [],
        ),
      ],
      healthResults: const [],
      constraintFindings: [
        const ConstraintFinding(
          packageName: 'risky',
          constraintRaw: 'any',
          issue: 'Accepts any version.',
          severity: 'HIGH',
        ),
      ],
      skippedPackages: const ['git_pkg (git)'],
    );

void main() {
  group('formatJson', () {
    test('returns valid JSON', () {
      final json = formatJson(
        _emptyReport(),
        licenseFindings: const [],
        healthFindings: const [],
      );
      expect(() => jsonDecode(json), returnsNormally);
    });

    test('top-level structure contains expected keys', () {
      final map = jsonDecode(
        formatJson(
          _emptyReport(),
          licenseFindings: const [],
          healthFindings: const [],
        ),
      ) as Map<String, dynamic>;
      expect(map['tool'], 'pubguardian');
      expect(map.containsKey('scannedAt'), isTrue);
      expect(map.containsKey('project'), isTrue);
      expect(map.containsKey('summary'), isTrue);
      expect(map.containsKey('vulnerabilities'), isTrue);
    });

    test('summary counts are correct', () {
      final map = jsonDecode(
        formatJson(
          _reportWithVuln(),
          licenseFindings: const [],
          healthFindings: const [],
        ),
      ) as Map<String, dynamic>;
      final summary = map['summary'] as Map<String, dynamic>;
      expect(summary['totalPackages'], 2);
      expect(summary['vulnerablePackages'], 1);
      expect(summary['totalVulnerabilities'], 1);
      expect(summary['constraintWarnings'], 1);
    });

    test('only vulnerable packages appear in vulnerabilities array', () {
      final map = jsonDecode(
        formatJson(
          _reportWithVuln(),
          licenseFindings: const [],
          healthFindings: const [],
        ),
      ) as Map<String, dynamic>;
      final vulns = map['vulnerabilities'] as List;
      expect(vulns.length, 1);
      expect((vulns.first as Map<String, dynamic>)['name'], 'http');
    });

    test('constraint findings are included', () {
      final map = jsonDecode(
        formatJson(
          _reportWithVuln(),
          licenseFindings: const [],
          healthFindings: const [],
        ),
      ) as Map<String, dynamic>;
      final constraints = map['constraintFindings'] as List;
      expect(constraints.length, 1);
      expect((constraints.first as Map<String, dynamic>)['package'], 'risky');
    });

    test('skippedPackages included when non-empty', () {
      final map = jsonDecode(
        formatJson(
          _reportWithVuln(),
          licenseFindings: const [],
          healthFindings: const [],
        ),
      ) as Map<String, dynamic>;
      expect(map.containsKey('skippedPackages'), isTrue);
      expect((map['skippedPackages'] as List).first, 'git_pkg (git)');
    });

    test('skippedPackages omitted when empty', () {
      final map = jsonDecode(
        formatJson(
          _emptyReport(),
          licenseFindings: const [],
          healthFindings: const [],
        ),
      ) as Map<String, dynamic>;
      expect(map.containsKey('skippedPackages'), isFalse);
    });

    test('project name and version are correct', () {
      final map = jsonDecode(
        formatJson(
          _emptyReport(),
          licenseFindings: const [],
          healthFindings: const [],
        ),
      ) as Map<String, dynamic>;
      final project = map['project'] as Map<String, dynamic>;
      expect(project['name'], 'my_app');
      expect(project['version'], '1.0.0');
    });
  });
}
