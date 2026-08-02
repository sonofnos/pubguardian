import 'dart:convert';

import 'package:pubguardian/src/formatters/cyclonedx_formatter.dart';
import 'package:pubguardian/src/models/license_info.dart';
import 'package:pubguardian/src/models/package_health.dart';
import 'package:pubguardian/src/models/scan_report.dart';
import 'package:pubguardian/src/models/severity.dart';
import 'package:pubguardian/src/models/vulnerability.dart';
import 'package:test/test.dart';

PackageVulnerabilities _pkg(
  String name, {
  bool isDirect = true,
  List<Vulnerability> vulns = const [],
}) =>
    PackageVulnerabilities(
      name: name,
      version: '2.1.0',
      isDirect: isDirect,
      vulnerabilities: vulns,
    );

PackageHealth _health(String name, {String spdxId = 'MIT'}) => PackageHealth(
      name: name,
      resolvedVersion: '2.1.0',
      latestVersion: '2.1.0',
      latestPublished: DateTime(2024),
      isDiscontinued: false,
      replacedBy: null,
      license: LicenseInfo.fromString(spdxId),
      repositoryUrl: 'https://github.com/example/$name',
      constraintRaw: '^2.0.0',
      isDirect: true,
    );

ScanReport _report({
  List<PackageVulnerabilities> cveResults = const [],
  List<PackageHealth> healthResults = const [],
}) =>
    ScanReport(
      projectName: 'my_app',
      projectVersion: '3.0.0',
      scannedAt: DateTime(2024, 8, 1),
      cveResults: cveResults,
      healthResults: healthResults,
      constraintFindings: const [],
      skippedPackages: const [],
    );

void main() {
  final fmt = CycloneDxFormatter();

  Map<String, dynamic> decode(String s) =>
      jsonDecode(s) as Map<String, dynamic>;

  group('schema compliance', () {
    test('output is valid JSON', () {
      expect(
        () => decode(fmt.format(_report(), toolVersion: '0.1.0')),
        returnsNormally,
      );
    });

    test('bomFormat is CycloneDX', () {
      expect(
        decode(fmt.format(_report(), toolVersion: '0.1.0'))['bomFormat'],
        'CycloneDX',
      );
    });

    test('specVersion is 1.6', () {
      expect(
        decode(fmt.format(_report(), toolVersion: '0.1.0'))['specVersion'],
        '1.6',
      );
    });

    test('serialNumber is a urn:uuid', () {
      expect(
        decode(fmt.format(_report(), toolVersion: '0.1.0'))['serialNumber'],
        startsWith('urn:uuid:'),
      );
    });

    test('metadata contains tool name and project', () {
      final bom = decode(fmt.format(_report(), toolVersion: '0.2.0'));
      final metadata = bom['metadata'] as Map<String, dynamic>;
      final tools = (metadata['tools'] as List).first as Map<String, dynamic>;
      expect(tools['name'], 'pubguardian');
      expect(tools['version'], '0.2.0');
      final comp = metadata['component'] as Map<String, dynamic>;
      expect(comp['name'], 'my_app');
    });
  });

  group('components', () {
    test('one component per cveResult entry', () {
      final bom = decode(
        fmt.format(
          _report(cveResults: [_pkg('http'), _pkg('dio', isDirect: false)]),
          toolVersion: '0.1.0',
        ),
      );
      expect((bom['components'] as List).length, 2);
    });

    test('correct PURL format', () {
      final bom = decode(
        fmt.format(
          _report(cveResults: [_pkg('provider')]),
          toolVersion: '0.1.0',
        ),
      );
      final comp = (bom['components'] as List).first as Map<String, dynamic>;
      expect(comp['purl'], 'pkg:pub/provider@2.1.0');
    });

    test('direct dep has scope required, transitive has optional', () {
      final bom = decode(
        fmt.format(
          _report(
            cveResults: [
              _pkg('direct_dep', isDirect: true),
              _pkg('trans_dep', isDirect: false),
            ],
          ),
          toolVersion: '0.1.0',
        ),
      );
      final comps = bom['components'] as List;
      final direct = comps.firstWhere(
        (c) => (c as Map<String, dynamic>)['name'] == 'direct_dep',
      ) as Map<String, dynamic>;
      final trans = comps.firstWhere(
        (c) => (c as Map<String, dynamic>)['name'] == 'trans_dep',
      ) as Map<String, dynamic>;
      expect(direct['scope'], 'required');
      expect(trans['scope'], 'optional');
    });

    test('includes license when health data available', () {
      final bom = decode(
        fmt.format(
          _report(
            cveResults: [_pkg('apache_pkg')],
            healthResults: [_health('apache_pkg', spdxId: 'Apache-2.0')],
          ),
          toolVersion: '0.1.0',
        ),
      );
      final comp = (bom['components'] as List).first as Map<String, dynamic>;
      final licenses = comp['licenses'] as List;
      final licId = ((licenses.first as Map<String, dynamic>)['license']
          as Map<String, dynamic>)['id'];
      expect(licId, 'Apache-2.0');
    });
  });

  group('vulnerabilities (VEX)', () {
    test('no vulnerabilities key when no CVEs', () {
      final bom = decode(
        fmt.format(
          _report(cveResults: [_pkg('clean')]),
          toolVersion: '0.1.0',
        ),
      );
      expect(bom.containsKey('vulnerabilities'), isFalse);
    });

    test('emits one VEX entry per CVE finding', () {
      const vuln = Vulnerability(
        id: 'GHSA-test-1111-2222',
        summary: 'Test',
        severity: Severity.high,
        fixedVersion: '2.1.1',
        aliases: [],
        detailsUrl: 'https://osv.dev/vulnerability/GHSA-test-1111-2222',
      );
      final bom = decode(
        fmt.format(
          _report(
            cveResults: [
              _pkg('vuln_pkg', vulns: [vuln]),
            ],
          ),
          toolVersion: '0.1.0',
        ),
      );
      expect((bom['vulnerabilities'] as List).length, 1);
    });

    test('VEX entry has correct id and affects ref', () {
      const vuln = Vulnerability(
        id: 'GHSA-aaaa-bbbb-cccc',
        summary: 'Test',
        severity: Severity.high,
        fixedVersion: '2.1.1',
        aliases: [],
        detailsUrl: 'https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc',
      );
      final bom = decode(
        fmt.format(
          _report(
            cveResults: [
              _pkg('pkg', vulns: [vuln]),
            ],
          ),
          toolVersion: '0.1.0',
        ),
      );
      final v = (bom['vulnerabilities'] as List).first as Map<String, dynamic>;
      expect(v['id'], 'GHSA-aaaa-bbbb-cccc');
      final affectsRef =
          ((v['affects'] as List).first as Map<String, dynamic>)['ref'];
      expect(affectsRef, 'pkg:pub/pkg@2.1.0');
      expect(v['remediations'], isA<List>());
      final remediations = v['remediations'] as List;
      expect(
        (remediations.first as Map<String, dynamic>)['target'],
        contains('2.1.1'),
      );
    });
  });
}
