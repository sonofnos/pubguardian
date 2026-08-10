// CycloneDX 1.6 SBOM output.
// Compatible with OWASP Dependency-Track and GitHub Dependency Review.
// Components use pkg:pub/{name}@{version} PURLs.
// CVE findings are embedded as VEX data.
library;

import 'dart:convert';
import 'dart:math';

import '../lockfile/lockfile_parser.dart';
import '../models/package_health.dart';
import '../models/scan_report.dart';

/// CycloneDX 1.6 SBOM formatter.
///
/// Compatible with OWASP Dependency-Track and GitHub Dependency Review.
/// Components use `pkg:pub/{name}@{version}` PURLs.
/// CVE findings are embedded as VEX data.
class CycloneDxFormatter {
  /// Format the report as a CycloneDX 1.6 SBOM JSON string.
  String format(
    ScanReport report, {
    required String toolVersion,
    bool prettyPrint = true,
  }) {
    final bom = {
      'bomFormat': 'CycloneDX',
      'specVersion': '1.6',
      'serialNumber': _urnUuid(),
      'version': 1,
      'metadata': _metadata(report, toolVersion),
      'components': _components(report),
      if (report.totalVulnerabilities > 0) 'vulnerabilities': _vulns(report),
      'dependencies': _deps(report),
    };

    final enc =
        prettyPrint ? const JsonEncoder.withIndent('  ') : const JsonEncoder();
    return enc.convert(bom);
  }

  Map<String, dynamic> _metadata(ScanReport report, String toolVersion) => {
        'timestamp': report.scannedAt.toUtc().toIso8601String(),
        'tools': [
          {
            'type': 'application',
            'name': 'pubguardian',
            'version': toolVersion,
            'externalReferences': [
              {
                'type': 'website',
                'url': 'https://pub.dev/packages/pubguardian',
              },
            ],
          },
        ],
        'component': {
          'type': 'application',
          'bom-ref': '${report.projectName}@${report.projectVersion}',
          'name': report.projectName,
          'version': report.projectVersion,
        },
        'properties': [
          {
            'name': 'pubguardian:scannedPackages',
            'value': '${report.totalPackages}',
          },
          {
            'name': 'pubguardian:vulnerablePackages',
            'value': '${report.vulnerablePackages.length}',
          },
        ],
      };

  List<Map<String, dynamic>> _components(ScanReport report) {
    // name → health for richer data.
    final healthByName = <String, PackageHealth>{
      for (final h in report.healthResults) h.name: h,
    };

    final packages = report.allPackages.isEmpty
        ? report.cveResults
            .map(
              (r) => LockedPackage(
                name: r.name,
                version: r.version,
                source: 'hosted',
                isDirect: r.isDirect,
              ),
            )
            .toList()
        : report.allPackages;
    return packages.map((pkg) {
      final purl = pkg.source == 'hosted'
          ? 'pkg:pub/${pkg.name}@${pkg.version}'
          : 'pkg:generic/${pkg.name}@${pkg.version}';
      final health = healthByName[pkg.name];

      final component = <String, dynamic>{
        'type': 'library',
        'bom-ref': purl,
        'name': pkg.name,
        'version': pkg.version,
        'purl': purl,
        'scope': 'required',
        if (pkg.source != 'hosted')
          'properties': [
            {'name': 'pubguardian:source', 'value': pkg.source},
          ],
      };

      if (health != null && !health.license.isUnknown) {
        component['licenses'] = [
          {
            'license': health.license.identifiers.length == 1
                ? {'id': health.license.identifiers.single}
                : {'expression': health.license.identifiers.join(' OR ')},
          },
        ];
      }

      final refs = <Map<String, dynamic>>[
        if (pkg.source == 'hosted')
          {'type': 'website', 'url': 'https://pub.dev/packages/${pkg.name}'},
      ];
      if (health?.repositoryUrl != null) {
        refs.add({'type': 'vcs', 'url': health!.repositoryUrl!});
      }
      refs.add({
        'type': 'distribution',
        if (pkg.source == 'hosted')
          'url':
              'https://pub.dev/api/archives/${pkg.name}-${pkg.version}.tar.gz',
      });
      component['externalReferences'] = refs;

      if (health != null) {
        component['properties'] = [
          ...((component['properties'] as List?) ?? const []),
          {
            'name': 'pubguardian:latestVersion',
            'value': health.latestVersion,
          },
          {
            'name': 'pubguardian:daysSinceLastPublish',
            'value': health.daysSinceLastPublish?.toString() ?? 'unknown',
          },
          if (health.isDiscontinued)
            {'name': 'pubguardian:isDiscontinued', 'value': 'true'},
          if (health.replacedBy != null)
            {'name': 'pubguardian:replacedBy', 'value': health.replacedBy!},
        ];
      }

      return component;
    }).toList();
  }

  List<Map<String, dynamic>> _vulns(ScanReport report) {
    final vulns = <Map<String, dynamic>>[];

    for (final r in report.cveResults) {
      for (final v in r.vulnerabilities) {
        final purl = 'pkg:pub/${r.name}@${r.version}';
        vulns.add({
          'bom-ref': 'vuln-${v.id}-${r.name}',
          'id': v.id,
          'source': {'name': 'OSV.dev', 'url': v.detailsUrl},
          'ratings': [
            {
              'source': {'name': 'OSV.dev'},
              'severity': v.severity.name,
            },
          ],
          if (v.aliases.isNotEmpty)
            'references': v.aliases
                .map((a) => {'url': 'https://osv.dev/vulnerability/$a'})
                .toList(),
          'description': v.summary,
          if (v.fixedVersion != null)
            'remediations': [
              {
                'type': 'upgrade',
                'target': 'pkg:pub/${r.name}@${v.fixedVersion}',
              }
            ],
          'affects': [
            {
              'ref': purl,
              'versions': [
                {'version': r.version, 'status': 'affected'},
                if (v.fixedVersion != null)
                  {'version': v.fixedVersion, 'status': 'unaffected'},
              ],
            },
          ],
        });
      }
    }

    return vulns;
  }

  List<Map<String, dynamic>> _deps(ScanReport report) {
    final projectRef = '${report.projectName}@${report.projectVersion}';
    final packages = report.allPackages.isEmpty
        ? report.cveResults
            .map(
              (r) => LockedPackage(
                name: r.name,
                version: r.version,
                source: 'hosted',
                isDirect: r.isDirect,
              ),
            )
            .toList()
        : report.allPackages;
    String ref(LockedPackage pkg) => pkg.source == 'hosted'
        ? 'pkg:pub/${pkg.name}@${pkg.version}'
        : 'pkg:generic/${pkg.name}@${pkg.version}';
    final byName = {for (final pkg in packages) pkg.name: pkg};
    final directDeps = packages.where((r) => r.isDirect).map(ref).toList();

    return [
      {'ref': projectRef, 'dependsOn': directDeps},
      ...packages.map(
        (pkg) => {
          'ref': ref(pkg),
          'dependsOn': (report.dependencyGraph[pkg.name] ?? const [])
              .map((name) => byName[name])
              .whereType<LockedPackage>()
              .map(ref)
              .toList(),
        },
      ),
    ];
  }

  // UUID v4 generated from a pseudo-random number generator.
  // Uniqueness per run is sufficient — does not need to be cryptographically secure.
  String _urnUuid() {
    final rng = Random();
    final bytes = List<int>.generate(16, (_) => rng.nextInt(256));
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 10xx
    final hex = bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    return 'urn:uuid:${hex.substring(0, 8)}-'
        '${hex.substring(8, 12)}-'
        '${hex.substring(12, 16)}-'
        '${hex.substring(16, 20)}-'
        '${hex.substring(20)}';
  }
}
