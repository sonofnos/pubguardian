// SARIF 2.1.0 output — compatible with GitHub Advanced Security and GitLab SAST.
//
// Rule ID prefixes:
//   CVE-*       OSV.dev advisories
//   LIC-*       license policy violations
//   HEALTH-*    abandoned / discontinued / outdated packages
//   CONSTR-*    loose version constraints
library;

import 'dart:convert';

import '../analysers/health_analyser.dart';
import '../analysers/license_analyser.dart';
import '../models/scan_report.dart';
import '../models/severity.dart';

/// SARIF 2.1.0 formatter compatible with GitHub Advanced Security and GitLab SAST.
class SarifFormatter {
  /// [prettyPrint] can be disabled to shave a few KB off large CI artifacts.
  /// [ignoredPackages] suppresses CVE findings for those package names.
  String format(
    ScanReport report, {
    required String toolVersion,
    required List<LicenseFinding> licenseFindings,
    required List<HealthFinding> healthFindings,
    Set<String> ignoredPackages = const {},
    bool prettyPrint = true,
  }) {
    final rules =
        _buildRules(report, licenseFindings, healthFindings, ignoredPackages);
    final results = _buildResults(
      report,
      licenseFindings,
      healthFindings,
      rules,
      ignoredPackages,
    );

    final sarif = {
      r'$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
      'version': '2.1.0',
      'runs': [
        {
          'tool': {
            'driver': {
              'name': 'pubguardian',
              'version': toolVersion,
              'semanticVersion': toolVersion,
              'informationUri': 'https://pub.dev/packages/pubguardian',
              'rules': rules.values.toList(),
            },
          },
          'automationDetails': {
            'id': 'pub-guard-scan/',
            'description': {
              'text': 'pubguardian supply-chain scan for ${report.projectName}',
            },
          },
          'originalUriBaseIds': {
            '%SRCROOT%': {'uri': './'},
          },
          'results': results,
        },
      ],
    };

    final enc =
        prettyPrint ? const JsonEncoder.withIndent('  ') : const JsonEncoder();
    return enc.convert(sarif);
  }

  Map<String, Map<String, dynamic>> _buildRules(
    ScanReport report,
    List<LicenseFinding> licenseFindings,
    List<HealthFinding> healthFindings,
    Set<String> ignoredPackages,
  ) {
    final rules = <String, Map<String, dynamic>>{};

    // One rule per unique OSV ID so the Security tab shows advisory details.
    for (final r in report.cveResults) {
      if (ignoredPackages.contains(r.name)) continue;
      for (final v in r.vulnerabilities) {
        rules[v.id] ??= {
          'id': v.id,
          'name': 'vulnerability/osv-advisory',
          'shortDescription': {'text': v.summary},
          'fullDescription': {'text': v.summary},
          'defaultConfiguration': {'level': _sevToSarif(v.severity)},
          'helpUri': v.detailsUrl,
          'help': {
            'text': 'See ${v.detailsUrl} for details and remediation.',
            'markdown':
                'See [${v.id}](${v.detailsUrl}) for details and remediation.',
          },
          'properties': {
            'tags': ['security', 'vulnerability', 'supply-chain'],
            'precision': 'high',
            'problem.severity': v.severity.priority <= Severity.high.priority
                ? 'error'
                : 'warning',
            'security-severity':
                v.severity.priority <= Severity.high.priority ? '9.0' : '5.0',
          },
        };
      }
    }

    if (licenseFindings.isNotEmpty) {
      rules['LIC-COPYLEFT'] ??= {
        'id': 'LIC-COPYLEFT',
        'name': 'license/copyleft-dependency',
        'shortDescription': {'text': 'Copyleft-licensed dependency detected'},
        'fullDescription': {
          'text': 'A dependency uses a copyleft license that may conflict with '
              'your project\'s license policy.',
        },
        'defaultConfiguration': {'level': 'error'},
        'help': {
          'text': 'Review the license against your policy. GPL/AGPL/SSPL are '
              'incompatible with most closed-source commercial software.',
          'markdown':
              'Review the license against your policy. `GPL`/`AGPL`/`SSPL` '
                  'are incompatible with most closed-source commercial software. '
                  'See [SPDX license list](https://spdx.org/licenses/).',
        },
        'properties': {
          'tags': ['license', 'legal', 'supply-chain'],
          'precision': 'high',
          'problem.severity': 'error',
          'security-severity': '7.0',
        },
      };
    }

    if (healthFindings.any((f) => f.kind == HealthFindingKind.abandoned)) {
      rules['HEALTH-ABANDONED'] ??= _healthRule(
        id: 'HEALTH-ABANDONED',
        name: 'health/abandoned-dependency',
        shortDesc: 'Potentially abandoned dependency',
        fullDesc:
            'No release for over a year. May have unpatched vulnerabilities '
            'or miss future SDK compatibility.',
        level: 'warning',
      );
    }

    if (healthFindings.any((f) => f.kind == HealthFindingKind.discontinued)) {
      rules['HEALTH-DISCONTINUED'] ??= _healthRule(
        id: 'HEALTH-DISCONTINUED',
        name: 'health/discontinued-dependency',
        shortDesc: 'Officially discontinued dependency',
        fullDesc: 'Publisher has marked this package discontinued. '
            'No further security or bug-fix updates.',
        level: 'error',
      );
    }

    if (healthFindings
        .any((f) => f.kind == HealthFindingKind.majorVersionBehind)) {
      rules['HEALTH-OUTDATED'] ??= _healthRule(
        id: 'HEALTH-OUTDATED',
        name: 'health/outdated-dependency',
        shortDesc: 'Dependency is behind by a major version',
        fullDesc: 'The locked version is at least one major behind latest. '
            'Major versions may carry security fixes.',
        level: 'note',
      );
    }

    if (healthFindings
        .any((f) => f.kind == HealthFindingKind.metadataUnavailable)) {
      rules['HEALTH-METADATA-UNAVAILABLE'] ??= _healthRule(
        id: 'HEALTH-METADATA-UNAVAILABLE',
        name: 'health/metadata-unavailable',
        shortDesc: 'Dependency metadata unavailable',
        fullDesc:
            'Freshness and discontinuation metadata could not be verified.',
        level: 'note',
      );
    }

    for (final c in report.constraintFindings) {
      final ruleId = 'CONSTR-${c.severity}';
      rules[ruleId] ??= {
        'id': ruleId,
        'name': 'dependency/loose-constraint',
        'shortDescription': {'text': 'Loose version constraint'},
        'fullDescription': {
          'text': 'The constraint is too broad and may allow unintended '
              'breaking changes.',
        },
        'defaultConfiguration': {'level': _strSevToSarif(c.severity)},
        'help': {
          'text': 'Tighten to "^x.y.z" to avoid unintended upgrades.',
        },
        'properties': {
          'tags': ['supply-chain', 'dependency'],
          'precision': 'high',
        },
      };
    }

    return rules;
  }

  List<Map<String, dynamic>> _buildResults(
    ScanReport report,
    List<LicenseFinding> licenseFindings,
    List<HealthFinding> healthFindings,
    Map<String, Map<String, dynamic>> rules,
    Set<String> ignoredPackages,
  ) {
    final results = <Map<String, dynamic>>[];
    final ruleIds = rules.keys.toList();

    for (final r in report.cveResults) {
      if (ignoredPackages.contains(r.name)) continue;
      for (final v in r.vulnerabilities) {
        results.add({
          'ruleId': v.id,
          'ruleIndex': ruleIds.indexOf(v.id),
          'level': _sevToSarif(v.severity),
          'message': {
            'text': '${r.name} ${r.version} — ${v.id}: ${v.summary}'
                '${v.fixedVersion != null ? ' (fix: ${v.fixedVersion})' : ''}',
          },
          'locations': [_pubspecLoc()],
          'partialFingerprints': {
            'primaryLocationLineHash': _fp(v.id, r.name),
          },
          'properties': {
            'advisory': v.detailsUrl,
            if (v.fixedVersion != null) 'fixedVersion': v.fixedVersion,
            'aliases': v.aliases,
          },
        });
      }
    }

    for (final f in licenseFindings) {
      results.add({
        'ruleId': 'LIC-COPYLEFT',
        'ruleIndex': ruleIds.indexOf('LIC-COPYLEFT'),
        'level': f.sarifLevel,
        'message': {'text': '${f.packageName} ${f.version}: ${f.issue}'},
        'locations': [_pubspecLoc()],
        'partialFingerprints': {
          'primaryLocationLineHash': _fp('LIC-COPYLEFT', f.packageName),
        },
        'properties': {
          'spdxId': f.license.spdxId,
          'riskTier': f.license.risk.name,
          'isDirect': f.isDirect,
        },
      });
    }

    for (final f in healthFindings) {
      final ruleId = switch (f.kind) {
        HealthFindingKind.discontinued => 'HEALTH-DISCONTINUED',
        HealthFindingKind.abandoned => 'HEALTH-ABANDONED',
        HealthFindingKind.majorVersionBehind => 'HEALTH-OUTDATED',
        HealthFindingKind.metadataUnavailable => 'HEALTH-METADATA-UNAVAILABLE',
      };
      results.add({
        'ruleId': ruleId,
        'ruleIndex': ruleIds.indexOf(ruleId),
        'level': f.sarifLevel,
        'message': {'text': '${f.packageName} ${f.version}: ${f.message}'},
        'locations': [_pubspecLoc()],
        'partialFingerprints': {
          'primaryLocationLineHash': _fp(ruleId, f.packageName),
        },
        'properties': {
          if (f.daysSinceLastPublish != null)
            'daysSinceLastPublish': f.daysSinceLastPublish,
          if (f.replacedBy != null) 'replacedBy': f.replacedBy,
        },
      });
    }

    for (final con in report.constraintFindings) {
      final ruleId = 'CONSTR-${con.severity}';
      results.add({
        'ruleId': ruleId,
        'ruleIndex': ruleIds.indexOf(ruleId),
        'level': _strSevToSarif(con.severity),
        'message': {
          'text': '${con.packageName} ("${con.constraintRaw}"): ${con.issue}',
        },
        'locations': [_pubspecLoc()],
        'partialFingerprints': {
          'primaryLocationLineHash':
              _fp(ruleId, '${con.packageName}:${con.constraintRaw}'),
        },
      });
    }

    return results;
  }

  Map<String, dynamic> _pubspecLoc() => {
        // All findings point to pubspec.yaml:1:1 because we don't run a YAML
        // position-tracking parser. It's valid SARIF — GitHub will link to the
        // file — but won't highlight the exact dependency line.
        'physicalLocation': {
          'artifactLocation': {
            'uri': 'pubspec.yaml',
            'uriBaseId': '%SRCROOT%',
          },
          'region': {
            'startLine': 1,
            'startColumn': 1,
            'endLine': 1,
            'endColumn': 1,
          },
        },
      };

  // djb2 hash — stable across runs so GitHub can deduplicate findings.
  String _fp(String ruleId, String context) {
    final s = '$ruleId:$context';
    var h = 5381;
    for (final cu in s.codeUnits) {
      h = ((h << 5) + h) ^ cu;
      h &= 0x7fffffff;
    }
    return '${h.toRadixString(16).padLeft(8, '0')}:1';
  }

  String _sevToSarif(Severity s) => switch (s) {
        Severity.critical || Severity.high => 'error',
        Severity.medium => 'warning',
        _ => 'note',
      };

  String _strSevToSarif(String s) => switch (s) {
        'HIGH' => 'error',
        'MEDIUM' => 'warning',
        _ => 'note',
      };

  Map<String, dynamic> _healthRule({
    required String id,
    required String name,
    required String shortDesc,
    required String fullDesc,
    required String level,
  }) =>
      {
        'id': id,
        'name': name,
        'shortDescription': {'text': shortDesc},
        'fullDescription': {'text': fullDesc},
        'defaultConfiguration': {'level': level},
        'help': {'text': fullDesc},
        'properties': {
          'tags': ['maintenance', 'supply-chain'],
          'precision': 'high',
          'problem.severity': level == 'error' ? 'error' : 'warning',
        },
      };
}
