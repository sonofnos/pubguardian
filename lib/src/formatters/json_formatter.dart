library;

import 'dart:convert';

import '../analysers/health_analyser.dart';
import '../analysers/license_analyser.dart';
import '../models/scan_report.dart';

/// Returns the full report as a JSON string.
///
/// The caller decides whether to write it to stdout or a file.
String formatJson(
  ScanReport report, {
  required List<LicenseFinding> licenseFindings,
  required List<HealthFinding> healthFindings,
}) {
  final out = {
    'tool': 'pubguardian',
    'scannedAt': report.scannedAt.toIso8601String(),
    'project': {
      'name': report.projectName,
      'version': report.projectVersion,
    },
    'summary': {
      'totalPackages': report.totalPackages,
      'vulnerablePackages': report.vulnerablePackages.length,
      'totalVulnerabilities': report.totalVulnerabilities,
      'licenseViolations': licenseFindings.length,
      'healthIssues': healthFindings.length,
      'constraintWarnings': report.constraintFindings.length,
    },
    'vulnerabilities': report.cveResults
        .where((r) => r.isVulnerable)
        .map((r) => r.toJson())
        .toList(),
    'licenseFindings': licenseFindings.map((f) => f.toJson()).toList(),
    'healthFindings': healthFindings.map((f) => f.toJson()).toList(),
    'constraintFindings':
        report.constraintFindings.map((f) => f.toJson()).toList(),
    if (report.skippedPackages.isNotEmpty)
      'skippedPackages': report.skippedPackages,
  };

  return const JsonEncoder.withIndent('  ').convert(out);
}
