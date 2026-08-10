library;

import 'dart:io';

import '../analysers/health_analyser.dart';
import '../analysers/license_analyser.dart';
import '../models/package_health.dart';
import '../models/scan_report.dart';
import '../models/severity.dart';
import 'color.dart' as c;

const _div = '────────────────────────────────────────────────────────────────';

/// Print the full report to stdout.
///
/// Returns the count of exit-worthy findings (HIGH CVEs, license errors,
/// discontinued packages).
int printText(
  ScanReport report, {
  required List<LicenseFinding> licenseFindings,
  required List<HealthFinding> healthFindings,
  Severity minSeverity = Severity.unknown,
  Set<String> ignoredIds = const {},
}) {
  _header(report);
  _skipped(report.skippedPackages);

  var exitCount = 0;
  exitCount +=
      _cveSection(report, minSeverity: minSeverity, ignoredIds: ignoredIds);
  _licenseSection(licenseFindings);
  exitCount += licenseFindings.where((f) => f.sarifLevel == 'error').length;
  _healthSection(healthFindings);
  exitCount += healthFindings.where((f) => f.severity == 'HIGH').length;
  _constraintSection(report.constraintFindings);
  exitCount +=
      report.constraintFindings.where((f) => f.severity == 'HIGH').length;
  _summary(report, licenseFindings, healthFindings);

  return exitCount;
}

void _header(ScanReport report) {
  stdout.writeln();
  stdout.writeln(
    '${c.bold('pubguardian')}  ${c.dim('—')}  '
    '${report.projectName} ${report.projectVersion}  '
    '${c.dim(report.scannedAt.toUtc().toIso8601String())}',
  );
  stdout.writeln(c.dim(_div));
}

void _skipped(List<String> skipped) {
  if (skipped.isEmpty) return;
  stdout.writeln();
  stdout.writeln(
    c.yellow(
      '⚠  ${skipped.length} package(s) skipped (git/path/sdk — not in OSV.dev):',
    ),
  );
  for (final s in skipped) {
    stdout.writeln(c.dim('   · $s'));
  }
}

int _cveSection(
  ScanReport report, {
  required Severity minSeverity,
  required Set<String> ignoredIds,
}) {
  final vulnerable = report.vulnerablePackages;
  if (vulnerable.isEmpty) {
    stdout.writeln();
    stdout.writeln(
      c.green('✔  No known CVEs in ${report.totalPackages} packages.'),
    );
    return 0;
  }

  stdout.writeln();
  stdout.writeln(c.bold('CVE / Advisory Findings'));
  stdout.writeln(c.dim(_div));

  var exitCount = 0;
  for (final r in vulnerable) {
    for (final v in r.vulnerabilities) {
      if (v.severity.priority > minSeverity.priority) continue;
      if (ignoredIds.contains(v.id)) continue;
      if (v.aliases.any(ignoredIds.contains)) continue;

      final aliases =
          v.aliases.isNotEmpty ? c.dim(' · ${v.aliases.join(', ')}') : '';

      stdout.writeln();
      stdout.writeln(
        '${c.bold(r.name)} ${r.version}'
        '${c.dim(r.isDirect ? ' (direct)' : ' (transitive)')}',
      );
      stdout.writeln('  ${_sevLabel(v.severity)} ${c.bold(v.id)}$aliases');
      stdout.writeln('  ${c.dim(v.summary)}');
      if (v.fixedVersion != null) {
        stdout.writeln(
          '  ${c.green('Fix:')} upgrade to ${c.bold(v.fixedVersion!)} or later',
        );
      } else {
        stdout.writeln('  ${c.yellow('No fix available yet.')}');
      }
      stdout.writeln('  ${c.dim(v.detailsUrl)}');

      if (v.severity.priority <= Severity.high.priority) exitCount++;
    }
  }
  return exitCount;
}

void _licenseSection(List<LicenseFinding> findings) {
  if (findings.isEmpty) return;
  stdout.writeln();
  stdout.writeln(c.bold('License Compliance Findings'));
  stdout.writeln(c.dim(_div));

  for (final f in findings) {
    stdout.writeln();
    stdout.writeln(
      '${c.bold(f.packageName)} ${f.version}'
      '${c.dim(f.isDirect ? ' (direct)' : ' (transitive)')}',
    );
    stdout.writeln(
      '  ${_licLabel(f.license.risk.name)} ${c.bold(f.license.spdxId)}',
    );
    stdout.writeln('  ${c.dim(f.issue)}');
  }
}

void _healthSection(List<HealthFinding> findings) {
  if (findings.isEmpty) return;
  stdout.writeln();
  stdout.writeln(c.bold('Package Health Findings'));
  stdout.writeln(c.dim(_div));

  for (final f in findings) {
    final icon = switch (f.kind) {
      HealthFindingKind.discontinued => c.red('✖'),
      HealthFindingKind.abandoned => c.yellow('⚠'),
      HealthFindingKind.majorVersionBehind => c.cyan('ℹ'),
      HealthFindingKind.metadataUnavailable => c.cyan('ℹ'),
    };
    stdout.writeln();
    stdout.writeln('  $icon ${c.bold(f.packageName)} ${f.version}');
    stdout.writeln('    ${c.dim(f.message)}');
    if (f.replacedBy != null) {
      stdout.writeln('    ${c.cyan('Replacement:')} ${f.replacedBy}');
    }
  }
}

void _constraintSection(List<ConstraintFinding> findings) {
  if (findings.isEmpty) return;
  stdout.writeln();
  stdout.writeln(c.bold('Constraint Warnings'));
  stdout.writeln(c.dim(_div));

  for (final f in findings) {
    stdout.writeln();
    stdout.writeln(
      '  ${_constrLabel(f.severity)} ${c.bold(f.packageName)}: '
      '${c.dim('"${f.constraintRaw}"')}',
    );
    stdout.writeln('    ${c.dim(f.issue)}');
  }
}

void _summary(
  ScanReport report,
  List<LicenseFinding> license,
  List<HealthFinding> health,
) {
  stdout.writeln();
  stdout.writeln(c.dim(_div));
  stdout.writeln(c.bold('Summary'));
  stdout.writeln(c.dim(_div));

  final total = report.reportableVulnerabilities +
      license.length +
      health.length +
      report.constraintFindings.length;

  if (total == 0) {
    stdout.writeln(
      c.green(
        '✔  All checks passed. ${report.totalPackages} packages scanned.',
      ),
    );
  } else {
    _row('Packages scanned', '${report.totalPackages}', null);
    _row(
      'CVE / advisories',
      '${report.reportableVulnerabilities}',
      report.reportableVulnerabilities > 0 ? c.red : null,
    );
    _row(
      'License violations',
      '${license.length}',
      license.isNotEmpty ? c.red : null,
    );
    _row(
      'Health issues',
      '${health.length}',
      health.isNotEmpty ? c.yellow : null,
    );
    _row(
      'Constraint warnings',
      '${report.constraintFindings.length}',
      report.constraintFindings.isNotEmpty ? c.yellow : null,
    );
  }
  stdout.writeln();
}

void _row(String label, String value, String Function(String)? colour) {
  final v = colour != null ? colour(value) : value;
  stdout.writeln('  ${label.padRight(22)} $v');
}

String _sevLabel(Severity s) => switch (s) {
      Severity.critical => c.red('[CRITICAL]'),
      Severity.high => c.red('[HIGH]    '),
      Severity.medium => c.yellow('[MEDIUM]  '),
      Severity.low => c.cyan('[LOW]     '),
      Severity.unknown => c.dim('[UNKNOWN] '),
    };

String _licLabel(String risk) => switch (risk) {
      'networkCopyleft' => c.red('[NETWORK-COPYLEFT]'), // 18
      'strongCopyleft' => c.red('[STRONG-COPYLEFT] '), // 18
      'weakCopyleft' => c.yellow('[WEAK-COPYLEFT]   '), // 18
      _ => c.dim('[UNKNOWN-LICENSE] '), // 18
    };

String _constrLabel(String sev) => switch (sev) {
      'HIGH' => c.red('[HIGH]   '),
      'MEDIUM' => c.yellow('[MEDIUM] '),
      _ => c.dim('[LOW]    '),
    };
