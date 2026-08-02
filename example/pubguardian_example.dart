/// Example: using pubguardian as a library to scan a project's dependencies.
library;

import 'package:pubguardian/pubguardian.dart';

void main() async {
  final runner = Runner();

  try {
    final result = await runner.run(
      const ScanConfig(
        minSeverity: Severity.high,
        licensePolicy: LicensePolicy.commercial,
      ),
      onStatus: print,
    );

    final report = result.report;
    print('\n--- Scan complete ---');
    print('${report.totalVulnerabilities} CVEs across '
        '${report.totalPackages} packages');

    if (result.licenseFindings.isNotEmpty) {
      print('\nLicense violations:');
      for (final f in result.licenseFindings) {
        print('  ${f.packageName}: ${f.license.spdxId}');
      }
    }

    if (result.healthFindings.isNotEmpty) {
      print('\nHealth issues:');
      for (final f in result.healthFindings) {
        print('  ${f.packageName}: ${f.message}');
      }
    }
  } finally {
    runner.close();
  }
}
