library;

import '../models/license_info.dart';
import '../models/package_health.dart';

/// Checks every package's license against the chosen policy and returns
/// violations sorted worst-first.
class LicenseAnalyser {
  const LicenseAnalyser({this.policy = LicensePolicy.commercial});

  final LicensePolicy policy;

  List<LicenseFinding> analyse(List<PackageHealth> packages) {
    final findings = <LicenseFinding>[];

    for (final pkg in packages) {
      final issue = _check(pkg.license, policy);
      if (issue != null) {
        findings.add(
          LicenseFinding(
            packageName: pkg.name,
            version: pkg.resolvedVersion,
            license: pkg.license,
            isDirect: pkg.isDirect,
            issue: issue,
          ),
        );
      }
    }

    // Worst first — networkCopyleft before strongCopyleft etc.
    findings
        .sort((a, b) => b.license.risk.index.compareTo(a.license.risk.index));

    return findings;
  }

  String? _check(LicenseInfo license, LicensePolicy policy) => switch (policy) {
        LicensePolicy.commercial => switch (license.risk) {
            LicenseRisk.networkCopyleft =>
              '${license.spdxId} requires all network-accessible software '
                  'to be open-sourced under the same license.',
            LicenseRisk.strongCopyleft =>
              '${license.spdxId} requires derivative works to also be '
                  'licensed as ${license.spdxId}.',
            _ => null,
          },
        LicensePolicy.strict => switch (license.risk) {
            LicenseRisk.networkCopyleft ||
            LicenseRisk.strongCopyleft =>
              '${license.spdxId} is copyleft — not permitted under strict policy.',
            LicenseRisk.weakCopyleft =>
              '${license.spdxId} is weak copyleft — not permitted under strict policy.',
            _ => null,
          },
        LicensePolicy.permissiveOnly => license.risk != LicenseRisk.permissive
            ? '${license.spdxId} is not a permissive license '
                '(only MIT/Apache-2.0/BSD/ISC accepted).'
            : null,
      };
}

/// Which licenses to flag as violations.
enum LicensePolicy {
  /// Flag strong + network copyleft (GPL, AGPL, SSPL).
  ///
  /// Default — covers most closed-source commercial projects.
  commercial,

  /// Flag all copyleft including LGPL and MPL.
  strict,

  /// Flag anything that isn't explicitly permissive.
  permissiveOnly,
}

class LicenseFinding {
  const LicenseFinding({
    required this.packageName,
    required this.version,
    required this.license,
    required this.isDirect,
    required this.issue,
  });

  final String packageName;
  final String version;
  final LicenseInfo license;
  final bool isDirect;
  final String issue;

  String get sarifLevel => switch (license.risk) {
        LicenseRisk.networkCopyleft || LicenseRisk.strongCopyleft => 'error',
        LicenseRisk.weakCopyleft => 'warning',
        _ => 'note',
      };

  Map<String, dynamic> toJson() => {
        'package': packageName,
        'version': version,
        'license': license.toJson(),
        'isDirect': isDirect,
        'issue': issue,
        'sarifLevel': sarifLevel,
      };
}
