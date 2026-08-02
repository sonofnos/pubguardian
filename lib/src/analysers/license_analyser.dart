library;

import '../models/license_info.dart';
import '../models/package_health.dart';

/// Checks every package's license against the chosen policy and returns
/// violations sorted worst-first.
class LicenseAnalyser {
  /// Creates a [LicenseAnalyser] with the given [policy].
  const LicenseAnalyser({this.policy = LicensePolicy.commercial});

  /// The license policy to enforce.
  final LicensePolicy policy;

  /// Returns a list of [LicenseFinding]s for packages that violate [policy].
  ///
  /// Findings are sorted worst-first (networkCopyleft before strongCopyleft etc.).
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

/// A single license-policy violation for a package.
class LicenseFinding {
  /// Creates a [LicenseFinding].
  const LicenseFinding({
    required this.packageName,
    required this.version,
    required this.license,
    required this.isDirect,
    required this.issue,
  });

  /// Package name.
  final String packageName;

  /// Locked version.
  final String version;

  /// The license that triggered the violation.
  final LicenseInfo license;

  /// `true` when listed directly in pubspec.yaml.
  final bool isDirect;

  /// Human-readable explanation of the violation.
  final String issue;

  /// Maps [license] risk to a SARIF level (`error`/`warning`/`note`).
  String get sarifLevel => switch (license.risk) {
        LicenseRisk.networkCopyleft || LicenseRisk.strongCopyleft => 'error',
        LicenseRisk.weakCopyleft => 'warning',
        _ => 'note',
      };

  /// Serialises this finding to a JSON map.
  Map<String, dynamic> toJson() => {
        'package': packageName,
        'version': version,
        'license': license.toJson(),
        'isDirect': isDirect,
        'issue': issue,
        'sarifLevel': sarifLevel,
      };
}
