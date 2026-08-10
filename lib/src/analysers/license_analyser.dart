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

  String? _check(LicenseInfo license, LicensePolicy policy) {
    final risks = license.identifiers.map(_classifyLicense).toList();
    // Multiple IDs are treated as alternative offers. One policy-compatible
    // choice is enough to pass; unknown metadata is reported separately, not
    // converted into a legal violation.
    final allowed = risks.any(
      (risk) => switch (policy) {
        LicensePolicy.commercial => risk != LicenseRisk.networkCopyleft &&
            risk != LicenseRisk.strongCopyleft,
        LicensePolicy.strict => risk != LicenseRisk.networkCopyleft &&
            risk != LicenseRisk.strongCopyleft &&
            risk != LicenseRisk.weakCopyleft,
        LicensePolicy.permissiveOnly => risk == LicenseRisk.permissive,
      },
    );
    if (allowed || risks.every((risk) => risk == LicenseRisk.unknown)) {
      return null;
    }
    return switch (policy) {
      LicensePolicy.commercial =>
        '${license.spdxId} includes a strong or network copyleft license.',
      LicensePolicy.strict =>
        '${license.spdxId} includes a copyleft license not permitted under strict policy.',
      LicensePolicy.permissiveOnly =>
        '${license.spdxId} has no known permissive license option.',
    };
  }

  LicenseRisk _classifyLicense(String id) => LicenseInfo.fromString(id).risk;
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
