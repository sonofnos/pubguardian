library;

import 'license_info.dart';

/// Whether package metadata could be obtained from its remote source.
enum PackageMetadataStatus {
  /// Metadata and freshness information were fetched successfully.
  available,

  /// The package was not found by the metadata service.
  notFound,

  /// A network or service failure prevented metadata lookup.
  unavailable,
}

/// Everything we know about a package from pub.dev and the lockfile.
class PackageHealth {
  /// Creates a [PackageHealth] record.
  const PackageHealth({
    required this.name,
    required this.resolvedVersion,
    required this.latestVersion,
    this.latestPublished,
    required this.isDiscontinued,
    required this.replacedBy,
    required this.license,
    required this.repositoryUrl,
    required this.constraintRaw,
    required this.isDirect,
    this.metadataStatus = PackageMetadataStatus.available,
  });

  /// Package name, e.g. `http`.
  final String name;

  /// Version locked in pubspec.lock.
  final String resolvedVersion;

  /// Latest version on pub.dev.
  final String latestVersion;

  /// When the latest version was published.
  final DateTime? latestPublished;

  /// Whether freshness metadata was successfully retrieved.
  final PackageMetadataStatus metadataStatus;

  /// `true` when pub.dev marks this package as discontinued.
  final bool isDiscontinued;

  /// Non-null when [isDiscontinued] and the publisher named a successor.
  final String? replacedBy;

  /// License info resolved from deps.dev or pubspec.
  final LicenseInfo license;

  /// Repository or homepage URL from pubspec, whichever we found first.
  final String? repositoryUrl;

  /// Raw constraint string from pubspec.yaml, e.g. `'^1.0.0'`, `'any'`.
  ///
  /// `null` for transitive deps.
  final String? constraintRaw;

  /// `true` when listed directly in pubspec.yaml.
  final bool isDirect;

  /// Days since [latestPublished] was released.
  int? get daysSinceLastPublish => latestPublished == null
      ? null
      : DateTime.now().difference(latestPublished!).inDays;

  /// `true` when [daysSinceLastPublish] exceeds [thresholdDays].
  bool isAbandoned({int thresholdDays = 365}) =>
      metadataStatus == PackageMetadataStatus.available &&
      (daysSinceLastPublish ?? 0) > thresholdDays;

  /// `true` when the locked major version is behind the latest major.
  bool get isMajorVersionBehind {
    final resolved = _parseSemver(resolvedVersion);
    final latest = _parseSemver(latestVersion);
    if (resolved == null || latest == null) return false;
    return latest[0] > resolved[0];
  }

  /// Serialises this record to a JSON map.
  Map<String, dynamic> toJson() => {
        'name': name,
        'resolvedVersion': resolvedVersion,
        'latestVersion': latestVersion,
        if (latestPublished != null)
          'latestPublished': latestPublished!.toIso8601String(),
        if (daysSinceLastPublish != null)
          'daysSinceLastPublish': daysSinceLastPublish,
        'metadataStatus': metadataStatus.name,
        'isDiscontinued': isDiscontinued,
        if (replacedBy != null) 'replacedBy': replacedBy,
        'license': license.toJson(),
        if (repositoryUrl != null) 'repositoryUrl': repositoryUrl,
        if (constraintRaw != null) 'constraintRaw': constraintRaw,
        'isDirect': isDirect,
      };
}

/// Loose version-constraint finding.
class ConstraintFinding {
  /// Creates a [ConstraintFinding].
  const ConstraintFinding({
    required this.packageName,
    required this.constraintRaw,
    required this.issue,
    required this.severity,
  });

  /// Package name from pubspec.yaml.
  final String packageName;

  /// The raw constraint string, e.g. `'^1.0.0'`.
  final String constraintRaw;

  /// Human-readable explanation of the issue.
  final String issue;

  /// `'HIGH'`, `'MEDIUM'`, or `'LOW'`
  final String severity;

  /// Serialises this finding to a JSON map.
  Map<String, dynamic> toJson() => {
        'package': packageName,
        'constraint': constraintRaw,
        'issue': issue,
        'severity': severity,
      };
}

List<int>? _parseSemver(String version) {
  // Strip pre-release/build metadata: "1.2.3-dev.1" → "1.2.3"
  final cleanVersion = version.split(RegExp(r'[-+]')).first;
  final parts = cleanVersion.split('.').take(3).toList();
  if (parts.isEmpty) return null;
  try {
    return parts
        .map((p) => int.parse(p.replaceAll(RegExp(r'[^0-9]'), '')))
        .toList();
  } on FormatException {
    return null;
  }
}
