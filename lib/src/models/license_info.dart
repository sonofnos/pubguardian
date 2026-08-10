library;

/// Risk tiers for SPDX license identifiers.
enum LicenseRisk {
  /// MIT, Apache-2.0, BSD-*, ISC — no copyleft obligations.
  permissive,

  /// LGPL, MPL-2.0, EUPL-1.2 — file-level copyleft only.
  weakCopyleft,

  /// GPL-2.0/3.0 — derivatives must be GPL.
  strongCopyleft,

  /// AGPL-3.0, SSPL-1.0 — network use also triggers copyleft.
  networkCopyleft,

  /// License couldn't be resolved.
  unknown,
}

/// SPDX license identifier with risk classification and source.
///
/// Use [LicenseInfo.fromString] to normalise free-text license strings
/// into canonical SPDX IDs with risk tiers.
class LicenseInfo {
  /// Creates a [LicenseInfo] with the given [spdxId], [risk], and [source].
  const LicenseInfo({
    required this.spdxId,
    required this.risk,
    required this.source,
    this.licenseIds = const [],
  });

  /// Canonical SPDX identifier, e.g. `MIT`, `Apache-2.0`, `GPL-3.0-only`.
  final String spdxId;

  /// Risk tier derived from [spdxId].
  final LicenseRisk risk;

  /// Where this license info was obtained.
  final LicenseSource source;

  /// SPDX identifiers offered as alternatives by the metadata source.
  ///
  /// An empty list means [spdxId] is the sole identifier, for backwards
  /// compatibility with callers that construct [LicenseInfo] directly.
  final List<String> licenseIds;

  /// The SPDX identifiers represented by this record.
  List<String> get identifiers => licenseIds.isEmpty ? [spdxId] : licenseIds;

  /// Strong or network copyleft — conflicts with most closed-source products.
  bool get isProblematic =>
      risk == LicenseRisk.strongCopyleft || risk == LicenseRisk.networkCopyleft;

  /// `true` when the license could not be resolved.
  bool get isUnknown => risk == LicenseRisk.unknown;

  /// Normalises a free-text license string into a canonical [LicenseInfo].
  ///
  /// Handles deprecated short-forms (e.g. `GPL-2.0` → `GPL-2.0-only`)
  /// and common free-text variants found in pubspec.yaml.
  factory LicenseInfo.fromString(
    String raw, {
    LicenseSource source = LicenseSource.pubspec,
  }) {
    final id = _normalise(raw);
    return LicenseInfo(spdxId: id, risk: _classify(id), source: source);
  }

  /// Creates license data from all SPDX identifiers reported for a package.
  ///
  /// Metadata sources commonly use multiple IDs to represent alternative
  /// licensing. Policy checks must therefore consider each possible choice,
  /// rather than treating the most restrictive identifier as mandatory.
  factory LicenseInfo.fromIds(
    Iterable<String> rawIds, {
    LicenseSource source = LicenseSource.depsDevApi,
  }) {
    final ids = rawIds
        .map(_normalise)
        .where((id) => id != 'UNKNOWN')
        .toSet()
        .toList()
      ..sort();
    if (ids.isEmpty) return LicenseInfo.unknown();
    final risks = ids.map(_classify).toList();
    final worst = risks.reduce(
      (a, b) => a.index >= b.index ? a : b,
    );
    return LicenseInfo(
      spdxId: ids.join(' OR '),
      risk: worst,
      source: source,
      licenseIds: ids,
    );
  }

  /// Returns an unknown-licence placeholder.
  factory LicenseInfo.unknown() => const LicenseInfo(
        spdxId: 'UNKNOWN',
        risk: LicenseRisk.unknown,
        source: LicenseSource.unresolved,
      );

  /// Serialises this license info to a JSON map.
  Map<String, dynamic> toJson() => {
        'spdxId': spdxId,
        'risk': risk.name,
        'source': source.name,
        'identifiers': identifiers,
      };

  @override
  String toString() => '$spdxId (${risk.name})';
}

/// Where the license information came from.
enum LicenseSource {
  /// from pubspec.yaml license field
  pubspec,

  /// detected from LICENSE file in archive
  licenseFile,

  /// deps.dev returned an SPDX ID
  depsDevApi,

  /// could not be resolved
  unresolved,
}

String _normalise(String raw) {
  final s = raw.trim();
  if (_riskMap.containsKey(s)) return s;

  // Old short-forms without -only / -or-later suffix.
  const deprecated = {
    'GPL-2.0': 'GPL-2.0-only',
    'GPL-3.0': 'GPL-3.0-only',
    'AGPL-3.0': 'AGPL-3.0-only',
    'LGPL-2.1': 'LGPL-2.1-only',
    'LGPL-3.0': 'LGPL-3.0-only',
  };
  if (deprecated.containsKey(s)) return deprecated[s]!;

  // Free-text fallback for things people write in pubspec.yaml.
  final lower = s.toLowerCase();
  if (lower.contains('mit')) return 'MIT';
  if (lower.contains('apache') && lower.contains('2')) return 'Apache-2.0';
  if (lower.contains('bsd') && lower.contains('3')) return 'BSD-3-Clause';
  if (lower.contains('bsd') && lower.contains('2')) return 'BSD-2-Clause';
  if (lower.contains('isc')) return 'ISC';
  if (lower.contains('unlicense')) return 'Unlicense';
  if (lower.contains('agpl')) return 'AGPL-3.0-only';
  if (lower.contains('gpl') && lower.contains('3')) return 'GPL-3.0-only';
  if (lower.contains('gpl') && lower.contains('2')) return 'GPL-2.0-only';
  if (lower.contains('lgpl') && lower.contains('3')) return 'LGPL-3.0-only';
  if (lower.contains('lgpl')) return 'LGPL-2.1-only';
  if (lower.contains('mpl') || lower.contains('mozilla')) return 'MPL-2.0';
  if (lower.contains('sspl')) return 'SSPL-1.0';
  if (lower.contains('eupl')) return 'EUPL-1.2';

  return s.isEmpty ? 'UNKNOWN' : s;
}

LicenseRisk _classify(String id) => _riskMap[id] ?? LicenseRisk.unknown;

const _riskMap = <String, LicenseRisk>{
  'MIT': LicenseRisk.permissive,
  'Apache-2.0': LicenseRisk.permissive,
  'BSD-2-Clause': LicenseRisk.permissive,
  'BSD-3-Clause': LicenseRisk.permissive,
  'ISC': LicenseRisk.permissive,
  'Unlicense': LicenseRisk.permissive,
  'CC0-1.0': LicenseRisk.permissive,
  '0BSD': LicenseRisk.permissive,
  'Zlib': LicenseRisk.permissive,
  'BSL-1.0': LicenseRisk.permissive,
  'LGPL-2.1-only': LicenseRisk.weakCopyleft,
  'LGPL-2.1-or-later': LicenseRisk.weakCopyleft,
  'LGPL-3.0-only': LicenseRisk.weakCopyleft,
  'LGPL-3.0-or-later': LicenseRisk.weakCopyleft,
  'MPL-2.0': LicenseRisk.weakCopyleft,
  'EUPL-1.2': LicenseRisk.weakCopyleft,
  'EPL-2.0': LicenseRisk.weakCopyleft,
  'CDDL-1.0': LicenseRisk.weakCopyleft,
  'CC-BY-SA-4.0': LicenseRisk.weakCopyleft,
  'GPL-2.0-only': LicenseRisk.strongCopyleft,
  'GPL-2.0-or-later': LicenseRisk.strongCopyleft,
  'GPL-3.0-only': LicenseRisk.strongCopyleft,
  'GPL-3.0-or-later': LicenseRisk.strongCopyleft,
  'AGPL-3.0-only': LicenseRisk.networkCopyleft,
  'AGPL-3.0-or-later': LicenseRisk.networkCopyleft,
  'SSPL-1.0': LicenseRisk.networkCopyleft,
};
