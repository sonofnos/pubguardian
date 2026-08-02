library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;

import '../lockfile/lockfile_parser.dart';
import '../models/license_info.dart';
import '../models/package_health.dart';

const _pubApiBase = 'https://pub.dev/api/packages';

// The pub.dev JSON API doesn't include license info — it lives in the archive.
// deps.dev indexes it and returns SPDX IDs directly.
const _depsDevBase = 'https://api.deps.dev/v3alpha/systems/pub/packages';

const _timeout = Duration(seconds: 20);
const _maxConcurrent = 8; // fast but polite to both APIs

/// Fetch [PackageHealth] for each package in [packages].
///
/// Network failures fall back to a minimal stub rather than aborting the scan.
class PubDevClient {
  /// Creates a [PubDevClient].
  ///
  /// Pass a custom [client] to mock network calls in tests.
  PubDevClient({http.Client? client}) : _client = client ?? http.Client();

  final http.Client _client;

  /// Fetches [PackageHealth] for each package in [packages].
  ///
  /// [constraintMap] maps package names to their raw constraint strings.
  /// [onProgress] is called with `(done, total)` as packages complete.
  Future<List<PackageHealth>> fetchHealth(
    List<LockedPackage> packages, {
    Map<String, String?> constraintMap = const {},
    void Function(int done, int total)? onProgress,
  }) async {
    final results = <PackageHealth>[];
    var done = 0;

    for (var i = 0; i < packages.length; i += _maxConcurrent) {
      final chunk = packages.sublist(
        i,
        (i + _maxConcurrent).clamp(0, packages.length),
      );

      final chunkResults = await Future.wait(
        chunk.map((pkg) async {
          try {
            return await _fetchOne(
              pkg,
              constraintRaw: constraintMap[pkg.name],
            );
          } on SocketException {
            return _fallback(pkg, constraintMap[pkg.name]);
          } on TimeoutException {
            return _fallback(pkg, constraintMap[pkg.name]);
          } on http.ClientException {
            return _fallback(pkg, constraintMap[pkg.name]);
          } on FormatException {
            return _fallback(pkg, constraintMap[pkg.name]);
          }
        }),
      );

      results.addAll(chunkResults);
      done += chunk.length;
      onProgress?.call(done, packages.length);
    }

    return results;
  }

  Future<PackageHealth> _fetchOne(
    LockedPackage pkg, {
    String? constraintRaw,
  }) async {
    final response = await _client
        .get(Uri.parse('$_pubApiBase/${pkg.name}'))
        .timeout(_timeout);

    if (response.statusCode == 404) return _fallback(pkg, constraintRaw);
    if (response.statusCode != 200) {
      throw http.ClientException(
        'pub.dev ${response.statusCode} for ${pkg.name}',
      );
    }

    final json = jsonDecode(response.body) as Map<String, dynamic>;
    final latest = json['latest'] as Map<String, dynamic>?;
    final latestVersion = (latest?['version'] as String?) ?? pkg.version;
    final publishedStr = latest?['published'] as String?;
    final latestPublished = publishedStr != null
        ? DateTime.tryParse(publishedStr) ?? DateTime(2000)
        : DateTime(2000);

    final pubspec = latest?['pubspec'] as Map<String, dynamic>?;
    // Modern packages use 'repository'; older ones used 'homepage'.
    final repoUrl = (pubspec?['repository'] as String?) ??
        (pubspec?['homepage'] as String?);

    return PackageHealth(
      name: pkg.name,
      resolvedVersion: pkg.version,
      latestVersion: latestVersion,
      latestPublished: latestPublished,
      isDiscontinued: (json['isDiscontinued'] as bool?) ?? false,
      replacedBy: json['replacedBy'] as String?,
      license: await _fetchLicense(pkg.name, pkg.version),
      repositoryUrl: repoUrl,
      constraintRaw: constraintRaw,
      isDirect: pkg.isDirect,
    );
  }

  Future<LicenseInfo> _fetchLicense(String name, String version) async {
    try {
      final response = await _client
          .get(Uri.parse('$_depsDevBase/$name/versions/$version'))
          .timeout(_timeout);

      if (response.statusCode != 200) return LicenseInfo.unknown();

      final json = jsonDecode(response.body) as Map<String, dynamic>;
      final ids = (json['licenseIds'] as List?)?.cast<String>() ?? [];
      if (ids.isEmpty) return LicenseInfo.unknown();

      // Multiple licenses listed — take the most restrictive one.
      // e.g. a dual MIT/GPL package gets classified as GPL.
      final sorted = ids
          .map(
            (id) =>
                LicenseInfo.fromString(id, source: LicenseSource.depsDevApi),
          )
          .toList()
        ..sort((a, b) => a.risk.index.compareTo(b.risk.index));

      return sorted.last;
    } on SocketException {
      return LicenseInfo.unknown();
    } on TimeoutException {
      return LicenseInfo.unknown();
    } on FormatException {
      return LicenseInfo.unknown();
    } on ArgumentError {
      return LicenseInfo.unknown();
    }
  }

  // Minimal stub used when any fetch fails.
  // DateTime(2000) is a sentinel value — it's old enough that the package
  // will appear abandoned, but that's intentional: if we can't verify
  // freshness we err on the side of caution rather than hiding the issue.
  PackageHealth _fallback(LockedPackage pkg, String? constraintRaw) =>
      PackageHealth(
        name: pkg.name,
        resolvedVersion: pkg.version,
        latestVersion: pkg.version,
        latestPublished: DateTime(2000),
        isDiscontinued: false,
        replacedBy: null,
        license: LicenseInfo.unknown(),
        repositoryUrl: null,
        constraintRaw: constraintRaw,
        isDirect: pkg.isDirect,
      );

  /// Closes the underlying HTTP client.
  void close() => _client.close();
}
