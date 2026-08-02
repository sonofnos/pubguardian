library;

import 'dart:io';

import 'package:yaml/yaml.dart';

/// A single package entry from pubspec.lock.
class LockedPackage {
  /// Creates a [LockedPackage].
  const LockedPackage({
    required this.name,
    required this.version,
    required this.source,
    required this.isDirect,
  });

  /// Package name, e.g. `http`.
  final String name;

  /// Locked version string, e.g. `1.2.0`.
  final String version;

  /// `'hosted'`, `'git'`, `'path'`, or `'sdk'`
  final String source;

  /// `true` when listed directly in pubspec.yaml (not pulled in transitively).
  final bool isDirect;

  @override
  String toString() => '$name $version ($source)';
}

/// Result of parsing a pubspec.lock file.
class ParsedLockfile {
  /// Creates a [ParsedLockfile].
  const ParsedLockfile({
    required this.hostedPackages,
    required this.skippedPackages,
  });

  /// pub.dev packages — can be scanned via OSV.dev.
  final List<LockedPackage> hostedPackages;

  /// git/path/sdk packages — not in OSV.dev.
  final List<LockedPackage> skippedPackages;
}

/// Parse pubspec.lock and split packages into hosted vs non-hosted.
///
/// Throws [FileSystemException] when the file doesn't exist.
/// Throws [FormatException] when the YAML is malformed.
ParsedLockfile parseLockfile(String path) {
  final file = File(path);
  if (!file.existsSync()) {
    throw FileSystemException(
      'pubspec.lock not found — run "dart pub get" first.',
      path,
    );
  }

  final yaml = loadYaml(file.readAsStringSync()) as YamlMap;
  final packages = yaml['packages'] as YamlMap?;
  if (packages == null) {
    return const ParsedLockfile(hostedPackages: [], skippedPackages: []);
  }

  final hosted = <LockedPackage>[];
  final skipped = <LockedPackage>[];

  for (final entry in packages.entries) {
    final name = entry.key as String;
    final info = entry.value as YamlMap;

    final source = (info['source'] as String?) ?? 'unknown';
    final version = (info['version'] as String?) ?? '';
    final dependency = (info['dependency'] as String?) ?? '';
    final isDirect = dependency.startsWith('direct');

    final pkg = LockedPackage(
      name: name,
      version: version,
      source: source,
      isDirect: isDirect,
    );

    if (source == 'hosted') {
      hosted.add(pkg);
    } else {
      skipped.add(pkg);
    }
  }

  // Direct deps first, then transitive, both sorted alphabetically.
  int byDirectThenName(LockedPackage a, LockedPackage b) {
    if (a.isDirect != b.isDirect) return a.isDirect ? -1 : 1;
    return a.name.compareTo(b.name);
  }

  hosted.sort(byDirectThenName);
  skipped.sort(byDirectThenName);

  return ParsedLockfile(hostedPackages: hosted, skippedPackages: skipped);
}
