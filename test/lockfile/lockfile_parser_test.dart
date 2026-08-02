import 'dart:io';

import 'package:pubguardian/src/lockfile/lockfile_parser.dart';
import 'package:test/test.dart';

void main() {
  late Directory tmpDir;

  setUp(() {
    tmpDir = Directory.systemTemp.createTempSync('pubguardian_test_');
  });

  tearDown(() {
    tmpDir.deleteSync(recursive: true);
  });

  String writeLock(String content) {
    final f = File('${tmpDir.path}/pubspec.lock')..writeAsStringSync(content);
    return f.path;
  }

  group('parseLockfile', () {
    test('throws FileSystemException when file does not exist', () {
      expect(
        () => parseLockfile('${tmpDir.path}/missing.lock'),
        throwsA(isA<FileSystemException>()),
      );
    });

    test('returns empty lists for a lockfile with no packages', () {
      final path = writeLock('sdks:\n  dart: ">=3.0.0 <4.0.0"\n');
      final result = parseLockfile(path);
      expect(result.hostedPackages, isEmpty);
      expect(result.skippedPackages, isEmpty);
    });

    test('parses hosted packages', () {
      final path = writeLock('''
packages:
  http:
    dependency: "direct main"
    source: hosted
    version: "1.2.0"
  meta:
    dependency: "transitive"
    source: hosted
    version: "1.9.1"
sdks:
  dart: ">=3.0.0 <4.0.0"
''');
      final result = parseLockfile(path);
      expect(result.hostedPackages, hasLength(2));
      expect(result.skippedPackages, isEmpty);

      final http = result.hostedPackages.firstWhere((p) => p.name == 'http');
      expect(http.version, '1.2.0');
      expect(http.isDirect, isTrue);
      expect(http.source, 'hosted');

      final meta = result.hostedPackages.firstWhere((p) => p.name == 'meta');
      expect(meta.isDirect, isFalse);
    });

    test('separates git and path dependencies into skipped', () {
      final path = writeLock('''
packages:
  local_pkg:
    dependency: "direct main"
    source: path
    version: "0.1.0"
  git_pkg:
    dependency: "direct main"
    source: git
    version: "1.0.0"
  hosted_pkg:
    dependency: "transitive"
    source: hosted
    version: "2.0.0"
sdks:
  dart: ">=3.0.0 <4.0.0"
''');
      final result = parseLockfile(path);
      expect(result.hostedPackages, hasLength(1));
      expect(result.hostedPackages.first.name, 'hosted_pkg');
      expect(result.skippedPackages, hasLength(2));
    });

    test('direct deps come before transitive in returned list', () {
      final path = writeLock('''
packages:
  zzz_transitive:
    dependency: "transitive"
    source: hosted
    version: "1.0.0"
  aaa_direct:
    dependency: "direct main"
    source: hosted
    version: "1.0.0"
sdks:
  dart: ">=3.0.0 <4.0.0"
''');
      final result = parseLockfile(path);
      expect(result.hostedPackages.first.name, 'aaa_direct');
      expect(result.hostedPackages.last.name, 'zzz_transitive');
    });
  });
}
