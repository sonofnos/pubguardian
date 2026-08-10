import 'package:pubguardian/src/analysers/health_analyser.dart';
import 'package:pubguardian/src/models/license_info.dart';
import 'package:pubguardian/src/models/package_health.dart';
import 'package:test/test.dart';

PackageHealth _pkg(
  String name, {
  required int daysOld,
  bool isDiscontinued = false,
  String? replacedBy,
  String resolved = '1.0.0',
  String latest = '1.0.0',
}) =>
    PackageHealth(
      name: name,
      resolvedVersion: resolved,
      latestVersion: latest,
      latestPublished: DateTime.now().subtract(Duration(days: daysOld)),
      isDiscontinued: isDiscontinued,
      replacedBy: replacedBy,
      license: LicenseInfo.fromString('MIT'),
      repositoryUrl: null,
      constraintRaw: '^1.0.0',
      isDirect: true,
    );

void main() {
  const analyser = HealthAnalyser();

  group('abandoned detection', () {
    test('no finding for a recently updated package', () {
      expect(analyser.analyse([_pkg('fresh', daysOld: 100)]), isEmpty);
    });

    test('reports unavailable metadata without calling it abandoned', () {
      final pkg = PackageHealth(
        name: 'offline',
        resolvedVersion: '1.0.0',
        latestVersion: '1.0.0',
        isDiscontinued: false,
        replacedBy: null,
        license: LicenseInfo.unknown(),
        repositoryUrl: null,
        constraintRaw: '^1.0.0',
        isDirect: true,
        metadataStatus: PackageMetadataStatus.unavailable,
      );
      final finding = analyser.analyse([pkg]).single;
      expect(finding.kind, HealthFindingKind.metadataUnavailable);
      expect(finding.severity, 'LOW');
    });

    test('flags package with no release in >365 days', () {
      final findings = analyser.analyse([_pkg('old', daysOld: 400)]);
      expect(findings.first.kind, HealthFindingKind.abandoned);
    });

    test('HIGH severity when >730 days', () {
      final findings = analyser.analyse([_pkg('very_old', daysOld: 800)]);
      expect(findings.first.severity, 'HIGH');
    });

    test('MEDIUM severity for 365–730 days', () {
      final findings = analyser.analyse([_pkg('medium_old', daysOld: 500)]);
      expect(findings.first.severity, 'MEDIUM');
    });

    test('respects custom threshold', () {
      const custom = HealthAnalyser(abandonedThresholdDays: 180);
      expect(
        custom.analyse([_pkg('mid', daysOld: 200)]).first.kind,
        HealthFindingKind.abandoned,
      );
    });
  });

  group('discontinued detection', () {
    test('flags discontinued package as HIGH', () {
      final findings =
          analyser.analyse([_pkg('dead', daysOld: 10, isDiscontinued: true)]);
      expect(findings.first.kind, HealthFindingKind.discontinued);
      expect(findings.first.severity, 'HIGH');
      expect(findings.first.sarifLevel, 'error');
    });

    test('includes replacedBy in message', () {
      final findings = analyser.analyse([
        _pkg('dead', daysOld: 10, isDiscontinued: true, replacedBy: 'new_pkg'),
      ]);
      expect(findings.first.replacedBy, 'new_pkg');
      expect(findings.first.message, contains('new_pkg'));
    });

    test('discontinued supersedes abandoned — only one finding', () {
      final findings = analyser
          .analyse([_pkg('dead_old', daysOld: 900, isDiscontinued: true)]);
      expect(findings, hasLength(1));
      expect(findings.first.kind, HealthFindingKind.discontinued);
    });
  });

  group('major version behind', () {
    test('flags when resolved is one major behind latest', () {
      final findings = analyser.analyse([
        _pkg('outdated', daysOld: 10, resolved: '1.5.0', latest: '2.0.0'),
      ]);
      final outdated =
          findings.where((f) => f.kind == HealthFindingKind.majorVersionBehind);
      expect(outdated, hasLength(1));
      expect(outdated.first.severity, 'LOW');
    });

    test('no finding when on same major', () {
      final findings = analyser.analyse([
        _pkg('current', daysOld: 10, resolved: '2.0.0', latest: '2.3.1'),
      ]).where((f) => f.kind == HealthFindingKind.majorVersionBehind);
      expect(findings, isEmpty);
    });
  });

  group('sorting', () {
    test('HIGH before MEDIUM before LOW', () {
      final pkgs = [
        _pkg('low', daysOld: 10, resolved: '1.0.0', latest: '2.0.0'),
        _pkg('high', daysOld: 10, isDiscontinued: true),
        _pkg('medium', daysOld: 500),
      ];
      final findings = analyser.analyse(pkgs);
      expect(findings.first.severity, 'HIGH');
    });
  });

  group('toJson', () {
    test('serialises all fields', () {
      final json = analyser
          .analyse([_pkg('dead', daysOld: 10, isDiscontinued: true)])
          .first
          .toJson();
      expect(json['package'], 'dead');
      expect(json['kind'], 'discontinued');
      expect(json['severity'], 'HIGH');
      expect(json['daysSinceLastPublish'], isA<int>());
    });
  });
}
