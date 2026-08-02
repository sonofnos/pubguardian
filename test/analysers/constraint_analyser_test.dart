import 'package:pubguardian/src/analysers/constraint_analyser.dart';
import 'package:pubguardian/src/models/license_info.dart';
import 'package:pubguardian/src/models/package_health.dart';
import 'package:test/test.dart';

PackageHealth _pkg(String name, String? constraint, {bool isDirect = true}) =>
    PackageHealth(
      name: name,
      resolvedVersion: '1.0.0',
      latestVersion: '1.0.0',
      latestPublished: DateTime(2024),
      isDiscontinued: false,
      replacedBy: null,
      license: LicenseInfo.fromString('MIT'),
      repositoryUrl: null,
      constraintRaw: constraint,
      isDirect: isDirect,
    );

void main() {
  const analyser = ConstraintAnalyser();

  group('clean constraints', () {
    test('no findings for standard caret constraints', () {
      final pkgs = [
        _pkg('http', '^1.2.0'),
        _pkg('dio', '^5.0.0'),
        _pkg('provider', '^6.1.0'),
      ];
      expect(analyser.analyse(pkgs), isEmpty);
    });

    test('no findings for exact version pins', () {
      expect(analyser.analyse([_pkg('pinned', '1.2.3')]), isEmpty);
    });

    test('no findings for bounded range', () {
      expect(analyser.analyse([_pkg('bounded', '>=1.0.0 <2.0.0')]), isEmpty);
    });

    test('ignores transitive deps', () {
      expect(
        analyser.analyse([_pkg('trans', '^1.0.0', isDirect: false)]),
        isEmpty,
      );
    });
  });

  group('HIGH severity', () {
    test('flags "any"', () {
      final findings = analyser.analyse([_pkg('any_pkg', 'any')]);
      expect(findings.first.severity, 'HIGH');
    });

    test('flags "*"', () {
      final findings = analyser.analyse([_pkg('star', '*')]);
      expect(findings.first.severity, 'HIGH');
    });

    test('flags ">=0.0.0"', () {
      final findings = analyser.analyse([_pkg('unbounded', '>=0.0.0')]);
      expect(findings.first.severity, 'HIGH');
    });
  });

  group('MEDIUM severity', () {
    test('flags open ">=x.y.z" with no upper bound', () {
      final findings = analyser.analyse([_pkg('open', '>=2.0.0')]);
      expect(findings.first.severity, 'MEDIUM');
      expect(findings.first.issue, contains('<3.0.0'));
    });

    test('flags "^0.0.x" as MEDIUM', () {
      final findings = analyser.analyse([_pkg('alpha', '^0.0.3')]);
      expect(findings.first.severity, 'MEDIUM');
    });
  });

  group('LOW severity', () {
    test('flags "^0.x.y" pre-1.0 caret', () {
      final findings = analyser.analyse([_pkg('pre1', '^0.5.0')]);
      expect(findings.first.severity, 'LOW');
    });
  });

  group('sorting', () {
    test('HIGH before MEDIUM', () {
      final pkgs = [
        _pkg('open', '>=1.0.0'),
        _pkg('any_pkg', 'any'),
      ];
      expect(analyser.analyse(pkgs).first.severity, 'HIGH');
    });
  });

  group('toJson', () {
    test('serialises correctly', () {
      final json = analyser.analyse([_pkg('any_pkg', 'any')]).first.toJson();
      expect(json['package'], 'any_pkg');
      expect(json['constraint'], 'any');
      expect(json['severity'], 'HIGH');
    });
  });
}
