import 'package:pubguardian/src/analysers/license_analyser.dart';
import 'package:pubguardian/src/models/license_info.dart';
import 'package:pubguardian/src/models/package_health.dart';
import 'package:test/test.dart';

PackageHealth _pkg(String name, String spdxId, {bool isDirect = true}) =>
    PackageHealth(
      name: name,
      resolvedVersion: '1.0.0',
      latestVersion: '1.0.0',
      latestPublished: DateTime(2024),
      isDiscontinued: false,
      replacedBy: null,
      license: LicenseInfo.fromString(spdxId),
      repositoryUrl: null,
      constraintRaw: isDirect ? '^1.0.0' : null,
      isDirect: isDirect,
    );

void main() {
  group('LicenseAnalyser — commercial policy', () {
    const analyser = LicenseAnalyser();

    test('no findings for permissive licenses', () {
      final pkgs = [_pkg('http', 'MIT'), _pkg('dio', 'Apache-2.0')];
      expect(analyser.analyse(pkgs), isEmpty);
    });

    test('flags GPL-3.0 as strongCopyleft', () {
      final findings = analyser.analyse([_pkg('gpl_pkg', 'GPL-3.0-only')]);
      expect(findings, hasLength(1));
      expect(findings.first.license.risk, LicenseRisk.strongCopyleft);
      expect(findings.first.sarifLevel, 'error');
    });

    test('flags AGPL-3.0 as networkCopyleft', () {
      final findings = analyser.analyse([_pkg('agpl_pkg', 'AGPL-3.0-only')]);
      expect(findings.first.license.risk, LicenseRisk.networkCopyleft);
    });

    test('does not flag LGPL under commercial policy', () {
      expect(analyser.analyse([_pkg('lgpl', 'LGPL-2.1-only')]), isEmpty);
    });

    test('flags transitive GPL dependency', () {
      final findings =
          analyser.analyse([_pkg('trans', 'GPL-3.0-only', isDirect: false)]);
      expect(findings.first.isDirect, isFalse);
    });

    test('sorts networkCopyleft before strongCopyleft', () {
      final pkgs = [
        _pkg('gpl_pkg', 'GPL-3.0-only'),
        _pkg('agpl_pkg', 'AGPL-3.0-only'),
      ];
      final findings = analyser.analyse(pkgs);
      expect(findings.first.license.risk, LicenseRisk.networkCopyleft);
    });

    test('passes a dual-licensed package with a permissive alternative', () {
      final pkg = _pkg('dual', 'MIT');
      final dual = PackageHealth(
        name: pkg.name,
        resolvedVersion: pkg.resolvedVersion,
        latestVersion: pkg.latestVersion,
        latestPublished: pkg.latestPublished,
        isDiscontinued: false,
        replacedBy: null,
        license: LicenseInfo.fromIds(['MIT', 'GPL-3.0-only']),
        repositoryUrl: null,
        constraintRaw: '^1.0.0',
        isDirect: true,
      );
      expect(analyser.analyse([dual]), isEmpty);
    });
  });

  group('LicenseAnalyser — strict policy', () {
    const analyser = LicenseAnalyser(policy: LicensePolicy.strict);

    test('flags LGPL under strict policy', () {
      final findings = analyser.analyse([_pkg('lgpl', 'LGPL-2.1-only')]);
      expect(findings, hasLength(1));
      expect(findings.first.sarifLevel, 'warning');
    });

    test('flags MPL-2.0 under strict policy', () {
      expect(analyser.analyse([_pkg('mpl', 'MPL-2.0')]), hasLength(1));
    });

    test('passes MIT under strict policy', () {
      expect(analyser.analyse([_pkg('mit', 'MIT')]), isEmpty);
    });
  });

  group('LicenseAnalyser — permissiveOnly policy', () {
    const analyser = LicenseAnalyser(policy: LicensePolicy.permissiveOnly);

    test('flags LGPL', () {
      expect(analyser.analyse([_pkg('lgpl', 'LGPL-2.1-only')]), hasLength(1));
    });

    test('does not turn unknown license metadata into a violation', () {
      expect(analyser.analyse([_pkg('unk', '')]), isEmpty);
    });

    test('passes Apache-2.0', () {
      expect(analyser.analyse([_pkg('apache', 'Apache-2.0')]), isEmpty);
    });
  });

  group('LicenseFinding.toJson', () {
    test('includes all expected keys', () {
      const analyser = LicenseAnalyser();
      final json =
          analyser.analyse([_pkg('gpl_pkg', 'GPL-3.0-only')]).first.toJson();
      expect(json['package'], 'gpl_pkg');
      expect(json['license'], isA<Map>());
      expect(json['issue'], isA<String>());
      expect(json['sarifLevel'], 'error');
    });
  });
}
