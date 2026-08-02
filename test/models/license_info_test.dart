import 'package:pubguardian/src/models/license_info.dart';
import 'package:test/test.dart';

void main() {
  group('LicenseInfo.fromString — canonical SPDX', () {
    test('permissive identifiers', () {
      for (final id in [
        'MIT',
        'Apache-2.0',
        'BSD-3-Clause',
        'ISC',
        'Unlicense',
      ]) {
        final info = LicenseInfo.fromString(id);
        expect(info.spdxId, id, reason: id);
        expect(info.risk, LicenseRisk.permissive, reason: id);
        expect(info.isProblematic, isFalse, reason: id);
      }
    });

    test('strong copyleft identifiers', () {
      for (final id in ['GPL-2.0-only', 'GPL-3.0-only', 'GPL-3.0-or-later']) {
        final info = LicenseInfo.fromString(id);
        expect(info.risk, LicenseRisk.strongCopyleft, reason: id);
        expect(info.isProblematic, isTrue, reason: id);
      }
    });

    test('network copyleft identifiers', () {
      for (final id in ['AGPL-3.0-only', 'AGPL-3.0-or-later', 'SSPL-1.0']) {
        final info = LicenseInfo.fromString(id);
        expect(info.risk, LicenseRisk.networkCopyleft, reason: id);
        expect(info.isProblematic, isTrue, reason: id);
      }
    });

    test('weak copyleft identifiers', () {
      for (final id in ['LGPL-2.1-only', 'MPL-2.0', 'EUPL-1.2']) {
        final info = LicenseInfo.fromString(id);
        expect(info.risk, LicenseRisk.weakCopyleft, reason: id);
        expect(info.isProblematic, isFalse, reason: id);
      }
    });
  });

  group('LicenseInfo.fromString — normalisation', () {
    test('deprecated short-forms', () {
      expect(LicenseInfo.fromString('GPL-2.0').spdxId, 'GPL-2.0-only');
      expect(LicenseInfo.fromString('GPL-3.0').spdxId, 'GPL-3.0-only');
      expect(LicenseInfo.fromString('AGPL-3.0').spdxId, 'AGPL-3.0-only');
      expect(LicenseInfo.fromString('LGPL-2.1').spdxId, 'LGPL-2.1-only');
    });

    test('free-text aliases', () {
      expect(LicenseInfo.fromString('The MIT License').spdxId, 'MIT');
      expect(LicenseInfo.fromString('Apache License 2.0').spdxId, 'Apache-2.0');
      expect(
        LicenseInfo.fromString('BSD 3-Clause License').spdxId,
        'BSD-3-Clause',
      );
      expect(LicenseInfo.fromString('AGPL v3').spdxId, 'AGPL-3.0-only');
    });

    test('empty string becomes UNKNOWN', () {
      expect(LicenseInfo.fromString('').isUnknown, isTrue);
    });
  });

  group('LicenseInfo.unknown', () {
    test('produces unknown risk, not problematic', () {
      final info = LicenseInfo.unknown();
      expect(info.isUnknown, isTrue);
      expect(info.isProblematic, isFalse);
      expect(info.spdxId, 'UNKNOWN');
    });
  });

  group('LicenseInfo.toJson', () {
    test('includes spdxId, risk, source', () {
      final json = LicenseInfo.fromString('GPL-3.0-only').toJson();
      expect(json['spdxId'], 'GPL-3.0-only');
      expect(json['risk'], 'strongCopyleft');
      expect(json['source'], isA<String>());
    });
  });
}
