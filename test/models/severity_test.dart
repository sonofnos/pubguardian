import 'package:pubguardian/src/models/severity.dart';
import 'package:test/test.dart';

void main() {
  group('Severity.fromString', () {
    test('parses known strings case-insensitively', () {
      expect(Severity.fromString('CRITICAL'), Severity.critical);
      expect(Severity.fromString('high'), Severity.high);
      expect(Severity.fromString('Medium'), Severity.medium);
      expect(Severity.fromString('MODERATE'), Severity.medium);
      expect(Severity.fromString('low'), Severity.low);
      expect(Severity.fromString('???'), Severity.unknown);
    });
  });

  group('Severity.fromCvssScore', () {
    test('maps score ranges correctly', () {
      expect(Severity.fromCvssScore(9.8), Severity.critical);
      expect(Severity.fromCvssScore(9.0), Severity.critical);
      expect(Severity.fromCvssScore(8.9), Severity.high);
      expect(Severity.fromCvssScore(7.0), Severity.high);
      expect(Severity.fromCvssScore(6.9), Severity.medium);
      expect(Severity.fromCvssScore(4.0), Severity.medium);
      expect(Severity.fromCvssScore(3.9), Severity.low);
      expect(Severity.fromCvssScore(0.0), Severity.low);
    });
  });

  group('Severity.priority', () {
    test('critical has lower priority number than unknown', () {
      expect(Severity.critical.priority, lessThan(Severity.unknown.priority));
      expect(Severity.high.priority, lessThan(Severity.medium.priority));
    });
  });
}
