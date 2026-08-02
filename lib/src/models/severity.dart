library;

/// CVE severity levels derived from CVSS scores or OSV database_specific fields.
///
/// Lower priority number = more severe (useful for `>=` comparisons).
enum Severity {
  /// CVSS >= 9.0
  critical,

  /// CVSS >= 7.0
  high,

  /// CVSS >= 4.0
  medium,

  /// CVSS < 4.0
  low,

  /// No score available.
  unknown;

  /// Returns the index of this severity (critical=0 … unknown=4).
  ///
  /// Lower priority = more severe. Useful for `>=` comparisons.
  int get priority => index;

  /// Parses a severity string case-insensitively.
  ///
  /// Recognises `CRITICAL`, `HIGH`, `MEDIUM`, `MODERATE`, `LOW`.
  /// Falls back to [Severity.unknown] for unrecognised strings.
  static Severity fromString(String s) => switch (s.toUpperCase()) {
        'CRITICAL' => Severity.critical,
        'HIGH' => Severity.high,
        'MEDIUM' || 'MODERATE' => Severity.medium,
        'LOW' => Severity.low,
        _ => Severity.unknown,
      };

  /// Maps a numeric CVSS score to a [Severity].
  static Severity fromCvssScore(double score) {
    if (score >= 9.0) return Severity.critical;
    if (score >= 7.0) return Severity.high;
    if (score >= 4.0) return Severity.medium;
    return Severity.low;
  }
}
