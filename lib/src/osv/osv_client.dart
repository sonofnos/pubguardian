library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:http/http.dart' as http;

import '../lockfile/lockfile_parser.dart';
import '../models/severity.dart';
import '../models/vulnerability.dart';

const _osvBatchUrl = 'https://api.osv.dev/v1/querybatch';
const _batchSize = 100; // OSV.dev hard limit is 1000; we stay conservative
const _timeout = Duration(seconds: 30);
const _maxRetries = 3;

/// Query OSV.dev for all [packages] and return per-package vulnerability results.
///
/// Sends packages in batches of 100. Each batch retries up to
/// 3 times with exponential backoff on transient errors.
///
/// [retryDelay] overrides the backoff duration — set to `Duration.zero` in tests.
Future<List<PackageVulnerabilities>> queryOsv(
  List<LockedPackage> packages, {
  http.Client? client,
  void Function(int done, int total)? onProgress,
  Duration Function(int attempt)? retryDelay,
}) async {
  final httpClient = client ?? http.Client();
  final results = <PackageVulnerabilities>[];
  final ownClient = client == null;

  try {
    for (var i = 0; i < packages.length; i += _batchSize) {
      final batch = packages.sublist(
        i,
        (i + _batchSize).clamp(0, packages.length),
      );
      results.addAll(
        await _queryBatchWithRetry(batch, httpClient, retryDelay: retryDelay),
      );
      onProgress?.call(
        (i + batch.length).clamp(0, packages.length),
        packages.length,
      );
    }
  } finally {
    if (ownClient) httpClient.close();
  }

  return results;
}

Future<List<PackageVulnerabilities>> _queryBatchWithRetry(
  List<LockedPackage> batch,
  http.Client client, {
  Duration Function(int attempt)? retryDelay,
}) async {
  Object? lastError;
  for (var attempt = 1; attempt <= _maxRetries; attempt++) {
    try {
      return await _queryBatch(batch, client);
    } on SocketException catch (e) {
      lastError = e;
    } on TimeoutException catch (e) {
      lastError = e;
    } on http.ClientException catch (e) {
      lastError = e;
      // Don't retry on 4xx — those are request errors, not transient failures.
      final msg = e.message;
      if (RegExp(r'returned 4\d\d').hasMatch(msg)) rethrow;
    }
    if (attempt < _maxRetries) {
      final delay =
          retryDelay?.call(attempt) ?? Duration(seconds: 1 << (attempt - 1));
      await Future<void>.delayed(delay);
    }
  }
  throw http.ClientException(
    'OSV.dev request failed after $_maxRetries attempts: $lastError',
  );
}

Future<List<PackageVulnerabilities>> _queryBatch(
  List<LockedPackage> batch,
  http.Client client,
) async {
  final body = jsonEncode({
    'queries': [
      for (final pkg in batch)
        {
          'version': pkg.version,
          'package': {'name': pkg.name, 'ecosystem': 'Pub'},
        },
    ],
  });

  final response = await client
      .post(
        Uri.parse(_osvBatchUrl),
        headers: {'Content-Type': 'application/json'},
        body: body,
      )
      .timeout(_timeout);

  if (response.statusCode != 200) {
    throw http.ClientException(
      'OSV.dev returned ${response.statusCode}: ${response.body}',
    );
  }

  final json = jsonDecode(response.body) as Map<String, dynamic>;
  final rawResults = (json['results'] as List?) ?? [];

  return [
    for (var i = 0; i < batch.length; i++)
      PackageVulnerabilities(
        name: batch[i].name,
        version: batch[i].version,
        isDirect: batch[i].isDirect,
        vulnerabilities: _parseVulns(
          ((rawResults.elementAtOrNull(i) as Map<String, dynamic>?)?['vulns']
                  as List?) ??
              [],
          batch[i].name,
        ),
      ),
  ];
}

List<Vulnerability> _parseVulns(List<dynamic> raw, String packageName) =>
    raw.map((v) => _parseVuln(v as Map<String, dynamic>, packageName)).toList();

Vulnerability _parseVuln(Map<String, dynamic> v, String packageName) {
  final id = v['id'] as String? ?? 'UNKNOWN';
  final summary = v['summary'] as String? ?? '(no summary)';
  final aliases = ((v['aliases'] as List?) ?? []).cast<String>();

  return Vulnerability(
    id: id,
    summary: summary,
    severity: _resolveSeverity(v),
    fixedVersion: _resolveFixedVersion(v, packageName),
    aliases: aliases,
    detailsUrl: 'https://osv.dev/vulnerability/$id',
  );
}

Severity _resolveSeverity(Map<String, dynamic> v) {
  // 1. Top-level severity array with CVSS vectors/scores.
  for (final s in (v['severity'] as List?) ?? []) {
    final score = (s as Map<String, dynamic>)['score'] as String?;
    if (score == null) continue;
    final numeric = _extractCvssScore(score);
    if (numeric != null) return Severity.fromCvssScore(numeric);
  }

  // 2. database_specific.severity string.
  final dbSpecific = v['database_specific'] as Map<String, dynamic>?;
  final sev = (dbSpecific?['severity'] as String?) ?? '';
  if (sev.isNotEmpty) return Severity.fromString(sev);

  // 3. Per-affected database_specific.
  for (final affected in (v['affected'] as List?) ?? []) {
    final aDb = (affected as Map<String, dynamic>)['database_specific']
        as Map<String, dynamic>?;
    final s = (aDb?['severity'] as String?) ?? '';
    if (s.isNotEmpty) return Severity.fromString(s);
  }

  return Severity.unknown;
}

double? _extractCvssScore(String vector) {
  // Some OSV records store a plain numeric score instead of a vector string.
  final plain = double.tryParse(vector);
  if (plain != null) return plain;

  final parsedVector = _cvssV3BaseScore(vector);
  if (parsedVector != null) return parsedVector;

  // Try to pull a trailing decimal from a vector string.
  final match = RegExp(r'(\d+\.\d+)$').firstMatch(vector.trim());
  if (match != null) return double.tryParse(match.group(1)!);

  return null;
}

double? _cvssV3BaseScore(String vector) {
  if (!vector.startsWith('CVSS:3.0/') && !vector.startsWith('CVSS:3.1/')) {
    return null;
  }
  final metrics = <String, String>{};
  for (final part in vector.split('/').skip(1)) {
    final pair = part.split(':');
    if (pair.length == 2) metrics[pair[0]] = pair[1];
  }
  const av = {'N': .85, 'A': .62, 'L': .55, 'P': .2};
  const ac = {'L': .77, 'H': .44};
  const ui = {'N': .85, 'R': .62};
  const cia = {'N': 0.0, 'L': .22, 'H': .56};
  final scope = metrics['S'];
  final avValue = av[metrics['AV']];
  final acValue = ac[metrics['AC']];
  final uiValue = ui[metrics['UI']];
  final c = cia[metrics['C']];
  final i = cia[metrics['I']];
  final a = cia[metrics['A']];
  if (scope == null ||
      avValue == null ||
      acValue == null ||
      uiValue == null ||
      c == null ||
      i == null ||
      a == null) {
    return null;
  }
  final pr = scope == 'C'
      ? {'N': .85, 'L': .68, 'H': .5}[metrics['PR']]
      : {'N': .85, 'L': .62, 'H': .27}[metrics['PR']];
  if (pr == null) {
    return null;
  }
  final iss = 1 - (1 - c) * (1 - i) * (1 - a);
  final impact = scope == 'C'
      ? 7.52 * (iss - .029) - 3.25 * pow(iss - .02, 15)
      : 6.42 * iss;
  if (impact <= 0) return 0;
  final exploitability = 8.22 * avValue * acValue * pr * uiValue;
  final score = scope == 'C'
      ? min(1.08 * (impact + exploitability), 10.0)
      : min(impact + exploitability, 10.0);
  return (score * 10).ceil() / 10;
}

String? _resolveFixedVersion(Map<String, dynamic> v, String packageName) {
  for (final affected in (v['affected'] as List?) ?? []) {
    final map = affected as Map<String, dynamic>;
    if ((map['package'] as Map?)?['name'] != packageName) continue;

    for (final range in (map['ranges'] as List?) ?? []) {
      for (final event in ((range as Map)['events'] as List?) ?? []) {
        final fixed = (event as Map)['fixed'] as String?;
        if (fixed != null && fixed.isNotEmpty) return fixed;
      }
    }
  }
  return null;
}
