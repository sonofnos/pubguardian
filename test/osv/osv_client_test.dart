import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:pubguardian/src/lockfile/lockfile_parser.dart';
import 'package:pubguardian/src/models/severity.dart';
import 'package:pubguardian/src/osv/osv_client.dart';
import 'package:test/test.dart';

// Minimal OSV batch response fixture with one vulnerability.
String _osvResponse(String pkgName) => jsonEncode({
      'results': [
        {
          'vulns': [
            {
              'id': 'GHSA-test-1234-5678',
              'summary': 'Test vulnerability',
              'aliases': ['CVE-2024-99999'],
              'severity': [
                {'type': 'CVSS_V3', 'score': '7.5'},
              ],
              'affected': [
                {
                  'package': {'name': pkgName, 'ecosystem': 'Pub'},
                  'ranges': [
                    {
                      'type': 'ECOSYSTEM',
                      'events': [
                        {'introduced': '0'},
                        {'fixed': '2.0.0'},
                      ],
                    },
                  ],
                },
              ],
            },
          ],
        },
        {'vulns': []}, // second package — clean
      ],
    });

void main() {
  group('queryOsv', () {
    test('derives HIGH severity from a CVSS v3 vector', () async {
      final mockClient = MockClient(
        (_) async => http.Response(
          jsonEncode({
            'results': [
              {
                'vulns': [
                  {
                    'id': 'GHSA-vector',
                    'severity': [
                      {
                        'type': 'CVSS_V3',
                        'score': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                      },
                    ],
                    'affected': [],
                  },
                ],
              },
            ],
          }),
          200,
        ),
      );
      final results = await queryOsv(
        [
          const LockedPackage(
            name: 'pkg',
            version: '1.0.0',
            source: 'hosted',
            isDirect: true,
          ),
        ],
        client: mockClient,
      );
      expect(results.single.vulnerabilities.single.severity, Severity.critical);
    });
    test('returns one result per package', () async {
      final packages = [
        const LockedPackage(
          name: 'vuln_pkg',
          version: '1.0.0',
          source: 'hosted',
          isDirect: true,
        ),
        const LockedPackage(
          name: 'clean_pkg',
          version: '3.0.0',
          source: 'hosted',
          isDirect: false,
        ),
      ];

      final mockClient = MockClient((request) async {
        return http.Response(_osvResponse('vuln_pkg'), 200);
      });

      final results = await queryOsv(packages, client: mockClient);

      expect(results, hasLength(2));
      expect(results[0].name, 'vuln_pkg');
      expect(results[0].isVulnerable, isTrue);
      expect(results[0].vulnerabilities.first.id, 'GHSA-test-1234-5678');
      expect(results[0].vulnerabilities.first.fixedVersion, '2.0.0');
      expect(results[0].vulnerabilities.first.severity, Severity.high);

      expect(results[1].name, 'clean_pkg');
      expect(results[1].isVulnerable, isFalse);
    });

    test('throws ClientException after exhausting retries on 500', () async {
      final mockClient = MockClient(
        (_) async => http.Response('Internal Server Error', 500),
      );

      await expectLater(
        () => queryOsv(
          [
            const LockedPackage(
              name: 'pkg',
              version: '1.0.0',
              source: 'hosted',
              isDirect: true,
            ),
          ],
          client: mockClient,
          retryDelay: (_) => Duration.zero, // skip backoff in tests
        ),
        throwsA(isA<http.ClientException>()),
      );
    });

    test('calls onProgress after each batch', () async {
      final packages = [
        const LockedPackage(
          name: 'pkg',
          version: '1.0.0',
          source: 'hosted',
          isDirect: true,
        ),
      ];

      final mockClient = MockClient((_) async {
        return http.Response(
          jsonEncode({
            'results': [
              {'vulns': []},
            ],
          }),
          200,
        );
      });

      var progressCalled = false;
      await queryOsv(
        packages,
        client: mockClient,
        onProgress: (done, total) => progressCalled = true,
      );

      expect(progressCalled, isTrue);
    });
  });
}
