import 'dart:async';
import 'dart:io';

import 'package:args/args.dart';
import 'package:http/http.dart' as http;

import 'package:pubguardian/pubguardian.dart';
import 'package:pubguardian/src/formatters/color.dart' as color;
import 'package:pubguardian/src/formatters/text_formatter.dart' as text;

const _version = '0.1.10';

Future<void> main(List<String> args) async {
  final globalParser = ArgParser()
    ..addFlag('no-color', negatable: false, help: 'Disable ANSI colours.')
    ..addFlag('version', negatable: false, help: 'Print version and exit.')
    ..addFlag('help', abbr: 'h', negatable: false, help: 'Show this help.');

  final scanParser = ArgParser()
    ..addOption(
      'lockfile',
      abbr: 'l',
      defaultsTo: 'pubspec.lock',
      help: 'Path to pubspec.lock.',
    )
    ..addOption(
      'pubspec',
      abbr: 'p',
      defaultsTo: 'pubspec.yaml',
      help: 'Path to pubspec.yaml.',
    )
    ..addOption(
      'format',
      abbr: 'f',
      defaultsTo: 'text',
      allowed: ['text', 'json', 'sarif', 'cyclonedx'],
      allowedHelp: {
        'text': 'Human-readable terminal output (default).',
        'json': 'Machine-readable JSON.',
        'sarif': 'SARIF 2.1.0 for GitHub Advanced Security / GitLab SAST.',
        'cyclonedx': 'CycloneDX 1.6 SBOM.',
      },
      help: 'Output format.',
    )
    ..addOption(
      'output',
      abbr: 'o',
      help: 'Write output to a file instead of stdout.',
    )
    ..addOption(
      'min-severity',
      defaultsTo: 'unknown',
      allowed: ['critical', 'high', 'medium', 'low', 'unknown'],
      help: 'Minimum CVE severity to report.',
    )
    ..addOption(
      'license-policy',
      defaultsTo: 'commercial',
      allowed: ['commercial', 'strict', 'permissiveOnly'],
      allowedHelp: {
        'commercial': 'Flag strong/network copyleft (default).',
        'strict': 'Flag all copyleft including LGPL.',
        'permissiveOnly': 'Allow only MIT/Apache-2.0/BSD/ISC.',
      },
      help: 'License compliance policy.',
    )
    ..addOption(
      'abandoned-days',
      defaultsTo: '365',
      help: 'Days without a release before flagging as abandoned.',
    )
    ..addMultiOption(
      'ignore',
      abbr: 'i',
      valueHelp: 'ID',
      help: 'CVE/GHSA ID to suppress. Repeatable.',
    )
    ..addMultiOption(
      'ignore-package',
      valueHelp: 'name',
      help: 'Package name to suppress all findings for. Repeatable.',
    )
    ..addFlag(
      'skip-health',
      negatable: false,
      help: 'Skip pub.dev health checks (faster, offline-safe).',
    )
    ..addFlag(
      'skip-license',
      negatable: false,
      help: 'Skip license compliance analysis.',
    )
    ..addFlag(
      'skip-constraints',
      negatable: false,
      help: 'Skip version constraint analysis.',
    )
    ..addFlag(
      'exit-zero',
      negatable: false,
      help: 'Always exit 0, even when findings are present.',
    )
    ..addFlag(
      'help',
      negatable: false,
      help: 'Show help for the scan command.',
    );

  globalParser
    ..addCommand('scan', scanParser)
    ..addCommand('help');

  late final ArgResults global;
  try {
    global = globalParser.parse(args);
  } on FormatException catch (e) {
    stderr.writeln('Error: ${e.message}');
    _topHelp(globalParser);
    exit(64);
  }

  if (global['version'] as bool) {
    stdout.writeln('pubguardian $_version');
    exit(0);
  }

  final command = global.command;
  if (command == null || global['help'] as bool || command.name == 'help') {
    _topHelp(globalParser);
    exit(0);
  }

  if (global['no-color'] as bool) {
    color.disableColor();
  }

  await _runScan(command, scanParser);
}

Future<void> _runScan(ArgResults opts, ArgParser parser) async {
  if (opts['help'] as bool) {
    _scanHelp(parser);
    exit(0);
  }

  final format = opts['format'] as String;
  final exitZero = opts['exit-zero'] as bool;
  final outputPath = opts['output'] as String?;

  final minSeverity = Severity.values.firstWhere(
    (s) => s.name == (opts['min-severity'] as String),
    orElse: () => Severity.unknown,
  );
  final ignoredIds = (opts['ignore'] as List<String>).toSet();
  final ignoredPackages = (opts['ignore-package'] as List<String>).toSet();
  final licensePolicy = switch (opts['license-policy'] as String) {
    'strict' => LicensePolicy.strict,
    'permissiveOnly' => LicensePolicy.permissiveOnly,
    _ => LicensePolicy.commercial,
  };
  final abandonedDays = int.tryParse(opts['abandoned-days'] as String) ?? 365;

  final config = ScanConfig(
    lockfilePath: opts['lockfile'] as String,
    pubspecPath: opts['pubspec'] as String,
    minSeverity: minSeverity,
    ignoredIds: ignoredIds,
    ignoredPackages: ignoredPackages,
    licensePolicy: licensePolicy,
    abandonedThresholdDays: abandonedDays,
    skipHealthCheck: opts['skip-health'] as bool,
    skipLicenseCheck: opts['skip-license'] as bool,
    skipConstraintCheck: opts['skip-constraints'] as bool,
  );

  final runner = Runner();
  late final ScanResult result;

  try {
    result = await runner.run(
      config,
      onStatus: format == 'text' ? stderr.writeln : null,
    );
  } on FileSystemException catch (e) {
    stderr.writeln('Error: ${e.message} (${e.path})');
    exit(1);
  } on FormatException catch (e) {
    stderr.writeln('Error parsing lockfile: ${e.message}');
    exit(1);
  } on SocketException catch (e) {
    stderr.writeln('Network error: ${e.message}');
    exit(1);
  } on TimeoutException catch (e) {
    stderr.writeln('Request timed out: ${e.message}');
    exit(1);
  } on http.ClientException catch (e) {
    stderr.writeln('API error: ${e.message}');
    exit(1);
  } on Exception catch (e) {
    stderr.writeln('Unexpected error: $e');
    exit(1);
  } finally {
    runner.close();
  }

  final report = result.report;
  final licenseFindings = result.licenseFindings;
  final healthFindings = result.healthFindings;

  switch (format) {
    case 'text':
      final exitCount = text.printText(
        report,
        licenseFindings: licenseFindings,
        healthFindings: healthFindings,
        minSeverity: minSeverity,
        ignoredIds: ignoredIds,
      );
      exit(exitZero ? 0 : (exitCount > 0 ? 1 : 0));

    case 'sarif':
      final out = SarifFormatter().format(
        report,
        toolVersion: _version,
        licenseFindings: licenseFindings,
        healthFindings: healthFindings,
        ignoredPackages: ignoredPackages,
      );
      _write(out, outputPath);

    case 'cyclonedx':
      final out = CycloneDxFormatter().format(
        report,
        toolVersion: _version,
      );
      _write(out, outputPath);

    case 'json':
      final out = formatJson(
        report,
        licenseFindings: licenseFindings,
        healthFindings: healthFindings,
      );
      _write(out, outputPath);
  }

  if (!exitZero) {
    final hasHigh = _hasExitWorthyFindings(
      report: report,
      licenseFindings: licenseFindings,
      healthFindings: healthFindings,
      constraintFindings: report.constraintFindings,
      minSeverity: minSeverity,
      ignoredIds: ignoredIds,
    );
    if (hasHigh) exit(1);
  }
  exit(0);
}

bool _hasExitWorthyFindings({
  required ScanReport report,
  required List<LicenseFinding> licenseFindings,
  required List<HealthFinding> healthFindings,
  required List<ConstraintFinding> constraintFindings,
  required Severity minSeverity,
  required Set<String> ignoredIds,
}) {
  for (final r in report.vulnerablePackages) {
    for (final v in r.vulnerabilities) {
      if (v.severity.priority > minSeverity.priority) continue;
      if (ignoredIds.contains(v.id)) continue;
      if (v.aliases.any(ignoredIds.contains)) continue;
      return true;
    }
  }
  if (licenseFindings.any((f) => f.sarifLevel == 'error')) return true;
  if (healthFindings.any((f) => f.severity == 'HIGH')) return true;
  if (constraintFindings.any((c) => c.severity == 'HIGH')) return true;
  return false;
}

void _write(String content, String? path) {
  if (path != null) {
    File(path).writeAsStringSync(content);
    stderr.writeln('Output written to $path');
  } else {
    stdout.writeln(content);
  }
}

void _topHelp(ArgParser parser) {
  stdout.writeln(
    'pubguardian $_version — Supply-chain security for Dart & Flutter',
  );
  stdout.writeln();
  stdout.writeln('Commands:');
  stdout.writeln('  scan     Run the full supply-chain scan (default)');
  stdout.writeln();
  stdout.writeln('Global options:');
  stdout.writeln(parser.usage);
  stdout.writeln();
  stdout.writeln('Examples:');
  stdout.writeln('  pubguardian scan');
  stdout.writeln('  pubguardian scan --format sarif --output results.sarif');
  stdout
      .writeln('  pubguardian scan --format cyclonedx --output sbom.cdx.json');
  stdout.writeln('  pubguardian scan --min-severity high');
  stdout.writeln('  pubguardian scan --skip-health   # CVE-only, no network');
  stdout.writeln(
    '  pubguardian scan --ignore-package webkit_inspection_protocol',
  );
}

void _scanHelp(ArgParser parser) {
  stdout.writeln('pubguardian $_version scan');
  stdout.writeln();
  stdout.writeln('Usage: pubguardian scan [options]');
  stdout.writeln();
  stdout.writeln(parser.usage);
}
