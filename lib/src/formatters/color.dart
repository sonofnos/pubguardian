library;

import 'dart:io';

/// Whether ANSI colour output is currently enabled.
bool _enabled = stdout.hasTerminal;

/// Disables ANSI colour output globally.
void disableColor() => _enabled = false;

/// Re-enables ANSI colour output (resets to terminal detection).
void enableColor() => _enabled = stdout.hasTerminal;

/// Wraps [s] in the given ANSI [code], or returns [s] unchanged when disabled.
String _c(String code, String s) => _enabled ? '\x1B[${code}m$s\x1B[0m' : s;

/// Formats [s] in red.
String red(String s) => _c('31', s);

/// Formats [s] in yellow.
String yellow(String s) => _c('33', s);

/// Formats [s] in cyan.
String cyan(String s) => _c('36', s);

/// Formats [s] in green.
String green(String s) => _c('32', s);

/// Formats [s] in bold.
String bold(String s) => _c('1', s);

/// Formats [s] in dim/faint.
String dim(String s) => _c('2', s);
