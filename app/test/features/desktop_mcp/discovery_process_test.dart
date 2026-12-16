import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:wired_parts/features/desktop_mcp/discovery.dart';

void main() {
  group('macOS discovery process', () {
    for (final signal in [false, true]) {
      test(
        signal
            ? 'SIGTERM exits normally with stdin open'
            : 'EOF exits normally',
        () async {
          final config = File('.dart_tool/package_config.json').absolute;
          final packages = jsonDecode(config.readAsStringSync()) as Map;
          final root = Directory.fromUri(
            Uri.parse(packages['flutterRoot'] as String),
          );
          final dart = File.fromUri(
            root.uri.resolve('bin/cache/dart-sdk/bin/dart'),
          );
          final child = await Process.start(
            dart.path,
            [
              '--disable-dart-dev',
              '--packages=${config.path}',
              'test/features/desktop_mcp/support/discovery_stdio_fixture.dart',
            ],
            includeParentEnvironment: false,
            environment: {
              for (final key in ['HOME', 'TMPDIR'])
                key: ?Platform.environment[key],
            },
          );
          final errors = child.stderr.transform(utf8.decoder).join();
          final lines = StreamIterator(
            child.stdout
                .transform(utf8.decoder)
                .transform(const LineSplitter()),
          );
          try {
            child.stdin.writeln(
              jsonEncode({
                'jsonrpc': '2.0',
                'id': 17,
                'method': 'tools/list',
                'params': {
                  '_meta': {
                    'io.modelcontextprotocol/protocolVersion': modernMcp,
                    'io.modelcontextprotocol/clientCapabilities':
                        <String, Object>{},
                  },
                },
              }),
            );
            await child.stdin.flush();
            expect(
              await lines.moveNext().timeout(const Duration(seconds: 10)),
              isTrue,
            );
            final reply = jsonDecode(lines.current) as Map;
            expect(reply['id'], 17);
            expect(reply['result']['tools'], isEmpty);
            if (signal) {
              expect(child.kill(ProcessSignal.sigterm), isTrue);
            } else {
              await child.stdin.close();
            }
            // The SIGTERM case must finish before the parent releases stdin.
            expect(await child.exitCode.timeout(const Duration(seconds: 2)), 0);
            expect(await lines.moveNext(), isFalse);
            expect(await errors, isEmpty);
          } finally {
            await child.stdin.close();
            await lines.cancel();
          }
        },
      );
    }
  }, skip: Platform.isMacOS ? false : 'macOS signal handling only');
}
