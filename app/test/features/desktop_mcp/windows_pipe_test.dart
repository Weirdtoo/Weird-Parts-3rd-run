import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:wired_parts/features/desktop_mcp/windows_pipe.dart';

const _deadline = Duration(seconds: 10);

String _name() {
  final random = Random.secure();
  return List.generate(
    16,
    (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
  ).join();
}

void main() {
  group('Windows discovery pipe', () {
    test('connection without a listener is refused', () {
      final name = _name();
      expect(() => WindowsPipe.connect(name), throwsStateError);
    });

    test('an idle listener expires and releases the name', () async {
      final name = _name();
      for (var attempt = 0; attempt < 2; attempt++) {
        await expectLater(
          WindowsPipe.listen(name, const Duration(milliseconds: 100)),
          throwsA(isA<TimeoutException>()),
        );
      }
    });

    for (final stall in [false, true]) {
      test(
        stall
            ? 'pending read expires when the VM peer stays silent'
            : 'one VM peer exchanges exact frames and disconnects during read',
        () async {
          final name = _name();
          // Use the resolved Flutter SDK directly. The test runner's own image
          // is normally flutter_tester.exe, and a Dart launcher can hand off.
          final config = File('.dart_tool/package_config.json').absolute;
          final packages =
              jsonDecode(config.readAsStringSync()) as Map<String, dynamic>;
          final root = Directory.fromUri(
            Uri.parse(packages['flutterRoot'] as String),
          );
          final vm = File.fromUri(
            root.uri.resolve('bin/cache/dart-sdk/bin/dartvm.exe'),
          );
          final script = File(
            'test/features/desktop_mcp/windows_pipe_peer.dart',
          ).absolute;
          final peer = await Process.start(
            vm.path,
            [
              '--packages=${config.path}',
              script.path,
              name,
              pid.toString(),
              Platform.resolvedExecutable,
            ],
            includeParentEnvironment: false,
            environment: {
              for (final key in ['SystemRoot', 'TEMP', 'TMP'])
                key: ?Platform.environment[key],
            },
          );
          final errors = peer.stderr.transform(utf8.decoder).join();
          final output = peer.stdout.drain<void>();
          try {
            var bound = 0;
            final accepting = WindowsPipe.listen(
              name,
              _deadline,
              onBound: () => bound++,
            );
            expect(bound, 1);
            peer.stdin.writeln('start');
            final pipe = await accepting;
            try {
              expect(pipe.peerPid, peer.pid);
              expect(
                FileSystemEntity.identicalSync(pipe.peerPath, vm.path),
                isTrue,
              );
              await expectLater(
                WindowsPipe.listen(
                  name,
                  const Duration(seconds: 1),
                  onBound: () => bound++,
                ),
                throwsStateError,
              );
              expect(bound, 1);
              expect(pipe.alive, isTrue);
              final frame = Uint8List.fromList(List.generate(256, (i) => i));
              await pipe.send(frame, _deadline);
              expect(
                await pipe.receive(_deadline),
                orderedEquals(frame.reversed),
              );

              // The peer waits for 'finish' after closing just the pipe.
              // A timeout or a test that only notices process exit must fail.
              if (stall) {
                await expectLater(
                  pipe.receive(const Duration(milliseconds: 150)),
                  throwsA(isA<TimeoutException>()),
                );
                peer.stdin.writeln('close');
              } else {
                final lost = expectLater(
                  pipe.receive(_deadline),
                  throwsStateError,
                );
                peer.stdin.writeln('close');
                await lost;
              }
              expect(pipe.alive, isFalse);
              await expectLater(pipe.send(frame, _deadline), throwsStateError);
              peer.stdin.writeln('finish');
              await peer.stdin.flush();
            } finally {
              pipe.close();
            }
          } finally {
            await peer.stdin.close();
            final code = await peer.exitCode.timeout(_deadline);
            await output;
            expect(code, 0, reason: await errors);
          }
        },
      );
    }
  }, skip: Platform.isWindows ? false : 'Windows named pipes only');
}
