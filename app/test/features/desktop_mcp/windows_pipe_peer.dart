import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:wired_parts/features/desktop_mcp/windows_pipe.dart';

// Test-only child. Stdin controls the ordering independently of the pipe.
Future<void> main(List<String> args) async {
  const deadline = Duration(seconds: 10);
  final commands = StreamIterator(
    stdin.transform(utf8.decoder).transform(const LineSplitter()),
  );
  Future<void> waitFor(String command) async {
    if (!await commands.moveNext().timeout(deadline) ||
        commands.current != command) {
      throw StateError('Unexpected test control sequence');
    }
  }

  try {
    await waitFor('start');
    final pipe = WindowsPipe.connect(args[0]);
    try {
      if (pipe.peerPid != int.parse(args[1]) ||
          !FileSystemEntity.identicalSync(pipe.peerPath, args[2])) {
        throw StateError('Unexpected test peer');
      }
      final request = await pipe.receive(deadline);
      if (request.length != 256 ||
          !request.asMap().entries.every((e) => e.key == e.value)) {
        throw StateError('Unexpected test frame');
      }
      await pipe.send(Uint8List.fromList(request.reversed.toList()), deadline);
      await waitFor('close');
    } finally {
      pipe.close();
    }
    await waitFor('finish');
  } finally {
    await commands.cancel();
  }
}
