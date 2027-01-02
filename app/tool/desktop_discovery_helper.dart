// Developer-only discovery helper. It cannot open an account, start the app
// or dispatch a business method. The supervisor observes this one process.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:wired_parts/features/desktop_mcp/discovery.dart';
import 'package:wired_parts/features/desktop_mcp/discovery_channel.dart';
import 'package:wired_parts/features/desktop_mcp/windows_pipe.dart';

import 'qualified_desktop.dart';

Future<void> main() async {
  WindowsPipe? pipe;
  try {
    final build = await QualifiedDesktop.current(DiscoveryRole.helper);
    final log = DiscoveryLog(build);
    final observed = File(p.join(build.directory.parent.path, 'observed'));
    final clock = Stopwatch()..start();
    while (!observed.existsSync()) {
      if (clock.elapsed >= const Duration(seconds: 4)) {
        throw TimeoutException('Observer unavailable');
      }
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    pipe = WindowsPipe.connect(build.run);
    build.requirePeer(pipe.peerPath);
    log.event('connected', {'peerPid': pipe.peerPid});
    final channel = await PairedDiscovery.open(
      pipe,
      observe: log.record,
      expiresAt: build.expiresAt,
    );
    final audit = _Delivery(log, stdout.nonBlocking);
    await serveDiscovery(
      channel,
      audit.observe(stdin),
      audit,
      disconnected: channel.disconnected,
    );
    log.event('returned');
    exitCode = audit.completed ? 0 : 1;
  } catch (_) {
    exitCode = 1;
  } finally {
    pipe?.close();
  }
  exit(exitCode);
}

/// This harness admits precisely one modern discovery followed by one empty
/// tools/list. Retain IDs only in memory through the corresponding flush.
final class _Delivery implements IOSink {
  _Delivery(this.log, this.sink);
  final DiscoveryLog log;
  final IOSink sink;
  final _ids = <Object>[];
  static const _methods = ['server/discover', 'tools/list'];
  int _flushed = 0;
  bool _pending = false;
  bool _eof = false;
  bool get completed => _flushed == 2 && _eof;

  Stream<List<int>> observe(Stream<List<int>> stream) {
    final frame = <int>[];
    return stream.transform(
      StreamTransformer.fromHandlers(
        handleData: (chunk, out) {
          for (final b in chunk) {
            if (frame.length > 16384) throw StateError('Frame too large');
            if (b != 10) {
              frame.add(b);
              continue;
            }
            final body = jsonDecode(utf8.decode(frame)) as Map;
            frame.clear();
            if (_ids.length >= 2 || body['method'] != _methods[_ids.length]) {
              throw StateError('Unexpected request');
            }
            _ids.add(body['id'] as Object);
          }
          out.add(chunk);
        },
        handleDone: (out) {
          _eof = frame.isEmpty;
          if (_eof) log.event('eof');
          out.close();
        },
      ),
    );
  }

  @override
  void add(List<int> data) {
    final response = jsonDecode(utf8.decode(data)) as Map;
    final result = response['result'];
    if (_pending ||
        _flushed >= _ids.length ||
        response['id'] != _ids[_flushed] ||
        response['jsonrpc'] != '2.0' ||
        response.containsKey('error') ||
        result is! Map ||
        (_flushed == 0
            ? result['capabilities'] is! Map ||
                  result['capabilities']['tools'] is! Map ||
                  !(result['supportedVersions'] as List).contains(modernMcp)
            : result['tools'] is! List ||
                  (result['tools'] as List).isNotEmpty ||
                  result.containsKey('nextCursor'))) {
      throw StateError('Unexpected response');
    }
    _pending = true;
    sink.add(data);
  }

  @override
  Future<void> flush() async {
    await sink.flush();
    if (!_pending) return;
    _pending = false;
    _flushed++;
    log.event('flush', {
      'sequence': _flushed,
      'method': _flushed == 1 ? 'discover' : 'listTools',
      'matched': true,
    });
  }

  @override
  dynamic noSuchMethod(Invocation invocation) =>
      throw UnsupportedError('Discovery output operation');
}
