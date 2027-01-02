import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:wired_parts/features/desktop_mcp/discovery.dart';

const binding = (appBoot: 'first-boot', connection: 'first-link');
const modern = {
  '_meta': {
    'io.modelcontextprotocol/protocolVersion': '2026-07-28',
    'io.modelcontextprotocol/clientCapabilities': <String, Object>{},
  },
};
const initialize = {
  'protocolVersion': '2025-11-25',
  'capabilities': <String, Object>{},
  'clientInfo': {'name': 'unverified', 'version': '1.0'},
};

class _Link implements DiscoveryLink {
  bool throwOnClose = false;
  bool throwOnRead = false;
  bool throwOnCancel = false;
  DiscoveryBinding? _current = binding;
  set current(DiscoveryBinding? value) => _current = value;
  @override
  DiscoveryBinding? get current {
    if (throwOnRead) throw StateError('private-marker');
    return _current;
  }

  final app = AppDiscovery(binding);
  final requests = <DiscoveryRequest>[];
  final cancelled = <DiscoveryRequest>[];
  final replies = <Completer<DiscoveryReply>>[];
  var closed = false;

  @override
  Future<DiscoveryReply> check(DiscoveryRequest request) {
    requests.add(request);
    final c = Completer<DiscoveryReply>();
    replies.add(c);
    return c.future;
  }

  DiscoveryReply accept(int i) {
    final reply = app.answer(requests[i]);
    replies[i].complete(reply);
    return reply;
  }

  @override
  void cancel(DiscoveryRequest request) {
    if (throwOnCancel) throw StateError('private-marker');
    cancelled.add(request);
  }

  @override
  void close() {
    closed = true;
    if (throwOnClose) throw StateError('private-marker');
  }
}

List<int> _frame(Object? message) => utf8.encode('${jsonEncode(message)}\n');

class _Peer {
  final link = _Link();
  final responses = <Map<String, dynamic>>[];
  late final DesktopDiscovery server;

  _Peer({Duration timeout = const Duration(seconds: 5), bool missing = false}) {
    if (missing) link.current = null;
    server = DesktopDiscovery(link, (frame) {
      expect(frame.last, 10);
      expect(frame.where((b) => b == 10), hasLength(1));
      responses.add(jsonDecode(utf8.decode(frame)) as Map<String, dynamic>);
    }, timeout: timeout);
    addTearDown(server.close);
  }

  void send(Object? id, String method, [Object? params = modern]) {
    server.add(
      _frame({'jsonrpc': '2.0', 'id': id, 'method': method, 'params': params}),
    );
  }

  void notify(String method, Map<String, Object> params) {
    server.add(_frame({'jsonrpc': '2.0', 'method': method, 'params': params}));
  }

  Future<void> pump() => Future<void>.delayed(Duration.zero);

  List<int> get errors =>
      responses.map((m) => m['error']['code'] as int).toList();
}

class _HeldSink implements IOSink {
  final firstFlush = Completer<void>();
  final messages = <Map<String, dynamic>>[];
  int flushes = 0;

  @override
  void add(List<int> bytes) {
    if (flushes > 0 && !firstFlush.isCompleted) {
      throw StateError('overlapping add');
    }
    messages.add(jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>);
  }

  @override
  Future<void> flush() async {
    flushes++;
    await firstFlush.future;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

List<int> _modern(int id, String method) =>
    _frame({'jsonrpc': '2.0', 'id': id, 'method': method, 'params': modern});

void main() {
  for (final scenario in ['cancel', 'duplicate', 'reuse']) {
    test(
      'an immediate queued error honors $scenario before the write',
      () async {
        final input = StreamController<List<int>>();
        final output = _HeldSink();
        final link = _Link()..current = null;
        final running = serveDiscovery(link, input.stream, output);
        input.add(_modern(1, 'tools/list'));
        await Future<void>.delayed(Duration.zero);
        expect(output.flushes, 1);
        input.add(_modern(2, 'tools/list'));
        if (scenario != 'duplicate') {
          input.add(
            _frame({
              'jsonrpc': '2.0',
              'method': 'notifications/cancelled',
              'params': {'requestId': 2},
            }),
          );
        }
        if (scenario != 'cancel') input.add(_modern(2, 'tools/call'));
        await Future<void>.delayed(Duration.zero);
        output.firstFlush.complete();
        await Future<void>.delayed(Duration.zero);
        await input.close();
        await running;
        expect(output.messages.map((m) => m['error']['code']), [
          -32603,
          if (scenario == 'duplicate') -32600,
          if (scenario == 'reuse') -32601,
        ]);
        expect(link.requests, isEmpty);
      },
    );
  }

  test(
    'a timeout awaiting render can be cancelled before same-ID reuse',
    () async {
      final link = _Link();
      final writes = <void Function()>[];
      final sent = <List<int>>[];
      final server = DesktopDiscovery(
        link,
        sent.add,
        schedule: writes.add,
        timeout: Duration.zero,
      );
      addTearDown(server.close);
      server.add(_modern(7, 'tools/list'));
      await Future<void>.delayed(Duration.zero);
      expect(link.cancelled, hasLength(1));
      server.add(
        _frame({
          'jsonrpc': '2.0',
          'method': 'notifications/cancelled',
          'params': {'requestId': 7},
        }),
      );
      server.add(_modern(7, 'tools/call'));
      for (final write in writes) {
        write();
      }
      expect(jsonDecode(utf8.decode(sent.single))['error']['code'], -32601);
    },
  );

  for (final condition in [
    'live',
    'cancel',
    'restart',
    'output error',
    'EOF',
  ]) {
    test(
      'a held stdout flush never overlaps a second response ($condition)',
      () async {
        final input = StreamController<List<int>>();
        final output = _HeldSink();
        final link = _Link();
        final running = serveDiscovery(link, input.stream, output);
        input.add([..._modern(1, 'tools/list'), ..._modern(2, 'tools/call')]);
        await Future<void>.delayed(Duration.zero);
        expect(output.messages.single['error']['code'], -32601);
        expect(output.flushes, 1);
        link.accept(0);
        await Future<void>.delayed(Duration.zero);
        expect(output.messages, hasLength(1));
        if (condition == 'cancel') {
          input.add(
            _frame({
              'jsonrpc': '2.0',
              'method': 'notifications/cancelled',
              'params': {'requestId': 1},
            }),
          );
          await Future<void>.delayed(Duration.zero);
          expect(link.cancelled, hasLength(1));
        }
        if (condition == 'restart') link.current = null;
        if (condition == 'EOF') await input.close();
        if (condition == 'output error') {
          final failure = expectLater(
            running,
            throwsA(
              isA<StateError>().having(
                (e) => e.message,
                'redacted',
                'Discovery transport unavailable',
              ),
            ),
          );
          output.firstFlush.completeError(StateError('private-marker'));
          await failure;
          await input.close();
        } else {
          output.firstFlush.complete();
          await Future<void>.delayed(Duration.zero);
          if (condition == 'live') {
            expect(output.messages.last['result']['tools'], isEmpty);
            expect(output.flushes, 2);
          } else if (condition == 'restart') {
            expect(output.messages.last['error']['code'], -32603);
          } else {
            expect(output.messages, hasLength(1));
          }
          if (!input.isClosed) await input.close();
          await running;
        }
        expect(link.closed, isTrue);
      },
    );
  }

  test('backpressure retires an overflowing writer without waiting on another read', () async {
    final input = StreamController<List<int>>();
    final output = _HeldSink();
    final link = _Link();
    final running = serveDiscovery(link, input.stream, output);
    final failure = expectLater(running, throwsStateError);
    input.add([for (var i = 0; i < 33; i++) ..._modern(i, 'tools/call')]);
    await failure;
    expect(link.closed, isTrue);
    expect(output.messages, isEmpty);
    await input.close();
  });

  test('invalid init cancellation is ignored and pings work in both handshake windows', () async {
    final p = _Peer();
    p.send(1, 'initialize', {...initialize, 'protocolVersion': '2025-06-18'});
    p.notify('notifications/cancelled', {'requestId': 1});
    expect(p.link.cancelled, isEmpty);
    p.send(2, 'ping', {});
    final init = p.link.app.answer(p.link.requests.first);
    p.link.accept(1);
    await p.pump();
    expect(p.responses.single, {'jsonrpc': '2.0', 'id': 2, 'result': {}});
    p.link.replies.first.complete(init);
    await p.pump();
    expect(p.responses.last['result']['protocolVersion'], legacyMcp);
    p.send(3, 'ping', {});
    p.link.accept(2);
    await p.pump();
    expect(p.responses.last, {'jsonrpc': '2.0', 'id': 3, 'result': {}});
    p.notify('notifications/initialized', {});
    p.send(4, 'tools/list', {});
    p.link.accept(3);
    await p.pump();
    expect(p.responses.last['result'], {'tools': []});
  });

  for (final fail in ['timeout', 'duplicate', 'link error']) {
    test('a failed initialize retires the exchange ($fail)', () async {
      final p = _Peer(
        timeout: fail == 'timeout' ? Duration.zero : const Duration(seconds: 5),
      );
      p.send(1, 'initialize', initialize);
      if (fail == 'duplicate') p.send(1, 'initialize', initialize);
      if (fail == 'link error') {
        p.link.replies.first.completeError(StateError('private-marker'));
      }
      await p.pump();
      p.notify('notifications/initialized', {});
      p.send(2, 'tools/list', {});
      p.send(3, 'tools/list');
      p.send(4, 'ping', {});
      expect(p.errors, [
        fail == 'duplicate' ? -32600 : -32603,
        -32603,
        -32603,
        -32603,
      ]);
      expect(p.link.requests, hasLength(1));
    });
  }

  test(
    'platform exceptions retire the exchange without disclosing diagnostics',
    () async {
      final p = _Peer();
      p.send(1, 'tools/list');
      p.link.throwOnRead = true;
      p.link.accept(0);
      await p.pump();
      p.link.throwOnRead = false;
      p.send(2, 'tools/list');
      expect(p.errors, [-32603, -32603]);
      expect(jsonEncode(p.responses), isNot(contains('private-marker')));
      final q = _Peer(timeout: Duration.zero);
      q.link.throwOnCancel = true;
      q.send(1, 'tools/list');
      await q.pump();
      q.send(2, 'tools/list');
      expect(q.errors, [-32603, -32603]);
      expect(q.link.requests, hasLength(1));
    },
  );

  test(
    'stream pump keeps reading cancellation and drops work on EOF',
    () async {
      final link = _Link();
      final input = StreamController<List<int>>();
      final output = StreamController<List<int>>();
      final sink = IOSink(output);
      final bytes = output.stream.toList();
      final running = serveDiscovery(link, input.stream, sink);
      final request = _frame({
        'jsonrpc': '2.0',
        'id': 42,
        'method': 'tools/list',
        'params': modern,
      });
      input.add(request);
      input.add(
        _frame({
          'jsonrpc': '2.0',
          'method': 'notifications/cancelled',
          'params': {'requestId': 42},
        }),
      );
      input.add(request);
      await input.close();
      await running;
      expect(link.requests, hasLength(2));
      expect(link.cancelled.single, link.requests.first);
      expect(link.closed, isTrue);
      link.accept(0);
      link.accept(1);
      await Future<void>.delayed(Duration.zero);
      await sink.close();
      expect(await bytes, isEmpty);
    },
  );

  for (final signalFirst in [true, false]) {
    test(
      'first stop wins with a pending reply (signal first: $signalFirst)',
      () async {
        final link = _Link();
        final input = StreamController<List<int>>();
        final output = _HeldSink();
        final signal = Completer<void>();
        final lost = Completer<void>();
        final served = serveDiscovery(
          link,
          input.stream,
          output,
          terminate: signal.future,
          disconnected: lost.future,
        );
        input.add(_modern(1, 'tools/list'));
        await Future<void>.delayed(Duration.zero);
        expect(link.requests, hasLength(1));
        if (signalFirst) {
          signal.complete();
          await Future<void>.delayed(Duration.zero);
          expect(input.isClosed, isFalse);
          expect(input.hasListener, isFalse);
          await input.close();
        } else {
          await input.close();
          signal.complete();
        }
        lost.complete();
        expect(
          await served,
          signalFirst ? DiscoveryShutdown.terminated : DiscoveryShutdown.eof,
        );
        expect(link.closed, isTrue);
        link.accept(0);
        await Future<void>.delayed(Duration.zero);
        expect(output.messages, isEmpty);
      },
    );
  }

  test('stop discards queued replies and waits for the active flush', () async {
    final link = _Link();
    final input = StreamController<List<int>>();
    final output = _HeldSink();
    final signal = Completer<void>();
    var returned = false;
    final served = serveDiscovery(
      link,
      input.stream,
      output,
      terminate: signal.future,
    ).whenComplete(() => returned = true);
    input.add([..._modern(1, 'tools/call'), ..._modern(2, 'tools/call')]);
    await Future<void>.delayed(Duration.zero);
    expect(output.flushes, 1);
    signal.complete();
    await Future<void>.delayed(Duration.zero);
    expect(link.closed, isTrue);
    expect(input.hasListener, isFalse);
    expect(returned, isFalse);
    output.firstFlush.complete();
    expect(await served, DiscoveryShutdown.terminated);
    expect(output.messages.single['id'], 1);
    await input.close();
  });

  test('termination cannot hide a failed final flush', () async {
    final input = StreamController<List<int>>();
    final signal = Completer<void>();
    final output = _HeldSink();
    final served = serveDiscovery(
      _Link(),
      input.stream,
      output,
      terminate: signal.future,
    );
    final checked = expectLater(served, throwsStateError);
    input.add(_modern(1, 'tools/call'));
    await Future<void>.delayed(Duration.zero);
    expect(output.flushes, 1);
    signal.complete();
    await Future<void>.delayed(Duration.zero);
    output.firstFlush.completeError(StateError('private-marker'));
    await checked;
    await input.close();
  });

  test('termination cannot leave a blocked writer waiting for stdin', () async {
    final input = StreamController<List<int>>();
    final signal = Completer<void>();
    final output = _HeldSink();
    final link = _Link();
    final served = serveDiscovery(
      link,
      input.stream,
      output,
      terminate: signal.future,
    );
    final checked = expectLater(
      served.timeout(const Duration(milliseconds: 1600)),
      throwsStateError,
    );
    input.add([..._modern(1, 'tools/call'), ..._modern(2, 'tools/call')]);
    await Future<void>.delayed(Duration.zero);
    expect(output.flushes, 1);
    signal.complete();
    try {
      await checked;
      expect(input.hasListener, isFalse);
      expect(link.closed, isTrue);
    } finally {
      output.firstFlush.complete();
      await input.close();
    }
    expect(output.messages, hasLength(1));
  });

  test('failed input cancellation is redacted after a stop', () async {
    final signal = Completer<void>();
    final input = StreamController<List<int>>(
      onCancel: () async => throw StateError('private-marker'),
    );
    final served = serveDiscovery(
      _Link(),
      input.stream,
      _HeldSink(),
      terminate: signal.future,
    );
    final checked = expectLater(
      served,
      throwsA(
        isA<StateError>().having(
          (e) => e.message,
          'redacted',
          'Discovery transport unavailable',
        ),
      ),
    );
    signal.complete();
    await checked;
    await input.close();
  });

  test('a previous disconnect cannot become a clean signal exit', () async {
    final lost = Completer<void>();
    final signal = Completer<void>();
    final input = StreamController<List<int>>();
    final served = serveDiscovery(
      _Link(),
      input.stream,
      _HeldSink(),
      disconnected: lost.future,
      terminate: signal.future,
    );
    final checked = expectLater(served, throwsStateError);
    lost.complete();
    signal.complete();
    await checked;
    await input.close();
  });

  test('a failed link close is never reported as normal shutdown', () async {
    final link = _Link()..throwOnClose = true;
    await expectLater(
      serveDiscovery(link, const Stream<List<int>>.empty(), _HeldSink()),
      throwsA(
        isA<StateError>().having(
          (e) => e.message,
          'redacted',
          'Discovery transport unavailable',
        ),
      ),
    );
    expect(link.closed, isTrue);
  });

  test('shutdown bounds a stalled input cancellation', () async {
    final link = _Link();
    final lost = Completer<void>();
    final cancelled = Completer<void>();
    final release = Completer<void>();
    final input = StreamController<List<int>>(
      onCancel: () {
        cancelled.complete();
        return release.future;
      },
    );
    final served = serveDiscovery(
      link,
      input.stream,
      _HeldSink(),
      disconnected: lost.future,
    );
    final check = expectLater(
      served.timeout(const Duration(milliseconds: 1600)),
      throwsA(
        isA<StateError>().having(
          (e) => e.message,
          'redacted',
          'Discovery transport unavailable',
        ),
      ),
    );
    lost.complete();
    try {
      await cancelled.future.timeout(const Duration(seconds: 1));
      expect(link.closed, isTrue);
      await check;
    } finally {
      release.complete();
      await input.close();
    }
  });

  test('a closed or failing input retires the verified link', () async {
    final link = _Link();
    final output = StreamController<List<int>>();
    final drain = output.stream.drain<void>();
    final sink = IOSink(output);
    await expectLater(
      serveDiscovery(link, Stream.error(StateError('test')), sink),
      throwsStateError,
    );
    expect(link.closed, isTrue);
    await sink.close();
    await drain;
  });

  test('direct modern list requires a live round trip on every request, including reused IDs', () async {
    final p = _Peer();
    p.send(7, 'tools/list');
    expect(p.responses, isEmpty);
    final reply = p.link.accept(0);
    await p.pump();
    expect(p.responses.single, {
      'jsonrpc': '2.0',
      'id': 7,
      'result': {
        'resultType': 'complete',
        'ttlMs': 0,
        'cacheScope': 'private',
        '_meta': {
          'io.modelcontextprotocol/serverInfo': {
            'name': 'wired-parts',
            'version': '0.1.0',
          },
        },
        'tools': [],
      },
    });
    p.send(7, 'tools/list');
    expect(p.link.requests.last.nonce, isNot(reply.request.nonce));
    expect(p.link.requests.last.sequence, 2);
    expect(p.responses, hasLength(1));
    final fresh = p.link.accept(1);
    expect(fresh.appNonce, isNot(reply.appNonce));
    await p.pump();
    expect(p.responses.last, p.responses.first);
    expect(p.responses, hasLength(2));
  });

  test(
    'modern discovery carries only static capabilities and no caller metadata',
    () async {
      final p = _Peer();
      p.send('probe', 'server/discover', {
        '_meta': {
          ...modern['_meta']!,
          'io.modelcontextprotocol/clientInfo': {
            'name': 'private-marker',
            'version': '1',
          },
        },
      });
      expect(p.link.requests.single.method, DiscoveryMethod.discover);
      expect(
        p.link.requests.single.toString(),
        isNot(contains('private-marker')),
      );
      p.link.accept(0);
      await p.pump();
      final result = p.responses.single['result'];
      expect(result['resultType'], 'complete');
      expect(result['capabilities'], {'tools': {}});
      expect(result['supportedVersions'], [modernMcp]);
      expect(result['ttlMs'], 0);
      expect(result['cacheScope'], 'private');
      expect(jsonEncode(result), isNot(contains('private-marker')));
    },
  );

  test('legacy initialize and ready precede an empty tools list', () async {
    final p = _Peer();
    p.send(1, 'initialize', initialize);
    p.send(2, 'tools/list', {});
    expect(p.errors, [-32602]);
    p.link.accept(0);
    await p.pump();
    final init = p.responses.last['result'];
    expect(init['protocolVersion'], '2025-11-25');
    expect(init['capabilities'], {'tools': {}});
    expect(init['serverInfo']['name'], 'wired-parts');
    p.send(3, 'tools/list', {});
    expect(p.responses.last['error']['code'], -32602);
    p.notify('notifications/initialized', {});
    p.send(4, 'tools/list', {});
    expect(p.link.requests, hasLength(2));
    p.link.accept(1);
    await p.pump();
    expect(p.responses.last, {
      'jsonrpc': '2.0',
      'id': 4,
      'result': {'tools': []},
    });
    p.send(5, 'tools/list');
    expect(p.responses.last['error']['code'], -32602);
    p.send(4, 'tools/list', {});
    expect(p.responses.last['error']['code'], -32600);
    p.send(6, 'ping', {});
    p.link.accept(2);
    await p.pump();
    expect(p.responses.last, {'jsonrpc': '2.0', 'id': 6, 'result': {}});
    p.send(7, 'tools/call', {'name': 'createJob'});
    expect(p.responses.last['error']['code'], -32601);
    expect(p.link.requests, hasLength(3));
  });

  test('unsupported or missing metadata never guesses a protocol', () {
    final p = _Peer();
    p.send(1, 'tools/list', {});
    p.send(2, 'server/discover', {
      '_meta': {'io.modelcontextprotocol/protocolVersion': modernMcp},
    });
    p.send(3, 'tools/list', {
      '_meta': {
        ...modern['_meta']!,
        'io.modelcontextprotocol/protocolVersion': '2099-01-01',
      },
    });
    expect(p.responses.last['error']['data'], {
      'supported': [modernMcp],
      'requested': '2099-01-01',
    });
    p.send(4, 'initialize', {...initialize, 'protocolVersion': 'bad'});
    p.send(5, 'tools/list', {...modern, 'cursor': 'unknown'});
    expect(p.errors, [-32602, -32602, -32022, -32602, -32602]);
    expect(p.link.requests, isEmpty);
  });

  test('all tool calls, reads and grant operations are unavailable without invoking the app', () {
    final p = _Peer();
    for (final method in [
      'tools/call',
      'resources/list',
      'company/signIn',
      'users/list',
      'jobs/create',
    ]) {
      p.send(1, method, {
        ...modern,
        'arguments': {'value': 'private-marker'},
      });
    }
    p.notify('notifications/ignored', {});
    p.notify('tools/list', modern);
    expect(p.errors, List.filled(5, -32601));
    expect(p.link.requests, isEmpty);
    expect(jsonEncode(p.responses), isNot(contains('private-marker')));
  });

  test('only complete, bounded UTF-8 lines reach discovery and partial EOF is discarded', () async {
    final p = _Peer();
    final bytes = _frame({
      'jsonrpc': '2.0',
      'id': '✦',
      'method': 'tools/list',
      'params': modern,
    });
    for (final b in bytes.take(bytes.length - 1)) {
      p.server.add([b]);
    }
    expect(p.link.requests, isEmpty);
    p.server.add([13, 10]);
    p.link.accept(0);
    await p.pump();
    expect(p.responses.single['id'], '✦');
    p.server.add([...bytes.take(25)]);
    p.server.close();
    p.server.add(bytes);
    expect(p.link.closed, isTrue);
    expect(p.link.requests, hasLength(1));
  });

  test('bad UTF-8, invalid JSON, batches, invalid IDs and oversized frames fail without reflection', () {
    final p = _Peer();
    p.server.add([
      255,
      10,
      123,
      10,
      ..._frame([]),
      ...List.filled(16385, 32),
      ..._frame('private-marker'),
    ]);
    for (final id in <Object?>[
      null,
      true,
      1.5,
      {},
      'x' * 129,
      -9223372036854775808,
    ]) {
      p.send(id, 'tools/list');
    }
    expect(p.errors, [-32700, -32700, ...List.filled(8, -32600)]);
    expect(p.link.requests, isEmpty);
    expect(jsonEncode(p.responses), isNot(contains('private-marker')));
    p.send(1, 'tools/list');
    expect(p.link.requests, hasLength(1));
  });

  test('duplicate outstanding ID cancels its pending call and cannot emit a second response', () async {
    final p = _Peer();
    p.send('id', 'tools/list');
    p.send('id', 'server/discover');
    expect(p.link.cancelled.single, p.link.requests.single);
    p.link.accept(0);
    await p.pump();
    expect(p.errors, [-32600]);
  });

  test(
    'cancelled and out-of-order replies cannot satisfy the successor',
    () async {
      final p = _Peer();
      p.send(1, 'tools/list');
      p.notify('notifications/cancelled', {'requestId': 1});
      p.send(1, 'server/discover');
      p.send('1', 'tools/list');
      expect(p.link.cancelled.single, p.link.requests.first);
      p.link.accept(0);
      final second = p.link.app.answer(p.link.requests[1]);
      p.link.accept(2);
      await p.pump();
      expect(p.responses.single['id'], '1');
      p.link.replies[1].complete(second);
      await p.pump();
      expect(p.responses.last['id'], 1);
      expect(p.responses.last['result']['supportedVersions'], [modernMcp]);
      expect(p.responses, hasLength(2));
    },
  );

  test(
    'disconnect drops every pending request and ignores late responses',
    () async {
      final p = _Peer();
      p.send(1, 'tools/list');
      p.send(2, 'server/discover');
      p.server.close();
      p.link.accept(0);
      p.link.accept(1);
      await p.pump();
      expect(p.responses, isEmpty);
      expect(p.link.closed, isTrue);
    },
  );

  test(
    'no endpoint or unavailable app yields no successful empty list',
    () async {
      final missing = _Peer(missing: true);
      missing.send(1, 'tools/list');
      expect(missing.errors, [-32603]);
      expect(missing.link.requests, isEmpty);
      final p = _Peer();
      p.send(1, 'tools/list');
      p.link.replies.single.completeError(StateError('private-marker'));
      await p.pump();
      expect(p.errors, [-32603]);
      expect(jsonEncode(p.responses), isNot(contains('private-marker')));
      p.send(2, 'initialize', initialize);
      expect(p.errors.last, -32602);
    },
  );

  test(
    'rejects a retired boot or a changed link before and after the check',
    () async {
      for (final next in <DiscoveryBinding?>[
        null,
        (appBoot: 'next', connection: 'first-link'),
        (appBoot: 'first-boot', connection: 'new'),
      ]) {
        final p = _Peer();
        p.send(1, 'tools/list');
        p.link.accept(0);
        p.link.current = next;
        await p.pump();
        p.send(2, 'tools/list');
        expect(p.errors, [-32603, -32603]);
        expect(p.link.requests, hasLength(1));
      }
    },
  );

  test(
    'replayed, reflected and mismatched proofs never return a result',
    () async {
      final p = _Peer();
      p.send(1, 'tools/list');
      final first = p.link.accept(0);
      await p.pump();
      p.responses.clear();
      for (var i = 1; i <= 4; i++) {
        p.send(1, 'tools/list');
        final request = p.link.requests.last;
        p.link.replies.last.complete(switch (i) {
          1 => first,
          2 => (request: request, appNonce: first.appNonce),
          3 => (request: request, appNonce: request.nonce),
          _ => (request: request, appNonce: ''),
        });
        await p.pump();
      }
      expect(p.errors, List.filled(4, -32603));
    },
  );

  test('the app refuses prior sequence numbers and foreign bindings', () {
    final p = _Peer();
    p.send(1, 'tools/list');
    final first = p.link.requests.single;
    p.link.app.answer(first);
    expect(() => p.link.app.answer(first), throwsFormatException);
    final other = AppDiscovery((appBoot: 'other', connection: 'first-link'));
    expect(() => other.answer(first), throwsFormatException);
  });

  test('in-flight requests are bounded, cancel returns capacity', () {
    final p = _Peer();
    for (var i = 0; i < 9; i++) {
      p.send(i, 'tools/list');
    }
    expect(p.link.requests, hasLength(8));
    expect(p.errors, [-32603]);
    p.notify('notifications/cancelled', {'requestId': 0});
    p.send(9, 'tools/list');
    expect(p.link.requests, hasLength(9));
  });

  test('timeout cancels the check and suppresses the late reply', () async {
    final p = _Peer(timeout: Duration.zero);
    p.send(1, 'tools/list');
    await p.pump();
    expect(p.link.cancelled, hasLength(1));
    p.link.accept(0);
    await p.pump();
    expect(p.errors, [-32603]);
  });
}
