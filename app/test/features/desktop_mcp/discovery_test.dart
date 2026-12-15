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
  @override
  DiscoveryBinding? current = binding;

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
  void cancel(DiscoveryRequest request) => cancelled.add(request);

  @override
  void close() => closed = true;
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

void main() {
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
    p.send(4, 'initialize', {...initialize, 'protocolVersion': '2024-01-01'});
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
