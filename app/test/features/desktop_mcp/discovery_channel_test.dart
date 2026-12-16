import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:wired_parts/features/desktop_mcp/discovery.dart';
import 'package:wired_parts/features/desktop_mcp/discovery_channel.dart';

class _End implements DiscoveryChannel {
  late _End peer;
  bool closed = false;
  final frames = <Uint8List>[];
  final _queue = Queue<Uint8List>();
  Completer<Uint8List>? reader;
  Uint8List Function(Uint8List)? change;

  @override
  bool get alive => !closed && !peer.closed;

  @override
  Future<Uint8List> receive(Duration timeout) async {
    if (!alive || reader != null) throw StateError('closed');
    if (_queue.isNotEmpty) return _queue.removeFirst();
    final next = reader = Completer<Uint8List>();
    try {
      return await next.future.timeout(timeout);
    } finally {
      reader = null;
    }
  }

  @override
  Future<void> send(Uint8List frame, Duration timeout) async {
    if (!alive) throw StateError('closed');
    expect(frame, hasLength(256));
    frames.add(frame);
    final bytes = change?.call(frame) ?? frame;
    final waiting = peer.reader;
    if (waiting == null || waiting.isCompleted) {
      peer._queue.add(bytes);
    } else {
      waiting.complete(bytes);
    }
  }

  @override
  void close() {
    closed = true;
    for (final end in [this, peer]) {
      final pending = end.reader;
      if (pending != null && !pending.isCompleted) {
        pending.completeError(StateError('disconnected'));
      }
    }
  }
}

class _Pair {
  _Pair() {
    helper.peer = app;
    app.peer = helper;
    stopped = answerDiscovery(
      app,
      observe: (seq, method, hash) => accepted.add(hash),
    ).then<Object?>((_) => null, onError: (Object e) => e);
    addTearDown(() async {
      helper.close();
      await stopped;
    });
  }

  final app = _End();
  final helper = _End();
  final accepted = <String>[];
  final observed = <String>[];
  late final Future<Object?> stopped;
  Future<PairedDiscovery> open() => PairedDiscovery.open(
    helper,
    observe: (seq, method, hash) => observed.add(hash),
  );
}

DiscoveryRequest _request(PairedDiscovery link, int seq) => (
  binding: link.current!,
  sequence: seq,
  protocol: modernMcp,
  method: DiscoveryMethod.listTools,
  nonce: base64UrlEncode(List.filled(24, seq)),
);

List<int> _list(int id) => utf8.encode(
  '${jsonEncode({
    'jsonrpc': '2.0',
    'id': id,
    'method': 'tools/list',
    'params': {
      '_meta': {
        'io.modelcontextprotocol/protocolVersion': modernMcp,
        'io.modelcontextprotocol/clientCapabilities': {'name': 'private-client-marker'},
      },
    },
  })}\n',
);

void main() {
  test('live app answers fresh discovery and list, with no caller metadata on the private channel', () async {
    final pair = _Pair();
    final link = await pair.open();
    final first = await link.check((
      binding: link.current!,
      sequence: 1,
      protocol: modernMcp,
      method: DiscoveryMethod.discover,
      nonce: _request(link, 1).nonce,
    ));
    final second = await link.check(_request(link, 2));
    expect(first.appNonce, isNot(second.appNonce));
    expect(pair.observed, pair.accepted);
    expect(pair.observed.toSet(), hasLength(2));
    final sent = Completer<Map>();
    link.close();
    final live = _Pair();
    final current = await live.open();
    expect(current.current, isNot(first.request.binding));
    final stdio = DesktopDiscovery(
      current,
      (frame) => sent.complete(jsonDecode(utf8.decode(frame)) as Map),
    );
    stdio.add(_list(123456));
    final reply = await sent.future;
    expect(reply['id'], 123456);
    expect(reply['result']['tools'], isEmpty);
    expect(live.observed, live.accepted);
    expect(live.observed, hasLength(1));
    for (final bytes in live.helper.frames) {
      expect(ascii.decode(bytes), isNot(contains('private-client-marker')));
      expect(ascii.decode(bytes), isNot(contains('"id"')));
    }
    stdio.close();
    expect(current.current, isNull);
    await live.stopped;
  });

  test('serialized probes keep their own replies and skip a cancelled queued request', () async {
    final pair = _Pair();
    final link = await pair.open();
    final one = _request(link, 1),
        two = _request(link, 2),
        three = _request(link, 3);
    final a = link.check(one);
    final b = expectLater(link.check(two), throwsFormatException);
    final c = link.check(three);
    link.cancel(two);
    expect((await a).request, one);
    await b;
    expect((await c).request, three);
    expect(pair.accepted, hasLength(2));
    expect(link.current, isNotNull);
    link.close();
  });

  test(
    'old app proof cannot answer a fresh channel even at the same sequence',
    () async {
      final old = _Pair();
      final first = await old.open();
      await first.check(_request(first, 1));
      final stale = old.app.frames.last;
      first.close();
      final fresh = _Pair();
      final link = await fresh.open();
      fresh.app.change = (_) => stale;
      await expectLater(link.check(_request(link, 1)), throwsFormatException);
      expect(link.current, isNull);
      expect(fresh.observed, isEmpty);
    },
  );

  test(
    'a reply queued for rendering is denied when the app disappears',
    () async {
      final pair = _Pair();
      final link = await pair.open();
      final frames = <Map>[];
      final scheduled = Completer<void Function()>();
      final server = DesktopDiscovery(
        link,
        (bytes) => frames.add(jsonDecode(utf8.decode(bytes)) as Map),
        schedule: scheduled.complete,
      );
      server.add(_list(8));
      final render = await scheduled.future;
      expect(pair.observed, hasLength(1));
      pair.app.close();
      render();
      expect(frames.single['error']['code'], -32603);
      expect(frames.single.containsKey('result'), isFalse);
      server.close();
    },
  );

  test('app refuses duplicate sequence and retires the channel', () async {
    final pair = _Pair();
    final link = await pair.open();
    await link.check(_request(link, 1));
    await expectLater(link.check(_request(link, 1)), throwsFormatException);
    expect(await pair.stopped, isFormatException);
    expect(pair.accepted, hasLength(1));
    expect(link.current, isNull);
  });

  test(
    'client cancellation while the app answers never renders the retired reply',
    () async {
      final pair = _Pair();
      final link = await pair.open();
      final delivered = <Object?>[];
      final completion = Completer<void>();
      final stdio = DesktopDiscovery(link, (frame) {
        delivered.add((jsonDecode(utf8.decode(frame)) as Map)['id']);
        if (!completion.isCompleted) completion.complete();
      });
      pair.app.change = (bytes) {
        pair.app.change = null;
        stdio.add(
          utf8.encode(
            '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":8}}\n',
          ),
        );
        stdio.add(_list(9));
        return bytes;
      };
      stdio.add(_list(8));
      await completion.future.timeout(const Duration(seconds: 2));
      expect(delivered, [9]);
      expect(pair.accepted, hasLength(2));
      stdio.close();
    },
  );

  test(
    'invalid in-flight answer is a transport failure, never a clean EOF',
    () async {
      final pair = _Pair();
      final link = await pair.open();
      final input = StreamController<List<int>>();
      final stream = StreamController<List<int>>();
      final output = IOSink(stream.sink);
      final frames = stream.stream.toList();
      pair.app.change = (data) => data.sublist(0, 255);
      final served = serveDiscovery(
        link,
        input.stream,
        output,
        disconnected: link.disconnected,
      );
      input.add(_list(44));
      await expectLater(
        served.timeout(const Duration(seconds: 2)),
        throwsStateError,
      );
      expect(input.hasListener, isFalse);
      expect(pair.accepted, hasLength(1));
      expect(pair.observed, isEmpty);
      await input.close();
      await output.close();
      expect(await frames, isEmpty);
    },
  );

  for (final expiry in [true, false]) {
    test(
      'idle helper retires with stdin open after ${expiry ? 'expiry' : 'app loss'}',
      () async {
        final pair = _Pair();
        final link = await PairedDiscovery.open(
          pair.helper,
          expiresAt: expiry
              ? DateTime.now().add(const Duration(milliseconds: 350))
              : null,
        );
        final input = StreamController<List<int>>();
        final stream = StreamController<List<int>>();
        final output = IOSink(stream.sink);
        final frames = stream.stream.toList();
        final served = serveDiscovery(
          link,
          input.stream,
          output,
          disconnected: link.disconnected,
        );
        if (!expiry) pair.app.close();
        await expectLater(
          served.timeout(const Duration(seconds: 2)),
          throwsStateError,
        );
        expect(link.current, isNull);
        expect(input.hasListener, isFalse);
        expect(input.isClosed, isFalse);
        await input.close();
        await output.close();
        expect(await frames, isEmpty);
      },
    );
  }

  test('abrupt helper loss closes the waiting app channel', () async {
    final pair = _Pair();
    final link = await pair.open();
    pair.helper.close();
    await pair.stopped.timeout(const Duration(seconds: 1));
    expect(pair.app.closed, isTrue);
    expect(link.current, isNull);
    expect(pair.accepted, isEmpty);
  });

  for (final kind in [
    'wrong role',
    'mismatched nonce',
    'noncanonical padding',
    'truncated',
  ]) {
    test('refuse $kind before exposing discovery', () async {
      final pair = _Pair();
      pair.app.change = (frame) {
        final changed = Uint8List.fromList(frame);
        switch (kind) {
          case 'wrong role':
            changed[ascii.decode(frame).indexOf('"app"') + 1] = 98;
          case 'mismatched nonce':
            final index = ascii.decode(frame).indexOf('"app","') + 7;
            changed[index] = changed[index] == 65 ? 66 : 65;
          case 'noncanonical padding':
            changed[changed.indexOf(0)] = 32;
          case 'truncated':
            return changed.sublist(0, 255);
        }
        return changed;
      };
      await expectLater(pair.open(), throwsFormatException);
      expect(pair.helper.alive, isFalse);
      expect(pair.accepted, isEmpty);
    });
  }
}
