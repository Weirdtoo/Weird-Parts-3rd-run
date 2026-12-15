import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

const modernMcp = '2026-07-28';
const legacyMcp = '2025-11-25';

enum DiscoveryMethod { initialize, discover, listTools, ping }

typedef DiscoveryBinding = ({String appBoot, String connection});

/// Only these fields cross the private channel. In particular the caller's
/// JSON-RPC ID, metadata, arguments and any identity claims stay in the helper.
typedef DiscoveryRequest = ({
  DiscoveryBinding binding,
  int sequence,
  String protocol,
  DiscoveryMethod method,
  String nonce,
});

typedef DiscoveryReply = ({DiscoveryRequest request, String appNonce});

/// One mutually authenticated app/helper connection. The platform adapter
/// verifies endpoints and frames before returning a binding or a reply.
/// This never authenticates the agent which started the helper.
abstract interface class DiscoveryLink {
  DiscoveryBinding? get current;
  Future<DiscoveryReply> check(DiscoveryRequest request);
  void cancel(DiscoveryRequest request);
  void close();
}

final _random = Random.secure();
String _nonce() =>
    base64UrlEncode(List.generate(24, (_) => _random.nextInt(256)));

/// App side of the account-free exchange. Create one per verified connection.
final class AppDiscovery {
  AppDiscovery(this.binding);

  final DiscoveryBinding binding;
  int _lastSequence = 0;

  DiscoveryReply answer(DiscoveryRequest request) {
    if (request.binding != binding ||
        request.sequence <= _lastSequence ||
        !_noncePattern.hasMatch(request.nonce) ||
        request.sequence > _maxProbes ||
        !const {modernMcp, legacyMcp}.contains(request.protocol) ||
        ((request.method == DiscoveryMethod.initialize ||
                request.method == DiscoveryMethod.ping) &&
            request.protocol != legacyMcp) ||
        (request.method == DiscoveryMethod.discover &&
            request.protocol != modernMcp)) {
      throw const FormatException('Invalid discovery request');
    }
    _lastSequence = request.sequence;
    return (request: request, appNonce: _nonce());
  }
}

const _maxProbes = 4096;
final _noncePattern = RegExp(r'^[A-Za-z0-9_-]{32}$');
typedef _Json = Map<String, dynamic>;
const _versionKey = 'io.modelcontextprotocol/protocolVersion';
const _capabilitiesKey = 'io.modelcontextprotocol/clientCapabilities';
const _info = {'name': 'wired-parts', 'version': '0.1.0'};
const _capabilities = {'tools': <String, Object>{}};

enum _Phase { fresh, initializing, awaitingReady, legacy, modern }

/// The packaged helper supplies its verified link and the two stdio streams.
/// Do not wait for the app here. A cancellation may arrive on the next line.
Future<void> serveDiscovery(
  DiscoveryLink link,
  Stream<List<int>> input,
  IOSink output,
) async {
  final server = DesktopDiscovery(link, output.add);
  try {
    await for (final bytes in input) {
      server.add(bytes);
      await output.flush();
    }
  } finally {
    server.close();
  }
}

final class _Pending {
  _Pending(this.request);
  final DiscoveryRequest request;
  final clock = Stopwatch()..start();
  late final Timer timer;
}

/// One bounded stdio conversation. Only a matching reply from the original
/// app can complete a request. A new app process needs a new conversation.
final class DesktopDiscovery {
  DesktopDiscovery(
    this._link,
    this._send, {
    this.timeout = const Duration(seconds: 5),
  }) : _binding = _link.current;

  final DiscoveryLink _link;
  final DiscoveryBinding? _binding;
  final Duration timeout;
  final void Function(List<int> frame) _send;
  final _pending = <Object, _Pending>{};
  final _used = <String>{};
  final _legacyIds = <Object>{};
  final _bytes = <int>[];
  var _phase = _Phase.fresh;
  bool _closed = false;
  bool _oversized = false;
  int _sequence = 0;

  void add(List<int> chunk) {
    for (final byte in chunk) {
      if (_closed) return;
      if (byte == 10) {
        if (_oversized) {
          _error(null, -32600, 'Invalid request');
        } else {
          _line();
        }
        _bytes.clear();
        _oversized = false;
      } else if (_bytes.length < 16384) {
        _bytes.add(byte);
      } else {
        _oversized = true;
      }
    }
  }

  void close() {
    if (_closed) return;
    _closed = true;
    _bytes.clear();
    for (final pending in _pending.values) {
      pending.timer.cancel();
    }
    _pending.clear();
    _link.close();
  }

  void _line() {
    final Object? message;
    try {
      message = jsonDecode(utf8.decode(_bytes));
    } on FormatException {
      return _error(null, -32700, 'Parse error');
    }
    if (message is! _Json ||
        message['jsonrpc'] != '2.0' ||
        message['method'] is! String ||
        message.containsKey('result') ||
        message.containsKey('error')) {
      return _error(null, -32600, 'Invalid request');
    }
    final method = message['method'] as String;
    final params = message.containsKey('params')
        ? message['params']
        : const <String, dynamic>{};
    if (!message.containsKey('id')) {
      if (params is! _Json) return;
      if (method == 'notifications/cancelled') {
        final target = params['requestId'];
        if (target is int || target is String) _cancel(target);
      } else if (method == 'notifications/initialized' &&
          _phase == _Phase.awaitingReady) {
        _phase = _Phase.legacy;
      }
      return;
    }
    final id = message['id'];
    if (!((id is int && id >= -9007199254740991 && id <= 9007199254740991) ||
        (id is String && id.length <= 128))) {
      return _error(null, -32600, 'Invalid request');
    }
    if (_pending.containsKey(id)) {
      _cancel(id);
      return _error(id, -32600, 'Duplicate request');
    }
    if (_phase == _Phase.legacy ||
        _phase == _Phase.initializing ||
        _phase == _Phase.awaitingReady) {
      if (_legacyIds.length >= _maxProbes || !_legacyIds.add(id)) {
        return _error(id, -32600, 'Invalid request');
      }
    }
    if (params is! _Json) return _invalid(id);
    final meta = params['_meta'];
    if (params.containsKey('_meta') && meta is! _Json) return _invalid(id);
    if (method == 'initialize') {
      final client = params['clientInfo'];
      if (_phase != _Phase.fresh ||
          (meta is _Json && meta.containsKey(_versionKey)) ||
          params['protocolVersion'] != legacyMcp ||
          params['capabilities'] is! _Json ||
          client is! _Json ||
          client['name'] is! String ||
          client['version'] is! String) {
        return _invalid(id);
      }
      _phase = _Phase.initializing;
      _legacyIds.add(id);
      return _start(id, legacyMcp, DiscoveryMethod.initialize);
    }
    final legacy = _phase == _Phase.legacy;
    if (legacy) {
      if (meta is _Json && meta.containsKey(_versionKey)) return _invalid(id);
    } else {
      if ((_phase != _Phase.fresh && _phase != _Phase.modern) ||
          meta is! _Json ||
          meta[_versionKey] is! String) {
        return _invalid(id);
      }
      final version = meta[_versionKey] as String;
      if (version != modernMcp) {
        if (!RegExp(r'^\d{4}-\d{2}-\d{2}$').hasMatch(version)) {
          return _invalid(id);
        }
        return _error(
          id,
          -32022,
          'Unsupported protocol version',
          data: {
            'requested': version,
            'supported': [modernMcp],
          },
        );
      }
      if (meta[_capabilitiesKey] is! _Json) return _invalid(id);
      _phase = _Phase.modern;
    }
    final protocol = legacy ? legacyMcp : modernMcp;
    switch (method) {
      case 'server/discover' when !legacy:
        return _start(id, protocol, DiscoveryMethod.discover);
      case 'tools/list':
        if (params.containsKey('cursor')) return _invalid(id);
        return _start(id, protocol, DiscoveryMethod.listTools);
      case 'ping' when legacy:
        return _start(id, protocol, DiscoveryMethod.ping);
      default:
        return _error(id, -32601, 'Method not found');
    }
  }

  void _cancel(Object? id) {
    final pending = _pending.remove(id);
    if (pending == null) return;
    pending.timer.cancel();
    _link.cancel(pending.request);
  }

  void _start(Object id, String protocol, DiscoveryMethod method) {
    final binding = _binding;
    if (binding == null ||
        binding != _link.current ||
        binding.appBoot.isEmpty ||
        binding.connection.isEmpty ||
        _pending.length >= 8 ||
        _sequence >= _maxProbes) {
      return _unavailable(id);
    }
    final pending = _Pending((
      binding: binding,
      sequence: ++_sequence,
      protocol: protocol,
      method: method,
      nonce: _nonce(),
    ));
    _pending[id] = pending;
    pending.timer = Timer(timeout, () {
      _cancel(id);
      _unavailable(id);
    });
    unawaited(_verify(id, pending));
  }

  Future<void> _verify(Object id, _Pending pending) async {
    DiscoveryReply? reply;
    try {
      reply = await _link.check(pending.request);
    } catch (_) {
      // The client must never receive a platform error, path or app metadata.
    }
    if (!identical(_pending[id], pending)) return;
    _pending.remove(id);
    pending.timer.cancel();
    if (reply == null ||
        reply.request != pending.request ||
        _link.current != _binding ||
        pending.clock.elapsed >= timeout ||
        !_noncePattern.hasMatch(reply.appNonce) ||
        reply.appNonce == pending.request.nonce ||
        !_used.add(reply.appNonce)) {
      return _unavailable(id);
    }
    final request = pending.request;
    if (request.method == DiscoveryMethod.initialize) {
      _phase = _Phase.awaitingReady;
    }
    final result = <String, Object>{
      if (request.protocol == modernMcp) ...{
        'resultType': 'complete',
        'ttlMs': 0,
        'cacheScope': 'private',
        '_meta': {'io.modelcontextprotocol/serverInfo': _info},
      },
      if (request.method == DiscoveryMethod.initialize) ...{
        'protocolVersion': legacyMcp,
        'serverInfo': _info,
        'capabilities': _capabilities,
      },
      if (request.method == DiscoveryMethod.discover) ...{
        'supportedVersions': [modernMcp],
        'capabilities': _capabilities,
      },
      if (request.method == DiscoveryMethod.listTools) 'tools': const [],
    };
    _respond(id, 'result', result);
  }

  void _unavailable(Object id) => _error(id, -32603, 'App unavailable');
  void _invalid(Object id) => _error(id, -32602, 'Invalid parameters');

  void _error(Object? id, int code, String message, {_Json? data}) =>
      _respond(id, 'error', {'code': code, 'message': message, 'data': ?data});

  void _respond(Object? id, String kind, _Json body) {
    if (!_closed) {
      _send([
        ...utf8.encode(jsonEncode({'jsonrpc': '2.0', 'id': id, kind: body})),
        10,
      ]);
    }
  }
}
