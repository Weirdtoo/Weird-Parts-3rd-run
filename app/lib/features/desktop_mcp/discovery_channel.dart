import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'discovery.dart';

/// One connected, peer-verified byte channel, with exactly one frame per I/O.
/// Native implementations must make close idempotent and unblock pending I/O.
/// This interface carries discovery only. It has no account or command port.
abstract interface class DiscoveryChannel {
  bool get alive;
  Future<Uint8List> receive(Duration timeout);
  Future<void> send(Uint8List frame, Duration timeout);
  void close();
}

typedef DiscoveryObservation = void Function(
  int sequence,
  DiscoveryMethod method,
  String digest,
);

final _entropy = Random.secure();
String _challenge() =>
    base64UrlEncode(List.generate(24, (_) => _entropy.nextInt(256)));
final _token = RegExp(r'^[A-Za-z0-9_-]{32}$');
const _tag = 'wp-discovery/1';
const _budget = Duration(seconds: 4);
const _lease = Duration(seconds: 60);
const _size = 256;

Never _reject() =>
    throw const FormatException('Invalid app discovery exchange');

String _checkToken(Object? value) =>
    value is String && _token.hasMatch(value) ? value : _reject();

Uint8List _encode(List<Object> message) {
  final bytes = ascii.encode(jsonEncode([_tag, ...message]));
  if (bytes.length > _size) _reject();
  return Uint8List(_size)..setAll(0, bytes);
}

List<Object> _decode(Uint8List bytes) {
  if (bytes.length != _size) _reject();
  final end = bytes.indexOf(0);
  final body = ascii.decode(bytes, allowInvalid: false);
  final value = jsonDecode(end == -1 ? body : body.substring(0, end));
  if (value is! List ||
      value.isEmpty ||
      value.first != _tag ||
      value.any((v) => v is! String && v is! int)) {
    _reject();
  }
  final fields = value.skip(1).cast<Object>().toList();
  if (ascii.decode(_encode(fields)) != body) _reject();
  return fields;
}

List<Object> _fields(DiscoveryRequest r) => [
  r.binding.appBoot,
  r.binding.connection,
  r.sequence,
  r.protocol,
  r.method.name,
  r.nonce,
];

/// Report a commitment to the exact frame on both ends, never a nonce or a
/// caller-supplied JSON-RPC ID. The observer is optional and never authorizes.
void _record(
  DiscoveryObservation? observe,
  DiscoveryRequest request,
  Uint8List frame,
) {
  observe?.call(
    request.sequence,
    request.method,
    sha256.convert(frame).toString(),
  );
}

final class _Exchange {
  _Exchange(this.channel, this.expiresAt) {
    final until = expiresAt?.difference(DateTime.now().toUtc());
    _limit = until != null && until < _lease ? until : _lease;
    _watch = Timer.periodic(const Duration(milliseconds: 100), (_) {
      if (!alive) close();
    });
  }
  final DateTime? expiresAt;
  late final Duration _limit;
  final ended = Completer<void>();
  late final Timer _watch;
  Duration get timeLeft {
    final left = _limit - _age.elapsed;
    final until = expiresAt?.difference(DateTime.now().toUtc());
    return until != null && until < left ? until : left;
  }

  final DiscoveryChannel channel;
  final _age = Stopwatch()..start();
  bool _closed = false;
  bool get alive => !_closed && timeLeft > Duration.zero && channel.alive;

  Duration remaining(Duration budget) {
    final left = timeLeft;
    if (!alive || budget <= Duration.zero) _reject();
    return left < budget ? left : budget;
  }

  Future<Uint8List> read(Duration budget) async {
    final frame = await channel.receive(remaining(budget));
    if (!alive) _reject();
    return frame;
  }

  void close() {
    if (_closed) return;
    _closed = true;
    _watch.cancel();
    ended.complete();
    channel.close();
  }
}

/// The app answers only the typed probes understood by AppDiscovery. A boot
/// token belongs to this one armed listener, never to a disk installation.
Future<void> answerDiscovery(
  DiscoveryChannel channel, {
  DiscoveryObservation? observe,
  DateTime? expiresAt,
}) async {
  final exchange = _Exchange(channel, expiresAt);
  try {
    final hello = _decode(await exchange.read(_budget));
    if (hello case ['helper', String connection]) {
      final binding = (
        appBoot: _challenge(),
        connection: _checkToken(connection),
      );
      if (binding.appBoot == connection) _reject();
      final app = AppDiscovery(binding);
      await channel.send(
        _encode(['app', connection, binding.appBoot]),
        exchange.remaining(_budget),
      );
      while (exchange.alive) {
        final fields = _decode(await exchange.read(_lease));
        if (fields case [
          'probe',
          String boot,
          String link,
          int seq,
          String protocol,
          String method,
          String nonce,
        ]) {
          final request = (
            binding: (appBoot: boot, connection: link),
            sequence: seq,
            protocol: protocol,
            method: DiscoveryMethod.values.byName(method),
            nonce: nonce,
          );
          final reply = app.answer(request);
          final frame = _encode([
            'answer',
            ..._fields(reply.request),
            reply.appNonce,
          ]);
          await channel.send(frame, exchange.remaining(_budget));
          _record(observe, request, frame);
        } else {
          _reject();
        }
      }
    } else {
      _reject();
    }
  } finally {
    exchange.close();
  }
}

/// The helper never reconnects. A reply held by the stdio writer must still
/// pass DesktopDiscovery's current binding check at the instant it renders.
final class PairedDiscovery implements DiscoveryLink {
  PairedDiscovery._(this._exchange, this._binding, this._observe);

  static Future<PairedDiscovery> open(
    DiscoveryChannel channel, {
    DiscoveryObservation? observe,
    DateTime? expiresAt,
  }) async {
    final exchange = _Exchange(channel, expiresAt);
    try {
      final challenge = _challenge();
      await channel.send(
        _encode(['helper', challenge]),
        exchange.remaining(_budget),
      );
      final fields = _decode(await exchange.read(_budget));
      if (fields case ['app', String echo, String boot]
          when echo == challenge && boot != challenge) {
        return PairedDiscovery._(exchange, (
          appBoot: _checkToken(boot),
          connection: challenge,
        ), observe);
      }
      _reject();
    } catch (_) {
      exchange.close();
      rethrow;
    }
  }

  final _Exchange _exchange;
  Future<void> get disconnected => _exchange.ended.future;
  final DiscoveryBinding _binding;
  final DiscoveryObservation? _observe;
  Future<void> _tail = Future.value();
  final _pending = <DiscoveryRequest>{};

  @override
  DiscoveryBinding? get current => _exchange.alive ? _binding : null;

  @override
  Future<DiscoveryReply> check(DiscoveryRequest request) {
    if (current != request.binding ||
        _pending.length >= 8 ||
        !_pending.add(request)) {
      throw StateError('Inactive discovery request');
    }
    final clock = Stopwatch()..start();
    final result = _tail.then((_) async {
      if (!_pending.contains(request)) _reject();
      try {
        final channel = _exchange.channel;
        await channel.send(
          _encode(['probe', ..._fields(request)]),
          _exchange.remaining(_budget - clock.elapsed),
        );
        final frame = await _exchange.read(_budget - clock.elapsed);
        final fields = _decode(frame);
        if (fields.length != 8) _reject();
        final nonce = _checkToken(fields.last);
        if (nonce == request.nonce ||
            jsonEncode(fields) !=
                jsonEncode(['answer', ..._fields(request), nonce]) ||
            current != request.binding ||
            clock.elapsed >= _budget) {
          _reject();
        }
        _record(_observe, request, frame);
        return (request: request, appNonce: nonce);
      } catch (_) {
        close();
        rethrow;
      } finally {
        _pending.remove(request);
      }
    });
    _tail = result.then<void>((_) {}, onError: (Object _) {});
    return result;
  }

  @override
  void cancel(DiscoveryRequest request) {
    // A sent frame is still drained in sequence. DesktopDiscovery drops
    // that reply using the original request slot. Skip unsent probes.
    _pending.remove(request);
  }

  @override
  void close() {
    _pending.clear();
    _exchange.close();
  }
}
