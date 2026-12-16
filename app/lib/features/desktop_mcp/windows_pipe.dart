import 'dart:async';
import 'dart:ffi';
import 'dart:io' show pid;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'discovery_channel.dart';

/// A single local message pipe. The owner must close it in a finally block.
/// Each direction can have one pending frame. A failed operation retires both.
/// The caller must independently check role, build and protocol commitments.
/// The peer is the process opening the pipe, not an upstream MCP principal.
final class WindowsPipe implements DiscoveryChannel {
  WindowsPipe._(
    this._owner,
    this._peer,
    this._server,
    this.peerPid,
    this.peerPath,
  );

  final _Handle _owner;
  int get _pipe => _owner.pipe;
  final int _peer;
  final bool _server;
  final int peerPid;

  /// Actual process image, e.g. dartvm.exe for a script started with dart.exe.
  final String peerPath;

  bool _closed = false;
  bool _reading = false;
  bool _writing = false;

  static const _size = 256;

  static String _path(String name) {
    if (name.length != 32 || !RegExp(r'^[0-9a-f]{32}$').hasMatch(name)) {
      throw ArgumentError('Invalid discovery pipe name');
    }
    return r'\\.\pipe\WiredParts-discovery-' + name;
  }

  static Future<WindowsPipe> listen(
    String name,
    Duration timeout, {
    void Function()? onBound,
  }) async {
    final clock = Stopwatch()..start();
    final path = _path(name);
    final local = _identity(-1);
    _Handle.checkPending();
    final owner = _Handle(_create(path, local.logon));
    try {
      onBound?.call();
      await owner.run(_Action.connect, clock, timeout);
      final channel = _admit(owner, true, local);
      if (clock.elapsed < timeout) return channel;
      channel.close();
      throw TimeoutException('Discovery connection timed out');
    } catch (_) {
      owner.close();
      rethrow;
    }
  }

  static WindowsPipe connect(String name) => using((arena) {
    _Handle.checkPending();
    final path = _path(name).toNativeUtf16(allocator: arena);
    final local = _identity(-1);
    // GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES. No append
    // (FILE_CREATE_PIPE_INSTANCE). OPEN_EXISTING, SECURITY_SQOS_PRESENT
    // with SECURITY_ANONYMOUS and FILE_FLAG_OVERLAPPED. Null attributes
    // make the handle noninheritable.
    final pipe = _open(path, 0x80000102, 0, nullptr, 3, 0x40100000, 0);
    if (pipe == -1) _fail();
    try {
      final mode = arena<Uint32>()..value = 2; // message read mode
      if (_setMode(pipe, mode, nullptr, nullptr) == 0) _fail();
      return _admit(_Handle(pipe), false, local);
    } catch (_) {
      _closeHandle(pipe);
      rethrow;
    }
  });

  static WindowsPipe _admit(_Handle owner, bool server, _Identity local) =>
      using((arena) {
        final pipe = owner.pipe;
        final id = arena<Uint32>();
        final sample = arena<Uint64>();
        _now(sample);
        if ((server ? _clientPid : _serverPid)(pipe, id) == 0 ||
            id.value == 0 ||
            id.value == pid) {
          _fail();
        }
        // SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION. Keep this exact
        // instance until retirement and reject PID reuse during acquisition.
        final process = _openProcess(0x101000, 0, id.value);
        if (process == 0) _fail();
        try {
          final created = arena<Uint64>();
          if (_times(
                    process,
                    created,
                    arena<Uint64>(),
                    arena<Uint64>(),
                    arena<Uint64>(),
                  ) ==
                  0 ||
              created.value > sample.value ||
              _identity(process) != local) {
            _fail();
          }
          final path = arena<Uint16>(32768).cast<Utf16>();
          final length = arena<Uint32>()..value = 32768;
          if (_image(process, 0, path, length) == 0 || length.value == 0) {
            _fail();
          }
          final channel = WindowsPipe._(
            owner,
            process,
            server,
            id.value,
            path.toDartString(length: length.value),
          );
          if (!channel._connected()) _fail();
          return channel;
        } catch (_) {
          _closeHandle(process);
          rethrow;
        }
      });

  bool _connected() =>
      !_closed &&
      !_owner._closed &&
      using((arena) {
        final id = arena<Uint32>();
        return (_server ? _clientPid : _serverPid)(_pipe, id) != 0 &&
            id.value == peerPid &&
            _peek(_pipe, nullptr, 0, nullptr, nullptr, nullptr) != 0 &&
            _wait(_peer, 0) == 258; // WAIT_TIMEOUT means still running.
      });

  @override
  bool get alive {
    if (!_connected()) close();
    return !_closed;
  }

  @override
  Future<Uint8List> receive(Duration timeout) => _transfer(null, timeout);

  @override
  Future<void> send(Uint8List frame, Duration timeout) async {
    await _transfer(frame, timeout);
  }

  Future<Uint8List> _transfer(Uint8List? frame, Duration timeout) async {
    final read = frame == null;
    if ((read ? _reading : _writing) || (!read && frame.length != _size)) {
      close();
      _fail();
    }
    if (read) {
      _reading = true;
    } else {
      _writing = true;
    }
    final clock = Stopwatch()..start();
    try {
      final data = frame ?? Uint8List(_size);
      await _owner.run(
        read ? _Action.read : _Action.write,
        clock,
        timeout,
        data: data,
        current: () => alive,
      );
      if (!alive) _fail();
      if (clock.elapsed >= timeout) {
        throw TimeoutException('Discovery transfer timed out');
      }
      return data;
    } catch (_) {
      close();
      rethrow;
    } finally {
      if (read) {
        _reading = false;
      } else {
        _writing = false;
      }
    }
  }

  /// Retire immediately. Pending operations observe cancellation on their
  /// next event-loop turn. Idle owners must close at their own deadline.
  @override
  void close() {
    if (_closed) return;
    _closed = true;
    _owner.close();
    _closeHandle(_peer);
  }
}

enum _Action { connect, read, write }

/// Keep the pipe open through completion, even after logical retirement.
/// No synchronous waits. Only asynchronous handles are passed to PeekNamedPipe.
final class _Handle {
  _Handle(this.pipe);
  final int pipe;
  bool _closed = false;
  int _active = 0;
  static const _poll = Duration(milliseconds: 5);

  void close() {
    if (_closed) return;
    _closed = true;
    if (_active == 0) {
      _closeHandle(pipe);
    } else {
      _cancel(pipe, nullptr);
    }
  }

  // A cancellation request is not completion. In the exceptional case
  // where the driver has not signaled within the grace period, retain
  // ownership and refuse new operations until completion is observed.
  static final _retained = <int, void Function()>{};
  static void checkPending() {
    _retained.removeWhere((event, release) {
      if (_wait(event, 0) != 0) return false;
      release();
      return true;
    });
    if (_retained.isNotEmpty) _fail();
  }

  Future<void> run(
    _Action action,
    Stopwatch clock,
    Duration timeout, {
    Uint8List? data,
    bool Function()? current,
  }) async {
    void validate() {
      if (_closed || current?.call() == false) _fail();
      if (clock.elapsed >= timeout) {
        throw TimeoutException('Discovery pipe timed out');
      }
    }

    checkPending();
    validate();
    // Microsoft's overlapped named-pipe sample starts manual events
    // signaled. The kernel resets the event before returning a pending
    // request and signals it on completion. Each request owns its event.
    final event = _createEvent(nullptr, 1, 1, nullptr);
    if (event == 0) _fail();
    final arena = Arena();
    _active++;
    void release() {
      arena.releaseAll();
      _closeHandle(event);
      _active--;
      if (_closed && _active == 0) _closeHandle(pipe);
    }

    try {
      final state = arena<_Overlapped>();
      state.ref.event = event;
      final block = state.cast<Void>();
      final count = arena<Uint32>();
      final bytes = arena<Uint8>(WindowsPipe._size);
      if (action == _Action.write) {
        bytes.asTypedList(WindowsPipe._size).setAll(0, data!);
      }

      final immediate = switch (action) {
        _Action.connect => _listen(pipe, block),
        _Action.read => _read(pipe, bytes, WindowsPipe._size, nullptr, block),
        _Action.write => _write(pipe, bytes, WindowsPipe._size, nullptr, block),
      };
      if (immediate == 0) {
        while (true) {
          final status = _wait(event, 0);
          if (status == 0) break;
          if (status != 258) _fail();
          validate();
          await Future<void>.delayed(_poll);
        }
      }
      validate();
      final success = _result(pipe, block, count, 0) != 0;
      // A client may have opened the instance before ConnectNamedPipe.
      // Even then, require a live connection and independent _admit checks.
      if (action == _Action.connect) {
        if (!success &&
            _peek(pipe, nullptr, 0, nullptr, nullptr, nullptr) == 0) {
          _fail();
        }
        return;
      }
      if (!success || count.value != WindowsPipe._size) _fail();
      if (action == _Action.read) {
        data!.setAll(0, bytes.asTypedList(count.value));
      }
    } finally {
      if (_wait(event, 0) != 0) {
        // Retire both directions and allow cancellation to settle without
        // waiting on the UI thread. Never recycle a pending buffer.
        close();
        final grace = Stopwatch()..start();
        while (_wait(event, 0) == 258 &&
            grace.elapsed < const Duration(milliseconds: 100)) {
          await Future<void>.delayed(_poll);
        }
      }
      if (_wait(event, 0) == 0) {
        release();
      } else {
        _retained[event] = release;
      }
    }
  }
}

final class _Overlapped extends Struct {
  @UintPtr()
  external int internal;
  @UintPtr()
  external int internalHigh;
  @Uint32()
  external int offset;
  @Uint32()
  external int offsetHigh;
  @IntPtr()
  external int event;
}

Never _fail() => throw StateError('Discovery pipe unavailable');

typedef _Identity = ({String user, String logon, int session});

_Identity _identity(int process) => using((arena) {
  final token = arena<IntPtr>();
  if (_openToken(process, 8, token) == 0) _fail(); // TOKEN_QUERY only.
  try {
    Pointer<Uint8> info(int kind) {
      // Each requested structure holds at most one SID (maximum 68 bytes).
      final buffer = arena<Uint8>(256);
      if (_tokenInfo(token.value, kind, buffer, 256, arena<Uint32>()) == 0) {
        _fail();
      }
      return buffer;
    }

    String sid(Pointer<Void> value) {
      final output = arena<Pointer<Utf16>>();
      if (_sidString(value, output) == 0) _fail();
      try {
        return output.value.toDartString();
      } finally {
        _localFree(output.value.cast());
      }
    }

    final group = info(28).cast<_TokenGroups>().ref; // TokenLogonSid
    if (group.count != 1) _fail();
    final logon = sid(group.sid);
    if (!RegExp(r'^S-1-5-5-\d+-\d+$').hasMatch(logon)) _fail();
    return (
      user: sid(info(1).cast<Pointer<Void>>().value),
      logon: logon,
      session: info(12).cast<Uint32>().value,
    );
  } finally {
    _closeHandle(token.value);
  }
});

int _create(String path, String logon) => using((arena) {
  // Protected DACL. The sole ACE grants only the connecting client's
  // expanded access mask to this logon SID (not the account SID).
  final acl = 'D:P(A;;0x0012018b;;;$logon)'.toNativeUtf16(allocator: arena);
  final output = arena<Pointer<Void>>();
  if (_descriptor(acl, 1, output, nullptr) == 0) _fail();
  try {
    final attributes = arena<_SecurityAttributes>();
    attributes.ref
      ..length = sizeOf<_SecurityAttributes>()
      ..descriptor = output.value
      ..inherit = 0;
    // DUPLEX | FIRST_PIPE_INSTANCE, MESSAGE | READMODE_MESSAGE |
    // OVERLAPPED | REJECT_REMOTE_CLIENTS. Exactly one instance.
    final pipe = _createPipe(
      path.toNativeUtf16(allocator: arena),
      0x40080003,
      0xe,
      1,
      2048,
      2048,
      0,
      attributes,
    );
    if (pipe == -1) _fail();
    return pipe;
  } finally {
    _localFree(output.value);
  }
});

final class _SecurityAttributes extends Struct {
  @Uint32()
  external int length;
  external Pointer<Void> descriptor;
  @Int32()
  external int inherit;
}

final class _TokenGroups extends Struct {
  @Uint32()
  external int count;
  external Pointer<Void> sid;
  @Uint32()
  external int attributes;
}

typedef _Word = Pointer<Uint32>;
typedef _Time = Pointer<Uint64>;
typedef _Wide = Pointer<Utf16>;
typedef _HandleSlot = Pointer<IntPtr>;
typedef _Raw = Pointer<Void>;
typedef _PeerId = Int32 Function(IntPtr, _Word);
typedef _PeerFn = int Function(int, _Word);
typedef _Io = Int32 Function(IntPtr, Pointer<Uint8>, Uint32, _Word, _Raw);
typedef _IoFn = int Function(int, Pointer<Uint8>, int, _Word, _Raw);

final _kernel = DynamicLibrary.open('kernel32.dll');
final _advapi = DynamicLibrary.open('advapi32.dll');

final _openToken = _advapi
    .lookupFunction<
      Int32 Function(IntPtr, Uint32, _HandleSlot),
      int Function(int, int, _HandleSlot)
    >('OpenProcessToken');
final _tokenInfo = _advapi
    .lookupFunction<
      Int32 Function(IntPtr, Int32, Pointer<Uint8>, Uint32, _Word),
      int Function(int, int, Pointer<Uint8>, int, _Word)
    >('GetTokenInformation');
final _sidString = _advapi
    .lookupFunction<
      Int32 Function(_Raw, Pointer<_Wide>),
      int Function(_Raw, Pointer<_Wide>)
    >('ConvertSidToStringSidW');
final _descriptor = _advapi
    .lookupFunction<
      Int32 Function(_Wide, Uint32, Pointer<_Raw>, _Word),
      int Function(_Wide, int, Pointer<_Raw>, _Word)
    >('ConvertStringSecurityDescriptorToSecurityDescriptorW');
final _localFree = _kernel
    .lookupFunction<_Raw Function(_Raw), _Raw Function(_Raw)>('LocalFree');
final _createPipe = _kernel
    .lookupFunction<
      IntPtr Function(
        _Wide,
        Uint32,
        Uint32,
        Uint32,
        Uint32,
        Uint32,
        Uint32,
        Pointer<_SecurityAttributes>,
      ),
      int Function(
        _Wide,
        int,
        int,
        int,
        int,
        int,
        int,
        Pointer<_SecurityAttributes>,
      )
    >('CreateNamedPipeW');
final _listen = _kernel
    .lookupFunction<Int32 Function(IntPtr, _Raw), int Function(int, _Raw)>(
      'ConnectNamedPipe',
    );
final _open = _kernel
    .lookupFunction<
      IntPtr Function(_Wide, Uint32, Uint32, _Raw, Uint32, Uint32, IntPtr),
      int Function(_Wide, int, int, _Raw, int, int, int)
    >('CreateFileW');
final _setMode = _kernel
    .lookupFunction<
      Int32 Function(IntPtr, _Word, _Word, _Word),
      int Function(int, _Word, _Word, _Word)
    >('SetNamedPipeHandleState');
final _clientPid = _kernel.lookupFunction<_PeerId, _PeerFn>(
  'GetNamedPipeClientProcessId',
);
final _serverPid = _kernel.lookupFunction<_PeerId, _PeerFn>(
  'GetNamedPipeServerProcessId',
);
final _openProcess = _kernel
    .lookupFunction<
      IntPtr Function(Uint32, Int32, Uint32),
      int Function(int, int, int)
    >('OpenProcess');
final _now = _kernel.lookupFunction<Void Function(_Time), void Function(_Time)>(
  'GetSystemTimePreciseAsFileTime',
);
final _times = _kernel
    .lookupFunction<
      Int32 Function(IntPtr, _Time, _Time, _Time, _Time),
      int Function(int, _Time, _Time, _Time, _Time)
    >('GetProcessTimes');
final _image = _kernel
    .lookupFunction<
      Int32 Function(IntPtr, Uint32, _Wide, _Word),
      int Function(int, int, _Wide, _Word)
    >('QueryFullProcessImageNameW');
final _wait = _kernel
    .lookupFunction<Uint32 Function(IntPtr, Uint32), int Function(int, int)>(
      'WaitForSingleObject',
    );
final _peek = _kernel
    .lookupFunction<
      Int32 Function(IntPtr, _Raw, Uint32, _Word, _Word, _Word),
      int Function(int, _Raw, int, _Word, _Word, _Word)
    >('PeekNamedPipe');
final _read = _kernel.lookupFunction<_Io, _IoFn>('ReadFile');
final _write = _kernel.lookupFunction<_Io, _IoFn>('WriteFile');
final _closeHandle = _kernel
    .lookupFunction<Int32 Function(IntPtr), int Function(int)>('CloseHandle');
final _createEvent = _kernel
    .lookupFunction<
      IntPtr Function(_Raw, Int32, Int32, _Wide),
      int Function(_Raw, int, int, _Wide)
    >('CreateEventW');
final _cancel = _kernel
    .lookupFunction<Int32 Function(IntPtr, _Raw), int Function(int, _Raw)>(
      'CancelIoEx',
    );
final _result = _kernel
    .lookupFunction<
      Int32 Function(IntPtr, _Raw, _Word, Int32),
      int Function(int, _Raw, _Word, int)
    >('GetOverlappedResult');
