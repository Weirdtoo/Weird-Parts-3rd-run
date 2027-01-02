// Local development harness for #37. No customer build imports this file.
// An independent supervisor verifies the Authenticode images, holds the
// complete package read-only and signs this exact inventory once. The only
// build inputs are its public key and run ID. No client can supply either.
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:cryptography/cryptography.dart'
    show Ed25519, KeyPairType, Signature, SimplePublicKey;
import 'package:path/path.dart' as p;
import 'package:wired_parts/features/desktop_mcp/discovery.dart';

const discoveryRun = String.fromEnvironment('WP_DISCOVERY_RUN');
const _pin = String.fromEnvironment('WP_DISCOVERY_VERIFIER');
const _maxRun = Duration(minutes: 20);

enum DiscoveryRole {
  app('wired_parts_discovery.exe'),
  helper('wired_parts_helper.exe');

  const DiscoveryRole(this.filename);
  final String filename;
  DiscoveryRole get peer => this == app ? helper : app;
}

Never _refuse() => throw StateError('Unqualified discovery package');

void _regular(FileSystemEntity entity) {
  final expected = entity is File
      ? FileSystemEntityType.file
      : FileSystemEntityType.directory;
  if (FileSystemEntity.typeSync(entity.path, followLinks: false) != expected ||
      entity.resolveSymbolicLinksSync() != entity.path) {
    _refuse();
  }
}

/// The detached signature covers the absolute package root, both fixed roles,
/// all data and native libraries, and one short-lived listener name. Compute
/// the signed message from observed files, never a peer-provided file list.
Future<List<int>> inventory(Directory root, String run, int expires) async {
  _regular(root);
  if (!RegExp(r'^[a-f0-9]{32}$').hasMatch(run) || run.length != 32) {
    _refuse();
  }
  final rows = <String, String>{};
  var bytes = 0;
  var entries = 0;
  await for (final entity in root.list(recursive: true, followLinks: false)) {
    if (++entries > 256) {
      _refuse();
    }
    _regular(entity);
    if (entity is Directory) continue;
    if (entity is! File) {
      _refuse();
    }
    final key = p.relative(entity.path, from: root.path).replaceAll(r'\', '/');
    if (!p.isWithin(root.path, entity.path) || rows.containsKey(key)) {
      _refuse();
    }
    bytes += entity.lengthSync();
    if (bytes > 256 * 1024 * 1024) {
      _refuse();
    }
    rows[key] = (await sha256.bind(entity.openRead()).single).toString();
  }
  final app = rows[DiscoveryRole.app.filename];
  final helper = rows[DiscoveryRole.helper.filename];
  if (app == null ||
      helper == null ||
      app == helper ||
      !rows.containsKey('data/app.so') ||
      !rows.containsKey('flutter_windows.dll')) {
    _refuse();
  }
  return utf8.encode(
    jsonEncode([
      'wired-parts/windows-discovery/1',
      root.path,
      run,
      expires,
      for (final path in rows.keys.toList()..sort()) [path, rows[path]],
    ]),
  );
}

class QualifiedDesktop {
  QualifiedDesktop._(
    this.directory,
    this.role,
    this.expiresAt,
    this.run,
    this.digest,
  );
  final Directory directory;
  final DiscoveryRole role;
  final DateTime expiresAt;
  final String run;
  final String digest;

  static Future<QualifiedDesktop> current(DiscoveryRole role) async {
    if (!Platform.isWindows || _pin.isEmpty || discoveryRun.isEmpty) {
      _refuse();
    }
    return verify(File(Platform.resolvedExecutable), role, discoveryRun, _pin);
  }

  static Future<QualifiedDesktop> verify(
    File executable,
    DiscoveryRole role,
    String run,
    String pin,
  ) async {
    final dir = executable.parent;
    _regular(executable);
    if (p.basename(executable.path) != role.filename ||
        p.basename(dir.path) != 'bin') {
      _refuse();
    }
    final ticket = File(p.join(dir.parent.path, 'lease.ticket'));
    _regular(ticket);
    if (ticket.lengthSync() > 128 || pin.length != 44) {
      _refuse();
    }
    final fields = ticket.readAsStringSync(encoding: ascii).split('\n');
    if (fields.length != 2) {
      _refuse();
    }
    final deadline = int.parse(fields.first);
    final expires = DateTime.fromMillisecondsSinceEpoch(deadline, isUtc: true);
    if (!expires.isAfter(DateTime.now()) ||
        expires.difference(DateTime.now()) > _maxRun) {
      _refuse();
    }
    final key = base64Decode(pin);
    final sig = base64Decode(fields.last);
    if (key.length != 32 ||
        sig.length != 64 ||
        base64Encode(key) != pin ||
        base64Encode(sig) != fields.last ||
        '$deadline' != fields.first) {
      _refuse();
    }
    final message = await inventory(dir, run, deadline);
    final signature = Signature(
      sig,
      publicKey: SimplePublicKey(key, type: KeyPairType.ed25519),
    );
    if (!await Ed25519().verify(message, signature: signature) ||
        !expires.isAfter(DateTime.now())) {
      _refuse();
    }
    return QualifiedDesktop._(
      dir,
      role,
      expires,
      run,
      sha256.convert(message).toString(),
    );
  }

  void requirePeer(String path) {
    if (path != p.join(directory.path, role.peer.filename) ||
        !expiresAt.isAfter(DateTime.now())) {
      _refuse();
    }
    _regular(File(path));
  }

  Duration get remaining {
    final left = expiresAt.difference(DateTime.now());
    if (left <= Duration.zero) {
      _refuse();
    }
    return left;
  }
}

/// One append-only diagnostic stream per role, outside the admitted package.
/// No protocol payloads, human input, account IDs or challenges are recorded.
class DiscoveryLog {
  DiscoveryLog(QualifiedDesktop build)
    : _file = File(
        p.join(build.directory.parent.path, '${build.role.name}.jsonl'),
      ) {
    _file.createSync(exclusive: true);
    _regular(_file);
    event('start', {'pid': pid, 'inventory': build.digest});
  }
  final File _file;

  void event(String event, [Map<String, Object> fields = const {}]) {
    _file.writeAsStringSync(
      '${jsonEncode({'event': event, ...fields})}\n',
      mode: FileMode.append,
      flush: true,
    );
  }

  void record(int sequence, DiscoveryMethod method, String digest) => event(
    'answer',
    {'sequence': sequence, 'method': method.name, 'digest': digest},
  );
}
