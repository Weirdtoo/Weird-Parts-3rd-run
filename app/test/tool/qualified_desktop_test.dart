import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart' show Ed25519;
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

import '../../tool/qualified_desktop.dart';

void main() {
  const run = '0123456789abcdef0123456789abcdef';
  late Directory root;
  late File app, helper, asset, ticket;
  late String pin;
  Future<void> seal(Duration validity) async {
    final key = await Ed25519().newKeyPair();
    pin = base64Encode((await key.extractPublicKey()).bytes);
    final time = DateTime.now().add(validity).millisecondsSinceEpoch;
    final signature = await Ed25519().sign(
      await inventory(root, run, time),
      keyPair: key,
    );
    ticket.writeAsStringSync('$time\n${base64Encode(signature.bytes)}');
  }

  setUp(() async {
    final temp = Directory(
      Directory.systemTemp
          .createTempSync('wp-role-')
          .resolveSymbolicLinksSync(),
    );
    addTearDown(() => temp.deleteSync(recursive: true));
    root = Directory(p.join(temp.path, 'bin'))..createSync();
    File create(String path) => File(p.join(root.path, path))
      ..createSync(recursive: true)
      ..writeAsStringSync(path);
    app = create(DiscoveryRole.app.filename);
    helper = create(DiscoveryRole.helper.filename);
    asset = create(p.join('data', 'app.so'));
    create('flutter_windows.dll');
    ticket = File(p.join(temp.path, 'lease.ticket'));
    await seal(const Duration(minutes: 2));
  });

  Future<QualifiedDesktop> open() =>
      QualifiedDesktop.verify(app, DiscoveryRole.app, run, pin);

  test(
    'both roles agree on the package and admit only the other image',
    () async {
      final a = await open();
      final b = await QualifiedDesktop.verify(
        helper,
        DiscoveryRole.helper,
        run,
        pin,
      );
      expect(a.digest, b.digest);
      a.requirePeer(helper.path);
      b.requirePeer(app.path);
      expect(() => a.requirePeer(app.path), throwsStateError);
      expect(() => b.requirePeer(helper.path), throwsStateError);
      await expectLater(
        QualifiedDesktop.verify(helper, DiscoveryRole.app, run, pin),
        throwsStateError,
      );
      final log = DiscoveryLog(a);
      log.event('ready');
      expect(() => DiscoveryLog(a), throwsA(isA<FileSystemException>()));
    },
  );
  test(
    'only the verifier for this particular run can admit the inventory',
    () async {
      final other = await Ed25519().newKeyPair();
      await expectLater(
        QualifiedDesktop.verify(
          app,
          DiscoveryRole.app,
          run,
          base64Encode((await other.extractPublicKey()).bytes),
        ),
        throwsStateError,
      );
      await expectLater(
        QualifiedDesktop.verify(
          app,
          DiscoveryRole.app,
          '1${run.substring(1)}',
          pin,
        ),
        throwsStateError,
      );
      final contents = ticket.readAsStringSync();
      ticket.writeAsStringSync(
        contents.replaceFirst(
          contents.split('\n').first,
          (int.parse(contents.split('\n').first) + 1000).toString(),
        ),
      );
      await expectLater(open(), throwsStateError);
    },
  );
  test(
    'refuse an extra file, a changed payload and an absent payload',
    () async {
      final extra = File(p.join(root.path, 'extra.dll'))
        ..writeAsStringSync('unexpected');
      await expectLater(open(), throwsStateError);
      extra.deleteSync();
      asset.writeAsStringSync('other');
      await expectLater(open(), throwsStateError);
      asset.deleteSync();
      await expectLater(open(), throwsStateError);
    },
  );
  test('reject replacement helper and out-of-directory peer', () async {
    final a = await open();
    expect(
      () => a.requirePeer(
        p.join(root.parent.path, DiscoveryRole.helper.filename),
      ),
      throwsStateError,
    );
    helper.writeAsStringSync('different helper from another run');
    await expectLater(open(), throwsStateError);
  });
  test('expired, overlong and missing tickets refuse admission', () async {
    await seal(const Duration(seconds: -1));
    await expectLater(open(), throwsStateError);
    await seal(const Duration(hours: 1));
    await expectLater(open(), throwsStateError);
    ticket.deleteSync();
    await expectLater(open(), throwsStateError);
  });
}
