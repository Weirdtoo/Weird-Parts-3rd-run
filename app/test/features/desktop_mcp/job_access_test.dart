import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:drift/native.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';
import 'package:wired_parts/app.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/company/company_bootstrap.dart';
import 'package:wired_parts/features/installation/installation_security.dart';
import 'package:wired_parts/features/job_line_commands/job_line_commands.dart';
import 'package:wired_parts/features/pin/pin_service.dart';
import 'package:wired_parts/features/reset/local_data_reset.dart';

import '../company/company_job_test_support.dart';

String _id() => const Uuid().v4();
String _pin() => Random.secure().nextInt(10000).toString().padLeft(4, '0');

final class _Channel implements VerifiedDesktopConnection {
  _Channel([String digit = 'a']) : principalSha256 = digit * 64;
  @override
  String principalSha256;
  @override
  String connectionId = _id();
  @override
  bool isCurrent = true;
}

Map<String, Object?> _input() => {
  'jobId': _id(),
  'requestId': _id(),
  'name': 'Local synthetic Job',
};
const _refused = (
  status: DesktopJobStatus.refused,
  jobId: null,
  requestId: null,
);

final class _Store implements InstallationSecureStore, RecoveryFilePublisher {
  final inner = JobTestStore();
  Future<void> Function(String)? beforeRead;
  String? loseReply;
  String? failWrite;
  @override
  Future<ProtectedInstallationState?> readState(String namespace) async {
    await beforeRead?.call(namespace);
    return inner.readState(namespace);
  }

  @override
  Future<String> compareAndSwapState(
    String namespace, {
    required String? expectedRevision,
    required String nextRevision,
    required Uint8List bytes,
  }) async {
    if (namespace == failWrite) throw StateError('Store unavailable');
    final saved = await inner.compareAndSwapState(
      namespace,
      expectedRevision: expectedRevision,
      nextRevision: nextRevision,
      bytes: bytes,
    );
    if (namespace == loseReply) {
      loseReply = null;
      throw StateError('Acknowledgement lost');
    }
    return saved;
  }

  @override
  Future<void> writeRecoveryFileExclusive(String path, Uint8List bytes) =>
      inner.writeRecoveryFileExclusive(path, bytes);
}

class _Fixture {
  final store = _Store();
  final ownerPin = _pin(), readerPin = _pin();
  late final Directory root;
  late AppDatabase db;
  late CompanyEnrollment enrollment;
  late DesktopJobAccess access;
  late String owner, reader;
  late _Channel channel;
  bool foreground = true;
  Future<void> Function()? before, after;
  static const namespace = 'synthetic.desktop';

  Future<void> open() async {
    db = AppDatabase.forTesting(
      NativeDatabase(File('${root.path}/synthetic.sqlite')),
    );
    final installation = InstallationSecurity(
      store: store,
      namespace: namespace,
    );
    await installation.start(db);
    enrollment = CompanyEnrollment(installation: installation, db: db);
    access = DesktopJobAccess(
      enrollment,
      canConfirm: () => foreground,
      beforeCommit: () async {
        await before?.call();
      },
      afterCommit: () async {
        await after?.call();
      },
    );
    channel = _Channel();
  }

  Future<void> close() async {
    access.dispose();
    await enrollment.signOut();
    await db.close();
  }

  Future<void> seed() async {
    root = await Directory.systemTemp.createTemp('desktop-consent-');
    await open();
    addTearDown(() async {
      await close();
      await root.delete(recursive: true);
    });
    final identity = await enrollment.create(
      companyName: 'Synthetic desktop',
      policy: CompanyContinuityPolicy.localContinuity,
      pin: ownerPin,
      recoveryPassphrase: _id(),
      recoveryFile: File('${root.path}/recovery.wpca'),
    );
    owner = identity.userId;
    final admin = await enrollment.signIn(ownerPin);
    reader = (await enrollment.createRestrictedUser(
      owner: admin,
      requestId: _id(),
      name: 'Create Job only',
      pin: readerPin,
    )).userId;
    final request = access.requestSignIn(channel);
    for (final user in [owner, reader]) {
      await access.approve(request, admin, user);
    }
    access.decline(request);
    expect(await request.result, isNull);
    await enrollment.signOut();
    expect(await jobs(), isEmpty);
  }

  Future<List<CompanyJob>> jobs() => db.select(db.companyJobs).get();
  Future<DesktopJobSession?> login(String user, {_Channel? via}) async {
    final request = access.requestSignIn(via ?? channel);
    final selected = await enrollment.signInUser(
      user,
      user == owner ? ownerPin : readerPin,
      connect: request,
    );
    await access.completeSignIn(request, selected);
    return request.result;
  }

  Future<void> change(String target, bool allow) async {
    final ownerSession = await enrollment.signIn(ownerPin);
    if (!allow) {
      final grants = await access.grants(ownerSession);
      await access.revoke(
        grants.singleWhere((g) => g.userId == target),
        ownerSession,
      );
      return;
    }
    final request = access.requestSignIn(channel);
    await access.approve(request, ownerSession, target);
    access.decline(request);
  }

  Future<List<String>> audits() async => (await db.select(db.appSettings).get())
      .where((r) => r.key.startsWith('local_desktop_create_v1.'))
      .map((r) => r.value)
      .toList();
}

void main() {
  late _Fixture f;
  setUp(() async {
    f = _Fixture();
    await f.seed();
  });

  test('two approved users switch through sign-in, with no authority from a withheld client', () async {
    expect(await f.login(f.reader, via: _Channel('b')), isNull);
    final owner = (await f.login(f.owner))!;
    final input = _input();
    expect((await owner.createJob(input)).status, DesktopJobStatus.applied);
    final reader = (await f.login(f.reader))!;
    expect(await owner.createJob(_input()), _refused);
    expect(await reader.createJob(input), _refused);
    expect(await reader.createJob({..._input(), 'role': 'owner'}), _refused);
    expect(await reader.createJob({..._input(), 'name': ''}), _refused);
    expect((await reader.createJob(_input())).status, DesktopJobStatus.applied);
    final jobs = await f.jobs();
    expect(jobs, hasLength(2));
    expect(jobs.every((r) => r.outgoing), isTrue);
    final audits = await f.audits();
    expect(audits, hasLength(2));
    final bodies = audits.map((a) => jsonDecode(a)['body'] as Map).toList();
    expect(bodies.map((b) => b['actor']), unorderedEquals([f.reader, f.owner]));
    expect(bodies.map((b) => b['grant']).toSet(), hasLength(2));
    for (final row in jobs) {
      final audit = bodies.singleWhere((b) => b['job'] == row.jobId);
      expect(audit['principal'], f.channel.principalSha256);
      expect(audit['actor'], jsonDecode(row.operationBytes)['body']['user']);
      expect(audit['operation'], row.operationCommitment);
      expect(audit['receipt'], row.receiptKey);
    }
    await f.enrollment.signOut();
    expect(await reader.createJob(_input()), _refused);
    expect(await f.jobs(), jobs);
  });

  test(
    'reply loss, cold restart and retry preserve one signed effect',
    () async {
      final session = (await f.login(f.reader))!;
      final input = _input();
      f.after = () async {
        f.access.disconnect(f.channel);
      };
      expect(await session.createJob(input), _refused);
      final jobs = await f.jobs();
      final audits = await f.audits();
      expect(jobs, hasLength(1));
      expect(audits, hasLength(1));
      await f.close();
      await f.open();
      final fresh = (await f.login(f.reader))!;
      expect(await fresh.createJob(input), (
        status: DesktopJobStatus.replayed,
        jobId: input['jobId'],
        requestId: input['requestId'],
      ));
      expect(await fresh.createJob({...input, 'name': 'Changed'}), _refused);
      expect(await fresh.createJob({...input, 'jobId': _id()}), _refused);
      expect(await fresh.createJob({...input, 'requestId': _id()}), _refused);
      expect(await f.jobs(), jobs);
      expect(await f.audits(), audits);
      expect(await f.db.select(f.db.jobs).get(), hasLength(1));
    },
  );

  test(
    'revocation survives restart and regrant cannot claim a previous receipt',
    () async {
      final reader = (await f.login(f.reader))!;
      final input = _input();
      expect((await reader.createJob(input)).status, DesktopJobStatus.applied);
      await f.change(f.reader, false);
      await f.close();
      await f.open();
      expect(await f.login(f.reader), isNull);
      final owner = (await f.login(f.owner))!;
      expect(
        (await owner.createJob(_input())).status,
        DesktopJobStatus.applied,
      );
      await f.change(f.reader, true);
      final replacement = (await f.login(f.reader))!;
      expect(await replacement.createJob(input), _refused);
      expect(
        (await replacement.createJob(_input())).status,
        DesktopJobStatus.applied,
      );
      expect(await f.jobs(), hasLength(3));
    },
  );

  test(
    'refuse an existing UI receipt and altered or missing desktop audit',
    () async {
      final session = (await f.login(f.owner))!;
      final user = f.enrollment.currentSession!;
      final ui = CreateJob(
        companyId: user.identity.companyId,
        shopId: user.identity.shopId,
        jobId: _id(),
        requestId: _id(),
        name: 'Ordinary Job',
      );
      await CompanyJobCommands(enrollment: f.enrollment)
          .createJob(ui, ownerSession: user);
      expect(
        await session.createJob({
          'name': ui.name,
          'jobId': ui.jobId,
          'requestId': ui.requestId,
        }),
        _refused,
      );
      final input = _input();
      expect((await session.createJob(input)).status, DesktopJobStatus.applied);
      final jobs = await f.jobs();
      final audit = (await f.audits()).single;
      final key =
          'local_desktop_create_v1.${jsonDecode(audit)['body']['receipt']}';
      final decoded = jsonDecode(audit);
      decoded['signature'] = base64Encode(List.filled(64, 0));
      await f.db.settingsDao.setSetting(key, jsonEncode(decoded));
      expect(await session.createJob(input), _refused);
      await f.db.customStatement('DELETE FROM app_settings WHERE key = ?', [
        key,
      ]);
      expect(await session.createJob(input), _refused);
      expect(await f.jobs(), jobs);
      expect(await f.audits(), isEmpty);
    },
  );

  test(
    'disconnect just before commit rolls back the audit and the Job',
    () async {
      final session = (await f.login(f.reader))!;
      f.before = () async {
        f.channel.isCurrent = false;
      };
      expect(await session.createJob(_input()), _refused);
      f.channel.isCurrent = true;
      f.before = null;
      expect(await session.createJob(_input()), _refused);
      expect(await f.jobs(), isEmpty);
      expect(await f.audits(), isEmpty);
      expect(await f.db.select(f.db.jobs).get(), isEmpty);
      expect(await f.enrollment.readStatus(), CompanyBootstrapStatus.active);
    },
  );

  test('no connection can take over an existing human session', () async {
    final selected = await f.enrollment.signIn(f.ownerPin);
    final req = f.access.requestSignIn(f.channel);
    expect(await f.access.completeSignIn(req, selected), isFalse);
    expect(await req.result, isNull);
    final a = (await f.login(f.reader))!;
    f.channel.connectionId = _id();
    expect(await a.createJob(_input()), _refused);
    final next = (await f.login(f.reader))!;
    f.channel.principalSha256 = 'c' * 64;
    expect(await next.createJob(_input()), _refused);
    expect(await f.jobs(), isEmpty);
  });

  test(
    'a replaced request cannot consume delayed or ordinary authentication',
    () async {
      final first = f.access.requestSignIn(f.channel);
      final delayed = f.enrollment.signInUser(
        f.reader,
        f.readerPin,
        connect: first,
      );
      f.access.decline(first);
      final other = f.access.requestSignIn(f.channel);
      final stale = await delayed;
      expect(await f.access.completeSignIn(other, stale), isFalse);
      expect(await first.result, isNull);
      expect(await other.result, isNull);
      final next = f.access.requestSignIn(f.channel);
      final local = await f.enrollment.signInUser(f.owner, f.ownerPin);
      expect(await f.access.completeSignIn(next, local), isFalse);
      expect(await next.result, isNull);
      final inactive = f.access.requestSignIn(f.channel);
      f.foreground = false;
      await expectLater(
        f.enrollment.signInUser(f.reader, f.readerPin, connect: inactive),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      f.access.decline(inactive);
      expect(f.enrollment.currentCompanySession, same(local));
      expect(await f.jobs(), isEmpty);
    },
  );

  test('offline revocation is version-specific after cold restart', () async {
    final session = (await f.login(f.reader))!;
    f.access.disconnect(f.channel);
    expect(await session.createJob(_input()), _refused);
    await f.close();
    await f.open();
    final admin = await f.enrollment.signIn(f.ownerPin);
    final old = (await f.access.grants(admin))
        .singleWhere((g) => g.userId == f.reader);
    await f.access.revoke(old, admin);
    final req = f.access.requestSignIn(f.channel);
    await f.access.approve(req, admin, f.reader);
    f.access.decline(req);
    await expectLater(
      f.access.revoke(old, admin),
      throwsA(isA<CompanyBootstrapRefusal>()),
    );
    expect((await f.access.grants(admin)), hasLength(2));
    expect(await f.login(f.reader), isNotNull);
    expect(await f.login(f.owner), isNotNull);
  });

  test(
    'a different approved client cannot claim the same user receipt',
    () async {
      final other = _Channel('b');
      final admin = await f.enrollment.signIn(f.ownerPin);
      final req = f.access.requestSignIn(other);
      await f.access.approve(req, admin, f.reader);
      f.access.decline(req);
      final input = _input();
      final a = (await f.login(f.reader))!;
      expect((await a.createJob(input)).status, DesktopJobStatus.applied);
      final b = (await f.login(f.reader, via: other))!;
      expect(await b.createJob(input), _refused);
      expect(await f.jobs(), hasLength(1));
      expect(await f.audits(), hasLength(1));
    },
  );

  for (final retry in [false, true]) {
    test(
      'learned disable during held desktop reply refuses IDs, retry=$retry',
      () async {
        final other = CompanyEnrollment(
          installation: f.enrollment.installation,
          db: f.db,
        );
        final admin = await other.signIn(f.ownerPin);
        final session = (await f.login(f.reader))!;
        final input = _input();
        if (retry) {
          expect(
            (await session.createJob(input)).status,
            DesktopJobStatus.applied,
          );
        }
        final entered = Completer<void>(), release = Completer<void>();
        var passedCommit = false;
        f.before = () async {
          passedCommit = true;
        };
        f.store.beforeRead = (namespace) async {
          if (passedCommit &&
              !f.db.hasCallerTransaction &&
              namespace.endsWith('.desktop-grants') &&
              !entered.isCompleted) {
            entered.complete();
            await release.future;
          }
        };
        final reply = session.createJob(input);
        try {
          await entered.future.timeout(const Duration(seconds: 8));
          await other.disableRestrictedUser(
            owner: admin,
            userId: f.reader,
            requestId: _id(),
          );
        } finally {
          release.complete();
        }
        expect(await reply, _refused);
        expect(await session.createJob(input), _refused);
        expect(await f.jobs(), hasLength(1));
        expect(await f.audits(), hasLength(1));
        await other.signOut();
        await f.close();
        await f.open();
        expect(
          (await f.enrollment.listCompanyUsers())
              .singleWhere((u) => u.userId == f.reader)
              .disabled,
          isTrue,
        );
        expect(await f.jobs(), hasLength(1));
        expect(await f.audits(), hasLength(1));
      },
    );
  }

  test('revocation wins while a request is held before the writer', () async {
    final session = (await f.login(f.owner))!;
    final admin = f.enrollment.currentSession!;
    final target = (await f.access.grants(admin))
        .singleWhere((g) => g.userId == f.owner);
    final entered = Completer<void>(), release = Completer<void>();
    f.store.beforeRead = (ns) async {
      if (ns.endsWith('.desktop-grants') && !entered.isCompleted) {
        entered.complete();
        await release.future;
      }
    };
    final command = session.createJob(_input());
    try {
      await entered.future.timeout(const Duration(seconds: 8));
      await f.access.revoke(target, admin);
    } finally {
      release.complete();
    }
    expect(await command, _refused);
    expect(await f.jobs(), isEmpty);
    expect(await f.audits(), isEmpty);
    expect(await f.db.select(f.db.jobs).get(), isEmpty);
  });

  for (final damage in ['none', 'missing', 'altered']) {
    test(
      'crash after durable commit checks pending audit on cold startup ($damage)',
      () async {
        final session = (await f.login(f.reader))!;
        final input = _input();
        f.after = () async {
          f.store.inner.failNextCommandClear = true;
        };
        expect(await session.createJob(input), _refused);
        final protected = f.store.inner.states[_Fixture.namespace]!;
        expect(
          jsonDecode(utf8.decode(protected.bytes))['pendingCommand'],
          isNotNull,
        );
        final jobs = await f.jobs();
        expect(jobs, hasLength(1));
        expect(await f.audits(), hasLength(1));
        final key = 'local_desktop_create_v1.${jobs.single.receiptKey}';
        if (damage == 'missing') {
          await f.db.customStatement('DELETE FROM app_settings WHERE key=?', [
            key,
          ]);
        } else if (damage == 'altered') {
          await f.db.settingsDao.setSetting(key, '{}');
        }
        await f.close();
        await f.open();
        final ready = f.enrollment.installation.readiness;
        if (damage == 'none') {
          expect(ready, InstallationReadiness.ready);
          final retry = (await f.login(f.reader))!;
          expect(
            (await retry.createJob(input)).status,
            DesktopJobStatus.replayed,
          );
        } else {
          expect(ready, InstallationReadiness.needsRecovery);
          expect(
            f.store.inner.states[_Fixture.namespace]!.revision,
            protected.revision,
          );
        }
        expect(await f.jobs(), jobs);
      },
    );
  }

  test(
    'rollback of the client registry alone cannot revive a revoked grant',
    () async {
      const slot = '${_Fixture.namespace}.desktop-grants';
      final old = f.store.inner.states[slot]!;
      f.store.loseReply = slot;
      await f.change(f.reader, false);
      expect(f.store.loseReply, isNull);
      final admin = f.enrollment.currentSession!;
      expect(await f.access.grants(admin), hasLength(1));
      f.store.inner.states[slot] = old;
      await expectLater(
        f.access.grants(admin),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      await f.close();
      await f.open();
      expect(await f.login(f.reader), isNull);
      expect(await f.jobs(), isEmpty);
      expect(await f.audits(), isEmpty);
    },
  );

  test('a stale pair cannot override the current store revocation', () async {
    const slot = '${_Fixture.namespace}.desktop-grants';
    const head = '${_Fixture.namespace}.desktop-head';
    final registry = f.store.inner.states[slot]!;
    final signature = f.store.inner.states[head]!;
    await f.change(f.reader, false);
    await f.close();
    f.store.inner.states[slot] = registry;
    f.store.inner.states[head] = signature;
    await f.open();
    expect(await f.login(f.reader), isNull);
    expect(await f.jobs(), isEmpty);
    expect(await f.audits(), isEmpty);
  });

  test(
    'interruption publishing the protected head holds access through restart',
    () async {
      const slot = '${_Fixture.namespace}.desktop-grants';
      const head = '${_Fixture.namespace}.desktop-head';
      final original = f.store.inner.states[slot]!.revision;
      expect(f.store.inner.states[head]!.revision, original);
      f.store.failWrite = head;
      await expectLater(
        f.change(f.reader, false),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      f.store.failWrite = null;
      final interrupted = f.store.inner.states[slot]!.revision;
      expect(interrupted, isNot(original));
      expect(f.store.inner.states[head]!.revision, original);
      await f.close();
      await f.open();
      expect(await f.login(f.reader), isNull);
      expect(await f.login(f.owner), isNull);
      final owner = f.enrollment.currentSession!;
      expect(owner.identity.userId, f.owner);
      final request = f.access.requestSignIn(f.channel);
      await expectLater(
        f.access.approve(request, owner, f.reader),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      f.access.decline(request);
      expect(f.store.inner.states[slot]!.revision, interrupted);
      expect(f.store.inner.states[head]!.revision, original);
      expect(await f.jobs(), isEmpty);
      expect(await f.audits(), isEmpty);
    },
  );

  test(
    'an unacknowledged head publication requires exact protected readback',
    () async {
      f.store.loseReply = '${_Fixture.namespace}.desktop-head';
      await f.change(f.reader, false);
      expect(f.store.loseReply, isNull);
      expect(await f.login(f.reader), isNull);
      expect(await f.login(f.owner), isNotNull);
    },
  );

  test(
    'a disconnected or inactive client cannot obtain a new permission',
    () async {
      final admin = await f.enrollment.signIn(f.ownerPin);
      final channel = _Channel('e');
      final pending = f.access.requestSignIn(channel);
      f.foreground = false;
      await expectLater(
        f.access.approve(pending, admin, f.reader),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      f.foreground = true;
      f.access.disconnect(channel);
      expect(await pending.result, isNull);
      await expectLater(
        f.access.approve(pending, admin, f.reader),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      expect(await f.access.grants(admin), hasLength(2));
      expect(await f.jobs(), isEmpty);
    },
  );

  test('full grant registry leaves existing approvals intact', () async {
    final admin = await f.enrollment.signIn(f.ownerPin);
    var full = false;
    for (final digit in 'bcdef0123456789'.split('')) {
      final req = f.access.requestSignIn(_Channel(digit));
      final old = f.store.inner.states['${_Fixture.namespace}.desktop-grants']!;
      try {
        await f.access.approve(req, admin, f.owner);
      } on CompanyBootstrapRefusal {
        expect(
          f
              .store
              .inner
              .states['${_Fixture.namespace}.desktop-grants']!
              .revision,
          old.revision,
        );
        full = true;
        break;
      } finally {
        f.access.decline(req);
      }
    }
    expect(full, isTrue);
    expect((await f.access.grants(admin)).length, greaterThan(2));
    expect(await f.login(f.reader), isNotNull);
  });

  testWidgets(
    'the app approves the exact client and keeps ordinary sign-in local',
    (tester) async {
      tester.view.physicalSize = const Size(1200, 2200);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      late DesktopClientPort port;
      final device = await tester.runAsync(f.db.settingsDao.ensureDeviceId);
      await tester.pumpWidget(
        WiredPartsApp(
          db: f.db,
          pin: PinService(f.db.settingsDao),
          deviceId: device!,
          installation: f.enrollment.installation,
          enableCompanyBootstrap: true,
          reset: LocalDataReset(supportDir: f.root),
          onDesktopReady: (value) => port = value,
        ),
      );
      Finder control(String key) => find.byKey(Key(key));
      Future<void> waitFor(Finder target, {int count = 1}) async {
        for (var i = 0; i < 400 && target.evaluate().length != count; i++) {
          await tester.runAsync(
            () async => Future<void>.delayed(const Duration(milliseconds: 25)),
          );
          await tester.pump(const Duration(milliseconds: 25));
        }
        expect(target, findsNWidgets(count));
      }

      Future<void> tap(String key) async {
        final button = control(key);
        await waitFor(button);
        await tester.ensureVisible(button);
        await tester.pump();
        expect(button.hitTestable(), findsOneWidget);
        await tester.runAsync(() async {
          await tester.tap(button);
        });
        await tester.pump();
      }

      final pin = control('company-signin-pin');
      await waitFor(pin);
      final transient = _Channel('e');
      final interrupted = port.requestSignIn(transient);
      await tester.pump();
      expect(tester.widget<TextField>(pin).obscureText, isTrue);
      expect(find.text(transient.principalSha256), findsOneWidget);
      await tester.enterText(pin, f.ownerPin);
      // Client loss while the ordinary sign-in reads the directory must not
      // turn the correct local submission into an empty PIN attempt.
      var disconnected = false;
      f.store.beforeRead = (ns) async {
        if (ns.endsWith('.company-custody')) {
          f.store.beforeRead = null;
          disconnected = true;
          port.disconnect(transient);
        }
      };
      await tap('company-signin');
      for (
        var i = 0;
        i < 200 &&
            control('desktop-grants').evaluate().isEmpty &&
            find.textContaining('PIN refused').evaluate().isEmpty;
        i++
      ) {
        await tester.runAsync(
          () async => Future<void>.delayed(const Duration(milliseconds: 25)),
        );
        await tester.pump(const Duration(milliseconds: 25));
      }
      expect(disconnected, isTrue);
      expect(await interrupted, isNull);
      expect(find.textContaining('PIN refused'), findsNothing);
      await waitFor(control('desktop-grants'));
      expect(find.text('Desktop connected · Create Job only'), findsNothing);
      final original = _Channel('d');
      final earlier = port.requestSignIn(original);
      await tester.pump();
      final allow = control('desktop-allow-${f.owner}');
      await waitFor(allow);
      final granting = await tester.startGesture(
        tester.getCenter(allow.hitTestable()),
      );
      port.disconnect(original);
      final channel = _Channel('c');
      var answered = false;
      final answer = port.requestSignIn(channel).whenComplete(() {
        answered = true;
      });
      await tester.pump();
      await granting.up();
      await tester.pump();
      expect(await earlier, isNull);
      expect(find.text(channel.principalSha256), findsOneWidget);
      await tap('desktop-grants');
      await waitFor(find.text('Revoke Create Job access'), count: 2);
      expect(answered, isFalse);
      await tap('desktop-allow-${f.owner}');
      await waitFor(find.text('Revoke Create Job access'), count: 3);
      expect(answered, isFalse);
      await tap('company-signout');
      await waitFor(pin);
      expect(tester.widget<TextField>(pin).controller!.text, isEmpty);
      await tester.enterText(pin, f.ownerPin);
      final connecting = await tester.startGesture(
        tester.getCenter(control('desktop-signin').hitTestable()),
      );
      port.disconnect(channel);
      var finished = false;
      final replacement = port.requestSignIn(f.channel).whenComplete(() {
        finished = true;
      });
      await tester.pump();
      await connecting.up();
      await tester.pump();
      expect(await answer, isNull);
      expect(finished, isFalse);
      expect(tester.widget<TextField>(pin).controller!.text, isEmpty);
      expect(
        tester.widget<OutlinedButton>(control('desktop-signin')).onPressed,
        isNotNull,
      );
      expect(find.text('Desktop connected · Create Job only'), findsNothing);
      await tester.enterText(pin, f.ownerPin);
      await tap('desktop-signin');
      await waitFor(find.text('Desktop connected · Create Job only'));
      final create = await replacement;
      expect(create, isNotNull);
      final input = _input();
      final result = await tester.runAsync(() => create!(input));
      expect(result, (
        status: DesktopJobStatus.applied,
        jobId: input['jobId'],
        requestId: input['requestId'],
      ));
      await tester.pumpWidget(const SizedBox.shrink());
      expect(await tester.runAsync(() => create!(_input())), _refused);
    },
  );
}
