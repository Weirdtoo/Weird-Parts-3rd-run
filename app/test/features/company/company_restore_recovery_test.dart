import 'dart:convert';
import 'dart:math';
import 'dart:io';

import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/company/company_bootstrap.dart'
    show CompanyBootstrapRefusal;
import 'package:wired_parts/features/installation/installation_security.dart';
import 'package:wired_parts/features/job_line_commands/job_line_commands.dart';

import 'company_join_test.dart' show JoinFixture, signInJoinOwner;

String _generation(CompanyEnrollment enrollment) =>
    enrollment.installation.receivingStoreGeneration!.value;

Future<CompanyEnrollment> _openHandle(JoinFixture fixture) async {
  final db = AppDatabase.forTesting(
    NativeDatabase(File('${fixture.root.path}/a.sqlite')),
  );
  addTearDown(db.close);
  final security = InstallationSecurity(
    store: fixture.aStore,
    namespace: fixture.a.namespace,
  );
  await security.start(db);
  expect(security.canUseCompanyOperations, isTrue);
  final handle = CompanyEnrollment(installation: security, db: db);
  expect(handle.currentCompanySession, isNull);
  await signInJoinOwner(handle);
  return handle;
}

Future<CompanyJob> _create(
  CompanyEnrollment enrollment,
  OwnerSession owner,
) async {
  final db = enrollment.db;
  final id = const Uuid().v4();
  await CompanyJobCommands(enrollment: enrollment).createJob(
    CreateJob(
      companyId: owner.identity.companyId,
      shopId: owner.identity.shopId,
      jobId: id,
      requestId: const Uuid().v4(),
      name: 'Committed pending Job',
    ),
    ownerSession: owner,
  );
  return (await db.select(db.companyJobs).get()).singleWhere(
    (row) => row.jobId == id,
  );
}

void main() {
  late JoinFixture fixture;
  late CompanyEnrollment shop;
  late File archive;
  late String password;
  late String original;
  late CompanyJob archived;
  final refused = throwsA(isA<CompanyBootstrapRefusal>());

  setUp(() async {
    fixture = await JoinFixture.create(allowOwnerAdditions: true);
    shop = fixture.aEnrollment;
    archive = File('${fixture.root.path}/business.wpb');
    password = const Uuid().v4();
    original = _generation(shop);
    archived = (await shop.db.select(shop.db.companyJobs).get()).single;
    await shop.exportBusinessArchive(fixture.owner, archive, password);
  });

  for (final isOwner in [true, false]) {
    test(
      'sign-in verified before restore cannot cross activation (Owner: $isOwner)',
      () async {
        final secret = Random.secure()
            .nextInt(10000)
            .toString()
            .padLeft(4, '0');
        final user = isOwner
            ? null
            : await shop.createRestrictedUser(
                owner: fixture.owner,
                requestId: const Uuid().v4(),
                name: 'Reader',
                pin: secret,
              );
        final other = await _openHandle(fixture);
        Future<CompanySession> login() => user == null
            ? signInJoinOwner(other)
            : other.signInUser(user.userId, secret);
        final slot = isOwner
            ? companyCustodyNamespace(fixture.a.namespace)
            : companyUserNamespace(fixture.a.namespace, slot: 1);
        var writes = 0;
        var held = false;
        fixture.aStore.afterWrite = (name) {
          if (name == slot) writes++;
        };
        fixture.aStore.beforeRead = (name) {
          if (writes != 2 ||
              held ||
              name != fixture.a.namespace ||
              other.db.hasCallerTransaction) {
            return null;
          }
          held = true;
          fixture.aStore.beforeRead = null;
          return shop.restoreBusinessArchive(fixture.owner, archive, password);
        };
        try {
          await expectLater(login(), refused);
        } finally {
          fixture.aStore.beforeRead = null;
          fixture.aStore.afterWrite = null;
        }
        expect(writes, 2);
        expect(held, isTrue);
        expect(_generation(shop), isNot(original));
        expect(other.currentCompanySession, isNull);
        await expectLater(other.deviceSyncPermit(), refused);
        await other.installation.reconcile(other.db);
        expect((await login()).isValid, isTrue);
      },
      timeout: const Timeout(Duration(minutes: 2)),
    );
  }

  test('both protected replies lost, then second restore retains both receipt generations', () async {
    final writes = <String>[];
    final destinations = <String>{};
    fixture.aStore.afterWrite = (slot) {
      if (slot != fixture.a.namespace) return;
      final saved =
          jsonDecode(utf8.decode(fixture.aStore.states[slot]!.bytes)) as Map;
      writes.add(saved['activation'] as String);
      destinations.add(saved['store'] as String);
      throw StateError('Successful protected write lost its reply');
    };
    try {
      await shop.restoreBusinessArchive(fixture.owner, archive, password);
    } finally {
      fixture.aStore.afterWrite = null;
    }
    expect(writes, ['restoring', 'active']);
    final first = destinations.single;
    expect(first, isNot(original));
    expect(_generation(shop), first);
    final actor = await signInJoinOwner(shop);
    final pending = await _create(shop, actor);
    expect((jsonDecode(archived.receiptBytes) as Map)['store'], original);
    expect((jsonDecode(pending.receiptBytes) as Map)['store'], first);
    await shop.restoreBusinessArchive(actor, archive, password);
    final second = _generation(shop);
    expect({original, first, second}, hasLength(3));
    expect(shop.currentCompanySession, isNull);
    await fixture.closeIssuerAndCheckOwnerData();

    final fresh = await _openHandle(fixture);
    expect(_generation(fresh), second);
    final db = fresh.db;
    expect(
      await db.select(db.companyJobs).get(),
      unorderedEquals([archived, pending]),
    );
    for (final row in [archived, pending]) {
      final generation =
          (jsonDecode(row.receiptBytes) as Map)['store'] as String;
      expect(
        await fresh.installation.admitsHistoricalBusinessReceipt(
          db,
          generation,
          row.receiptBytes,
        ),
        isTrue,
      );
      expect(
        await fresh.installation.admitsHistoricalBusinessReceipt(
          db,
          generation,
          '${row.receiptBytes} ',
        ),
        isFalse,
      );
    }
    final history = await CompanyJobCommands(enrollment: fresh)
        .listJobs(ownerSession: fresh.currentSession!);
    expect(
      history.map((job) => job.id),
      unorderedEquals([archived.jobId, pending.jobId]),
    );
    final settings = await db.select(db.appSettings).get();
    expect(
      settings.where((s) => s.key.startsWith('company_restore_journal_v1.')),
      hasLength(2),
    );
  }, timeout: const Timeout(Duration(minutes: 2)));

  test(
    'the restore fence retires a held read and sync permit on a second handle',
    () async {
      final other = await _openHandle(fixture);
      final actor = other.currentSession!;
      final permit = await other.deviceSyncPermit();
      var fenced = false;
      var restored = false;
      final commands = CompanyJobCommands(
        enrollment: other,
        beforeReadReturn: () async {
          expect(actor.isValid, isTrue);
          await shop.restoreBusinessArchive(
            fixture.owner,
            archive,
            password,
            afterStep: (step) async {
              if (step != BusinessRestoreStep.fence) return;
              fenced = true;
              expect(actor.isValid, isFalse);
              expect(permit.requireLive, refused);
              await expectLater(_create(other, actor), throwsStateError);
            },
          );
          restored = true;
        },
      );

      await expectLater(commands.listJobs(ownerSession: actor), refused);
      expect(fenced, isTrue);
      expect(restored, isTrue);
      expect(_generation(shop), isNot(original));
      expect(other.currentCompanySession, isNull);
      await expectLater(permit.requireCurrent(), refused);
      expect(await shop.db.select(shop.db.companyJobs).get(), [archived]);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  test(
    'a second writer after journal publication prevents the stale fence',
    () async {
      final other = await _openHandle(fixture);
      final permit = await shop.deviceSyncPermit();
      CompanyJob? concurrent;
      await expectLater(
        shop.restoreBusinessArchive(
          fixture.owner,
          archive,
          password,
          afterStep: (step) async {
            if (step == BusinessRestoreStep.journal) {
              concurrent = await _create(other, other.currentSession!);
            }
          },
        ),
        refused,
      );
      expect(concurrent, isNotNull);
      expect(_generation(shop), original);
      expect(shop.currentSession, same(fixture.owner));
      await permit.requireCurrent();
      expect(
        await shop.db.settingsDao.getSetting('company_restore_head_v1'),
        isNull,
      );
      expect(
        await shop.db.select(shop.db.companyJobs).get(),
        unorderedEquals([archived, concurrent]),
      );
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}
