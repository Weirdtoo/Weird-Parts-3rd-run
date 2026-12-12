@Timeout(Duration(minutes: 3))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sqlite3/sqlite3.dart' as raw;
import 'package:uuid/uuid.dart';
import 'package:wired_parts/features/company/company_jobs_panel.dart';
import 'package:wired_parts/features/company/company_job_details_section.dart';
import 'package:wired_parts/features/job_line_commands/job_line_commands.dart';
import 'package:wired_parts/features/installation/installation_security.dart';

import '../../integration_test/company_join_native_test.dart' as adapter;
import '../../tool/native_nearby_test_crypto.dart';
import '../../tool/native_nearby_test_commands.dart';
import '../../tool/native_nearby_test_tap.dart';
import '../../tool/native_nearby_test_rpc.dart';
import 'native_nearby_test_commands_test.dart' as command_test show Fixture;
import '../features/company/company_job_name_test.dart'
    show NameFixture, nameSnapshot;
import '../features/company/company_job_lifecycle_sync_test.dart' show deletion;
import '../features/company/company_join_test.dart'
    show JoinFixture, activateFixtureB;
import '../features/company/company_created_job_sync_test.dart'
    show openSyncPair;
import '../features/company/company_join_widget_test.dart'
    show JoinLoopbackHttpOverrides;
import 'job_name_native_ui_test.dart' as native show mount, ready, tap;
import 'native_schema_fixture.dart' show nativeSchema11Tables;

String digest(String value) => sha256.convert(utf8.encode(value)).toString();
Object? canonicalValue(Object? value) {
  if (value is Map) {
    final keys = value.keys.cast<String>().toList()..sort();
    return {for (final key in keys) key: canonicalValue(value[key])};
  }
  if (value is List) return value.map(canonicalValue).toList();
  return value;
}

String canonical(Object? value) => jsonEncode(canonicalValue(value));

Map<String, Object?> terminal(
  int sent,
  int received,
  int time, {
  int page = 1,
}) => {
  'complete': true,
  'sent': sent,
  'received': received,
  'elapsedMillis': time,
  'pageEpoch': page,
  'pairIdSha256': 'a' * 64,
  'pairRemainingMillis': 299999,
};

Map<String, dynamic> evidence(List<String> tables, {bool resolved = false}) {
  final life = resolved ? 2 : 1;
  final delete = 'a' * 64, edit = 'b' * 64, keep = 'c' * 64;
  final counts = {for (final table in tables) table: 0};
  counts.addAll({
    'jobs': 2,
    'company_jobs': 2,
    'company_job_peer_acks': 2,
    'company_job_details': 1,
    'company_job_detail_peer_acks': 1,
    'company_job_lifecycles': life,
    'company_job_lifecycle_peer_acks': life,
  });
  final creation = 'd' * 64;
  return {
    'identity': {
      for (final key in [
        'installation',
        'generation',
        'storeGeneration',
        'company',
        'shop',
        'user',
        'device',
      ])
        key: key,
      'publicKeySha256': 'e' * 64,
    },
    'counts': counts,
    'schema': 11,
    'integrityValid': true,
    'referencesValid': true,
    'receiptCountVerified': 2,
    'ackCount': 2,
    'originalLocalRecordUnchanged': true,
    'nameOperationCount': 0,
    'nameReceiptCountVerified': 0,
    'nameAckCount': 0,
    'detailsOperationCount': 1,
    'detailsReceiptCountVerified': 1,
    'detailsAckCount': 1,
    'lifecycleOperationCount': life,
    'lifecycleReceiptCountVerified': life,
    'lifecycleAckCount': life,
    'nativeCustodyActive': true,
    'lifecycleGenesisProfileVerified': true,
    'ackVerification': 'confirmedPeerCounts',
    for (final family in ['', 'name', 'details', 'lifecycle'])
      family.isEmpty ? 'receiptVerification' : '${family}ReceiptVerification':
          'typed-public-verifier',
    'selectedJob': 'job-a',
    'creationDigest': creation,
    'sharedCreations': [
      {'job': 'job-a', 'creationDigest': creation},
      {'job': 'job-b', 'creationDigest': 'f' * 64},
    ],
    'confirmedPeerCounts': {'job-a': 1, 'job-b': 1},
    'lifecycleMetadataRecords': [
      {
        'job': 'job-a',
        'contract': 'job.details.patch@2',
        'lifecycle': [],
        'operation': edit,
        'originalDevice': 'member',
      },
    ],
    'lifecycleRecords': [
      {
        'job': 'job-a',
        'operation': delete,
        'contract': 'job.lifecycle.set@1',
        'choice': 'deleted',
        'resolve': false,
        'parents': [],
        'originalDevice': 'owner',
      },
      if (resolved)
        {
          'job': 'job-a',
          'operation': keep,
          'contract': 'job.lifecycle.set@1',
          'choice': 'kept',
          'resolve': true,
          'parents': ['d/$edit', 'l/$delete'],
          'originalDevice': 'owner',
        },
    ],
    'lifecycleViews': [
      {
        'job': 'job-a',
        'creationDigest': creation,
        'state': resolved ? 'live' : 'deleteConflict',
        'notes':
            'Synthetic member lifecycle notes ${adapter.jobLifecycleNativeRun}',
        'notesConflict': false,
        'alternatives': resolved
            ? [
                {'operation': keep, 'device': 'owner'},
              ]
            : [
                {'operation': delete, 'device': 'owner'},
                {'operation': edit, 'device': 'member'},
              ],
      },
      {'job': 'job-b', 'creationDigest': 'f' * 64, 'state': 'live'},
    ],
    for (final key in [
      'jobHistorySha256',
      'receiptSha256',
      'ackSha256',
      'nameRecordsSha256',
      'nameAckSha256',
      'detailsRecordsSha256',
      'detailsAckSha256',
      'lifecycleRecordsSha256',
      'lifecycleAckSha256',
    ])
      key: digest(key),
    'nameViews': [],
    'detailsViews': [],
  };
}

Map<String, dynamic> pendingEvidence(List<String> tables, String role) {
  final value = evidence(tables);
  final owner = role == 'owner';
  (value['counts'] as Map).addAll(<String, int>{
    'company_job_details': owner ? 0 : 1,
    'company_job_detail_peer_acks': 0,
    'company_job_lifecycles': owner ? 1 : 0,
    'company_job_lifecycle_peer_acks': 0,
  });
  value.addAll({
    'sqlSha256': digest('complete pending SQL'),
    'detailsOperationCount': owner ? 0 : 1,
    'detailsReceiptCountVerified': owner ? 0 : 1,
    'detailsAckCount': 0,
    'lifecycleOperationCount': owner ? 1 : 0,
    'lifecycleReceiptCountVerified': owner ? 1 : 0,
    'lifecycleAckCount': 0,
    'confirmedPeerCounts': {'job-a': 0, 'job-b': 1},
  });
  ((value['lifecycleViews'] as List).first as Map)['state'] = owner
      ? 'deleted'
      : 'live';
  if (owner) {
    value['lifecycleMetadataRecords'] = [];
    ((value['lifecycleRecords'] as List).single as Map)['originalDevice'] =
        'device';
  } else {
    value['lifecycleRecords'] = [];
    ((value['lifecycleMetadataRecords'] as List).single
            as Map)['originalDevice'] =
        'device';
  }
  return value;
}

void main() {
  test('pending retired epoch is rejected by actual RPC configuration before installation', () async {
    final session = command_test.Fixture().localSession;
    for (final retired in [true, false]) {
      final rpc = NativeTestResidentRpc(
        appPid: 1,
        run: session.run,
        role: session.role,
        deviceId: session.deviceId,
        peerId: session.peerId,
        clockMillis: () => 0,
        readInfoInLoop: () => const NativeTestResidentViewInfo(
          phase: NativeTestPhase.looking,
          sameNearbyState: true,
          discovered: false,
          codePresent: false,
        ),
      );
      final reply = rpc.configure(jsonEncode(session.toJson()));
      var installed = 0;
      rpc.processConfigurationInLoop((next) {
        adapter.validateLifecyclePendingEpoch(next.epoch, {
          'retiredEpoch': retired ? session.epoch : 'a-different-retired-epoch',
        });
        installed++;
      });
      expect((await reply)['outcome'], retired ? 'rejected' : 'configured');
      expect(installed, retired ? 0 : 1);
      rpc.close();
    }
  });

  test('pending lifecycle readback is exact by role and cannot masquerade as acknowledged conflict', () {
    for (final role in ['owner', 'member']) {
      final value = pendingEvidence(nativeSchema11Tables, role);
      void validate(Map<String, dynamic> e) =>
          adapter.validateJobLifecycleNativePendingEvidence(
            e.cast<String, Object?>(),
            role,
          );
      expect(() => validate(value), returnsNormally);
      final checkpoint = <String, dynamic>{
        'lifecycleStage': 'pending',
        'role': role,
        'lifecycleEvidence': value,
      };
      expect(
        () => adapter.verifyJobLifecycleNativeReadback(checkpoint, value),
        returnsNormally,
      );
      for (final sql in [
        digest('unrelated SQL table changed'),
        'invalid-sha',
        null,
      ]) {
        expect(
          () => adapter.verifyJobLifecycleNativeReadback(checkpoint, {
            ...value,
            'sqlSha256': sql,
          }),
          throwsA(isA<NativeTestFailure>()),
        );
      }
      expect(
        () => adapter.validateJobLifecycleNativePendingEvidence(
          value,
          role == 'owner' ? 'member' : 'owner',
        ),
        throwsA(anything),
      );
      for (final key in [
        'schema',
        'receiptCountVerified',
        'ackCount',
        'detailsAckCount',
        'lifecycleAckCount',
      ]) {
        final changed = (jsonDecode(jsonEncode(value)) as Map)
            .cast<String, dynamic>();
        changed[key] = (changed[key] as int) + 1;
        expect(() => validate(changed), throwsA(anything));
      }
      final wrongContract = (jsonDecode(jsonEncode(value)) as Map)
          .cast<String, dynamic>();
      ((wrongContract[role == 'owner'
                          ? 'lifecycleRecords'
                          : 'lifecycleMetadataRecords']
                      as List)
                  .single
              as Map)['contract'] =
          'job.details.patch@1';
      expect(() => validate(wrongContract), throwsA(anything));
      expect(
        () => adapter.validateJobLifecycleNativeEvidence(
          value,
          adapter.JobLifecycleNativeStage.conflict,
        ),
        throwsA(anything),
      );
    }
  });

  test('pending lifecycle requires latest custody revision and a new command epoch', () {
    final base = ProtectedInstallationState('base', Uint8List.fromList([1]));
    final custody = ProtectedInstallationState(
      'latest-custody',
      Uint8List.fromList([2]),
    );
    final expected = <String, dynamic>{
      'baseProtectedRevision': base.revision,
      'baseProtectedSha256': sha256.convert(base.bytes).toString(),
      'custodyProtectedRevision': custody.revision,
      'custodyProtectedSha256': sha256.convert(custody.bytes).toString(),
    };
    adapter.verifyLifecyclePendingProtectedState(
      base: base,
      custody: custody,
      expected: expected,
    );
    expect(
      () => adapter.verifyLifecyclePendingProtectedState(
        base: base,
        custody: ProtectedInstallationState('other-revision', custody.bytes),
        expected: expected,
      ),
      throwsA(isA<NativeTestFailure>()),
    );
    final pending = <String, dynamic>{'retiredEpoch': 'old-v5-epoch'};
    expect(
      () => adapter.validateLifecyclePendingEpoch('old-v5-epoch', pending),
      throwsA(isA<NativeTestFailure>()),
    );
    expect(
      () => adapter.validateLifecyclePendingEpoch('new-random-epoch', pending),
      returnsNormally,
    );
    const fixturePath = 'app/tool/native_nearby_test_fixture.dart';
    const oldFixture =
        '8c1b5c94e7043a5208f6b5e35b6c68acae94b23dbafaa15358adbdd7a093b21f';
    const newFixture =
        'd35601a1a609c58ecceef15b9009f312bb0e8738fe592df2343d05a43c3c8f4e';
    final previous = <String, dynamic>{
      for (var i = 0; i < 94; i++) 'path-$i': digest('$i'),
      'app/integration_test/company_join_native_test.dart': digest('old'),
      fixturePath: oldFixture,
    };
    final current = {
      ...previous,
      'app/integration_test/company_join_native_test.dart': digest('new'),
    };
    adapter.validateLifecyclePendingSourceLineage(previous, previous);
    adapter.validateLifecyclePendingSourceLineage(previous, current);
    final patched = {...current, fixturePath: newFixture};
    adapter.validateLifecyclePendingSourceLineage(previous, patched);
    adapter.validateLifecyclePendingSourceLineage(patched, patched);
    for (final (before, after) in [
      ({...previous, fixturePath: digest('other old fixture')}, patched),
      (previous, {...patched, fixturePath: digest('other new fixture')}),
      (patched, previous),
      (previous, {...patched, 'path-1': newFixture}),
      ({...previous}..remove('path-1'), patched),
      (
        previous,
        {...patched, 'other-path': patched['path-1']}..remove('path-1'),
      ),
    ]) {
      expect(
        () => adapter.validateLifecyclePendingSourceLineage(before, after),
        throwsA(isA<NativeTestFailure>()),
      );
    }
    expect(
      () => adapter.validateLifecyclePendingSourceLineage(previous, {
        ...current,
        'path-1': digest('changed product'),
      }),
      throwsA(isA<NativeTestFailure>()),
    );
  });

  test('pending pre-kernel headers verify real signed lifecycle and Notes v2 without changing SQL', () async {
    for (final role in ['owner', 'member']) {
      final f = await NameFixture.create();
      try {
        final view = (await f.commands.listJobViews(ownerSession: f.owner))
            .single;
        if (role == 'owner') {
          await f.commands.setJobLifecycle(
            deletion(view, f.owner),
            ownerSession: f.owner,
          );
          expect(
            await f.commands.lifecycleSyncHoldings(ownerSession: f.owner),
            hasLength(1),
          );
        } else {
          await f.commands.patchJobDetails(
            PatchJobDetails(
              companyId: f.owner.identity.companyId,
              shopId: f.owner.identity.shopId,
              jobId: view.baseJob.id,
              requestId: const Uuid().v4(),
              creationDigest: view.creationDigest,
              patch: const JobDetailsPatch(notes: SetField('Pending Notes v2')),
              observedHeads: {JobDetailField.notes: []},
              observedLifecycleHeads: [],
            ),
            ownerSession: f.owner,
          );
          expect(
            await f.commands.detailsSyncHoldings(ownerSession: f.owner),
            hasLength(1),
          );
        }
        final base = await f.store.readState(f.security.namespace);
        final custody = await f.store.readState(
          companyCustodyNamespace(f.security.namespace),
        );
        final local = (await f.db.select(f.db.companyJobs).get()).single;
        final before = await adapter.detailsNativeSqlHash(f.db);
        final identity = <String, Object?>{
          'installation': f.security.identity!.id.value,
          'generation': f.security.identity!.generation.value,
          'storeGeneration': f.security.receivingStoreGeneration!.value,
          'publicKeySha256': sha256
              .convert(f.security.identity!.publicKey)
              .toString(),
          'company': f.owner.identity.companyId,
          'shop': f.owner.identity.shopId,
          'user': f.owner.identity.userId,
          'device': f.owner.identity.deviceId,
        };
        final binding = (await f.db.settingsDao.getSetting(
          kInstallationBindingKey,
        ))!;
        final result = await adapter.verifyLifecyclePendingNativeHeaders(
          db: f.db,
          base: base,
          custody: custody,
          binding: binding,
          databasePath: '${f.root.path}/shop.sqlite',
          originalIdentity: identity,
          originalReceipt: local.receiptBytes,
          incomingOperations: {},
          role: role,
        );
        expect(result['custodyProtectedRevision'], custody!.revision);
        expect(await adapter.detailsNativeSqlHash(f.db), before);
        await f.db.customStatement(
          'UPDATE ${role == 'owner' ? 'company_job_lifecycles' : 'company_job_details'} SET receipt_bytes = ?',
          ['{}'],
        );
        await expectLater(
          adapter.verifyLifecyclePendingNativeHeaders(
            db: f.db,
            base: base,
            custody: custody,
            binding: binding,
            databasePath: '${f.root.path}/shop.sqlite',
            originalIdentity: identity,
            originalReceipt: local.receiptBytes,
            incomingOperations: {},
            role: role,
          ),
          throwsA(anything),
        );
      } finally {
        await f.close();
      }
    }
  });

  test(
    'interrupted conflict verifies four real receipt seals in both roles without changing SQL',
    () => HttpOverrides.runWithHttpOverrides(() async {
      final f = await JoinFixture.create(allowOwnerAdditions: true);
      addTearDown(f.closeAndCheckOwnerData);
      await activateFixtureB(f);
      final pair = await openSyncPair(f);
      addTearDown(() async {
        await pair.a.closeAndDrain();
        await pair.b.closeAndDrain();
      });
      final ac = CompanyJobCommands(enrollment: f.aEnrollment);
      final bc = CompanyJobCommands(enrollment: f.bEnrollment);
      await bc.createJob(
        CreateJob(
          companyId: pair.ownerB.identity.companyId,
          shopId: pair.ownerB.identity.shopId,
          jobId: const Uuid().v4(),
          requestId: const Uuid().v4(),
          name: 'Synthetic second conflict Job',
        ),
        ownerSession: pair.ownerB,
      );
      final baseline = await pair.a.syncNow();
      expect(
        [baseline.complete, baseline.sent, baseline.received],
        [true, 1, 1],
      );
      final local = (await f.aDb.select(f.aDb.companyJobs).get()).singleWhere(
        (r) => r.outgoing,
      );
      final av = (await ac.listJobViews(ownerSession: f.owner))
          .singleWhere((v) => v.baseJob.id == local.jobId);
      final bv = (await bc.listJobViews(ownerSession: pair.ownerB))
          .singleWhere((v) => v.baseJob.id == local.jobId);
      await ac.setJobLifecycle(deletion(av, f.owner), ownerSession: f.owner);
      await bc.patchJobDetails(
        PatchJobDetails(
          companyId: pair.ownerB.identity.companyId,
          shopId: pair.ownerB.identity.shopId,
          jobId: bv.baseJob.id,
          requestId: const Uuid().v4(),
          creationDigest: bv.creationDigest,
          patch: const JobDetailsPatch(
            notes: SetField('Real interrupted Notes v2'),
          ),
          observedHeads: {JobDetailField.notes: []},
          observedLifecycleHeads: [],
        ),
        ownerSession: pair.ownerB,
      );
      final changed = await pair.a.syncNow();
      final repeat = await pair.a.syncNow();
      expect([changed.complete, changed.sent, changed.received], [true, 1, 1]);
      expect([repeat.complete, repeat.sent, repeat.received], [true, 0, 0]);
      await pair.a.closeAndDrain();
      await pair.b.closeAndDrain();
      for (final (role, db, security, store, owner, commands, filename) in [
        ('owner', f.aDb, f.a, f.aStore, f.owner, ac, 'a.sqlite'),
        ('member', f.bDb, f.b, f.bStore, pair.ownerB, bc, 'b.sqlite'),
      ]) {
        expect(await commands.syncHoldings(ownerSession: owner), hasLength(2));
        expect(
          await commands.lifecycleSyncHoldings(ownerSession: owner),
          hasLength(1),
        );
        expect(
          await commands.detailsSyncHoldings(ownerSession: owner),
          hasLength(1),
        );
        expect(await db.select(db.companyJobPeerAcks).get(), hasLength(2));
        expect(
          await db.select(db.companyJobLifecyclePeerAcks).get(),
          hasLength(1),
        );
        expect(
          await db.select(db.companyJobDetailPeerAcks).get(),
          hasLength(1),
        );
        final view = (await commands.listJobViews(ownerSession: owner))
            .singleWhere((v) => v.baseJob.id == local.jobId);
        expect(view.lifecycle.state, CompanyJobLifecycleState.deleteConflict);
        expect(view.lifecycle.alternatives, hasLength(2));
        final base = (await store.readState(security.namespace))!;
        final custody = await store.readState(
          companyCustodyNamespace(security.namespace),
        );
        final identity = <String, Object?>{
          'installation': security.identity!.id.value,
          'generation': security.identity!.generation.value,
          'storeGeneration': security.receivingStoreGeneration!.value,
          'publicKeySha256': sha256
              .convert(security.identity!.publicKey)
              .toString(),
          'company': owner.identity.companyId,
          'shop': owner.identity.shopId,
          'user': owner.identity.userId,
          'device': owner.identity.deviceId,
        };
        final original = (await db.select(db.companyJobs).get()).singleWhere(
          (r) => r.outgoing,
        );
        final binding = (await db.settingsDao.getSetting(
          kInstallationBindingKey,
        ))!;
        Future<Map<String, Object?>> verify({
          ProtectedInstallationState? nativeBase,
        }) => adapter.verifyLifecycleConflictNativeHeaders(
          db: db,
          base: nativeBase ?? base,
          custody: custody,
          binding: binding,
          databasePath: '${f.root.path}/$filename',
          originalIdentity: identity,
          originalReceipt: original.receiptBytes,
          role: role,
        );
        final before = await adapter.detailsNativeSqlHash(db);
        final result = await verify();
        expect(result['creationSealsVerified'], 2);
        expect(result['detailsSealsVerified'], 1);
        expect(result['lifecycleSealsVerified'], 1);
        final native = jsonDecode(utf8.decode(base.bytes)) as Map;
        await expectLater(
          verify(
            nativeBase: ProtectedInstallationState(
              base.revision,
              Uint8List.fromList(
                utf8.encode(jsonEncode({...native, 'pendingCommand': {}})),
              ),
            ),
          ),
          throwsA(isA<NativeTestFailure>()),
        );
        expect(await adapter.detailsNativeSqlHash(db), before);
        final life = (await db.select(db.companyJobLifecycles).get()).single;
        await db.customStatement(
          'UPDATE company_job_lifecycles SET receipt_bytes = ?',
          ['{}'],
        );
        final mutated = await adapter.detailsNativeSqlHash(db);
        await expectLater(verify(), throwsA(anything));
        expect(await adapter.detailsNativeSqlHash(db), mutated);
        await db.customStatement(
          'UPDATE company_job_lifecycles SET receipt_bytes = ?',
          [life.receiptBytes],
        );
        expect(await adapter.detailsNativeSqlHash(db), before);
      }
    }, JoinLoopbackHttpOverrides()),
  );

  test('interrupted conflict keeps both retired epochs and exact post-PIN SQL boundaries', () {
    final recovery = <String, dynamic>{};
    for (final epoch in [
      'epoch-OMklLvwoZO2dOdmz2UV4wf2db_gIphOXdIiybOYrtyM',
      'epoch-qgjk3QFpgmod3nao5vj0wMO1PuU-bSwVZ4VFPTgrKF0',
    ]) {
      expect(
        () =>
            adapter.validateLifecycleInterruptedConflictEpoch(epoch, recovery),
        throwsA(isA<NativeTestFailure>()),
      );
    }
    expect(
      () => adapter.validateLifecycleInterruptedConflictEpoch(
        'fresh-random-epoch',
        recovery,
      ),
      returnsNormally,
    );
    final saved = evidence(nativeSchema11Tables)
      ..['sqlSha256'] = 'a' * 64;
    final checkpoint = <String, dynamic>{
      'lifecycleStage': 'conflict',
      'interruptedConflictRecovery': recovery,
      'lifecycleEvidence': saved,
      'lockedSqlSha256': saved['sqlSha256'],
    };
    adapter.verifyJobLifecycleNativeReadback(checkpoint, saved);
    expect(
      () => adapter.verifyJobLifecycleNativeReadback(checkpoint, {
        ...saved,
        'sqlSha256': 'b' * 64,
      }),
      throwsA(isA<NativeTestFailure>()),
    );
    expect(
      () => adapter.verifyJobLifecycleNativeReadback({
        ...checkpoint,
        'lockedSqlSha256': '',
      }, saved),
      throwsA(isA<NativeTestFailure>()),
    );
  });

  test('lifecycle source manifest binds the frozen product separately from adapter revision', () {
    final allocatedRoot = Directory.systemTemp.createTempSync(
      'lifecycle-source-',
    );
    // This fixture represents an ordinary canonical root, unlike refusal cases.
    final root = Directory(allocatedRoot.resolveSymbolicLinksSync());
    addTearDown(() => allocatedRoot.deleteSync(recursive: true));
    final paths = [
      'app/lib/data/app_database.dart',
      'app/lib/data/app_database.g.dart',
      'app/lib/features/company/company_join.dart',
      'app/lib/features/company/company_protocol.dart',
      'app/lib/features/company/company_membership.dart',
      'app/lib/features/company/company_created_job_sync.dart',
      'app/lib/features/company/company_job_details_section.dart',
      'app/lib/features/company/company_jobs_panel.dart',
      'app/lib/features/installation/installation_security.dart',
      'app/lib/features/job_line_commands/job_details.dart',
      'app/lib/features/job_line_commands/job_lifecycle.dart',
      'app/tool/native_nearby_test_commands.dart',
      'app/tool/native_nearby_test_fixture.dart',
      'app/integration_test/company_join_native_test.dart',
      'app/pubspec.yaml',
      'app/pubspec.lock',
    ];
    for (final path in paths) {
      final file = File('${root.path}/source/$path');
      file.parent.createSync(recursive: true);
      file.writeAsStringSync('synthetic\r\n');
    }
    final manifest = File('${root.path}/source-manifest.json');
    final sourceHash = digest('synthetic\n');
    final body = {
      'format': 1,
      'kind': 'j63.lifecycle.source@1',
      'run': adapter.jobLifecycleNativeRun,
      'revision': 'a' * 40,
      'tree': 'b' * 40,
      'adapterSha256': sourceHash,
      'productRevision': adapter.jobLifecycleNativeProductRevision,
      'sourceLfSha256': {for (final path in paths) path: sourceHash},
    };
    manifest.writeAsStringSync(jsonEncode(body));
    final pin = digest(manifest.readAsStringSync());
    void validate({String? product}) =>
        adapter.validateJobLifecycleNativeSourceManifest(
          manifest: manifest,
          manifestSha256: pin,
          revision: 'a' * 40,
          tree: 'b' * 40,
          adapter: sourceHash,
          productRevision: product ?? adapter.jobLifecycleNativeProductRevision,
        );
    expect(validate, returnsNormally);
    expect(
      () => validate(product: 'a' * 40),
      throwsA(isA<NativeTestFailure>()),
    );
    File('${root.path}/source/${paths.first}').writeAsStringSync('changed');
    expect(validate, throwsA(isA<NativeTestFailure>()));
  });

  test('the reused protected checkpoint verifier refuses altered revision and native bytes', () {
    final base = ProtectedInstallationState(
      'base-revision',
      Uint8List.fromList([1, 2, 3]),
    );
    final custody = ProtectedInstallationState(
      'custody-revision',
      Uint8List.fromList([4, 5, 6]),
    );
    final expected = <String, dynamic>{
      'baseProtectedRevision': base.revision,
      'baseProtectedSha256': sha256.convert(base.bytes).toString(),
      'custodyProtectedSha256': sha256.convert(custody.bytes).toString(),
    };
    void verify(ProtectedInstallationState b, ProtectedInstallationState c) =>
        adapter.verifyJobDetailsCheckpointProtectedState(
          base: b,
          custody: c,
          expected: expected,
        );
    expect(() => verify(base, custody), returnsNormally);
    expect(
      () => verify(ProtectedInstallationState('changed', base.bytes), custody),
      throwsA(isA<NativeTestFailure>()),
    );
    expect(
      () => verify(
        ProtectedInstallationState(base.revision, Uint8List.fromList([7])),
        custody,
      ),
      throwsA(isA<NativeTestFailure>()),
    );
    expect(
      () => verify(
        base,
        ProtectedInstallationState(custody.revision, Uint8List.fromList([7])),
      ),
      throwsA(isA<NativeTestFailure>()),
    );
  });

  const tables = nativeSchema11Tables;

  test('lifecycle defines bind the frozen product and a separate custody namespace', () {
    void validate({String? run, String? product, bool details = false}) =>
        adapter.validateJoinNativeDefines(
          enabled: true,
          run: run ?? adapter.jobLifecycleNativeRun,
          role: 'owner',
          platform: 'windows',
          revision: 'a' * 40,
          tree: 'b' * 40,
          adapter: 'c' * 64,
          createdMode: true,
          lifecycleMode: true,
          detailsMode: details,
          productRevision: product ?? adapter.jobLifecycleNativeProductRevision,
        );
    expect(validate, returnsNormally);
    expect(
      () => validate(run: adapter.jobDetailsNativeRun),
      throwsA(isA<NativeTestFailure>()),
    );
    expect(() => validate(run: 'j63-lifecycle-v5'), returnsNormally);
    expect(
      () => validate(run: 'j63-lifecycle-v4'),
      throwsA(isA<NativeTestFailure>()),
    );
    expect(
      () => validate(run: 'j63-lifecycle-v3'),
      throwsA(isA<NativeTestFailure>()),
    );
    expect(
      () => validate(run: 'j63-lifecycle-v2'),
      throwsA(isA<NativeTestFailure>()),
    );
    expect(
      () => validate(run: 'j63-lifecycle-v1'),
      throwsA(isA<NativeTestFailure>()),
    );
    expect(
      () => validate(product: 'd' * 40),
      throwsA(isA<NativeTestFailure>()),
    );
    expect(() => validate(details: true), throwsA(isA<NativeTestFailure>()));
    expect(
      adapter.joinNativeNamespace(
        adapter.jobLifecycleNativeRun,
        'owner',
        createdMode: true,
        lifecycleMode: true,
      ),
      isNot(
        adapter.joinNativeNamespace(
          adapter.jobDetailsNativeRun,
          'owner',
          createdMode: true,
          detailsMode: true,
        ),
      ),
    );
  });

  test('conflict and resolution require the exact family totals, v2 context and attributed frontier', () {
    for (final resolved in [false, true]) {
      final stage = resolved
          ? adapter.JobLifecycleNativeStage.resolved
          : adapter.JobLifecycleNativeStage.conflict;
      expect(
        () => adapter.validateJobLifecycleNativeEvidence(
          evidence(tables, resolved: resolved),
          stage,
        ),
        returnsNormally,
      );
      final mutations = <void Function(Map<String, dynamic>)>[
        (e) => e['schema'] = 10,
        (e) => (e['counts'] as Map).remove(tables.last),
        (e) => e['lifecycleReceiptCountVerified'] = 0,
        (e) => e['lifecycleReceiptVerification'] = 'locked-not-performed',
        (e) => e['lifecycleAckCount'] = 0,
        (e) => e['lifecycleGenesisProfileVerified'] = false,
        (e) => e['selectedJob'] = 'job-b',
        (e) => e['creationDigest'] = 'f' * 64,
        (e) => (e['confirmedPeerCounts'] as Map)['job-a'] = 0,
        (e) =>
            ((e['lifecycleMetadataRecords'] as List).single
                    as Map)['contract'] =
                'job.details.patch@1',
        (e) =>
            ((e['lifecycleMetadataRecords'] as List).single
                as Map)['lifecycle'] = [
              'a' * 64,
            ],
        (e) =>
            (((e['lifecycleViews'] as List).first as Map)['alternatives']
                    as List)
                .clear(),
        (e) =>
            ((e['lifecycleRecords'] as List).first as Map)['originalDevice'] =
                'member',
        (e) =>
            ((e['lifecycleViews'] as List).first as Map)['notes'] = 'lost edit',
      ];
      for (final mutate in mutations) {
        final changed = evidence(tables, resolved: resolved);
        mutate(changed);
        expect(
          () => adapter.validateJobLifecycleNativeEvidence(changed, stage),
          throwsA(anything),
        );
      }
    }
  });

  test('repeat gates require actual directional totals on the same Pair within five minutes', () {
    for (final owner in [false, true]) {
      final sent = owner ? 1 : 0, received = owner ? 0 : 1;
      void validate(List<Map<String, Object?>> t) =>
          adapter.validateJobLifecycleNativeRepeat(
            t,
            stage: adapter.JobLifecycleNativeStage.resolved,
            owner: owner,
          );
      expect(
        () => validate([terminal(sent, received, 5), terminal(0, 0, 300005)]),
        returnsNormally,
      );
      for (final invalid in [
        <Map<String, Object?>>[],
        [terminal(sent, received, 5)],
        [terminal(received, sent, 5), terminal(0, 0, 6)],
        [terminal(sent, received, 5), terminal(0, 0, 6, page: 2)],
        [terminal(sent, received, 5), terminal(0, 0, 300006)],
        [
          terminal(sent, received, 5),
          {...terminal(0, 0, 6), 'pairIdSha256': 'b' * 64},
        ],
        [
          terminal(sent, received, 5),
          {...terminal(0, 0, 6), 'pairRemainingMillis': 0},
        ],
        [
          {...terminal(sent, received, 5), 'pairRemainingMillis': 10},
          {...terminal(0, 0, 6), 'pairRemainingMillis': 11},
        ],
      ]) {
        expect(() => validate(invalid), throwsA(isA<NativeTestFailure>()));
      }
    }
    expect(
      () => adapter.validateJobLifecycleNativeRepeat(
        [terminal(1, 1, 0), terminal(0, 0, 2)],
        stage: adapter.JobLifecycleNativeStage.conflict,
        owner: true,
      ),
      returnsNormally,
    );
  });

  test('cold readback compares retained history and refuses changed receipt, ACK, identity or Notes', () {
    final expected = evidence(tables);
    final checkpoint = {
      'lifecycleStage': 'conflict',
      'lifecycleEvidence': expected,
    };
    expect(
      () => adapter.verifyJobLifecycleNativeReadback(
        checkpoint,
        evidence(tables),
      ),
      returnsNormally,
    );
    for (final key in [
      'identity',
      'receiptSha256',
      'ackSha256',
      'lifecycleAckSha256',
      'lifecycleRecordsSha256',
    ]) {
      final changed = evidence(tables)..[key] = 'changed';
      expect(
        () => adapter.verifyJobLifecycleNativeReadback(checkpoint, changed),
        throwsA(anything),
      );
    }
  });

  test('cold admission pins checkpoint, baseline and every SQL table without modifying the database', () {
    final root = Directory.systemTemp.createTempSync('lifecycle-cold-');
    addTearDown(() => root.deleteSync(recursive: true));
    final sqlite = File('${root.path}/support/wired_parts.sqlite');
    sqlite.parent.createSync();
    final db = raw.sqlite3.open(sqlite.path);
    final expected = evidence(tables);
    for (final table in tables) {
      db.execute('CREATE TABLE "$table" (n INTEGER)');
      for (var i = 0; i < (expected['counts'] as Map)[table]; i++) {
        db.execute('INSERT INTO "$table" VALUES (?)', [i]);
      }
    }
    db.execute('PRAGMA user_version = 11');
    final sql = {
      for (final table in tables)
        table:
            db
                .select('SELECT * FROM "$table"')
                .map((r) => canonical(Map<String, Object?>.from(r)))
                .toList()
              ..sort(),
    };
    db.dispose();
    File('${root.path}/validation-owner.json').writeAsStringSync(
      jsonEncode({
        'format': 1,
        'run': 'company-${adapter.jobLifecycleNativeRun}',
        'role': 'sender',
        'root': root.path,
        'initialized': true,
      }),
    );
    final baseline = {'selectedJob': 'job-a', 'creationDigest': 'd' * 64};
    File('${root.path}/lifecycle-shared-baseline-owner.json')
        .writeAsStringSync(jsonEncode(baseline));
    final checkpoint = <String, dynamic>{
      'format': 1,
      'run': adapter.jobLifecycleNativeRun,
      'role': 'owner',
      'platform': 'windows',
      'root': root.path,
      'namespace': adapter.joinNativeNamespace(
        adapter.jobLifecycleNativeRun,
        'owner',
        createdMode: true,
        lifecycleMode: true,
      ),
      'jobLifecycleMode': true,
      'lifecycleManifestSha256': 'd' * 64,
      'schema': 11,
      'locked': true,
      'nearbyControllerRunning': false,
      'passed': false,
      'lifecycleStage': 'conflict',
      'sourceRevision': 'a' * 40,
      'sourceTree': 'b' * 40,
      'adapterSha256': 'c' * 64,
      'productRevision': adapter.jobLifecycleNativeProductRevision,
      'lifecycleEvidence': expected,
      'baselineSha256': digest(canonical(baseline)),
      'lockedSqlSha256': digest(canonical(sql)),
      'lifecycleTerminals': [terminal(1, 1, 0), terminal(0, 0, 1)],
    };
    final file = File('${root.path}/join-lifecycle-checkpoint-123-1.json');
    file.writeAsStringSync(jsonEncode(checkpoint));
    final hash = digest(file.readAsStringSync());
    adapter.JoinNativeRootAdmission admit({String? checksum}) =>
        adapter.validateJobLifecycleNativeRootAdmission(
          root,
          role: 'owner',
          revision: 'a' * 40,
          tree: 'b' * 40,
          adapter: 'c' * 64,
          manifestSha256: 'd' * 64,
          checkpointPath: file.path,
          checkpointSha256: checksum ?? hash,
        );
    final before = sqlite.readAsBytesSync();
    expect(admit().stage, adapter.JoinNativeRootStage.lifecycleCheckpoint);
    expect(sqlite.readAsBytesSync(), before);
    expect(() => admit(checksum: '0' * 64), throwsA(isA<NativeTestFailure>()));
    File('${root.path}/lifecycle-shared-baseline-owner.json')
        .writeAsStringSync('{}');
    expect(admit, throwsA(isA<NativeTestFailure>()));
    File('${root.path}/lifecycle-shared-baseline-owner.json')
        .writeAsStringSync(jsonEncode(baseline));
    final changed = raw.sqlite3.open(sqlite.path);
    changed.execute('INSERT INTO "${tables.last}" VALUES (99)');
    changed.dispose();
    expect(admit, throwsA(isA<NativeTestFailure>()));
  });

  testWidgets(
    'final raw capture rejects changed causal or protected state before preparation',
    (tester) async {
      final f = (await tester.runAsync(NameFixture.create))!;
      addTearDown(f.close);
      Future<Map<String, Object?>> capture() async {
        final base = (await f.store.readState(f.security.namespace))!;
        final custody = (await f.store.readState(
          companyCustodyNamespace(f.security.namespace),
        ))!;
        final names = await f.db.select(f.db.companyJobNames).get();
        return {
          'sqlSha256': digest(
            jsonEncode(names.map((r) => r.toJson()).toList()),
          ),
          'baseProtectedRevision': base.revision,
          'baseProtectedSha256': sha256.convert(base.bytes).toString(),
          'custodyProtectedRevision': custody.revision,
          'custodyProtectedSha256': sha256.convert(custody.bytes).toString(),
          'identity': {
            'company': f.owner.identity.companyId,
            'device': f.owner.identity.deviceId,
          },
        };
      }

      var published = 0;
      await tester.runAsync(() async {
        final initial = await capture();
        adapter.verifyJobLifecycleNativePreparationRawState(initial, initial);
        await f.commands.renameJob(
          f.rename('Boundary causal change'),
          ownerSession: f.owner,
        );
        final changedHead = await capture();
        expect(() {
          adapter.verifyJobLifecycleNativePreparationRawState(
            initial,
            changedHead,
          );
          published++;
        }, throwsA(isA<NativeTestFailure>()));
        final verified = await capture();
        final base = (await f.store.readState(f.security.namespace))!;
        await f.store.compareAndSwapState(
          f.security.namespace,
          expectedRevision: base.revision,
          nextRevision: const Uuid().v4(),
          bytes: base.bytes,
        );
        final changedProtected = await capture();
        expect(changedProtected['sqlSha256'], verified['sqlSha256']);
        expect(
          changedProtected['baseProtectedSha256'],
          verified['baseProtectedSha256'],
        );
        expect(
          changedProtected['baseProtectedRevision'],
          isNot(verified['baseProtectedRevision']),
        );
        expect(() {
          adapter.verifyJobLifecycleNativePreparationRawState(
            verified,
            changedProtected,
          );
          published++;
        }, throwsA(isA<NativeTestFailure>()));
        expect(published, 0);
        expect(await f.db.select(f.db.companyJobLifecycles).get(), isEmpty);
      });
    },
  );

  testWidgets(
    'prepared Delete refuses page or session change during actual pointer preparation',
    (tester) async {
      final f = (await tester.runAsync(NameFixture.create))!;
      addTearDown(f.close);
      var pageEpoch = 1;
      var invalidateSession = false;
      var pointerUps = 0;
      Future<void>? signOut;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: Listener(
                onPointerDown: (_) {
                  if (invalidateSession) {
                    signOut = f.enrollment.signOut();
                  } else {
                    pageEpoch++;
                  }
                },
                onPointerUp: (_) => pointerUps++,
                child: CompanyJobsPanel(commands: f.commands, owner: f.owner),
              ),
            ),
          ),
        ),
      );
      final target = find.byKey(
        Key('company-job-delete-${f.createCommand.jobId}'),
      );
      await native.ready(tester, () => target.evaluate().length == 1);
      await tester.ensureVisible(target);
      await tester.pump();
      final page = tester.state(find.byType(CompanyJobsPanel));
      for (var attempt = 0; attempt < 2; attempt++) {
        final prepared = adapter.PreparedJobLifecycleNativeUi(
          step: NativeJobLifecycleUiStep.deleteOffline,
          jobId: f.createCommand.jobId,
          stateSha256: digest('raw-state'),
          controlEpoch: 'epoch-a',
          ownerSession: f.owner,
          page: page,
          pageEpoch: pageEpoch,
          lifecycleEpoch: 1,
          preparationSequence: 1,
          initial: {
            'selectedJob': f.createCommand.jobId,
            'creationDigest': f.creationDigest,
          },
          baseline: {
            'selectedJob': f.createCommand.jobId,
            'creationDigest': f.creationDigest,
          },
        );
        var rejected = false;
        try {
          await guardedNativeTap(
            tester,
            target,
            isStillCurrent: () => prepared.isCurrent(
              session: f.owner,
              currentPage: page,
              currentPageEpoch: pageEpoch,
              currentLifecycleEpoch: 1,
              lifecycleCurrent: true,
            ),
          );
        } on NativeTestFailure {
          rejected = true;
        }
        expect(rejected, isTrue);
        await tester.pump();
        expect(target, findsOneWidget);
        expect(find.text('Delete Job?'), findsNothing);
        expect(pointerUps, 0);
        expect(f.owner.isValid, !invalidateSession);
        invalidateSession = true;
      }
      if (signOut != null) await tester.runAsync(() => signOut!);
      expect(
        await tester.runAsync(
          () => f.db.select(f.db.companyJobLifecycles).get(),
        ),
        isEmpty,
      );
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'expired before Delete causes zero taps and zero lifecycle effects',
    (tester) async {
      final f = (await tester.runAsync(NameFixture.create))!;
      addTearDown(f.close);
      await native.mount(tester, f);
      var taps = 0;
      await expectLater(
        adapter.saveJobLifecycleThroughNativeUi(
          tester: tester,
          jobId: f.createCommand.jobId,
          choice: JobLifecycleChoice.deleted,
          tap: (target) async {
            taps++;
            await native.tap(tester, target);
          },
          waitUntilReady: (ready) => native.ready(tester, ready),
          requireBeforeEffect: () =>
              adapter.validateJoinNativeDeadline(15000, 15000),
        ),
        throwsA(isA<NativeTestFailure>()),
      );
      expect(taps, 0);
      expect(
        await tester.runAsync(
          () => f.db.select(f.db.companyJobLifecycles).get(),
        ),
        isEmpty,
      );
      expect(find.text('Delete Job?'), findsNothing);
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'prepared lifecycle context refuses changed causal state session page or command',
    (tester) async {
      final f = (await tester.runAsync(NameFixture.create))!;
      addTearDown(f.close);
      await native.mount(tester, f);
      final page = tester.state(find.byType(CompanyJobsPanel));
      final state = (await tester.runAsync(() => nameSnapshot(f)))!;
      final initial = <String, Object?>{
        'selectedJob': f.createCommand.jobId,
        'creationDigest': f.creationDigest,
      };
      final baseline = <String, dynamic>{...initial};
      final control = command_test.Fixture();
      final prepared = adapter.PreparedJobLifecycleNativeUi(
        step: NativeJobLifecycleUiStep.deleteOffline,
        jobId: f.createCommand.jobId,
        ownerSession: f.owner,
        page: page,
        pageEpoch: 7,
        lifecycleEpoch: 3,
        stateSha256: state,
        preparationSequence: 1,
        controlEpoch: control.localSession.epoch,
        initial: initial,
        baseline: baseline,
      );
      void check({
        String? rawState,
        int pageEpoch = 7,
        int lifecycleEpoch = 3,
        bool current = true,
        NativeJobLifecycleUiStep step = NativeJobLifecycleUiStep.deleteOffline,
      }) => prepared.requireCurrent(
        effectStep: step,
        session: f.owner,
        currentPage: tester.state(find.byType(CompanyJobsPanel)),
        currentPageEpoch: pageEpoch,
        currentLifecycleEpoch: lifecycleEpoch,
        lifecycleCurrent: current,
        currentStateSha256: rawState ?? state,
      );
      expect(check, returnsNormally);
      initial['selectedJob'] = 'changed';
      baseline['creationDigest'] = 'changed';
      expect(prepared.initial['selectedJob'], f.createCommand.jobId);
      expect(prepared.baseline['creationDigest'], f.creationDigest);
      expect(prepared.stage, adapter.JobLifecycleNativeStage.baseline);
      for (final invalid in <void Function()>[
        () => check(pageEpoch: 8),
        () => check(lifecycleEpoch: 4),
        () => check(current: false),
        () => check(rawState: digest('changed-store')),
        () => check(step: NativeJobLifecycleUiStep.keepEdited),
      ]) {
        expect(invalid, throwsA(isA<NativeTestFailure>()));
      }
      final prepareWire = NativeTestCommand.encodeRequest(
        session: control.localSession,
        sequence: 2,
        action: NativeTestAction.jobLifecycleUi,
        deadlineMillis: 1000,
        jobLifecycleStep: NativeJobLifecycleUiStep.prepareDeleteOffline,
      );
      control.cache.submitJson(prepareWire);
      final other = control.cache.takeNext()!;
      expect(prepared.accepts(other), isFalse);
      control.cache.complete(other, const NativeTestCommandResult.effect());
      final effectWire = NativeTestCommand.encodeRequest(
        session: control.localSession,
        sequence: 3,
        action: NativeTestAction.jobLifecycleUi,
        deadlineMillis: 1000,
        jobLifecycleStep: NativeJobLifecycleUiStep.deleteOffline,
      );
      control.cache.submitJson(effectWire);
      expect(prepared.accepts(control.cache.takeNext()!), isTrue);
      await tester.runAsync(
        () => f.commands.renameJob(
          f.rename('Changed causal head'),
          ownerSession: f.owner,
        ),
      );
      final changed = (await tester.runAsync(() => nameSnapshot(f)))!;
      expect(changed, isNot(state));
      expect(() => check(rawState: changed), throwsA(isA<NativeTestFailure>()));
      await tester.pumpWidget(const SizedBox());
      expect(f.owner.isValid, isTrue);
      expect(
        prepared.isCurrent(
          session: f.owner,
          currentPage: null,
          currentPageEpoch: 7,
          currentLifecycleEpoch: 3,
          lifecycleCurrent: true,
        ),
        isFalse,
      );
      await tester.runAsync(f.enrollment.signOut);
      expect(f.owner.isValid, isFalse);
      expect(
        await tester.runAsync(
          () => f.db.select(f.db.companyJobLifecycles).get(),
        ),
        isEmpty,
      );
    },
  );

  testWidgets(
    'held real Notes Save completes once across the effect deadline',
    (tester) async {
      final f = (await tester.runAsync(NameFixture.create))!;
      addTearDown(f.close);
      final view = (await tester.runAsync(
        () => f.commands.listJobViews(ownerSession: f.owner),
      ))!.single;
      final committed = Completer<void>();
      final release = Completer<void>();
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: CompanyJobDetailsSection(
                key: Key('company-job-details-${view.baseJob.id}'),
                job: view,
                commands: f.commands,
                owner: f.owner,
                available: true,
                onSaved: () async {
                  committed.complete();
                  await release.future;
                },
              ),
            ),
          ),
        ),
      );
      final cache = command_test.Fixture();
      final wire = NativeTestCommand.encodeRequest(
        session: cache.localSession,
        sequence: 1,
        action: NativeTestAction.jobLifecycleUi,
        deadlineMillis: 15000,
        jobLifecycleStep: NativeJobLifecycleUiStep.editNotesOffline,
      );
      cache.cache.submitJson(wire);
      final command = cache.cache.takeNext()!;
      var saves = 0;
      Future<void> activeWait(bool Function() ready) =>
          adapter.waitForJoinNativeCompletion(
            ready: ready,
            elapsedMillis: () => cache.now,
            commandDeadlineMillis: command.deadlineMillis,
            enforceCommandDeadline: true,
            pump: () async {
              await tester.runAsync(
                () => Future<void>.delayed(const Duration(milliseconds: 25)),
              );
              await tester.pump();
              if (committed.isCompleted) cache.now = 15000;
            },
          );
      Future<void> passiveWait(bool Function() ready) =>
          adapter.waitForJoinNativeCompletion(
            ready: ready,
            elapsedMillis: () => cache.now,
            commandDeadlineMillis: command.deadlineMillis,
            pump: () async {
              if (committed.isCompleted && !release.isCompleted) {
                cache.now = 15001;
                expect(
                  cache.cache.submitJson(wire).state,
                  NativeTestCommandState.unknown,
                );
                expect(cache.cache.takeNext(), isNull);
                release.complete();
              }
              await tester.runAsync(
                () => Future<void>.delayed(const Duration(milliseconds: 25)),
              );
              await tester.pump();
            },
          );
      try {
        await adapter.saveJobDetailsThroughNativeUi(
          tester: tester,
          jobId: view.baseJob.id,
          text: {JobDetailField.notes: 'Once across deadline'},
          tap: (target) async {
            if (target.evaluate().single.widget.key ==
                const Key('company-job-save-details')) {
              saves++;
            }
            await native.tap(tester, target);
          },
          waitUntilReady: activeWait,
          waitForCompletion: passiveWait,
          requireBeforeEffect: () => adapter.validateJoinNativeDeadline(
            cache.now,
            command.deadlineMillis,
          ),
        );
        expect(saves, 1);
        final rows = (await tester.runAsync(
          () => f.commands.detailsSyncHoldings(ownerSession: f.owner),
        ))!;
        expect(rows, hasLength(1));
        final after = (await tester.runAsync(
          () => f.commands.listJobViews(ownerSession: f.owner),
        ))!.single;
        expect(after.details.notes.value, 'Once across deadline');
        final reply = cache.cache.complete(
          command,
          const NativeTestCommandResult.effect(),
        );
        expect(cache.cache.submitJson(wire).toJson(), reply.toJson());
        expect(cache.cache.takeNext(), isNull);
        expect(
          () => adapter.validateJoinNativeDeadline(cache.now, 15000),
          throwsA(isA<NativeTestFailure>()),
        );
      } finally {
        if (!release.isCompleted) release.complete();
        await native.ready(
          tester,
          () => find
              .byKey(const Key('company-job-details-notes'))
              .evaluate()
              .isEmpty,
        );
        await tester.pumpWidget(const SizedBox());
      }
    },
  );

  testWidgets(
    'native Delete uses confirmation and retains typed history outside the normal list',
    (tester) async {
      final f = (await tester.runAsync(NameFixture.create))!;
      addTearDown(f.close);
      await native.mount(tester, f);
      final original = await tester.runAsync(
        () => f.db.select(f.db.companyJobs).get(),
      );
      var checks = 0;
      await adapter.saveJobLifecycleThroughNativeUi(
        tester: tester,
        jobId: f.createCommand.jobId,
        choice: JobLifecycleChoice.deleted,
        tap: (target) => native.tap(tester, target),
        waitUntilReady: (ready) => native.ready(tester, ready),
        requireBeforeEffect: () => checks++,
      );
      final views = (await tester.runAsync(
        () => f.commands.listJobViews(ownerSession: f.owner),
      ))!;
      expect(views.single.lifecycle.state, CompanyJobLifecycleState.deleted);
      adapter.assertJobLifecycleNativeViewUi(tester, views);
      expect(checks, 2);
      expect(
        await tester.runAsync(
          () => f.commands.lifecycleSyncHoldings(ownerSession: f.owner),
        ),
        hasLength(1),
      );
      expect(
        await tester.runAsync(() => f.db.select(f.db.companyJobs).get()),
        original,
      );
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'expiry at delete confirmation leaves no signed lifecycle mutation',
    (tester) async {
      final f = (await tester.runAsync(NameFixture.create))!;
      addTearDown(f.close);
      await native.mount(tester, f);
      var checks = 0;
      await expectLater(
        adapter.saveJobLifecycleThroughNativeUi(
          tester: tester,
          jobId: f.createCommand.jobId,
          choice: JobLifecycleChoice.deleted,
          tap: (target) => native.tap(tester, target),
          waitUntilReady: (ready) => native.ready(tester, ready),
          requireBeforeEffect: () {
            if (++checks == 2) adapter.validateJoinNativeDeadline(15000, 15000);
          },
        ),
        throwsA(isA<NativeTestFailure>()),
      );
      expect(
        await tester.runAsync(
          () => f.db.select(f.db.companyJobLifecycles).get(),
        ),
        isEmpty,
      );
      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets(
    'native Keep observes attributed deletion conflict and preserves v2 Notes and creation',
    (tester) async {
      final f = (await tester.runAsync(
        () => HttpOverrides.runWithHttpOverrides(
          () => JoinFixture.create(allowOwnerAdditions: true),
          JoinLoopbackHttpOverrides(),
        ),
      ))!;
      addTearDown(f.closeAndCheckOwnerData);
      final pair = (await tester.runAsync(
        () => HttpOverrides.runWithHttpOverrides(() async {
          await activateFixtureB(f);
          return openSyncPair(f);
        }, JoinLoopbackHttpOverrides()),
      ))!;
      addTearDown(() async {
        await pair.a.closeAndDrain();
        await pair.b.closeAndDrain();
      });
      final ac = CompanyJobCommands(enrollment: f.aEnrollment),
          bc = CompanyJobCommands(enrollment: f.bEnrollment);
      await tester.runAsync(
        () => HttpOverrides.runWithHttpOverrides(() async {
          expect((await pair.a.syncNow()).complete, isTrue);
          final av = (await ac.listJobViews(ownerSession: f.owner)).single;
          final bv = (await bc.listJobViews(ownerSession: pair.ownerB)).single;
          await ac.setJobLifecycle(
            deletion(av, f.owner),
            ownerSession: f.owner,
          );
          await bc.patchJobDetails(
            PatchJobDetails(
              companyId: pair.ownerB.identity.companyId,
              shopId: pair.ownerB.identity.shopId,
              jobId: bv.baseJob.id,
              requestId: const Uuid().v4(),
              creationDigest: bv.creationDigest,
              patch: const JobDetailsPatch(
                notes: SetField('Native retained Notes'),
              ),
              observedHeads: {JobDetailField.notes: []},
              observedLifecycleHeads: [],
            ),
            ownerSession: pair.ownerB,
          );
          expect((await pair.a.syncNow()).complete, isTrue);
          await pair.a.closeAndDrain();
          await pair.b.closeAndDrain();
        }, JoinLoopbackHttpOverrides()),
      );
      final original = await tester.runAsync(
        () => f.aDb.select(f.aDb.companyJobs).get(),
      );
      final before = (await tester.runAsync(
        () => ac.listJobViews(ownerSession: f.owner),
      ))!;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: CompanyJobsPanel(commands: ac, owner: f.owner),
            ),
          ),
        ),
      );
      await native.ready(
        tester,
        () =>
            find
                .byKey(Key('company-job-keep-${before.single.baseJob.id}'))
                .evaluate()
                .length ==
            1,
      );
      adapter.assertJobLifecycleNativeViewUi(tester, before);
      await adapter.saveJobLifecycleThroughNativeUi(
        tester: tester,
        jobId: before.single.baseJob.id,
        choice: JobLifecycleChoice.kept,
        tap: (target) => native.tap(tester, target),
        waitUntilReady: (ready) => native.ready(tester, ready),
        requireBeforeEffect: () {},
      );
      final after = (await tester.runAsync(
        () => ac.listJobViews(ownerSession: f.owner),
      ))!;
      expect(after.single.lifecycle.state, CompanyJobLifecycleState.live);
      expect(after.single.details.notes.value, 'Native retained Notes');
      adapter.assertJobLifecycleNativeViewUi(tester, after);
      final life = (await tester.runAsync(
        () => ac.lifecycleSyncHoldings(ownerSession: f.owner),
      ))!;
      expect(life, hasLength(2));
      final kept = life.singleWhere(
        (r) =>
            SetJobLifecycle.fromOperationBytes(utf8.encode(r.operationBytes))
                .choice ==
            JobLifecycleChoice.kept,
      );
      expect(
        SetJobLifecycle.fromOperationBytes(utf8.encode(kept.operationBytes))
            .observed
            .tagged,
        before.single.lifecycle.context.tagged,
      );
      expect(
        await tester.runAsync(() => f.aDb.select(f.aDb.companyJobs).get()),
        original,
      );
      await tester.pumpWidget(const SizedBox());
    },
  );
}
