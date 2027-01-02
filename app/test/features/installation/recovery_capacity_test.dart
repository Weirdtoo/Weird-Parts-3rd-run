import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:drift/native.dart';
import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/company/company_bootstrap.dart';
import 'package:wired_parts/features/installation/installation_security.dart';
import 'package:wired_parts/features/job_line_commands/job_line_commands.dart';

import '../company/company_job_test_support.dart' show JobTestStore;

String _pin() => Random.secure().nextInt(10000).toString().padLeft(4, '0');
String _id() => const Uuid().v4();

Map<String, dynamic> _record(ProtectedInstallationState state) =>
    jsonDecode(utf8.decode(state.bytes)) as Map<String, dynamic>;

void main() {
  late Directory root;
  late AppDatabase db;
  late JobTestStore store;
  late File source;
  late File destination;
  late String phrase;
  late String pin;
  const namespace = 'synthetic.recovery-capacity';
  InstallationSecurity open() =>
      InstallationSecurity(store: store, namespace: namespace);
  AppDatabase database(String name) =>
      AppDatabase.forTesting(NativeDatabase(File('${root.path}/$name.sqlite')));

  setUp(() {
    root = Directory.systemTemp.createTempSync('recovery-capacity-');
    db = database('target');
    store = JobTestStore();
    source = File('${root.path}/source.wpca');
    destination = File('${root.path}/next.wpca');
    phrase = _id();
    pin = _pin();
  });
  tearDown(() async {
    await db.close();
    await root.delete(recursive: true);
  });

  // Model previously learned floors on a disposable unjoined installation.
  // The real Create flow then encrypts the checkpoint used for recovery.
  Future<void> prepare(Map<String, int> floors) async {
    final origin = database('source');
    final memory = JobTestStore();
    const key = 'synthetic.predecessor';
    final state = InstallationSecurity(store: memory, namespace: key);
    try {
      await state.start(origin);
      final initial = memory.states[key]!;
      final seeded = _record(initial);
      expect(seeded['v'], 1);
      seeded['floors'] = floors;
      await memory.compareAndSwapState(
        key,
        expectedRevision: initial.revision,
        nextRevision: _id(),
        bytes: Uint8List.fromList(utf8.encode(jsonEncode(seeded))),
      );
      await state.start(origin);
      expect(state.knownSecurityFloors, floors);
      await CompanyEnrollment(installation: state, db: origin).create(
        companyName: 'Capacity fixture',
        policy: CompanyContinuityPolicy.localContinuity,
        pin: _pin(),
        recoveryPassphrase: phrase,
        recoveryFile: source,
      );
    } finally {
      await origin.close();
    }
  }

  Future<CompanyIdentity> recover(CompanyEnrollment enrollment) =>
      enrollment.recover(
        policy: CompanyContinuityPolicy.localContinuity,
        sourceFile: source,
        sourcePassphrase: phrase,
        newPin: pin,
        newRecoveryPassphrase: _id(),
        newRecoveryFile: destination,
      );

  test(
    'large recovery seals both Job witnesses and reopens with every floor',
    () async {
      final grants = [_id(), _id(), _id()];
      final delegates = [_id(), _id()];
      final users = [_id(), _id()];
      final history = {
        for (final id in users) 'credential.$id': 3,
        for (final id in users) 'permission.$id': 2,
        for (final id in grants) 'grant.$id': 1,
        for (final id in grants.take(2)) 'revocation.grant.$id': 1,
        for (final id in delegates) 'delegation.$id': 2,
        for (final id in delegates) 'revocation.delegation.$id': 2,
        ':a0': 7,
        'external.${_id()}': 9007199254740991,
      };
      await prepare(history);
      final installation = open();
      await installation.start(db);
      final enrollment = CompanyEnrollment(installation: installation, db: db);
      final identity = await recover(enrollment);
      final expected = installation.knownSecurityFloors;
      for (final entry in history.entries) {
        expect(expected[entry.key], entry.value);
      }
      expect(
        expected.keys.where((key) => key.startsWith('grant.')),
        hasLength(5),
      );
      final idle = store.states[namespace]!;
      expect(_record(idle)['v'], 2);
      final owner = await enrollment.signIn(pin);
      final action = CreateJob(
        companyId: identity.companyId,
        shopId: identity.shopId,
        jobId: _id(),
        requestId: _id(),
        name: 'Durable command',
      );
      final commands = CompanyJobCommands(
        enrollment: enrollment,
        afterCommit: () async {
          store.failNextCommandClear = true;
        },
      );
      await expectLater(
        commands.createJob(action, ownerSession: owner),
        throwsStateError,
      );
      final saved = (await db.select(db.companyJobs).get()).single;
      final held = store.states[namespace]!;
      expect(held.bytes.length, lessThanOrEqualTo(kInstallationStateLimit));
      final record = _record(held);
      expect(record['v'], 3);
      final intent = record['pendingCommand'] as Map;
      expect(intent['before'], hasLength(64));
      expect(intent['after'], hasLength(64));

      await db.close();
      db = database('target');
      // Reject a second spelling of an index even if it denotes the same UUID.
      final compact = record['floors'] as List;
      final indexes = compact[1] as Map<String, dynamic>;
      final key = indexes.keys.firstWhere((k) => k.startsWith('c'));
      compact[1] = {
        for (final entry in indexes.entries)
          (entry.key == key ? 'c0${key.substring(1)}' : entry.key): entry.value,
      };
      final malformed = ProtectedInstallationState(
        _id(),
        Uint8List.fromList(utf8.encode(jsonEncode(record))),
      );
      store.states[namespace] = malformed;
      final refused = open();
      await refused.start(db);
      expect(refused.readiness, InstallationReadiness.needsRecovery);
      expect(store.states[namespace]!.revision, malformed.revision);

      store.states[namespace] = held;
      final cold = open();
      await cold.start(db);
      expect(cold.readiness, InstallationReadiness.ready);
      expect(cold.knownSecurityFloors, expected);
      expect(listEquals(store.states[namespace]!.bytes, idle.bytes), isTrue);
      final reopened = CompanyEnrollment(installation: cold, db: db);
      final retry = await CompanyJobCommands(enrollment: reopened)
          .createJob(action, ownerSession: await reopened.signIn(pin));
      expect(retry.bytes, saved.receiptBytes);
      expect(await db.select(db.companyJobs).get(), hasLength(1));
    },
  );

  test(
    'preflight refuses floors that leave no room for a sealed command',
    () async {
      await prepare({
        for (var i = 0; i < 10; i++) 'external.$i.${_id()}.${_id()}': 1,
      });
      final installation = open();
      await installation.start(db);
      final before = store.states[namespace]!;
      await expectLater(
        recover(CompanyEnrollment(installation: installation, db: db)),
        throwsA(
          isA<CompanyBootstrapRefusal>().having(
            (e) => e.message,
            'capacity reason',
            contains('protected installation capacity'),
          ),
        ),
      );
      expect(store.states.keys, [namespace]);
      expect(store.states[namespace]!.revision, before.revision);
      expect(destination.existsSync(), isFalse);
      expect(await db.select(db.companyAuthorityFacts).get(), isEmpty);
      expect(await db.select(db.companyBootstrapWitnesses).get(), isEmpty);
    },
  );
}
