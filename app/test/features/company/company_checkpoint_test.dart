import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hashes;
import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:uuid/uuid.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/company/company_bootstrap.dart'
    show CompanyBootstrapRefusal;
import 'package:wired_parts/features/installation/installation_security.dart';
import 'package:wired_parts/features/job_line_commands/job_line_commands.dart';

import 'company_job_test_support.dart';
import 'company_join_test.dart' show joinChannels, sqlSnapshot;
import 'company_user_initial_provision_test.dart'
    show initialProvisionPeers, provisionInitialUser;

String _pin() => Random.secure().nextInt(10000).toString().padLeft(4, '0');
String _digest(File file) =>
    hashes.sha256.convert(file.readAsBytesSync()).toString();
int _packageVersion(File file) =>
    ((jsonDecode(file.readAsStringSync()) as Map)['header'] as Map)['v'] as int;

final class _Store implements InstallationSecureStore, RecoveryFilePublisher {
  final delegate = JobTestStore();
  bool corruptNextPublication = false;
  String? loseCheckpointReplyFor;

  @override
  Future<ProtectedInstallationState?> readState(String namespace) =>
      delegate.readState(namespace);

  @override
  Future<String> compareAndSwapState(
    String namespace, {
    required String? expectedRevision,
    required String nextRevision,
    required Uint8List bytes,
  }) async {
    final saved = await delegate.compareAndSwapState(
      namespace,
      expectedRevision: expectedRevision,
      nextRevision: nextRevision,
      bytes: bytes,
    );
    if (namespace == loseCheckpointReplyFor &&
        (jsonDecode(utf8.decode(bytes)) as Map)['checkpoint'] != null) {
      loseCheckpointReplyFor = null;
      throw StateError('Lost reply after checkpoint pointer was saved');
    }
    return saved;
  }

  @override
  Future<void> writeRecoveryFileExclusive(String path, Uint8List bytes) async {
    await delegate.writeRecoveryFileExclusive(path, bytes);
    if (corruptNextPublication) {
      corruptNextPublication = false;
      final file = File(path);
      final written = await file.readAsBytes();
      written[written.length ~/ 2] ^= 1;
      await file.writeAsBytes(written, flush: true);
    }
  }
}

final class _Host {
  _Host(this.file, this.namespace);
  final File file;
  final String namespace;
  final store = _Store();
  late CompanyEnrollment enrollment;
  Future<void>? _closing;
  AppDatabase get db => enrollment.db;
  InstallationSecurity get installation => enrollment.installation;

  Future<void> open() async {
    await _openDatabase();
    addTearDown(close);
  }

  Future<void> _openDatabase() async {
    final database = AppDatabase.forTesting(NativeDatabase(file));
    final security = InstallationSecurity(store: store, namespace: namespace);
    enrollment = CompanyEnrollment(installation: security, db: database);
    await security.start(database);
  }

  Future<void> close() => _closing ??= db.close();

  Future<void> restart() async {
    await close();
    await _openDatabase();
    _closing = null;
  }

  Future<String> snapshot() async {
    final state = {
      'sql': await sqlSnapshot(db),
      'protected': {
        for (final entry in store.delegate.states.entries)
          entry.key: [
            entry.value.revision,
            hashes.sha256.convert(entry.value.bytes).toString(),
          ],
      },
    };
    return hashes.sha256.convert(utf8.encode(jsonEncode(state))).toString();
  }
}

void main() {
  late Directory directory;
  File file(String name) => File(p.join(directory.path, name));
  late _Host issuer;
  late String ownerPin;
  late OwnerSession owner;
  late CompanyIdentity original;
  late File legacy;
  late String legacyPhrase;
  late File first;
  late String firstPhrase;
  late String userId;
  late String readerPin;

  Future<CompanyCheckpoint> current() =>
      issuer.enrollment.currentCheckpoint(owner: owner);

  Future<CompanyCheckpoint> refresh(
    File source,
    String phrase,
    File destination,
    String nextPhrase,
  ) => issuer.enrollment.refreshCheckpoint(
    owner: owner,
    sourceFile: source,
    sourcePassphrase: phrase,
    destination: destination,
    newPassphrase: nextPhrase,
  );

  setUp(() async {
    directory = Directory.systemTemp.createTempSync('company-checkpoint-');
    addTearDown(() => directory.deleteSync(recursive: true));
    issuer = _Host(file('issuer.sqlite'), 'synthetic.checkpoint-issuer');
    await issuer.open();
    legacy = file('original.wpca');
    legacyPhrase = const Uuid().v4();
    first = file('first.wpca');
    firstPhrase = const Uuid().v4();
    ownerPin = _pin();
    original = await issuer.enrollment.create(
      companyName: 'Checkpoint crew',
      policy: CompanyContinuityPolicy.localContinuity,
      pin: ownerPin,
      recoveryPassphrase: legacyPhrase,
      recoveryFile: legacy,
    );
    owner = await issuer.enrollment.signIn(ownerPin);
    final initial = await current();
    expect(initial.version, 0);
    expect(initial.digest, _digest(legacy));
    readerPin = _pin();
    final user = await issuer.enrollment.createRestrictedUser(
      owner: owner,
      requestId: const Uuid().v4(),
      name: 'Checkpoint reader',
      pin: readerPin,
    );
    userId = user.userId;
  });

  test('registered refresh preserves a terminal revocation through cold recovery and rejects stale copies', () async {
    final originalDigest = _digest(legacy);
    expect(_packageVersion(legacy), 1);
    final registered = await refresh(legacy, legacyPhrase, first, firstPhrase);
    expect(registered.version, 1);
    expect(_packageVersion(first), 2);
    expect(registered.digest, _digest(first));
    expect(registered.needsRefresh, isFalse);
    await issuer.enrollment.disableRestrictedUser(
      owner: owner,
      userId: userId,
      requestId: const Uuid().v4(),
    );
    expect((await current()).needsRefresh, isTrue);
    final latest = file('second.wpca');
    final latestPhrase = const Uuid().v4();
    final second = await refresh(first, firstPhrase, latest, latestPhrase);
    expect(second.version, 2);
    expect(_packageVersion(latest), 2);
    expect(second.digest, _digest(latest));
    expect(second.digest, isNot(registered.digest));
    expect(_digest(legacy), originalDigest);
    expect(_digest(first), registered.digest);

    await issuer.restart();
    owner = await issuer.enrollment.signIn(ownerPin);
    final active = await current();
    expect(active.version, 2);
    expect(active.digest, second.digest);
    expect(active.needsRefresh, isFalse);
    final reference = active.reference!;
    expect(reference.length, 192);
    expect(reference.startsWith(active.digest), isTrue);
    expect(reference == second.reference, isTrue);

    final target = _Host(file('target.sqlite'), 'synthetic.checkpoint-target');
    await target.open();
    final targetId = target.installation.identity!.id.value;
    final nextPin = _pin();
    final nextPhrase = const Uuid().v4();
    final output = file('recovered.wpca');
    Future<CompanyIdentity> recover(
      File source,
      String phrase,
      String? expected,
    ) => target.enrollment.recover(
      policy: CompanyContinuityPolicy.localContinuity,
      sourceFile: source,
      sourcePassphrase: phrase,
      expectedCheckpoint: expected,
      newPin: nextPin,
      newRecoveryPassphrase: nextPhrase,
      newRecoveryFile: output,
    );

    final revision = (await target.store.readState(target.namespace))!.revision;
    for (final (source, phrase, expected) in [
      (legacy, legacyPhrase, reference),
      (first, firstPhrase, reference),
      (latest, latestPhrase, null),
      (latest, latestPhrase, active.digest),
      (latest, latestPhrase, registered.reference!),
      (
        latest,
        latestPhrase,
        active.digest + registered.reference!.substring(64),
      ),
    ]) {
      await expectLater(
        recover(source, phrase, expected),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      expect(
        (await target.store.readState(target.namespace))!.revision,
        revision,
      );
      expect(target.store.delegate.states.keys, [target.namespace]);
      expect(
        await target.db.select(target.db.companyAuthorityFacts).get(),
        isEmpty,
      );
      expect(
        await target.db.select(target.db.companyBootstrapWitnesses).get(),
        isEmpty,
      );
      expect(output.existsSync(), isFalse);
    }

    final restored = await recover(latest, latestPhrase, reference);
    expect(restored.companyId, original.companyId);
    expect(restored.shopId, original.shopId);
    expect(restored.userId, original.userId);
    expect(restored.deviceId, isNot(original.deviceId));
    final terminal = 'revocation.user.$userId';
    expect(target.installation.knownSecurityFloors[terminal], 1);
    final digest = _digest(output);
    await target.restart();
    expect(await target.enrollment.readStatus(), CompanyBootstrapStatus.active);
    expect(target.installation.identity!.id.value, targetId);
    expect(target.installation.knownSecurityFloors[terminal], 1);
    expect(target.enrollment.currentCompanySession, isNull);
    final repeated = await recover(latest, latestPhrase, reference);
    expect(repeated.packageId, restored.packageId);
    expect(repeated.deviceId, restored.deviceId);
    expect(_digest(output), digest);
    expect(_digest(latest), active.digest);
    expect(target.installation.knownSecurityFloors[terminal], 1);
    expect(
      await target.db.select(target.db.companyAuthorityFacts).get(),
      hasLength(2),
    );
    final witness = await target.db
        .select(target.db.companyBootstrapWitnesses)
        .getSingle();
    expect(witness.packageDigest, digest);
    expect((await target.enrollment.signIn(nextPin)).isValid, isTrue);
  });

  test(
    'lost checkpoint CAS reply commits one registration across restart',
    () async {
      issuer.store.loseCheckpointReplyFor = companyCustodyNamespace(
        issuer.namespace,
      );
      final saved = await refresh(legacy, legacyPhrase, first, firstPhrase);
      expect(issuer.store.loseCheckpointReplyFor, isNull);
      expect(saved.version, 1);
      expect(saved.digest, _digest(first));
      await issuer.restart();
      owner = await issuer.enrollment.signIn(ownerPin);
      final cold = await current();
      expect(cold.version, 1);
      expect(cold.digest, saved.digest);
      expect(cold.reference! == saved.reference, isTrue);
      expect(cold.needsRefresh, isFalse);
    },
  );

  for (final rollback in [
    'legacy custody',
    'prior custody',
    'prior SQL head',
  ]) {
    test('one-sided checkpoint rollback holds on restart: $rollback', () async {
      const headKey = 'company_checkpoint_head_v1';
      final key = companyCustodyNamespace(issuer.namespace);
      final states = issuer.store.delegate.states;
      final originalCustody = states[key]!;
      final registered = await refresh(
        legacy,
        legacyPhrase,
        first,
        firstPhrase,
      );
      final priorCustody = states[key]!;
      final priorHead = (await issuer.db.settingsDao.getSetting(headKey))!;
      final second = file('second.wpca');
      final latest = await refresh(
        first,
        firstPhrase,
        second,
        const Uuid().v4(),
      );
      final currentHead = (await issuer.db.settingsDao.getSetting(headKey))!;
      expect(latest.version, 2);
      expect(currentHead, isNot(priorHead));
      expect((await current()).digest, latest.digest);
      await issuer.enrollment.signOut();

      if (rollback == 'prior SQL head') {
        await issuer.db.settingsDao.setSetting(headKey, priorHead);
      } else {
        states[key] = rollback == 'legacy custody'
            ? originalCustody
            : priorCustody;
      }
      final revision = states[key]!.revision;
      await issuer.restart();
      expect(
        await issuer.enrollment.readStatus(),
        CompanyBootstrapStatus.needsRecovery,
      );
      await expectLater(
        issuer.enrollment.signIn(ownerPin),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      expect(issuer.enrollment.currentCompanySession, isNull);
      expect(states[key]!.revision, revision);
      expect(
        await issuer.db.settingsDao.getSetting(headKey),
        rollback == 'prior SQL head' ? priorHead : currentHead,
      );
      expect(_digest(first), registered.digest);
      expect(_digest(second), latest.digest);
    });
  }

  Future<_Host> joinedReader(String id, String pin) async {
    final member = _Host(file('member.sqlite'), 'synthetic.checkpoint-member');
    await member.open();
    final (receiving, sending) = await joinChannels();
    final source = CompanyJoin(enrollment: issuer.enrollment);
    final recipient = CompanyJoin(enrollment: member.enrollment);
    try {
      final request = await source.receiveJoinRequest(
        sending,
        await recipient.beginJoin(receiving),
      );
      final provision = await source.approveJoin(
        sending,
        request,
        ownerSession: owner,
      );
      await recipient.acceptProvision(
        await recipient.receiveProvision(receiving, provision),
      );
      await source.acknowledgeJoin(
        sending,
        await recipient.activationAcknowledgment(receiving),
        ownerSession: owner,
      );
    } finally {
      receiving.close();
      sending.close();
    }
    await member.enrollment.signIn(ownerPin);
    await provisionInitialUser(issuer.enrollment, member.enrollment, id);
    await member.enrollment.signInUser(id, pin);
    return member;
  }

  test('first over-capacity refresh leaves the last verified package selected and stale', () async {
    final pin = _pin();
    final delegate = await issuer.enrollment.createRestrictedUser(
      owner: owner,
      requestId: const Uuid().v4(),
      name: 'Delegated administrator',
      pin: pin,
    );
    final member = await joinedReader(delegate.userId, pin);
    final peers = await initialProvisionPeers(
      issuer.enrollment,
      member.enrollment,
    );
    var previous = legacy;
    var phrase = legacyPhrase;
    final good = <String>[];
    var refused = false;
    try {
      for (var index = 0; index < 22; index++) {
        final grant = await issuer.enrollment.issueDisableGrant(
          owner: owner,
          peer: peers.a,
          delegateUserId: delegate.userId,
          targetUserId: userId,
        );
        final destination = file('grant-$index.wpca');
        final next = const Uuid().v4();
        final prior = await current();
        final sql = await issuer.db.settingsDao.getSetting(
          'company_checkpoint_head_v1',
        );
        final slot = companyCustodyNamespace(issuer.namespace);
        final revision = issuer.store.delegate.states[slot]!.revision;
        expect(prior.needsRefresh, isTrue);
        try {
          final result = await refresh(previous, phrase, destination, next);
          expect(result.needsRefresh, isFalse);
          expect(result.reference, hasLength(192));
          good.add(result.reference!);
          previous = destination;
          phrase = next;
        } on CompanyBootstrapRefusal catch (error) {
          expect(error.message, contains('capacity'));
          expect(good, isNotEmpty);
          expect(destination.existsSync(), isFalse);
          expect(_digest(previous), prior.digest);
          expect(good.last, startsWith(prior.digest));
          expect(issuer.store.delegate.states[slot]!.revision, revision);
          expect(
            await issuer.db.settingsDao.getSetting(
              'company_checkpoint_head_v1',
            ),
            sql,
          );
          final after = await current();
          expect(after.version, prior.version);
          expect(after.digest, prior.digest);
          expect(after.needsRefresh, isTrue);
          expect(after.reference, isNull);
          refused = true;
          break;
        }
        await issuer.enrollment.revokeDisableGrant(owner: owner, grant: grant);
      }
    } finally {
      await peers.ac.dispose();
      await peers.bc.dispose();
    }
    expect(refused, isTrue);
    await issuer.restart();
    owner = await issuer.enrollment.signIn(ownerPin);
    final retained = await current();
    expect(retained.digest, _digest(previous));
    expect(retained.version, good.length);
    expect(retained.needsRefresh, isTrue);
    expect(retained.reference, isNull);
  }, timeout: const Timeout(Duration(minutes: 8)));

  test('replacing a revoked delegation preserves both floors in a clean cold checkpoint', () async {
    final delegatePin = _pin();
    final delegate = await issuer.enrollment.createRestrictedUser(
      owner: owner,
      requestId: const Uuid().v4(),
      name: 'Checkpoint delegate',
      pin: delegatePin,
    );
    final member = await joinedReader(delegate.userId, delegatePin);
    final peers = await initialProvisionPeers(
      issuer.enrollment,
      member.enrollment,
    );
    Future<CompanyAdminGrant> issue() => issuer.enrollment.issueDisableGrant(
      owner: owner,
      peer: peers.a,
      delegateUserId: delegate.userId,
      targetUserId: userId,
    );
    late CompanyAdminGrant a, b;
    try {
      a = await issue();
      final saved = await refresh(legacy, legacyPhrase, first, firstPhrase);
      expect(saved.needsRefresh, isFalse);
      await issuer.enrollment.revokeDisableGrant(owner: owner, grant: a);
      b = await issue();
      expect(b.id, isNot(a.id));
      expect(b.version, greaterThan(a.version));
      expect((await current()).needsRefresh, isTrue);
    } finally {
      await peers.ac.dispose();
      await peers.bc.dispose();
    }
    final second = file('second.wpca');
    final phrase = const Uuid().v4();
    final latest = await refresh(first, firstPhrase, second, phrase);
    expect(latest.version, 2);
    expect(latest.needsRefresh, isFalse);
    await issuer.restart();
    owner = await issuer.enrollment.signIn(ownerPin);
    final cold = await current();
    expect(cold.digest, latest.digest);
    expect(cold.needsRefresh, isFalse);
    expect(
      (await issuer.enrollment.currentDisableGrant(owner: owner))!.id,
      b.id,
    );

    Future<(_Host, OwnerSession)> recoverCold(
      String label, {
      CompanyRecoveryFork? fork,
      String? selection,
    }) async {
      final target = _Host(
        file('$label.sqlite'),
        'synthetic.checkpoint-$label',
      );
      await target.open();
      final pin = _pin();
      final restored = await target.enrollment.recover(
        policy: CompanyContinuityPolicy.localContinuity,
        sourceFile: second,
        sourcePassphrase: phrase,
        expectedCheckpoint: cold.reference!,
        newPin: pin,
        newRecoveryPassphrase: const Uuid().v4(),
        newRecoveryFile: file('$label.wpca'),
        fork: fork,
        selectedHead: selection,
      );
      await target.restart();
      expect(
        await target.enrollment.readStatus(),
        CompanyBootstrapStatus.active,
      );
      expect(target.enrollment.currentCompanySession, isNull);
      final floors = target.installation.knownSecurityFloors;
      for (final grant in [a, b]) {
        expect(floors['delegation.${grant.id}'], grant.version);
        expect(floors['revocation.delegation.${grant.id}'], grant.version);
      }
      final signedIn = await target.enrollment.signIn(pin);
      expect(signedIn.identity.companyId, original.companyId);
      expect(signedIn.identity.shopId, original.shopId);
      expect(signedIn.identity.userId, original.userId);
      expect(signedIn.identity.deviceId, restored.deviceId);
      expect(signedIn.identity.isAuthorityOwner, isTrue);
      expect(signedIn.authorityNotice.version, fork == null ? 2 : 3);
      expect(
        await target.enrollment.currentDisableGrant(owner: signedIn),
        isNull,
      );
      return (target, signedIn);
    }

    Future<void> createOneJob(_Host host, OwnerSession actor) async {
      final commands = CompanyJobCommands(enrollment: host.enrollment);
      expect(await commands.listJobs(ownerSession: actor), isEmpty);
      final action = CreateJob(
        companyId: original.companyId,
        shopId: original.shopId,
        jobId: const Uuid().v4(),
        requestId: const Uuid().v4(),
        name: 'Recovered Owner Job',
      );
      await commands.createJob(action, ownerSession: actor);
      final jobs = await commands.listJobs(ownerSession: actor);
      expect(jobs.single.id, action.jobId);
      expect(jobs.single.name, action.name);
      final row = await host.db.select(host.db.companyJobs).getSingle();
      final body = jsonDecode(row.operationBytes)['body'] as Map;
      expect(body['job'], action.jobId);
      expect(body['user'], actor.identity.userId);
      expect(body['device'], actor.identity.deviceId);
    }

    final (target, targetOwner) = await recoverCold('target');
    await createOneJob(target, targetOwner);
    final head = await target.enrollment.exportAuthorityHead(
      owner: targetOwner,
    );
    final (sibling, siblingOwner) = await recoverCold('sibling');
    final other = await sibling.enrollment.exportAuthorityHead(
      owner: siblingOwner,
    );
    expect(other.commitment, isNot(head.commitment));
    expect(
      await issuer.enrollment.observeAuthorityHead(signedHead: head.bytes),
      isFalse,
    );
    expect(
      await issuer.enrollment.observeAuthorityHead(signedHead: other.bytes),
      isTrue,
    );
    expect(owner.isValid, isFalse);
    await issuer.restart();
    expect(
      await issuer.enrollment.readStatus(),
      CompanyBootstrapStatus.needsRecovery,
    );
    final fork = (await issuer.enrollment.pendingAuthorityFork())!;
    expect(fork.heads, unorderedEquals([head.commitment, other.commitment]));
    final (resolved, resolvedOwner) = await recoverCold(
      'resolved',
      fork: fork,
      selection: head.commitment,
    );
    await createOneJob(resolved, resolvedOwner);
    expect(_digest(second), cold.digest);
  }, timeout: const Timeout(Duration(minutes: 3)));

  test('a restricted survivor cannot replace a lost Owner and missing recovery package', () async {
    final member = await joinedReader(userId, readerPin);
    final priorDigest = _digest(legacy);
    await issuer.enrollment.signOut();
    await issuer.close();
    expect(owner.isValid, isFalse);

    // The issuer and its archive are offline. Only the enrolled member
    // and a new installation are available to the surviving user.
    await member.restart();
    final reader = await member.enrollment.signInUser(userId, readerPin);
    expect(reader, isA<RestrictedUserSession>());
    expect(reader.identity.userId, userId);
    expect(member.enrollment.currentSession, isNull);
    final missing = file('missing.wpca');
    final destination = file('replacement.wpca');
    final target = _Host(file('target.sqlite'), 'synthetic.checkpoint-target');
    await target.open();
    final beforeMember = await member.snapshot();
    final beforeTarget = await target.snapshot();
    final noOwner = throwsA(
      isA<CompanyBootstrapRefusal>().having(
        (e) => e.message,
        'reason',
        'Current authority owner sign-in required',
      ),
    );
    await expectLater(
      member.enrollment.createRestrictedUser(
        owner: owner,
        requestId: const Uuid().v4(),
        name: 'Unavailable administrator',
        pin: _pin(),
      ),
      noOwner,
    );
    await expectLater(
      member.enrollment.currentCheckpoint(owner: owner),
      noOwner,
    );
    await expectLater(
      member.enrollment.refreshCheckpoint(
        owner: owner,
        sourceFile: missing,
        sourcePassphrase: legacyPhrase,
        destination: destination,
        newPassphrase: const Uuid().v4(),
      ),
      noOwner,
    );
    expect(member.enrollment.currentCompanySession, same(reader));
    expect(await member.snapshot(), beforeMember);

    await expectLater(
      target.enrollment.recover(
        policy: CompanyContinuityPolicy.localContinuity,
        sourceFile: missing,
        sourcePassphrase: legacyPhrase,
        expectedCheckpoint: priorDigest,
        newPin: _pin(),
        newRecoveryPassphrase: const Uuid().v4(),
        newRecoveryFile: destination,
      ),
      throwsA(
        anyOf(isA<FileSystemException>(), isA<CompanyBootstrapRefusal>()),
      ),
    );
    expect(
      await target.enrollment.readStatus(),
      CompanyBootstrapStatus.unjoined,
    );
    expect(target.enrollment.currentCompanySession, isNull);
    expect(await target.snapshot(), beforeTarget);
    expect(missing.existsSync(), isFalse);
    expect(destination.existsSync(), isFalse);
    expect(_digest(legacy), priorDigest);
  }, timeout: const Timeout(Duration(minutes: 2)));

  test(
    'failed publication leaves the registered checkpoint usable after restart',
    () async {
      final registered = await refresh(
        legacy,
        legacyPhrase,
        first,
        firstPhrase,
      );
      await issuer.enrollment.disableRestrictedUser(
        owner: owner,
        userId: userId,
        requestId: const Uuid().v4(),
      );
      final nextPhrase = const Uuid().v4();
      final destination = file('next.wpca');
      final occupied = file('occupied.wpca')..writeAsStringSync('occupied');
      final refused = throwsA(isA<CompanyBootstrapRefusal>());
      await expectLater(
        refresh(first, const Uuid().v4(), destination, nextPhrase),
        refused,
      );
      await expectLater(
        refresh(legacy, legacyPhrase, destination, nextPhrase),
        refused,
      );
      expect(destination.existsSync(), isFalse);
      await expectLater(
        refresh(first, firstPhrase, first, nextPhrase),
        refused,
      );
      await expectLater(
        refresh(first, firstPhrase, occupied, nextPhrase),
        refused,
      );
      expect(occupied.readAsStringSync(), 'occupied');
      expect(_digest(first), registered.digest);

      issuer.store.corruptNextPublication = true;
      await expectLater(
        refresh(first, firstPhrase, destination, nextPhrase),
        refused,
      );
      expect(issuer.store.corruptNextPublication, isFalse);
      expect(destination.existsSync(), isTrue);
      await issuer.restart();
      owner = await issuer.enrollment.signIn(ownerPin);
      final active = await current();
      expect(active.version, 1);
      expect(active.digest, registered.digest);
      expect(active.needsRefresh, isTrue);
      final retry = file('retry.wpca');
      final updated = await refresh(first, firstPhrase, retry, nextPhrase);
      expect(updated.version, 2);
      expect(updated.digest, _digest(retry));
      expect(updated.needsRefresh, isFalse);
      expect(_digest(first), registered.digest);
      expect((await current()).digest, updated.digest);
    },
  );
}
