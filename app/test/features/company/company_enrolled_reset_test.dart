import 'dart:convert';
import 'dart:io';

import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/company/company_bootstrap.dart'
    show CompanyBootstrapRefusal;
import 'package:wired_parts/features/installation/installation_security.dart';
import 'package:wired_parts/features/job_line_commands/job_line_commands.dart';

import 'company_created_job_sync_test.dart' show openSyncPair;
import 'company_join_test.dart'
    show
        JoinFixture,
        JoinActivationStore,
        activateFixtureB,
        advanceJoinFloor,
        enrollAdditionalFixtureC,
        joinChannels,
        signInJoinOwner;

AppDatabase _open(File file) => AppDatabase.forTesting(NativeDatabase(file));

final class _ResetRun {
  _ResetRun(this.f)
    : issuer = f.aEnrollment,
      destination = _open(File('${f.root.path}/replacement.sqlite'));

  final JoinFixture f;
  CompanyEnrollment issuer;
  AppDatabase destination;

  EnrolledReset get reset => EnrolledReset(
    issuer: issuer,
    retired: f.bEnrollment,
    destination: destination,
  );

  static Future<_ResetRun> create({bool allowOwnerAdditions = false}) async {
    final f = await JoinFixture.create(
      allowOwnerAdditions: allowOwnerAdditions,
    );
    await activateFixtureB(f, acknowledge: true);
    final run = _ResetRun(f);
    addTearDown(() async {
      if (!identical(run.issuer, f.aEnrollment)) await run.issuer.db.close();
      await run.destination.close();
    });
    return run;
  }

  Future<void> reopenIssuer() async {
    await issuer.signOut();
    if (identical(issuer, f.aEnrollment)) {
      await f.closeIssuerAndCheckOwnerData();
    } else {
      await issuer.db.close();
    }
    final db = _open(File('${f.root.path}/a.sqlite'));
    final installation = InstallationSecurity(
      store: f.aStore,
      namespace: f.a.namespace,
    );
    issuer = CompanyEnrollment(installation: installation, db: db);
    await installation.start(db);
    final owner = await signInJoinOwner(issuer);
    expect(owner.identity.deviceId, f.owner.identity.deviceId);
  }

  Future<CompanyEnrollment> reopenRecipient(
    CompanyEnrollment prior, {
    bool checkCopiedStore = false,
  }) async {
    await prior.signOut();
    await destination.close();
    final path = File('${f.root.path}/replacement.sqlite');
    if (checkCopiedStore) {
      final copy = _open(await path.copy('${f.root.path}/copy.sqlite'));
      try {
        final other = InstallationSecurity(
          store: prior.installation.store,
          namespace: prior.installation.namespace,
        );
        await other.start(copy);
        expect(other.canUseCompanyOperations, isFalse);
        final copied = CompanyEnrollment(installation: other, db: copy);
        expect(await copied.readStatus(), CompanyBootstrapStatus.needsRecovery);
      } finally {
        await copy.close();
      }
    }
    destination = _open(path);
    final installation = InstallationSecurity(
      store: prior.installation.store,
      namespace: prior.installation.namespace,
    );
    await installation.start(destination);
    final original = prior.installation.identity!;
    expect(installation.identity!.id.value, original.id.value);
    expect(installation.identity!.generation.value, original.generation.value);
    expect(installation.identity!.publicKey, original.publicKey);
    expect(
      installation.receivingStoreGeneration!.value,
      prior.installation.receivingStoreGeneration!.value,
    );
    return CompanyEnrollment(installation: installation, db: destination);
  }

  Future<void> stage(
    CompanyEnrollment next, {
    Future<void> Function()? beforeGrant,
    Future<void> Function()? beforeConsent,
    Future<void> Function()? afterConsent,
    Future<void> Function()? afterGrant,
  }) async {
    final (recipientChannel, issuerChannel) = await joinChannels();
    final approver = CompanyJoin(
      enrollment: issuer,
      beforeCommit: beforeGrant,
      afterCommit: afterGrant,
    );
    final recipient = CompanyJoin(
      enrollment: next,
      beforeCommit: beforeConsent,
      afterCommit: afterConsent,
    );
    final request = await approver.receiveJoinRequest(
      issuerChannel,
      await recipient.beginJoin(recipientChannel),
    );
    final provision = await approver.approveJoin(
      issuerChannel,
      request,
      ownerSession: issuer.currentSession!,
    );
    final preview = await recipient.receiveProvision(
      recipientChannel,
      provision,
    );
    await expectLater(
      recipient.acceptProvision(preview),
      throwsA(isA<CompanyBootstrapRefusal>()),
    );
    await recipient.stageRejoin(preview);
  }

  Future<void> complete({Future<void> Function()? afterAck}) async {
    final (recipientChannel, issuerChannel) = await joinChannels();
    await reset.complete(
      issuer.currentSession!,
      issuerChannel,
      recipientChannel,
      afterCommit: afterAck,
    );
  }

  Future<CompanyJoinRequest> requestForReplacement(
    CompanyEnrollment next,
  ) async {
    final rows = await issuer.db.select(issuer.db.companyJoinRequests).get();
    return rows.singleWhere(
      (r) => r.recipientInstallation == next.installation.identity!.id.value,
    );
  }

  Future<CompanyJoinRequest> requestFor(CompanyEnrollment next) async {
    final identity = next.installation.identity!;
    final rows = await issuer.db.select(issuer.db.companyJoinRequests).get();
    expect(rows, hasLength(2));
    final request = rows.singleWhere(
      (row) => row.recipientInstallation == identity.id.value,
    );
    expect(request.recipientGeneration, identity.generation.value);
    return request;
  }

  Future<String> retiredGrant() async {
    final db = f.bDb;
    return (await db.select(db.companyMembershipCertificates).get())
        .single
        .grantId;
  }

  Future<List<CompanyJoinEvent>> acknowledgments(
    CompanyJoinRequest request,
  ) async {
    final events = await issuer.db.select(issuer.db.companyJoinEvents).get();
    return events
        .where(
          (event) =>
              event.requestId == request.requestId && event.kind == 'ack',
        )
        .toList();
  }

  Future<CompanyMembershipCertificate> grantFor(
    CompanyJoinRequest request,
  ) async {
    final db = issuer.db;
    final rows = await db.select(db.companyMembershipCertificates).get();
    expect(rows, hasLength(2));
    return rows.singleWhere(
      (row) => row.proofCommitment == request.certificateCommitment,
    );
  }
}

Future<void> _expectLocked(
  CompanyEnrollment next,
  CompanyBootstrapStatus status,
) async {
  expect(await next.readStatus(), status);
  expect(next.installation.canUseCompanyOperations, isFalse);
  if (status == CompanyBootstrapStatus.pendingJoin) {
    await expectLater(
      next.readIdentity(),
      throwsA(isA<CompanyBootstrapRefusal>()),
    );
  } else {
    expect(await next.readIdentity(), isNull);
  }
  await expectLater(
    signInJoinOwner(next),
    throwsA(isA<CompanyBootstrapRefusal>()),
  );
  expect(next.currentCompanySession, isNull);
}

Future<void> _expectActive(
  CompanyEnrollment next,
  CompanyIdentity previous,
  CompanyMembershipCertificate expected,
  String oldGrant,
) async {
  await next.installation.reconcile(next.db);
  expect(await next.readStatus(), CompanyBootstrapStatus.active);
  final owner = await signInJoinOwner(next);
  expect(owner.identity.companyId, previous.companyId);
  expect(owner.identity.shopId, previous.shopId);
  expect(owner.identity.userId, previous.userId);
  expect(owner.identity.deviceId, isNot(previous.deviceId));
  expect(owner.identity.isAuthorityOwner, isFalse);
  expect(
    next.installation.knownSecurityFloors['revocation.grant.$oldGrant'],
    greaterThan(0),
  );
  final db = next.db;
  final local = await db.select(db.companyMembershipCertificates).get();
  expect(local.single.proofBytes, expected.proofBytes);
  expect(local.single.grantId, expected.grantId);
  expect(local.single.grantId, isNot(oldGrant));
  expect(await db.select(db.companyJobs).get(), isEmpty);
  expect(
    await CompanyJobCommands(enrollment: next).listJobs(ownerSession: owner),
    isEmpty,
  );
}

void main() {
  test(
    'an abandoned reservation can be cancelled only before the fence',
    () async {
      final run = await _ResetRun.create();
      final f = run.f;
      final refusal = throwsA(isA<CompanyBootstrapRefusal>());
      final signedIn = await signInJoinOwner(f.bEnrollment);
      final other = await enrollAdditionalFixtureC(f);
      final (rc, ic) = await joinChannels();
      await CompanyJoin(enrollment: run.issuer).acknowledgeJoin(
        ic,
        await CompanyJoin(enrollment: other).activationAcknowledgment(rc),
        ownerSession: f.owner,
      );
      var journalInterruptions = 0;
      final abandon = EnrolledReset(
        issuer: run.issuer,
        retired: f.bEnrollment,
        destination: run.destination,
        afterStep: (step) async {
          if (step == EnrolledResetStep.journal) {
            journalInterruptions++;
            await f.bEnrollment.signOut();
          }
        },
      );
      await expectLater(abandon.fence(signedIn, issuerOwner: f.owner), refusal);
      expect(journalInterruptions, 1);
      expect(f.aStore.states['${f.a.namespace}.reserve'], isNull);
      final owner = await signInJoinOwner(f.bEnrollment);
      final stop = StateError('refused fence');
      f.bStore.beforeWrite = (slot) {
        if (slot == f.b.namespace) throw stop;
      };
      await expectLater(
        run.reset.fence(owner, issuerOwner: f.owner),
        throwsA(same(stop)),
      );
      f.bStore.beforeWrite = null;
      expect(owner.isValid, isTrue);
      final draft = f.aStore.states['${f.a.namespace}.reserve']!.revision;
      // A second interruption between journal and reservation must leave
      // the first signed request usable for cancellation on cold restart.
      await expectLater(abandon.fence(owner, issuerOwner: f.owner), refusal);
      expect(journalInterruptions, 2);
      expect(f.aStore.states['${f.a.namespace}.reserve']!.revision, draft);
      await f.reopenB();
      await run.reopenIssuer();
      final fresh = await signInJoinOwner(f.bEnrollment);
      final a = run.issuer.currentSession!;
      await run.reset.cancelReservation(fresh, issuerOwner: a);
      expect(
        f.aStore.states['${f.a.namespace}.reserve']!.revision,
        isNot(draft),
      );
      expect(f.b.canUseCompanyOperations, isTrue);
      await expectLater(run.reset.retire(a), refusal);
      final thirdDb = _open(File('${f.root.path}/other-replacement.sqlite'));
      addTearDown(thirdDb.close);
      final third = EnrolledReset(
        issuer: run.issuer,
        retired: other,
        destination: thirdDb,
      );
      final thirdOwner = await signInJoinOwner(other);
      final otherStore = other.installation.store as JoinActivationStore;
      otherStore.beforeWrite = (slot) {
        if (slot == other.installation.namespace) throw stop;
      };
      await expectLater(
        third.fence(thirdOwner, issuerOwner: a),
        throwsA(same(stop)),
      );
      otherStore.beforeWrite = null;
      await third.cancelReservation(thirdOwner, issuerOwner: a);
      expect(thirdOwner.isValid, isTrue);
      expect(
        run.issuer.installation.knownSecurityFloors.keys.where(
          (key) => key.startsWith('retirement.'),
        ),
        isEmpty,
      );
      await run.reset.fence(fresh, issuerOwner: a);
      await expectLater(
        run.reset.cancelReservation(fresh, issuerOwner: a),
        refusal,
      );
      expect(f.b.canUseCompanyOperations, isFalse);
      await run.reset.retire(a);
      expect(
        (await run.reset.replacement()).installation.identity!.id.value,
        isNot(f.b.identity!.id.value),
      );
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
  test(
    'a later issuer revocation prevents a staged grant from activating',
    () async {
      final run = await _ResetRun.create();
      final f = run.f;
      final original = await signInJoinOwner(f.bEnrollment);
      await run.reset.fence(original, issuerOwner: f.owner);
      await run.reset.retire(f.owner);
      await signInJoinOwner(run.issuer);
      var next = await run.reset.replacement();
      await expectLater(
        next.create(
          companyName: 'No self-enrollment',
          policy: CompanyContinuityPolicy.localContinuity,
          pin: '0000',
          recoveryPassphrase: 'isolated synthetic recovery example',
          recoveryFile: File('${f.root.path}/forbidden.wpca'),
        ),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      await run.stage(next);
      final request = await run.requestFor(next);
      final grant = await run.grantFor(request);
      await advanceJoinFloor(
        f.aStore,
        f.a.namespace,
        'revocation.grant.${grant.grantId}',
        1,
      );
      await run.reopenIssuer();
      await expectLater(
        run.complete(),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      expect(await run.acknowledgments(request), isEmpty);
      next = await run.reopenRecipient(next);
      await _expectLocked(next, CompanyBootstrapStatus.pendingJoin);
      expect(await run.grantFor(request), grant);
    },
  );
  test('retired author stays fenced until and after rejoin', () async {
    final run = await _ResetRun.create();
    final f = run.f;
    final original = f.b.identity!;
    final storeGeneration = f.b.receivingStoreGeneration!.value;
    final oldGrant = await run.retiredGrant();
    final member = await signInJoinOwner(f.bEnrollment);
    final jobs = CompanyJobCommands(enrollment: f.bEnrollment);
    await jobs.createJob(
      CreateJob(
        companyId: member.identity.companyId,
        shopId: member.identity.shopId,
        jobId: const Uuid().v4(),
        requestId: const Uuid().v4(),
        name: 'Unsynced work before retirement',
      ),
      ownerSession: member,
    );
    final pending = (await f.bDb.select(f.bDb.companyJobs).get()).single;
    expect(pending.outgoing, isTrue);
    final (oldRecipient, oldIssuer) = await joinChannels();
    final oldAck = await CompanyJoin(enrollment: f.bEnrollment)
        .activationAcknowledgment(oldRecipient);

    await run.reset.fence(member, issuerOwner: run.issuer.currentSession!);
    expect(member.isValid, isFalse);
    await expectLater(jobs.listJobs(ownerSession: member), throwsStateError);
    await run.reset.retire(f.owner);
    final authority = await signInJoinOwner(run.issuer);
    expect(
      run.issuer.installation.knownSecurityFloors['revocation.grant.$oldGrant'],
      greaterThan(0),
    );
    final archive = await run.reset.openArchive(authority);
    expect(archive, isNotEmpty);
    await expectLater(
      CompanyJoin(enrollment: run.issuer)
          .acknowledgeJoin(oldIssuer, oldAck, ownerSession: authority),
      throwsA(isA<CompanyBootstrapRefusal>()),
    );
    final next = await run.reset.replacement();
    final fresh = next.installation.identity!;
    expect(fresh.id.value, isNot(original.id.value));
    expect(fresh.generation.value, isNot(original.generation.value));
    expect(fresh.publicKey, isNot(equals(original.publicKey)));
    // Isolate each public identity field. A rejected old ACK or mismatched
    // reservation alone would not prove the issuer checked the retired key.
    final trust = (await run.issuer.installation.readCompanyTrust(f.aDb))!;
    final floors = run.issuer.installation.knownSecurityFloors;
    final recipient = {
      'installation': fresh.id.value,
      'generation': fresh.generation.value,
      'key': base64Encode(fresh.publicKey),
    };
    await requireUnretiredJoinIdentity(f.aDb, trust, floors, recipient);
    for (final prior in {
      'installation': original.id.value,
      'generation': original.generation.value,
      'key': base64Encode(original.publicKey),
    }.entries) {
      await expectLater(
        requireUnretiredJoinIdentity(f.aDb, trust, floors, {
          ...recipient,
          prior.key: prior.value,
        }),
        throwsA(isA<CompanyBootstrapRefusal>()),
        reason: 'Retired ${prior.key} alone must prevent re-enrollment',
      );
    }
    expect(
      next.installation.receivingStoreGeneration!.value,
      isNot(storeGeneration),
    );
    await _expectLocked(next, CompanyBootstrapStatus.unjoined);

    await run.issuer.signOut();
    await signInJoinOwner(run.issuer);
    final (rc, ic) = await joinChannels();
    final join = CompanyJoin(enrollment: run.issuer);
    final request = await join.receiveJoinRequest(
      ic,
      await CompanyJoin(enrollment: next).beginJoin(rc),
    );
    await expectLater(
      join.approveJoin(ic, request, ownerSession: authority),
      throwsStateError,
    );
    // The issuer's current Owner handle cannot authorize the replacement
    // enrollment to issue its own grant, even for its real signed request.
    await expectLater(
      CompanyJoin(enrollment: next)
          .approveJoin(ic, request, ownerSession: run.issuer.currentSession!),
      throwsA(isA<CompanyBootstrapRefusal>()),
    );
    expect(
      await next.db.select(next.db.companyMembershipCertificates).get(),
      isEmpty,
    );
    expect(
      await f.aDb.select(f.aDb.companyMembershipCertificates).get(),
      hasLength(1),
    );

    await run.stage(next);
    final approved = await run.requestFor(next);
    final granted = await run.grantFor(approved);
    expect(await run.acknowledgments(approved), isEmpty);
    await _expectLocked(next, CompanyBootstrapStatus.pendingJoin);
    final (ackRecipient, ackIssuer) = await joinChannels();
    final stale = run.issuer.currentSession!;
    await run.issuer.signOut();
    await signInJoinOwner(run.issuer);
    await expectLater(
      run.reset.complete(stale, ackIssuer, ackRecipient),
      throwsStateError,
    );
    expect(await run.acknowledgments(approved), isEmpty);
    await _expectLocked(next, CompanyBootstrapStatus.pendingJoin);
    await run.complete();
    expect((await run.acknowledgments(approved)).single.ordinal, 9);
    await _expectActive(next, member.identity, granted, oldGrant);
    await f.reopenB();
    expect(f.b.canUseCompanyOperations, isFalse);
    expect(await f.bDb.select(f.bDb.companyJobs).get(), [pending]);
    expect(await run.reset.openArchive(run.issuer.currentSession!), archive);
  });

  test('lost grant and ACK replies recover once across cold starts', () async {
    final run = await _ResetRun.create();
    final f = run.f;
    final member = await signInJoinOwner(f.bEnrollment);
    final oldGrant = await run.retiredGrant();
    await run.reset.fence(member, issuerOwner: run.issuer.currentSession!);
    await run.reset.retire(f.owner);
    await signInJoinOwner(run.issuer);
    var next = await run.reset.replacement();
    final grantLoss = StateError('Lost committed grant reply');
    await expectLater(
      run.stage(next, afterGrant: () async => throw grantLoss),
      throwsA(same(grantLoss)),
    );
    final original = await run.requestFor(next);
    final granted = await run.grantFor(original);
    expect(await run.acknowledgments(original), isEmpty);
    await run.reopenIssuer();
    next = await run.reopenRecipient(next);
    await _expectLocked(next, CompanyBootstrapStatus.unjoined);
    await run.stage(next);
    expect(await run.requestFor(next), original);
    expect(await run.grantFor(original), granted);
    expect(await run.acknowledgments(original), isEmpty);
    next = await run.reopenRecipient(next);
    await _expectLocked(next, CompanyBootstrapStatus.pendingJoin);
    final ackLoss = StateError('Lost committed activation ACK reply');
    await expectLater(
      run.complete(afterAck: () async => throw ackLoss),
      throwsA(same(ackLoss)),
    );
    final ack = (await run.acknowledgments(original)).single;
    expect(ack.ordinal, 9);
    await run.reopenIssuer();
    next = await run.reopenRecipient(next);
    await _expectLocked(next, CompanyBootstrapStatus.pendingJoin);
    await run.complete();
    await _expectActive(next, member.identity, granted, oldGrant);
    next = await run.reopenRecipient(next, checkCopiedStore: true);
    await run.reopenIssuer();
    await run.complete();
    expect(await run.requestFor(next), original);
    expect(await run.grantFor(original), granted);
    expect(await run.acknowledgments(original), [ack]);
    expect(
      (await next.db.select(next.db.companyJoinEvents).get()).where(
        (event) => event.kind == 'activation',
      ),
      hasLength(1),
    );
    await _expectActive(next, member.identity, granted, oldGrant);
  });
  test(
    'interrupted reset stages resume from the last durable decision',
    () async {
      final run = await _ResetRun.create();
      final f = run.f;
      final failure = StateError('interrupt reset');
      final reached = <EnrolledResetStep>[];
      EnrolledReset stopAt(EnrolledResetStep stop) => EnrolledReset(
        issuer: run.issuer,
        retired: f.bEnrollment,
        destination: run.destination,
        afterStep: (step) async {
          if (step == stop) {
            reached.add(step);
            throw failure;
          }
        },
      );
      Future<void> restart() async {
        await f.reopenB();
        await run.reopenIssuer();
        await run.destination.close();
        run.destination = _open(File('${f.root.path}/replacement.sqlite'));
      }

      Future<void> interrupt(Future<void> action) async {
        await expectLater(action, throwsA(same(failure)));
        await restart();
      }

      final original = f.b.identity!;
      final refusal = throwsA(isA<CompanyBootstrapRefusal>());
      final initial = await signInJoinOwner(f.bEnrollment);
      await interrupt(
        stopAt(EnrolledResetStep.journal)
            .fence(initial, issuerOwner: run.issuer.currentSession!),
      );
      expect(f.b.identity!.id.value, original.id.value);
      expect(f.b.canUseCompanyOperations, isTrue);
      await expectLater(run.reset.retire(run.issuer.currentSession!), refusal);
      final member = await signInJoinOwner(f.bEnrollment);
      await interrupt(
        stopAt(EnrolledResetStep.fence)
            .fence(member, issuerOwner: run.issuer.currentSession!),
      );
      expect(f.b.canUseCompanyOperations, isFalse);
      expect(
        f.bStore.states.keys.where((k) => k.startsWith('synthetic.rj-')),
        isEmpty,
      );
      await expectLater(run.reset.replacement(), refusal);
      await interrupt(
        stopAt(EnrolledResetStep.retirement).retire(run.issuer.currentSession!),
      );
      final committed = run.issuer.installation.knownSecurityFloors;
      expect(committed['revocation.grant.${await run.retiredGrant()}'], 1);
      await expectLater(run.reset.replacement(), refusal);
      await run.reset.retire(run.issuer.currentSession!);
      expect(run.issuer.installation.knownSecurityFloors, committed);
      await interrupt(stopAt(EnrolledResetStep.key).replacement());
      final slot = f.bStore.states.keys.singleWhere(
        (k) => k.startsWith('synthetic.rj-'),
      );
      final keyRevision = f.bStore.states[slot]!.revision;
      await interrupt(stopAt(EnrolledResetStep.binding).replacement());
      final next = await run.reset.replacement();
      expect(next.installation.namespace, slot);
      expect(f.bStore.states[slot]!.revision, keyRevision);
      await _expectLocked(next, CompanyBootstrapStatus.unjoined);
      await expectLater(
        next.installation.prepareReset(run.destination),
        throwsStateError,
      );
      await expectLater(
        next.installation.prepareBusinessRestore(run.destination),
        throwsStateError,
      );
      await run.stage(next);
      final request = await run.requestFor(next);
      final grant = await run.grantFor(request);
      final (recipient, issuer) = await joinChannels();
      await interrupt(
        stopAt(EnrolledResetStep.confirmation)
            .complete(run.issuer.currentSession!, issuer, recipient),
      );
      final cold = await run.reset.replacement();
      await _expectActive(
        cold,
        member.identity,
        grant,
        await run.retiredGrant(),
      );
      expect(reached, EnrolledResetStep.values);
      expect(await run.acknowledgments(request), hasLength(1));
      expect(await cold.db.select(cold.db.companyJobs).get(), isEmpty);
      final owner = cold.currentSession!;
      final result = await CompanyJobCommands(enrollment: cold).createJob(
        CreateJob(
          companyId: owner.identity.companyId,
          shopId: owner.identity.shopId,
          jobId: const Uuid().v4(),
          requestId: const Uuid().v4(),
          name: 'After rejoin',
        ),
        ownerSession: owner,
      );
      final persisted =
          (await cold.db.select(cold.db.companyJobs).get()).single;
      expect(
        persisted.originGeneration,
        cold.installation.identity!.generation.value,
      );
      expect(result, isNotNull);
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test('lost protected replies, rolled back grant, consent and ACK remain resumable', () async {
    final run = await _ResetRun.create();
    final f = run.f;
    final owner = await signInJoinOwner(f.bEnrollment);
    final loss = StateError('protected response lost');
    var lost = 0;
    void loseMemberWrite(String name) {
      if (name == f.b.namespace ||
          name.startsWith('synthetic.rj-') &&
              !name.endsWith('.company-custody')) {
        lost++;
        throw loss;
      }
    }

    f.bStore.afterWrite = loseMemberWrite;
    await run.reset.fence(owner, issuerOwner: run.issuer.currentSession!);
    expect(lost, 1);
    f.aStore.afterWrite = (name) {
      if (name == f.a.namespace) {
        lost++;
        throw loss;
      }
    };
    await run.reset.retire(f.owner);
    f.aStore.afterWrite = null;
    await signInJoinOwner(run.issuer);
    var next = await run.reset.replacement();
    f.bStore.afterWrite = null;
    expect(lost, 4);
    final pause = StateError('rollback before commit');
    await expectLater(
      run.stage(next, beforeGrant: () async => throw pause),
      throwsA(same(pause)),
    );
    await run.reopenIssuer();
    next = await run.reopenRecipient(next);
    expect(
      await run.issuer.db.select(run.issuer.db.companyJoinRequests).get(),
      hasLength(1),
    );
    await expectLater(
      run.stage(next, beforeConsent: () async => throw pause),
      throwsA(same(pause)),
    );
    final request = await run.requestFor(next);
    final grant = await run.grantFor(request);
    next = await run.reopenRecipient(next);
    await _expectLocked(next, CompanyBootstrapStatus.pendingJoin);
    await expectLater(
      run.stage(next, afterConsent: () async => throw pause),
      throwsA(same(pause)),
    );
    next = await run.reopenRecipient(next);
    await _expectLocked(next, CompanyBootstrapStatus.pendingJoin);
    final (rc, ic) = await joinChannels();
    final ack = await CompanyJoin(enrollment: next)
        .activationAcknowledgment(rc);
    await expectLater(
      CompanyJoin(
        enrollment: run.issuer,
        beforeCommit: () async => throw pause,
      ).acknowledgeJoin(ic, ack, ownerSession: run.issuer.currentSession!),
      throwsA(same(pause)),
    );
    await run.reopenIssuer();
    next = await run.reopenRecipient(next);
    expect(await run.acknowledgments(request), isEmpty);
    await _expectLocked(next, CompanyBootstrapStatus.pendingJoin);
    f.bStore.afterWrite = (name) {
      if (name.endsWith('.confirmed')) {
        lost++;
        throw loss;
      }
    };
    await run.complete();
    f.bStore.afterWrite = null;
    expect(lost, 5);
    expect(await run.acknowledgments(request), hasLength(1));
    expect(await run.grantFor(request), grant);
    await _expectActive(next, owner.identity, grant, await run.retiredGrant());
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
    'acknowledged and unsent work stays in the sealed retired archive',
    () async {
      final run = await _ResetRun.create(allowOwnerAdditions: true);
      final f = run.f;
      final owner = await signInJoinOwner(f.bEnrollment);
      final jobs = CompanyJobCommands(enrollment: f.bEnrollment);
      Future<void> add(String label) async {
        await jobs.createJob(
          CreateJob(
            companyId: owner.identity.companyId,
            shopId: owner.identity.shopId,
            jobId: const Uuid().v4(),
            requestId: const Uuid().v4(),
            name: label,
          ),
          ownerSession: owner,
        );
      }

      await add('Sent before reset');
      final sync = await openSyncPair(f);
      expect((await sync.a.syncNow()).complete, isTrue);
      await sync.a.closeAndDrain();
      await sync.b.closeAndDrain();
      final delivered = await f.bDb.select(f.bDb.companyJobPeerAcks).get();
      expect(delivered, isNotEmpty);
      await add('Held after reset');
      final rows = await f.bDb.select(f.bDb.companyJobs).get();
      final unsent = rows.singleWhere(
        (r) =>
            r.outgoing &&
            !delivered.any(
              (a) =>
                  a.originGeneration == r.originGeneration &&
                  a.requestId == r.requestId,
            ),
      );
      await run.reset.fence(owner, issuerOwner: run.issuer.currentSession!);
      await run.reset.retire(f.owner);
      final approver = await signInJoinOwner(run.issuer);
      await f.reopenB();
      final head = await run.reset.openArchive(approver);
      final next = await run.reset.replacement();
      expect(await next.db.select(next.db.companyJobs).get(), isEmpty);
      expect(await next.db.select(next.db.companyJobPeerAcks).get(), isEmpty);
      expect(
        await f.bDb.select(f.bDb.companyJobs).get(),
        unorderedEquals(rows),
      );
      expect(
        await f.bDb.select(f.bDb.companyJobPeerAcks).get(),
        unorderedEquals(delivered),
      );
      expect(await run.reset.openArchive(approver), head);
      await f.bDb.customStatement(
        'UPDATE company_jobs SET audit_bytes = ? WHERE job_id = ?',
        ['changed synthetic archive', unsent.jobId],
      );
      await expectLater(
        run.reset.openArchive(approver),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      await expectLater(
        run.reset.replacement(),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );
  test('a full ledger, missing ACK and occupied reservation leave the losing member usable', () async {
    final run = await _ResetRun.create();
    final f = run.f;
    final other = await enrollAdditionalFixtureC(f);
    final second = await signInJoinOwner(other);
    final file = _open(File('${f.root.path}/second-replacement.sqlite'));
    addTearDown(file.close);
    EnrolledReset forSecond(int limit) => EnrolledReset(
      issuer: run.issuer,
      retired: other,
      destination: file,
      enrollmentLimit: limit,
    );
    final refusal = throwsA(isA<CompanyBootstrapRefusal>());
    // C is enrolled locally but the issuer has no durable ACK.
    await expectLater(
      forSecond(3).fence(second, issuerOwner: f.owner),
      refusal,
    );
    expect(second.isValid, isTrue);
    final (rc, ic) = await joinChannels();
    await CompanyJoin(enrollment: run.issuer).acknowledgeJoin(
      ic,
      await CompanyJoin(enrollment: other).activationAcknowledgment(rc),
      ownerSession: f.owner,
    );
    await expectLater(
      forSecond(2).fence(second, issuerOwner: f.owner),
      refusal,
    );
    expect(other.installation.canUseCompanyOperations, isTrue);
    final initial = await signInJoinOwner(f.bEnrollment);
    final first = EnrolledReset(
      issuer: run.issuer,
      retired: f.bEnrollment,
      destination: run.destination,
      enrollmentLimit: 3,
    );
    await first.fence(initial, issuerOwner: f.owner);
    await expectLater(
      forSecond(3).fence(second, issuerOwner: f.owner),
      refusal,
    );
    expect(second.isValid, isTrue);
    await first.retire(f.owner);
    final approver = await signInJoinOwner(run.issuer);
    final next = await first.replacement();
    await run.stage(next);
    final pending = await run.requestForReplacement(next);
    expect(await run.acknowledgments(pending), isEmpty);
    // A fourth grant can now reserve C, while B still awaits its ACK.
    await forSecond(4).fence(second, issuerOwner: approver);
    await forSecond(4).retire(approver);
    await run.reopenIssuer();
    await run.reopenRecipient(next);
    await run.complete();
    final recovered = await run.reset.replacement();
    expect(await recovered.readStatus(), CompanyBootstrapStatus.active);
    expect(await run.acknowledgments(pending), hasLength(1));
    final c = await forSecond(4).replacement();
    await run.stage(c);
    final cRequest = await run.requestForReplacement(c);
    final (cRec, cIss) = await joinChannels();
    await forSecond(4).complete(run.issuer.currentSession!, cIss, cRec);
    expect(await c.readStatus(), CompanyBootstrapStatus.active);
    expect(cRequest.requestId, isNot(pending.requestId));
    expect(await run.acknowledgments(cRequest), hasLength(1));
    expect(await run.acknowledgments(pending), hasLength(1));
    expect(
      await run.issuer.db.select(run.issuer.db.companyJoinRequests).get(),
      hasLength(4),
    );
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
    'a previous protected image cannot reactivate a retired database',
    () async {
      final run = await _ResetRun.create();
      final f = run.f;
      final member = await signInJoinOwner(f.bEnrollment);
      final original = f.bStore.states[f.b.namespace]!;
      await run.reset.fence(member, issuerOwner: f.owner);
      await run.reset.retire(f.owner);
      final fenced = f.bStore.states[f.b.namespace]!;
      f.bStore.states[f.b.namespace] = original;
      await f.reopenB();
      expect(f.b.canUseCompanyOperations, isFalse);
      expect(
        await f.bEnrollment.readStatus(),
        CompanyBootstrapStatus.needsRecovery,
      );
      await expectLater(
        signInJoinOwner(f.bEnrollment),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      f.bStore.states[f.b.namespace] = fenced;
      await f.reopenB();
      final next = await run.reset.replacement();
      expect(
        next.installation.identity!.id.value,
        isNot(f.b.identity!.id.value),
      );
    },
  );
}
