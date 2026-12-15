import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/company/company_bootstrap.dart'
    show CompanyBootstrapRefusal;
import 'package:wired_parts/features/installation/installation_security.dart';

import 'company_join_test.dart'
    show
        JoinFixture,
        enrollAdditionalFixtureC,
        expectJoinProtectedUnchanged,
        joinChannels,
        signInJoinOwner,
        sqlSnapshot;
import 'company_user_disable_domain_test.dart' show provisionDisableFixture;
import 'company_user_initial_provision_test.dart' show initialProvisionPeers;

String _pin() => Random.secure().nextInt(10000).toString().padLeft(4, '0');

Future<
  ({
    JoinFixture f,
    String delegateId,
    String delegatePin,
    String targetId,
    String targetPin,
  })
>
_crew() async {
  final f = await JoinFixture.create(allowOwnerAdditions: true);
  final delegatePin = _pin();
  final targetPin = _pin();
  final delegate = await f.aEnrollment.createRestrictedUser(
    owner: f.owner,
    requestId: const Uuid().v4(),
    name: 'Delegate',
    pin: delegatePin,
  );
  final target = await f.aEnrollment.createRestrictedUser(
    owner: f.owner,
    requestId: const Uuid().v4(),
    name: 'Named target',
    pin: targetPin,
  );
  final pair = await provisionDisableFixture(f, delegate.userId);
  await pair.ac.dispose();
  await pair.bc.dispose();
  return (
    f: f,
    delegateId: delegate.userId,
    delegatePin: delegatePin,
    targetId: target.userId,
    targetPin: targetPin,
  );
}

Future<CompanyEnrollment> _reopenIssuer(JoinFixture f) async {
  await f.aEnrollment.signOut();
  await f.closeIssuerAndCheckOwnerData();
  final db = AppDatabase.forTesting(
    NativeDatabase(File('${f.root.path}/a.sqlite')),
  );
  addTearDown(db.close);
  final installation = InstallationSecurity(
    store: f.aStore,
    namespace: f.a.namespace,
  );
  await installation.start(db);
  final issuer = CompanyEnrollment(installation: installation, db: db);
  final owner = await signInJoinOwner(issuer);
  expect(owner.identity.deviceId, f.owner.identity.deviceId);
  expect(owner.identity.userId, f.owner.identity.userId);
  return issuer;
}

void main() {
  test(
    'retire only after the matching disable grant is durably revoked',
    () async {
      final crew = await _crew();
      final f = crew.f;
      final a = f.aEnrollment;
      final b = f.bEnrollment;
      await b.signInUser(crew.delegateId, crew.delegatePin);
      final pair = await initialProvisionPeers(a, b);
      final grant = await a.issueDisableGrant(
        owner: f.owner,
        peer: pair.a,
        delegateUserId: crew.delegateId,
        targetUserId: crew.targetId,
      );
      await pair.ac.dispose();
      await pair.bc.dispose();
      final member = await signInJoinOwner(b);
      final (rc, ic) = await joinChannels();
      await CompanyJoin(enrollment: a).acknowledgeJoin(
        ic,
        await CompanyJoin(enrollment: b).activationAcknowledgment(rc),
        ownerSession: f.owner,
      );
      final dest = AppDatabase.forTesting(
        NativeDatabase(File('${f.root.path}/fresh.sqlite')),
      );
      addTearDown(dest.close);
      final reset = EnrolledReset(issuer: a, retired: b, destination: dest);
      await expectLater(
        reset.fence(member, issuerOwner: f.owner),
        throwsA(
          isA<CompanyBootstrapRefusal>().having(
            (e) => e.message,
            'reason',
            contains('delegated access'),
          ),
        ),
      );
      expect(member.isValid, isTrue);
      expect(f.b.canUseCompanyOperations, isTrue);
      await a.revokeDisableGrant(owner: f.owner, grant: grant);
      await reset.fence(member, issuerOwner: f.owner);
      final interruption = StateError('installation CAS refused');
      f.aStore.beforeWrite = (name) {
        if (name == f.a.namespace) throw interruption;
      };
      await expectLater(reset.retire(f.owner), throwsA(same(interruption)));
      f.aStore.beforeWrite = null;
      final cold = await _reopenIssuer(f);
      final retry = EnrolledReset(issuer: cold, retired: b, destination: dest);
      await retry.retire(cold.currentSession!);
      expect(
        (await retry.replacement()).installation.canUseCompanyOperations,
        isFalse,
      );
    },
  );

  group('Single-target delegated disable', () {
    for (final fault in ['before target', 'after target', 'unrelated Owner']) {
      test('cold revoke resolves interrupted intent: $fault', () async {
        final crew = await _crew();
        final f = crew.f;
        final a = f.aEnrollment;
        final b = f.bEnrollment;
        await b.signInUser(crew.delegateId, crew.delegatePin);
        final pair = await initialProvisionPeers(a, b);
        final grant = await a.issueDisableGrant(
          owner: f.owner,
          peer: pair.a,
          delegateUserId: crew.delegateId,
          targetUserId: crew.targetId,
        );
        final window = await a.openDisableWindow(
          owner: f.owner,
          peer: pair.a,
          grant: grant,
        );
        final request = const Uuid().v4();
        final confirmation = await b.confirmDelegatedDisable(
          peer: pair.b,
          challenge: window.challenge,
          targetUserId: crew.targetId,
          requestId: request,
        );
        final targetSlot = companyUserNamespace(f.a.namespace, slot: 2);
        final adminSlot = '${f.a.namespace}.company-admin';
        final committed = fault == 'after target';
        var attempts = 0;
        var interrupted = false;
        f.aStore.beforeWrite = (name) {
          if (name == adminSlot) attempts++;
          if (committed ? attempts == 2 : name == targetSlot) {
            interrupted = true;
            throw StateError('Injected write interruption');
          }
        };
        await expectLater(
          a.executeDelegatedDisable(window: window, confirmation: confirmation),
          throwsA(isA<StateError>()),
        );
        f.aStore.beforeWrite = null;
        expect(interrupted, isTrue);
        expect(attempts, committed ? 2 : 1);
        expect(await a.isCompanyUserDisabled(crew.targetId), committed);
        await pair.ac.dispose();
        await pair.bc.dispose();
        if (fault == 'unrelated Owner') {
          await a.disableRestrictedUser(
            owner: f.owner,
            userId: crew.targetId,
            requestId: const Uuid().v4(),
          );
        }
        final targetRevision = f.aStore.states[targetSlot]!.revision;
        final cold = await _reopenIssuer(f);
        final owner = cold.currentSession!;
        final recovered = await cold.currentDisableGrant(owner: owner);
        expect(recovered!.id, grant.id);
        await cold.revokeDisableGrant(owner: owner, grant: recovered);
        expect(await cold.currentDisableGrant(owner: owner), isNull);
        expect(f.aStore.states[targetSlot]!.revision, targetRevision);
        final durable =
            jsonDecode(utf8.decode(f.aStore.states[adminSlot]!.bytes))['body']
                as Map;
        expect(durable['revoked'], isTrue);
        if (committed) {
          expect(durable['terminalDigest'], matches(RegExp(r'^[0-9a-f]{64}$')));
          expect(durable['confirmation']['body']['request'], request);
          expect(await cold.isCompanyUserDisabled(crew.targetId), isTrue);
        } else {
          expect(durable['terminalDigest'], isNull);
          expect(durable['terminalRequest'], isNull);
          expect(durable['confirmation'], isNull);
          expect(
            await cold.isCompanyUserDisabled(crew.targetId),
            fault == 'unrelated Owner',
          );
        }
        if (fault == 'before target') {
          final fresh = await initialProvisionPeers(cold, b);
          final replacement = await cold.issueDisableGrant(
            owner: owner,
            peer: fresh.a,
            delegateUserId: crew.delegateId,
            targetUserId: crew.targetId,
          );
          expect(replacement.version, grant.version + 1);
          expect(replacement.id, isNot(grant.id));
        }
      }, timeout: const Timeout(Duration(minutes: 3)));
    }

    test('retirement during post-commit readback withholds the reply, exact retry succeeds', () async {
      final crew = await _crew();
      final f = crew.f;
      final a = f.aEnrollment;
      final b = f.bEnrollment;
      await b.signInUser(crew.delegateId, crew.delegatePin);
      final pair = await initialProvisionPeers(a, b);
      final grant = await a.issueDisableGrant(
        owner: f.owner,
        peer: pair.a,
        delegateUserId: crew.delegateId,
        targetUserId: crew.targetId,
      );
      final request = const Uuid().v4();
      final adminSlot = '${f.a.namespace}.company-admin';
      final targetSlot = companyUserNamespace(f.a.namespace, slot: 2);
      Future<CompanyDisableWindow> arm() =>
          a.openDisableWindow(owner: f.owner, peer: pair.a, grant: grant);
      Future<CompanyDisableConfirmation> confirm(
        CompanyDisableWindow window,
        String id,
      ) => b.confirmDelegatedDisable(
        peer: pair.b,
        challenge: window.challenge,
        targetUserId: crew.targetId,
        requestId: id,
      );
      final first = await arm();
      final signed = await confirm(first, request);
      var lostReplies = 0;
      var retired = false;
      f.aStore.afterWrite = (name) {
        if (name == adminSlot || name == targetSlot) {
          lostReplies++;
          throw StateError('Lost CAS response');
        }
      };
      f.aStore.onRead = (name) {
        if (name == f.a.namespace &&
            !f.aDb.hasCallerTransaction &&
            lostReplies == 3) {
          retired = true;
          first.close();
        }
      };
      await expectLater(
        a.executeDelegatedDisable(window: first, confirmation: signed),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      f.aStore.onRead = null;
      f.aStore.afterWrite = null;
      expect(lostReplies, 3);
      expect(retired, isTrue);
      expect(await a.isCompanyUserDisabled(crew.targetId), isTrue);
      final snapshot = Map.of(f.aStore.states);
      final wrong = await arm();
      await expectLater(
        a.executeDelegatedDisable(
          window: wrong,
          confirmation: await confirm(wrong, const Uuid().v4()),
        ),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      final retry = await arm();
      final retryProof = await confirm(retry, request);
      // The first grant read is the replay decision. The second must be a
      // fresh release decision after that writer has finished. Both account
      // slots must be re-read under that same second writer.
      var grantReads = 0;
      var leftWriter = false;
      final checkedAccounts = <String>{};
      f.aStore.onRead = (name) {
        final underWriter = f.aDb.hasCallerTransaction;
        if (grantReads == 1 && !underWriter) leftWriter = true;
        if (name == adminSlot) {
          grantReads++;
          expect(underWriter, isTrue);
        }
        if (grantReads == 2 &&
            name.startsWith('${f.a.namespace}.company-user-')) {
          expect(underWriter, isTrue);
          checkedAccounts.add(name);
        }
      };
      final receipt = await a.executeDelegatedDisable(
        window: retry,
        confirmation: retryProof,
      );
      f.aStore.onRead = null;
      expect(leftWriter, isTrue);
      expect(grantReads, 2);
      expect(checkedAccounts, {
        companyUserNamespace(f.a.namespace),
        targetSlot,
      });
      expect(receipt.proofBytes, utf8.decode(snapshot[adminSlot]!.bytes));
      expectJoinProtectedUnchanged(f.aStore, snapshot);
    }, timeout: const Timeout(Duration(minutes: 3)));

    test(
      'issuer disables delegate during result release after terminal commit',
      () async {
        final crew = await _crew();
        final f = crew.f;
        final a = f.aEnrollment;
        final b = f.bEnrollment;
        await b.signInUser(crew.delegateId, crew.delegatePin);
        final pair = await initialProvisionPeers(a, b);
        final grant = await a.issueDisableGrant(
          owner: f.owner,
          peer: pair.a,
          delegateUserId: crew.delegateId,
          targetUserId: crew.targetId,
        );
        final window = await a.openDisableWindow(
          owner: f.owner,
          peer: pair.a,
          grant: grant,
        );
        final confirmation = await b.confirmDelegatedDisable(
          peer: pair.b,
          challenge: window.challenge,
          targetUserId: crew.targetId,
          requestId: const Uuid().v4(),
        );
        final installation = InstallationSecurity(
          store: f.aStore,
          namespace: f.a.namespace,
        );
        await installation.start(f.aDb);
        final other = CompanyEnrollment(installation: installation, db: f.aDb);
        final owner = await signInJoinOwner(other);
        final adminSlot = '${f.a.namespace}.company-admin';
        final targetSlot = companyUserNamespace(f.a.namespace, slot: 2);
        var publications = 0;
        String? committed;
        var disabled = false;
        f.aStore.afterWrite = (name) {
          if (name == adminSlot) publications++;
          if (name == targetSlot) {
            committed = f.aStore.states[targetSlot]!.revision;
          }
        };
        f.aStore.beforeRead = (name) {
          if (name != f.a.namespace ||
              f.aDb.hasCallerTransaction ||
              publications != 2) {
            return null;
          }
          f.aStore.beforeRead = null;
          return other
              .disableRestrictedUser(
                owner: owner,
                userId: crew.delegateId,
                requestId: const Uuid().v4(),
              )
              .then<void>((_) {
                disabled = true;
              });
        };
        await expectLater(
          a.executeDelegatedDisable(window: window, confirmation: confirmation),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
        f.aStore.afterWrite = null;
        expect(disabled, isTrue);
        expect(committed, isNotNull);
        expect(f.aStore.states[targetSlot]!.revision, committed);
        expect(await a.isCompanyUserDisabled(crew.targetId), isTrue);
        expect(await a.isCompanyUserDisabled(crew.delegateId), isTrue);
        final audit =
            jsonDecode(utf8.decode(f.aStore.states[adminSlot]!.bytes))['body']
                as Map;
        expect(audit['terminalDigest'], isNotNull);
      },
      timeout: const Timeout(Duration(minutes: 3)),
    );

    test(
      'one effect, cold exact retry on a fresh channel, then revoke',
      () async {
        final crew = await _crew();
        final f = crew.f;
        final a = f.aEnrollment;
        final b = f.bEnrollment;
        await b.signInUser(crew.delegateId, crew.delegatePin);
        final first = await initialProvisionPeers(a, b);
        final grant = await a.issueDisableGrant(
          owner: f.owner,
          peer: first.a,
          delegateUserId: crew.delegateId,
          targetUserId: crew.targetId,
        );
        expect(grant.delegateUserId, crew.delegateId);
        expect(grant.targetUserId, crew.targetId);
        final before = (await a.userLifecycleStatus(userId: crew.targetId))!;
        expect(before.credentialVersion, 1);
        expect(before.disabled, isFalse);
        final window = await a.openDisableWindow(
          owner: f.owner,
          peer: first.a,
          grant: grant,
        );
        final requestId = const Uuid().v4();
        final confirmation = await b.confirmDelegatedDisable(
          peer: first.b,
          challenge: window.challenge,
          targetUserId: crew.targetId,
          requestId: requestId,
        );
        final receipt = await a.executeDelegatedDisable(
          window: window,
          confirmation: confirmation,
        );
        expect(receipt.targetUserId, crew.targetId);
        expect(receipt.requestId, requestId);
        expect(receipt.proofBytes, isNotEmpty);
        final disabled = (await a.userLifecycleStatus(userId: crew.targetId))!;
        expect(disabled.disabled, isTrue);
        expect(disabled.attemptsRemaining, before.attemptsRemaining);
        expect(await a.isCompanyUserDisabled(crew.delegateId), isFalse);
        final targetSlot = companyUserNamespace(f.a.namespace, slot: 2);
        final terminal = f.aStore.states[targetSlot]!;
        await expectLater(
          a.executeDelegatedDisable(window: window, confirmation: confirmation),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
        await first.ac.dispose();
        await first.bc.dispose();

        final cold = await _reopenIssuer(f);
        await f.reopenB();
        final member = f.bEnrollment;
        final actor = await member.signInUser(
          crew.delegateId,
          crew.delegatePin,
        );
        expect(actor.identity.userId, crew.delegateId);
        final second = await initialProvisionPeers(cold, member);
        final restored = await cold.currentDisableGrant(
          owner: cold.currentSession!,
        );
        expect(restored!.id, grant.id);
        final fresh = await cold.openDisableWindow(
          owner: cold.currentSession!,
          peer: second.a,
          grant: restored,
        );
        final retry = await member.confirmDelegatedDisable(
          peer: second.b,
          challenge: fresh.challenge,
          targetUserId: crew.targetId,
          requestId: requestId,
        );
        final replay = await cold.executeDelegatedDisable(
          window: fresh,
          confirmation: retry,
        );
        expect(replay.proofBytes, receipt.proofBytes);
        expect(f.aStore.states[targetSlot]!.revision, terminal.revision);
        expect(await cold.isCompanyUserDisabled(crew.targetId), isTrue);

        await cold.revokeDisableGrant(
          owner: cold.currentSession!,
          grant: grant,
        );
        await expectLater(
          cold.openDisableWindow(
            owner: cold.currentSession!,
            peer: second.a,
            grant: grant,
          ),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
        await expectLater(
          cold.signInUser(crew.targetId, crew.targetPin),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
        expect(f.aStore.states[targetSlot]!.revision, terminal.revision);
        expect(
          (await signInJoinOwner(cold)).identity.userId,
          f.owner.identity.userId,
        );
      },
      timeout: const Timeout(Duration(minutes: 3)),
    );

    test(
      'joined Owner, wrong target, and retired selections have no authority',
      () async {
        final crew = await _crew();
        final f = crew.f;
        final a = f.aEnrollment;
        final b = f.bEnrollment;
        final ownerPair = await initialProvisionPeers(a, b);
        final memberBefore = Map.of(f.bStore.states);
        await expectLater(
          b.issueDisableGrant(
            owner: b.currentSession!,
            peer: ownerPair.b,
            delegateUserId: crew.delegateId,
            targetUserId: crew.targetId,
          ),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
        expectJoinProtectedUnchanged(f.bStore, memberBefore);
        final before = Map.of(f.aStore.states);
        for (final id in [crew.delegateId, f.owner.identity.userId]) {
          await expectLater(
            a.issueDisableGrant(
              owner: f.owner,
              peer: ownerPair.a,
              delegateUserId: crew.delegateId,
              targetUserId: id,
            ),
            throwsA(isA<CompanyBootstrapRefusal>()),
          );
        }
        expectJoinProtectedUnchanged(f.aStore, before);
        final grant = await a.issueDisableGrant(
          owner: f.owner,
          peer: ownerPair.a,
          delegateUserId: crew.delegateId,
          targetUserId: crew.targetId,
        );
        final wrongActor = await a.openDisableWindow(
          owner: f.owner,
          peer: ownerPair.a,
          grant: grant,
        );
        await expectLater(
          b.confirmDelegatedDisable(
            peer: ownerPair.b,
            challenge: wrongActor.challenge,
            targetUserId: crew.targetId,
            requestId: const Uuid().v4(),
          ),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
        await ownerPair.ac.dispose();
        await ownerPair.bc.dispose();
        // Another legitimately enrolled device cannot receive this grant.
        final c = await enrollAdditionalFixtureC(f);
        await signInJoinOwner(c);
        final wrongDevice = await initialProvisionPeers(a, c);
        final beforeDeviceDenial = Map.of(f.aStore.states);
        await expectLater(
          a.openDisableWindow(
            owner: f.owner,
            peer: wrongDevice.a,
            grant: grant,
          ),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
        expectJoinProtectedUnchanged(f.aStore, beforeDeviceDenial);
        await wrongDevice.ac.dispose();
        await wrongDevice.bc.dispose();
        await b.signInUser(crew.delegateId, crew.delegatePin);
        final pair = await initialProvisionPeers(a, b);
        final window = await a.openDisableWindow(
          owner: f.owner,
          peer: pair.a,
          grant: grant,
        );
        Future<CompanyDisableConfirmation> confirm(String userId) =>
            b.confirmDelegatedDisable(
              peer: pair.b,
              challenge: window.challenge,
              targetUserId: userId,
              requestId: const Uuid().v4(),
            );
        for (final id in [crew.delegateId, f.owner.identity.userId]) {
          await expectLater(
            confirm(id),
            throwsA(isA<CompanyBootstrapRefusal>()),
          );
        }
        await b.signOut();
        await expectLater(
          confirm(crew.targetId),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
        await b.signInUser(crew.delegateId, crew.delegatePin);
        final current = await initialProvisionPeers(a, b);
        final armed = await a.openDisableWindow(
          owner: f.owner,
          peer: current.a,
          grant: grant,
        );
        final confirmed = await b.confirmDelegatedDisable(
          peer: current.b,
          challenge: armed.challenge,
          targetUserId: crew.targetId,
          requestId: const Uuid().v4(),
        );
        await a.signOut();
        final held = Map.of(f.aStore.states);
        await expectLater(
          a.executeDelegatedDisable(window: armed, confirmation: confirmed),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
        expectJoinProtectedUnchanged(f.aStore, held);
        expect(await a.isCompanyUserDisabled(crew.targetId), isFalse);
      },
      timeout: const Timeout(Duration(minutes: 3)),
    );

    test(
      'revocation wins before execution and a reset retires the next grant',
      () async {
        final crew = await _crew();
        final f = crew.f;
        final a = f.aEnrollment;
        final b = f.bEnrollment;
        await b.signInUser(crew.delegateId, crew.delegatePin);
        final pair = await initialProvisionPeers(a, b);
        Future<CompanyAdminGrant> issue() => a.issueDisableGrant(
          owner: f.owner,
          peer: pair.a,
          delegateUserId: crew.delegateId,
          targetUserId: crew.targetId,
        );
        Future<CompanyDisableWindow> arm(CompanyAdminGrant grant) =>
            a.openDisableWindow(owner: f.owner, peer: pair.a, grant: grant);
        Future<CompanyDisableConfirmation> confirm(
          CompanyDisableWindow window,
        ) => b.confirmDelegatedDisable(
          peer: pair.b,
          challenge: window.challenge,
          targetUserId: crew.targetId,
          requestId: const Uuid().v4(),
        );
        Future<void> expectNoEffect(
          CompanyDisableWindow window,
          CompanyDisableConfirmation confirmation,
        ) async {
          final protected = Map.of(f.aStore.states);
          final sql = await sqlSnapshot(f.aDb);
          await expectLater(
            a.executeDelegatedDisable(
              window: window,
              confirmation: confirmation,
            ),
            throwsA(isA<CompanyBootstrapRefusal>()),
          );
          expectJoinProtectedUnchanged(f.aStore, protected);
          expect(await sqlSnapshot(f.aDb), sql);
          expect(await a.isCompanyUserDisabled(crew.targetId), isFalse);
        }

        final first = await issue();
        final armed = await arm(first);
        final confirmed = await confirm(armed);
        final adminSlot = '${f.a.namespace}.company-admin';
        final activeRecord = f.aStore.states[adminSlot]!;
        await a.revokeDisableGrant(owner: f.owner, grant: first);
        await expectNoEffect(armed, confirmed);
        // A one-sided protected rollback cannot revive the old grant.
        final retired = f.aStore.states[adminSlot]!;
        f.aStore.states[adminSlot] = activeRecord;
        await expectLater(arm(first), throwsA(isA<CompanyBootstrapRefusal>()));
        f.aStore.states[adminSlot] = retired;

        final second = await issue();
        expect(second.id, isNot(first.id));
        expect(second.version, greaterThan(first.version));
        await expectLater(arm(first), throwsA(isA<CompanyBootstrapRefusal>()));
        final fresh = await arm(second);
        final current = await confirm(fresh);
        await a.resetRestrictedUserPin(
          owner: f.owner,
          userId: crew.delegateId,
          requestId: const Uuid().v4(),
          expectedCredentialVersion: 1,
          pin: _pin(),
        );
        await expectNoEffect(fresh, current);
      },
      timeout: const Timeout(Duration(minutes: 3)),
    );
  });
}
