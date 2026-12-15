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
    show JoinFixture, activateFixtureB, joinChannels, signInJoinOwner;
import 'company_user_initial_provision_test.dart' show provisionInitialUser;

void main() {
  for (final credential in [1, 3]) {
    test(
      'credential $credential keeps its attempt budget across rejoin',
      () async {
        final f = await JoinFixture.create();
        final issuer = f.aEnrollment;
        final retired = f.bEnrollment;
        await activateFixtureB(f, acknowledge: true);
        final oldGrant =
            (await f.bDb.select(f.bDb.companyMembershipCertificates).get())
                .single
                .grantId;
        final number = Random.secure().nextInt(10000);
        final pin = number.toString().padLeft(4, '0');
        final wrongPin = ((number + 1) % 10000).toString().padLeft(4, '0');
        final user = await issuer.createRestrictedUser(
          owner: f.owner,
          requestId: const Uuid().v4(),
          name: 'Replacement reader',
          pin: credential == 1 ? pin : wrongPin,
        );
        final id = user.userId;
        for (var version = 1; version < credential; version++) {
          await issuer.resetRestrictedUserPin(
            owner: f.owner,
            userId: id,
            requestId: const Uuid().v4(),
            expectedCredentialVersion: version,
            pin: version == credential - 1
                ? pin
                : ((number + 2) % 10000).toString().padLeft(4, '0'),
          );
        }
        await signInJoinOwner(retired);
        await provisionInitialUser(issuer, retired, id);
        final initial = (await retired.userLifecycleStatus(userId: id))!;
        expect(initial.awaitingCredential, isFalse);
        expect(initial.credentialVersion, credential);
        await expectLater(
          retired.signInUser(id, wrongPin),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
        final spent = (await retired.userLifecycleStatus(userId: id))!;
        expect(spent.attemptsRemaining, initial.attemptsRemaining - 1);

        final file = File('${f.root.path}/rejoin-user.sqlite');
        var db = AppDatabase.forTesting(NativeDatabase(file));
        addTearDown(() => db.close());
        final reset = EnrolledReset(
          issuer: issuer,
          retired: retired,
          destination: db,
        );
        final member = await signInJoinOwner(retired);
        await reset.fence(member, issuerOwner: f.owner);
        expect(member.isValid, isFalse);
        await reset.retire(f.owner);
        final owner = await signInJoinOwner(issuer);
        final next = await reset.replacement();
        final (rc, ic) = await joinChannels();
        final source = CompanyJoin(enrollment: issuer);
        final recipient = CompanyJoin(enrollment: next);
        final request = await source.receiveJoinRequest(
          ic,
          await recipient.beginJoin(rc),
        );
        final provision = await source.approveJoin(
          ic,
          request,
          ownerSession: owner,
        );
        await recipient.stageRejoin(
          await recipient.receiveProvision(rc, provision),
        );
        expect(await next.readStatus(), CompanyBootstrapStatus.pendingJoin);
        await expectLater(
          signInJoinOwner(next),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
        expect(next.currentCompanySession, isNull);
        final (ackReceiver, ackIssuer) = await joinChannels();
        await reset.complete(owner, ackIssuer, ackReceiver);

        await db.close();
        db = AppDatabase.forTesting(NativeDatabase(file));
        final installation = InstallationSecurity(
          store: next.installation.store,
          namespace: next.installation.namespace,
        );
        await installation.start(db);
        var fresh = CompanyEnrollment(installation: installation, db: db);
        expect(await fresh.readStatus(), CompanyBootstrapStatus.active);
        final grant =
            (await db.select(db.companyMembershipCertificates).get()).single;
        expect(grant.grantId, isNot(oldGrant));
        expect(
          installation.knownSecurityFloors['revocation.grant.$oldGrant'],
          1,
        );
        expect(await fresh.userLifecycleStatus(userId: id), isNull);
        expect(
          (await fresh.listCompanyUsers()).single.userId,
          member.identity.userId,
        );
        await expectLater(
          fresh.signInUser(id, pin),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
        expect(fresh.currentCompanySession, isNull);
        final replacementOwner = await signInJoinOwner(fresh);
        expect(
          replacementOwner.identity.deviceId,
          isNot(member.identity.deviceId),
        );
        final provisionRequest = const Uuid().v4();
        if (credential == 3) {
          // Stop after publishing the verified v2 public state, before v3.
          var writes = 0;
          final interruption = StateError('interrupt public credential prefix');
          f.bStore.beforeWrite = (slot) {
            if (slot == companyUserNamespace(installation.namespace, slot: 1) &&
                ++writes == 3) {
              throw interruption;
            }
          };
          await expectLater(
            provisionInitialUser(
              issuer,
              fresh,
              id,
              requestId: provisionRequest,
            ),
            throwsA(anyOf(same(interruption), isA<CompanyBootstrapRefusal>())),
          );
          f.bStore.beforeWrite = null;
          expect(writes, 3);
          await fresh.signOut();
          await db.close();
          db = AppDatabase.forTesting(NativeDatabase(file));
          final cold = InstallationSecurity(
            store: f.bStore,
            namespace: installation.namespace,
          );
          await cold.start(db);
          fresh = CompanyEnrollment(installation: cold, db: db);
          final prefix = (await fresh.userLifecycleStatus(userId: id))!;
          expect(prefix.credentialVersion, 2);
          expect(prefix.awaitingCredential, isTrue);
          await expectLater(
            fresh.signInUser(id, pin),
            throwsA(isA<CompanyBootstrapRefusal>()),
          );
          final active = await signInJoinOwner(fresh);
          final unused = AppDatabase.forTesting(
            NativeDatabase(File('${f.root.path}/unspent.sqlite')),
          );
          addTearDown(unused.close);
          final second = EnrolledReset(
            issuer: issuer,
            retired: fresh,
            destination: unused,
          );
          final requests = await issuer.db
              .select(issuer.db.companyJoinRequests)
              .get();
          await expectLater(
            second.fence(active, issuerOwner: owner),
            throwsA(
              isA<CompanyBootstrapRefusal>().having(
                (e) => e.message,
                'reason',
                contains('pending user provisioning'),
              ),
            ),
          );
          expect(active.isValid, isTrue);
          expect(
            await issuer.db.select(issuer.db.companyJoinRequests).get(),
            requests,
          );
          expect(
            await unused.settingsDao.getSetting(kInstallationBindingKey),
            isNull,
          );
        }
        await provisionInitialUser(
          issuer,
          fresh,
          id,
          requestId: provisionRequest,
        );

        // A successful sign-in replenishes attempts. Check before that write.
        final restored = (await fresh.userLifecycleStatus(userId: id))!;
        expect(restored.credentialVersion, spent.credentialVersion);
        expect(restored.permissionVersion, spent.permissionVersion);
        expect(restored.attemptsRemaining, spent.attemptsRemaining);
        expect(restored.awaitingCredential, isFalse);
        final selected = await fresh.signInUser(id, pin);
        expect(selected.identity.userId, id);
        expect(selected.identity.deviceId, replacementOwner.identity.deviceId);
      },
    );
  }
}
