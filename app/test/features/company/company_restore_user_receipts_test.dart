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
    show JoinFixture, activateFixtureB, signInJoinOwner;
import 'company_user_initial_provision_test.dart'
    show initialProvisionPeers, provisionInitialUser, transferCurrentUser;

void main() {
  test(
    'cold restore retains both account formats but requires fresh delivery',
    () async {
      final f = await JoinFixture.create();
      await activateFixtureB(f, acknowledge: true);
      final issuer = f.aEnrollment;
      final member = f.bEnrollment;
      await signInJoinOwner(member);
      final random = Random.secure();
      final pins = <String>{};
      while (pins.length < 3) {
        pins.add(random.nextInt(10000).toString().padLeft(4, '0'));
      }
      final [originalPin, legacyPin, newPin] = pins.toList();
      final modern = await issuer.createRestrictedUser(
        owner: f.owner,
        requestId: const Uuid().v4(),
        name: 'Updated reader',
        pin: originalPin,
      );
      final legacy = await issuer.createRestrictedUser(
        owner: f.owner,
        requestId: const Uuid().v4(),
        name: 'Original reader',
        pin: legacyPin,
      );
      await provisionInitialUser(issuer, member, modern.userId);
      await provisionInitialUser(issuer, member, legacy.userId);
      final oldStore = f.a.receivingStoreGeneration!.value;
      final archive = File('${f.root.path}/business.wpb');
      final password = const Uuid().v4();
      await issuer.exportBusinessArchive(f.owner, archive, password);

      // Advance only one account after the archive. Keep the other on v1.
      await issuer.resetRestrictedUserPin(
        owner: f.owner,
        userId: modern.userId,
        requestId: const Uuid().v4(),
        expectedCredentialVersion: 1,
        pin: newPin,
      );
      await transferCurrentUser(issuer, member, modern.userId);
      expect(
        (await issuer.userLifecycleStatus(userId: modern.userId))!.confirmed,
        isTrue,
      );
      expect(
        (await issuer.userProvisionStatus(
          f.owner,
          userId: legacy.userId,
        ))!.confirmed,
        isTrue,
      );

      // Check the synthetic protected delivery signature, without printing
      // the account record or relying solely on the presence of a SQL row.
      String? signature(int slot) {
        final key = companyUserNamespace(f.a.namespace, slot: slot);
        final bytes = f.aStore.states[key]!.bytes;
        return (jsonDecode(utf8.decode(bytes)) as Map)['r'] as String?;
      }

      Future<List<String>> deliveries(AppDatabase db) async {
        final rows = await (db.select(
          db.companyUserDeliveries,
        )..where((t) => t.userId.equals(modern.userId))).get();
        return [for (final row in rows) row.receiptBytes];
      }

      final oldBytes = (await deliveries(f.aDb)).single;
      final prior = jsonDecode(oldBytes) as Map<String, dynamic>;
      expect(prior['body']['kind'], 'company.user.state.receipt@1');
      expect(prior['body']['source'][4], oldStore);
      expect(
        signature(1) != null && signature(1) == prior['signature'],
        isTrue,
      );
      final legacySignature = signature(2);
      expect(legacySignature != null, isTrue);

      await issuer.restoreBusinessArchive(f.owner, archive, password);
      expect(f.owner.isValid, isFalse);
      await f.closeIssuerAndCheckOwnerData();
      final db = AppDatabase.forTesting(
        NativeDatabase(File('${f.root.path}/a.sqlite')),
      );
      addTearDown(db.close);
      final install = InstallationSecurity(
        store: f.aStore,
        namespace: f.a.namespace,
      );
      await install.start(db);
      final restored = CompanyEnrollment(installation: install, db: db);
      expect(restored.currentCompanySession, isNull);
      final freshStore = install.receivingStoreGeneration!.value;
      expect(freshStore, isNot(oldStore));
      final directory = await restored.listCompanyUsers();
      expect(
        directory.map((u) => u.userId),
        unorderedEquals([
          f.owner.identity.userId,
          modern.userId,
          legacy.userId,
        ]),
      );
      expect(directory.every((u) => u.available && !u.disabled), isTrue);
      expect(signature(1) == prior['signature'], isTrue);
      expect(signature(2) == legacySignature, isTrue);
      final status = (await restored.userLifecycleStatus(
        userId: modern.userId,
      ))!;
      expect(status.credentialVersion, 2);
      expect(status.confirmed, isFalse);
      expect(
        (await restored.signInUser(modern.userId, newPin)).identity.userId,
        modern.userId,
      );
      expect(
        (await restored.signInUser(legacy.userId, legacyPin)).identity.userId,
        legacy.userId,
      );
      final owner = await signInJoinOwner(restored);
      final historical = (await restored.userProvisionStatus(
        owner,
        userId: modern.userId,
      ))!;
      expect(historical.historical, isTrue);
      expect(historical.policyDelivered, isFalse);
      final peers = await initialProvisionPeers(restored, member);
      try {
        final previous = (await restored.userProvisionStatus(
          owner,
          userId: legacy.userId,
          peer: peers.a,
        ))!;
        expect(previous.confirmed, isFalse);
        expect(previous.historical, isTrue);
        await expectLater(
          restored.acceptUserDisableReceipt(
            prior,
            peers.a,
            userId: modern.userId,
          ),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
      } finally {
        await peers.ac.dispose();
        await peers.bc.dispose();
      }
      expect((await deliveries(db)).single == oldBytes, isTrue);
      expect(
        (await restored.userLifecycleStatus(userId: modern.userId))!.confirmed,
        isFalse,
      );

      final modernSlot = companyUserNamespace(install.namespace, slot: 1);
      final confirmationWrites = <bool>[];
      String? observedSignature;
      f.aStore.afterWrite = (namespace) {
        if (namespace != modernSlot) return;
        final value = signature(1);
        if (value == null || value == prior['signature']) return;
        observedSignature = value;
        confirmationWrites.add(db.hasCallerTransaction);
      };
      try {
        await transferCurrentUser(restored, member, modern.userId);
      } finally {
        f.aStore.afterWrite = null;
      }
      expect(confirmationWrites, [true]);
      expect(
        (await restored.userLifecycleStatus(userId: modern.userId))!.confirmed,
        isTrue,
      );
      final freshBytes = (await deliveries(db))
          .singleWhere((r) => r != oldBytes);
      final fresh = jsonDecode(freshBytes) as Map<String, dynamic>;
      expect(fresh['body']['source'][4], freshStore);
      expect(fresh['signature'] != prior['signature'], isTrue);
      expect(observedSignature == fresh['signature'], isTrue);
      expect(signature(1) == fresh['signature'], isTrue);
      await transferCurrentUser(restored, member, modern.userId);
      final replayed = await deliveries(db);
      expect(replayed.length, 2);
      expect(
        replayed.contains(oldBytes) && replayed.contains(freshBytes),
        isTrue,
      );
      expect(signature(1) == fresh['signature'], isTrue);
      expect(signature(2) == legacySignature, isTrue);
    },
    timeout: const Timeout(Duration(minutes: 4)),
  );
}
