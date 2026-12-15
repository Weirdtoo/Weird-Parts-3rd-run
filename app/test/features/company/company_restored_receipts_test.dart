import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';
import 'package:wired_parts/features/installation/installation_security.dart';
import 'package:wired_parts/features/job_line_commands/job_line_commands.dart';

import 'company_created_job_sync_test.dart' show openSyncPair;
import 'company_job_lifecycle_sync_test.dart' show deletion;
import 'company_join_test.dart'
    show JoinFixture, activateFixtureB, signInJoinOwner;

void main() {
  test(
    'restored history keeps seals but the peer needs new store ACKs',
    () async {
      final f = await JoinFixture.create(allowOwnerAdditions: true);
      await activateFixtureB(f, acknowledge: true);
      final author = CompanyJobCommands(enrollment: f.aEnrollment);
      final peer = CompanyJobCommands(enrollment: f.bEnrollment);
      final owner = f.owner;
      final scope = owner.identity;
      final oldStore = f.a.receivingStoreGeneration!.value;
      final original = (await f.aDb.select(f.aDb.companyJobs).get()).single;
      Future<CompanyJobView> view() async =>
          (await author.listJobViews(ownerSession: owner)).single;
      final initial = await view();
      await author.renameJob(
        RenameJob(
          companyId: scope.companyId,
          shopId: scope.shopId,
          jobId: original.jobId,
          requestId: const Uuid().v4(),
          creationDigest: initial.creationDigest,
          observedHeads: initial.nameHeads,
          observedLifecycleHeads: initial.lifecycle.lifecycleHeads,
          name: 'Historical work',
        ),
        ownerSession: owner,
      );
      await author.patchJobDetails(
        PatchJobDetails(
          companyId: scope.companyId,
          shopId: scope.shopId,
          jobId: original.jobId,
          requestId: const Uuid().v4(),
          creationDigest: initial.creationDigest,
          observedHeads: {JobDetailField.notes: []},
          observedLifecycleHeads: (await view()).lifecycle.lifecycleHeads,
          patch: const JobDetailsPatch(notes: SetField('Retained notes')),
        ),
        ownerSession: owner,
      );
      await author.setJobLifecycle(
        deletion(await view(), owner),
        ownerSession: owner,
      );
      final incoming = CreateJob(
        companyId: scope.companyId,
        shopId: scope.shopId,
        jobId: const Uuid().v4(),
        requestId: const Uuid().v4(),
        name: 'Peer authored',
      );
      await peer.createJob(
        incoming,
        ownerSession: await signInJoinOwner(f.bEnrollment),
      );
      final first = await openSyncPair(f);
      try {
        expect(
          (await first.a.syncNow()).complete,
          isTrue,
          reason: '${first.a.lastFailure}; ${first.b.lastFailure}',
        );
      } finally {
        await first.a.closeAndDrain();
        await first.b.closeAndDrain();
      }

      Future<List<String>> peerStores({bool originalOnly = false}) async {
        final bytes = [
          for (final r in await f.bDb.select(f.bDb.companyJobPeerAcks).get())
            if (!originalOnly || r.requestId == original.requestId) r.ackBytes,
          for (final r
              in await f.bDb.select(f.bDb.companyJobNamePeerAcks).get())
            r.ackBytes,
          for (final r
              in await f.bDb.select(f.bDb.companyJobDetailPeerAcks).get())
            r.ackBytes,
          for (final r
              in await f.bDb.select(f.bDb.companyJobLifecyclePeerAcks).get())
            r.ackBytes,
        ];
        return [
          for (final wire in bytes)
            (jsonDecode(wire) as Map)['body']['store'] as String,
        ];
      }

      expect(await peerStores(), List.filled(5, oldStore));
      final file = File('${f.root.path}/same-shop.wpb');
      final password = const Uuid().v4();
      await f.aEnrollment.exportBusinessArchive(owner, file, password);
      final pending = CreateJob(
        companyId: scope.companyId,
        shopId: scope.shopId,
        jobId: const Uuid().v4(),
        requestId: const Uuid().v4(),
        name: 'Only on issuer',
      );
      final receipt = await author.createJob(pending, ownerSession: owner);
      final history = await f.aDb.select(f.aDb.companyJobs).get();
      expect(history, hasLength(3));
      await f.aEnrollment.restoreBusinessArchive(owner, file, password);
      expect(owner.isValid, isFalse);
      final fresh = await signInJoinOwner(f.aEnrollment);
      final current = f.a.receivingStoreGeneration!.value;
      expect(current, isNot(oldStore));
      expect(
        await f.aDb.select(f.aDb.companyJobs).get(),
        unorderedEquals(history),
      );
      expect(await peerStores(), List.filled(5, oldStore));
      await expectLater(
        JobLineCommandReceipt.verifyAdmissionSeal(
          original.receiptBytes,
          f.a.identity!,
          current,
        ),
        throwsA(isA<JobLineRefusal>()),
      );
      final restored = await author.listJobViews(ownerSession: fresh);
      final prior = restored.singleWhere((v) => v.baseJob.id == original.jobId);
      expect(prior.displayName, 'Historical work');
      expect(prior.details.notes.value, 'Retained notes');
      expect(prior.lifecycle.state, CompanyJobLifecycleState.deleted);
      expect(restored.any((v) => v.baseJob.id == incoming.jobId), isTrue);
      final retry = await author.createJob(pending, ownerSession: fresh);
      expect(retry.bytes, receipt.bytes);

      final after = await openSyncPair(
        JoinFixture(
          f.root,
          f.aDb,
          f.bDb,
          f.aStore,
          f.bStore,
          f.a,
          f.b,
          f.aEnrollment,
          f.bEnrollment,
          fresh,
        ),
      );
      Future<int?> confirmations() async =>
          (await CompanyCreatedJobSync.confirmedPeerCounts(
            f.bEnrollment,
            after.ownerB,
          ))[original.jobId];
      int? mixedCount;
      after.b.controller.onJoinMessage = (_, wire) async {
        final response = await after.b.receive(wire);
        if (mixedCount == null) {
          final stores = await peerStores(originalOnly: true);
          if (stores.contains(oldStore) && stores.contains(current)) {
            mixedCount = await confirmations();
          }
        }
        return response;
      };
      try {
        final result = await after.a.syncNow();
        expect(
          result.complete,
          isTrue,
          reason: '${after.a.lastFailure}; ${after.b.lastFailure}',
        );
        expect((result.sent, result.received), (1, 0));
        expect(mixedCount, 0);
        expect(await confirmations(), 1);
        expect(await peerStores(), List.filled(6, current));
        final replay = await after.b.syncNow();
        expect(replay.complete, isTrue);
        expect((replay.sent, replay.received), (0, 0));
        expect(await peerStores(), List.filled(6, current));
        expect(
          await f.aDb.select(f.aDb.companyJobs).get(),
          unorderedEquals(history),
        );
        expect(await f.bDb.select(f.bDb.companyJobs).get(), hasLength(3));
      } finally {
        await after.a.closeAndDrain();
        await after.b.closeAndDrain();
      }
    },
    timeout: const Timeout(Duration(minutes: 4)),
  );
}
