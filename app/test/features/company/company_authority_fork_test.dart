import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:uuid/uuid.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/company/company_bootstrap.dart';
import 'package:wired_parts/features/installation/installation_security.dart';

import 'company_job_test_support.dart';
import 'company_join_test.dart' show canonicalJoinTest, sqlSnapshot;

const _policy = CompanyContinuityPolicy.localContinuity;

String _pin() => Random.secure().nextInt(10000).toString().padLeft(4, '0');

// Inject failures only after the underlying fixture has finished writing.
final class _Publisher
    implements InstallationSecureStore, RecoveryFilePublisher {
  _Publisher(this.store);
  final JobTestStore store;
  StateError? failAfterWrite;
  Future<void> Function()? afterWrite;
  String? loseHoldReplyFor;

  @override
  Future<ProtectedInstallationState?> readState(String namespace) =>
      store.readState(namespace);

  @override
  Future<String> compareAndSwapState(
    String namespace, {
    required String? expectedRevision,
    required String nextRevision,
    required Uint8List bytes,
  }) async {
    final revision = await store.compareAndSwapState(
      namespace,
      expectedRevision: expectedRevision,
      nextRevision: nextRevision,
      bytes: bytes,
    );
    if (namespace == loseHoldReplyFor) {
      final marker = jsonDecode(utf8.decode(bytes))['fork'];
      if (marker is String && marker.startsWith('!')) {
        loseHoldReplyFor = null;
        throw StateError('Lost protected fork hold reply');
      }
    }
    return revision;
  }

  @override
  Future<void> writeRecoveryFileExclusive(String path, Uint8List bytes) async {
    await store.writeRecoveryFileExclusive(path, bytes);
    final callback = afterWrite;
    afterWrite = null;
    await callback?.call();
    final error = failAfterWrite;
    failAfterWrite = null;
    if (error != null) throw error;
  }
}

final class _Device {
  _Device(this.directory, this.name, {String? namespace})
    : namespace = namespace ?? 'synthetic.fork-$name';

  final Directory directory;
  final String name;
  final String namespace;
  final store = JobTestStore();
  late final publisher = _Publisher(store);
  final pin = _pin();
  final passphrase = const Uuid().v4();
  late final recoveryFile = File(p.join(directory.path, '$name.wpca'));
  late AppDatabase db;
  late InstallationSecurity installation;
  late CompanyEnrollment enrollment;

  Future<void> open({_Device? observer}) async {
    final file = File(p.join(directory.path, '$name.sqlite'));
    if (observer != null) {
      await observer.db.customStatement('VACUUM INTO ?', [file.path]);
    }
    db = AppDatabase.forTesting(NativeDatabase(file));
    if (observer != null) {
      // Model a disconnected pre-decision observer in the disposable fixture.
      // Only its temporary DB path changes. Keep the signed evidence intact.
      store.states.addAll(observer.store.states);
      final resolved = await file.resolveSymbolicLinks();
      final path = p.normalize(
        Platform.isWindows ? resolved.toLowerCase() : resolved,
      );
      final digest = sha256.convert(utf8.encode(path)).toString();
      final prior = store.states[namespace]!;
      final record = jsonDecode(utf8.decode(prior.bytes)) as Map;
      final binding = jsonDecode(
        (await db.settingsDao.getSetting(kInstallationBindingKey))!,
      ) as Map;
      expect(record['storePath'], binding['storePath']);
      expect(record['storePath'], isNot(digest));
      record['storePath'] = digest;
      binding['storePath'] = digest;
      store.states[namespace] = ProtectedInstallationState(
        prior.revision,
        Uint8List.fromList(utf8.encode(jsonEncode(record))),
      );
      await db.settingsDao.setSetting(
        kInstallationBindingKey,
        jsonEncode(binding),
      );
    }
    installation = InstallationSecurity(store: publisher, namespace: namespace);
    await installation.start(db);
    enrollment = CompanyEnrollment(installation: installation, db: db);
  }

  Future<void> reopen() async {
    await db.close();
    await open();
    expect(enrollment.currentCompanySession, isNull);
  }

  Future<String> snapshot({bool includeRevisions = true}) async {
    final state = {
      'sql': await sqlSnapshot(db),
      'protected': {
        for (final entry in store.states.entries)
          entry.key: [
            if (includeRevisions) entry.value.revision,
            sha256.convert(entry.value.bytes).toString(),
          ],
      },
    };
    return sha256.convert(utf8.encode(jsonEncode(state))).toString();
  }

  Future<CompanyTrustAnchor> trust() async =>
      (await installation.readCompanyTrust(db))!;

  Future<Map<String, String>> signedFacts() async => {
    for (final row in await db.select(db.companyAuthorityFacts).get())
      row.commitment: row.signedBytes,
  };

  Future<CompanyAuthorityHead> signInAndExport() async {
    final owner = await enrollment.signIn(pin);
    return enrollment.exportAuthorityHead(owner: owner);
  }
}

void main() {
  for (final reverse in [false, true]) {
    test(
      'signed recovery siblings ${reverse ? "C then B" : "B then C"} hold until a fresh resolution',
      () async {
        final root = await Directory.systemTemp.createTemp('company-fork-');
        addTearDown(() => root.delete(recursive: true));
        Future<_Device> device(String name, {_Device? observer}) async {
          final result = _Device(root, name, namespace: observer?.namespace);
          await result.open(observer: observer);
          addTearDown(() => result.db.close());
          return result;
        }

        final anchor = await device('anchor');
        final original = await anchor.enrollment.create(
          companyName: 'Fork fixture',
          policy: _policy,
          pin: anchor.pin,
          recoveryPassphrase: anchor.passphrase,
          recoveryFile: anchor.recoveryFile,
        );
        final owner = await anchor.enrollment.signIn(anchor.pin);
        final source = File(p.join(root.path, 'checkpoint.wpca'));
        final secret = const Uuid().v4();
        final checkpoint = await anchor.enrollment.refreshCheckpoint(
          owner: owner,
          sourceFile: anchor.recoveryFile,
          sourcePassphrase: anchor.passphrase,
          destination: source,
          newPassphrase: secret,
        );
        final reference = checkpoint.reference!;
        expect(RegExp(r'^[a-f0-9]{192}$').hasMatch(reference), isTrue);
        expect(reference.substring(0, 64), checkpoint.digest);
        expect(
          sha256.convert(await source.readAsBytes()).toString(),
          checkpoint.digest,
        );
        final anchorTrust = await anchor.trust();
        expect(anchorTrust.authorityVersion, 1);

        Future<CompanyIdentity> recover(
          _Device target, {
          CompanyRecoveryFork? fork,
          String? selection,
          File? file,
          File? destination,
          String? sourcePassphrase,
          String? expected,
        }) => target.enrollment.recover(
          policy: _policy,
          sourceFile: file ?? source,
          sourcePassphrase: sourcePassphrase ?? secret,
          expectedCheckpoint: expected ?? reference,
          newPin: target.pin,
          newRecoveryPassphrase: target.passphrase,
          newRecoveryFile: destination ?? target.recoveryFile,
          fork: fork,
          selectedHead: selection,
        );

        final b = await device('b');
        final c = await device('c');
        final bIdentity = await recover(b);
        final cIdentity = await recover(c);
        final revoked = <String>{};
        Future<CompanyAuthorityHead> revokeAndExport(_Device sibling) async {
          final service = sibling.enrollment;
          final admin = await service.signIn(sibling.pin);
          final reader = await service.createRestrictedUser(
            owner: admin,
            requestId: const Uuid().v4(),
            name: 'Reader ${sibling.name}',
            pin: _pin(),
          );
          await service.disableRestrictedUser(
            owner: admin,
            userId: reader.userId,
            requestId: const Uuid().v4(),
          );
          revoked.add(reader.userId);
          return service.exportAuthorityHead(owner: admin);
        }

        final bHead = await revokeAndExport(b);
        final cHead = await revokeAndExport(c);
        expect(revoked, hasLength(2));
        final bTrust = await b.trust();
        final cTrust = await c.trust();
        expect(bTrust.authorityVersion, 2);
        expect(cTrust.authorityVersion, 2);
        expect(cHead.commitment, isNot(bHead.commitment));
        final originalFacts = (await anchor
            .signedFacts())[anchorTrust.factsCommitment]!;
        final bFacts = (await b.signedFacts())[bTrust.factsCommitment]!;
        final cFacts = (await c.signedFacts())[cTrust.factsCommitment]!;

        Future<String> history(_Device target, {required bool choseB}) async {
          final rows = await target.signedFacts();
          final witness = await target.db
              .select(target.db.companyBootstrapWitnesses)
              .getSingle();
          final selected = choseB
              ? bTrust.factsCommitment
              : cTrust.factsCommitment;
          expect(
            rows.keys,
            unorderedEquals([
              anchorTrust.factsCommitment,
              selected,
              witness.factsCommitment,
            ]),
          );
          expect(rows[anchorTrust.factsCommitment] == originalFacts, isTrue);
          expect(rows[selected] == (choseB ? bFacts : cFacts), isTrue);
          final signed = jsonDecode(rows[witness.factsCommitment]!) as Map;
          final manifest = signed['body']['rotation']['manifest'] as Map;
          expect(manifest['v'], 3);
          expect(manifest['previous'], selected);
          expect(
            manifest['resolution']['other'] == (choseB ? cFacts : bFacts),
            isTrue,
          );
          return sha256
              .convert(utf8.encode(canonicalJoinTest(rows)))
              .toString();
        }

        final expectedHeads = [bHead.commitment, cHead.commitment]..sort();
        final first = reverse ? cHead : bHead;
        final second = reverse ? bHead : cHead;
        Future<bool> observe(String bytes) =>
            anchor.enrollment.observeAuthorityHead(signedHead: bytes);
        final denied = throwsA(isA<CompanyBootstrapRefusal>());

        final clean = await anchor.snapshot();
        await expectLater(observe('{'), denied);
        expect(await anchor.snapshot(), clean);
        expect(await observe(first.bytes), isFalse);
        final one = await anchor.snapshot();
        expect(await observe(first.bytes), isFalse);
        expect(await anchor.snapshot(), one);
        final forged = jsonDecode(second.bytes) as Map<String, dynamic>;
        expect(canonicalJoinTest(forged) == second.bytes, isTrue);
        final signature = base64Decode(forged['signature'] as String);
        signature[0] ^= 1;
        forged['signature'] = base64Encode(signature);
        await expectLater(observe(canonicalJoinTest(forged)), denied);
        expect(await anchor.snapshot(), one);
        expect(await anchor.enrollment.pendingAuthorityFork(), isNull);

        if (!reverse) {
          anchor.publisher.loseHoldReplyFor = companyCustodyNamespace(
            anchor.namespace,
          );
        }
        expect(await observe(second.bytes), isTrue);
        expect(anchor.publisher.loseHoldReplyFor, isNull);
        expect(owner.isValid, isFalse);
        expect(anchor.enrollment.currentCompanySession, isNull);
        final held = await anchor.snapshot();
        expect(await observe(first.bytes), isTrue);
        expect(await observe(second.bytes), isTrue);
        expect(await anchor.snapshot(), held);
        expect(
          (await anchor.enrollment.pendingAuthorityFork())!.heads,
          expectedHeads,
        );
        await anchor.reopen();
        expect(
          await anchor.enrollment.readStatus(),
          CompanyBootstrapStatus.needsRecovery,
        );
        await expectLater(anchor.enrollment.signIn(anchor.pin), denied);
        final fork = (await anchor.enrollment.pendingAuthorityFork())!;
        expect(fork.heads, expectedHeads);
        expect(await anchor.snapshot(), held);
        final offline = await device('offline-observer', observer: anchor);
        final offlineFork = (await offline.enrollment.pendingAuthorityFork())!;
        expect(offlineFork.heads, expectedHeads);
        final offlineBefore = await offline.snapshot();

        final d = await device('resolution');
        final pristine = await d.snapshot();
        Future<void> stillFresh(_Device target, String before) async {
          expect(await target.snapshot(), before);
          expect(target.enrollment.currentCompanySession, isNull);
          expect(
            await target.enrollment.readStatus(),
            CompanyBootstrapStatus.unjoined,
          );
          expect(await target.recoveryFile.exists(), isFalse);
        }

        Future<void> refusesWithoutMutation(
          Future<CompanyIdentity> operation, {
          Matcher? failure,
        }) async {
          await expectLater(operation, failure ?? denied);
          await stillFresh(d, pristine);
        }

        await refusesWithoutMutation(
          recover(
            d,
            fork: fork,
            selection: bHead.commitment,
            file: File(p.join(root.path, 'missing.wpca')),
          ),
          failure: throwsA(
            anyOf(isA<FileSystemException>(), isA<CompanyBootstrapRefusal>()),
          ),
        );
        final originalDigest = sha256.convert(
          await anchor.recoveryFile.readAsBytes(),
        );
        await refusesWithoutMutation(
          recover(
            d,
            fork: fork,
            selection: bHead.commitment,
            expected: checkpoint.digest,
          ),
        );
        final wrongSignature = reference.replaceRange(
          64,
          65,
          reference[64] == '0' ? '1' : '0',
        );
        await refusesWithoutMutation(
          recover(
            d,
            fork: fork,
            selection: bHead.commitment,
            expected: wrongSignature,
          ),
        );
        await refusesWithoutMutation(
          recover(
            d,
            fork: fork,
            selection: bHead.commitment,
            expected: '$originalDigest${reference.substring(64)}',
          ),
        );
        // This authentic package predates registration of the shared checkpoint.
        await refusesWithoutMutation(
          recover(
            d,
            fork: fork,
            selection: bHead.commitment,
            file: anchor.recoveryFile,
            sourcePassphrase: anchor.passphrase,
            expected: originalDigest.toString(),
          ),
        );
        await refusesWithoutMutation(
          recover(d, fork: fork, selection: anchorTrust.factsCommitment),
        );

        final published = File(p.join(root.path, 'unconfirmed.wpca'));
        final next = reverse ? await device('successor') : null;
        Future<CompanyIdentity> recoverPublished(
          _Device target,
          String? activation,
        ) => target.enrollment.recover(
          policy: _policy,
          sourceFile: published,
          sourcePassphrase: d.passphrase,
          expectedCheckpoint: activation,
          newPin: target.pin,
          newRecoveryPassphrase: target.passphrase,
          newRecoveryFile: target.recoveryFile,
        );
        final resolutionInstallation = d.installation.identity!.id.value;
        String? pendingHistory;
        Digest? pendingPackage;
        if (next != null) {
          final interruption = StateError('Lost recovery publication reply');
          d.publisher.failAfterWrite = interruption;
          await expectLater(
            recover(
              d,
              fork: fork,
              selection: bHead.commitment,
              destination: published,
            ),
            throwsA(same(interruption)),
          );
          expect(await published.length(), greaterThan(0));
          pendingPackage = sha256.convert(await published.readAsBytes());
          pendingHistory = await history(d, choseB: true);

          Future<void> expectPending() async {
            expect(
              await d.enrollment.readStatus(),
              CompanyBootstrapStatus.pendingRecovery,
            );
            expect(await d.installation.readCompanyTrust(d.db), isNull);
            expect(d.enrollment.currentCompanySession, isNull);
            expect(await d.recoveryFile.exists(), isFalse);
            expect(await history(d, choseB: true), pendingHistory);
            expect(
              sha256.convert(await published.readAsBytes()),
              pendingPackage,
            );
          }

          await expectPending();
          final fresh = await next.snapshot();
          for (final activation in [null, pendingPackage.toString()]) {
            await expectLater(recoverPublished(next, activation), denied);
            await stillFresh(next, fresh);
          }
          expect(await anchor.snapshot(), held);
          await d.reopen();
          await expectPending();
          await expectLater(d.enrollment.signIn(d.pin), denied);
          final beforeMixedRetry = await d.snapshot();
          await expectLater(
            recover(d, fork: fork, selection: cHead.commitment),
            denied,
          );
          expect(await d.snapshot(), beforeMixedRetry);
          await expectPending();
          await expectLater(
            recover(
              d,
              fork: fork,
              selection: bHead.commitment,
              destination: published,
            ),
            throwsA(
              isA<CompanyBootstrapRefusal>().having(
                (e) => e.message,
                'message',
                contains('fresh destination'),
              ),
            ),
          );
          await expectPending();
        }

        final identity = await recover(
          d,
          fork: fork,
          selection: bHead.commitment,
        );
        final resolvedHistory = await history(d, choseB: true);
        expect(d.installation.identity!.id.value, resolutionInstallation);
        if (reverse) {
          expect(resolvedHistory, pendingHistory);
          expect(sha256.convert(await published.readAsBytes()), pendingPackage);
          expect(
            sha256.convert(await d.recoveryFile.readAsBytes()),
            pendingPackage,
          );
        }
        for (final restored in [bIdentity, cIdentity, identity]) {
          expect(restored.companyId, original.companyId);
          expect(restored.shopId, original.shopId);
          expect(restored.userId, original.userId);
        }
        final devices = [anchor, b, c, d];
        expect({
          for (final item in devices) item.installation.identity!.id.value,
        }, hasLength(4));
        expect({
          for (final item in devices)
            base64Encode(item.installation.identity!.publicKey),
        }, hasLength(4));
        expect({
          original.deviceId,
          bIdentity.deviceId,
          cIdentity.deviceId,
          identity.deviceId,
        }, hasLength(4));
        final resolvedTrust = await d.trust();
        expect(resolvedTrust.authorityVersion, 3);
        expect({
          for (final trust in [anchorTrust, bTrust, cTrust, resolvedTrust])
            base64Encode(trust.rootKey),
        }, hasLength(4));
        final resolvedFloors = d.installation.knownSecurityFloors;
        expect(resolvedFloors['authority.${original.companyId}'], 3);
        for (final sibling in [b, c]) {
          for (final floor
              in sibling.installation.knownSecurityFloors.entries) {
            expect(
              resolvedFloors[floor.key],
              greaterThanOrEqualTo(floor.value),
            );
          }
        }
        expect(await d.recoveryFile.length(), greaterThan(0));
        final destination = sha256.convert(await d.recoveryFile.readAsBytes());
        expect(destination.toString(), isNot(checkpoint.digest));
        expect(
          sha256.convert(await source.readAsBytes()).toString(),
          checkpoint.digest,
        );
        final decided = await anchor.snapshot();
        expect(decided, isNot(held));
        await anchor.reopen();
        expect(
          await anchor.enrollment.readStatus(),
          CompanyBootstrapStatus.needsRecovery,
        );
        expect(await anchor.snapshot(), decided);
        final pinned = (await anchor.enrollment.pendingAuthorityFork())!;
        expect(pinned.heads, expectedHeads);
        // A valid PIN retry can advance the protected attempt counter's CAS
        // revision, but no SQL or protected payload may be replaced.
        final beforeRetry = await d.snapshot(includeRevisions: false);
        final repeated = await recover(
          d,
          fork: pinned,
          selection: bHead.commitment,
        );
        expect(repeated.companyId, identity.companyId);
        expect(repeated.deviceId, identity.deviceId);
        expect(repeated.packageId, identity.packageId);
        expect(await d.snapshot(includeRevisions: false), beforeRetry);
        expect(await anchor.snapshot(), decided);
        expect(sha256.convert(await d.recoveryFile.readAsBytes()), destination);

        await d.reopen();
        expect(await d.enrollment.readStatus(), CompanyBootstrapStatus.active);
        final restoredOwner = await d.enrollment.signIn(d.pin);
        expect(restoredOwner.identity.userId, original.userId);
        expect(restoredOwner.identity.deviceId, identity.deviceId);
        expect((await d.trust()).encode(), resolvedTrust.encode());
        expect(d.installation.knownSecurityFloors, resolvedFloors);
        for (final id in revoked) {
          expect(d.installation.knownSecurityFloors['revocation.user.$id'], 1);
        }
        expect(await history(d, choseB: true), resolvedHistory);
        if (next != null) {
          final active = await d.enrollment.currentCheckpoint(
            owner: restoredOwner,
          );
          final activation = active.reference!;
          expect(activation.substring(0, 64), pendingPackage.toString());
          final successor = await recoverPublished(next, activation);
          expect(successor.companyId, original.companyId);
          expect(successor.shopId, original.shopId);
          expect(successor.userId, original.userId);
          expect(successor.deviceId, isNot(identity.deviceId));
          expect((await next.trust()).authorityVersion, 4);
          expect(sha256.convert(await published.readAsBytes()), pendingPackage);
        }
        final stable = await d.snapshot();
        for (final stale in [first, second]) {
          expect(
            await d.enrollment.observeAuthorityHead(signedHead: stale.bytes),
            isFalse,
          );
        }
        expect(await d.snapshot(), stable);
        expect(await d.enrollment.pendingAuthorityFork(), isNull);
        expect(restoredOwner.isValid, isTrue);

        final e = await device('competing');
        final unused = await e.snapshot();
        await expectLater(
          recover(e, fork: pinned, selection: cHead.commitment),
          denied,
        );
        await stillFresh(e, unused);
        expect(await anchor.snapshot(), decided);
        expect(await offline.snapshot(), offlineBefore);

        if (!reverse) {
          await recover(e, fork: offlineFork, selection: cHead.commitment);
          await history(e, choseB: false);
          final alternative = await e.signInAndExport();
          expect((await e.trust()).authorityVersion, 3);
          expect(
            await d.enrollment.observeAuthorityHead(
              signedHead: alternative.bytes,
            ),
            isTrue,
          );
          expect(restoredOwner.isValid, isFalse);
          await d.reopen();
          expect(
            await d.enrollment.readStatus(),
            CompanyBootstrapStatus.needsRecovery,
          );
          await expectLater(d.enrollment.signIn(d.pin), denied);
          expect(
            sha256.convert(await d.recoveryFile.readAsBytes()),
            destination,
          );
          expect(await history(d, choseB: true), resolvedHistory);
        } else {
          // A third signed successor arrives after the resolution file has
          // been written but before the observer can pin the decision.
          final third = await device('third-head');
          await recover(third);
          final thirdHead = await third.signInAndExport();
          expect(expectedHeads, isNot(contains(thirdHead.commitment)));
          var arrived = false;
          e.publisher.afterWrite = () async {
            expect(await e.recoveryFile.exists(), isTrue);
            expect(await e.installation.readCompanyTrust(e.db), isNull);
            expect(
              await offline.enrollment.observeAuthorityHead(
                signedHead: thirdHead.bytes,
              ),
              isTrue,
            );
            arrived = true;
          };
          await expectLater(
            recover(e, fork: offlineFork, selection: cHead.commitment),
            denied,
          );
          expect(arrived, isTrue);
          expect(await offline.snapshot(), isNot(offlineBefore));
          expect(await e.installation.readCompanyTrust(e.db), isNull);
          await e.reopen();
          expect(
            await e.enrollment.readStatus(),
            CompanyBootstrapStatus.pendingRecovery,
          );
          expect(await e.installation.readCompanyTrust(e.db), isNull);
          await expectLater(e.enrollment.signIn(e.pin), denied);
          expect(await anchor.snapshot(), decided);
          expect(await d.snapshot(), stable);
          // Two valid activated children share D, but D has never registered
          // a resolver policy. A linear activation is not a resolution grant.
          final unregistered = await d.enrollment.currentCheckpoint(
            owner: restoredOwner,
          );
          expect(unregistered.version, 0);
          final sibling = await device('unregistered');
          await recoverPublished(sibling, unregistered.reference!);
          final serialZero = [
            await next!.signInAndExport(),
            await sibling.signInAndExport(),
          ];
          for (final child in serialZero) {
            expect(
              await d.enrollment.observeAuthorityHead(signedHead: child.bytes),
              identical(child, serialZero.last),
            );
          }
          await d.reopen();
          expect(
            await d.enrollment.readStatus(),
            CompanyBootstrapStatus.needsRecovery,
          );
          final frozen = await d.snapshot();
          await expectLater(d.enrollment.pendingAuthorityFork(), denied);
          for (final child in serialZero.reversed) {
            expect(
              await d.enrollment.observeAuthorityHead(signedHead: child.bytes),
              isTrue,
            );
          }
          expect(await d.snapshot(), frozen);
          await expectLater(d.enrollment.pendingAuthorityFork(), denied);
        }
      },
      timeout: const Timeout(Duration(minutes: 8)),
    );
  }
}
