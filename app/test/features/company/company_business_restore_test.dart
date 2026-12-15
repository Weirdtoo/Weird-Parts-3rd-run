import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hashes;
import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;
import 'package:uuid/uuid.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/backup/backup_codec.dart';
import 'package:wired_parts/features/company/company_bootstrap.dart'
    show CompanyBootstrapRefusal;
import 'package:wired_parts/features/installation/installation_security.dart';
import 'package:wired_parts/features/job_line_commands/job_line_commands.dart';

import 'company_join_test.dart'
    show JoinActivationStore, advanceJoinFloor, canonicalJoinTest, sqlSnapshot;

String _id() => const Uuid().v4();
String _pin() => Random.secure().nextInt(10000).toString().padLeft(4, '0');
String _hash(List<int> bytes) => hashes.sha256.convert(bytes).toString();
Uint8List _image(int red) {
  final image = img.Image(width: 6, height: 4);
  img.fill(image, color: img.ColorRgb8(red, 32, 48));
  return img.encodePng(image);
}

// Exercise the schema check with an otherwise authentic archive, without
// rewriting the signed payload or changing SQLite's on-disk user_version.
final class _ArchiveDatabase extends AppDatabase {
  _ArchiveDatabase(super.executor) : super.forTesting();

  bool reportFutureSchema = false;

  @override
  int get schemaVersion => super.schemaVersion + (reportFutureSchema ? 1 : 0);
}

final class _Shop {
  _Shop(this.root);

  final Directory root;
  final store = JoinActivationStore();
  final pin = _pin();
  final password = _id();
  late CompanyEnrollment enrollment;
  AppDatabase get db => enrollment.db;
  OwnerSession get owner => enrollment.currentSession!;
  InstallationSecurity get installation => enrollment.installation;
  String get generation => installation.receivingStoreGeneration!.value;
  CompanyJobCommands get jobs => CompanyJobCommands(enrollment: enrollment);
  File get archive => File('${root.path}/business.wpb');

  static Future<_Shop> create() async {
    final root = await Directory.systemTemp.createTemp('company-restore-');
    addTearDown(() => root.delete(recursive: true));
    final shop = _Shop(root);
    await shop._open();
    addTearDown(() => shop.db.close());
    await shop.enrollment.create(
      companyName: 'Business restore fixture',
      policy: CompanyContinuityPolicy.localContinuity,
      pin: shop.pin,
      recoveryPassphrase: _id(),
      recoveryFile: File('${root.path}/authority.wpca'),
    );
    await shop.signIn();
    return shop;
  }

  Future<void> _open() async {
    final database = _ArchiveDatabase(
      NativeDatabase(File('${root.path}/shop.sqlite')),
    );
    final security = InstallationSecurity(
      store: store,
      namespace: 'synthetic.business-restore',
    );
    enrollment = CompanyEnrollment(installation: security, db: database);
    await security.start(database);
  }

  Future<void> restart() async {
    // Simulate loss of the process. Do not run the normal sign-out path.
    await db.close();
    await _open();
    expect(enrollment.currentCompanySession, isNull);
  }

  Future<OwnerSession> signIn() => enrollment.signIn(pin);
  Future<void> export() =>
      enrollment.exportBusinessArchive(owner, archive, password);

  Future<void> restore({BusinessRestoreStep? stop}) {
    final stopped = StateError('Interrupted at $stop');
    final action = enrollment.restoreBusinessArchive(
      owner,
      archive,
      password,
      afterStep: (step) async {
        if (step == stop) throw stopped;
      },
    );
    if (stop == null) return action;
    return expectLater(action, throwsA(same(stopped)));
  }

  Future<CompanyJob> createJob(String name) async {
    final id = _id();
    await jobs.createJob(
      CreateJob(
        companyId: owner.identity.companyId,
        shopId: owner.identity.shopId,
        jobId: id,
        requestId: _id(),
        name: name,
      ),
      ownerSession: owner,
    );
    return (await db.select(db.companyJobs).get()).singleWhere(
      (record) => record.jobId == id,
    );
  }

  Future<String> snapshot() async => _hash(
    utf8.encode(
      canonicalJoinTest({
        'sql': await sqlSnapshot(db),
        'protected': {
          for (final entry in store.states.entries)
            entry.key: [entry.value.revision, _hash(entry.value.bytes)],
        },
      }),
    ),
  );

  Future<AppSetting> journal() async => (await db.select(db.appSettings).get())
      .singleWhere((row) => row.key.startsWith('company_restore_journal_v1.'));
}

void main() {
  final refused = throwsA(isA<CompanyBootstrapRefusal>());

  test(
    'unsupported line history keeps the original receiving store active',
    () async {
      final shop = await _Shop.create();
      await shop.export();
      final generation = shop.generation;
      final session = shop.owner;
      await shop.db.customStatement(
        "INSERT INTO job_line_baselines (company_id,line_id,shop_id,baseline_id,baseline_bytes,projection_bytes) "
        "VALUES ('c','l','s','b','old','projection')",
      );
      await expectLater(shop.restore(), refused);
      expect(shop.generation, generation);
      expect(shop.owner, same(session));
      expect(
        (await shop.db.select(shop.db.jobLineBaselines).get())
            .single
            .baselineBytes,
        'old',
      );
      expect(
        await shop.db.settingsDao.getSetting('company_restore_head_v1'),
        isNull,
      );
    },
  );

  test('older archive repairs a missing Job and preserves newer signed work, photo and policy', () async {
    final shop = await _Shop.create();
    final archiveJob = await shop.createJob('Before archive');
    final projection = (await shop.db.select(shop.db.jobs).get()).single;
    final company = shop.enrollment;
    final first = await company.saveCompanyPhoto(shop.owner, _image(8));
    await shop.export();
    final originalFile = _hash(await shop.archive.readAsBytes());

    final pending = await shop.createJob('Pending authored work');
    expect(pending.outgoing, isTrue);
    final latest = await company.saveCompanyPhoto(shop.owner, _image(229));
    expect(latest.id, first.id);
    expect(latest.revision, first.revision + 1);
    expect(latest.sha256, isNot(first.sha256));

    final disabled = await company.createRestrictedUser(
      owner: shop.owner,
      requestId: _id(),
      name: 'Retired',
      pin: _pin(),
    );
    await company.disableRestrictedUser(
      owner: shop.owner,
      userId: disabled.userId,
      requestId: _id(),
    );
    final pin = _pin();
    final active = await company.createRestrictedUser(
      owner: shop.owner,
      requestId: _id(),
      name: 'Reader',
      pin: pin,
    );
    Future<int> attempts() async =>
        (await shop.enrollment.userLifecycleStatus(userId: active.userId))!
            .attemptsRemaining;
    final initial = await attempts();
    final wrong = ((int.parse(pin) + 1) % 10000).toString().padLeft(4, '0');
    await expectLater(company.signInUser(active.userId, wrong), refused);
    expect(await attempts(), initial - 1);
    final floor = 'revocation.device.${_id()}';
    await advanceJoinFloor(shop.store, shop.installation.namespace, floor, 1);
    await shop.installation.reconcile(shop.db);
    final owner = await shop.signIn();
    final floors = shop.installation.knownSecurityFloors;
    expect(floors[floor], 1);
    final identity = shop.installation.identity!;
    final priorGeneration = shop.generation;
    final permit = await company.deviceSyncPermit();

    // Lose only the cached projection. Both signed operations remain intact.
    final jobs = shop.db.jobs;
    expect(
      await (shop.db.delete(
        jobs,
      )..where((t) => t.id.equals(archiveJob.jobId))).go(),
      1,
    );
    expect((await shop.db.select(jobs).get()).single.id, pending.jobId);
    await shop.restore();
    expect(company.currentCompanySession, isNull);
    expect(owner.isValid, isFalse);
    expect(permit.requireLive, refused);
    expect(shop.generation, isNot(priorGeneration));
    final restoredGeneration = shop.generation;
    final journal = await shop.journal();
    await shop.restart();
    expect(shop.installation.canUseCompanyOperations, isTrue);
    expect(shop.generation, restoredGeneration);
    expect(shop.installation.identity!.id.value, identity.id.value);
    expect(
      shop.installation.identity!.generation.value,
      identity.generation.value,
    );
    expect(shop.installation.identity!.publicKey, identity.publicKey);
    expect(shop.installation.knownSecurityFloors, floors);
    expect(await attempts(), initial - 1);
    final users = await shop.enrollment.listCompanyUsers();
    expect(
      users.singleWhere((u) => u.userId == disabled.userId).disabled,
      isTrue,
    );
    expect(
      users.singleWhere((u) => u.userId == active.userId).available,
      isTrue,
    );
    final current = await shop.signIn();
    expect(current.identity.userId, owner.identity.userId);
    final restored = await shop.jobs.listJobs(ownerSession: current);
    expect(restored, hasLength(2));
    expect(restored, contains(projection));
    expect(
      restored.singleWhere((j) => j.id == pending.jobId).name,
      'Pending authored work',
    );
    // Drift row equality includes operation, audit, receipt, IDs and outgoing.
    expect(
      await shop.db.select(shop.db.companyJobs).get(),
      unorderedEquals([archiveJob, pending]),
    );
    final photo = (await shop.enrollment.companyPhoto(current))!;
    expect(photo.id, latest.id);
    expect(photo.revision, latest.revision);
    expect(_hash(photo.bytes), latest.sha256);
    expect(photo.bytes, latest.bytes);
    expect(await shop.journal(), journal);
    expect(_hash(await shop.archive.readAsBytes()), originalFile);
    await shop.createJob('After restore');
    expect(await shop.jobs.listJobs(ownerSession: current), hasLength(3));
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('wrong shop, damaged ciphertext, future schema, unknown version and missing photo refuse before activation', () async {
    final shop = await _Shop.create();
    final other = await _Shop.create();
    final owner = shop.owner;
    await shop.createJob('Archived');
    await shop.enrollment.saveCompanyPhoto(owner, _image(12));
    await shop.export();
    await other.createJob('Different company');
    await other.export();
    final codec = BackupCodec();
    final original = await shop.archive.readAsBytes();
    final payload = await codec.decrypt(original, shop.password);
    expect(payload.photos, isEmpty);
    final plain = utf8.decode(payload.sqliteBytes);
    final body = (jsonDecode(plain) as Map)['body'] as Map;
    final data = body['data'] as Map;
    expect(data.keys, unorderedEquals(['tables', 'photo']));
    expect((data['tables'] as Map).keys, isNot(contains('app_settings')));
    for (final name in [
      'floors',
      'seed',
      'rootSeed',
      'sessionId',
      'recoverySeed',
    ]) {
      expect(plain.contains('"$name":'), isFalse);
    }
    Future<void> reject(File file, String password, Matcher error) async {
      final before = await shop.snapshot();
      await expectLater(
        shop.enrollment.restoreBusinessArchive(owner, file, password),
        error,
      );
      expect(await shop.snapshot(), before);
      expect(shop.enrollment.currentSession, same(owner));
    }

    final damaged = File('${shop.root.path}/damaged.wpb');
    final altered = Uint8List.fromList(original);
    altered[altered.length - 1] ^= 1;
    await damaged.writeAsBytes(altered);
    await reject(damaged, shop.password, throwsA(isA<BackupFormatException>()));
    await reject(other.archive, other.password, refused);

    Future<void> changeArchive(void Function(Map body) change) async {
      final envelope = jsonDecode(plain) as Map;
      change(envelope['body'] as Map);
      final bytes = await codec.encrypt(
        BackupPayload(
          createdAt: payload.createdAt,
          sourceDeviceId: payload.sourceDeviceId,
          sqliteBytes: Uint8List.fromList(
            utf8.encode(canonicalJoinTest(envelope)),
          ),
          photos: payload.photos,
        ),
        shop.password,
      );
      await damaged.writeAsBytes(bytes, flush: true);
      await reject(damaged, shop.password, refused);
    }

    await changeArchive((body) => body['v'] = 999);
    final futureFile = File('${shop.root.path}/future.wpb');
    final database = shop.db as _ArchiveDatabase;
    database.reportFutureSchema = true;
    try {
      await shop.enrollment.exportBusinessArchive(
        owner,
        futureFile,
        shop.password,
      );
    } finally {
      database.reportFutureSchema = false;
    }
    final futurePayload = await codec.decrypt(
      await futureFile.readAsBytes(),
      shop.password,
    );
    final futureBody = jsonDecode(
      utf8.decode(futurePayload.sqliteBytes),
    )['body'];
    expect(futureBody['schema'], database.schemaVersion + 1);
    expect(futureBody['v'], body['v']);
    await reject(futureFile, shop.password, refused);
    await changeArchive((body) {
      final data = body['data'] as Map;
      final photo = jsonDecode(data['photo'] as String) as Map;
      photo.remove('asset');
      data['photo'] = canonicalJoinTest(photo);
    });
    // Test the photo verifier separately with a valid, unchanged archive.
    // The only damage here is the locally pending JPEG, after export.
    await shop.enrollment.saveCompanyPhoto(owner, _image(222));
    const photoKey = 'company_shop_photo_v1';
    final saved = (await shop.db.settingsDao.getSetting(photoKey))!;
    final local = jsonDecode(saved) as Map;
    local['asset'] = base64Encode([1, 2, 3]);
    await shop.db.settingsDao.setSetting(photoKey, canonicalJoinTest(local));
    await reject(shop.archive, shop.password, refused);
    expect(await shop.archive.readAsBytes(), original);
  }, timeout: const Timeout(Duration(minutes: 2)));

  for (final stop in BusinessRestoreStep.values) {
    test(
      'cold restart after ${stop.name} keeps pending work and one store generation',
      () async {
        final shop = await _Shop.create();
        final old = await shop.createJob('Already archived');
        await shop.export();
        final pending = await shop.createJob('Pending');
        final photo = await shop.enrollment.saveCompanyPhoto(
          shop.owner,
          _image(70),
        );
        final prior = shop.generation;
        final oldOwner = shop.owner;
        final permit = await shop.enrollment.deviceSyncPermit();
        await shop.restore(stop: stop);
        if (stop != BusinessRestoreStep.journal) {
          expect(oldOwner.isValid, isFalse);
          expect(permit.requireLive, refused);
        }
        final retained = await shop.journal();
        await shop.restart();
        final current = await shop.signIn();
        final after = shop.generation;
        if (stop == BusinessRestoreStep.journal) {
          expect(after, prior);
        } else {
          expect(after, isNot(prior));
        }
        expect(
          await shop.db.select(shop.db.companyJobs).get(),
          unorderedEquals([old, pending]),
        );
        expect(await shop.jobs.listJobs(ownerSession: current), hasLength(2));
        expect(
          (await shop.enrollment.companyPhoto(current))!.sha256,
          photo.sha256,
        );
        expect(await shop.journal(), retained);
        await shop.restart();
        await shop.signIn();
        expect(shop.generation, after);
        expect(await shop.journal(), retained);
      },
      timeout: const Timeout(Duration(minutes: 2)),
    );
  }

  test(
    'damaged preservation journal leaves fenced cold startup locked',
    () async {
      final shop = await _Shop.create();
      await shop.createJob('Archived');
      await shop.export();
      final pending = await shop.createJob('Only local copy');
      await shop.restore(stop: BusinessRestoreStep.fence);
      final row = await shop.journal();
      await shop.db.settingsDao.setSetting(row.key, '{}');
      await shop.restart();
      expect(shop.installation.canUseCompanyOperations, isFalse);
      expect(
        await shop.db.select(shop.db.companyJobs).get(),
        contains(pending),
      );
      expect((await shop.journal()).value, '{}');
      await shop.db.settingsDao.setSetting(row.key, row.value);
      await shop.restart();
      await shop.signIn();
      expect(
        await shop.db.select(shop.db.companyJobs).get(),
        contains(pending),
      );
      expect(await shop.journal(), row);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}
