import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;
import 'package:sqlite3/sqlite3.dart' as raw;
import 'package:uuid/uuid.dart';
import 'package:wired_parts/core/new_id.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/catalog/catalog_repository.dart';
import 'package:wired_parts/features/catalog/part_photo_store.dart';
import 'package:wired_parts/features/company/company_store_markers.dart';
import 'package:wired_parts/features/edit_drafts/edit_drafts.dart';
import 'package:wired_parts/features/jobs/job_line_qty.dart';
import 'package:wired_parts/features/jobs/jobs_repository.dart';
import 'package:wired_parts/features/warehouse/warehouse_repository.dart';

import '../../tool/mock_shop/adapter.dart';
import '../../tool/mock_shop/fixture.dart';
import '../../tool/mock_shop_app.dart' as inspection;

bool _sameBytes(List<int>? a, List<int>? b) {
  if (a == null || b == null) return a == b;
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

void _removePath(String path) {
  switch (FileSystemEntity.typeSync(path, followLinks: false)) {
    case FileSystemEntityType.link:
      Link(path).deleteSync();
    case FileSystemEntityType.directory:
      for (final child in Directory(path).listSync(followLinks: false)) {
        _removePath(child.path);
      }
      Directory(path).deleteSync();
    case FileSystemEntityType.file:
      File(path).deleteSync();
    case FileSystemEntityType.notFound:
      break;
    default:
      throw StateError('Unexpected synthetic test path type');
  }
}

void _mutateDatabase(File file, void Function(raw.Database db) mutate) {
  final db = raw.sqlite3.open(file.path);
  try {
    mutate(db);
  } finally {
    db.dispose();
  }
}

void main() {
  late MockShopFixture fixture;
  final opened = <MockLocalWorkspace>[];
  final profileIds = <String>[];
  final profileFor = <MockLocalWorkspace, String>{};
  final extraPaths = <String>[];

  String profileId() {
    final value = 'resume-${const Uuid().v4()}';
    profileIds.add(value);
    return value;
  }

  Future<MockLocalWorkspace> create({bool imported = true}) async {
    final id = profileId();
    final workspace = await MockLocalWorkspace.createProfile(profileId: id);
    opened.add(workspace);
    profileFor[workspace] = id;
    if (imported) await workspace.import(fixture);
    return workspace;
  }

  Future<MockLocalWorkspace> resume(String id) async {
    final workspace = await MockLocalWorkspace.resumeProfile(
      profileId: id,
      fixture: fixture,
    );
    opened.add(workspace);
    profileFor[workspace] = id;
    return workspace;
  }

  Future<void> expectRefused(String id) async {
    final root = MockLocalWorkspace.profileRoot(id);
    final paths = [
      '${root.path}/wired_parts.sqlite',
      '${root.path}/wired_parts.sqlite-wal',
      '${root.path}/wired_parts.sqlite-shm',
      '${root.path}/owner',
      '${root.path}/profile.json',
    ];
    final before = {
      for (final path in paths)
        path: File(path).existsSync() ? File(path).readAsBytesSync() : null,
    };
    await expectLater(resume(id), throwsStateError);
    for (final path in paths) {
      final after = File(path).existsSync()
          ? File(path).readAsBytesSync()
          : null;
      expect(
        _sameBytes(before[path], after),
        isTrue,
        reason: 'Refused resume changed existing profile state',
      );
    }
  }

  Future<({MockLocalWorkspace workspace, String partId, String legacyDeviceId})>
  createWithPartDeviceLink({String? orphanColumn}) async {
    final workspace = await create();
    final partId =
        (await workspace.db.select(workspace.db.parts).get()).first.id;
    const legacyDeviceId = 'resume-legacy-device';
    final originDeviceId = workspace.deviceId;
    final timestamp = fixture.asOf.millisecondsSinceEpoch ~/ 1000;
    await workspace.close();
    _mutateDatabase(workspace.databaseFile, (db) {
      db.execute(
        'INSERT INTO devices '
        '(id, origin_device_id, created_at, modified_at, revision, name) '
        'VALUES (?, ?, ?, ?, ?, ?)',
        [
          legacyDeviceId,
          originDeviceId,
          timestamp,
          timestamp,
          1,
          'Synthetic legacy device',
        ],
      );
      db.execute(
        'INSERT INTO part_devices '
        '(id, origin_device_id, created_at, modified_at, revision, part_id, device_id) '
        'VALUES (?, ?, ?, ?, ?, ?, ?)',
        [
          'resume-part-device-link',
          originDeviceId,
          timestamp,
          timestamp,
          1,
          orphanColumn == 'part_id' ? 'missing-reference' : partId,
          orphanColumn == 'device_id' ? 'missing-reference' : legacyDeviceId,
        ],
      );
    });
    return (
      workspace: workspace,
      partId: partId,
      legacyDeviceId: legacyDeviceId,
    );
  }

  setUpAll(() {
    fixture = MockShopFixture.read(Directory('test/fixtures/mock_shop'));
  });
  tearDown(() async {
    for (final workspace in opened.reversed) {
      await workspace.close();
    }
    for (final id in profileIds) {
      final root = MockLocalWorkspace.profileRoot(id);
      _removePath(root.path);
      _removePath('${root.path}.lock');
    }
    for (final path in extraPaths) {
      _removePath(path);
    }
    opened.clear();
    profileIds.clear();
    profileFor.clear();
    extraPaths.clear();
  });

  test('profile identifiers cannot select arbitrary or default paths', () {
    for (final id in [
      '',
      '../default',
      '/tmp/default',
      'UPPER',
      'with space',
      List.filled(49, 'a').join(),
    ]) {
      expect(() => MockLocalWorkspace.profileRoot(id), throwsArgumentError);
    }
  });

  test(
    'native launch selection preserves temporary mode and requires intent',
    () {
      expect(
        inspection.mockProfileSelection({}).mode,
        inspection.MockProfileMode.temporary,
      );
      for (final mode in ['create', 'resume']) {
        final selection = inspection.mockProfileSelection({
          'MOCK_SHOP_PROFILE_MODE': mode,
          'MOCK_SHOP_PROFILE_ID': 'synthetic-profile',
        });
        expect(selection.mode.name, mode);
        expect(selection.profileId, 'synthetic-profile');
      }
      for (final environment in [
        {'MOCK_SHOP_PROFILE_ID': 'synthetic-profile'},
        {'MOCK_SHOP_PROFILE_MODE': 'resume'},
        {
          'MOCK_SHOP_PROFILE_MODE': 'automatic',
          'MOCK_SHOP_PROFILE_ID': 'synthetic-profile',
        },
      ]) {
        expect(
          () => inspection.mockProfileSelection(environment),
          throwsStateError,
        );
      }
      expect(
        () => inspection.mockProfileSelection({
          'MOCK_SHOP_PROFILE_MODE': 'resume',
          'MOCK_SHOP_PROFILE_ID': '../default',
        }),
        throwsArgumentError,
      );
    },
  );

  test(
    'persistent profiles refuse a nonfrozen fixture without mutation',
    () async {
      final alternate = MockShopFixture.decode(
        utf8.encode(jsonEncode(fixture.raw)),
        MockShopFixture.readSourceBytes(Directory('test/fixtures/mock_shop')),
        requireFrozen: false,
      );
      final workspace = await create(imported: false);
      final beforeImport = await workspace.publicBusinessDigest();
      await expectLater(workspace.import(alternate), throwsStateError);
      expect(await workspace.publicBusinessDigest() == beforeImport, isTrue);
      await workspace.import(fixture);
      await workspace.close();
      final before = workspace.databaseFile.readAsBytesSync();
      await expectLater(
        MockLocalWorkspace.resumeProfile(
          profileId: profileFor[workspace]!,
          fixture: alternate,
        ),
        throwsStateError,
      );
      expect(
        _sameBytes(before, workspace.databaseFile.readAsBytesSync()),
        isTrue,
      );
    },
  );

  test('initialized profile publishes only public ownership binding', () async {
    final workspace = await create(imported: false);
    final binding = File('${workspace.root.path}/profile.json');
    expect(binding.existsSync(), isFalse);
    await workspace.import(fixture);
    final record =
        jsonDecode(binding.readAsStringSync()) as Map<String, dynamic>;
    expect(record['format'], 1);
    expect(record['profile_id'], profileFor[workspace]);
    expect(record['root'], workspace.root.resolveSymbolicLinksSync());
    expect(record['fixture_sha256'], fixture.sha256Value);
    expect(record['schema_version'], kAppSchemaVersion);
    expect(record['device_id'], workspace.deviceId);
    expect(
      record.keys.any((key) => RegExp('pin|secret|verifier').hasMatch(key)),
      isFalse,
    );
  });

  test(
    'resume preserves edited rows, identities and PIN while locked',
    () async {
      final original = await create();
      final id = profileFor[original]!;
      final currentPin = ephemeralMockPin();
      await original.pin.setPin(currentPin);
      expect(await original.pin.unlock(currentPin), isTrue);
      final verifier = await original.db.settingsDao.getSetting(
        'editor_pin_hash',
      );
      final deviceId = original.deviceId;
      final repo = JobsRepository(original.db, deviceId);
      final lineId = fixture.nativeId('material', 'MAT-001-01');
      final line = (await repo.getJobLine(lineId))!;
      await repo.updateLine(
        lineId: line.id,
        partId: line.partId,
        brandVersionId: line.brandVersionId,
        customName: line.customName,
        customNotes: line.customNotes,
        neededQty: line.neededQty,
        shopPullQty: line.shopPullQty,
        uom: line.uom,
        notes: 'Deliberate resume regression edit',
      );
      final before = await original.publicBusinessDigest();
      final jobs = (await original.db.select(original.db.jobs).get())
          .map((job) => job.id)
          .toSet();
      final relationships =
          (await original.db
                  .customSelect(
                    'SELECT id, job_id, part_id, brand_version_id FROM job_lines ORDER BY id',
                  )
                  .get())
              .map((row) => row.data)
              .toList();
      await original.close();

      final restored = await resume(id);
      expect(restored.deviceId, deviceId);
      expect(restored.pin.isUnlocked, isFalse);
      expect(await restored.pin.isPinSet(), isTrue);
      expect(
        await restored.db.settingsDao.getSetting('editor_pin_hash') == verifier,
        isTrue,
        reason: 'Resume must preserve the existing PIN state',
      );
      expect(await restored.publicBusinessDigest() == before, isTrue);
      final restoredJobs = await restored.db.select(restored.db.jobs).get();
      expect(restoredJobs, hasLength(7));
      expect(restoredJobs.map((job) => job.id).toSet(), jobs);
      expect(
        (await restored.db
                .customSelect(
                  'SELECT id, job_id, part_id, brand_version_id FROM job_lines ORDER BY id',
                )
                .get())
            .map((row) => row.data)
            .toList(),
        relationships,
      );
      final restoredRepo = JobsRepository(restored.db, restored.deviceId);
      expect(
        (await restoredRepo.getJobLine(lineId))!.notes,
        'Deliberate resume regression edit',
      );
      final wrongPin =
          '${currentPin[0] == '0' ? '1' : '0'}${currentPin.substring(1)}';
      expect(await restored.pin.unlock(wrongPin), isFalse);
      expect(restored.pin.isUnlocked, isFalse);
      expect(await restored.pin.unlock(currentPin), isTrue);
      expect(await restored.publicBusinessDigest() == before, isTrue);
    },
  );

  test('Ponderosa keeps seven Jobs, quantities and Part photo through locked resume', () async {
    final shop = await create();
    final pin = ephemeralMockPin();
    await shop.pin.setPin(pin);
    expect(await shop.pin.unlock(pin), isTrue);
    final db = shop.db;
    final partId = fixture.nativeId('part', 'part-eaton-trbr20w-10-lw');
    final catalog = CatalogRepository(db, shop.pin, shop.deviceId);
    final photos = Directory('${shop.root.path}/part_photos');
    final image = img.Image(width: 16, height: 12);
    img.fill(image, color: img.ColorRgb8(35, 91, 197));
    final bytes = img.encodePng(image);
    Future<String> attach() =>
        catalog.attachPhoto(partId: partId, bytes: bytes, root: photos);
    shop.pin.lock();
    final locked = await shop.publicBusinessDigest();
    await expectLater(attach(), throwsStateError);
    expect(await shop.publicBusinessDigest(), locked);
    expect(await photos.exists(), isFalse);
    expect(await shop.pin.unlock(pin), isTrue);
    final path = await attach();
    final expectedHash = sha256.convert(PartPhotoStore.compress(bytes));
    Future<void> checkPhoto(MockLocalWorkspace profile) async {
      final part = await profile.db.partsDao.getPart(partId);
      expect(part!.photoPath, path);
      final file = await const PartPhotoStore().resolveFile(path, root: photos);
      expect(sha256.convert(await file.readAsBytes()), expectedHash);
    }

    await checkPhoto(shop);

    final jobs = JobsRepository(db, shop.deviceId);
    final lineId = fixture.nativeId('material', 'MAT-001-01');
    final afciId = fixture.nativeId('material', 'MAT-001-04');
    final supplier = fixture.nativeId('supplier', 'home-depot');
    // Keep the original Maple AFCI with one left, plus a distinct line
    // where a one-unit supplier allocation accounts for the remainder.
    for (final target in [lineId, afciId]) {
      final line = (await jobs.getJobLine(target))!;
      expect(line.jobId, fixture.nativeId('job', 'JOB-001'));
      await jobs.updateLine(
        lineId: target,
        partId: line.partId,
        brandVersionId: line.brandVersionId,
        customName: line.customName,
        customNotes: line.customNotes,
        neededQty: 5,
        shopPullQty: 4,
        uom: line.uom,
        notes: line.notes,
        splits: [if (target == lineId) (supplierId: supplier, qty: 1)],
      );
    }
    final split = (await jobs.orderSplitsForLine(lineId)).single;
    expect(split.supplierId, supplier);
    expect(split.quantity, 1);
    final before = await shop.publicBusinessDigest();
    await shop.close();

    final cold = await resume(profileFor[shop]!);
    expect(cold.deviceId, shop.deviceId);
    expect(cold.pin.isUnlocked, isFalse);
    expect(await cold.publicBusinessDigest(), before);
    expect(await cold.pin.unlock(pin), isTrue);
    await checkPhoto(cold);
    final restored = cold.db;
    final allJobs = await restored.select(restored.jobs).get();
    expect(
      allJobs.map((j) => j.id),
      unorderedEquals(
        fixture.jobs.keys.map((key) => fixture.nativeId('job', key)),
      ),
    );
    expect(allJobs.where((j) => j.status == 'active'), hasLength(5));
    expect(allJobs.where((j) => j.status == 'archived'), hasLength(2));
    final parts = await restored.select(restored.parts).get();
    final styles = {
      for (final row in await restored.select(restored.styles).get())
        row.id: row.categoryId,
    };
    final types = {
      for (final row in await restored.select(restored.types).get())
        row.id: row.styleId,
    };
    expect(parts, hasLength(59));
    for (final part in parts) {
      expect(part.categoryId, isNotNull);
      expect(part.styleId, isNotNull);
      expect(part.typeId, isNotNull);
      expect(styles[part.styleId], part.categoryId);
      expect(types[part.typeId], part.styleId);
    }
    final materials = await restored.select(restored.jobLines).get();
    expect(materials, hasLength(40));
    final restoredJobs = JobsRepository(restored, cold.deviceId);
    for (final entry in fixture.materials.entries) {
      final source = entry.value;
      final id = fixture.nativeId('material', entry.key);
      final saved = materials.singleWhere((m) => m.id == id);
      final variant = source['variant_id'] as String;
      expect(saved.jobId, fixture.nativeId('job', source['job_id']));
      expect(saved.partId, fixture.nativeId('part', variant));
      expect(saved.brandVersionId, fixture.nativeId('brand-version', variant));
      expect(saved.uom, source['stock_unit'] == 'each' ? 'ea' : 'ft');
      if (id != lineId && id != afciId) {
        expect(saved.neededQty, source['planned_qty']);
        expect(
          saved.shopPullQty,
          source['issued_qty'] -
              source['returned_qty'] +
              source['reserved_qty'],
        );
        continue;
      }
      expect((saved.neededQty, saved.shopPullQty), (5, 4));
      final allocations = await restoredJobs.orderSplitsForLine(id);
      expect(allocations, [if (id == lineId) split]);
      final qty = JobLineQty(
        requested: saved.neededQty,
        shop: saved.shopPullQty,
        supplierSplits: [
          for (final a in allocations)
            JobSupplierSplit(supplierName: a.supplierId, qty: a.quantity),
        ],
      );
      expect(qty.leftToPullOrder, id == afciId ? 1 : 0);
    }
    expect(
      await restored.customSelect('PRAGMA foreign_key_check').get(),
      isEmpty,
    );
  });

  test(
    'Ponderosa resumes a pending second 12 as an absolute count once',
    () async {
      final shop = await create();
      final id = profileFor[shop]!;
      final pin = ephemeralMockPin();
      await shop.pin.setPin(pin);
      expect(await shop.pin.unlock(pin), isTrue);
      final location = fixture.nativeId('location', 'LOC-SHOP');
      final part = fixture.nativeId('part', 'part-eaton-trbr20w-10-lw');
      WarehouseRepository inventory(MockLocalWorkspace w) =>
          WarehouseRepository(w.db, w.pin, w.deviceId);
      final repo = inventory(shop);
      final seed = (await repo.latestCount(location, part))!;
      expect(seed.quantity, 16);
      final first = await repo.recordCount(
        WarehouseCountDraft(
          id: newId(),
          locationId: location,
          partId: part,
          expectedPriorCountId: seed.id,
          quantity: 12,
          uom: seed.uom,
          observedAt: fixture.asOf.add(const Duration(minutes: 1)),
          note: 'First count',
        ),
      );
      expect(first.quantity, 12);
      expect(await repo.latestCount(location, part), first);
      Future<EditOpening<WarehouseCountEditSession>> open(
        MockLocalWorkspace w,
      ) => EditDrafts(db: w.db, pin: w.pin, deviceId: w.deviceId)
          .openWarehouseCount(
            locationId: location,
            partId: part,
            uom: seed.uom,
            expectedPriorCountId: first.id,
          );
      final edit =
          (await open(shop) as FreshEdit<WarehouseCountEditSession>).session;
      final observed = fixture.asOf.add(const Duration(minutes: 2));
      edit.replace(
        WarehouseCountInput(
          quantityText: ' 12 ',
          noteText: ' Recount after close ',
          observedAt: observed,
        ),
      );
      await edit.flush();
      final reserved = edit.countId;
      expect(reserved, isNot(first.id));
      final before = await shop.publicBusinessDigest();
      await shop.close();

      final cold = await resume(id);
      expect(cold.pin.isUnlocked, isFalse);
      expect(await cold.publicBusinessDigest(), before);
      expect(await cold.pin.unlock(pin), isTrue);
      expect(await inventory(cold).loadCountHistory(location, part), [
        first,
        seed,
      ]);
      final resumed = await (await open(
        cold,
      ) as RecoverableEdit<WarehouseCountEditSession>).resume();
      expect(resumed.countId, reserved);
      expect(resumed.initial.quantityText, ' 12 ');
      expect(resumed.initial.noteText, ' Recount after close ');
      expect(resumed.initial.observedAt, observed);
      final saved = await resumed.save();
      final second = saved.count;
      expect(second.id, reserved);
      expect(second.priorCountId, first.id);
      expect(second.quantity, 12);
      expect(second.note, 'Recount after close');
      expect(await inventory(cold).latestCount(location, part), second);
      final after = await cold.publicBusinessDigest();
      expect((await resumed.save()).count, second);
      expect(await cold.publicBusinessDigest(), after);
      await saved.acknowledge();
      await cold.close();

      final finalShop = await resume(id);
      expect(finalShop.pin.isUnlocked, isFalse);
      expect(await finalShop.publicBusinessDigest(), after);
      final current = inventory(finalShop);
      expect(await current.loadCountHistory(location, part), [
        second,
        first,
        seed,
      ]);
      expect(await current.latestCount(location, part), second);
      final stock = await current.loadLatestCounts(location);
      expect(stock.singleWhere((s) => s.part.id == part).count.quantity, 12);
      expect(
        await finalShop.db.select(finalShop.db.warehouseCounts).get(),
        hasLength(651),
      );
    },
  );

  test(
    'exclusive profile claim survives until close and existing create refuses',
    () async {
      final first = await create();
      final id = profileFor[first]!;
      await expectLater(
        MockLocalWorkspace.createProfile(profileId: id),
        throwsStateError,
      );
      await expectLater(resume(id), throwsStateError);
      final before = await first.publicBusinessDigest();
      await first.close();
      await expectLater(
        MockLocalWorkspace.createProfile(profileId: id),
        throwsStateError,
      );
      final reopened = await resume(id);
      expect(await reopened.publicBusinessDigest() == before, isTrue);
    },
  );

  test(
    'temporary reopen helper cannot repair or unlock a named profile',
    () async {
      final workspace = await create();
      await workspace.db.delete(workspace.db.deviceProfiles).go();
      workspace.pin.lock();
      final before = await workspace.db.settingsDao.getSetting(
        'editor_pin_hash',
      );
      await expectLater(workspace.reopen(), throwsStateError);
      expect(
        (await workspace.db.select(workspace.db.deviceProfiles).get()).isEmpty,
        isTrue,
        reason: 'Refused named reopen must not create a device profile',
      );
      expect(workspace.pin.isUnlocked, isFalse);
      expect(
        await workspace.db.settingsDao.getSetting('editor_pin_hash') == before,
        isTrue,
      );
      expect(await workspace.db.select(workspace.db.jobs).get(), hasLength(7));
    },
  );

  test(
    'interrupted import cannot publish an initialized resume profile',
    () async {
      final workspace = await create(imported: false);
      final id = profileFor[workspace]!;
      await expectLater(
        workspace.import(
          fixture,
          beforeCommit: () async => throw StateError('Synthetic import fault'),
        ),
        throwsStateError,
      );
      expect(File('${workspace.root.path}/profile.json').existsSync(), isFalse);
      expect(await workspace.db.select(workspace.db.jobs).get(), isEmpty);
      await workspace.close();
      await expectRefused(id);
    },
  );

  test('missing profile resume never initializes a database', () async {
    final id = profileId();
    final root = MockLocalWorkspace.profileRoot(id);
    await expectRefused(id);
    expect(root.existsSync(), isFalse);
  });

  test(
    'unowned profile refuses without replacement and releases failed claim',
    () async {
      final id = profileId();
      final root = MockLocalWorkspace.profileRoot(id)..createSync();
      final sentinel = File('${root.path}/unowned-data')
        ..writeAsStringSync('keep');
      await expectRefused(id);
      await expectLater(
        MockLocalWorkspace.createProfile(profileId: id),
        throwsStateError,
      );
      expect(sentinel.readAsStringSync(), 'keep');
      _removePath(root.path);
      final recovered = await MockLocalWorkspace.createProfile(profileId: id);
      opened.add(recovered);
      await recovered.import(fixture);
    },
  );

  test('owner marker mismatch refuses without writes', () async {
    final workspace = await create();
    await workspace.close();
    File('${workspace.root.path}/owner').writeAsStringSync('unowned');
    await expectRefused(profileFor[workspace]!);
  });

  test('profile binding mismatches refuse without writes', () async {
    final mismatches = <String, Object>{
      'format': 99,
      'profile_id': 'another-profile',
      'root': Directory.systemTemp.path,
      'fixture_sha256': 'different-fixture',
      'schema_version': kAppSchemaVersion + 1,
      'device_id': 'changed-device',
    };
    for (final entry in mismatches.entries) {
      final workspace = await create();
      await workspace.close();
      final file = File('${workspace.root.path}/profile.json');
      final binding =
          jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
      binding[entry.key] = entry.value;
      file.writeAsStringSync(jsonEncode(binding));
      await expectRefused(profileFor[workspace]!);
    }
  });

  test('missing initialized binding refuses without writes', () async {
    final workspace = await create();
    await workspace.close();
    File('${workspace.root.path}/profile.json').deleteSync();
    await expectRefused(profileFor[workspace]!);
  });

  test(
    'missing or mismatched import marker refuses without reimport',
    () async {
      for (final missing in [true, false]) {
        final workspace = await create();
        await workspace.close();
        _mutateDatabase(workspace.databaseFile, (db) {
          if (missing) {
            db.execute(
              "DELETE FROM app_settings WHERE key = 'mock_shop_import_v1'",
            );
          } else {
            db.execute(
              "UPDATE app_settings SET value = 'changed' "
              "WHERE key = 'mock_shop_import_v1'",
            );
          }
        });
        await expectRefused(profileFor[workspace]!);
      }
    },
  );

  test(
    'missing, changed or duplicate device profile refuses without repair',
    () async {
      for (final mutation in ['missing', 'changed', 'duplicate']) {
        final workspace = await create();
        await workspace.close();
        _mutateDatabase(workspace.databaseFile, (db) {
          switch (mutation) {
            case 'missing':
              db.execute('DELETE FROM device_profiles');
            case 'changed':
              db.execute("UPDATE device_profiles SET id = 'changed-device'");
            case 'duplicate':
              db.execute(
                'INSERT INTO device_profiles '
                '(id, display_name, created_at) VALUES (?, ?, ?)',
                ['second-device', 'Synthetic duplicate', 1],
              );
          }
        });
        await expectRefused(profileFor[workspace]!);
      }
    },
  );

  test('missing or invalid PIN state refuses without replacement', () async {
    for (final missing in [true, false]) {
      final workspace = await create();
      await workspace.close();
      _mutateDatabase(workspace.databaseFile, (db) {
        if (missing) {
          db.execute("DELETE FROM app_settings WHERE key = 'editor_pin_hash'");
        } else {
          db.execute(
            "UPDATE app_settings SET value = 'invalid' "
            "WHERE key = 'editor_pin_hash'",
          );
        }
      });
      await expectRefused(profileFor[workspace]!);
    }
  });

  test('company marker refuses before legacy workspace admission', () async {
    final workspace = await create();
    await workspace.close();
    _mutateDatabase(workspace.databaseFile, (db) {
      db.execute(
        'INSERT INTO company_join_events '
        '(request_id, ordinal, kind, evidence_bytes) VALUES (?, ?, ?, ?)',
        ['synthetic-company-marker', 1, 'blocked', 'synthetic'],
      );
    });
    await expectRefused(profileFor[workspace]!);
  });

  test(
    'rejoin marker alone blocks local edits and resume without writes',
    () async {
      final workspace = await create();
      await workspace.db.settingsDao.setSetting(kRejoinMarker, 'pending');
      final before = await workspace.publicBusinessDigest();
      await expectLater(
        JobsRepository(workspace.db, workspace.deviceId).createJob('Blocked'),
        throwsStateError,
      );
      expect(await workspace.publicBusinessDigest(), before);
      await workspace.close();
      await expectRefused(profileFor[workspace]!);
    },
  );

  test('installation binding refuses even without company rows', () async {
    final workspace = await create();
    await workspace.close();
    _mutateDatabase(workspace.databaseFile, (db) {
      db.execute('INSERT INTO app_settings (key, value) VALUES (?, ?)', [
        'local_installation_binding_v1',
        'synthetic-binding',
      ]);
    });
    await expectRefused(profileFor[workspace]!);
  });

  test('unsupported schema refuses without migration', () async {
    for (final version in [kAppSchemaVersion - 1, kAppSchemaVersion + 1]) {
      final workspace = await create();
      await workspace.close();
      _mutateDatabase(
        workspace.databaseFile,
        (db) => db.execute('PRAGMA user_version = $version'),
      );
      await expectRefused(profileFor[workspace]!);
    }
  });

  test('missing schema table refuses without recreating it', () async {
    final workspace = await create();
    await workspace.close();
    _mutateDatabase(
      workspace.databaseFile,
      (db) => db.execute('DROP TABLE suppliers'),
    );
    await expectRefused(profileFor[workspace]!);
  });

  test(
    'dangling material references refuse before writable admission',
    () async {
      for (final field in ['job_id', 'part_id', 'brand_version_id']) {
        final workspace = await create();
        await workspace.close();
        _mutateDatabase(workspace.databaseFile, (db) {
          db.execute('UPDATE job_lines SET $field = ? WHERE id = ?', [
            'missing-reference',
            fixture.nativeId('material', 'MAT-001-01'),
          ]);
        });
        await expectRefused(profileFor[workspace]!);
      }
    },
  );

  for (final column in ['part_id', 'device_id']) {
    test('dangling part_devices.$column refuses without writes', () async {
      final seeded = await createWithPartDeviceLink(orphanColumn: column);
      await expectRefused(profileFor[seeded.workspace]!);
    });
  }

  test('valid legacy part-device link survives locked resume', () async {
    final seeded = await createWithPartDeviceLink();
    final restored = await resume(profileFor[seeded.workspace]!);
    expect(restored.pin.isUnlocked, isFalse);
    final links = await restored.db
        .customSelect('SELECT part_id, device_id FROM part_devices')
        .get();
    expect(links, hasLength(1));
    expect(links.single.data, {
      'part_id': seeded.partId,
      'device_id': seeded.legacyDeviceId,
    });
  });

  test('corrupt database refuses without rewriting the file', () async {
    final workspace = await create();
    await workspace.close();
    final bytes = workspace.databaseFile.readAsBytesSync();
    bytes[0] = 0;
    workspace.databaseFile.writeAsBytesSync(bytes, flush: true);
    await expectRefused(profileFor[workspace]!);
  });

  test(
    'missing database refuses without creating an empty replacement',
    () async {
      final workspace = await create();
      await workspace.close();
      workspace.databaseFile.deleteSync();
      await expectRefused(profileFor[workspace]!);
      expect(workspace.databaseFile.existsSync(), isFalse);
    },
  );

  test(
    'redirected root, owner, binding, database or sidecars refuse',
    () async {
      for (final target in [
        'root',
        'owner',
        'profile.json',
        'wired_parts.sqlite',
        'wired_parts.sqlite-wal',
        'wired_parts.sqlite-shm',
      ]) {
        final workspace = await create();
        await workspace.close();
        final original = target == 'root'
            ? workspace.root.path
            : '${workspace.root.path}/$target';
        final retained = '$original-retained';
        if (target == 'root') {
          Directory(original).renameSync(retained);
          extraPaths.add(retained);
        } else if (File(original).existsSync()) {
          File(original).renameSync(retained);
        } else {
          File(retained).writeAsStringSync('Synthetic sidecar target');
        }
        Link(original).createSync(retained);
        await expectRefused(profileFor[workspace]!);
      }
    },
  );

  test('failed resume releases its claim for later valid admission', () async {
    final workspace = await create();
    final id = profileFor[workspace]!;
    await workspace.close();
    final owner = File('${workspace.root.path}/owner');
    final original = owner.readAsBytesSync();
    owner.writeAsStringSync('unowned');
    await expectRefused(id);
    owner.writeAsBytesSync(original, flush: true);
    final restored = await resume(id);
    expect(restored.deviceId, workspace.deviceId);
    expect(restored.pin.isUnlocked, isFalse);
    expect(await restored.db.select(restored.db.jobs).get(), hasLength(7));
  });
}
