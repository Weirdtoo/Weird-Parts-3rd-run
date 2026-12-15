part of '../installation/installation_security.dart';

// Business archives are encrypted, signed logical snapshots. Never deserialize
// archive bytes as a SQLite database or execute identifiers supplied by a file.
const _archiveDomain = 'wiredpart.company.business.archive@1:';
const _restoreDomain = 'wiredpart.company.business.restore@1:';
const _businessPointer = 'company_restore_head_v1';
const _journalPrefix = 'company_restore_journal_v1.';
const _archiveLimit = 64 * 1024 * 1024;
const _journalLimit = 2 * _archiveLimit + 1024 * 1024;
const _archiveType = 'company-business-v1';
typedef _BusinessHead = ({String anchor, String journal});
typedef _BusinessMap = Map<String, Object?>;

enum BusinessRestoreStep { journal, fence, projection, activation }

Never _businessRefusal() => throw const CompanyBootstrapRefusal(
  'The business archive or local recovery evidence could not be verified.',
);

_BusinessHead _decodeBusinessHead(Object? value) {
  if (value is! List || value.length != 2) _businessRefusal();
  final anchor = value[0];
  if (anchor is! String || !Uuid.isValidUUID(fromString: anchor)) {
    _businessRefusal();
  }
  _joinHash(value[1]);
  return (anchor: anchor, journal: value[1] as String);
}

// Retire previously authenticated handles synchronously in this isolate. The
// protected activation, SQL pointer and writer checks also apply after reopen.
final _businessEpochs = <String, String>{};

bool _businessSessionLive(InstallationSecurity install, String? generation) {
  final record = install._record;
  if (record == null ||
      generation == null ||
      record.activation != InstallationActivation.active ||
      record.storeGeneration.value != generation) {
    return false;
  }
  final expected = _businessEpochs[record.identity.id.value];
  return expected == null || expected == generation;
}

// A sign-in begun before the transition cannot be promoted on the new store.
Future<void> _checkLoginGeneration(
  InstallationSecurity install,
  String? submitted,
) async {
  final live = await install.store.readState(install.namespace);
  if (live == null) _businessRefusal();
  final record = _InstallationRecord.decode(live.bytes);
  if (record.activation != InstallationActivation.active ||
      record.storeGeneration.value != submitted ||
      record.binding != install._record?.binding) {
    _businessRefusal();
  }
}

Future<T> _businessWriter<T>(
  CompanyEnrollment enrollment,
  OwnerSession owner,
  Future<T> Function() action,
) async {
  if (!identical(enrollment.currentSession, owner) ||
      !owner.identity.isAuthorityOwner) {
    _businessRefusal();
  }
  final value = await enrollment._policyWriter(() async {
    await enrollment._requireUserAdministrator(owner);
    final result = await action();
    await enrollment._requireUserAdministrator(owner);
    return result;
  });
  if (!identical(enrollment.currentSession, owner)) _businessRefusal();
  return value;
}

String _businessHash(String text) =>
    hashes.sha256.convert(utf8.encode(text)).toString();

_BusinessMap _canonicalObject(String text) {
  final Object? parsed = jsonDecode(text);
  if (parsed is! _BusinessMap || _securityCanonical(parsed) != text) {
    _businessRefusal();
  }
  return parsed;
}

Future<_BusinessMap> _verifiedBusinessBody(
  String text,
  _InstallationRecord record,
  String domain,
  Set<String> keys,
) async {
  final envelope = _joinObject(_canonicalObject(text), {'body', 'signature'});
  final body = _joinObject(envelope['body'], keys);
  if (body['v'] != 1 || body['v'] is! int) _businessRefusal();
  _userBase64(envelope['signature'], 64);
  await _joinVerify(
    body,
    envelope['signature'],
    base64Encode(record.identity.publicKey),
    domain,
  );
  return body;
}

_BusinessMap _businessScope(
  _InstallationRecord record,
  _CompanyCustody authority,
) => {
  'company': authority.company,
  'shop': authority.shop,
  'owner': authority.user,
  'device': authority.device,
  'facts': record.companyTrust!.factsCommitment,
  'installation': record.identity.id.value,
  'generation': record.identity.generation.value,
};

// These are the enrolled business families. Credentials, grants, authority
// facts, recovery checkpoints and unrelated app settings are never exported.
const _businessTables = <String>[
  'jobs',
  'company_jobs',
  'company_job_names',
  'company_job_details',
  'company_job_lifecycles',
  'company_job_peer_acks',
  'company_job_name_peer_acks',
  'company_job_detail_peer_acks',
  'company_job_lifecycle_peer_acks',
];

List<String> _businessColumns(AppDatabase db, String name) => db.allTables
    .singleWhere((t) => t.actualTableName == name)
    .$columns
    .map((c) => c.$name)
    .toList();

Future<_BusinessMap> _readBusinessData(AppDatabase db) async {
  // Line commands have their own local receipt bindings. Rotating the store
  // without admitting that history would strand their retries.
  for (final table in db.allTables) {
    final name = table.actualTableName;
    if (name == 'job_lines' || name.startsWith('job_line_')) {
      final any = await db
          .customSelect('SELECT 1 FROM "$name" LIMIT 1')
          .getSingleOrNull();
      if (any != null) _businessRefusal();
    }
  }
  final tables = <String, Object?>{};
  for (final name in _businessTables) {
    final rows = await db
        .customSelect('SELECT * FROM "$name" LIMIT 16385')
        .get();
    if (rows.length > 16384) _businessRefusal();
    final data = rows.map((row) => row.data).toList()
      ..sort((a, b) => _securityCanonical(a).compareTo(_securityCanonical(b)));
    tables[name] = data;
  }
  return {
    'tables': tables,
    'photo': await db.settingsDao.getSetting(_companyPhotoKey),
  };
}

Future<CompanyPhoto?> _verifyData(
  AppDatabase db,
  _BusinessMap data,
  _InstallationRecord record,
  _CompanyCustody authority,
) async {
  _joinObject(data, {'tables', 'photo'});
  final tables = _joinObject(data['tables'], _businessTables.toSet());
  for (final name in _businessTables) {
    final fields = _businessColumns(db, name).toSet();
    final rows = tables[name];
    if (rows is! List || rows.length > 16384) _businessRefusal();
    String? previous;
    for (final value in rows) {
      final row = _joinObject(value, fields);
      final bytes = _securityCanonical(row);
      if (previous != null && bytes.compareTo(previous) <= 0 ||
          fields.contains('company_id') &&
              row['company_id'] != authority.company ||
          fields.contains('shop_id') && row['shop_id'] != authority.shop ||
          row.values.any((v) => v != null && v is! String && v is! int)) {
        _businessRefusal();
      }
      previous = bytes;
    }
  }
  final raw = data['photo'];
  if (raw == null) return null;
  if (raw is! String) _businessRefusal();
  return _verifyCompanyPhoto(
    raw,
    record,
    expectedShop: authority.shop,
    expectedUser: authority.user,
    expectedDevice: authority.device,
  );
}

Future<void> _verifyProjection(
  CompanyEnrollment enrollment,
  OwnerSession owner,
) async {
  final count = await CompanyJobCommands(enrollment: enrollment)
      .verifyBusinessProjection(owner);
  final jobs = await enrollment.db
      .customSelect('SELECT COUNT(*) AS n FROM jobs')
      .getSingle();
  if (jobs.read<int>('n') != count) _businessRefusal();
}

Future<_BusinessMap> _readArchive(
  File source,
  String password,
  _InstallationRecord record,
  _CompanyCustody authority,
  AppDatabase db,
) async {
  if (password.length < 16 ||
      password.length > 1024 ||
      await FileSystemEntity.type(source.path, followLinks: false) !=
          FileSystemEntityType.file ||
      await source.length() > _archiveLimit) {
    _businessRefusal();
  }
  final bytes = BytesBuilder(copy: false);
  await for (final chunk in source.openRead(0, _archiveLimit + 1)) {
    if (bytes.length + chunk.length > _archiveLimit) _businessRefusal();
    bytes.add(chunk);
  }
  final raw = bytes.takeBytes();
  final header = BackupCodec.peekHeader(raw);
  if (header.sourceDeviceId != _archiveType ||
      header.iterations != kDefaultPbkdf2Iterations) {
    _businessRefusal();
  }
  final payload = await BackupCodec().decrypt(raw, password);
  if (payload.sourceDeviceId != _archiveType ||
      payload.photos.isNotEmpty ||
      header.createdAt != payload.createdAt) {
    _businessRefusal();
  }
  final body = await _verifiedBusinessBody(
    utf8.decode(payload.sqliteBytes),
    record,
    _archiveDomain,
    {'v', 'scope', 'schema', 'created', 'data'},
  );
  if (body['schema'] != db.schemaVersion ||
      body['created'] != payload.createdAt.toUtc().toIso8601String() ||
      _securityCanonical(body['scope']) !=
          _securityCanonical(_businessScope(record, authority))) {
    _businessRefusal();
  }
  final data = _joinObject(body['data'], {'tables', 'photo'});
  await _verifyData(db, data, record, authority);
  return data;
}

// Business operation rows are immutable. Restore missing rows, never overwrite
// a collision and never turn an old acknowledgment into a new delivery. The
// original database remains the store, with the complete before-image retained.
Future<void> _mergeBusinessData(
  AppDatabase db,
  _BusinessMap snapshot,
  _BusinessMap before,
  _InstallationRecord record,
  _CompanyCustody custody,
) async {
  final archivedPhoto = await _verifyData(db, snapshot, record, custody);
  final currentPhoto = await _verifyData(db, before, record, custody);
  if (archivedPhoto != null) {
    if (currentPhoto != null &&
        (currentPhoto.id != archivedPhoto.id ||
            currentPhoto.revision == archivedPhoto.revision &&
                before['photo'] != snapshot['photo'])) {
      _businessRefusal();
    }
    if (currentPhoto == null ||
        archivedPhoto.revision > currentPhoto.revision) {
      await db.settingsDao.setSetting(
        _companyPhotoKey,
        snapshot['photo'] as String,
      );
    }
  }
  final archived = snapshot['tables'] as _BusinessMap;
  final current = before['tables'] as _BusinessMap;
  for (final name in _businessTables) {
    final columns = _businessColumns(db, name);
    final rows = (current[name] as List).map(_securityCanonical).toSet();
    final fields = columns.map((c) => '"$c"').join(',');
    final args = List.filled(columns.length, '?').join(',');
    for (final raw in archived[name] as List) {
      if (rows.contains(_securityCanonical(raw))) continue;
      // Historical ACKs remain in the archived image. Only an authenticated
      // exchange may add a peer confirmation to the current delivery index.
      if (name.endsWith('_acks')) continue;
      final row = raw as _BusinessMap;
      await db.customStatement('INSERT INTO "$name" ($fields) VALUES ($args)', [
        for (final key in columns) row[key],
      ]);
    }
  }
}

List<String> _receiptHashes(_BusinessMap data) {
  final tables = data['tables'] as _BusinessMap;
  return [
    for (final name in _businessTables)
      if (name != 'jobs' && !name.endsWith('_acks'))
        for (final row in tables[name] as List)
          _businessHash((row as _BusinessMap)['receipt_bytes'] as String),
  ]..sort();
}

Future<_BusinessMap> _loadBusinessJournal(
  AppDatabase db,
  _InstallationRecord record,
) async {
  final head = record.business!;
  final text = await db.settingsDao.getSetting(
    '$_journalPrefix${head.journal}',
  );
  if (text == null ||
      text.length > _journalLimit ||
      _businessHash(text) != head.journal) {
    _businessRefusal();
  }
  final body = await _verifiedBusinessBody(text, record, _restoreDomain, {
    'v',
    'schema',
    'scope',
    'anchor',
    'previous',
    'destination',
    'priorHead',
    'security',
    'before',
    'snapshot',
    'projection',
    'receipts',
    'accountReceipts',
  });
  if (body['schema'] != db.schemaVersion ||
      body['anchor'] != head.anchor ||
      body['destination'] != record.storeGeneration.value ||
      body['destination'] == body['previous']) {
    _businessRefusal();
  }
  return body;
}

Future<void> _checkBusinessHead(
  InstallationSecurity install,
  AppDatabase db,
  _InstallationRecord record,
) async {
  final pointer = await db.settingsDao.getSetting(_businessPointer);
  if (pointer != record.business?.journal) _businessRefusal();
  if (pointer != null) {
    final journal = await db.settingsDao.getSetting('$_journalPrefix$pointer');
    if (journal == null ||
        journal.length > _journalLimit ||
        _businessHash(journal) != pointer) {
      _businessRefusal();
    }
  }
}

// Retain only commitments to previously confirmed local account receipts.
// The live credential slots stay outside both the archive and the journal.
// Nothing here authorizes accepting an old receipt on a new connection.
Future<String?> _historicalUserStore(
  InstallationSecurity installation,
  AppDatabase db,
  Object? receipt,
) async {
  final record = installation._record!;
  if (receipt == null || record.business == null) return null;
  final journal = await _loadBusinessJournal(db, record);
  return (journal['accountReceipts'] as Map)[_joinDigest(receipt)] as String?;
}

Future<Map<String, String>> _savedAccountReceipts(
  CompanyEnrollment enrollment,
) async {
  final result = <String, String>{};
  final installation = enrollment.installation;
  final accounts = await enrollment._readUserAccounts(reconcile: false);
  for (final account in accounts.byUserId.values) {
    for (final signature in [account.values['r'], account.disable?.receipt]) {
      if (signature == null) continue;
      result[_joinDigest(signature)] =
          await _historicalUserStore(installation, enrollment.db, signature) ??
          installation.receivingStoreGeneration!.value;
    }
  }
  return result;
}

extension BusinessReceiptHistory on InstallationSecurity {
  // Only for reading immutable history. Peer inventory and ACK verification
  // always compare the current receiving generation on the wire.
  Future<bool> admitsHistoricalBusinessReceipt(
    AppDatabase db,
    String generation,
    String receiptBytes,
  ) async {
    final current = _record;
    if (current == null ||
        current.business == null ||
        current.activation != InstallationActivation.active ||
        current.storeGeneration.value == generation ||
        (jsonDecode(receiptBytes) as Map)['store'] != generation ||
        await db.settingsDao.getSetting(kInstallationBindingKey) !=
            current.binding ||
        await db.settingsDao.getSetting(_businessPointer) !=
            current.business!.journal) {
      return false;
    }
    final journal = await _loadBusinessJournal(db, current);
    final live = await store.readState(namespace);
    if (live == null || !listEquals(live.bytes, current.encode())) return false;
    return (journal['receipts'] as List).contains(_businessHash(receiptBytes));
  }
}

_InstallationRecord _businessRecord(
  _InstallationRecord from,
  String generation,
  _BusinessHead? head,
  InstallationActivation phase,
) => _InstallationRecord(
  from.identity,
  from.seed,
  phase,
  ReceivingStoreGeneration(generation),
  from.floors,
  companyTrust: from.companyTrust,
  storePathFingerprint: from.storePathFingerprint,
  business: head,
);

String _securityWitness(_InstallationRecord record) => _joinDigest({
  'trust': record.companyTrust!.encode(),
  'floors': record.floors,
  'path': record.storePathFingerprint,
});

extension CompanyBusinessArchive on CompanyEnrollment {
  Future<void> exportBusinessArchive(
    OwnerSession owner,
    File destination,
    String password,
  ) async {
    if (password.length < 16 || password.length > 1024) _businessRefusal();
    final date = DateTime.now().toUtc();
    final payload = await _businessWriter(this, owner, () async {
      final custody = await _requireUserAdministrator(owner);
      final record = installation._record!;
      await _verifyProjection(this, owner);
      final data = await _readBusinessData(db);
      await _verifyData(db, data, record, custody);
      final signed = await _signJoin(installation, {
        'v': 1,
        'schema': db.schemaVersion,
        'scope': _businessScope(record, custody),
        'created': date.toIso8601String(),
        'data': data,
      }, _archiveDomain);
      final bytes = utf8.encode(_securityCanonical(signed));
      if (bytes.length > _archiveLimit - 4096) _businessRefusal();
      return BackupPayload(
        createdAt: date,
        sourceDeviceId: _archiveType,
        sqliteBytes: bytes,
        photos: const {},
      );
    });
    final encrypted = await BackupCodec().encrypt(payload, password);
    await _businessWriter(this, owner, () async {
      await destination.create(exclusive: true);
      await destination.writeAsBytes(encrypted, flush: true);
      if (await destination.length() != encrypted.length ||
          !listEquals(await destination.readAsBytes(), encrypted)) {
        _businessRefusal();
      }
    });
  }

  Future<void> restoreBusinessArchive(
    OwnerSession owner,
    File source,
    String password, {
    @visibleForTesting Future<void> Function(BusinessRestoreStep)? afterStep,
  }) async {
    final custody = await _requireUserAdministrator(owner);
    final original = installation._record!;
    final snapshot = await _readArchive(
      source,
      password,
      original,
      custody,
      db,
    );
    final destination = const Uuid().v4();
    // The dry run uses the same merge and graph verification as activation.
    // Its temporary projection is always rolled back before publishing intent.
    final decision = await _businessWriter(this, owner, () async {
      final record = installation._record!;
      if (record.binding != original.binding ||
          record.pendingCommand != null ||
          record.activation != InstallationActivation.active ||
          record.previousStoreGeneration != null) {
        _businessRefusal();
      }
      final before = await _readBusinessData(db);
      late final _BusinessMap candidate;
      await db.customStatement('SAVEPOINT company_restore_preview');
      try {
        await _mergeBusinessData(db, snapshot, before, record, custody);
        await _verifyProjection(this, owner);
        candidate = await _readBusinessData(db);
      } finally {
        await db.customStatement('ROLLBACK TO company_restore_preview');
        await db.customStatement('RELEASE company_restore_preview');
      }
      final signed = await _signJoin(installation, {
        'v': 1,
        'schema': db.schemaVersion,
        'scope': _businessScope(record, custody),
        'anchor': record.enrollmentStore,
        'previous': record.storeGeneration.value,
        'destination': destination,
        'priorHead': record.business?.journal,
        'security': _securityWitness(record),
        'before': before,
        'snapshot': snapshot,
        'projection': _joinDigest(candidate),
        'receipts': _receiptHashes(candidate),
        'accountReceipts': await _savedAccountReceipts(this),
      }, _restoreDomain);
      final bytes = _securityCanonical(signed);
      if (utf8.encode(bytes).length > _journalLimit) _businessRefusal();
      final head = (
        anchor: record.enrollmentStore,
        journal: _businessHash(bytes),
      );
      final pending = _businessRecord(
        record,
        destination,
        head,
        InstallationActivation.restoring,
      );
      _requireRecoveryCapacity(pending, record.companyTrust!, record.floors);
      final key = '$_journalPrefix${head.journal}';
      await db.settingsDao.setSetting(key, bytes);
      if (await db.settingsDao.getSetting(key) != bytes) _businessRefusal();
      return pending;
    });
    await afterStep?.call(BusinessRestoreStep.journal);

    // The journal is durable. Serialize the fence against all SQL writers,
    // including other enrollment handles. A changed input invalidates the plan.
    await _policyWriter(() async {
      final current = await _requireUserAdministrator(owner);
      final record = installation._record!;
      final persisted = installation._persisted!;
      final body = await _loadBusinessJournal(db, decision);
      if (record.pendingCommand != null ||
          record.binding != original.binding ||
          body['security'] != _securityWitness(record) ||
          body['priorHead'] != record.business?.journal ||
          _securityCanonical(body['scope']) !=
              _securityCanonical(_businessScope(record, current)) ||
          _securityCanonical(body['accountReceipts']) !=
              _securityCanonical(await _savedAccountReceipts(this)) ||
          _joinDigest(body['before']) !=
              _joinDigest(await _readBusinessData(db)) ||
          !listEquals(persisted.bytes, record.encode()) ||
          installation._persisted?.revision != persisted.revision ||
          !identical(currentSession, owner)) {
        _businessRefusal();
      }
      installation._activeCompanyChannel?.close();
      await installation._replaceExact(decision, persisted.revision);
      _businessEpochs[record.identity.id.value] = destination;
      installation.readiness = InstallationReadiness.needsRecovery;
    });
    await signOut();
    await afterStep?.call(BusinessRestoreStep.fence);
    await _finishBusinessRestore(installation, db, afterStep: afterStep);
    await installation.reconcile(db);
    if (!installation.canUseCompanyOperations) _businessRefusal();
  }
}

Future<void> _finishBusinessRestore(
  InstallationSecurity install,
  AppDatabase db, {
  Future<void> Function(BusinessRestoreStep)? afterStep,
}) async {
  final pending = install._record!;
  final revision = install._persisted!.revision;
  if (pending.activation != InstallationActivation.restoring ||
      pending.business == null ||
      pending.pendingCommand != null ||
      pending.companyTrust == null ||
      pending.previousStoreGeneration != null ||
      pending.storePathFingerprint != await _companyStorePath(db)) {
    _businessRefusal();
  }
  final enrollment = CompanyEnrollment(installation: install, db: db);
  final body = await _loadBusinessJournal(db, pending);
  final snapshot = body['snapshot'] as _BusinessMap;
  final before = body['before'] as _BusinessMap;
  final prior = body['priorHead'] as String?;
  final old = _businessRecord(
    pending,
    body['previous'] as String,
    prior == null ? null : (anchor: pending.enrollmentStore, journal: prior),
    InstallationActivation.active,
  );
  final digest = pending.business!.journal;
  _businessEpochs[pending.identity.id.value] = pending.storeGeneration.value;

  Future<_CompanyCustody> check() async {
    final live = await install.store.readState(install.namespace);
    final custody = await enrollment._readCustody();
    if (live?.revision != revision ||
        !listEquals(live?.bytes, pending.encode()) ||
        custody == null ||
        custody.isMember ||
        custody.held ||
        _securityWitness(pending) != body['security'] ||
        _securityCanonical(body['scope']) !=
            _securityCanonical(_businessScope(pending, custody)) ||
        !await _companyCustodyReady(install, db, pending) ||
        _businessHash(
              await db.settingsDao.getSetting('$_journalPrefix$digest') ?? '',
            ) !=
            digest) {
      _businessRefusal();
    }
    return custody;
  }

  Future<void> verifyCandidate(_CompanyCustody custody) async {
    final result = await _readBusinessData(db);
    if (_joinDigest(result) != body['projection'] ||
        _securityCanonical(_receiptHashes(result)) !=
            _securityCanonical(body['receipts']) ||
        await db.settingsDao.getSetting(kInstallationBindingKey) !=
            pending.binding ||
        await db.settingsDao.getSetting(_businessPointer) != digest) {
      _businessRefusal();
    }
    await _verifyData(db, result, pending, custody);
  }

  await enrollment._policyWriter(() async {
    final custody = await check();
    final binding = await db.settingsDao.getSetting(kInstallationBindingKey);
    if (binding == old.binding) {
      if (await db.settingsDao.getSetting(_businessPointer) != prior ||
          _joinDigest(await _readBusinessData(db)) != _joinDigest(before)) {
        _businessRefusal();
      }
      await _mergeBusinessData(db, snapshot, before, pending, custody);
      await db.settingsDao.setSetting(_businessPointer, digest);
      await db.settingsDao.setSetting(kInstallationBindingKey, pending.binding);
    }
    await verifyCandidate(custody);
  });
  await afterStep?.call(BusinessRestoreStep.projection);
  // Reopen the committed version under a new writer before final activation.
  await enrollment._policyWriter(() async {
    await verifyCandidate(await check());
    await install._replaceExact(
      pending.withActivation(InstallationActivation.active),
      revision,
    );
  });
  await afterStep?.call(BusinessRestoreStep.activation);
}
