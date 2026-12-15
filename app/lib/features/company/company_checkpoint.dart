part of '../installation/installation_security.dart';

const _registrationDomain = 'wiredpart.company.checkpoint.registration@1:';
const _publicationDomain = 'wiredpart.company.checkpoint.publication@1:';
const _resolverPolicy = 'registered-predecessor-recovery-key@1';

final class CompanyCheckpoint {
  const CompanyCheckpoint._(
    this.version,
    this.digest,
    this.needsRefresh,
    this.reference,
  );
  final int version;
  final String digest;
  final bool needsRefresh;
  final String? reference;
}

Never _checkpointRefusal() => throw const CompanyBootstrapRefusal(
  'Registration, authority or checkpoint evidence differs',
);

Map<String, int> _highestFloors(Iterable<Map<String, int>> inputs) {
  final floors = <String, int>{};
  for (final map in inputs) {
    for (final item in map.entries) {
      if (item.key.length > 128 ||
          item.value > 9007199254740991 ||
          item.value < 0) {
        _checkpointRefusal();
      }
      if (item.value > (floors[item.key] ?? -1)) floors[item.key] = item.value;
    }
  }
  return _strictCompanyFloors(floors);
}

Future<Map<String, Object?>> _signCheckpoint(
  _CompanyCustody custody,
  Map<String, Object?> body,
  String purpose,
) async {
  final signature = await Ed25519().sign(
    utf8.encode('$purpose${_securityCanonical(body)}'),
    keyPair: await Ed25519().newKeyPairFromSeed(custody.rootSeed),
  );
  return {'body': body, 'signature': base64Encode(signature.bytes)};
}

Future<Map<String, Object?>> _registrationBody(Object? raw, String root) async {
  final signed = _joinObject(raw, {'body', 'signature'});
  final body = _joinObject(signed['body'], {
    'v',
    'serial',
    'previous',
    'package',
    'company',
    'shop',
    'owner',
    'authority',
    'facts',
    'resolver',
    'policy',
    'bootstrap',
    'floors',
    'liveFloors',
    'live',
    'snapshot',
  });
  if (body['v'] != 1 || body['policy'] != _resolverPolicy) {
    _checkpointRefusal();
  }
  _joinVersion(body['serial']);
  _joinHash(body['previous']);
  _joinHash(body['snapshot']);
  _joinHash(body['live']);
  _joinId(body, 'package');
  _userBase64(signed['signature'], 64);
  await _joinVerify(body, signed['signature'], root, _registrationDomain);
  final floors = _strictCompanyFloors(body['floors']);
  final live = _strictCompanyFloors(body['liveFloors']);
  if (_securityCanonical(_highestFloors([floors, live])) !=
      _securityCanonical(floors)) {
    _checkpointRefusal();
  }
  return body;
}

void _bindRegistration(Map<String, Object?> body, Map<String, dynamic> facts) {
  if (body['company'] != facts['company'] ||
      body['shop'] != facts['shop'] ||
      body['owner'] != (facts['users'] as List).single['id'] ||
      body['authority'] != facts['authority'] ||
      body['facts'] != _joinDigest(facts) ||
      body['bootstrap'] != (facts['recovery'] as Map)['package'] ||
      body['resolver'] != (facts['recovery'] as Map)['key']) {
    _checkpointRefusal();
  }
}

Future<void> _verifyCheckpointRegistration(
  Map<String, Object?> payload,
  Map<String, dynamic> facts,
) async {
  final body = await _registrationBody(
    payload['registration'],
    payload['root'] as String,
  );
  _bindRegistration(body, facts);
  if (body['package'] != payload['package'] ||
      payload['evidence'] is! Map ||
      _securityCanonical(body['floors']) !=
          _securityCanonical(payload['floors']) ||
      body['live'] !=
          _joinDigest({
            'floors': body['liveFloors'],
            'evidence': payload['evidence'],
          }) ||
      body['snapshot'] !=
          _joinDigest({
            'floors': payload['floors'],
            'evidence': payload['evidence'],
          })) {
    _checkpointRefusal();
  }
}

typedef _Registration = ({
  int serial,
  String digest,
  String? snapshot,
  String? live,
  String? pointer,
  String? registration,
  String? cumulative,
});
const _checkpointHeadKey = 'company_checkpoint_head_v1';
String _publicationKey(String digest) => 'company_checkpoint_v1_$digest';

// The file is signed internally before encryption. A separate publication
// receipt binds the exact ciphertext without a self-referential file digest.
Future<_Registration> _registeredCheckpoint(
  AppDatabase db,
  _CompanyCustody custody,
  CompanyTrustAnchor trust, {
  _Registration? replacing,
}) async {
  final pin = custody.checkpoint;
  final witness = await db.settingsDao.getSetting(_checkpointHeadKey);
  // An unused staged receipt is not a registration. When opening an existing
  // company both records must agree, including on the absence of a head.
  if (replacing == null) {
    if (witness != pin) _checkpointRefusal();
  } else if (pin == null || witness != replacing.pointer) {
    _checkpointRefusal();
  }
  if (pin == null) {
    return (
      serial: 0,
      digest: custody.packageDigest!,
      snapshot: null,
      live: null,
      pointer: null,
      registration: null,
      cumulative: null,
    );
  }
  final raw = await db.settingsDao.getSetting(_publicationKey(pin));
  if (raw == null || raw.length > 65536) _checkpointRefusal();
  final signed = _joinObject(jsonDecode(raw), {'body', 'signature'});
  if (_securityCanonical(signed) != raw || _joinDigest(signed) != pin) {
    _checkpointRefusal();
  }
  final root = base64Encode(trust.rootKey);
  final published = _joinObject(signed['body'], {'registration', 'digest'});
  _userBase64(signed['signature'], 64);
  await _joinVerify(published, signed['signature'], root, _publicationDomain);
  final body = await _registrationBody(published['registration'], root);
  if (replacing != null &&
      (body['previous'] != replacing.digest ||
          body['serial'] != replacing.serial + 1)) {
    _checkpointRefusal();
  }
  if (body['company'] != custody.company ||
      body['shop'] != custody.shop ||
      body['owner'] != custody.user ||
      body['facts'] != trust.factsCommitment ||
      body['authority'] != trust.authorityVersion ||
      body['bootstrap'] != custody.packageId) {
    _checkpointRefusal();
  }
  _joinHash(published['digest']);
  return (
    serial: body['serial'] as int,
    digest: published['digest'] as String,
    snapshot: body['snapshot'] as String,
    live: body['live'] as String,
    pointer: pin,
    registration: _joinDigest(published['registration']),
    cumulative: _securityCanonical(body['floors']),
  );
}

Future<Uint8List> _encryptRegisteredCheckpoint(
  Map<String, Object?> payload,
  String passphrase,
) async {
  final salt = _secureRandom(16);
  final nonce = _secureRandom(12);
  final header = {
    'v': 2,
    'company': payload['company'],
    'package': payload['package'],
    'kdf': _companyPinProfile,
    'salt': base64Encode(salt),
    'nonce': base64Encode(nonce),
  };
  final encoded = utf8.encode(_securityCanonical(payload));
  if (encoded.length > 65536) _checkpointRefusal();
  final box = await AesGcm.with256bits().encrypt(
    encoded,
    secretKey: SecretKey(await _deriveCompanySecret(passphrase, salt)),
    nonce: nonce,
    aad: utf8.encode(_securityCanonical(header)),
  );
  final bytes = Uint8List.fromList(
    utf8.encode(
      _securityCanonical({
        'header': header,
        'cipher': base64Encode(box.cipherText),
        'mac': base64Encode(box.mac.bytes),
      }),
    ),
  );
  if (bytes.length > 65536) _checkpointRefusal();
  return bytes;
}

Future<Uint8List> _boundedPackage(File file) async {
  if (!file.isAbsolute ||
      FileSystemEntity.typeSync(file.path, followLinks: false) !=
          FileSystemEntityType.file ||
      await file.length() > 65536) {
    _checkpointRefusal();
  }
  final result = await file.readAsBytes();
  if (result.isEmpty || result.length > 65536) _checkpointRefusal();
  return result;
}

typedef _SecuritySnapshot = ({
  Map<String, int> floors,
  Map<String, Object?> evidence,
});
String _snapshotHash(_SecuritySnapshot snapshot) =>
    _joinDigest({'floors': snapshot.floors, 'evidence': snapshot.evidence});

// Forecast the same state on both sides. A replacement must leave room for
// a fresh grant, the next epoch and a command with both recovery witnesses.
void _requireSuccessorCapacity(
  _InstallationRecord record,
  Map<String, dynamic> facts,
  Map<String, int> floors,
  String grant,
  Uint8List publicKey,
  String commitment,
) {
  final owner = (facts['users'] as List).single as Map;
  final epoch = (facts['authority'] as int) + 1;
  final company = facts['company'] as String;
  if (epoch > 17) {
    throw const CompanyBootstrapRefusal('Recovery lineage capacity reached');
  }
  final projected = _highestFloors([
    floors,
    {
      'authority.$company': epoch,
      'grant.$grant': 1,
      'credential.${owner['id']}': (owner['credential'] as int) + 1,
    },
  ]);
  _checkRecoveryAdvance(projected, floors, facts, epoch);
  _requireRecoveryCapacity(
    record,
    CompanyTrustAnchor(
      companyId: CompanyId(company),
      rootKey: publicKey,
      authorityVersion: epoch,
      factsCommitment: commitment,
      policy: 'localContinuity',
    ),
    projected,
  );
}

extension CompanyCheckpoints on CompanyEnrollment {
  Future<_SecuritySnapshot> _checkpointState(OwnerSession owner) async {
    final custody = await _requireUserAdministrator(owner);
    final subjects = <String, Object?>{};
    final floors = <String, int>{};
    final accounts = await _readUserAccounts(reconcile: false);
    for (final entry in accounts.byUserId.entries) {
      final id = entry.key;
      final account = entry.value;
      final authority = await _checkUserAccount(account, requireActive: false);
      floors['credential.$id'] = authority.user['credential'] as int;
      floors['permission.$id'] = authority.user['permission'] as int;
      if (account.isDisabled) floors['revocation.user.$id'] = 1;
      subjects[id] = {
        'certificate': authority.certificateBytes,
        if (account.disable != null) 'terminal': account.disable!.identity,
      };
    }
    final adminHead = await db.settingsDao.getSetting(_adminHeadKey);
    final admin =
        adminHead != null || installation.namespace.startsWith('synthetic.')
        ? await _readAdmin(owner)
        : null;
    if (admin != null) {
      final record = admin.record;
      final id = record.grant.id;
      floors['delegation.$id'] = record.grant.version;
      // No authorization from an old installation survives recovery.
      floors['revocation.delegation.$id'] = record.grant.version;
    }
    final enrollment = custody.values['enrollment'];
    final evidence = <String, Object?>{
      'subjects': subjects,
      'admin': admin?.proof,
      'enrollment': enrollment == null ? null : _joinDigest(enrollment),
    };
    return (
      floors: _highestFloors([installation.knownSecurityFloors, floors]),
      evidence: evidence,
    );
  }

  Future<CompanyCheckpoint> currentCheckpoint({required OwnerSession owner}) =>
      _policyWriter(() async {
        final custody = await _requireUserAdministrator(owner);
        final head = await _registeredCheckpoint(
          db,
          custody,
          await _userStateTrust(),
        );
        final snapshot = await _checkpointState(owner);
        final fact =
            await (db.select(db.companyAuthorityFacts)..where(
                  (t) =>
                      t.companyId.equals(custody.company) &
                      t.commitment.equals(custody.factsCommitment!),
                ))
                .getSingle();
        final facts =
            jsonDecode(fact.signedBytes)['body'] as Map<String, dynamic>;
        final successor = _isRegisteredSuccessor(facts);
        // Retired grants remain in the recovery floors. They do not have to be
        // restored to the active grant slot just to make this comparison match.
        final dirty = head.live != null
            ? head.live != _snapshotHash(snapshot)
            : (snapshot.evidence['subjects'] as Map).isNotEmpty ||
                  snapshot.evidence['enrollment'] != null ||
                  snapshot.evidence['admin'] != null ||
                  (successor
                      ? _securityCanonical(snapshot.floors) !=
                            _securityCanonical(_rotationOf(facts)['floors'])
                      : snapshot.floors.length > 4);
        final reference = (head.serial > 0 || successor) && !dirty
            ? await _activatedReference(
                custody,
                head.digest,
                head.registration ?? _joinDigest(null),
              )
            : null;
        final latest = await _requireUserAdministrator(owner);
        if (latest.revision != custody.revision) _checkpointRefusal();
        return CompanyCheckpoint._(head.serial, head.digest, dirty, reference);
      });

  Future<CompanyCheckpoint> refreshCheckpoint({
    required OwnerSession owner,
    required File sourceFile,
    required String sourcePassphrase,
    required File destination,
    required String newPassphrase,
  }) async {
    if (db.hasCallerTransaction ||
        newPassphrase.length < 16 ||
        newPassphrase.length > 1024 ||
        !destination.isAbsolute ||
        p.equals(sourceFile.path, destination.path) ||
        FileSystemEntity.typeSync(destination.path, followLinks: false) !=
            FileSystemEntityType.notFound ||
        installation.store is! RecoveryFilePublisher) {
      _checkpointRefusal();
    }
    final custody = await _requireUserAdministrator(owner);
    final trust = await _userStateTrust();
    final head = await _registeredCheckpoint(db, custody, trust);
    final previous = await _boundedPackage(sourceFile);
    if (hashes.sha256.convert(previous).toString() != head.digest) {
      _checkpointRefusal();
    }
    final source = await _verifyRecoverySource(previous, sourcePassphrase);
    if (source.payload['root'] != base64Encode(trust.rootKey) ||
        _joinDigest(source.body) != trust.factsCommitment ||
        (source.body['recovery'] as Map)['package'] != custody.packageId ||
        source.payload['shop'] != custody.shop ||
        source.payload['user'] != custody.user ||
        source.body['authority'] != custody.authority ||
        source.payload['company'] != custody.company) {
      _checkpointRefusal();
    }
    final snapshot = await _policyWriter(() => _checkpointState(owner));
    final floors = _highestFloors([source.floors, snapshot.floors]);
    _requireSuccessorCapacity(
      installation._record!,
      source.body,
      floors,
      const Uuid().v4(),
      trust.rootKey,
      trust.factsCommitment,
    );
    final security = _snapshotHash((
      floors: floors,
      evidence: snapshot.evidence,
    ));
    final registration = await _signCheckpoint(custody, {
      'v': 1,
      'serial': head.serial + 1,
      'previous': head.digest,
      'package': const Uuid().v4(),
      'company': custody.company,
      'shop': custody.shop,
      'owner': custody.user,
      'authority': custody.authority,
      'facts': trust.factsCommitment,
      'resolver': (source.body['recovery'] as Map)['key'],
      'policy': _resolverPolicy,
      'bootstrap': custody.packageId,
      'floors': floors,
      'liveFloors': snapshot.floors,
      'live': _snapshotHash(snapshot),
      'snapshot': security,
    }, _registrationDomain);
    final payload = <String, Object?>{
      ...source.payload,
      'v': 2,
      'registration': registration,
      'package': (registration['body'] as Map)['package'],
      'floors': floors,
      'evidence': snapshot.evidence,
    };
    final bytes = await _encryptRegisteredCheckpoint(payload, newPassphrase);
    final digest = hashes.sha256.convert(bytes).toString();
    final published = await _signCheckpoint(custody, {
      'registration': registration,
      'digest': digest,
    }, _publicationDomain);
    final pointer = _joinDigest(published);
    final replacement = custody.change({'checkpoint': pointer});
    replacement.encode();
    // No pending secret enters live custody. Interruption abandons the new
    // destination. A later attempt always gets a fresh package, nonce and salt.
    if ((await _requireUserAdministrator(owner)).revision != custody.revision) {
      _checkpointRefusal();
    }
    await (installation.store as RecoveryFilePublisher)
        .writeRecoveryFileExclusive(destination.path, bytes);
    final written = await _boundedPackage(destination);
    if (!listEquals(written, bytes)) _checkpointRefusal();
    final verified = await _verifyRecoverySource(written, newPassphrase);
    if (verified.digest != digest ||
        _securityCanonical(verified.payload) != _securityCanonical(payload)) {
      _checkpointRefusal();
    }
    // Stage the immutable receipt before switching the two current pointers.
    // The SQL writer serializes publication with issuer policy changes.
    await db.settingsDao.setSetting(
      _publicationKey(pointer),
      _securityCanonical(published),
    );
    final saved = await _registeredCheckpoint(
      db,
      replacement,
      trust,
      replacing: head,
    );
    if (saved.digest != digest ||
        saved.snapshot != security ||
        saved.live != _snapshotHash(snapshot)) {
      _checkpointRefusal();
    }
    await _policyWriter(() async {
      final current = await _checkpointState(owner);
      if (_snapshotHash(current) != _snapshotHash(snapshot) ||
          !listEquals(await _boundedPackage(destination), bytes) ||
          (await _requireUserAdministrator(owner)).revision !=
              custody.revision) {
        _checkpointRefusal();
      }
      final prior = await _registeredCheckpoint(db, custody, trust);
      if (prior != head) _checkpointRefusal();
      await db.settingsDao.setSetting(_checkpointHeadKey, pointer);
      await _registeredCheckpoint(db, replacement, trust);
      if (!owner.isValid) _checkpointRefusal();
      await _writeCustody(replacement, confirmLostReply: true);
    });
    final confirmed = await currentCheckpoint(owner: owner);
    if (confirmed.digest != digest) _checkpointRefusal();
    return confirmed;
  }
}
