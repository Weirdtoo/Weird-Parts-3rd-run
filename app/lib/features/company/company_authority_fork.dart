part of '../installation/installation_security.dart';

const _activationDomain = 'wiredpart.company.checkpoint.active@1:';
const _headDomain = 'wiredpart.company.authority.head@1:';
const _journalKey = 'company_authority_journal_v1';
const _decisionKey = 'company_authority_decision_v1';

bool _isRegisteredSuccessor(Map<String, dynamic> body) =>
    body['rotation'] is Map && _rotationOf(body)['v'] != 1;

String _rotationDomain(Map<String, dynamic> manifest) =>
    switch (manifest['v']) {
      3 => 'wiredpart.company.recovery.resolve@1:',
      2 => 'wiredpart.company.recovery.registered@1:',
      _ => 'wiredpart.company.recovery.rotate@1:',
    };

Map<String, dynamic> _rotationOf(Map<String, dynamic> body) =>
    (body['rotation'] as Map)['manifest'] as Map<String, dynamic>;

Map<String, Object?> _activationBody(
  String digest,
  String facts,
  String registration,
) => {'archive': digest, 'facts': facts, 'registration': registration};

// Issued only after publication, readback and the protected + SQL head switch.
// A fresh installation still needs the latest reference from an independent
// source. An offline package cannot prove the absence of newer changes.
Future<String> _activatedReference(
  _CompanyCustody custody,
  String digest,
  String registration,
) async {
  final signed = await _signCheckpoint(
    custody,
    _activationBody(digest, custody.factsCommitment!, registration),
    _activationDomain,
  );
  final signature = base64Decode(signed['signature'] as String);
  return digest +
      signature.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
}

Future<void> _verifyActivation(
  Object? value,
  String root,
  Map<String, dynamic> facts,
  Object? registration,
) async {
  if (value is! String || !RegExp(r'^[0-9a-f]{192}$').hasMatch(value)) {
    _checkpointRefusal();
  }
  final signature = [
    for (var i = 64; i < 192; i += 2)
      int.parse(value.substring(i, i + 2), radix: 16),
  ];
  await _joinVerify(
    _activationBody(
      value.substring(0, 64),
      _joinDigest(facts),
      _joinDigest(registration),
    ),
    base64Encode(signature),
    root,
    _activationDomain,
  );
}

void _checkRecoveryAdvance(
  Map<String, int> next,
  Map<String, int> known,
  Map<String, dynamic> predecessor,
  int authority,
) {
  final id = (predecessor['users'] as List).single['id'];
  final company = predecessor['company'];
  final recovery = (predecessor['recovery'] as Map)['package'];
  if (authority <= (known['authority.$company'] ?? 0) ||
      (known['revocation.user.$id'] ?? 0) > 0 ||
      (known['revocation.recovery.$recovery'] ?? 0) > 0 ||
      known.entries.any((e) => (next[e.key] ?? -1) < e.value)) {
    _checkpointRefusal();
  }
}

void _requireFreshRotation(
  Map<String, dynamic> prior,
  Map<String, dynamic> manifest,
  Map device,
) {
  final old = (prior['devices'] as List).single as Map;
  final recovery = prior['recovery'] as Map;
  final user = (prior['users'] as List).single as Map;
  if (manifest['previousRoot'] == manifest['root'] ||
      recovery['key'] == manifest['recovery'] ||
      recovery['package'] == manifest['package'] ||
      manifest['credential'] != (user['credential'] as int) + 1 ||
      manifest['permission'] != user['permission'] ||
      [
        'id',
        'grant',
        'generation',
        'installation',
        'key',
      ].any((k) => device[k] == old[k])) {
    _checkpointRefusal();
  }
}

Future<void> _verifyRegisteredRotation(
  Map<String, dynamic> manifest,
  Map<String, dynamic> prior,
) async {
  final checkpoint = _joinObject(manifest['checkpoint'], {
    'registration',
    'reference',
  });
  final root = manifest['previousRoot'] as String;
  if (checkpoint['registration'] == null) {
    if (!_isRegisteredSuccessor(prior)) _checkpointRefusal();
    await _verifyActivation(checkpoint['reference'], root, prior, null);
    _checkRecoveryAdvance(
      _strictCompanyFloors(manifest['floors']),
      _strictCompanyFloors(_rotationOf(prior)['floors']),
      prior,
      manifest['authority'] as int,
    );
    return;
  }
  final registration = await _registrationBody(
    checkpoint['registration'],
    root,
  );
  _bindRegistration(registration, prior);
  await _verifyActivation(
    checkpoint['reference'],
    root,
    prior,
    checkpoint['registration'],
  );
  _checkRecoveryAdvance(
    _strictCompanyFloors(manifest['floors']),
    _strictCompanyFloors(registration['floors']),
    prior,
    manifest['authority'] as int,
  );
}

Map<String, Object?> _resolutionBody(Map<String, dynamic> manifest) =>
    _joinObject(manifest['resolution'], {
      'v',
      'anchor',
      'policy',
      'resolver',
      'selected',
      'heads',
      'other',
      'otherRoot',
      'attestations',
      'local',
    });

Future<Map<String, int>> _verifyAttestation(
  Object? value,
  Map<String, dynamic> facts,
  String root,
) async {
  final signed = _joinObject(value, {'body', 'signature'});
  final body = _joinObject(signed['body'], {'commitment', 'root', 'floors'});
  _userBase64(signed['signature'], 64);
  if (body['commitment'] != _joinDigest(facts) || body['root'] != root) {
    _checkpointRefusal();
  }
  await _joinVerify(body, signed['signature'], root, _headDomain);
  final floors = _strictCompanyFloors(body['floors']);
  final signedFloors = _strictCompanyFloors(_rotationOf(facts)['floors']);
  if (signedFloors.entries.any((f) => (floors[f.key] ?? -1) < f.value)) {
    _checkpointRefusal();
  }
  return floors;
}

// The immediate predecessor authorizes a normal rotation. For a resolution
// only the resolver registered by the common, pre-fork predecessor can sign.
// Both sibling chains have already been authenticated to that same ancestor.
Future<String> _verifyResolution(
  Map<String, dynamic> manifest,
  Map<String, dynamic> anchor,
  Map<String, dynamic> selected,
  Map<String, dynamic> other,
  Map device,
) async {
  final proof = _resolutionBody(manifest);
  final left = _rotationOf(selected);
  final right = _rotationOf(other);
  final ids = [_joinDigest(selected), _joinDigest(other)]..sort();
  final resolver = (anchor['recovery'] as Map)['key'] as String;
  // A signed activation reference alone authorizes a linear successor only.
  // The two children must attest the very same registered resolver policy.
  final checkpoint = _joinObject(left['checkpoint'], {
    'registration',
    'reference',
  });
  final policy = await _registrationBody(
    checkpoint['registration'],
    left['previousRoot'] as String,
  );
  _bindRegistration(policy, anchor);
  if (proof['v'] != 1 ||
      proof['policy'] != policy['policy'] ||
      resolver != policy['resolver'] ||
      proof['policy'] != _resolverPolicy ||
      proof['resolver'] != resolver ||
      proof['anchor'] != _joinDigest(anchor) ||
      proof['selected'] != manifest['previous'] ||
      proof['otherRoot'] != right['root'] ||
      left['root'] == right['root'] ||
      manifest['root'] == right['root'] ||
      manifest['root'] == left['previousRoot'] ||
      ids.first == ids.last ||
      _securityCanonical(proof['heads']) != _securityCanonical(ids) ||
      _securityCanonical(left['checkpoint']) !=
          _securityCanonical(right['checkpoint'])) {
    _checkpointRefusal();
  }
  _requireFreshRotation(other, manifest, device);
  final assertions = _joinObject(proof['attestations'], ids.toSet());
  final known = _highestFloors([
    _strictCompanyFloors(proof['local']),
    for (final sibling in [selected, other])
      await _verifyAttestation(
        assertions[_joinDigest(sibling)],
        sibling,
        _rotationOf(sibling)['root'] as String,
      ),
  ]);
  final floors = _strictCompanyFloors(manifest['floors']);
  _checkRecoveryAdvance(floors, known, anchor, manifest['authority'] as int);
  for (final sibling in [selected, other]) {
    final grant = _rotationOf(sibling)['grant'];
    if ((floors['revocation.grant.$grant'] ?? 0) < 1) _checkpointRefusal();
  }
  return resolver;
}

final class CompanyAuthorityHead {
  const CompanyAuthorityHead._(
    this.bytes,
    this._facts,
    this._lineage,
    this._attestation,
    this._floors,
  );
  final String bytes;
  final String _facts;
  final List<String> _lineage;
  final Map<String, Object?> _attestation;
  final Map<String, int> _floors;
  Map<String, dynamic> get _body =>
      jsonDecode(_facts)['body'] as Map<String, dynamic>;
  Map<String, dynamic> get _rotation => _rotationOf(_body);
  String get commitment => _joinDigest(_body);
}

Future<CompanyAuthorityHead> _decodeAuthorityHead(String bytes) async {
  try {
    if (utf8.encode(bytes).length > 65536) _checkpointRefusal();
    final raw = _joinObject(jsonDecode(bytes), {
      'body',
      'signature',
      'facts',
      'lineage',
    });
    if (_securityCanonical(raw) != bytes) _checkpointRefusal();
    final statement = {'body': raw['body'], 'signature': raw['signature']};
    final root = (raw['body'] as Map)['root'] as String;
    _userBase64(root, 32);
    final signed = raw['facts'] as String;
    final lineage = (raw['lineage'] as List).cast<String>();
    final decoded = await _verifyFactLineage(
      current: signed,
      currentRoot: base64Decode(root),
      lineage: lineage,
    );
    if (decoded['rotation'] == null ||
        lineage.length != (decoded['authority'] as int) - 1) {
      _checkpointRefusal();
    }
    final floors = await _verifyAttestation(statement, decoded, root);
    return CompanyAuthorityHead._(bytes, signed, lineage, statement, floors);
  } catch (_) {
    _checkpointRefusal();
  }
}

typedef _AuthorityJournal = ({
  List<CompanyAuthorityHead> entries,
  Map<String, int> floors,
});

Future<_AuthorityJournal> _loadAuthorityJournal(
  AppDatabase db,
  _CompanyCustody custody,
  CompanyTrustAnchor trust,
) async {
  final pin = custody.journal;
  if (await db.settingsDao.getSetting(_decisionKey) != custody.decision) {
    _checkpointRefusal();
  }
  if (await db.settingsDao.getSetting(_journalKey) != pin) _checkpointRefusal();
  if (pin == null) {
    return (entries: <CompanyAuthorityHead>[], floors: <String, int>{});
  }
  final digest = custody.held ? pin.substring(1) : pin;
  final raw = await db.settingsDao.getSetting('${_journalKey}_$digest');
  if (raw == null || raw.length > 512 * 1024) _checkpointRefusal();
  final journal = _joinObject(jsonDecode(raw), {
    'v',
    'local',
    'entries',
    'floors',
  });
  if (_securityCanonical(journal) != raw ||
      _joinDigest(journal) != digest ||
      journal['v'] != 1 ||
      journal['local'] != trust.factsCommitment) {
    _checkpointRefusal();
  }
  final entries = (journal['entries'] as List).cast<String>();
  if (entries.isEmpty ||
      entries.length > 3 ||
      (!custody.held && entries.length != 1)) {
    _checkpointRefusal();
  }
  return (
    entries: [for (final bytes in entries) await _decodeAuthorityHead(bytes)],
    floors: _strictCompanyFloors(journal['floors']),
  );
}

// A live handle to the holding installation, never a caller-constructed
// policy, resolver, or list of digests. Recheck it before activation.
final class CompanyRecoveryFork {
  CompanyRecoveryFork._(this._observer, this._pin, List<String> ids)
    : heads = List.unmodifiable(ids);
  final CompanyEnrollment _observer;
  final String _pin;
  final List<String> heads;

  Future<_AuthorityJournal> _requireHeld() async {
    final local = await _observer._readCustody();
    final record = await _observer.installation.store.readState(
      _observer.installation.namespace,
    );
    if (local == null ||
        record == null ||
        !local.held ||
        local.journal != _pin) {
      _checkpointRefusal();
    }
    final installed = _InstallationRecord.decode(record.bytes);
    final trust = installed.companyTrust;
    if (trust == null ||
        local.installation != installed.identity.id.value ||
        local.generation != installed.identity.generation.value ||
        local.storeGeneration != installed.storeGeneration.value ||
        local.factsCommitment != trust.factsCommitment ||
        installed.binding !=
            await _observer.db.settingsDao.getSetting(
              kInstallationBindingKey,
            ) ||
        installed.storePathFingerprint !=
            await _companyStorePath(_observer.db)) {
      _checkpointRefusal();
    }
    final current = await _loadAuthorityJournal(_observer.db, local, trust);
    if (current.entries.length != 2 ||
        current.entries.first.commitment == current.entries.last.commitment ||
        current.entries.first._rotation['root'] ==
            current.entries.last._rotation['root'] ||
        current.entries.any(
          (item) =>
              item._rotation['v'] != 2 ||
              item._rotation['previous'] != trust.factsCommitment ||
              item._rotation['previousRoot'] != base64Encode(trust.rootKey),
        )) {
      _checkpointRefusal();
    }
    final head = await _registeredCheckpoint(_observer.db, local, trust);
    final first = current.entries.first._rotation['checkpoint'] as Map;
    if (head.serial == 0 ||
        _joinDigest(first['registration']) != head.registration ||
        !(first['reference'] as String).startsWith(head.digest) ||
        _securityCanonical(first) !=
            _securityCanonical(current.entries.last._rotation['checkpoint']) ||
        installed.floors.entries.any(
          (e) => (current.floors[e.key] ?? -1) < e.value,
        )) {
      _checkpointRefusal();
    }
    if ((await _observer._readCustody())?.revision != local.revision) {
      _checkpointRefusal();
    }
    return current;
  }

  Future<_VerifiedRecovery> _resolve(
    _VerifiedRecovery source,
    String chosen,
    String reference,
    CompanyEnrollment destination,
  ) async {
    if (source.payload['v'] != 2 || !heads.contains(chosen)) {
      _checkpointRefusal();
    }
    final journal = await _requireHeld();
    final existing = (await _observer._readCustody())!.decision;
    if (existing != null) {
      final pending = await destination._readCustody();
      if (pending == null || existing != _decision(pending, chosen)) {
        _checkpointRefusal();
      }
    }
    final selected = journal.entries.singleWhere(
      (head) => head.commitment == chosen,
    );
    final other = journal.entries.singleWhere(
      (head) => head.commitment != chosen,
    );
    final manifest = selected._rotation;
    if (_joinDigest(source.body) != manifest['previous'] ||
        source.payload['root'] != manifest['previousRoot'] ||
        _securityCanonical(manifest['checkpoint']) !=
            _securityCanonical({
              'registration': source.payload['registration'],
              'reference': reference,
            })) {
      _checkpointRefusal();
    }
    final proof = <String, Object?>{
      'v': 1,
      'anchor': manifest['previous'],
      'policy': _resolverPolicy,
      'resolver': (source.body['recovery'] as Map)['key'],
      'selected': chosen,
      'heads': heads,
      'other': other._facts,
      'otherRoot': other._rotation['root'],
      'attestations': {
        for (final item in journal.entries) item.commitment: item._attestation,
      },
      'local': journal.floors,
    };
    final floors = _highestFloors([
      source.floors,
      journal.floors,
      for (final item in journal.entries) item._floors,
      {
        for (final item in journal.entries)
          'revocation.grant.${item._rotation['grant']}': 1,
      },
    ]);
    _checkRecoveryAdvance(
      floors,
      floors,
      source.body,
      (selected._body['authority'] as int) + 1,
    );
    return _VerifiedRecovery(
      {
        ...source.payload,
        'facts': selected._facts,
        'lineage': selected._lineage,
        'root': manifest['root'],
      },
      selected._body,
      floors,
      _joinDigest(proof),
      fork: proof,
    );
  }

  String _decision(_CompanyCustody destination, String selected) =>
      _joinDigest({
        'v': 1,
        'journal': _pin,
        'selected': selected,
        'installation': destination.installation,
        'generation': destination.generation,
        'store': destination.storeGeneration,
        'intent': destination.intent,
        'facts': destination.factsCommitment,
        'package': destination.packageId,
        'digest': destination.packageDigest,
      });

  Future<void> _activateResolution(
    CompanyEnrollment destination,
    _CompanyCustody pending,
    String selected,
  ) async {
    if (pending.packageDigest == null ||
        pending.factsCommitment == null ||
        identical(_observer.db, destination.db)) {
      _checkpointRefusal();
    }
    final marker = _decision(pending, selected);
    // Persist the exact decision before the destination can activate. A
    // lost reply can continue only with the same journal, keys and output.
    await _observer._policyWriter(() async {
      await _requireHeld();
      final custody = (await _observer._readCustody())!;
      if (custody.decision != null) {
        if (custody.decision != marker) _checkpointRefusal();
        return;
      }
      final next = custody.change({'decision': marker});
      await _observer.db.settingsDao.setSetting(_decisionKey, marker);
      await _observer._writeCustody(next, confirmLostReply: true);
    });
    // Serialize admission of a third head with the actual destination
    // activation. A changed journal before this point remains on hold.
    await _observer._policyWriter(() async {
      await _requireHeld();
      if ((await _observer._readCustody())?.decision != marker) {
        _checkpointRefusal();
      }
      await destination._activate(pending);
    });
  }
}

extension CompanyRecoveryAuthorities on CompanyEnrollment {
  Future<Map<String, int>> _authorityFloors(OwnerSession owner) async {
    final custody = await _requireUserAdministrator(owner);
    final registered = await _registeredCheckpoint(
      db,
      custody,
      await _userStateTrust(),
    );
    return _highestFloors([
      (await _checkpointState(owner)).floors,
      if (registered.cumulative != null)
        _strictCompanyFloors(jsonDecode(registered.cumulative!)),
    ]);
  }

  Future<CompanyAuthorityHead> exportAuthorityHead({
    required OwnerSession owner,
  }) => _policyWriter(() async {
    final custody = await _requireUserAdministrator(owner);
    final trust = await _userStateTrust();
    final floors = await _authorityFloors(owner);
    final rows = await (db.select(
      db.companyAuthorityFacts,
    )..where((t) => t.companyId.equals(custody.company))).get();
    final signed = await _signCheckpoint(custody, {
      'commitment': trust.factsCommitment,
      'root': base64Encode(trust.rootKey),
      'floors': floors,
    }, _headDomain);
    final result = await _decodeAuthorityHead(
      _securityCanonical({
        ...signed,
        'facts': rows
            .singleWhere((r) => r.commitment == trust.factsCommitment)
            .signedBytes,
        'lineage':
            rows
                .where((r) => r.commitment != trust.factsCommitment)
                .map((r) => r.signedBytes)
                .toList()
              ..sort(),
      }),
    );
    if ((await _requireUserAdministrator(owner)).revision != custody.revision) {
      _checkpointRefusal();
    }
    return result;
  });

  Future<CompanyRecoveryFork?> pendingAuthorityFork() async {
    final custody = await _readCustody();
    if (custody == null || !custody.held) return null;
    final probe = CompanyRecoveryFork._(this, custody.journal!, []);
    final current = await probe._requireHeld();
    return CompanyRecoveryFork._(
      this,
      custody.journal!,
      current.entries.map((item) => item.commitment).toList()..sort(),
    );
  }

  // Only the pinned issuer's direct children, or a conflict with this
  // installation's own authenticated history, can affect authority.
  Future<bool> observeAuthorityHead({required String signedHead}) async {
    final incoming = await _decodeAuthorityHead(signedHead);
    _CompanyCustody? staged;
    late String key;
    late String bytes;
    late Map<String, int> recorded;
    final actor = currentSession;
    final retired = await _policyWriter(() async {
      final custody = await _readCustody();
      final trust = installation._record?.companyTrust;
      if (custody == null ||
          trust == null ||
          custody.isMember ||
          custody.status != 'active' ||
          trust.factsCommitment != custody.factsCommitment ||
          incoming._body['company'] != custody.company ||
          incoming._body['shop'] != custody.shop) {
        _checkpointRefusal();
      }
      final previous = await _loadAuthorityJournal(db, custody, trust);
      if (previous.entries.any((h) => h.bytes == incoming.bytes)) {
        return custody.held;
      }
      final rotation = incoming._rotation;
      final direct =
          rotation['previous'] == trust.factsCommitment &&
          rotation['previousRoot'] == base64Encode(trust.rootKey);
      final owner = currentSession;
      if (!custody.held && owner == null) _checkpointRefusal();
      final floors = custody.held
          ? previous.floors
          : await _authorityFloors(owner!);
      if (incoming.commitment == trust.factsCommitment) return custody.held;
      var conflicting = false;
      if (!direct) {
        final current =
            await (db.select(db.companyAuthorityFacts)..where(
                  (t) =>
                      t.companyId.equals(custody.company) &
                      t.commitment.equals(trust.factsCommitment),
                ))
                .getSingle();
        final local =
            jsonDecode(current.signedBytes)['body'] as Map<String, dynamic>;
        if (local['rotation'] == null) _checkpointRefusal();
        final active = _rotationOf(local);
        conflicting =
            active['previous'] == rotation['previous'] &&
            active['previousRoot'] == rotation['previousRoot'];
        if (active['v'] == 3) {
          final resolution = _resolutionBody(active);
          if ((resolution['heads'] as List).contains(incoming.commitment) &&
              !incoming._floors.entries.any(
                (e) => (floors[e.key] ?? -1) < e.value,
              )) {
            return custody.held;
          }
          final anchor = resolution['anchor'];
          final predecessor =
              await (db.select(db.companyAuthorityFacts)..where(
                    (t) =>
                        t.companyId.equals(custody.company) &
                        t.commitment.equals(active['previous'] as String),
                  ))
                  .getSingle();
          final prior = _rotationOf(
            jsonDecode(predecessor.signedBytes)['body'] as Map<String, dynamic>,
          );
          if (rotation['previous'] == anchor &&
              rotation['previousRoot'] == prior['previousRoot']) {
            conflicting = true;
          }
          if (rotation['v'] == 3) {
            final competing = _resolutionBody(rotation);
            final other = _rotationOf(
              jsonDecode(competing['other'] as String)['body']
                  as Map<String, dynamic>,
            );
            if (anchor == competing['anchor'] &&
                other['previousRoot'] == prior['previousRoot']) {
              conflicting = true;
            }
          }
        }
        if (!conflicting) _checkpointRefusal();
      }
      final entries = [...previous.entries];
      final index = entries.indexWhere(
        (h) => h.commitment == incoming.commitment,
      );
      if (index >= 0) {
        final known = entries[index]._floors;
        if (incoming._floors.entries.every(
          (e) => (known[e.key] ?? -1) >= e.value,
        )) {
          return custody.held;
        }
        if (known.entries.any(
          (e) => (incoming._floors[e.key] ?? -1) < e.value,
        )) {
          // Keep both incompatible attestations, never choose by arrival order.
          conflicting = true;
        } else {
          entries.removeAt(index);
        }
      }
      entries.add(incoming);
      entries.sort((a, b) => a.commitment.compareTo(b.commitment));
      if (entries.length > 3) _checkpointRefusal();
      final hold = custody.held || conflicting || entries.length > 1;
      final body = {
        'v': 1,
        'local': trust.factsCommitment,
        'entries': entries.map((head) => head.bytes).toList(),
        'floors': floors,
      };
      final digest = _joinDigest(body);
      final pin = hold ? '!$digest' : digest;
      final next = custody.change({'fork': pin});
      next.encode();
      bytes = _securityCanonical(body);
      if (bytes.length > 512 * 1024) _checkpointRefusal();
      key = '${_journalKey}_$digest';
      recorded = floors;
      staged = next;
      return hold;
    });
    final next = staged;
    var switching = false;
    try {
      if (next != null) {
        // Immutable evidence is durable before either mutable head changes.
        await db.settingsDao.setSetting(key, bytes);
        await _policyWriter(() async {
          final current = await _readCustody();
          if (current == null ||
              current.revision != next.revision ||
              await db.settingsDao.getSetting(key) != bytes ||
              await db.settingsDao.getSetting(_journalKey) != current.journal ||
              (!current.held &&
                  (actor == null ||
                      !identical(actor, currentSession) ||
                      !mapEquals(recorded, await _authorityFloors(actor))))) {
            _checkpointRefusal();
          }
          await db.settingsDao.setSetting(_journalKey, next.journal!);
          switching = true;
          await _writeCustody(next, confirmLostReply: true);
        });
      }
    } finally {
      if (retired && (switching || next == null)) {
        installation.readiness = InstallationReadiness.needsRecovery;
        installation._membershipCommitment = null;
        await signOut();
      }
    }
    return retired;
  }
}
