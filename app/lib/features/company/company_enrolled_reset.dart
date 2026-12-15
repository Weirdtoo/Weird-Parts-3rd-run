part of '../installation/installation_security.dart';

const _resetRequestKey = 'company_retirement_request_v1';
const _retirementReceiptKey = 'company_retirement_receipt_v1';
const _resetFenceKey = 'company_reset_fenced_v1';
const _resetDomain = 'wiredpart.company.retire-device@1:';
const _receiptDomain = 'wiredpart.company.retirement-receipt@1:';
const _confirmedDomain = 'wiredpart.company.rejoin-confirmed@1:';

Never _resetRefused() =>
    throw const CompanyBootstrapRefusal('Enrolled reset evidence unavailable');

enum EnrolledResetStep {
  journal,
  fence,
  retirement,
  key,
  binding,
  confirmation,
}

String _resetSlot(String digest) => 'synthetic.rj-${digest.substring(0, 26)}';

extension on InstallationSecurity {
  bool get _isReplacement => namespace.startsWith('synthetic.rj-');

  Future<void> _replaceExact(_InstallationRecord next, String? revision) async {
    final bytes = next.encode();
    if (bytes.length > kInstallationStateLimit) _resetRefused();
    final expected = const Uuid().v4();
    try {
      await store.compareAndSwapState(
        namespace,
        expectedRevision: revision,
        nextRevision: expected,
        bytes: bytes,
      );
    } catch (_) {
      final actual = await store.readState(namespace);
      if (actual?.revision != expected || !listEquals(actual?.bytes, bytes)) {
        rethrow;
      }
    }
    _persisted = ProtectedInstallationState(expected, bytes);
    _record = next;
  }
}

_InstallationRecord _withFloors(
  _InstallationRecord record,
  Map<String, int> floors, {
  InstallationActivation? activation,
}) {
  if (record.pendingCommand != null || record.previousStoreGeneration != null) {
    _resetRefused();
  }
  return _InstallationRecord(
    record.identity,
    record.seed,
    activation ?? record.activation,
    record.storeGeneration,
    floors,
    companyTrust: record.companyTrust,
    business: record.business,
    storePathFingerprint: record.storePathFingerprint,
  );
}

// Freeze the complete business and protocol history, including unsent operations,
// author evidence, original signed receipts and per-peer delivery state. Keep
// the original database in place. Never import these rows into the new shop.
Future<String> _archiveDigest(AppDatabase db) async {
  final tables = <String, Object?>{};
  for (final table in db.allTables) {
    final name = table.actualTableName;
    final query = db.customSelect('SELECT * FROM "$name"');
    final hashes = <String>[];
    for (final row in await query.get()) {
      if (name == 'app_settings' &&
          const {
            _resetRequestKey,
            _retirementReceiptKey,
            _resetFenceKey,
          }.contains(row.data['key'])) {
        continue;
      }
      hashes.add(_joinDigest(row.data));
    }
    tables[name] = hashes..sort();
  }
  return _joinDigest(tables);
}

Map<String, Object?> _requestBody(Map<String, Object?> request) =>
    _joinObject(request['body'], {
      'v',
      'id',
      'binding',
      'company',
      'shop',
      'facts',
      'device',
      'grant',
      'key',
      'certificate',
      'membership',
      'path',
      'destination',
      'archive',
      'attempts',
      'accounts',
    });

Map<String, int> _retiredFloors(Map<String, Object?> request) {
  final body = _requestBody(request);
  return {
    'revocation.device.${body['device']}': 1,
    'revocation.grant.${body['grant']}': 1,
    'retirement.${_joinDigest(request)}': 1,
  };
}

Map<String, Object?> _retirement(Map<String, Object?> request) => {
  'v': 1,
  'request': _joinDigest(request),
  'floors': _retiredFloors(request),
};

Future<Map<String, Object?>> _settingObject(AppDatabase db, String key) async {
  final raw = await db.settingsDao.getSetting(key);
  if (raw == null) _resetRefused();
  final value = Map<String, Object?>.from(jsonDecode(raw) as Map);
  if (_securityCanonical(value) != raw) _resetRefused();
  return value;
}

Future<void> _checkReceipt(
  Map<String, Object?> request,
  Map<String, Object?> receipt,
  CompanyTrustAnchor trust,
) async {
  _joinObject(receipt, {'body', 'signature'});
  final statement = _retirement(request);
  if (_securityCanonical(statement) != _securityCanonical(receipt['body'])) {
    _resetRefused();
  }
  _userBase64(receipt['signature'], 64);
  await _joinVerify(
    statement,
    receipt['signature'],
    base64Encode(trust.rootKey),
    _receiptDomain,
  );
}

typedef _Fence = ({
  _InstallationRecord record,
  Map<String, Object?> request,
  String digest,
  CompanyTrustAnchor trust,
});

// A single outstanding reservation fits next to the issuer ledger. The
// protected slot closes the window between fencing the old device and
// publishing revocation floors. An ordinary Join cannot spend that slot.
typedef _Reservation = ({String revision, Map<String, Object?> value});

Future<_Reservation?> _reservation(
  InstallationSecurity issuer, {
  bool includeCancelled = false,
}) async {
  if (!issuer.namespace.startsWith('synthetic.')) return null;
  final raw = await issuer.store.readState('${issuer.namespace}.reserve');
  if (raw == null) return null;
  final value = _joinObject(jsonDecode(utf8.decode(raw.bytes)), {
    'v',
    'issuer',
    'digest',
    'certificate',
    'replacement',
  });
  if (value['v'] != 1 || value['issuer'] != _identityDigest(issuer._record!)) {
    _resetRefused();
  }
  _joinHash(value['digest']);
  if (!includeCancelled && value['replacement'] == 'cancelled') return null;
  return (revision: raw.revision, value: value);
}

Future<void> _reserveExact(
  InstallationSecurity install,
  _Reservation? prior,
  Map<String, Object?> value,
) async {
  final key = '${install.namespace}.reserve';
  final bytes = Uint8List.fromList(utf8.encode(_securityCanonical(value)));
  final revision = const Uuid().v4();
  try {
    await install.store.compareAndSwapState(
      key,
      expectedRevision: prior?.revision,
      nextRevision: revision,
      bytes: bytes,
    );
  } catch (_) {
    final actual = await install.store.readState(key);
    if (actual?.revision != revision || !listEquals(actual?.bytes, bytes)) {
      rethrow;
    }
  }
}

String _recipientPin(Map<String, Object?> body) =>
    _joinDigest([body['installation'], body['generation'], body['key']]);

Future<Set<String>> _remainingReservations(
  CompanyEnrollment issuer,
  Map<String, int> floors,
) async {
  final reserved = _reservedJoins(floors).toSet();
  final slot = await _reservation(issuer.installation);
  if (slot != null) {
    reserved.add(_replacementId(slot.value['digest'] as String));
  }
  if (reserved.isNotEmpty) {
    for (final row
        in await issuer.db.select(issuer.db.companyJoinRequests).get()) {
      reserved.remove(row.requestId);
    }
  }
  return reserved;
}

Future<Map<String, Object?>> _resetAccounts(CompanyEnrollment source) async {
  final users = <String, Object?>{};
  if (source.installation._isReplacement) {
    final request = await _rejoinRequest(source.installation, source.db);
    users.addAll(
      Map<String, Object?>.from(_requestBody(request)['accounts'] as Map),
    );
  }
  final accounts = await source._readUserAccounts();
  for (final entry in accounts.byUserId.entries) {
    final account = entry.value;
    // A verified public prefix has no authority to replace a newer head or
    // replenish the prior credential's attempts. Finish provisioning first.
    if (!account.isDisabled && account.values['p'] == null) {
      throw const CompanyBootstrapRefusal(
        'Finish pending user provisioning before resetting this device',
      );
    }
    final authority = await source._checkUserAccount(
      account,
      requireActive: false,
    );
    users[entry.key] = {
      'credential': authority.user['credential'],
      'permission': authority.user['permission'],
      'head': authority.commitment,
      'attempts': account.attempts,
      'disabled': account.isDisabled,
    };
  }
  if (users.length > kCompanyUserCapacity) _resetRefused();
  return users;
}

// Carry no verifier across a reset. When the issuer explicitly provisions
// this credential again, preserve the independently spent local budget.
Future<_UserAccount> _limitReprovision(
  CompanyEnrollment enrollment,
  _UserAccount next,
  ResolvedCompanyUserAuthority authority,
) async {
  final request = await _rejoinRequest(enrollment.installation, enrollment.db);
  final accounts = _requestBody(request)['accounts'] as Map;
  final prior = accounts[authority.user['id']] as Map?;
  if (prior == null) return next;
  final credential = authority.user['credential'] as int;
  final version = prior['credential'] as int;
  if (credential < version ||
      (authority.user['permission'] as int) < (prior['permission'] as int) ||
      prior['disabled'] == true && !next.isDisabled ||
      credential == version && prior['head'] != authority.commitment) {
    _resetRefused();
  }
  if (credential != version) return next;
  return next.change({'a': min(next.attempts, prior['attempts'] as int)});
}

/// The two endpoints are application-owned capabilities. This coordinator
/// intentionally does not accept paths, credentials or external reset commands.
/// It operates on separately bound, isolated test installations only.
final class EnrolledReset {
  EnrolledReset({
    required this.issuer,
    required this.retired,
    required this.destination,
    this.afterStep,
    this.enrollmentLimit = 128,
  }) {
    if (enrollmentLimit < 1 ||
        enrollmentLimit > 128 ||
        !issuer.installation.namespace.startsWith('synthetic.') ||
        !retired.installation.namespace.startsWith('synthetic.') ||
        identical(issuer.installation, retired.installation)) {
      _resetRefused();
    }
  }

  final CompanyEnrollment issuer;
  final CompanyEnrollment retired;
  final AppDatabase destination;
  // Synthetic tests can narrow, never raise, the real admission limit.
  final int enrollmentLimit;
  @visibleForTesting
  final Future<void> Function(EnrolledResetStep step)? afterStep;

  Future<void> _reserve(OwnerSession owner, _Fence held) async {
    await _authority(owner, held);
    final body = _requestBody(held.request);
    final install = issuer.installation;
    final record = install._record!;
    final db = issuer.db;
    final row =
        await (db.select(db.companyMembershipCertificates)..where(
              (t) => t.proofCommitment.equals(body['certificate'] as String),
            ))
            .getSingleOrNull();
    if (row == null) _resetRefused();
    final member = await _resolveMemberCertificate(
      row.proofBytes,
      await _membershipAuthority(db, held.trust),
      held.trust,
      record.floors,
    );
    if (member.device['key'] != body['key'] ||
        member.device['grant'] != body['grant'] ||
        member.device['id'] != body['device']) {
      _resetRefused();
    }
    await _requireRecordedAck(db, member, body['membership'] as String);
    final admin = await issuer._readAdmin(owner);
    if (admin != null &&
        !admin.record.revoked &&
        admin.record.grant._body['device'] == _adminDevice(member)) {
      throw const CompanyBootstrapRefusal(
        'Revoke delegated access before retiring this device',
      );
    }
    final prior = await _reservation(install, includeCancelled: true);
    final outstanding = await _remainingReservations(issuer, record.floors);
    if (prior != null && prior.value['replacement'] != 'cancelled') {
      final id = _replacementId(prior.value['digest'] as String);
      if (outstanding.contains(id)) {
        // Only an interrupted, still active member may refresh its own draft.
        if (prior.value['certificate'] != body['certificate'] ||
            prior.value['replacement'] != null) {
          _resetRefused();
        }
        outstanding.remove(id);
      }
    }
    final rows = await db.select(db.companyJoinRequests).get();
    if (rows.length + outstanding.length >= enrollmentLimit ||
        rows.any((r) => r.requestId == _replacementId(held.digest))) {
      _resetRefused();
    }
    final floors = _highestFloors([
      record.floors,
      _retiredFloors(held.request),
    ]);
    _requireRecoveryCapacity(record, held.trust, floors);
    final forecast = _highestFloors([
      held.record.floors,
      floors,
      {'grant.${const Uuid().v4()}': 1, 'rejoin.${'0' * 64}': 1},
    ]);
    _requireRecoveryCapacity(held.record, held.trust, forecast);
    if (_withFloors(held.record, {
          ...held.record.floors,
          'fence.${held.digest}': 1,
          'replacement.${'0' * 64}': 1,
        }).encode().length >
        kInstallationStateLimit) {
      _resetRefused();
    }
    final nextSlot = _resetSlot(held.digest);
    final store = retired.installation.store;
    for (final key in [
      nextSlot,
      companyCustodyNamespace(nextSlot),
      '$nextSlot.confirmed',
      for (var i = 1; i <= kCompanyUserCapacity; i++)
        companyUserNamespace(nextSlot, slot: i),
    ]) {
      if (await store.readState(key) != null) _resetRefused();
    }
    if (!identical(issuer.currentSession, owner)) _resetRefused();
    await _reserveExact(install, prior, {
      'v': 1,
      'issuer': _identityDigest(record),
      'digest': held.digest,
      'certificate': body['certificate'],
      'replacement': null,
    });
  }

  Future<void> _bindReservation(_Fence held, _InstallationRecord next) =>
      issuer._policyWriter(() async {
        final install = issuer.installation;
        await install.reconcile(issuer.db);
        final prior = await _reservation(install);
        if (install.readiness != InstallationReadiness.ready ||
            install.knownSecurityFloors['retirement.${held.digest}'] != 1) {
          _resetRefused();
        }
        // Issuance consumes capacity. The immutable, reconciled ledger then
        // owns this association, including when a later reset uses the slot.
        final db = issuer.db;
        final issued =
            await (db.select(db.companyJoinRequests)..where(
                  (row) => row.requestId.equals(_replacementId(held.digest)),
                ))
                .getSingleOrNull();
        if (issued != null) {
          if (issued.side != 'issuer' ||
              issued.recipientInstallation != next.identity.id.value ||
              issued.recipientGeneration != next.identity.generation.value ||
              issued.recipientKey != base64Encode(next.identity.publicKey)) {
            _resetRefused();
          }
          return;
        }
        if (prior == null || prior.value['digest'] != held.digest) {
          _resetRefused();
        }
        final pin = _recipientPin({
          'installation': next.identity.id.value,
          'generation': next.identity.generation.value,
          'key': base64Encode(next.identity.publicKey),
        });
        if (prior.value['replacement'] == null) {
          await _reserveExact(install, prior, {
            ...prior.value,
            'replacement': pin,
          });
        } else if (prior.value['replacement'] != pin) {
          _resetRefused();
        }
      });

  Future<String> _destinationPath() async {
    final path = await _companyStorePath(destination);
    if (path == await _companyStorePath(retired.db) ||
        path == await _companyStorePath(issuer.db)) {
      _resetRefused();
    }
    return path;
  }

  /// Cancel only a still-unspent reservation. A cold, authenticated member
  /// and an issuer must both agree there is no retirement to undo.
  Future<void> cancelReservation(
    OwnerSession memberOwner, {
    required OwnerSession issuerOwner,
  }) => issuer._policyWriter(() async {
    final custody = await issuer._requireUserAdministrator(issuerOwner);
    final slot = await _reservation(issuer.installation);
    if (slot == null || slot.value['replacement'] != null) _resetRefused();
    final digest = slot.value['digest'] as String;
    final db = issuer.db;
    final row =
        await (db.select(db.companyJoinRequests)
              ..where((t) => t.requestId.equals(_replacementId(digest))))
            .getSingleOrNull();
    if (row != null ||
        issuer.installation.knownSecurityFloors.containsKey(
          'retirement.$digest',
        )) {
      _resetRefused();
    }
    // Do not call into the issuer database from the member transaction.
    // The issuer writer remains held while the local CAS decision is checked.
    await retired._policyWriter(() async {
      final member = await retired._readCustody();
      if (member == null ||
          !member.isMember ||
          member.company != custody.company ||
          member.shop != custody.shop ||
          member.factsCommitment != custody.factsCommitment ||
          member.values['certificate'] != slot.value['certificate']) {
        _resetRefused();
      }
      await retired._checkBinding(member, requireActive: true);
      final prior = await _settingObject(retired.db, _resetRequestKey);
      final body = _requestBody(prior);
      if (_joinDigest(prior) != digest ||
          body['binding'] !=
              _joinDigest(retired.installation._record!.binding) ||
          body['destination'] != await _companyStorePath(destination) ||
          _retiredFloors(prior).keys
              .any(issuer.installation.knownSecurityFloors.containsKey) ||
          await retired.db.settingsDao.getSetting(_resetFenceKey) != null ||
          await retired.db.settingsDao.getSetting(_retirementReceiptKey) !=
              null) {
        _resetRefused();
      }
      await _joinVerify(
        body,
        prior['signature'],
        base64Encode(retired.installation.identity!.publicKey),
        _resetDomain,
      );
      if (!identical(memberOwner, retired.currentSession) ||
          !identical(issuerOwner, issuer.currentSession)) {
        _resetRefused();
      }
      await _reserveExact(issuer.installation, slot, {
        ...slot.value,
        'replacement': 'cancelled',
      });
    });
  });

  // SQL is staged first. Until the protected pointer selects the exact signed
  // request an interruption has no retirement effect. Recheck the snapshot
  // under a new writer before the irreversible local decision.
  Future<void> fence(
    OwnerSession memberOwner, {
    required OwnerSession issuerOwner,
  }) async {
    final install = retired.installation;
    final path = await _destinationPath();
    await CompanyBootstrap.preflightFreshShop(destination);
    if (await destination.settingsDao.getSetting(kInstallationBindingKey) !=
        null) {
      _resetRefused();
    }
    await install.reconcile(retired.db);
    Future<_CompanyCustody> check() async {
      final custody = await retired._readCustody();
      if (custody == null ||
          !custody.isMember ||
          !identical(retired.currentSession, memberOwner)) {
        _resetRefused();
      }
      await retired._checkBinding(custody, requireActive: true);
      memberOwner.validateAuthority(
        install._record!.companyTrust!,
        install.knownSecurityFloors,
      );
      return custody;
    }

    // Serialize draft selection with cancellation and with new reservations.
    // Each SQLite transaction accesses only its own database. Release the
    // member writer before consulting any issuer tables.
    final request = await issuer._policyWriter(() async {
      await issuer._requireUserAdministrator(issuerOwner);
      final slot = await _reservation(issuer.installation);
      final request = await retired._policyWriter(() async {
        final custody = await check();
        final record = install._record!;
        final resume =
            slot != null &&
            slot.value['certificate'] == custody.values['certificate'];
        final existing = resume
            ? await _settingObject(retired.db, _resetRequestKey)
            : null;
        final signed = await _signJoin(install, {
          'v': 1,
          'id': existing == null
              ? const Uuid().v4()
              : _requestBody(existing)['id'],
          'binding': _joinDigest(record.binding),
          'company': custody.company,
          'shop': custody.shop,
          'facts': custody.factsCommitment,
          'device': custody.device,
          'grant': custody.grant,
          'key': base64Encode(record.identity.publicKey),
          'certificate': custody.values['certificate'],
          'membership': custody.intent,
          'attempts': custody.attempts,
          'accounts': await _resetAccounts(retired),
          'path': record.storePathFingerprint,
          'destination': path,
          'archive': await _archiveDigest(retired.db),
        }, _resetDomain);
        if (existing != null) {
          if (_joinDigest(existing) != slot?.value['digest'] ||
              _securityCanonical(existing) != _securityCanonical(signed)) {
            throw const CompanyBootstrapRefusal(
              'Cancel the earlier reset reservation before changing the request',
            );
          }
          return existing;
        }
        await retired.db.settingsDao.setSetting(
          _resetRequestKey,
          _securityCanonical(signed),
        );
        return signed;
      });
      await afterStep?.call(EnrolledResetStep.journal);
      if (!identical(retired.currentSession, memberOwner)) _resetRefused();
      final source = install._record!;
      final reservation = (
        record: source,
        request: request,
        digest: _joinDigest(request),
        trust: source.companyTrust!,
      );
      await _reserve(issuerOwner, reservation);
      return request;
    });
    await retired._policyWriter(() async {
      await CompanyBootstrap.preflightFreshShop(destination);
      if (await destination.settingsDao.getSetting(kInstallationBindingKey) !=
          null) {
        _resetRefused();
      }
      final custody = await check();
      final record = install._record!;
      final body = _requestBody(request);
      if (body['binding'] != _joinDigest(record.binding) ||
          body['attempts'] != custody.attempts ||
          _securityCanonical(body['accounts']) !=
              _securityCanonical(await _resetAccounts(retired)) ||
          body['archive'] != await _archiveDigest(retired.db) ||
          body['destination'] != await _destinationPath() ||
          await retired.db.settingsDao.getSetting(_resetRequestKey) !=
              _securityCanonical(request)) {
        _resetRefused();
      }
      final digest = _joinDigest(request);
      final next = _withFloors(record, {
        ...record.floors,
        'fence.$digest': 1,
      }, activation: InstallationActivation.needsRecovery);
      final revision = install._persisted!.revision;
      final reserved = await _reservation(issuer.installation);
      if (reserved?.value['digest'] != digest) _resetRefused();
      if (!identical(retired.currentSession, memberOwner) ||
          !identical(issuer.currentSession, issuerOwner)) {
        _resetRefused();
      }
      install._retired = true;
      install.readiness = InstallationReadiness.needsRecovery;
      install._membershipCommitment = null;
      try {
        await install._replaceExact(next, revision);
      } catch (_) {
        final current = await install.store.readState(install.namespace);
        if (current?.revision == revision &&
            listEquals(current?.bytes, record.encode())) {
          install._retired = false;
          await install.reconcile(retired.db);
        }
        rethrow;
      }
      await retired.db.settingsDao.setSetting(_resetFenceKey, digest);
    });
    await retired.signOut();
    await afterStep?.call(EnrolledResetStep.fence);
  }

  Future<_Fence> _fenced() => retired._policyWriter(() async {
    final install = retired.installation;
    final state = await install.store.readState(install.namespace);
    if (state == null) _resetRefused();
    final record = _InstallationRecord.decode(state.bytes);
    final trust = record.companyTrust;
    final request = await _settingObject(retired.db, _resetRequestKey);
    final prior = await retired._readCustody();
    final digest = _joinDigest(request);
    final body = _requestBody(request);
    if (trust == null ||
        record.activation != InstallationActivation.needsRecovery ||
        record.floors['fence.$digest'] != 1 ||
        prior?.attempts != body['attempts'] ||
        prior?.values['certificate'] != body['certificate'] ||
        record.pendingCommand != null ||
        body['binding'] != _joinDigest(record.binding) ||
        body['path'] != await _companyStorePath(retired.db) ||
        body['archive'] != await _archiveDigest(retired.db) ||
        body['key'] != base64Encode(record.identity.publicKey) ||
        body['destination'] != await _destinationPath()) {
      _resetRefused();
    }
    await _joinVerify(body, request['signature'], body['key'], _resetDomain);
    return (record: record, request: request, digest: digest, trust: trust);
  });

  Future<_CompanyCustody> _authority(OwnerSession owner, _Fence held) async {
    final custody = await issuer._requireUserAdministrator(owner);
    final current = issuer.installation._record!.companyTrust!;
    final body = _requestBody(held.request);
    if (custody.company != body['company'] ||
        custody.shop != body['shop'] ||
        custody.factsCommitment != body['facts'] ||
        _securityCanonical(current.encode()) !=
            _securityCanonical(held.trust.encode())) {
      _resetRefused();
    }
    return custody;
  }

  /// The only retirement authority is the current issuer. A retry after a lost
  /// response signs the same statement for the already committed floor set.
  Future<void> retire(OwnerSession issuerOwner) async {
    final held = await _fenced();
    final body = _requestBody(held.request);
    final receipt = await issuer._policyWriter(() async {
      final custody = await _authority(issuerOwner, held);
      final install = issuer.installation;
      final db = issuer.db;
      final cert =
          await (db.select(db.companyMembershipCertificates)..where(
                (t) => t.proofCommitment.equals(body['certificate'] as String),
              ))
              .getSingleOrNull();
      if (cert == null) _resetRefused();
      final member = await _resolveMemberCertificate(
        cert.proofBytes,
        await _membershipAuthority(db, held.trust),
        held.trust,
        const {},
      );
      if (member.device['key'] != body['key'] ||
          member.device['id'] != body['device'] ||
          member.device['grant'] != body['grant']) {
        _resetRefused();
      }
      await _requireRecordedAck(db, member, body['membership'] as String);
      final record = install._record!;
      final revision = install._persisted!.revision;
      final reservation = await _reservation(install);
      final revoked = _retiredFloors(held.request);
      if (record.floors['retirement.${held.digest}'] == null) {
        if (reservation?.value['digest'] != held.digest) _resetRefused();
        _memberFloors(member.user, member.device, held.trust, record.floors);
        if ((await db.select(db.companyJoinRequests).get()).length >= 128) {
          _resetRefused();
        }
        final floors = _highestFloors([record.floors, revoked]);
        _requireRecoveryCapacity(record, held.trust, floors);
        _requireRecoveryCapacity(held.record, held.trust, {
          ...floors,
          'grant.${const Uuid().v4()}': 1,
        });
        final admin = await issuer._readAdmin(issuerOwner);
        if (admin != null &&
            !admin.record.revoked &&
            admin.record.grant._body['device'] == _adminDevice(member)) {
          _resetRefused();
        }
        await _authority(issuerOwner, held);
        if (!identical(issuer.currentSession, issuerOwner)) _resetRefused();
        await install._replaceExact(_withFloors(record, floors), revision);
      } else if (revoked.keys.any((k) => record.floors[k] != 1)) {
        _resetRefused();
      }
      if (!identical(issuer.currentSession, issuerOwner)) _resetRefused();
      return _signCheckpoint(
        custody,
        _retirement(held.request),
        _receiptDomain,
      );
    });
    await afterStep?.call(EnrolledResetStep.retirement);
    await _checkReceipt(held.request, receipt, held.trust);
    await retired._policyWriter(() async {
      await retired.db.settingsDao.setSetting(_resetFenceKey, held.digest);
      await retired.db.settingsDao.setSetting(
        _retirementReceiptKey,
        _securityCanonical(receipt),
      );
    });
  }

  Future<String> openArchive(OwnerSession issuerOwner) async {
    final held = await _fenced();
    return issuer._policyWriter(() async {
      await _authority(issuerOwner, held);
      if (issuer
                  .installation
                  .knownSecurityFloors['retirement.${held.digest}'] !=
              1 ||
          !identical(issuer.currentSession, issuerOwner)) {
        _resetRefused();
      }
      return _requestBody(held.request)['archive'] as String;
    });
  }

  Future<CompanyEnrollment> replacement() async {
    final held = await _fenced();
    final old = retired.installation;
    final receipt = await _settingObject(retired.db, _retirementReceiptKey);
    await _checkReceipt(held.request, receipt, held.trust);
    final next = InstallationSecurity(
      store: old.store,
      namespace: _resetSlot(held.digest),
    );
    final marker = _securityCanonical({
      'request': held.request,
      'receipt': receipt,
      'authority': held.trust.encode(),
    });
    final binding = 'rejoin.${_joinDigest(marker)}';
    final previous = held.record.floors.keys.where(
      (k) => k.startsWith('replacement.'),
    );
    final state = await next.store.readState(next.namespace);
    if (state == null) {
      if (previous.isNotEmpty ||
          await next.store.readState(companyCustodyNamespace(next.namespace)) !=
              null ||
          await destination.settingsDao.getSetting(kInstallationBindingKey) !=
              null) {
        _resetRefused();
      }
      await CompanyBootstrap.preflightFreshShop(destination);
      final record = await next._newRecord(
        _highestFloors([
          {
            for (final e in held.record.floors.entries)
              if (!e.key.startsWith('fence.') && !e.key.startsWith('rejoin.'))
                e.key: e.value,
          },
          _retiredFloors(held.request),
          {binding: 1},
        ]),
      );
      await next._replaceExact(
        record.withActivation(InstallationActivation.rejoining),
        null,
      );
    } else {
      next._record = _InstallationRecord.decode(state.bytes);
    }
    final record = next._record!;
    if (record.floors[binding] != 1 ||
        record.identity.id.value == held.record.identity.id.value ||
        record.identity.generation.value ==
            held.record.identity.generation.value ||
        record.storeGeneration.value == held.record.storeGeneration.value ||
        listEquals(record.identity.publicKey, held.record.identity.publicKey)) {
      _resetRefused();
    }
    final keyPin = 'replacement.${_identityDigest(record)}';
    if (previous.isEmpty) {
      final current = await old.store.readState(old.namespace);
      if (!listEquals(current?.bytes, held.record.encode())) _resetRefused();
      await old._replaceExact(
        _withFloors(held.record, {...held.record.floors, keyPin: 1}),
        current!.revision,
      );
      await afterStep?.call(EnrolledResetStep.key);
    } else if (previous.single != keyPin) {
      _resetRefused();
    }
    if (record.activation == InstallationActivation.rejoining) {
      await _bindReservation(held, record);
    }
    await destination.transaction(() async {
      await destination.customStatement(
        'UPDATE app_settings SET value=value WHERE key=?',
        [kInstallationBindingKey],
      );
      final current = await destination.settingsDao.getSetting(
        kInstallationBindingKey,
      );
      if (current == null) {
        if (record.activation != InstallationActivation.rejoining ||
            await next.store.readState(
                  companyCustodyNamespace(next.namespace),
                ) !=
                null) {
          _resetRefused();
        }
        await CompanyBootstrap.preflightFreshShop(destination);
        await destination.settingsDao.setSetting(
          kInstallationBindingKey,
          record.binding,
        );
        await destination.settingsDao.setSetting(kRejoinMarker, marker);
      } else if (await destination.settingsDao.getSetting(kRejoinMarker) !=
          marker) {
        _resetRefused();
      }
    });
    await afterStep?.call(EnrolledResetStep.binding);
    await next.start(destination);
    await _rejoinRequest(next, destination);
    return CompanyEnrollment(installation: next, db: destination);
  }

  /// The original device never participates in the replacement handshake.
  /// Only the live issuer can confirm its durable ordinal-nine ACK. The
  /// confirmation covers the stable grant, not the transient retry channel.
  Future<void> complete(
    OwnerSession owner,
    NearbyJoinChannel issuerChannel,
    NearbyJoinChannel recipientChannel, {
    Future<void> Function()? afterCommit,
  }) async {
    final held = await _fenced();
    final next = await replacement();
    final install = next.installation;
    final custody = await next._readCustody();
    if (custody == null ||
        !custody.isMember ||
        custody.intent != _replacementId(held.digest)) {
      _resetRefused();
    }
    final outgoing = await CompanyJoin(enrollment: next)
        .activationAcknowledgment(recipientChannel);
    final verified = await CompanyJoin(
      enrollment: issuer,
      afterCommit: afterCommit,
    ).acknowledgeJoin(issuerChannel, outgoing, ownerSession: owner);
    if (verified.requestId != custody.intent) _resetRefused();
    await issuer._policyWriter(() async {
      final root = await _authority(owner, held);
      await _requireLiveEnroller(issuer, owner, issuerChannel);
      final approved = await _validateMemberEvidence(
        install,
        destination,
        custody,
      );
      final floors = issuer.installation.knownSecurityFloors;
      _memberFloors(
        approved.member.user,
        approved.member.device,
        held.trust,
        floors,
      );
      if (_retiredFloors(held.request).keys.any((k) => floors[k] != 1)) {
        _resetRefused();
      }
      await _requireRecordedAck(issuer.db, approved.member, custody.intent);
      final proof = await _signCheckpoint(
        root,
        _confirmation(install._record!, custody, held.digest),
        _confirmedDomain,
      );
      final bytes = Uint8List.fromList(utf8.encode(_securityCanonical(proof)));
      final key = '${install.namespace}.confirmed';
      final prior = await install.store.readState(key);
      await _requireLiveEnroller(issuer, owner, issuerChannel);
      recipientChannel._requireLive();
      if (prior == null) {
        final revision = const Uuid().v4();
        try {
          await install.store.compareAndSwapState(
            key,
            expectedRevision: null,
            nextRevision: revision,
            bytes: bytes,
          );
        } catch (_) {
          final read = await install.store.readState(key);
          if (read?.revision != revision || !listEquals(read?.bytes, bytes)) {
            rethrow;
          }
        }
      } else if (!listEquals(prior.bytes, bytes)) {
        _resetRefused();
      }
    });
    await afterStep?.call(EnrolledResetStep.confirmation);
    await install.reconcile(destination);
    if (await next.readStatus() != CompanyBootstrapStatus.active) {
      _resetRefused();
    }
  }
}

String _identityDigest(_InstallationRecord record) => _joinDigest([
  record.identity.id.value,
  record.identity.generation.value,
  base64Encode(record.identity.publicKey),
  record.storeGeneration.value,
]);

String _replacementId(String digest) {
  _joinHash(digest);
  // Stable UUID-shaped reservation in the existing immutable Join ledger.
  return '${digest.substring(0, 8)}-${digest.substring(8, 12)}-4${digest.substring(13, 16)}-8${digest.substring(17, 20)}-${digest.substring(20, 32)}';
}

Iterable<String> _reservedJoins(Map<String, int> floors) => floors.keys
    .where((k) => k.startsWith('retirement.'))
    .map((k) => _replacementId(k.substring('retirement.'.length)));

Map<String, Object?> _confirmation(
  _InstallationRecord record,
  _CompanyCustody custody,
  String digest,
) => {
  'v': 1,
  'retirement': digest,
  'request': custody.intent,
  'certificate': custody.values['certificate'],
  'grant': custody.grant,
  'identity': _identityDigest(record),
  'activation': _joinDigest(custody.values['activation']),
};

Future<Map<String, Object?>> _rejoinRequest(
  InstallationSecurity installation,
  AppDatabase db,
) async {
  final record = installation._record!;
  final marker = await _settingObject(db, kRejoinMarker);
  if (!installation._isReplacement ||
      record.floors['rejoin.${_joinDigest(_securityCanonical(marker))}'] != 1) {
    _resetRefused();
  }
  final request = _joinObject(marker['request'], {'body', 'signature'});
  final body = _requestBody(request);
  if (installation.namespace != _resetSlot(_joinDigest(request)) ||
      body['destination'] != await _companyStorePath(db) ||
      record.activation == InstallationActivation.rejoining &&
          await db.settingsDao.getSetting(kInstallationBindingKey) !=
              record.binding) {
    _resetRefused();
  }
  return request;
}

Future<bool> _confirmed(
  InstallationSecurity installation,
  AppDatabase db,
  _CompanyCustody custody,
) async {
  final request = await _rejoinRequest(installation, db);
  if (custody.intent != _replacementId(_joinDigest(request))) _resetRefused();
  final value = await installation.store.readState(
    '${installation.namespace}.confirmed',
  );
  if (value == null) return false;
  final signed = _joinObject(jsonDecode(utf8.decode(value.bytes)), {
    'body',
    'signature',
  });
  final body = _confirmation(
    installation._record!,
    custody,
    _joinDigest(request),
  );
  if (_securityCanonical(body) != _securityCanonical(signed['body'])) {
    _resetRefused();
  }
  final pins = custody.values['activation'] as Map;
  final trust = CompanyTrustAnchor.decode(pins['trust']);
  _userBase64(signed['signature'], 64);
  await _joinVerify(
    body,
    signed['signature'],
    base64Encode(trust.rootKey),
    _confirmedDomain,
  );
  return true;
}

// Never combine local maxima into a stale issuance before checking the
// issuer's own signed floor set and exact pre-reset authority.
Future<void> _requireReplacementProvision(
  InstallationSecurity installation,
  AppDatabase db,
  Map<String, Object?> payload,
) async {
  final request = await _rejoinRequest(installation, db);
  final marker = await _settingObject(db, kRejoinMarker);
  final body = _requestBody(request);
  final fixed = (payload['fixedRequest'] as Map)['body'] as Map;
  final floors = _strictCompanyFloors(payload['floors']);
  if (_securityCanonical(marker['authority']) !=
          _securityCanonical(payload['authority']) ||
      fixed['request'] != _replacementId(_joinDigest(request)) ||
      body['key'] == fixed['key'] ||
      _retiredFloors(request).keys.any((key) => floors[key] != 1)) {
    _resetRefused();
  }
}

Future<void> _requireRecordedAck(
  AppDatabase db,
  ResolvedCompanyMembership member,
  String request,
) async {
  final ack =
      await (db.select(db.companyJoinEvents)
            ..where((t) => t.requestId.equals(request) & t.ordinal.equals(9)))
          .getSingleOrNull();
  await _CompanyPeerRoster._requireActivated(member, request, ack);
}

Future<void> _guardRetiredIdentity(
  CompanyEnrollment enrollment,
  CompanyTrustAnchor trust,
  Map<String, int> floors,
  Map<String, Object?> recipient,
) async {
  _userBase64(recipient['key'], 32);
  final slot = await _reservation(enrollment.installation);
  final reserved = await _remainingReservations(enrollment, floors);
  final requested = recipient['request'];
  if (reserved.contains(requested) &&
      (slot == null ||
          _replacementId(slot.value['digest'] as String) != requested ||
          slot.value['replacement'] != _recipientPin(recipient))) {
    _resetRefused();
  }
  if (slot != null &&
      slot.value['replacement'] == _recipientPin(recipient) &&
      _replacementId(slot.value['digest'] as String) != requested) {
    _resetRefused();
  }
  await requireUnretiredJoinIdentity(enrollment.db, trust, floors, recipient);
}

/// Check public identity reuse independently of the reservation. Passing this
/// check alone never authorizes a Join or proves possession of a key.
@visibleForTesting
Future<void> requireUnretiredJoinIdentity(
  AppDatabase db,
  CompanyTrustAnchor trust,
  Map<String, int> floors,
  Map<String, Object?> recipient,
) async {
  if (!floors.keys.any(
    (k) =>
        k.startsWith('revocation.grant.') || k.startsWith('revocation.device.'),
  )) {
    return;
  }
  final certificates = await db.select(db.companyMembershipCertificates).get();
  final authority = await _membershipAuthority(db, trust);
  for (final cert in certificates) {
    final member = await _resolveMemberCertificate(
      cert.proofBytes,
      authority,
      trust,
      const {},
    );
    final device = member.device;
    if ((floors['revocation.device.${device['id']}'] ?? 0) > 0 ||
        (floors['revocation.grant.${device['grant']}'] ?? 0) > 0) {
      if (const [
        'installation',
        'generation',
        'key',
      ].any((k) => device[k] == recipient[k])) {
        _resetRefused();
      }
    }
  }
}

Future<bool> _peerConfirmed(
  AppDatabase db,
  ResolvedCompanyMembership member,
  Map<String, int> floors,
) async {
  if (!floors.keys.any((k) => k.startsWith('retirement.'))) return true;
  final body = (jsonDecode(member.certificateBytes!) as Map)['body'] as Map;
  final request = body['request'] as String;
  if (!_reservedJoins(floors).contains(request)) return true;
  try {
    await _requireRecordedAck(db, member, request);
    return true;
  } on CompanyBootstrapRefusal {
    return false;
  }
}
