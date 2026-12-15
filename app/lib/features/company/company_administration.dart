part of '../installation/installation_security.dart';

// One issuer, one non-transferable grant, one terminal decision. The opaque
// in-process capabilities below are not a transport or a sync permission.
const _grantDomain = 'wiredpart.company.admin.disable-grant@1:';
const _confirmationDomain = 'wiredpart.company.admin.confirm-disable@1:';
const _adminRecordDomain = 'wiredpart.company.admin.disable-record@1:';

Never _denyAdministration() =>
    throw const CompanyBootstrapRefusal('Delegated disable unavailable');

String _adminDevice(ResolvedCompanyMembership member) => _joinDigest({
  for (final field in [
    'id',
    'key',
    'installation',
    'generation',
    'grant',
    'version',
  ])
    field: member.device[field],
  'membership': member.proofCommitment,
});

List<Object?> _adminUser(ResolvedCompanyUserAuthority authority) => [
  authority.user['id'],
  authority.user['credential'],
  authority.user['permission'],
  authority.commitment,
];

/// This permission adds no membership, provisioning or grant-issuance rights.
final class CompanyAdminGrant {
  CompanyAdminGrant._(this._body, this._signature);

  final Map<String, Object?> _body;
  final String _signature;
  String get id => _body['id'] as String;
  int get version => _body['version'] as int;
  String get delegateUserId => (_body['delegate'] as List).first as String;
  String get targetUserId => (_body['target'] as List).first as String;
  Map<String, Object?> get _signed => {'body': _body, 'signature': _signature};
  String get _digest => _joinDigest(_signed);

  Future<void> _verify(CompanyTrustAnchor trust, String shop) async {
    if (_body['action'] != 'disableRestrictedUser@1' ||
        _body['delegable'] != false ||
        _body['shop'] != shop ||
        _body['company'] != trust.companyId.value ||
        _body['authority'] != _joinDigest(trust.encode()) ||
        delegateUserId == targetUserId) {
      _denyAdministration();
    }
    _joinVersion(version);
    _userBase64(_signature, 64);
    await _joinVerify(
      _body,
      _signature,
      base64Encode(trust.rootKey),
      _grantDomain,
    );
  }
}

final class CompanyDisableChallenge {
  CompanyDisableChallenge._(this.grant, this._channel)
    : _nonce = const Uuid().v4();

  final CompanyAdminGrant grant;
  final String _channel;
  final String _nonce;
  Map<String, Object?> _request(String requestId) => {
    'grant': grant._digest,
    'nonce': _nonce,
    'channel': _channel,
    'request': requestId,
  };
}

/// Owner opens one short-lived window, with no queued execution or refresh.
final class CompanyDisableWindow {
  CompanyDisableWindow._(this._owner, this._peer, CompanyAdminGrant grant)
    : challenge = CompanyDisableChallenge._(
        grant,
        _joinDigest(_peer._held.context),
      );

  final OwnerSession _owner;
  final VerifiedPeerMembership _peer;
  final CompanyDisableChallenge challenge;
  final Stopwatch _age = Stopwatch()..start();
  bool _claimed = false;
  bool _closed = false;

  void close() => _closed = true;

  void _requireLive() {
    if (_closed ||
        !_owner.isValid ||
        _age.elapsed >= const Duration(minutes: 2)) {
      _denyAdministration();
    }
    _peer._held.permit.requireLive();
    _peer._held.channel._requireLive();
  }
}

final class CompanyDisableConfirmation {
  CompanyDisableConfirmation._(this._peer, this._signed);
  final VerifiedPeerMembership _peer;
  final Map<String, Object?> _signed;
  String get requestId => (_signed['body'] as Map)['request'] as String;
}

/// The issuer's signed audit, distinct from any later recipient delivery ACK.
final class CompanyAdminReceipt {
  CompanyAdminReceipt._(this.targetUserId, this.requestId, this.proofBytes);
  final String targetUserId;
  final String requestId;
  final String proofBytes;
}

// Signed at rest by the issuer installation. An intent reserves a private
// terminal request before the account CAS. Only a fresh confirmed request can
// finish it. A direct Owner disable with a different request never counts.
final class _AdminRecord {
  _AdminRecord(
    this.grant, {
    this.revoked = false,
    this.confirmation,
    this.terminalRequest,
    this.terminalDigest,
  });
  final CompanyAdminGrant grant;
  final bool revoked;
  final Map<String, Object?>? confirmation;
  final String? terminalRequest;
  final String? terminalDigest;
  String? get requestId =>
      (confirmation?['body'] as Map?)?['request'] as String?;

  Map<String, Object?> _body(String installation) => {
    'installation': installation,
    'grant': grant._signed,
    'revoked': revoked,
    'confirmation': confirmation,
    'terminalRequest': terminalRequest,
    'terminalDigest': terminalDigest,
  };
}

// This local witness contains no grant or business data. A mismatch after
// publication or a one-sided rollback must not authorize another operation.
// Coordinated rollback of both stores is outside this boundary.
const _adminHeadKey = 'local_delegated_disable_head_v1';
String _adminHead(_AdminRecord record) =>
    _joinDigest({'grant': record.grant._digest, 'revoked': record.revoked});

typedef _AdminSlot = ({_AdminRecord record, String revision, String proof});

extension CompanyAdministration on CompanyEnrollment {
  // Direct Owner resets and disables also take this writer at their CAS.
  // SQLite serializes competing decisions. It does not roll back protected
  // writes, so the intent and terminal must be reconciled by exact identity.
  Future<T> _policyWriter<T>(Future<T> Function() body) async {
    if (db.hasCallerTransaction) _denyAdministration();
    return db.transaction(() async {
      await db.customStatement(
        'UPDATE app_settings SET value = value WHERE key = ?',
        [kInstallationBindingKey],
      );
      return body();
    });
  }

  Future<_UserAccount> _writeAuthorityChange(
    _UserAccount next, {
    required Future<void> Function() requireCurrent,
  }) {
    Future<_UserAccount> commit() =>
        _writeUserAccount(next, requireCurrent: requireCurrent);
    return db.hasCallerTransaction ? commit() : _policyWriter(commit);
  }

  // Separate companion, never a user/peer slot. Production adapters require
  // explicit namespace admission before this path can be enabled.
  String get _adminNamespace {
    final name = '${installation.namespace}.company-admin';
    validateInstallationNamespace(name);
    return name;
  }

  Future<_AdminSlot?> _readAdmin(OwnerSession owner) async {
    final value = await installation.store.readState(_adminNamespace);
    final head = await db.settingsDao.getSetting(_adminHeadKey);
    if (value == null) {
      if (head != null) _denyAdministration();
      return null;
    }
    final proof = _decodeUserUtf8(value.bytes);
    final signed = _joinObject(jsonDecode(proof), {'body', 'signature'});
    if (_securityCanonical(signed) != proof ||
        value.bytes.length > kInstallationStateLimit) {
      _denyAdministration();
    }
    final body = _joinObject(signed['body'], {
      'installation',
      'grant',
      'revoked',
      'confirmation',
      'terminalRequest',
      'terminalDigest',
    });
    if (body['installation'] != _joinDigest(_userBinding())) {
      _denyAdministration();
    }
    _userBase64(signed['signature'], 64);
    await _joinVerify(
      body,
      signed['signature'],
      base64Encode(installation.identity!.publicKey),
      _adminRecordDomain,
    );
    final signedGrant = _joinObject(body['grant'], {'body', 'signature'});
    final grant = CompanyAdminGrant._(
      Map<String, Object?>.from(signedGrant['body'] as Map),
      signedGrant['signature'] as String,
    );
    await grant._verify(await _userStateTrust(), owner.identity.shopId);
    final record = _AdminRecord(
      grant,
      revoked: body['revoked'] as bool,
      confirmation: body['confirmation'] as Map<String, Object?>?,
      terminalRequest: body['terminalRequest'] as String?,
      terminalDigest: body['terminalDigest'] as String?,
    );
    if (_adminHead(record) != head ||
        (record.confirmation == null) != (record.terminalRequest == null) ||
        (record.terminalDigest != null && record.terminalRequest == null)) {
      _denyAdministration();
    }
    return (record: record, revision: value.revision, proof: proof);
  }

  Future<_AdminSlot> _saveAdmin(
    _AdminSlot? prior,
    _AdminRecord next,
    Future<void> Function() requireCurrent,
  ) async {
    final body = next._body(_joinDigest(_userBinding()));
    final proof = _securityCanonical(
      await _signJoin(installation, body, _adminRecordDomain),
    );
    final bytes = Uint8List.fromList(utf8.encode(proof));
    if (bytes.length > kInstallationStateLimit) _denyAdministration();
    final revision = const Uuid().v4();
    if (prior == null || _adminHead(prior.record) != _adminHead(next)) {
      await db.settingsDao.setSetting(_adminHeadKey, _adminHead(next));
    }
    await requireCurrent();
    try {
      await installation.store.compareAndSwapState(
        _adminNamespace,
        expectedRevision: prior?.revision,
        nextRevision: revision,
        bytes: bytes,
      );
    } catch (_) {
      final actual = await installation.store.readState(_adminNamespace);
      if (actual?.revision != revision || !listEquals(actual?.bytes, bytes)) {
        rethrow;
      }
    }
    return (record: next, revision: revision, proof: proof);
  }

  Future<_AdminSlot> _activeAdmin(
    OwnerSession owner,
    CompanyAdminGrant grant,
  ) async {
    final active = await _readAdmin(owner);
    if (active == null ||
        active.record.revoked ||
        active.record.grant._digest != grant._digest) {
      _denyAdministration();
    }
    return active;
  }

  Future<_UserAccount> _adminAccount(String userId) async {
    final account = await _readUserAccount(userId: userId, reconcile: false);
    if (account == null) _denyAdministration();
    return account;
  }

  Future<void> _issuerPeer(
    OwnerSession owner,
    VerifiedPeerMembership peer,
  ) async {
    await _requireUserAdministrator(owner);
    await _requireUserPeer(peer);
    if (!identical(owner, peer._held.owner) ||
        peer._held.peer._membership.certificateBytes == null) {
      _denyAdministration();
    }
  }

  Future<CompanyAdminGrant> issueDisableGrant({
    required OwnerSession owner,
    required VerifiedPeerMembership peer,
    required String delegateUserId,
    required String targetUserId,
  }) async {
    final issued = await owner.runLocalCommand(
      () => _policyWriter(() async {
        if (delegateUserId == targetUserId) _denyAdministration();
        await _issuerPeer(owner, peer);
        final reservation = await _reservation(installation);
        if (reservation != null &&
            reservation.value['certificate'] ==
                peer._held.peer._membership.proofCommitment) {
          _denyAdministration();
        }
        final prior = await _readAdmin(owner);
        if (prior != null &&
            (!prior.record.revoked || prior.record.terminalRequest != null)) {
          _denyAdministration();
        }
        final delegate = await _checkUserAccount(
          await _adminAccount(delegateUserId),
        );
        final account = await _adminAccount(targetUserId);
        // Credential-one terminal evidence keeps the same user certificate.
        // Successor-state targets require a separate predecessor check.
        if (account.isCurrentState) _denyAdministration();
        final target = await _checkUserAccount(account);
        final custody = await _requireUserAdministrator(owner);
        final body = {
          'id': const Uuid().v4(),
          'version': (prior?.record.grant.version ?? 0) + 1,
          'action': 'disableRestrictedUser@1',
          'delegable': false,
          'company': custody.company,
          'shop': custody.shop,
          'authority': _joinDigest((await _userStateTrust()).encode()),
          'issuer': _adminDevice(peer._owner._localMembership!),
          'device': _adminDevice(peer._held.peer._membership),
          'delegate': _adminUser(delegate),
          'target': _adminUser(target),
        };
        final signature = await Ed25519().sign(
          utf8.encode('$_grantDomain${_securityCanonical(body)}'),
          keyPair: await Ed25519().newKeyPairFromSeed(custody.rootSeed),
        );
        final grant = CompanyAdminGrant._(body, base64Encode(signature.bytes));
        await grant._verify(await _userStateTrust(), custody.shop);
        await _saveAdmin(
          prior,
          _AdminRecord(grant),
          () => _issuerPeer(owner, peer),
        );
        return grant;
      }),
    );
    await _policyWriter(() async {
      final held = await _activeAdmin(owner, issued);
      await _scope(owner, peer, held.record);
    });
    peer._held.permit.requireLive();
    peer._held.channel._requireLive();
    return issued;
  }

  Future<CompanyAdminGrant?> currentDisableGrant({
    required OwnerSession owner,
  }) async {
    await _requireUserAdministrator(owner);
    final saved = await _readAdmin(owner);
    await _requireUserAdministrator(owner);
    return saved == null || saved.record.revoked ? null : saved.record.grant;
  }

  // A protected user write can outlive its command, connection and SQL
  // transaction. A new Owner session may retire the grant without the peer.
  // Rebuild evidence only for this intent's exact signed terminal. Dropping
  // an unspent intent on revoke never initiates a disable.
  Future<_AdminRecord> _retireAdmin(_AdminRecord prior) async {
    final grant = prior.grant;
    final request = prior.terminalRequest;
    if (request == null) return _AdminRecord(grant, revoked: true);
    final account = await _adminAccount(grant.targetUserId);
    final user = await _checkUserAccount(account, requireActive: false);
    final terminal = account.disable;
    if (terminal == null || terminal.request != request) {
      if (prior.terminalDigest != null) _denyAdministration();
      return _AdminRecord(grant, revoked: true);
    }
    if (_securityCanonical(_adminUser(user)) !=
        _securityCanonical(grant._body['target'])) {
      _denyAdministration();
    }
    final digest = _joinDigest({
      'body': _userDisableBody(user, request),
      'signature': terminal.signature,
    });
    if (prior.terminalDigest != null && prior.terminalDigest != digest) {
      _denyAdministration();
    }
    return _AdminRecord(
      grant,
      revoked: true,
      confirmation: prior.confirmation,
      terminalRequest: request,
      terminalDigest: digest,
    );
  }

  Future<void> revokeDisableGrant({
    required OwnerSession owner,
    required CompanyAdminGrant grant,
  }) => owner.runLocalCommand(
    () => _policyWriter(() async {
      await _requireUserAdministrator(owner);
      final held = await _activeAdmin(owner, grant);
      await _saveAdmin(held, await _retireAdmin(held.record), () async {
        await _requireUserAdministrator(owner);
      });
    }),
  );

  Future<void> _scope(
    OwnerSession owner,
    VerifiedPeerMembership peer,
    _AdminRecord record,
  ) async {
    final grant = record.grant;
    await _issuerPeer(owner, peer);
    if (_adminDevice(peer._owner._localMembership!) != grant._body['issuer'] ||
        _adminDevice(peer._held.peer._membership) != grant._body['device']) {
      _denyAdministration();
    }
    final delegate = await _checkUserAccount(
      await _adminAccount(grant.delegateUserId),
    );
    final account = await _adminAccount(grant.targetUserId);
    final target = await _checkUserAccount(account, requireActive: false);
    if (account.isCurrentState ||
        (account.isDisabled &&
            account.disable!.request != record.terminalRequest) ||
        (!account.isDisabled && record.terminalDigest != null) ||
        _securityCanonical(_adminUser(delegate)) !=
            _securityCanonical(grant._body['delegate']) ||
        _securityCanonical(_adminUser(target)) !=
            _securityCanonical(grant._body['target'])) {
      _denyAdministration();
    }
  }

  Future<CompanyDisableWindow> openDisableWindow({
    required OwnerSession owner,
    required VerifiedPeerMembership peer,
    required CompanyAdminGrant grant,
  }) async {
    await _requireUserAdministrator(owner);
    final held = await _activeAdmin(owner, grant);
    await _scope(owner, peer, held.record);
    return CompanyDisableWindow._(owner, peer, grant);
  }

  Future<void> _delegateLive(
    VerifiedPeerMembership peer,
    CompanyDisableChallenge challenge,
  ) async {
    final grant = challenge.grant;
    final session = currentCompanySession;
    if (session is! RestrictedUserSession ||
        session.identity.userId != grant.delegateUserId ||
        _joinDigest(peer._held.context) != challenge._channel) {
      _denyAdministration();
    }
    await _requireUserSyncPeer(peer);
    await grant._verify(await _userStateTrust(), session.identity.shopId);
    if (_adminDevice(peer._owner._localMembership!) != grant._body['device'] ||
        _adminDevice(peer._held.peer._membership) != grant._body['issuer'] ||
        peer._held.peer._membership.certificateBytes != null ||
        _joinDigest(jsonDecode(session._certificate)) !=
            (grant._body['delegate'] as List).last) {
      _denyAdministration();
    }
    await session.requireCurrentAccount();
    if (!session.isValid) _denyAdministration();
  }

  Future<CompanyDisableConfirmation> confirmDelegatedDisable({
    required VerifiedPeerMembership peer,
    required CompanyDisableChallenge challenge,
    required String targetUserId,
    required String requestId,
  }) async {
    _joinId({'id': requestId}, 'id');
    if (targetUserId != challenge.grant.targetUserId) _denyAdministration();
    await _delegateLive(peer, challenge);
    final signed = await _signJoin(
      installation,
      challenge._request(requestId),
      _confirmationDomain,
    );
    await _delegateLive(peer, challenge);
    return CompanyDisableConfirmation._(peer, signed);
  }

  Future<CompanyAdminReceipt> executeDelegatedDisable({
    required CompanyDisableWindow window,
    required CompanyDisableConfirmation confirmation,
  }) async {
    if (window._claimed || !identical(window._owner._owner, this)) {
      _denyAdministration();
    }
    window._requireLive();
    window._claimed = true;
    final owner = window._owner;
    final peer = window._peer;
    final challenge = window.challenge;
    final grant = challenge.grant;
    final request = confirmation.requestId;
    final signed = confirmation._signed;
    final body = challenge._request(request);
    if (_securityCanonical(body) != _securityCanonical(signed['body'])) {
      _denyAdministration();
    }
    _userBase64(signed['signature'], 64);
    await _joinVerify(
      body,
      signed['signature'],
      peer._held.peer._membership.device['key'],
      _confirmationDomain,
    );

    // Both opaque endpoints must still be live. The future transport must
    // provide this release check; a serialized assertion alone is insufficient.
    Future<void> live() async {
      window._requireLive();
      final delegatePeer = confirmation._peer;
      await delegatePeer._owner.enrollment._delegateLive(
        delegatePeer,
        challenge,
      );
      await _issuerPeer(owner, peer);
      delegatePeer._held.permit.requireLive();
      delegatePeer._held.channel._requireLive();
      window._requireLive();
    }

    final saved = await owner.runLocalCommand(
      () => _policyWriter(() async {
        await live();
        var held = await _activeAdmin(owner, grant);
        await _scope(owner, peer, held.record);
        if (held.record.confirmation == null) {
          held = await _saveAdmin(
            held,
            _AdminRecord(
              grant,
              confirmation: signed,
              terminalRequest: const Uuid().v4(),
            ),
            live,
          );
        } else if (held.record.requestId != request) {
          _denyAdministration();
        }
        final intent = held.record;
        final result = await _disableUser(
          owner: owner,
          userId: grant.targetUserId,
          requestId: intent.terminalRequest!,
          checkDelegation: () async {
            await _scope(owner, peer, intent);
            await live();
          },
        );
        final digest = _joinDigest(jsonDecode(result.proofBytes));
        if (intent.terminalDigest == null) {
          // Complete the audit even when the caller departed after commit.
          held = await _saveAdmin(
            held,
            _AdminRecord(
              grant,
              confirmation: intent.confirmation,
              terminalRequest: intent.terminalRequest,
              terminalDigest: digest,
            ),
            () async {
              await _requireUserAdministrator(owner);
            },
          );
        } else if (intent.terminalDigest != digest) {
          _denyAdministration();
        }
        return held;
      }),
    );
    // Committing the transaction and leaving the command are both async.
    // A retired participant must not receive even an already sealed result.
    await live();
    // Direct disable, reset and grant retirement share this writer. No policy
    // change can split the grant and account observations at release.
    await _policyWriter(() async {
      final current = await _activeAdmin(owner, grant);
      if (current.revision != saved.revision || current.proof != saved.proof) {
        _denyAdministration();
      }
      await _scope(owner, peer, current.record);
      await live();
    });
    confirmation._peer._held.permit.requireLive();
    confirmation._peer._held.channel._requireLive();
    window._requireLive();
    return CompanyAdminReceipt._(grant.targetUserId, request, saved.proof);
  }
}
