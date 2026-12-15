part of '../installation/installation_security.dart';

const _userDisableDomain = 'wiredpart.company.user.disable@1:';
const _userDisableReceiptDomain = 'wiredpart.company.user.disable.receipt@1:';

final class _UserDisable {
  _UserDisable._(this.request, this.signature, this.target, this.receipt);
  final String request;
  final String signature;
  final List<Object?>? target;
  final String? receipt;
  List<Object?> get identity => [1, request, signature];
  List<Object?> get encoded => [...identity, target, receipt];

  static _UserDisable decode(Object? raw) {
    if (raw is! List || raw.length != 5 || raw[0] != 1) {
      throw const CompanyBootstrapRefusal('Unsupported user disable state');
    }
    _joinId({'id': raw[1]}, 'id');
    _userBase64(raw[2], 64);
    final target = raw[3];
    if (target != null) {
      if (target is! List ||
          target.length != 7 ||
          (target[0] != 0 && target[0] != 1)) {
        throw const CompanyBootstrapRefusal('Invalid disable recipient');
      }
      for (final index in [1, 2, 3, 5, 6]) {
        _joinId({'id': target[index]}, 'id');
      }
      _userBase64(target[4], 32);
    }
    if (raw[4] != null) _userBase64(raw[4], 64);
    if (raw[4] != null && target == null) {
      throw const CompanyBootstrapRefusal('Disable receipt has no target');
    }
    return _UserDisable._(
      raw[1] as String,
      raw[2] as String,
      target == null ? null : List<Object?>.unmodifiable(target as List),
      raw[4] as String?,
    );
  }
}

Map<String, Object?> _userDisableBody(
  ResolvedCompanyUserAuthority user,
  String request,
) => {
  'v': 1,
  'kind': 'company.user.disable@1',
  'company': user._body['company'],
  'authority': user._body['authority'],
  'facts': user._body['facts'],
  'user': user.user['id'],
  'certificate': user.commitment,
  'sequence': 1,
  'request': request,
};

Future<void> _verifyUserDisable(
  _UserAccount account,
  ResolvedCompanyUserAuthority user,
  CompanyTrustAnchor trust,
) async {
  final disable = account.disable;
  if (disable == null) return;
  await _joinVerify(
    _userDisableBody(user, disable.request),
    disable.signature,
    base64Encode(trust.rootKey),
    _userDisableDomain,
  );
}

Future<ResolvedCompanyUserAuthority> _resolveActiveUserAuthority(
  AppDatabase db,
  InstallationSecurity installation,
  CompanyTrustAnchor trust,
  Map<String, int> floors,
  String certificateBytes, {
  bool selectedOnly = false,
  String? expectedCommitment,
}) async {
  final enrollment = CompanyEnrollment(installation: installation, db: db);
  final userId = _userCertificateUserId(certificateBytes);
  var account = await enrollment._readUserAccount(
    userId: userId,
    reconcile: !selectedOnly,
  );
  if (selectedOnly && account?.isCurrentState == true) {
    account = await enrollment._reconcileUserPinState(account!);
  }
  if (account == null ||
      account.certificate != certificateBytes ||
      (expectedCommitment != null &&
          account.identityCommitment != expectedCommitment) ||
      _securityCanonical(account.binding) !=
          _securityCanonical([
            installation.identity!.id.value,
            installation.identity!.generation.value,
            base64Encode(installation.identity!.publicKey),
            installation._record!.enrollmentStore,
          ])) {
    throw const CompanyBootstrapRefusal('Current user account unavailable');
  }
  final user = await _resolveUserAuthority(db, trust, floors, certificateBytes);
  await _verifyUserDisable(account, user, trust);
  if (account.isDisabled) {
    throw const CompanyBootstrapRefusal('This company user is disabled');
  }
  var latest = await enrollment._readUserAccount(
    userId: userId,
    reconcile: !selectedOnly,
  );
  if (selectedOnly && latest?.isCurrentState == true) {
    latest = await enrollment._reconcileUserPinState(latest!);
  }
  if (latest == null ||
      latest.isDisabled ||
      latest.identityCommitment != account.identityCommitment) {
    throw const CompanyBootstrapRefusal('Current user lifecycle changed');
  }
  return user;
}

final class CompanyUserDisableReceipt {
  CompanyUserDisableReceipt._(this.userId, this.requestId, this.proofBytes);
  final String userId;
  final String requestId;
  final String proofBytes;
}

final class CompanyUserLifecycleStatus {
  CompanyUserLifecycleStatus._(
    this.userId,
    this.name,
    this.disabled,
    this.attemptsRemaining,
    this.targetDeviceId,
    this.confirmed,
    this.credentialVersion,
    this.permissionVersion,
    this.protectedByteLength,
    this.awaitingCredential,
  );
  final String userId;
  final String name;
  final bool disabled;
  final int attemptsRemaining;
  final String? targetDeviceId;
  final bool confirmed;
  final int credentialVersion;
  final int permissionVersion;
  final int protectedByteLength;
  final bool awaitingCredential;
}

final class VerifiedUserLifecycleTarget {
  VerifiedUserLifecycleTarget._(this._bytes, this._peer);
  final String _bytes;
  final VerifiedPeerMembership _peer;
  String get userId =>
      ((jsonDecode(_bytes) as Map)['body'] as Map)['user'] as String;
  List<Object?> get _binding => List<Object?>.from(
    ((jsonDecode(_bytes) as Map)['body'] as Map)['binding'] as List,
  );
  List<Object?>? get _checkpoint {
    final value = ((jsonDecode(_bytes) as Map)['body'] as Map)['checkpoint'];
    return value == null ? null : List<Object?>.from(value as List);
  }
}

extension CompanyUserDisable on CompanyEnrollment {
  Future<CompanyUserLifecycleStatus?> userLifecycleStatus({
    required String userId,
  }) async {
    final account = await _readUserAccount(userId: userId);
    if (account == null) return null;
    final user = await _checkUserAccount(account, requireActive: false);
    final disable = account.disable;
    final receipt = account.isCurrentState
        ? account.values['r']
        : disable?.receipt;
    return CompanyUserLifecycleStatus._(
      user.user['id'] as String,
      user._body['name'] as String,
      account.isDisabled,
      account.attempts,
      account.isCurrentState
          ? ((account.values['o'] as List?)?[2] as String?)
          : (disable?.target?[1] as String?),
      receipt != null &&
          await _historicalUserStore(installation, db, receipt) == null,
      user.user['credential'] as int,
      user.user['permission'] as int,
      account.encode().length,
      account.values['p'] == null && !account.isDisabled,
    );
  }

  Future<bool> isCompanyUserDisabled(String userId) async {
    final state = await userLifecycleStatus(userId: userId);
    return state?.userId == userId && state!.disabled;
  }

  Future<CompanyUserDisableReceipt> disableRestrictedUser({
    required OwnerSession owner,
    required String userId,
    required String requestId,
  }) => _disableUser(owner: owner, userId: userId, requestId: requestId);

  Future<CompanyUserDisableReceipt> _disableUser({
    required OwnerSession owner,
    required String userId,
    required String requestId,
    Future<void> Function()? checkDelegation,
  }) async {
    if (db.hasCallerTransaction != (checkDelegation != null)) {
      throw const CompanyBootstrapRefusal(
        'User disable requires its own transaction',
      );
    }
    _joinId({'id': requestId}, 'id');
    _joinId({'id': userId}, 'id');
    await _requireUserAdministrator(owner);
    return owner.runLocalCommand(() async {
      final custody = await _requireUserAdministrator(owner);
      final account = await _readUserAccount(userId: userId);
      if (account == null) {
        throw const CompanyBootstrapRefusal('User account unavailable');
      }
      final user = await _checkUserAccount(account, requireActive: false);
      if (user.user['id'] != userId) {
        throw const CompanyBootstrapRefusal('User identity differs');
      }
      if (account.isCurrentState) {
        if (checkDelegation != null) {
          throw const CompanyBootstrapRefusal(
            'Delegated target version changed',
          );
        }
        return _disableCurrentUser(owner, account, requestId);
      }
      if (account.isDisabled) {
        if (account.disable!.request != requestId) {
          throw const CompanyBootstrapRefusal(
            'Terminal disable request differs',
          );
        }
        await _requireUserAdministrator(owner);
        return CompanyUserDisableReceipt._(
          userId,
          requestId,
          _securityCanonical({
            'body': _userDisableBody(user, requestId),
            'signature': account.disable!.signature,
          }),
        );
      }
      _preflightUserCapacity(account);
      final placeholder = base64Encode(List<int>.filled(64, 255));
      final oldTarget = account.values['o'] as List?;
      final target = oldTarget == null
          ? null
          : <Object?>[0, ...oldTarget.skip(2)];
      var next = account.change({
        'v': 2,
        'p': null,
        'd': [1, requestId, placeholder, target, null],
      });
      next.encode();
      final signature = await Ed25519().sign(
        utf8.encode(
          '$_userDisableDomain${_securityCanonical(_userDisableBody(user, requestId))}',
        ),
        keyPair: await Ed25519().newKeyPairFromSeed(custody.rootSeed),
      );
      await _requireUserAdministrator(owner);
      final latest = await _readUserAccount(userId: userId);
      if (latest == null ||
          latest.identityCommitment != account.identityCommitment ||
          latest.isDisabled) {
        throw const CompanyBootstrapRefusal(
          'User account changed during disable',
        );
      }
      await _checkUserAccount(latest);
      await _requireUserAdministrator(owner);
      final latestOutgoing = latest.values['o'] as List?;
      final latestTarget = latestOutgoing == null
          ? null
          : <Object?>[0, ...latestOutgoing.skip(2)];
      next = latest.change({
        'v': 2,
        'p': null,
        'd': [1, requestId, base64Encode(signature.bytes), latestTarget, null],
      });
      await _writeAuthorityChange(
        next,
        requireCurrent: () async {
          await _requireUserAdministrator(owner);
          await checkDelegation?.call();
        },
      );
      return CompanyUserDisableReceipt._(
        userId,
        requestId,
        _securityCanonical({
          'body': _userDisableBody(user, requestId),
          'signature': base64Encode(signature.bytes),
        }),
      );
    });
  }

  Future<List<Object?>> _lifecycleLocalBinding() async {
    final custody = await _readCustody();
    if (custody == null) {
      throw const CompanyBootstrapRefusal('Company unavailable');
    }
    return _userPeerBinding(
      await resolveCompanyMembership(db: db, installation: installation),
      installation.receivingStoreGeneration!.value,
    );
  }

  Future<Map<String, Object?>> createUserLifecycleOffer(
    VerifiedPeerMembership peer, {
    required String userId,
  }) async {
    await requireCompanyJoinSchema(db);
    await _requireUserSyncPeer(peer);
    final body = <String, Object?>{
      'v': 1,
      'kind': 'company.user.lifecycle.offer@2',
      'profile': kCompanyUserProfile,
      'capacity': kCompanyUserCapacity,
      'channel': peer._held.channel._keys.id,
      'request': const Uuid().v4(),
      'user': userId,
      'binding': await _lifecycleLocalBinding(),
      'checkpoint': await _userCheckpoint(userId),
    };
    final signed = await _signJoin(
      installation,
      body,
      'wiredpart.company.user.lifecycle.offer@2:',
    );
    await _requireUserSyncPeer(peer);
    return signed;
  }

  Future<VerifiedUserLifecycleTarget> verifyUserLifecycleOffer(
    Map<String, Object?> signed,
    VerifiedPeerMembership peer,
  ) async {
    await requireCompanyJoinSchema(db);
    final bytes = _securityCanonical(signed);
    final snapshot = _joinObject(_decodeUserJson(bytes), {'body', 'signature'});
    final body = _joinObject(snapshot['body'], {
      'v',
      'kind',
      'profile',
      'capacity',
      'channel',
      'request',
      'user',
      'binding',
      'checkpoint',
    });
    await _requireUserSyncPeer(peer);
    _joinId(body, 'request');
    _joinId(body, 'user');
    final binding = body['binding'];
    final member = peer._held.peer._membership;
    if (body['v'] != 1 ||
        body['kind'] != 'company.user.lifecycle.offer@2' ||
        body['profile'] != kCompanyUserProfile ||
        body['capacity'] is! int ||
        body['capacity'] != kCompanyUserCapacity ||
        body['channel'] != peer._held.channel._keys.id ||
        binding is! List ||
        binding.length != 6 ||
        _securityCanonical(binding) !=
            _securityCanonical(
              _userPeerBinding(
                member,
                _joinString({'store': binding[4]}, 'store', maximum: 36),
              ),
            )) {
      throw const CompanyBootstrapRefusal('Lifecycle target differs');
    }
    _joinId({'id': binding[4]}, 'id');
    if (body['checkpoint'] != null) {
      final checkpoint = _stateTuple(body['checkpoint'], 3);
      if (checkpoint[0] != body['user']) {
        throw const CompanyBootstrapRefusal('Lifecycle user differs');
      }
      _stateId(checkpoint[0]);
      _joinVersion(checkpoint[1]);
      _joinHash(checkpoint[2]);
    }
    await _joinVerify(
      body,
      snapshot['signature'],
      member.device['key'],
      'wiredpart.company.user.lifecycle.offer@2:',
    );
    await _requireUserSyncPeer(peer);
    return VerifiedUserLifecycleTarget._(bytes, peer);
  }

  Future<Map<String, Object?>?> prepareUserDisablePolicy(
    VerifiedPeerMembership peer,
    VerifiedUserLifecycleTarget target,
  ) async {
    await requireCompanyJoinSchema(db);
    await _requireUserSyncPeer(peer);
    if (!identical(target._peer, peer)) {
      throw const CompanyBootstrapRefusal(
        'Lifecycle target belongs to another peer',
      );
    }
    var account = await _readUserAccount(userId: target.userId);
    if (account?.isCurrentState == true) {
      return _prepareUserPinPolicy(peer, target);
    }
    if (account == null || !account.isDisabled) return null;
    final user = await _checkUserAccount(account, requireActive: false);
    final local = await _lifecycleLocalBinding();
    // The issuer already owns this decision. A matching initial checkpoint
    // alone says nothing about whether another member has learned it.
    if (peer.deviceId == user._body['device']) return null;
    final checkpoint = target._checkpoint;
    if (checkpoint != null &&
        (checkpoint[1] != 1 || checkpoint[2] != user.commitment)) {
      throw const CompanyBootstrapRefusal('Disable recipient history differs');
    }
    var disable = account.disable!;
    final outgoing = <Object?>[0, ...target._binding];
    // Only the original issuer may occupy the singleton outgoing slot.
    // Other hops retain their own generation-scoped delivery evidence.
    if (disable.target == null && local.first == user._body['device']) {
      account = await _writeUserAccount(
        account.change({
          'd': [...disable.identity, outgoing, null],
        }),
        requireCurrent: () async {
          await _requireUserSyncPeer(peer);
        },
      );
      disable = account.disable!;
    }
    final body = <String, Object?>{
      'v': 1,
      'certificate': account.certificate,
      'disable': disable.identity,
      'source': local,
      'recipient': target._binding,
    };
    await _requireUserSyncPeer(peer);
    final latest = await _readUserAccount(userId: target.userId);
    if (latest?.identityCommitment != account.identityCommitment ||
        _securityCanonical(latest?.disable?.target) !=
            _securityCanonical(disable.target)) {
      throw const CompanyBootstrapRefusal('User lifecycle changed');
    }
    await _checkUserAccount(latest!, requireActive: false);
    await _requireUserSyncPeer(peer);
    return body;
  }

  Future<Map<String, Object?>> _disableReceiptBody(_UserAccount account) async {
    final target = account.disable!.target;
    if (target == null) {
      throw const CompanyBootstrapRefusal('Disable has no target');
    }
    final local = await _lifecycleLocalBinding();
    final remote = target.skip(1).toList();
    return _boundDisableReceipt(
      account,
      target[0] == 0 ? local : remote,
      target[0] == 0 ? remote : local,
    );
  }

  Future<Map<String, Object?>> _boundDisableReceipt(
    _UserAccount account,
    List<Object?> source,
    List<Object?> recipient,
  ) async {
    final user = await _checkUserAccount(account, requireActive: false);
    final disable = account.disable!;
    return {
      'v': 1,
      'kind': 'company.user.disable.receipt@1',
      'decision': _joinDigest(_userDisableBody(user, disable.request)),
      'request': disable.request,
      'source': source,
      'recipient': recipient,
    };
  }

  String _disableDeliveryHead(Map<dynamic, dynamic> body) => _joinDigest({
    'kind': 'company.user.disable@1',
    'decision': body['decision'],
  });

  // Run before applying an incoming terminal policy. A fresh recipient
  // never echoes the decision. Two existing carriers can each owe the
  // other an ACK, for example after the selected session was retired.
  Future<bool> _needsDisableReply(
    VerifiedPeerMembership peer,
    VerifiedUserLifecycleTarget target,
  ) async {
    await _requireUserSyncPeer(peer);
    final account = await _readUserAccount(userId: target.userId);
    if (account == null || account.disable == null) return false;
    final expected = await _boundDisableReceipt(
      account,
      await _lifecycleLocalBinding(),
      target._binding,
    );
    final row = await _readUserDelivery(
      target.userId,
      _disableDeliveryHead(expected),
      _deliveryBinding(expected),
    );
    if (row == null) return true;
    final receipt = _joinObject(_decodeUserJson(row.receiptBytes), {
      'body',
      'signature',
    });
    if (row.sourceDeviceId != (expected['source'] as List).first ||
        row.peerDeviceId != peer.deviceId ||
        _securityCanonical(receipt) != row.receiptBytes ||
        _securityCanonical(receipt['body']) != _securityCanonical(expected)) {
      throw const CompanyBootstrapRefusal('Stored disable receipt differs');
    }
    await _joinVerify(
      expected,
      receipt['signature'],
      peer._held.peer._membership.device['key'],
      _userDisableReceiptDomain,
    );
    await _requireUserSyncPeer(peer);
    return false;
  }

  Future<void> _saveDisableDelivery(
    VerifiedPeerMembership peer,
    String userId,
    Map<String, Object?> receipt,
  ) async {
    final head = _disableDeliveryHead(receipt['body'] as Map);
    await _requireUserSyncPeer(peer);
    await db.transaction(() async {
      await _saveUserDelivery(userId, head, receipt);
      peer._held.permit.requireLive();
      peer._held.owner.validateAuthority(
        installation._record!.companyTrust!,
        installation.knownSecurityFloors,
      );
      peer._held.channel._requireLive();
    });
    await _requireUserSyncPeer(peer);
  }

  Future<Map<String, Object?>?> acceptUserDisablePolicy(
    Map<String, Object?>? policy,
    VerifiedPeerMembership peer,
    VerifiedUserLifecycleTarget source,
  ) async {
    await requireCompanyJoinSchema(db);
    if (policy == null) return null;
    if (db.hasCallerTransaction) {
      throw const CompanyBootstrapRefusal(
        'User policy requires its own transaction',
      );
    }
    if (policy['kind'] == 'company.user.state.policy@1') {
      return _acceptUserPinPolicy(policy, peer, source);
    }
    final bytes = _securityCanonical(policy);
    final body = _joinObject(_decodeUserJson(bytes), {
      'v',
      'certificate',
      'disable',
      'source',
      'recipient',
    });
    await _requireUserSyncPeer(peer);
    if (!identical(source._peer, peer) ||
        body['v'] != 1 ||
        body['certificate'] is! String ||
        _securityCanonical(body['source']) !=
            _securityCanonical(source._binding) ||
        _securityCanonical(body['recipient']) !=
            _securityCanonical(await _lifecycleLocalBinding())) {
      throw const CompanyBootstrapRefusal('Disable policy binding differs');
    }
    final identity = body['disable'];
    if (identity is! List || identity.length != 3) {
      throw const CompanyBootstrapRefusal('Unsupported disable policy');
    }
    final accounts = await _readUserAccounts();
    final existing = accounts.select(source.userId);
    if (_userCertificateUserId(body['certificate'] as String) !=
        source.userId) {
      throw const CompanyBootstrapRefusal('Disable user differs');
    }
    final target = <Object?>[1, ...source._binding];
    var account = _UserAccount._(
      {
        'v': 2,
        'c': body['certificate'],
        'b': _userBinding(),
        'p': null,
        'a': existing?.attempts ?? _companyAttempts,
        'o': existing?.values['o'],
        'r': existing?.values['r'],
        'd': [...identity, target, null],
      },
      existing?.revision,
      slot: existing?.slot ?? accounts.freeSlot,
    );
    account = _UserAccount.decode(
      account.encode(),
      revision: account.revision,
      slot: account.slot,
    );
    final user = await _checkUserAccount(account, requireActive: false);
    final local = await _lifecycleLocalBinding();
    final issuer = user._body['device'];
    final fromIssuer = peer.deviceId == issuer;
    final checkpoint = source._checkpoint;
    if (local.first == issuer ||
        checkpoint == null ||
        checkpoint[1] != 1 ||
        checkpoint[2] != user.commitment) {
      throw const CompanyBootstrapRefusal('Disable origin or history differs');
    }
    _preflightUserCapacity(account);
    if (existing != null) {
      await _checkUserAccount(existing, requireActive: false);
      if (existing.isCurrentState ||
          existing.certificate != account.certificate ||
          (existing.isDisabled &&
              existing.identityCommitment != account.identityCommitment)) {
        throw const CompanyBootstrapRefusal('Conflicting terminal user policy');
      }
    }
    if (!fromIssuer ||
        (existing?.disable?.target != null &&
            _securityCanonical(existing!.disable!.target) !=
                _securityCanonical(target))) {
      // Keep the original issuer receipt intact. On a first relayed arrival
      // commit the terminal proof without attributing direct issuer delivery.
      if (existing?.isDisabled != true) {
        await _writeUserAccount(
          account.change({
            'd': [...identity, null, null],
          }),
          requireCurrent: () => _requireUserSyncPeer(peer),
        );
      }
      await _requireUserSyncPeer(peer);
      final saved = await _readUserAccount(userId: source.userId);
      if (saved == null ||
          saved.identityCommitment != account.identityCommitment) {
        throw const CompanyBootstrapRefusal(
          'Terminal decision was not retained',
        );
      }
      final receipt = await _signJoin(
        installation,
        await _boundDisableReceipt(saved, source._binding, local),
        _userDisableReceiptDomain,
      );
      await _saveDisableDelivery(peer, source.userId, receipt);
      return receipt;
    }
    final receipt = await _signJoin(
      installation,
      await _disableReceiptBody(account),
      _userDisableReceiptDomain,
    );
    await _requireUserSyncPeer(peer);
    final latest = await _readUserAccount(userId: source.userId);
    if ((existing == null && latest != null) ||
        (existing != null &&
            (latest?.identityCommitment != existing.identityCommitment ||
                _securityCanonical(latest?.values['o']) !=
                    _securityCanonical(existing.values['o']) ||
                _securityCanonical(latest?.disable?.target) !=
                    _securityCanonical(existing.disable?.target)))) {
      throw const CompanyBootstrapRefusal(
        'User changed during disable receipt',
      );
    }
    if (latest != null) {
      account = account.change({
        'a': latest.attempts,
        'o': latest.values['o'],
        'r': latest.values['r'],
      });
    }
    account = account.change({
      'd': [...identity, target, receipt['signature']],
    });
    await _requireUserSyncPeer(peer);
    if (latest == null ||
        _securityCanonical(account.values) !=
            _securityCanonical(latest.values)) {
      await _writeUserAccount(
        _UserAccount.decode(
          account.encode(),
          revision: latest?.revision,
          slot: account.slot,
        ),
        requireCurrent: () async {
          await _requireUserSyncPeer(peer);
        },
      );
    }
    return receipt;
  }

  Future<void> acceptUserDisableReceipt(
    Map<String, Object?>? signed,
    VerifiedPeerMembership peer, {
    required String userId,
    VerifiedUserLifecycleTarget? target,
  }) async {
    if (signed == null || db.hasCallerTransaction) {
      throw const CompanyBootstrapRefusal('Expected a durable user receipt');
    }
    final snapshot = _joinObject(_decodeUserJson(_securityCanonical(signed)), {
      'body',
      'signature',
    });
    final body = snapshot['body'];
    if (body is! Map ||
        (target != null &&
            (!identical(target._peer, peer) ||
                target.userId != userId ||
                _securityCanonical(body['recipient']) !=
                    _securityCanonical(target._binding)))) {
      throw const CompanyBootstrapRefusal('User receipt target differs');
    }
    await requireCompanyJoinSchema(db);
    if (body['kind'] == 'company.user.state.receipt@1') {
      return _acceptUserPinReceipt(snapshot, peer, userId: userId);
    }
    await _requireUserSyncPeer(peer);
    final account = await _readUserAccount(userId: userId);
    if (account == null || account.isCurrentState || !account.isDisabled) {
      throw const CompanyBootstrapRefusal('Disable delivery is not pending');
    }
    final original = account.disable!.target;
    final direct =
        original?[0] == 0 &&
        original?[1] == peer.deviceId &&
        (target == null ||
            _securityCanonical(original!.skip(1).toList()) ==
                _securityCanonical(target._binding));
    if (!direct && target == null) {
      throw const CompanyBootstrapRefusal(
        'Missing verified disable destination',
      );
    }
    final expected = direct
        ? await _disableReceiptBody(account)
        : await _boundDisableReceipt(
            account,
            await _lifecycleLocalBinding(),
            target!._binding,
          );
    if (_securityCanonical(snapshot['body']) != _securityCanonical(expected)) {
      throw const CompanyBootstrapRefusal('Disable receipt binding differs');
    }
    await _joinVerify(
      expected,
      snapshot['signature'],
      peer._held.peer._membership.device['key'],
      _userDisableReceiptDomain,
    );
    await _requireUserSyncPeer(peer);
    final latest = await _readUserAccount(userId: userId);
    if (latest?.identityCommitment != account.identityCommitment ||
        _securityCanonical(latest?.disable?.target) !=
            _securityCanonical(account.disable!.target)) {
      throw const CompanyBootstrapRefusal('Disable state changed');
    }
    await _checkUserAccount(latest!, requireActive: false);
    await _requireUserSyncPeer(peer);
    if (!direct) {
      await _saveDisableDelivery(peer, userId, snapshot);
      return;
    }
    if (latest.disable!.receipt != snapshot['signature']) {
      await _writeUserAccount(
        latest.change({
          'd': [
            ...latest.disable!.identity,
            latest.disable!.target,
            snapshot['signature'],
          ],
        }),
        requireCurrent: () async {
          await _requireUserSyncPeer(peer);
        },
      );
    }
  }
}
