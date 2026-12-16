part of '../installation/installation_security.dart';

final _desktopCommand = Object();
final _desktopHash = RegExp(r'^[a-f0-9]{64}$');
const _desktopRefusal = CompanyBootstrapRefusal('Desktop access unavailable');
String _desktopAuditKey(String receipt) => 'local_desktop_create_v1.$receipt';

/// App-internal input from an independent native client verifier. Never
/// construct from a wire claim or a helper identity. No production adapter yet.
abstract interface class VerifiedDesktopConnection {
  String get principalSha256;
  String get connectionId;
  bool get isCurrent;
}

final class DesktopSignIn {
  DesktopSignIn._(this._channel, this._access)
    : principal = _channel.principalSha256,
      _connection = _channel.connectionId;

  final VerifiedDesktopConnection _channel;
  final DesktopJobAccess _access;
  String? _selection;
  CompanySession? _authenticated;
  final String principal;
  final String _connection;
  final _clock = Stopwatch()..start();
  final _result = Completer<DesktopJobSession?>();
  Future<DesktopJobSession?> get result => _result.future;
  bool _lost = false;

  // Called from the ordinary app sign-in path, before its first await.
  void _begin(CompanyEnrollment enrollment, String selected) {
    _access._requireLocal();
    if (_selection != null ||
        !identical(this, _access.pending) ||
        !identical(enrollment, _access.enrollment)) {
      throw _desktopRefusal;
    }
    _selection = selected;
  }

  bool get _connected {
    if (_lost) return false;
    try {
      _lost =
          !_channel.isCurrent ||
          _channel.connectionId != _connection ||
          _channel.principalSha256 != principal;
    } catch (_) {
      _lost = true;
    }
    return !_lost;
  }

  bool get _pending =>
      !_result.isCompleted &&
      _clock.elapsed < const Duration(minutes: 2) &&
      _connected;
}

typedef _DesktopGrant = ({
  String id,
  String scope,
  String principal,
  String user,
});

/// Shown only to the current authority Owner, including disconnected clients.
final class DesktopGrantInfo {
  DesktopGrantInfo._(this._slot, this._grant);
  final String _slot;
  final _DesktopGrant _grant;
  String get principal => _grant.principal;
  String get userId => _grant.user;
}

/// A bounded registry and an independent protected commitment to the current
/// revision. A torn publication or rollback of either record denies access.
/// A separate local witness also rejects a matching older pair when this
/// database is current. It cannot grant access or reconstruct either record.
/// Coordinated rollback of every independent store is outside this boundary.
final class _DesktopRegistry {
  static const _witnessKey = 'local_desktop_grant_revision_v1';
  _DesktopRegistry(this.enrollment);
  final CompanyEnrollment enrollment;
  InstallationSecurity get security => enrollment.installation;

  String slot(String principal, String user) => _joinDigest([
    'desktop.create.grant@1',
    principal,
    user,
    ...enrollment._userBinding(),
  ]);

  String get _namespace {
    final base = security.namespace;
    companyCustodyNamespace(base);
    final value = '$base.desktop-grants';
    validateInstallationNamespace(value);
    return value;
  }

  String get _head => '${security.namespace}.desktop-head';

  List<int> _message(String revision, Uint8List bytes) => utf8.encode(
    'wiredpart.desktop.grants@1:${_joinDigest([...enrollment._userBinding(), revision, base64Encode(bytes)])}',
  );

  Future<({String? revision, Map<String, _DesktopGrant> entries})>
  read() async {
    final state = await security.store.readState(_namespace);
    final head = await security.store.readState(_head);
    final witness = await enrollment.db.settingsDao.getSetting(_witnessKey);
    final entries = <String, _DesktopGrant>{};
    if ((state == null) != (head == null) || state?.revision != witness) {
      throw _desktopRefusal;
    }
    if (state != null) {
      if (state.bytes.length > kInstallationStateLimit ||
          head == null ||
          head.revision != state.revision ||
          head.bytes.length != 64 ||
          !await Ed25519().verify(
            _message(state.revision, state.bytes),
            signature: Signature(
              head.bytes,
              publicKey: SimplePublicKey(
                security.identity!.publicKey,
                type: KeyPairType.ed25519,
              ),
            ),
          )) {
        throw _desktopRefusal;
      }
      final source = utf8.decode(state.bytes);
      final envelope = jsonDecode(source);
      if (envelope is! Map<String, dynamic> ||
          envelope.length != 2 ||
          envelope['v'] != 1 ||
          _securityCanonical(envelope) != source) {
        throw _desktopRefusal;
      }
      final records = envelope['grants'] as Map<String, dynamic>;
      for (final item in records.entries) {
        if (item.value case [
          final String id,
          final String scope,
          final String principal,
          final String user,
        ]) {
          if (item.key == slot(principal, user) &&
              _desktopHash.hasMatch(scope) &&
              _desktopHash.hasMatch(principal) &&
              Uuid.isValidUUID(fromString: user) &&
              Uuid.isValidUUID(fromString: id) &&
              !entries.values.any((g) => g.id == id)) {
            entries[item.key] = (
              id: id,
              scope: scope,
              principal: principal,
              user: user,
            );
            continue;
          }
        }
        throw _desktopRefusal;
      }
    }
    return (revision: state?.revision, entries: entries);
  }

  Future<void> replace(
    String? revision,
    Map<String, _DesktopGrant> entries,
    void Function() validate,
  ) async {
    if (!enrollment.db.hasCallerTransaction) throw _desktopRefusal;
    final bytes = Uint8List.fromList(
      utf8.encode(
        _securityCanonical({
          'v': 1,
          'grants': entries.map(
            (k, v) => MapEntry(k, [v.id, v.scope, v.principal, v.user]),
          ),
        }),
      ),
    );
    if (bytes.length > kInstallationStateLimit) throw _desktopRefusal;
    final next = const Uuid().v4();
    final key = await Ed25519().newKeyPairFromSeed(security._record!.seed);
    final proof = await Ed25519().sign(_message(next, bytes), keyPair: key);
    validate();
    await _publish(_namespace, revision, next, bytes);
    await _publish(_head, revision, next, Uint8List.fromList(proof.bytes));
    await enrollment.db.settingsDao.setSetting(_witnessKey, next);
    if ((await read()).revision != next) throw _desktopRefusal;
  }

  Future<void> _publish(
    String namespace,
    String? revision,
    String next,
    Uint8List bytes,
  ) async {
    try {
      await security.store.compareAndSwapState(
        namespace,
        expectedRevision: revision,
        nextRevision: next,
        bytes: bytes,
      );
    } catch (_) {
      // Accept a lost acknowledgement only after reading the exact successor.
    }
    final saved = await security.store.readState(namespace);
    if (saved == null ||
        saved.revision != next ||
        !listEquals(saved.bytes, bytes)) {
      throw _desktopRefusal;
    }
  }
}

/// The native bridge only receives a way to request access and disconnect.
/// The approval UI, local session, database and credentials never cross it.
typedef DesktopCreateJob = Future<DesktopJobReply> Function(
  Map<String, Object?> arguments,
);

final class DesktopClientPort {
  DesktopClientPort._(this._access);
  final DesktopJobAccess _access;

  Future<DesktopCreateJob?> requestSignIn(
    VerifiedDesktopConnection channel,
  ) async {
    try {
      final session = await _access.requestSignIn(channel).result;
      return session?._live == true ? session!.createJob : null;
    } catch (_) {
      return null;
    }
  }

  void disconnect(VerifiedDesktopConnection channel) =>
      _access.disconnect(channel);
}

final class DesktopJobAccess extends ChangeNotifier {
  DesktopJobAccess(
    this.enrollment, {
    required this.canConfirm,
    Future<void> Function()? beforeCommit,
    Future<void> Function()? afterCommit,
  }) : _registry = _DesktopRegistry(enrollment),
       _commands = CompanyJobCommands(
         enrollment: enrollment,
         beforeCommit: beforeCommit,
         afterCommit: afterCommit,
       );

  final CompanyEnrollment enrollment;
  late final port = DesktopClientPort._(this);
  final bool Function() canConfirm;
  final CompanyJobCommands _commands;
  final _DesktopRegistry _registry;
  DesktopSignIn? _request;
  DesktopJobSession? _active;
  Timer? _deadline;
  bool _closed = false;

  DesktopSignIn? get pending => _request?._pending == true ? _request : null;
  String? get connectedPrincipal =>
      _active?._live == true ? _active!._request.principal : null;

  DesktopSignIn requestSignIn(VerifiedDesktopConnection channel) {
    final request = DesktopSignIn._(channel, this);
    if (_closed ||
        pending != null ||
        !request._connected ||
        !_desktopHash.hasMatch(request.principal) ||
        request._connection.isEmpty) {
      throw _desktopRefusal;
    }
    _finish(null);
    _request = request;
    _deadline = Timer(const Duration(minutes: 2), () => decline(request));
    notifyListeners();
    return request;
  }

  void _finish(DesktopJobSession? grant) {
    _deadline?.cancel();
    _request?._result.complete(grant);
    _request = null;
  }

  void decline(DesktopSignIn request) {
    if (!identical(request, _request)) return;
    _finish(null);
    notifyListeners();
  }

  void disconnect(VerifiedDesktopConnection channel) {
    if (identical(_active?._request._channel, channel)) {
      _active = null;
      notifyListeners();
    }
    final request = _request;
    if (request != null && identical(request._channel, channel)) {
      decline(request);
    }
  }

  @override
  void dispose() {
    _closed = true;
    _active = null;
    _finish(null);
    super.dispose();
  }

  Future<String> _scope(String userId) async {
    final e = enrollment;
    final custody = await e._readCustody();
    if (custody == null) throw _desktopRefusal;
    await e._checkBinding(custody, requireActive: true);
    final member = await resolveCompanyMembership(
      db: e.db,
      installation: e.installation,
    );
    var user = member.user;
    if (userId != custody.user) {
      final account = await e._readUserAccount(userId: userId);
      if (account == null ||
          account.isDisabled ||
          account.values['p'] == null) {
        throw _desktopRefusal;
      }
      user = (await e._checkUserAccount(account)).user;
    }
    final device = member.device;
    if (user['id'] != userId ||
        user['revoked'] != false ||
        !(user['capabilities'] as List).contains('createJob') ||
        !(device['capabilities'] as List).contains('createJob') ||
        !(user['shops'] as List).contains(custody.shop) ||
        !(device['shops'] as List).contains(custody.shop)) {
      throw _desktopRefusal;
    }
    final trust = e.installation._record!.companyTrust!;
    _memberFloors(user, device, trust, e.installation.knownSecurityFloors);
    return _joinDigest([
      'job.create@1',
      custody.company,
      custody.shop,
      custody.device,
      custody.grant,
      ...e._userBinding(),
      userId,
      user['permission'],
      user['credential'],
      trust.authorityVersion,
      trust.factsCommitment,
    ]);
  }

  void _requireLocal() {
    if (_closed || !canConfirm()) throw _desktopRefusal;
  }

  Future<List<DesktopGrantInfo>> grants(OwnerSession owner) async {
    _requireLocal();
    return owner.runLocalCommand(() async {
      await enrollment._requireUserAdministrator(owner);
      final state = await _registry.read();
      await enrollment._requireUserAdministrator(owner);
      _requireLocal();
      return [
        for (final entry in state.entries.entries)
          DesktopGrantInfo._(entry.key, entry.value),
      ];
    });
  }

  Future<void> approve(
    DesktopSignIn request,
    OwnerSession owner,
    String userId,
  ) => _change(
    owner,
    _registry.slot(request.principal, userId),
    userId,
    request: request,
  );

  Future<void> revoke(DesktopGrantInfo grant, OwnerSession owner) =>
      _change(owner, grant._slot, grant.userId, retire: grant._grant);

  /// Only a local Owner decision changes protected grants. Serialize changes
  /// with Create Job under the same SQLite writer lock.
  Future<void> _change(
    OwnerSession owner,
    String slot,
    String userId, {
    DesktopSignIn? request,
    _DesktopGrant? retire,
  }) async {
    final e = enrollment;
    _requireLocal();
    if ((request != null && !identical(request, pending)) ||
        e.db.hasCallerTransaction) {
      throw _desktopRefusal;
    }
    await owner.runLocalCommand(
      () => _underWriter(e, () async {
        await e._requireUserAdministrator(owner);
        final state = await _registry.read();
        if (request != null) {
          final scope = await _scope(userId);
          final existing = state.entries[slot];
          if (existing?.scope == scope &&
              existing?.user == userId &&
              existing?.principal == request.principal) {
            return;
          }
          state.entries[slot] = (
            id: const Uuid().v4(),
            scope: scope,
            principal: request.principal,
            user: userId,
          );
        } else {
          if (retire == null || state.entries.remove(slot) != retire) {
            throw _desktopRefusal;
          }
        }
        await e._requireUserAdministrator(owner);
        await _registry.replace(state.revision, state.entries, () {
          _requireLocal();
          if (!identical(e.currentSession, owner) ||
              (request != null && !identical(pending, request))) {
            throw _desktopRefusal;
          }
        });
        if (_active?._slot == slot) _active = null;
      }),
    );
  }

  /// Called only for a sign-in initiated from the displayed local prompt.
  /// Authentication stays in the normal company gate, outside this broker.
  Future<bool> completeSignIn(
    DesktopSignIn request,
    CompanySession selected,
  ) async {
    final e = enrollment;
    try {
      _requireLocal();
      if (!identical(pending, request) ||
          !identical(selected, request._authenticated) ||
          request._selection != selected.identity.userId ||
          !identical(e.currentCompanySession, selected)) {
        throw _desktopRefusal;
      }
      final id = selected.identity.userId;
      final slot = _registry.slot(request.principal, id);
      final grant = (await _registry.read()).entries[slot];
      if (grant == null ||
          grant.principal != request.principal ||
          grant.user != id ||
          grant.scope != await _scope(id)) {
        throw _desktopRefusal;
      }
      await _underWriter(e, () async {
        if ((await _registry.read()).entries[slot] != grant) {
          throw _desktopRefusal;
        }
        await e.requireJobAction(selected, CompanyJobAction.create);
      });
      if (!identical(pending, request) ||
          !identical(e.currentCompanySession, selected)) {
        throw _desktopRefusal;
      }
      _requireLocal();
      final session = DesktopJobSession._(this, request, selected, slot, grant);
      _active = session;
      _finish(session);
      notifyListeners();
      return true;
    } catch (_) {
      decline(request);
      return false;
    }
  }
}

Future<void> _underWriter(
  CompanyEnrollment e,
  Future<void> Function() check,
) async {
  if (e.db.hasCallerTransaction) throw _desktopRefusal;
  await e.db.transaction(() async {
    await e.db.customStatement(
      'UPDATE app_settings SET value = value WHERE key = ?',
      [kInstallationBindingKey],
    );
    await check();
  });
}

enum DesktopJobStatus { applied, replayed, refused }

typedef DesktopJobReply = ({
  DesktopJobStatus status,
  String? jobId,
  String? requestId,
});
const _refusedJob = (
  status: DesktopJobStatus.refused,
  jobId: null,
  requestId: null,
);

final class DesktopJobSession {
  DesktopJobSession._(
    this._access,
    this._request,
    this._user,
    this._slot,
    this._grant,
  );

  final DesktopJobAccess _access;
  final DesktopSignIn _request;
  final CompanySession _user;
  final String _slot;
  final _DesktopGrant _grant;

  bool get _live =>
      identical(_access._active, this) &&
      _request._connected &&
      identical(_user, _access.enrollment.currentCompanySession);

  void requireLive() {
    if (!_live) throw _desktopRefusal;
  }

  Future<void> requireCurrent(
    CompanyEnrollment enrollment,
    CompanySession user,
  ) async {
    if (!identical(enrollment, _access.enrollment) ||
        !identical(user, _user) ||
        !_live ||
        (await _access._registry.read()).entries[_slot] != _grant ||
        !_live) {
      throw _desktopRefusal;
    }
  }

  Future<DesktopJobReply> createJob(Map<String, Object?> arguments) async {
    try {
      if (!_live || arguments.length != 3) return _refusedJob;
      final input = Map<String, Object?>.of(arguments);
      final actor = _user.identity;
      final command = CreateJob(
        companyId: actor.companyId,
        shopId: actor.shopId,
        name: input['name'] as String,
        jobId: input['jobId'] as String,
        requestId: input['requestId'] as String,
      );
      final e = _access.enrollment;
      return await runZoned(() async {
        await requireCurrent(e, _user);
        final result = await _access._commands.createDesktopJob(
          command,
          ownerSession: _user,
          access: this,
        );
        requireLive();
        return (
          status: result,
          jobId: command.jobId,
          requestId: command.requestId,
        );
      }, zoneValues: {_desktopCommand: true});
    } catch (_) {
      return _refusedJob;
    }
  }

  // Re-enter the writer after durable commit (or replay). Read the grant
  // before the account so a delayed client read cannot hide a learned disable.
  Future<void> authorizeReply(Future<void> Function() checkAccount) async {
    final e = _access.enrollment;
    await requireCurrent(e, _user);
    await _underWriter(e, () async {
      await requireCurrent(e, _user);
      await checkAccount();
      requireLive();
    });
    requireLive();
  }

  Map<String, Object?> _audit(CompanyJob row) => {
    'action': 'job.create@1',
    'principal': _request.principal,
    'grant': _grant.id,
    'scope': _grant.scope,
    'company': row.companyId,
    'shop': row.shopId,
    'installation': _access.enrollment.installation.identity!.id.value,
    'origin': row.originGeneration,
    'store': _access.enrollment.installation.receivingStoreGeneration!.value,
    'actor': _user.identity.userId,
    'device': _user.identity.deviceId,
    'job': row.jobId,
    'request': row.requestId,
    'command': row.commandCommitment,
    'operation': row.operationCommitment,
    'receipt': row.receiptKey,
    'sealed': hashes.sha256.convert(utf8.encode(row.receiptBytes)).toString(),
  };

  List<int> _auditMessage(String body) =>
      utf8.encode('wiredpart.desktop.create.audit@1:$body');

  Future<void> recordCreate(DesktopCreateCommit commit) async {
    final e = _access.enrollment;
    final pending = e.installation._record?.pendingCommand;
    if (!identical(commit.access, this) ||
        !e.db.hasCallerTransaction ||
        pending == null ||
        pending.afterWitness != null ||
        pending.family != CompanyCommandFamily.jobCreate ||
        pending.receiptKey != commit.receiptKey) {
      throw _desktopRefusal;
    }
    await requireCurrent(e, _user);
    final row = await (e.db.select(
      e.db.companyJobs,
    )..where((t) => t.receiptKey.equals(commit.receiptKey))).getSingle();
    final body = _audit(row);
    final pair = await Ed25519().newKeyPairFromSeed(
      e.installation._record!.seed,
    );
    final signature = await Ed25519().sign(
      _auditMessage(_securityCanonical(body)),
      keyPair: pair,
    );
    await e.db
        .into(e.db.appSettings)
        .insert(
          AppSettingsCompanion.insert(
            key: _desktopAuditKey(row.receiptKey),
            value: _securityCanonical({
              'body': body,
              'signature': base64Encode(signature.bytes),
            }),
          ),
        );
  }

  Future<void> verifyCreate(CompanyJob row) async {
    final e = _access.enrollment;
    final raw = await e.db.settingsDao.getSetting(
      _desktopAuditKey(row.receiptKey),
    );
    if (raw == null || raw.length > 4096) throw _desktopRefusal;
    final envelope = jsonDecode(raw) as Map<String, dynamic>;
    final body = _audit(row);
    final encoded = envelope['signature'] as String;
    if (raw != _securityCanonical({'body': body, 'signature': encoded}) ||
        !await Ed25519().verify(
          _auditMessage(_securityCanonical(body)),
          signature: Signature(
            base64Decode(encoded),
            publicKey: SimplePublicKey(
              e.installation.identity!.publicKey,
              type: KeyPairType.ed25519,
            ),
          ),
        )) {
      throw _desktopRefusal;
    }
  }
}
