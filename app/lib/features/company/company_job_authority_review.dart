part of '../installation/installation_security.dart';

// These are evidence records. A recording receipt must never be sent as a
// job.create.incoming ACK or added to the ordinary holdings inventory.
const _reportPrefix = 'company.job.review.report.v1.';
const _inclusionPrefix = 'company.job.review.inclusion.v1.';
const _decisionPrefix = 'company.job.review.decision.v1.';
const _recordDomain = 'wiredpart.job.review.record@1:';
const _decisionDomain = 'wiredpart.job.review.decision@1:';
const _cutoffDomain = 'wiredpart.job.review.inclusion@1:';

String _reservedRequest(String generation, String request) =>
    'company.job.review.request.v1.${_joinDigest([generation, request])}';

Never _invalidReview(String message) => throw CompanyBootstrapRefusal(message);

enum JobReviewStatus { authorityReview, includedAtCutoff, adopted, refused }

enum JobReviewAction { adopt, refuse }

/// Owner-only review projection. An adoption is a distinct attributed action.
/// It never changes the reported author or approves child operations.
final class JobAuthorityReview {
  JobAuthorityReview._(this.operationBytes, this.disablement, this.decisions);
  final String operationBytes;
  final String disablement;
  final List<String> decisions;

  Map get _body => jsonDecode(operationBytes)['body'] as Map;
  String get authorId => _body['user'] as String;
  String get deviceId => _body['device'] as String;
  String get jobId => _body['job'] as String;
  String get reportedName => _body['name'] as String;
  bool get conflicted => decisions.length > 1;
  Map? get _decision => decisions.length == 1
      ? jsonDecode(decisions.single)['body'] as Map
      : null;
  String? get reason => _decision?['reason'] as String?;
  JobReviewStatus get status => switch (_decision?['action']) {
    'include' => JobReviewStatus.includedAtCutoff,
    'adopt' => JobReviewStatus.adopted,
    'refuse' => JobReviewStatus.refused,
    _ => JobReviewStatus.authorityReview,
  };
  String? get effectiveAuthorId => switch (status) {
    JobReviewStatus.includedAtCutoff => authorId,
    JobReviewStatus.adopted => _decision!['manager'] as String,
    _ => null,
  };
}

// Only constructed from a sealed local admission or a retained, authenticated
// report and the current protected user record. Never from a peer's status.
final class _JobReviewSubject {
  _JobReviewSubject(this.operation, this.disablement, this.common, this.trust);

  final String operation;
  final String? disablement;
  final Map<String, Object?> common;
  final CompanyTrustAnchor trust;
  String get job => common['job'] as String;
  String get generation => common['generation'] as String;
  String get request => common['request'] as String;
  String get _prefix => '$_decisionPrefix$job.';
  // Only an identical operation, authority, credential and planned terminal
  // request can address this proof, before or after the protected transition.
  String get inclusionKey =>
      '$_inclusionPrefix${_joinDigest(statement('include', null))}';

  Map<String, Object?> statement(String action, String? reason) => {
    ...common,
    'kind': action == 'include'
        ? 'job.review.inclusion@1'
        : 'job.review.decision@1',
    'action': action,
    if (action != 'include') 'disablement': disablement,
    if (action == 'refuse') 'reason': reason,
  };

  Future<String> verify(String text) async {
    if (text.length > 4096) _invalidReview('Job review proof exceeds limit');
    final Map<String, Object?> signed;
    try {
      signed = _joinObject(jsonDecode(text), {'body', 'signature'});
    } on FormatException {
      _invalidReview('Malformed Job review proof');
    }
    _userBase64(signed['signature'], 64);
    final body = signed['body'];
    if (body is! Map || _securityCanonical(signed) != text) {
      _invalidReview('Noncanonical Job review proof');
    }
    final action = body['action'];
    if (action != 'include' && action != 'adopt' && action != 'refuse') {
      _invalidReview('Unknown Job review action');
    }
    final reason = body['reason'];
    if (action == 'refuse') {
      _requireReviewReason(reason);
    } else if (body.containsKey('reason')) {
      _invalidReview('Unexpected Job review reason');
    }
    final expected = statement(action as String, reason as String?);
    if (_securityCanonical(expected) != _securityCanonical(body)) {
      _invalidReview('Job review proof scope differs');
    }
    await _joinVerify(
      expected,
      signed['signature'],
      base64Encode(trust.rootKey),
      action == 'include' ? _cutoffDomain : _decisionDomain,
    );
    return '$_prefix${_joinDigest(expected)}';
  }
}

void _requireReviewReason(Object? reason) {
  if (reason is! String ||
      reason.trim() != reason ||
      reason.isEmpty ||
      utf8.encode(reason).length > 256 ||
      reason.runes.any((r) => r < 32 || r == 127)) {
    _invalidReview('Expected a refusal reason of 1 to 256 UTF-8 bytes');
  }
}

extension CompanyJobAuthorityReview on CompanyEnrollment {
  Future<void> _reviewWriter() => db.customStatement(
    'UPDATE app_settings SET value = value WHERE key = ?',
    [kInstallationBindingKey],
  );

  // Called under the same SQLite writer as ordinary local and incoming Create.
  Future<void> requireUnreservedCreate(
    String job,
    String origin,
    String request,
  ) async {
    final history = await _ReviewHistory.open(this);
    if (history.entries.containsKey('$_reportPrefix$job') ||
        history.entries.containsKey(_reservedRequest(origin, request))) {
      _invalidReview('Create identity held for review');
    }
  }

  Future<_JobReviewSubject> _subject(
    String operation, {
    String? plannedDisable,
  }) async {
    if (operation.length > HeldIncomingCreateJob.maximumBytes ||
        utf8.encode(operation).length > HeldIncomingCreateJob.maximumBytes) {
      _invalidReview('Reported Job exceeds operation limit');
    }
    final signed = jsonDecode(operation) as Map;
    final body = signed['body'] as Map;
    final proof = signed['authorization'] as Map;
    final assertion = proof['body'] as Map;
    if (_securityCanonical(signed) != operation) {
      _invalidReview('Noncanonical reported bytes');
    }
    if (assertion['v'] != 4) _invalidReview('Expected a restricted Job author');
    final user = body['user'] as String;
    final account = await _readUserAccount(userId: user, reconcile: false);
    if (account == null || account.isDisabled != (plannedDisable == null)) {
      _invalidReview('Job author policy does not match');
    }
    final verified = await _checkUserAccount(account, requireActive: false);
    final trust = await _userStateTrust();
    final authority = await _membershipAuthority(db, trust);
    final certificate = proof['userAuthority'] as String;
    final original = await _resolveUserAuthority(
      db,
      trust,
      _historicalUserFloors(installation.knownSecurityFloors, user),
      certificate,
    );
    if (original.user['id'] != user ||
        verified.user['id'] != user ||
        original.commitment != assertion['userAuthority'] ||
        original.user['credential'] != assertion['credential'] ||
        body['company'] != trust.companyId.value ||
        body['shop'] != authority['shop'] ||
        body['facts'] != trust.factsCommitment ||
        assertion['authority'] != trust.authorityVersion) {
      _invalidReview('Reported author or scope differs');
    }
    final terminal = account.isCurrentState && account.isDisabled
        ? await _currentUserState(account)
        : null;
    if (terminal != null) {
      final prior = await CompanyUserStateCertificate.verify(
        certificate,
        db: db,
        trust: trust,
        floors: installation.knownSecurityFloors,
      );
      if (terminal.validateSuccessor(prior) !=
          CompanyUserStateTransition.disabled) {
        _invalidReview('Expected exact terminal predecessor');
      }
    } else if (account.certificate != certificate) {
      _invalidReview('Reported credential is not current');
    }
    final disable = account.disable;
    final request = plannedDisable ?? terminal?.requestId ?? disable!.request;
    _joinId({'id': request}, 'id');
    final disablement = plannedDisable != null
        ? null
        : terminal?.publicHead ??
              _joinDigest({
                'body': _userDisableBody(verified, request),
                'signature': disable!.signature,
              });
    final manager = (authority['users'] as List).single as Map;
    final device = (authority['devices'] as List).single as Map;
    _memberFloors(
      Map<String, Object?>.from(manager),
      Map<String, Object?>.from(device),
      trust,
      installation.knownSecurityFloors,
    );
    return _JobReviewSubject(operation, disablement, {
      'v': 1,
      'authority': trust.authorityVersion,
      'facts': trust.factsCommitment,
      for (final key in [
        'company',
        'shop',
        'user',
        'device',
        'generation',
        'installation',
        'request',
        'job',
      ])
        key: body[key],
      'certificate': original.commitment,
      'operation': _joinDigest(signed),
      'disableRequest': request,
      'manager': manager['id'],
      'managerDevice': device['id'],
    }, trust);
  }

  Map<String, Object?> _recording(_JobReviewSubject subject) => {
    ...subject.common,
    'kind': 'job.review.record@1',
    'disablement': subject.disablement,
    'receiver': installation.identity!.id.value,
    'receiverGeneration': installation.identity!.generation.value,
    'store': installation.receivingStoreGeneration!.value,
  };

  Future<void> _verifyRecording(_JobReviewSubject subject, String text) async {
    final job = subject.job;
    final collision =
        await (db.select(db.companyJobs)
              ..where(
                (t) =>
                    t.jobId.equals(job) |
                    (t.originGeneration.equals(subject.generation) &
                        t.requestId.equals(subject.request)),
              )
              ..limit(1))
            .getSingleOrNull();
    if (collision != null ||
        await (db.select(
              db.jobs,
            )..where((t) => t.id.equals(job))).getSingleOrNull() !=
            null) {
      _invalidReview('Report collides with admitted Job');
    }
    final record = _joinObject(jsonDecode(text), {'bytes', 'signature'});
    if (record['bytes'] != subject.operation ||
        _securityCanonical(record) != text ||
        await db.settingsDao.getSetting(
              _reservedRequest(subject.generation, subject.request),
            ) !=
            subject.job) {
      _invalidReview('Recorded report differs');
    }
    _userBase64(record['signature'], 64);
    await _joinVerify(
      _recording(subject),
      record['signature'],
      base64Encode(installation.identity!.publicKey),
      _recordDomain,
    );
  }

  /// Only a verified hold on this live, direct origin connection can be
  /// recorded. This never creates a Job, issues an application ACK or resolves
  /// missing parents. The old sync profile does not call this method.
  Future<void> recordHeldJob({
    required CompanyJobSyncAvailability availability,
    required HeldIncomingCreateJob held,
    required String operationBytes,
  }) async {
    if (db.hasCallerTransaction ||
        !identical(availability.enrollment, this) ||
        !held.authenticates(availability, operationBytes)) {
      _invalidReview('Wrong held Job or connection');
    }
    await availability.run(() async {
      final committed = await db.transaction(() async {
        await _reviewWriter();
        await availability.requireCurrent();
        final history = await _ReviewHistory.open(this);
        final subject = await _subject(operationBytes);
        final job = subject.job;
        final key = '$_reportPrefix$job';
        var saved = await db.settingsDao.getSetting(key);
        if (saved == null) {
          final count = await db
              .customSelect(
                'SELECT count(*) AS n FROM app_settings WHERE key GLOB ?',
                variables: [Variable('$_reportPrefix*')],
              )
              .getSingle();
          if (count.read<int>('n') >= kCompanyJobListLimit) {
            _invalidReview('Review capacity reached');
          }
          final signature = await _signReview(
            _recording(subject),
            _recordDomain,
            installation._record!.seed,
          );
          saved = _securityCanonical({
            'bytes': operationBytes,
            'signature': signature,
          });
          await history.insert(
            _reservedRequest(subject.generation, subject.request),
            job,
          );
          await history.insert(key, saved);
        }
        await _verifyRecording(subject, saved);
        await availability.requireCurrent();
        await history.seal(availability.requireCurrent);
        return history;
      });
      await committed.verifyCommitted();
    });
  }

  Future<_JobReviewSubject> _reviewSubject(
    OwnerSession owner,
    String job, {
    String? plannedDisable,
  }) async {
    _joinId({'id': job}, 'id');
    final raw = await db.settingsDao.getSetting('$_reportPrefix$job');
    if (raw == null) {
      final admitted = await CompanyJobCommands(enrollment: this)
          .verifySyncRecord(job, owner);
      return _subject(admitted.operationBytes, plannedDisable: plannedDisable);
    }
    if (plannedDisable != null) {
      _invalidReview('Incompatible held and admitted records');
    }
    final record = _joinObject(jsonDecode(raw), {'bytes', 'signature'});
    final subject = await _subject(record['bytes'] as String);
    if (subject.job != job) _invalidReview('Held Job identity differs');
    await _verifyRecording(subject, raw);
    return subject;
  }

  Future<T> _withReview<T>(
    OwnerSession owner,
    String job,
    Future<T> Function(_JobReviewSubject, _ReviewHistory) action, {
    String? plannedDisable,
    bool manage = false,
  }) async {
    if (db.hasCallerTransaction) _invalidReview('Job review owns transaction');
    Future<void> authorize() async {
      await requireJobAction(owner, CompanyJobAction.readHistory);
      if (manage) await _requireUserAdministrator(owner);
    }

    return owner.runLocalCommand(() async {
      await authorize();
      final (result, committed) = await db.transaction(() async {
        await _reviewWriter();
        await authorize();
        final history = await _ReviewHistory.open(this);
        final subject = await _reviewSubject(
          owner,
          job,
          plannedDisable: plannedDisable,
        );
        final result = await action(subject, history);
        await authorize();
        await history.seal(authorize);
        return (result, history);
      });
      await committed.verifyCommitted();
      await authorize();
      return result;
    });
  }

  Future<Map<String, String>> _proofs(_JobReviewSubject subject) async {
    final records =
        await (db.select(db.appSettings)
              ..where(
                (row) => row.key
                    .substr(1, subject._prefix.length)
                    .equals(subject._prefix),
              )
              ..orderBy([(row) => OrderingTerm.asc(row.key)])
              ..limit(4))
            .get();
    final statements = <String, String>{};
    final planned = await db.settingsDao.getSetting(subject.inclusionKey);
    if (planned != null) {
      final key = await subject.verify(planned);
      if (jsonDecode(planned)['body']['action'] != 'include') {
        _invalidReview('Expected a signed inclusion');
      }
      statements[key] = planned;
    }
    for (final row in records) {
      if (row.key != await subject.verify(row.value)) {
        _invalidReview('Job review history differs');
      }
      statements[row.key] = row.value;
    }
    // Sort by the signed statement, regardless of which side issued it.
    if (statements.length > 3) {
      _invalidReview('Too many competing Job decisions');
    }
    final keys = statements.keys.toList()..sort();
    return {for (final key in keys) key: statements[key]!};
  }

  Future<void> _appendProof(
    _ReviewHistory history,
    _JobReviewSubject subject,
    String proof, {
    required bool local,
  }) async {
    final key = await subject.verify(proof);
    final prior = await _proofs(subject);
    if (prior.containsKey(key)) return;
    if ((local && prior.isNotEmpty) || prior.length >= 3) {
      _invalidReview('Job review already decided');
    }
    await history.insert(key, proof);
  }

  Future<JobAuthorityReview> jobAuthorityReview({
    required OwnerSession owner,
    required String jobId,
  }) => _withReview(
    owner,
    jobId,
    (subject, _) async => JobAuthorityReview._(
      subject.operation,
      subject.disablement!,
      List.unmodifiable((await _proofs(subject)).values),
    ),
  );

  /// The authority attests exact inclusion while this credential is active.
  /// Only a subsequent terminal disable with the named request can use it.
  /// No timestamp, local admission, or carrier ACK implies this exception.
  Future<String> attestJobAtCutoff({
    required OwnerSession owner,
    required String jobId,
    required String disableRequest,
  }) => _withReview(
    owner,
    jobId,
    (subject, history) async {
      final custody = await _requireUserAdministrator(owner);
      final body = subject.statement('include', null);
      final proof = _securityCanonical({
        'body': body,
        'signature': await _signReview(body, _cutoffDomain, custody.rootSeed),
      });
      await subject.verify(proof);
      final key = subject.inclusionKey;
      final existing = await db.settingsDao.getSetting(key);
      if (existing == null) {
        final count = await db
            .customSelect(
              'SELECT count(*) AS n FROM app_settings WHERE key GLOB ?',
              variables: [Variable('$_inclusionPrefix*')],
            )
            .getSingle();
        if (count.read<int>('n') >= kCompanyJobListLimit) {
          _invalidReview('Planned inclusion capacity reached');
        }
        await history.insert(key, proof);
      }
      if (await db.settingsDao.getSetting(key) != proof) {
        _invalidReview('Saved Job inclusion differs');
      }
      // Protected account writes use CAS independently of the SQLite lock.
      // Do not release a proof if this identity ceased to be active while signing.
      final current = await _reviewSubject(
        owner,
        jobId,
        plannedDisable: disableRequest,
      );
      await current.verify(proof);
      return proof;
    },
    manage: true,
    plannedDisable: disableRequest,
  );

  Future<String> decideJobReview({
    required OwnerSession owner,
    required String jobId,
    required JobReviewAction action,
    String? reason,
  }) => _withReview(owner, jobId, (subject, history) async {
    if (action == JobReviewAction.refuse) {
      _requireReviewReason(reason);
    } else if (reason != null) {
      _invalidReview('Unexpected adoption reason');
    }
    final custody = await _requireUserAdministrator(owner);
    final body = subject.statement(action.name, reason);
    final proof = _securityCanonical({
      'body': body,
      'signature': await _signReview(body, _decisionDomain, custody.rootSeed),
    });
    await _appendProof(history, subject, proof, local: true);
    return proof;
  }, manage: true);

  /// Staged domain ingestion. No transport or alternate credential path.
  Future<void> acceptJobReviewProof({
    required OwnerSession owner,
    required String jobId,
    required String proof,
  }) => _withReview(
    owner,
    jobId,
    (subject, history) => _appendProof(history, subject, proof, local: false),
  );
}

Future<String> _signReview(
  Map<String, Object?> body,
  String domain,
  List<int> seed,
) async {
  final signature = await Ed25519().sign(
    utf8.encode('$domain${_securityCanonical(body)}'),
    keyPair: await Ed25519().newKeyPairFromSeed(seed),
  );
  return base64Encode(signature.bytes);
}
