import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/company/company_bootstrap.dart';
import 'package:wired_parts/features/installation/installation_security.dart';
import 'package:wired_parts/features/job_line_commands/job_line_commands.dart';

import 'company_join_test.dart'
    show JoinFixture, sqlSnapshot, canonicalJoinTest;
import 'company_user_disable_domain_test.dart'
    show disableJob, disableSync, provisionDisableFixture;

const _ids = Uuid();
Uint8List _bytes(String text) => Uint8List.fromList(utf8.encode(text));

Future<String> _provision(JoinFixture f) async {
  final user = await f.aEnrollment.createRestrictedUser(
    owner: f.owner,
    requestId: _ids.v4(),
    name: 'Reporter',
    pin: '0123',
  );
  await provisionDisableFixture(f, user.userId);
  return user.userId;
}

Future<List<AppSetting>> _reviewRows(AppDatabase db) async =>
    (await db.select(db.appSettings).get())
        .where((row) => row.key.startsWith('company.job.review.'))
        .toList()
      ..sort((a, b) => a.key.compareTo(b.key));

// Replace only the synthetic review ledger, including its SQL head. Neither
// the original Job nor the protected user record participates in this swap.
Future<void> _restoreReviewRows(AppDatabase db, List<AppSetting> rows) =>
    db.transaction(() async {
      await db.customStatement(
        "DELETE FROM app_settings WHERE key GLOB 'company.job.review.*'",
      );
      for (final row in rows) {
        await db.into(db.appSettings).insert(row);
      }
    });

Future<void> _expectReviewHeld(CompanyEnrollment issuer, String job) async {
  final before = await _reviewRows(issuer.db);
  final owner = issuer.currentSession!;
  final denied = throwsA(isA<CompanyBootstrapRefusal>());
  await expectLater(
    issuer.jobAuthorityReview(owner: owner, jobId: job),
    denied,
  );
  await expectLater(
    issuer.decideJobReview(
      owner: owner,
      jobId: job,
      action: JobReviewAction.adopt,
    ),
    denied,
  );
  expect(await _reviewRows(issuer.db), before);
}

void main() {
  test(
    'disable winning during inclusion rolls back the pending proof',
    () async {
      final f = await JoinFixture.create(allowOwnerAdditions: true);
      final issuer = f.aEnrollment;
      final user = await _provision(f);
      await issuer.signInUser(user, '0123');
      final job = await disableJob(issuer, 'Disable wins');
      final owner = await issuer.signIn('1234');
      final request = _ids.v4();

      // Independent SQLite connection and authenticated service, same installation.
      final second = AppDatabase.forTesting(
        NativeDatabase(File('${f.root.path}/a.sqlite')),
      );
      try {
        final security = InstallationSecurity(
          store: f.aStore,
          namespace: f.a.namespace,
        );
        await security.start(second);
        final other = CompanyEnrollment(installation: security, db: second);
        final admin = await other.signIn('1234');
        final signing = Completer<void>();
        final resume = Completer<void>();
        var userReads = 0;
        f.aStore.beforeRead = (namespace) {
          if (namespace != companyUserNamespace(f.a.namespace) ||
              ++userReads != 2) {
            return null;
          }
          f.aStore.beforeRead = null;
          signing.complete();
          return resume.future;
        };
        final refused = expectLater(
          issuer.attestJobAtCutoff(
            owner: owner,
            jobId: job,
            disableRequest: request,
          ),
          throwsA(isA<CompanyBootstrapRefusal>()),
        );
        try {
          await signing.future.timeout(const Duration(seconds: 20));
          await other.disableRestrictedUser(
            owner: admin,
            userId: user,
            requestId: request,
          );
        } finally {
          f.aStore.beforeRead = null;
          resume.complete();
          await refused;
        }
        final review = await issuer.jobAuthorityReview(
          owner: owner,
          jobId: job,
        );
        expect(review.decisions, isEmpty);
        expect(review.status, JobReviewStatus.authorityReview);
        expect(review.effectiveAuthorId, isNull);
      } finally {
        await second.close();
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  test('a planned inclusion survives a lost reply and issuer restart but cannot cover another disable', () async {
    final f = await JoinFixture.create(allowOwnerAdditions: true);
    final user = await _provision(f);
    final issuer = f.aEnrollment;
    await issuer.signInUser(user, '0123');
    final included = await disableJob(issuer, 'Explicit inclusion');
    final pending = await disableJob(issuer, 'Different disable');
    final owner = await issuer.signIn('1234');
    final request = _ids.v4();
    // Deliberately discard both responses. Only one intended disable matches.
    await issuer.attestJobAtCutoff(
      owner: owner,
      jobId: included,
      disableRequest: request,
    );
    await issuer.attestJobAtCutoff(
      owner: owner,
      jobId: pending,
      disableRequest: _ids.v4(),
    );
    final before = await sqlSnapshot(f.aDb);
    await issuer.attestJobAtCutoff(
      owner: owner,
      jobId: included,
      disableRequest: request,
    );
    expect(await sqlSnapshot(f.aDb), before);
    await issuer.signOut();
    await f.closeIssuerAndCheckOwnerData();
    final reopened = AppDatabase.forTesting(
      NativeDatabase(File('${f.root.path}/a.sqlite')),
    );
    try {
      final installation = InstallationSecurity(
        store: f.aStore,
        namespace: f.a.namespace,
      );
      await installation.start(reopened);
      final fresh = CompanyEnrollment(installation: installation, db: reopened);
      final admin = await fresh.signIn('1234');
      expect(await sqlSnapshot(reopened), before);
      await expectLater(
        fresh.jobAuthorityReview(owner: admin, jobId: included),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      await fresh.disableRestrictedUser(
        owner: admin,
        userId: user,
        requestId: request,
      );
      final accepted = await fresh.jobAuthorityReview(
        owner: admin,
        jobId: included,
      );
      expect(accepted.status, JobReviewStatus.includedAtCutoff);
      expect(accepted.effectiveAuthorId, user);
      expect(accepted.decisions, hasLength(1));
      await expectLater(
        fresh.decideJobReview(
          owner: admin,
          jobId: included,
          action: JobReviewAction.adopt,
        ),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      final unresolved = await fresh.jobAuthorityReview(
        owner: admin,
        jobId: pending,
      );
      expect(unresolved.decisions, isEmpty);
      expect(unresolved.status, JobReviewStatus.authorityReview);
      expect(unresolved.effectiveAuthorId, isNull);
    } finally {
      await reopened.close();
    }
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('the same signed Creates and disable converge in both orders across cold replay', () async {
    final f = await JoinFixture.create(allowOwnerAdditions: true);
    final user = await _provision(f);
    final a = f.aEnrollment;
    await a.signInUser(user, '0123');
    final adopt = await disableJob(a, 'Reported for adoption');
    final refuse = await disableJob(a, 'Reported for refusal');
    final include = await disableJob(a, 'Explicitly included');
    final ids = [adopt, refuse, include];
    final originals = {
      for (final row in await f.aDb.select(f.aDb.companyJobs).get())
        if (ids.contains(row.jobId)) row.jobId: row,
    };
    final owner = await a.signIn('1234');
    // Choose a proof whose signature actually has a distinct URL-safe alias.
    late String request;
    late String cutoff;
    for (var attempt = 0; attempt < 16; attempt++) {
      request = _ids.v4();
      cutoff = await a.attestJobAtCutoff(
        owner: owner,
        jobId: include,
        disableRequest: request,
      );
      if (cutoff.contains(RegExp(r'[+/]'))) break;
    }
    final alias = cutoff.replaceAll('+', '-').replaceAll('/', '_');
    expect(alias, isNot(cutoff));
    expect(
      base64Decode(jsonDecode(alias)['signature'] as String),
      base64Decode(jsonDecode(cutoff)['signature'] as String),
    );
    final wrongDisable = await a.attestJobAtCutoff(
      owner: owner,
      jobId: include,
      disableRequest: _ids.v4(),
    );
    await a.disableRestrictedUser(
      owner: owner,
      userId: user,
      requestId: request,
    );
    final refused = throwsA(isA<CompanyBootstrapRefusal>());
    await expectLater(
      a.attestJobAtCutoff(owner: owner, jobId: adopt, disableRequest: request),
      refused,
    );

    // A admitted each original while active. B processes the same terminal
    // decision first via real sync. Transfer of reports remains domain-only.
    var interrupt = true;
    Future<void> deliver() async {
      final pair = await disableSync(f);
      final sync = await pair.a.syncNow();
      expect(sync.held, ids.length, reason: sync.message);
      final b = f.bEnrollment;
      final commands = CompanyJobCommands(enrollment: b);
      for (final id in ids) {
        final bytes = originals[id]!.operationBytes;
        final held = await commands.applyIncomingCreateOutcome(
          _bytes(bytes),
          ownerSession: b.currentSession!,
          availability: pair.ba,
        ) as HeldIncomingCreateJob;
        expect(held.operationCommitment, originals[id]!.operationCommitment);
        await expectLater(
          b.recordHeldJob(
            availability: pair.ba,
            held: held,
            operationBytes: '$bytes ',
          ),
          refused,
        );
        if (interrupt) {
          interrupt = false;
          final before = await sqlSnapshot(f.bDb);
          await f.bDb.customStatement("""
            CREATE TEMP TRIGGER review_interrupt BEFORE INSERT ON app_settings
            WHEN NEW.key GLOB 'company.job.review.report.v1.*'
            BEGIN SELECT RAISE(ABORT, 'report interrupted'); END
          """);
          await expectLater(
            b.recordHeldJob(
              availability: pair.ba,
              held: held,
              operationBytes: bytes,
            ),
            throwsA(
              predicate((e) => e.toString().contains('report interrupted')),
            ),
          );
          await f.bDb.customStatement('DROP TRIGGER review_interrupt');
          expect(await sqlSnapshot(f.bDb), before);

          // SQL accepted the legitimate pair but also introduced a row the
          // writer never authorized. Nothing may be sealed or left behind.
          final slot = companyCustodyNamespace(f.b.namespace);
          final revision = f.bStore.states[slot]!.revision;
          await f.bDb.customStatement("""
            CREATE TEMP TRIGGER review_extra AFTER INSERT ON app_settings
            WHEN NEW.key GLOB 'company.job.review.report.v1.*'
            BEGIN
              INSERT INTO app_settings (key, value)
              VALUES ('company.job.review.request.v1.unexpected', 'unexpected');
            END
          """);
          try {
            await expectLater(
              b.recordHeldJob(
                availability: pair.ba,
                held: held,
                operationBytes: bytes,
              ),
              refused,
            );
          } finally {
            await f.bDb.customStatement('DROP TRIGGER review_extra');
          }
          expect(await sqlSnapshot(f.bDb), before);
          expect(f.bStore.states[slot]!.revision, revision);
        }
        await b.recordHeldJob(
          availability: pair.ba,
          held: held,
          operationBytes: bytes,
        );
      }
      expect(
        (await f.bDb.select(f.bDb.companyJobs).get()).where(
          (r) => ids.contains(r.jobId),
        ),
        isEmpty,
      );
      expect(
        (await f.bDb.select(f.bDb.jobs).get()).where((r) => ids.contains(r.id)),
        isEmpty,
      );
    }

    Future<void> compare(
      String id,
      JobReviewStatus status,
      String? effective, {
      String? reason,
    }) async {
      final first = await a.jobAuthorityReview(owner: owner, jobId: id);
      final second = await f.bEnrollment.jobAuthorityReview(
        owner: f.bEnrollment.currentSession!,
        jobId: id,
      );
      expect(second.disablement, first.disablement);
      expect(second.decisions, first.decisions);
      for (final report in [first, second]) {
        expect(report.operationBytes, originals[id]!.operationBytes);
        expect(report.authorId, user);
        expect(report.deviceId, owner.identity.deviceId);
        expect(report.status, status);
        expect(report.effectiveAuthorId, effective);
        expect(report.reason, reason);
        expect(report.conflicted, isFalse);
      }
    }

    await deliver();
    for (final id in [adopt, refuse]) {
      await compare(id, JobReviewStatus.authorityReview, null);
    }
    expect(
      (await a.jobAuthorityReview(owner: owner, jobId: include)).status,
      JobReviewStatus.includedAtCutoff,
    );
    expect(
      (await f.bEnrollment.jobAuthorityReview(
        owner: f.bEnrollment.currentSession!,
        jobId: include,
      )).status,
      JobReviewStatus.authorityReview,
    );
    final attempts = (await f.bEnrollment.userLifecycleStatus(userId: user))!
        .attemptsRemaining;
    final beforeRestart = await sqlSnapshot(f.bDb);
    await f.reopenB();
    await f.bEnrollment.signIn('1234');
    for (final id in [adopt, refuse]) {
      await compare(id, JobReviewStatus.authorityReview, null);
    }
    await deliver();
    expect(await sqlSnapshot(f.bDb), beforeRestart);
    final b = f.bEnrollment;
    final rows = await _reviewRows(f.bDb);
    final report = rows.singleWhere(
      (r) => r.key == 'company.job.review.report.v1.$adopt',
    );
    final reservation = rows.singleWhere(
      (r) =>
          r.key.startsWith('company.job.review.request.v1.') &&
          r.value == adopt,
    );
    final slot = companyCustodyNamespace(f.b.namespace);
    final revision = f.bStore.states[slot]!.revision;
    final newJob = _ids.v4();
    final newRequest = _ids.v4();
    Future<void> reserveFresh() => f.bDb.transaction(
      () => b.requireUnreservedCreate(
        newJob,
        originals[adopt]!.originGeneration,
        newRequest,
      ),
    );
    await reserveFresh();
    for (final missing in [report, reservation, null]) {
      if (missing == null) {
        await _restoreReviewRows(f.bDb, const []);
      } else {
        expect(await f.bDb.delete(f.bDb.appSettings).delete(missing), 1);
      }
      final damaged = await _reviewRows(f.bDb);
      // Even a different report or an unrelated fresh identity must fail
      // while the authenticated ledger is incomplete.
      for (final id in [adopt, refuse]) {
        await expectLater(
          b.jobAuthorityReview(owner: b.currentSession!, jobId: id),
          refused,
        );
      }
      await expectLater(reserveFresh(), refused);
      expect(await _reviewRows(f.bDb), damaged);
      expect(f.bStore.states[slot]!.revision, revision);
      await _restoreReviewRows(f.bDb, rows);
      await compare(adopt, JobReviewStatus.authorityReview, null);
      await reserveFresh();
    }
    await f.bDb.settingsDao.setSetting('test.unrelated.setting', 'changed');
    await compare(refuse, JobReviewStatus.authorityReview, null);
    await reserveFresh();
    expect(await _reviewRows(f.bDb), rows);
    expect(f.bStore.states[slot]!.revision, revision);
    await expectLater(
      b.decideJobReview(
        owner: b.currentSession!,
        jobId: adopt,
        action: JobReviewAction.adopt,
      ),
      refused,
    );
    await expectLater(
      a.decideJobReview(
        owner: owner,
        jobId: refuse,
        action: JobReviewAction.refuse,
        reason: ' ',
      ),
      refused,
    );

    final beforeInvalid = await sqlSnapshot(f.bDb);
    final selected = b.currentSession!;
    await expectLater(
      CompanyJobCommands(enrollment: b).createJob(
        CreateJob(
          companyId: selected.identity.companyId,
          shopId: selected.identity.shopId,
          jobId: adopt,
          requestId: _ids.v4(),
          name: 'Different Job',
        ),
        ownerSession: selected,
      ),
      refused,
    );
    await expectLater(
      f.bDb.transaction(
        () => b.requireUnreservedCreate(
          _ids.v4(),
          originals[adopt]!.originGeneration,
          originals[adopt]!.requestId,
        ),
      ),
      refused,
    );
    final badSignature = jsonDecode(cutoff) as Map;
    badSignature['signature'] = base64Encode(List<int>.filled(64, 0));
    final forged = jsonDecode(cutoff) as Map;
    (forged['body'] as Map)['action'] = 'adopt';
    for (final proof in [
      wrongDisable,
      canonicalJoinTest(badSignature),
      '{',
      jsonEncode(forged),
      '{"createdAt":1}',
    ]) {
      await expectLater(
        b.acceptJobReviewProof(
          owner: b.currentSession!,
          jobId: include,
          proof: proof,
        ),
        refused,
      );
    }
    await expectLater(
      b.acceptJobReviewProof(
        owner: b.currentSession!,
        jobId: adopt,
        proof: cutoff,
      ),
      refused,
    );
    expect(await sqlSnapshot(f.bDb), beforeInvalid);

    final adoption = await a.decideJobReview(
      owner: owner,
      jobId: adopt,
      action: JobReviewAction.adopt,
    );
    const reason = 'Report does not match the work order';
    final refusal = await a.decideJobReview(
      owner: owner,
      jobId: refuse,
      action: JobReviewAction.refuse,
      reason: reason,
    );
    await expectLater(
      a.decideJobReview(
        owner: owner,
        jobId: adopt,
        action: JobReviewAction.refuse,
        reason: reason,
      ),
      refused,
    );
    await a.acceptJobReviewProof(owner: owner, jobId: include, proof: cutoff);

    Future<void> replayDecisions() async {
      final receiver = f.bEnrollment;
      for (final entry in {
        refuse: refusal,
        include: cutoff,
        adopt: adoption,
      }.entries) {
        await receiver.acceptJobReviewProof(
          owner: receiver.currentSession!,
          jobId: entry.key,
          proof: entry.value,
        );
      }
      final beforeAlias = await sqlSnapshot(f.bDb);
      await expectLater(
        receiver.acceptJobReviewProof(
          owner: receiver.currentSession!,
          jobId: include,
          proof: alias,
        ),
        refused,
      );
      expect(await sqlSnapshot(f.bDb), beforeAlias);
      await compare(adopt, JobReviewStatus.adopted, owner.identity.userId);
      await compare(refuse, JobReviewStatus.refused, null, reason: reason);
      await compare(include, JobReviewStatus.includedAtCutoff, user);
    }

    await replayDecisions();
    final decided = await sqlSnapshot(f.bDb);
    await f.reopenB();
    await f.bEnrollment.signIn('1234');
    await compare(adopt, JobReviewStatus.adopted, owner.identity.userId);
    await compare(refuse, JobReviewStatus.refused, null, reason: reason);
    await compare(include, JobReviewStatus.includedAtCutoff, user);
    await deliver();
    await replayDecisions();
    expect(await sqlSnapshot(f.bDb), decided);
    expect(
      (await f.bEnrollment.userLifecycleStatus(userId: user))!
          .attemptsRemaining,
      attempts,
    );
    expect(
      await f.aDb.select(f.aDb.companyJobs).get(),
      containsAll(originals.values),
    );
  }, timeout: const Timeout(Duration(minutes: 5)));

  test('prior incoming admission and conflicting signed decisions remain historical on both peers', () async {
    final f = await JoinFixture.create(allowOwnerAdditions: true);
    final user = await _provision(f);
    final a = f.aEnrollment;
    await f.bEnrollment.signInUser(user, '0123');
    final job = await disableJob(f.bEnrollment, 'Acknowledged report');
    await f.bEnrollment.signIn('1234');
    final pair = await disableSync(f);
    expect((await pair.b.syncNow()).complete, isTrue);
    final admitted = (await f.aDb.select(f.aDb.companyJobs).get()).singleWhere(
      (r) => r.jobId == job,
    );
    expect(admitted.outgoing, isFalse);
    final request = _ids.v4();
    final slot = companyCustodyNamespace(f.a.namespace);
    final initialCustody = f.aStore.states[slot]!;
    final initialRows = await _reviewRows(f.aDb);
    final inclusion = await a.attestJobAtCutoff(
      owner: f.owner,
      jobId: job,
      disableRequest: request,
    );
    await a.disableRestrictedUser(
      owner: f.owner,
      userId: user,
      requestId: request,
    );
    Future<JobAuthorityReview> read() =>
        a.jobAuthorityReview(owner: f.owner, jobId: job);
    expect((await read()).status, JobReviewStatus.includedAtCutoff);
    final includedCustody = f.aStore.states[slot]!;
    final includedRows = await _reviewRows(f.aDb);
    final pending = includedRows.singleWhere((r) => r.value == inclusion);
    const headKey = 'company.job.review.head.v1';
    final head = includedRows.singleWhere((r) => r.key == headKey);
    for (final invalid in <Object>['a' * 8192, _bytes(head.value)]) {
      await f.aDb.customStatement(
        'UPDATE app_settings SET value = ? WHERE key = ?',
        [invalid, headKey],
      );
      await expectLater(read(), throwsA(isA<CompanyBootstrapRefusal>()));
      expect(f.aStore.states[slot]!.revision, includedCustody.revision);
      await f.aDb.settingsDao.setSetting(headKey, head.value);
    }
    expect((await read()).status, JobReviewStatus.includedAtCutoff);
    // Losing the only inclusion must not let the Owner sign a competing action.
    expect(await f.aDb.delete(f.aDb.appSettings).delete(pending), 1);
    await _expectReviewHeld(a, job);
    expect(f.aStore.states[slot]!.revision, includedCustody.revision);
    await f.aDb.into(f.aDb.appSettings).insert(pending);
    expect((await read()).status, JobReviewStatus.includedAtCutoff);

    // Model a second branch from the same pre-inclusion state. Rewind both
    // test witnesses together only after proving the rest of custody, including
    // attempts, is unchanged. The signed disable stays in its own user slot.
    final original = jsonDecode(utf8.decode(initialCustody.bytes)) as Map;
    final included = jsonDecode(utf8.decode(includedCustody.bytes)) as Map;
    expect(included.remove('jobReview'), isNotNull);
    original.remove('jobReview');
    expect(canonicalJoinTest(included) == canonicalJoinTest(original), isTrue);
    await _restoreReviewRows(f.aDb, initialRows);
    f.aStore.states[slot] = initialCustody;
    final next = await disableSync(f);
    await next.a.syncNow();
    expect(
      (await f.bEnrollment.userLifecycleStatus(userId: user))!.disabled,
      isTrue,
    );
    final received = await a.jobAuthorityReview(owner: f.owner, jobId: job);
    expect(received.status, JobReviewStatus.authorityReview);
    expect(received.operationBytes, admitted.operationBytes);
    // The other branch's proof is delivered after a competing decision on A,
    // before that decision on B. Neither arrival order wins a conflict.
    final decision = await a.decideJobReview(
      owner: f.owner,
      jobId: job,
      action: JobReviewAction.refuse,
      reason: 'Conflicting order',
    );
    final b = f.bEnrollment;
    expect((await read()).status, JobReviewStatus.refused);
    final refusedRows = await _reviewRows(f.aDb);
    final refusedCustody = f.aStore.states[slot]!;
    await a.acceptJobReviewProof(owner: f.owner, jobId: job, proof: inclusion);
    for (final proof in [inclusion, decision, inclusion, decision]) {
      await b.acceptJobReviewProof(
        owner: b.currentSession!,
        jobId: job,
        proof: proof,
      );
    }
    Future<void> check(CompanyEnrollment e) async {
      final review = await e.jobAuthorityReview(
        owner: e.currentSession!,
        jobId: job,
      );
      expect(review.decisions, unorderedEquals([decision, inclusion]));
      expect(review.conflicted, isTrue);
      expect(review.status, JobReviewStatus.authorityReview);
      expect(review.effectiveAuthorId, isNull);
      expect(review.operationBytes, admitted.operationBytes);
    }

    await check(a);
    await check(b);
    final conflictRows = await _reviewRows(f.aDb);
    final conflictCustody = f.aStore.states[slot]!;
    expect(conflictCustody.revision, isNot(refusedCustody.revision));
    // Both earlier witnesses are authentic. Neither can stand in for the
    // current witness on its own, even if all retained signatures are valid.
    await _restoreReviewRows(f.aDb, refusedRows);
    await _expectReviewHeld(a, job);
    expect(f.aStore.states[slot]!.revision, conflictCustody.revision);
    await _restoreReviewRows(f.aDb, conflictRows);
    await check(a);
    f.aStore.states[slot] = refusedCustody;
    await _expectReviewHeld(a, job);
    expect(f.aStore.states[slot]!.revision, refusedCustody.revision);
    f.aStore.states[slot] = conflictCustody;
    await check(a);
    await f.reopenB();
    await f.bEnrollment.signIn('1234');
    await check(f.bEnrollment);
    expect(await f.aDb.select(f.aDb.companyJobs).get(), contains(admitted));
    await a.signOut();
    await f.closeIssuerAndCheckOwnerData();
    final reopened = AppDatabase.forTesting(
      NativeDatabase(File('${f.root.path}/a.sqlite')),
    );
    try {
      final installation = InstallationSecurity(
        store: f.aStore,
        namespace: f.a.namespace,
      );
      await installation.start(reopened);
      final fresh = CompanyEnrollment(installation: installation, db: reopened);
      await fresh.signIn('1234');
      await check(fresh);
      // Remove only the refusal after restart. The surviving inclusion would
      // otherwise confer a positive outcome on an unresolved conflict.
      final refusal = conflictRows.singleWhere((r) => r.value == decision);
      expect(await reopened.delete(reopened.appSettings).delete(refusal), 1);
      await _expectReviewHeld(fresh, job);
      await reopened.into(reopened.appSettings).insert(refusal);
      await check(fresh);
      for (final proof in [inclusion, decision]) {
        await fresh.acceptJobReviewProof(
          owner: fresh.currentSession!,
          jobId: job,
          proof: proof,
        );
      }
      expect(await _reviewRows(reopened), conflictRows);
      await check(fresh);
      expect(
        await reopened.select(reopened.companyJobs).get(),
        contains(admitted),
      );
    } finally {
      await reopened.close();
    }
  }, timeout: const Timeout(Duration(minutes: 3)));

  test('a terminal certificate holds its exact active predecessor after PIN replacement', () async {
    final f = await JoinFixture.create(allowOwnerAdditions: true);
    final user = await _provision(f);
    await f.aEnrollment.resetRestrictedUserPin(
      owner: f.owner,
      userId: user,
      requestId: _ids.v4(),
      expectedCredentialVersion: 1,
      pin: '4567',
    );
    final initial = await disableSync(f);
    expect((await initial.a.syncNow()).complete, isTrue);
    await f.bEnrollment.signInUser(user, '4567');
    final id = await disableJob(f.bEnrollment, 'Reported before disable');
    final row = (await f.bDb.select(f.bDb.companyJobs).get()).singleWhere(
      (row) => row.jobId == id,
    );
    await f.bEnrollment.signIn('1234');
    await f.aEnrollment.disableRestrictedUser(
      owner: f.owner,
      userId: user,
      requestId: _ids.v4(),
    );
    final pair = await disableSync(f);
    expect((await pair.a.syncNow()).held, 1);
    final before = await sqlSnapshot(f.aDb);
    final commands = CompanyJobCommands(enrollment: f.aEnrollment);
    Future<IncomingCreateJobOutcome> receive(String operation) =>
        commands.applyIncomingCreateOutcome(
          _bytes(operation),
          ownerSession: f.owner,
          availability: pair.aa,
        );
    final held = await receive(row.operationBytes) as HeldIncomingCreateJob;
    expect(held.jobId, id);
    expect(held.userId, user);
    expect(held.operationCommitment, row.operationCommitment);
    final bad = jsonDecode(row.operationBytes) as Map;
    (bad['authorization'] as Map)['signature'] = bad['signature'];
    await expectLater(receive(jsonEncode(bad)), throwsA(isA<JobLineRefusal>()));
    expect(await sqlSnapshot(f.aDb), before);

    final a = f.aEnrollment;
    await expectLater(
      a.recordHeldJob(
        availability: initial.aa,
        held: held,
        operationBytes: row.operationBytes,
      ),
      throwsA(isA<CompanyBootstrapRefusal>()),
    );
    await a.recordHeldJob(
      availability: pair.aa,
      held: held,
      operationBytes: row.operationBytes,
    );
    final review = await a.jobAuthorityReview(owner: f.owner, jobId: id);
    expect(review.status, JobReviewStatus.authorityReview);
    expect(review.operationBytes, row.operationBytes);
    final key = 'company.job.review.report.v1.$id';
    final saved = (await f.aDb.settingsDao.getSetting(key))!;
    final corrupt = jsonDecode(saved) as Map;
    corrupt['bytes'] = '${row.operationBytes} ';
    await f.aDb.settingsDao.setSetting(key, canonicalJoinTest(corrupt));
    final corrupted = await sqlSnapshot(f.aDb);
    final denied = throwsA(isA<CompanyBootstrapRefusal>());
    await expectLater(a.jobAuthorityReview(owner: f.owner, jobId: id), denied);
    await expectLater(
      a.decideJobReview(
        owner: f.owner,
        jobId: id,
        action: JobReviewAction.adopt,
      ),
      denied,
    );
    expect(await sqlSnapshot(f.aDb), corrupted);
    await f.aDb.settingsDao.setSetting(key, saved);
    await f.aDb
        .into(f.aDb.jobs)
        .insert(
          (await f.bDb.select(f.bDb.jobs).get()).singleWhere((r) => r.id == id),
        );
    await expectLater(a.jobAuthorityReview(owner: f.owner, jobId: id), denied);
  }, timeout: const Timeout(Duration(minutes: 3)));
}
