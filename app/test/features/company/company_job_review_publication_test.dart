import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sqlite3/sqlite3.dart'
    show OpenMode, SqlError, SqlExtendedError, sqlite3;
import 'package:uuid/uuid.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/company/company_bootstrap.dart'
    show CompanyBootstrapRefusal;
import 'package:wired_parts/features/installation/installation_security.dart';

import 'company_join_test.dart'
    show
        JoinFixture,
        expectJoinProtectedUnchanged,
        signInJoinOwner,
        sqlSnapshot;
import 'company_user_disable_domain_test.dart' show disableJob;

const _ids = Uuid();

Future<String> _signInReporter(JoinFixture f) async {
  final pin = Random.secure().nextInt(10000).toString().padLeft(4, '0');
  final author = await f.aEnrollment.createRestrictedUser(
    owner: f.owner,
    requestId: _ids.v4(),
    name: 'Reporter',
    pin: pin,
  );
  await f.aEnrollment.signInUser(author.userId, pin);
  return author.userId;
}

String? _head(JoinFixture f) {
  final slot = companyCustodyNamespace(f.a.namespace);
  return (jsonDecode(utf8.decode(f.aStore.states[slot]!.bytes))
          as Map)['jobReview']
      as String?;
}

Future<CompanyEnrollment> _reopen(JoinFixture f) async {
  await f.aEnrollment.signOut();
  await f.closeIssuerAndCheckOwnerData();
  final db = AppDatabase.forTesting(
    NativeDatabase(File('${f.root.path}/a.sqlite')),
  );
  addTearDown(db.close);
  final installation = InstallationSecurity(
    store: f.aStore,
    namespace: f.a.namespace,
  );
  await installation.start(db);
  final reopened = CompanyEnrollment(installation: installation, db: db);
  await signInJoinOwner(reopened);
  return reopened;
}

void main() {
  test('cutoff publication rolls back a refused write and confirms a lost reply exactly once after restart', () async {
    final f = await JoinFixture.create(allowOwnerAdditions: true);
    final issuer = f.aEnrollment;
    final user = await _signInReporter(f);
    final job = await disableJob(issuer, 'Publication interruption');
    await signInJoinOwner(issuer);
    final request = _ids.v4();
    Future<String> publish(CompanyEnrollment enrollment) =>
        enrollment.attestJobAtCutoff(
          owner: enrollment.currentSession!,
          jobId: job,
          disableRequest: request,
        );

    final store = f.aStore;
    final original = await sqlSnapshot(f.aDb);
    final initial = Map.of(store.states);
    expect(_head(f), isNull);

    final slot = companyCustodyNamespace(f.a.namespace);
    final refusal = StateError('Publication refused before storage');
    store.beforeWrite = (namespace) {
      if (namespace != slot) return;
      store.beforeWrite = null;
      throw refusal;
    };
    await expectLater(publish(issuer), throwsA(same(refusal)));
    expect(store.beforeWrite, isNull);
    expectJoinProtectedUnchanged(store, initial);
    expect(await sqlSnapshot(f.aDb), original);

    store.afterWrite = (namespace) {
      if (namespace != slot) return;
      store.afterWrite = null;
      throw StateError('Lost the protected publication reply');
    };
    final proof = await publish(issuer);
    expect(store.afterWrite, isNull);
    final committed = _head(f);
    expect(committed, isNotNull);
    final evidence = await sqlSnapshot(f.aDb);
    final saved = await f.aDb
        .customSelect(
          "SELECT value FROM app_settings WHERE key GLOB 'company.job.review.inclusion.v1.*'",
        )
        .getSingle();
    expect(saved.read<String>('value') == proof, isTrue);
    final reopened = await _reopen(f);
    final db = reopened.db;
    final owner = reopened.currentSession!;
    expect(_head(f) == committed, isTrue);
    expect(await sqlSnapshot(db), evidence);
    final reopenedState = Map.of(store.states);
    expect(await publish(reopened) == proof, isTrue);
    expectJoinProtectedUnchanged(store, reopenedState);
    expect(await sqlSnapshot(db), evidence);

    await reopened.disableRestrictedUser(
      owner: owner,
      userId: user,
      requestId: request,
    );
    final review = await reopened.jobAuthorityReview(owner: owner, jobId: job);
    expect(review.status, JobReviewStatus.includedAtCutoff);
    expect(review.effectiveAuthorId, user);
    expect(review.decisions.single == proof, isTrue);
  }, timeout: const Timeout(Duration(minutes: 2)));

  test(
    'cutoff confirmation excludes a rival writer after publication commits',
    () async {
      final f = await JoinFixture.create(allowOwnerAdditions: true);
      final issuer = f.aEnrollment;
      await _signInReporter(f);
      final job = await disableJob(issuer, 'Confirmation boundary');
      final owner = await signInJoinOwner(issuer);
      final slot = companyCustodyNamespace(f.a.namespace);
      expect(_head(f), isNull);
      final rival = sqlite3.open(
        '${f.root.path}/a.sqlite',
        mode: OpenMode.readWrite,
      );
      addTearDown(rival.dispose);
      rival.execute('PRAGMA busy_timeout = 0');
      int? tryWriter() {
        try {
          rival.execute('BEGIN IMMEDIATE');
        } on SqliteException catch (error) {
          return error.resultCode;
        }
        rival.execute('ROLLBACK');
        return null;
      }

      expect(tryWriter(), isNull);
      final results = <int?>[];
      f.aStore.beforeRead = (namespace) {
        if (namespace != slot || !f.aDb.hasCallerTransaction) return null;
        final published = _head(f);
        if (published == null) return null;
        f.aStore.beforeRead = null;
        // A second connection must already see the new SQL head. Otherwise
        // the initial publication's writer could give a false positive.
        final row = rival
            .select(
              "SELECT value FROM app_settings WHERE key = 'company.job.review.head.v1'",
            )
            .single;
        expect(row['value'] == published, isTrue);
        results.add(tryWriter());
        return null;
      };
      try {
        await issuer.attestJobAtCutoff(
          owner: owner,
          jobId: job,
          disableRequest: _ids.v4(),
        );
      } finally {
        f.aStore.beforeRead = null;
      }
      expect(results, [SqlError.SQLITE_BUSY]);
      expect(tryWriter(), isNull);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  test(
    'a deferred commit failure holds the mismatched review after cold sign-in',
    () async {
      final f = await JoinFixture.create(allowOwnerAdditions: true);
      final issuer = f.aEnrollment;
      final user = await _signInReporter(f);
      final included = await disableJob(issuer, 'Prior publication');
      final job = await disableJob(issuer, 'Decision pending');
      final owner = await signInJoinOwner(issuer);
      final request = _ids.v4();
      await issuer.attestJobAtCutoff(
        owner: owner,
        jobId: included,
        disableRequest: request,
      );
      await issuer.disableRestrictedUser(
        owner: owner,
        userId: user,
        requestId: request,
      );
      final pending = await issuer.jobAuthorityReview(owner: owner, jobId: job);
      expect(pending.status, JobReviewStatus.authorityReview);
      final previous = _head(f);
      expect(previous, isNotNull);
      final db = f.aDb;
      final original = await sqlSnapshot(db);

      // The deferred reference is valid until COMMIT. It lets the real
      // protected write finish before SQLite rejects the decision transaction.
      await db.customStatement('PRAGMA foreign_keys = ON');
      final keys = await db.customSelect('PRAGMA foreign_keys').getSingle();
      expect(keys.read<int>('foreign_keys'), 1);
      await db.customStatement(
        'CREATE TEMP TABLE review_parent(id INTEGER PRIMARY KEY)',
      );
      await db.customStatement('''
        CREATE TEMP TABLE review_child(
          id INTEGER REFERENCES review_parent(id) DEFERRABLE INITIALLY DEFERRED
        )
      ''');
      await db.customStatement('''
        CREATE TEMP TRIGGER reject_review_commit AFTER INSERT ON main.app_settings
        WHEN NEW.key GLOB 'company.job.review.decision.v1.*'
        BEGIN
          INSERT INTO review_child(id) VALUES (1);
        END
      ''');
      Future<String> decide(CompanyEnrollment enrollment) =>
          enrollment.decideJobReview(
            owner: enrollment.currentSession!,
            jobId: job,
            action: JobReviewAction.adopt,
          );
      await expectLater(
        decide(issuer),
        throwsA(
          isA<SqliteException>().having(
            (e) => e.extendedResultCode,
            'deferred foreign key',
            SqlExtendedError.SQLITE_CONSTRAINT_FOREIGNKEY,
          ),
        ),
      );
      final advanced = _head(f);
      expect(advanced, isNotNull);
      expect(advanced != previous, isTrue);
      expect(await sqlSnapshot(db), original);

      // Closing the original connection also discards the temporary trigger.
      final fresh = await _reopen(f);
      expect(_head(f) == advanced, isTrue);
      expect(await sqlSnapshot(fresh.db), original);
      final afterLogin = Map.of(f.aStore.states);
      final held = throwsA(isA<CompanyBootstrapRefusal>());
      await expectLater(
        fresh.jobAuthorityReview(owner: fresh.currentSession!, jobId: job),
        held,
      );
      await expectLater(decide(fresh), held);
      await expectLater(disableJob(fresh, 'Unverified reservations'), held);
      expectJoinProtectedUnchanged(f.aStore, afterLogin);
      expect(await sqlSnapshot(fresh.db), original);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}
