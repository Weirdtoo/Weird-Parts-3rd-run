import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';
import 'package:wired_parts/features/company/company_bootstrap.dart';
import 'package:wired_parts/features/company/company_jobs_panel.dart';
import 'package:wired_parts/features/installation/installation_security.dart';
import 'package:wired_parts/features/job_line_commands/job_line_commands.dart';

import 'company_job_details_test.dart' show details;
import 'company_job_lifecycle_test.dart' show lifecycle;
import 'company_job_name_test.dart' show NameFixture;
import 'company_jobs_widget_test.dart' show waitForWidget;

Future<CompanySession> selectReader(
  NameFixture f, {
  CompanyEnrollment? client,
}) async {
  final pin = Random.secure().nextInt(10000).toString().padLeft(4, '0');
  final receipt = await f.enrollment.createRestrictedUser(
    owner: f.owner,
    requestId: const Uuid().v4(),
    name: 'Summary reader',
    pin: pin,
  );
  final reader = await (client ?? f.enrollment).signInUser(receipt.userId, pin);
  expect(reader, isA<RestrictedUserSession>());
  return reader;
}

void main() {
  test('restricted Job read withholds both Owner note alternatives', () async {
    final f = await NameFixture.create();
    addTearDown(f.close);
    final commands = f.commands;
    for (final value in ['First note', 'Second note']) {
      await commands.patchJobDetails(
        details(f, JobDetailsPatch(notes: SetField(value))),
        ownerSession: f.owner,
      );
    }

    Future<void> expectOwnerNotes() async {
      final job = (await f.commands.listJobViews(ownerSession: f.owner)).single;
      expect(job.details.notes.hasConflict, isTrue);
      expect(
        job.details.notes.candidates.map((c) => c.value),
        unorderedEquals(['First note', 'Second note']),
      );
    }

    await expectOwnerNotes();
    final reader = await selectReader(f);
    final before = await f.db.select(f.db.companyJobDetails).get();
    final originals = await f.db.select(f.db.companyJobs).get();
    expect(await commands.listJobSummaries(session: reader), [
      (id: f.createCommand.jobId, displayName: 'Baseline'),
    ]);
    await expectLater(
      commands.listJobViews(ownerSession: reader),
      throwsA(isA<JobLineRefusal>()),
    );
    for (final read in [
      commands.listJobs,
      commands.syncHoldings,
      commands.nameSyncHoldings,
      commands.detailsSyncHoldings,
      commands.lifecycleSyncHoldings,
    ]) {
      await expectLater(
        read(ownerSession: reader),
        throwsA(isA<JobLineRefusal>()),
      );
    }
    expect(await f.db.select(f.db.companyJobs).get(), originals);
    expect(await f.db.select(f.db.companyJobDetails).get(), before);
    await f.reopen();
    await expectOwnerNotes();
    expect(await f.db.select(f.db.companyJobDetails).get(), before);
  });

  test('summary uses the agreed name and omits deleted Jobs', () async {
    final f = await NameFixture.create();
    addTearDown(f.close);
    final client = CompanyEnrollment(installation: f.security, db: f.db);
    final reader = await selectReader(f, client: client);
    final lists = CompanyJobCommands(enrollment: client);
    for (final name in ['First edit', 'Other edit']) {
      await f.commands.renameJob(f.rename(name), ownerSession: f.owner);
    }
    final job = (await f.commands.listJobViews(ownerSession: f.owner)).single;
    expect(job.hasConflict, isTrue);
    expect(await lists.listJobSummaries(session: reader), [
      (id: f.createCommand.jobId, displayName: 'Baseline'),
    ]);
    await f.commands.setJobLifecycle(lifecycle(f, job), ownerSession: f.owner);
    expect(await lists.listJobSummaries(session: reader), isEmpty);
    final history = await f.commands.listJobViews(ownerSession: f.owner);
    expect(history.single.lifecycle.state, CompanyJobLifecycleState.deleted);
  });

  test('sign-out after a verified list prevents result disclosure', () async {
    final f = await NameFixture.create();
    addTearDown(f.close);
    late Future<void> drained;
    final commands = CompanyJobCommands(
      enrollment: f.enrollment,
      beforeReadReturn: () async {
        // Revocation is immediate. Sign-out waits for the active read to finish.
        drained = f.enrollment.signOut();
      },
    );
    await expectLater(
      commands.listJobSummaries(session: f.owner),
      throwsA(isA<CompanyBootstrapRefusal>()),
    );
    await drained;
    expect(f.owner.isValid, isFalse);
  });

  test(
    'disablement between reading and returning invalidates the reader',
    () async {
      final f = await NameFixture.create();
      addTearDown(f.close);
      final client = CompanyEnrollment(installation: f.security, db: f.db);
      final reader = await selectReader(f, client: client);
      final rows = await f.db.select(f.db.companyJobs).get();
      var disabled = false;
      final commands = CompanyJobCommands(
        enrollment: client,
        beforeReadReturn: () async {
          final receipt = await f.enrollment.disableRestrictedUser(
            owner: f.owner,
            userId: reader.identity.userId,
            requestId: const Uuid().v4(),
          );
          disabled = receipt.proofBytes.isNotEmpty;
        },
      );
      await expectLater(
        commands.listJobSummaries(session: reader),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      expect(disabled, isTrue);
      expect(reader.isValid, isFalse);
      expect(await f.db.select(f.db.companyJobs).get(), rows);
      final current = await f.commands.listJobViews(ownerSession: f.owner);
      expect(current.single.baseJob.id, f.createCommand.jobId);
    },
  );

  test('a different installation and a replaced session cannot read', () async {
    final a = await NameFixture.create();
    addTearDown(a.close);
    final b = await NameFixture.create();
    addTearDown(b.close);
    await expectLater(
      b.commands.listJobSummaries(session: a.owner),
      throwsA(isA<CompanyBootstrapRefusal>()),
    );
    final old = a.owner;
    await selectReader(a);
    await expectLater(
      a.commands.listJobSummaries(session: old),
      throwsA(isA<StateError>()),
    );
  });

  testWidgets(
    'restricted panel lists the Job without exposing conflict details',
    (tester) async {
      final f = (await tester.runAsync(NameFixture.create))!;
      addTearDown(f.close);
      await tester.runAsync(() async {
        for (final value in ['Private A', 'Private B']) {
          await f.commands.patchJobDetails(
            details(f, JobDetailsPatch(notes: SetField(value))),
            ownerSession: f.owner,
          );
        }
      });
      Widget page(CompanySession viewer) => MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: CompanyJobsPanel(
              key: const ValueKey('same-panel'),
              commands: f.commands,
              owner: viewer,
            ),
          ),
        ),
      );
      final detailPanel = find.byKey(
        Key('company-job-details-${f.createCommand.jobId}'),
      );
      await tester.pumpWidget(page(f.owner));
      await waitForWidget(tester, detailPanel);
      expect(detailPanel, findsOneWidget);
      final reader = (await tester.runAsync(() => selectReader(f)))!;
      await tester.pumpWidget(page(reader));
      expect(detailPanel, findsNothing);
      await waitForWidget(tester, find.text('Baseline'));
      expect(detailPanel, findsNothing);
      expect(find.text('Baseline'), findsOneWidget);
      expect(find.byKey(const Key('company-create-job')), findsOneWidget);
      expect(find.textContaining('Private'), findsNothing);
      expect(find.textContaining('Operation:'), findsNothing);
      expect(find.text('Delete Job'), findsNothing);
      expect(find.text('Edit name'), findsNothing);
      await tester.pumpWidget(const SizedBox());
    },
  );
}
