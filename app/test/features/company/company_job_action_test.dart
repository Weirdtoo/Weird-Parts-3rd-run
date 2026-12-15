import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';
import 'package:wired_parts/features/company/company_bootstrap.dart';
import 'package:wired_parts/features/installation/installation_security.dart';
import 'package:wired_parts/features/job_line_commands/job_line_commands.dart';

import 'company_job_details_test.dart' show details;
import 'company_job_lifecycle_test.dart' show lifecycle;
import 'company_job_name_test.dart' show NameFixture;
import 'company_job_read_test.dart' show selectReader;
import 'company_join_test.dart' show sqlSnapshot;

enum _Edit { rename, details, delete }

enum _Interruption { signOutBefore, signOutAfter, newerPermissionAfter }

void main() {
  test(
    'Job actions follow the selected user and cannot outlive sign-in',
    () async {
      final f = await NameFixture.create();
      addTearDown(f.close);
      final e = f.enrollment;
      final owner = f.owner;
      expect(await e.jobActions(owner), CompanyJobAction.values.toSet());
      final reader = await selectReader(f);
      expect(await e.jobActions(reader), {
        CompanyJobAction.readSummary,
        CompanyJobAction.create,
      });
      await expectLater(
        e.jobActions(owner),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
      final before = await sqlSnapshot(f.db);
      for (final action in [
        CompanyJobAction.readHistory,
        CompanyJobAction.rename,
        CompanyJobAction.editDetails,
        CompanyJobAction.manageLifecycle,
      ]) {
        await expectLater(
          e.requireJobAction(reader, action),
          throwsA(isA<JobLineRefusal>()),
        );
      }
      expect(await f.commands.canEditJobDetails(reader), isFalse);
      expect(await f.commands.canRenameJobs(reader), isFalse);
      expect(await sqlSnapshot(f.db), before);
      await e.signOut();
      await expectLater(
        e.jobActions(reader),
        throwsA(isA<CompanyBootstrapRefusal>()),
      );
    },
  );

  for (final edit in _Edit.values) {
    for (final interruption in _Interruption.values) {
      test('${edit.name} · ${interruption.name} never releases a stale receipt', () async {
        final f = await NameFixture.create();
        addTearDown(f.close);
        final view = (await f.commands.listJobViews(ownerSession: f.owner))
            .single;
        final rename = f.rename('Renamed');
        final patch = details(
          f,
          const JobDetailsPatch(notes: SetField('Owner note')),
        );
        final deletion = lifecycle(f, view);

        Future<String> submit(CompanyJobCommands commands) async =>
            switch (edit) {
              _Edit.rename => (await commands.renameJob(
                rename,
                ownerSession: f.owner,
              )).bytes,
              _Edit.details => (await commands.patchJobDetails(
                patch,
                ownerSession: f.owner,
              )).bytes,
              _Edit.delete => (await commands.setJobLifecycle(
                deletion,
                ownerSession: f.owner,
              )).bytes,
            };

        final table = switch (edit) {
          _Edit.rename => f.db.companyJobNames.actualTableName,
          _Edit.details => f.db.companyJobDetails.actualTableName,
          _Edit.delete => f.db.companyJobLifecycles.actualTableName,
        };
        Future<String> savedReceipt() async {
          final row = await f.db
              .customSelect(
                'SELECT operation_bytes, audit_bytes, receipt_bytes, outgoing FROM "$table"',
              )
              .getSingle();
          final op = jsonDecode(row.read<String>('operation_bytes')) as Map;
          final audit = jsonDecode(row.read<String>('audit_bytes')) as Map;
          expect(op['signature'], isNotEmpty);
          expect(op['body']['user'], f.owner.identity.userId);
          expect(op['body']['device'], f.owner.identity.deviceId);
          expect(audit['originalUser'], f.owner.identity.userId);
          expect(audit['originalDevice'], f.owner.identity.deviceId);
          expect(row.read<int>('outgoing'), 1);
          return row.read<String>('receipt_bytes');
        }

        final before = await sqlSnapshot(f.db);
        Future<void>? draining;
        var interrupted = false;
        Future<void> interrupt() async {
          interrupted = true;
          if (interruption == _Interruption.newerPermissionAfter) {
            // Finish the durable intent before learning a newer permission.
            await f.security.reconcile(f.db);
            final state = f.store.states[f.security.namespace]!;
            final raw = jsonDecode(utf8.decode(state.bytes)) as Map;
            (raw['floors'] as Map)['permission.${f.owner.identity.userId}'] = 2;
            f.store.states[f.security.namespace] = ProtectedInstallationState(
              const Uuid().v4(),
              Uint8List.fromList(utf8.encode(jsonEncode(raw))),
            );
          } else {
            draining = f.enrollment.signOut();
            expect(f.owner.isValid, isFalse);
          }
        }

        final early = interruption == _Interruption.signOutBefore;
        final commands = CompanyJobCommands(
          enrollment: f.enrollment,
          beforeCommit: early ? interrupt : null,
          afterCommit: early ? null : interrupt,
        );
        try {
          await expectLater(
            submit(commands),
            throwsA(
              isA<StateError>().having(
                (e) => e.message,
                'reason',
                interruption == _Interruption.newerPermissionAfter
                    ? 'Local administrator authority changed'
                    : 'Local company session is unavailable',
              ),
            ),
          );
        } finally {
          await draining;
        }
        expect(interrupted, isTrue);
        if (early) {
          expect(await sqlSnapshot(f.db), before);
          return;
        }

        final saved = await savedReceipt();
        final committed = await sqlSnapshot(f.db);
        await expectLater(
          submit(f.commands),
          throwsA(anyOf(isA<StateError>(), isA<CompanyBootstrapRefusal>())),
        );
        expect(await sqlSnapshot(f.db), committed);
        if (interruption == _Interruption.newerPermissionAfter) {
          expect(
            f
                .security
                .knownSecurityFloors['permission.${f.owner.identity.userId}'],
            2,
          );
          return;
        }
        await f.reopen();
        expect(await submit(f.commands), saved);
        expect(await savedReceipt(), saved);
      });
    }
  }
}
