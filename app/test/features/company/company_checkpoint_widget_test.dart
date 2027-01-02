import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart' as hashes;
import 'package:drift/native.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:uuid/uuid.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/company/company_gate.dart';
import 'package:wired_parts/features/installation/installation_security.dart';

import 'company_job_test_support.dart' show JobTestStore;
import 'company_jobs_widget_test.dart' show waitForWidget;

void main() {
  testWidgets(
    'Only the authority Owner can refresh and read the package reference',
    (tester) async {
      final root = Directory.systemTemp.createTempSync('checkpoint-gate-');
      final db = AppDatabase.forTesting(
        NativeDatabase(File('${root.path}/shop.sqlite')),
      );
      addTearDown(() async {
        await db.close();
        root.deleteSync(recursive: true);
      });
      final installation = InstallationSecurity(
        store: JobTestStore(),
        namespace: 'synthetic.checkpoint-gate',
      );
      final original = File('${root.path}/original.wpca');
      final replacement = File('${root.path}/replacement.wpca');
      String pin() => Random.secure().nextInt(10000).toString().padLeft(4, '0');
      final ownerPin = pin();
      final readerPin = pin();
      final current = const Uuid().v4();
      final next = const Uuid().v4();
      await tester.runAsync(() async {
        await installation.start(db);
        final enrollment = CompanyEnrollment(
          installation: installation,
          db: db,
        );
        await enrollment.create(
          companyName: 'Checkpoint fixture',
          policy: CompanyContinuityPolicy.localContinuity,
          pin: ownerPin,
          recoveryPassphrase: current,
          recoveryFile: original,
        );
        await enrollment.createRestrictedUser(
          owner: await enrollment.signIn(ownerPin),
          requestId: const Uuid().v4(),
          name: 'Reader',
          pin: readerPin,
        );
        await enrollment.signOut();
      });

      Finder field(String name) => find.byKey(Key(name));
      Future<void> tap(String name) async {
        final button = field(name);
        await waitForWidget(tester, button);
        await tester.ensureVisible(button);
        await tester.pump();
        expect(button.hitTestable(), findsOneWidget);
        await tester.runAsync(() => tester.tap(button));
        await tester.pump();
      }

      Future<void> login(String value) async {
        await waitForWidget(tester, field('company-signin-pin'));
        await tester.enterText(field('company-signin-pin'), value);
        await tap('company-signin');
        await waitForWidget(tester, field('company-offline-authority'));
        await waitForWidget(tester, field('company-job-name'));
      }

      String digest(File file) =>
          hashes.sha256.convert(file.readAsBytesSync()).toString();
      String? displayed() =>
          tester.widget<SelectableText>(field('checkpoint-reference')).data;
      final baseline = digest(original);
      await tester.binding.setSurfaceSize(const Size(800, 1800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        MaterialApp(
          home: CompanyBootstrapGate(
            db: db,
            installation: installation,
            pickSourcePath: () async => original.path,
            pickRecoveryPath: () async => replacement.path,
          ),
        ),
      );
      await login(ownerPin);
      await tap('company-checkpoint-open');
      await waitForWidget(tester, field('checkpoint-source'));
      expect(field('checkpoint-reference'), findsNothing);
      expect(
        find.textContaining('behind the current authority'),
        findsOneWidget,
      );
      const secrets = [
        'checkpoint-current-passphrase',
        'checkpoint-new-passphrase',
        'checkpoint-confirm',
      ];
      Future<void> fill(String confirmation) async {
        await tap('checkpoint-source');
        await tap('checkpoint-destination');
        for (final name in secrets) {
          expect(tester.widget<TextField>(field(name)).obscureText, isTrue);
        }
        await tester.enterText(field(secrets[0]), current);
        await tester.enterText(field(secrets[1]), next);
        await tester.enterText(field(secrets[2]), confirmation);
        await tap('checkpoint-refresh');
      }

      void expectCleared() {
        for (final name in secrets) {
          expect(
            tester.widget<TextField>(field(name)).controller!.text.isEmpty,
            isTrue,
          );
        }
      }

      await fill(current);
      expectCleared();
      expect(field('checkpoint-reference'), findsNothing);
      expect(digest(original), baseline);
      expect(replacement.existsSync(), isFalse);

      await fill(next);
      await waitForWidget(tester, field('checkpoint-saved'));
      expectCleared();
      expect(find.textContaining('behind the current authority'), findsNothing);
      final active = displayed()!;
      expect(active, hasLength(192));
      expect(active, startsWith(digest(replacement)));
      expect(displayed(), isNot(baseline));
      expect(digest(original), baseline);

      await tap('checkpoint-close');
      await waitForWidget(tester, field('company-job-name'));
      await tap('company-checkpoint-open');
      await waitForWidget(tester, field('checkpoint-reference'));
      expect(displayed(), active);
      await tester.enterText(field(secrets[0]), next);
      final controller = tester
          .widget<TextField>(field(secrets[0]))
          .controller!;
      await tap('company-signout');
      await waitForWidget(tester, field('company-user-selector'));
      expect(controller.text.isEmpty, isTrue);
      expect(field('checkpoint-reference'), findsNothing);

      await tester.tap(field('company-user-selector'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Reader').last);
      await tester.pumpAndSettle();
      await login(readerPin);
      expect(find.text('Create Job permission only.'), findsOneWidget);
      expect(field('company-signout'), findsOneWidget);
      expect(field('company-checkpoint-open'), findsNothing);
      expect(field('checkpoint-reference'), findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );
}
