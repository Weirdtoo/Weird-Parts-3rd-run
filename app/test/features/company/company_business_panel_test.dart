import 'dart:io';
import 'dart:math';

import 'package:drift/native.dart';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;
import 'package:uuid/uuid.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/company/company_business_panel.dart';
import 'package:wired_parts/features/company/company_gate.dart';
import 'package:wired_parts/features/installation/installation_security.dart';

import 'company_job_test_support.dart' show JobTestStore;
import 'company_jobs_widget_test.dart' show waitForWidget;

class _Picker extends CompanyBusinessPicker {
  _Picker(this.archiveFile, this.imageFile);

  final File archiveFile;
  final File imageFile;

  @override
  Future<XFile?> photo() async => XFile(imageFile.path);

  @override
  Future<File?> archive({required bool restore}) async => archiveFile;
}

void main() {
  testWidgets(
    'Owner saves an independent photo, restores an older backup and must sign in again',
    (tester) async {
      final root = Directory.systemTemp.createTempSync('business-gate-');
      final db = AppDatabase.forTesting(
        NativeDatabase(File('${root.path}/shop.sqlite')),
      );
      addTearDown(() async {
        await db.close();
        root.deleteSync(recursive: true);
      });
      final installation = InstallationSecurity(
        store: JobTestStore(),
        namespace: 'synthetic.business-gate',
      );
      final archive = File('${root.path}/backup.wpbiz');
      final image = File('${root.path}/company.png');
      image.writeAsBytesSync(img.encodePng(img.Image(width: 8, height: 8)));
      String pin() => Random.secure().nextInt(10000).toString().padLeft(4, '0');
      final ownerPin = pin();
      final readerPin = pin();
      final password = const Uuid().v4();
      await tester.runAsync(() async {
        await installation.start(db);
        final enrollment = CompanyEnrollment(
          installation: installation,
          db: db,
        );
        await enrollment.create(
          companyName: 'Business fixture',
          policy: CompanyContinuityPolicy.localContinuity,
          pin: ownerPin,
          recoveryPassphrase: const Uuid().v4(),
          recoveryFile: File('${root.path}/authority.wpca'),
        );
        await enrollment.createRestrictedUser(
          owner: await enrollment.signIn(ownerPin),
          requestId: const Uuid().v4(),
          name: 'Reader',
          pin: readerPin,
        );
        await enrollment.signOut();
      });

      Finder field(String key) => find.byKey(Key(key));
      Future<void> tap(String key) async {
        final button = field(key);
        await waitForWidget(
          tester,
          find.byWidgetPredicate(
            (w) => w is ButtonStyleButton && w.key == Key(key) && w.enabled,
          ),
        );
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
        await waitForWidget(tester, field('company-job-name'));
      }

      MemoryImage preview() =>
          tester.widget<Image>(field('company-photo-preview')).image
              as MemoryImage;

      await tester.binding.setSurfaceSize(const Size(800, 1900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      await tester.pumpWidget(
        MaterialApp(
          home: CompanyBootstrapGate(
            db: db,
            installation: installation,
            businessPicker: _Picker(archive, image),
          ),
        ),
      );
      await login(ownerPin);
      await tap('company-business-open');
      await tap('business-create');
      final secret = field('business-password');
      final confirm = field('business-confirm-password');
      for (final input in [secret, confirm]) {
        expect(tester.widget<TextField>(input).obscureText, isTrue);
      }
      await tester.enterText(secret, password);
      await tester.enterText(confirm, const Uuid().v4());
      await tap('business-submit');
      expect(archive.existsSync(), isFalse);
      for (final input in [secret, confirm]) {
        expect(
          tester.widget<TextField>(input).controller!.text.isEmpty,
          isTrue,
        );
        await tester.enterText(input, password);
      }
      await tap('business-submit');
      await waitForWidget(
        tester,
        find.text('Encrypted business backup saved.'),
      );
      expect(archive.lengthSync(), greaterThan(0));

      await tap('company-photo-pick');
      await waitForWidget(tester, field('company-photo-preview'));
      final saved = preview().bytes;
      expect(saved, isNotEmpty);
      final generation = installation.receivingStoreGeneration!.value;
      await tap('business-open');
      expect(installation.receivingStoreGeneration!.value, generation);
      expect(confirm, findsNothing);
      await tester.enterText(secret, password);
      final controller = tester.widget<TextField>(secret).controller!;
      await tap('business-cancel');
      expect(controller.text.isEmpty, isTrue);
      expect(installation.receivingStoreGeneration!.value, generation);

      await tap('business-open');
      await tester.enterText(secret, password);
      await tap('business-submit');
      await waitForWidget(tester, field('company-signin-pin'));
      expect(installation.receivingStoreGeneration!.value, isNot(generation));
      expect(field('company-photo-preview'), findsNothing);
      expect(field('company-business-open'), findsNothing);
      await login(ownerPin);
      await tap('company-business-open');
      await waitForWidget(tester, field('company-photo-preview'));
      expect(preview().bytes, orderedEquals(saved));
      await tap('business-open');
      await tester.enterText(secret, password);
      final pending = tester.widget<TextField>(secret).controller!;
      await tap('company-signout');
      await waitForWidget(tester, field('company-user-selector'));
      expect(pending.text.isEmpty, isTrue);
      await tester.tap(field('company-user-selector'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Reader').last);
      await tester.pumpAndSettle();
      await login(readerPin);
      expect(find.text('Create Job permission only.'), findsOneWidget);
      expect(field('company-business-open'), findsNothing);
      expect(field('company-photo-preview'), findsNothing);
      expect(secret, findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );
}
