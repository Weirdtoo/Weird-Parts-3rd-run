import 'dart:convert';
import 'dart:io';
import 'dart:ui' show AppExitResponse;

import 'package:drift/native.dart';
import 'package:flutter/foundation.dart' show defaultTargetPlatform;
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:wired_parts/app.dart';
import 'package:wired_parts/data/app_database.dart';
import 'package:wired_parts/features/installation/installation_security.dart';
import 'package:wired_parts/features/jobs/job_detail_page.dart';
import 'package:wired_parts/features/pin/pin_service.dart';
import 'package:wired_parts/features/reset/local_data_reset.dart';
import 'package:wired_parts/features/shell/home_shell.dart';

void main() {
  for (final (label, platform, size, keyboard) in [
    ('Android phone', TargetPlatform.android, const Size(360, 640), 290.0),
    ('iPhone', TargetPlatform.iOS, const Size(375, 667), 291.0),
    ('Android tablet', TargetPlatform.android, const Size(800, 1280), 360.0),
    ('iPad', TargetPlatform.iOS, const Size(768, 1024), 360.0),
  ]) {
    testWidgets('$label local Job resumes then saves once after file reopen', (
      tester,
    ) async {
      final support = Directory.systemTemp.createTempSync('local-job-');
      final file = File('${support.path}/synthetic.sqlite');
      late AppDatabase db;
      var live = false;
      String? device;
      const raw = '  Riverside pump repair · phase 2  ';
      final title = raw.trim();
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = size;
      tester.view.padding = const FakeViewPadding(top: 24);
      addTearDown(tester.view.resetPadding);
      addTearDown(tester.view.resetViewInsets);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(
        () => tester.runAsync(() async {
          if (live) await db.close();
          if (support.existsSync()) support.deleteSync(recursive: true);
        }),
      );
      const input = 'local_edit_v1/job-new/input';
      const control = 'local_edit_v1/job-new/control';
      Future<String?> read(String key) =>
          tester.runAsync<String?>(() => db.settingsDao.getSetting(key));
      Future<void> boot() async {
        expect(defaultTargetPlatform, platform);
        db = AppDatabase.forTesting(NativeDatabase(file));
        live = true;
        final installation = InstallationSecurity(
          store: const NativeInstallationSecureStore(),
          namespace: 'synthetic.mobile-local',
        );
        final id = await tester.runAsync(() async {
          await installation.start(db);
          return db.settingsDao.ensureDeviceId();
        });
        expect(installation.readiness, InstallationReadiness.unsupported);
        device ??= id!;
        expect(id, device);
        await tester.pumpWidget(
          WiredPartsApp(
            db: db,
            deviceId: id!,
            pin: PinService(db.settingsDao),
            enableCompanyBootstrap: true,
            installation: installation,
            reset: LocalDataReset(supportDir: support),
          ),
        );
        await tester.pumpAndSettle();
        final home = find.byType(HomeShell);
        expect(home, findsOneWidget);
        expect(Theme.of(tester.element(home)).platform, platform);
        expect(MediaQuery.sizeOf(tester.element(home)), size);
        expect(await read(kInstallationBindingKey), isNull);
      }

      Future<void> quit() async {
        expect(
          await tester.runAsync(tester.binding.handleRequestAppExit),
          AppExitResponse.exit,
        );
        live = false;
        await tester.pumpWidget(const SizedBox.shrink());
        tester.view.resetViewInsets();
        await tester.pump();
      }

      Future<void> tap(Finder f) async {
        expect(f.hitTestable(), findsOneWidget);
        await tester.tap(f);
        await tester.pumpAndSettle();
      }

      final add = find.byTooltip('New job');
      final field = find.descendant(
        of: find.byType(AlertDialog),
        matching: find.byType(TextField),
      );
      void checkEditor() {
        // A field can sit above the keyboard but still be clipped by the list.
        final list = find.descendant(
          of: find.byType(AlertDialog),
          matching: find.byType(ListView),
        );
        final viewport = tester.getRect(list);
        final name = tester.getRect(field);
        final status = tester.getRect(
          find.byKey(const ValueKey('edit-draft-status')),
        );
        expect(field.hitTestable(), findsOneWidget);
        expect(name.top, greaterThanOrEqualTo(viewport.top));
        expect(name.bottom, lessThanOrEqualTo(viewport.bottom));
        expect(status.top, greaterThanOrEqualTo(viewport.top));
        expect(status.bottom, lessThanOrEqualTo(viewport.bottom));
        expect(viewport.bottom, lessThanOrEqualTo(size.height - keyboard));
      }

      Future<void> showKeyboard() async {
        final editor = find.descendant(
          of: field,
          matching: find.byType(EditableText),
        );
        expect(tester.widget<EditableText>(editor).focusNode.hasFocus, isTrue);
        tester.view.viewInsets = FakeViewPadding(bottom: keyboard);
        await tester.pumpAndSettle();
        checkEditor();
      }

      await boot();
      await tap(add);
      await showKeyboard();
      await tester.enterText(field, raw);
      await tester.pumpAndSettle();
      expect(tester.widget<TextField>(field).controller!.text, raw);
      checkEditor();
      await quit();

      await boot();
      final saved = jsonDecode((await read(input))!) as Map<String, dynamic>;
      final reserved = (saved['target'] as Map)['reserved'] as String;
      expect(reserved, isNotEmpty);
      expect(await tester.runAsync(() => db.select(db.jobs).get()), isEmpty);
      await tap(add);
      await tap(find.text('Resume'));
      await showKeyboard();
      expect(tester.widget<TextField>(field).controller!.text, raw);
      final create = find.widgetWithText(FilledButton, 'Create');
      expect(tester.widget<FilledButton>(create).onPressed, isNotNull);
      expect(
        tester.getBottomRight(create).dy,
        lessThanOrEqualTo(size.height - keyboard),
      );
      await tap(create);
      tester.view.resetViewInsets();
      await tester.pumpAndSettle();
      expect(
        tester.widget<JobDetailPage>(find.byType(JobDetailPage)).jobId,
        reserved,
      );
      expect(find.text(title).hitTestable(), findsOneWidget);
      expect(await read(input), isNull);
      expect(await read(control), isNull);
      await quit();

      await boot();
      final rows = (await tester.runAsync(() => db.select(db.jobs).get()))!;
      expect(rows, hasLength(1));
      expect(rows.single.id, reserved);
      expect(rows.single.name, title);
      expect(rows.single.originDeviceId, device);
      expect(find.text(title).hitTestable(), findsOneWidget);
      await tap(add);
      expect(tester.widget<TextField>(field).controller!.text, isEmpty);
      expect(find.text('Resume'), findsNothing);
      await tap(find.text('Cancel'));
      expect(
        (await tester.runAsync(() => db.select(db.jobs).get()))!.single.id,
        reserved,
      );
      await quit();
    }, variant: TargetPlatformVariant.only(platform));
  }
}
