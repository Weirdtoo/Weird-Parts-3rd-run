import 'dart:convert';
import 'dart:ui' show SemanticsAction;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:wired_parts/features/company/company_jobs_panel.dart';
import 'package:wired_parts/features/job_line_commands/job_line_commands.dart'
    show CompanyJobNameCommands;

import 'company_job_name_test.dart' show NameFixture;
import 'company_jobs_widget_test.dart' show waitForWidget;

enum _Replacement { keyboard, accessibility, selectName }

void main() {
  for (final route in _Replacement.values) {
    testWidgets(
      switch (route) {
        _Replacement.keyboard =>
          'Job title keyboard replacement preserves only the selected edit',
        _Replacement.accessibility =>
          'Job title accessibility replacement removes an appended prefix',
        _Replacement.selectName => 'Select entire Job name replaces the visible title from a collapsed caret',
      },
      (tester) async {
        final f = (await tester.runAsync(NameFixture.create))!;
        addTearDown(f.close);
        final id = f.createCommand.jobId;
        const replacement = 'Cedar remodel';
        final card = find.byKey(Key('company-job-$id'));
        final edit = find.byKey(Key('company-job-edit-$id'));
        final field = find.byKey(const Key('company-job-edit-name'));
        final save = find.byKey(const Key('company-job-save-name'));

        await tester.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: SingleChildScrollView(
                child: CompanyJobsPanel(commands: f.commands, owner: f.owner),
              ),
            ),
          ),
        );
        await waitForWidget(tester, edit);
        await tester.ensureVisible(edit);
        await tester.tap(edit);
        await tester.pumpAndSettle();
        await tester.ensureVisible(field);
        await tester.tap(field);
        await tester.pumpAndSettle();
        final editable = find.descendant(
          of: field,
          matching: find.byType(EditableText),
        );
        final state = tester.state<EditableTextState>(editable);
        final controller = tester.widget<TextField>(field).controller!;
        final select = find.byTooltip('Select entire Job name');
        final selectedNotice = find.text('Entire name selected');

        void expectDraft(String value) {
          expect(controller.text, value);
          expect(state.renderEditable.text!.toPlainText(), value);
          expect(tester.getSemantics(editable).value, value);
        }

        expectDraft('Baseline');
        if (route == _Replacement.selectName) {
          await tester.enterText(field, '');
          await tester.pumpAndSettle();
          expect(select, findsNothing);
          expect(find.text('Enter a Job name'), findsOneWidget);
          expect(selectedNotice, findsNothing);
          await tester.enterText(field, 'Baseline');
          await tester.pumpAndSettle();
        }
        if (route == _Replacement.accessibility) {
          // Reproduce the combined text seen before the Mac replacement.
          await tester.enterText(field, 'Baseline$replacement');
          await tester.pumpAndSettle();
          expectDraft('Baseline$replacement');
          expect(
            find.text('Name to save · Baseline$replacement'),
            findsOneWidget,
          );
          tester.semantics.performAction(
            find.semantics.byValue('Baseline$replacement'),
            SemanticsAction.setText,
            args: replacement,
          );
        } else {
          // Desktop focus can select everything before the shortcut runs.
          final caret = TextSelection.collapsed(offset: 'Baseline'.length);
          tester.testTextInput.updateEditingValue(
            controller.value.copyWith(selection: caret),
          );
          await tester.pump();
          expect(state.widget.focusNode.hasFocus, isTrue);
          expect(controller.selection.isCollapsed, isTrue);
          expect(controller.selection.baseOffset, 'Baseline'.length);
          expect(selectedNotice, findsNothing);
          if (route == _Replacement.keyboard) {
            await tester.sendKeyDownEvent(LogicalKeyboardKey.metaLeft);
            try {
              await tester.sendKeyEvent(LogicalKeyboardKey.keyA);
            } finally {
              await tester.sendKeyUpEvent(LogicalKeyboardKey.metaLeft);
            }
          } else {
            expect(select.hitTestable(), findsOneWidget);
            await tester.tap(select);
          }
          await tester.pumpAndSettle();
          expectDraft('Baseline');
          expect(state.widget.focusNode.hasFocus, isTrue);
          expect(selectedNotice, findsOneWidget);
          final selected = controller.value;
          expect(selected.selection.textInside(selected.text), 'Baseline');
          final input = route == _Replacement.selectName
              ? '  $replacement  '
              : replacement;
          tester.testTextInput.updateEditingValue(
            selected.replaced(selected.selection, input),
          );
          // replaced() maps the old selection onto the new text. Check that
          // range before simulating the caret at the end of ordinary input.
          await tester.pumpAndSettle();
          expectDraft(input);
          expect(controller.selection.textInside(input), input);
          expect(selectedNotice, findsOneWidget);
          tester.testTextInput.updateEditingValue(
            controller.value.copyWith(
              selection: TextSelection.collapsed(offset: input.length),
            ),
          );
          await tester.pump();
          expect(controller.selection.isCollapsed, isTrue);
          expect(controller.selection.baseOffset, input.length);
        }

        await tester.pumpAndSettle();
        await tester.ensureVisible(save);
        expectDraft(
          route == _Replacement.selectName ? '  $replacement  ' : replacement,
        );
        expect(selectedNotice, findsNothing);
        expect(find.text('Name to save · $replacement'), findsOneWidget);
        expect(save.hitTestable(), findsOneWidget);
        await tester.runAsync(() => tester.tap(save));
        await waitForWidget(
          tester,
          find.descendant(of: card, matching: find.text(replacement)),
        );
        expect(field, findsNothing);
        final saved = (await tester.runAsync(
          () => f.db.select(f.db.companyJobNames).get(),
        ))!.single;
        final operation =
            jsonDecode(saved.operationBytes) as Map<String, dynamic>;
        final body = operation['body'] as Map<String, dynamic>;
        expect(body['job'], id);
        expect(body['name'], replacement);

        await tester.pumpWidget(const SizedBox.shrink());
        await tester.runAsync(f.reopen);
        final cold = (await tester.runAsync(
          () => f.commands.listJobViews(ownerSession: f.owner),
        ))!.single;
        expect(cold.baseJob.id, id);
        expect(cold.displayName, replacement);
        expect(
          await tester.runAsync(() => f.db.select(f.db.companyJobNames).get()),
          [saved],
        );
      },
      variant: TargetPlatformVariant.only(TargetPlatform.macOS),
    );
  }
}
