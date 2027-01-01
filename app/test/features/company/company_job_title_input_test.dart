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

void main() {
  for (final useSemantics in [false, true]) {
    testWidgets(
      useSemantics
          ? 'Job title accessibility replacement removes an appended prefix'
          : 'Job title keyboard replacement preserves only the selected edit',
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

        void expectDraft(String value) {
          expect(controller.text, value);
          expect(state.renderEditable.text!.toPlainText(), value);
          expect(tester.getSemantics(editable).value, value);
        }

        expectDraft('Baseline');
        if (useSemantics) {
          // Reproduce the combined text seen before the Mac replacement.
          await tester.enterText(field, 'Baseline$replacement');
          await tester.pumpAndSettle();
          expectDraft('Baseline$replacement');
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
          await tester.sendKeyDownEvent(LogicalKeyboardKey.metaLeft);
          try {
            await tester.sendKeyEvent(LogicalKeyboardKey.keyA);
          } finally {
            await tester.sendKeyUpEvent(LogicalKeyboardKey.metaLeft);
          }
          await tester.pump();
          expectDraft('Baseline');
          final selected = controller.value;
          expect(selected.selection.textInside(selected.text), 'Baseline');
          tester.testTextInput.updateEditingValue(
            selected.replaced(selected.selection, replacement),
          );
        }

        await tester.pumpAndSettle();
        await tester.ensureVisible(save);
        expectDraft(replacement);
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
