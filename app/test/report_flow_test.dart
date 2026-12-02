// The report flow (lib/ui/report_screen.dart). Exit criteria:
//
//   1. Reporting an account: a reason is required, nothing is attached by
//      default, the review shows what is sent, and what is sent is exactly
//      that.
//   2. Reporting a message: attaching is off until turned on, then the
//      long-pressed message is the one ticked, and only ticked messages go.
//   3. The child-safety reason says to call emergency services.
//   4. A failed send says why and can be retried with the same report id.
//   5. After sending, the reference is shown, and blocking asks first and
//      then blocks.
//   6. With no block action, none is offered.

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zapp/core/models.dart';
import 'package:zapp/core/reporting.dart';
import 'package:zapp/l10n/app_localizations.dart';
import 'package:zapp/l10n/app_localizations_en.dart';
import 'package:zapp/ui/report_screen.dart';
import 'package:zapp/ui/theme.dart';

const rid = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB';
final l = AppLocalizationsEn();

class FakeTransport implements ReportTransport {
  final List<ReportDraft> sent = [];
  final List<ReportOutcome> answers;
  FakeTransport([List<ReportOutcome>? answers])
      : answers = answers ?? [ReportOutcome.sent];

  @override
  Future<ReportOutcome> send(ReportDraft draft) async {
    sent.add(draft);
    return answers.length > 1 ? answers.removeAt(0) : answers.first;
  }
}

ChatMessage msg(String mid, String body, {bool outgoing = false}) =>
    ChatMessage(
      mid: mid,
      rid: rid,
      outgoing: outgoing,
      kind: 'text',
      body: body,
      ts: 1700000000000,
    );

Widget host(Widget child) => MaterialApp(
      theme: ZTheme.light(),
      localizationsDelegates: AppLocalizations.localizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      locale: const Locale('en'),
      home: child,
    );

ReportScreen screen({
  required FakeTransport transport,
  ReportTargetKind kind = ReportTargetKind.user,
  List<ChatMessage> thread = const [],
  String? preselectedMid,
  Future<void> Function()? onBlock,
}) =>
    ReportScreen(
      targetRid: rid,
      targetName: 'Mallory',
      kind: kind,
      thread: thread,
      preselectedMid: preselectedMid,
      transport: transport,
      appVersion: '4.10.0+223',
      onBlock: onBlock,
      clock: () => 1700000065432,
      email: '',
    );

Future<void> tap(WidgetTester tester, Finder f) async {
  await tester.ensureVisible(f);
  await tester.pumpAndSettle();
  await tester.tap(f);
  await tester.pumpAndSettle();
}

void big(WidgetTester tester) {
  tester.view.physicalSize = const Size(800, 2400);
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.reset);
}

void main() {
  testWidgets(
      '1. account report: reason required, nothing attached, '
      'review matches what is sent', (tester) async {
    big(tester);
    final t = FakeTransport();
    await tester
        .pumpWidget(host(screen(transport: t, thread: [msg('a', 'hi')])));

    expect(find.text(l.rptReasonPrompt('Mallory')), findsOneWidget);
    final next = find.byKey(const ValueKey('rpt-next-reason'));
    expect(tester.widget<FilledButton>(next).onPressed, isNull);

    await tap(tester, find.byKey(const ValueKey('rpt-reason-spam')));
    await tap(tester, next);

    final attach = find.byKey(const ValueKey('rpt-attach'));
    expect(tester.widget<SwitchListTile>(attach).value, isFalse);
    expect(find.byKey(const ValueKey('rpt-msg-a')), findsNothing);

    await tap(tester, find.byKey(const ValueKey('rpt-next-details')));
    expect(find.text(l.rptReviewTitle), findsOneWidget);
    expect(find.text(l.rptNotSent), findsOneWidget);
    expect(find.text(l.rptReasonSpam), findsOneWidget);
    expect(find.text('Mallory\n$rid'), findsOneWidget);
    expect(find.text('4.10.0'), findsOneWidget);
    expect(t.sent, isEmpty, reason: 'nothing is sent before the button');

    await tap(tester, find.byKey(const ValueKey('rpt-send')));
    final sent = t.sent.single.toJson();
    expect(sent.keys.toSet(),
        {'v', 'reportId', 'target', 'reason', 'createdAt', 'appVersion'});
    expect(sent['target'], {'kind': 'user', 'rid': rid});
    expect(sent['reason'], 'spam');
    expect(sent['createdAt'], 1700000040000);
    expect(find.text(l.rptSentTitle), findsOneWidget);
  });

  testWidgets('2. message report: only the ticked messages, once opted in',
      (tester) async {
    big(tester);
    final t = FakeTransport();
    final thread = [
      msg('a', 'first'),
      msg('b', 'mine', outgoing: true),
      msg('c', 'the bad one'),
    ];
    await tester.pumpWidget(host(screen(
      transport: t,
      kind: ReportTargetKind.message,
      thread: thread,
      preselectedMid: 'c',
    )));
    await tap(tester, find.byKey(const ValueKey('rpt-reason-harassment')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-reason')));

    await tester.enterText(find.byKey(const ValueKey('rpt-note')), ' again ');
    // A focused field's cursor blinks for ever, which pumpAndSettle would
    // wait on; the note is typed, so let go of it.
    FocusManager.instance.primaryFocus?.unfocus();
    await tester.pump();
    await tap(tester, find.byKey(const ValueKey('rpt-attach')));
    expect(
      tester
          .widget<CheckboxListTile>(find.byKey(const ValueKey('rpt-msg-c')))
          .value,
      isTrue,
    );
    expect(
      tester
          .widget<CheckboxListTile>(find.byKey(const ValueKey('rpt-msg-a')))
          .value,
      isFalse,
    );
    await tap(tester, find.byKey(const ValueKey('rpt-msg-b')));

    await tap(tester, find.byKey(const ValueKey('rpt-next-details')));
    expect(find.text(l.rptMessagesCount(2)), findsOneWidget);
    expect(find.textContaining('the bad one'), findsOneWidget);
    expect(find.textContaining('first'), findsNothing);

    await tap(tester, find.byKey(const ValueKey('rpt-send')));
    final sent = t.sent.single.toJson();
    expect(sent['target'], {'kind': 'message', 'rid': rid});
    expect(sent['note'], 'again');
    expect(sent['messages'], [
      {'from': 'reporter', 'sentAt': 1700000000000, 'text': 'mine'},
      {'from': 'reported', 'sentAt': 1700000000000, 'text': 'the bad one'},
    ]);
  });

  testWidgets('3. child safety points to emergency services', (tester) async {
    big(tester);
    await tester.pumpWidget(host(screen(transport: FakeTransport())));
    expect(find.text(l.rptChildSafetyNote), findsNothing);
    await tap(tester, find.byKey(const ValueKey('rpt-reason-child_safety')));
    expect(find.text(l.rptChildSafetyNote), findsOneWidget);
  });

  testWidgets('4. a failed send says why and retries with the same id',
      (tester) async {
    big(tester);
    final t = FakeTransport([ReportOutcome.rateLimited, ReportOutcome.sent]);
    await tester.pumpWidget(host(screen(transport: t)));
    await tap(tester, find.byKey(const ValueKey('rpt-reason-other')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-reason')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-details')));
    await tap(tester, find.byKey(const ValueKey('rpt-send')));

    expect(find.text(l.rptFailedRate), findsOneWidget);
    expect(find.text(l.rptRetry), findsOneWidget);
    await tap(tester, find.byKey(const ValueKey('rpt-send')));
    expect(t.sent.length, 2);
    expect(t.sent[0].reportId, t.sent[1].reportId);
    expect(find.text(l.rptSentTitle), findsOneWidget);
  });

  testWidgets('5. the reference is shown; blocking asks, then blocks',
      (tester) async {
    big(tester);
    final t = FakeTransport();
    var blocks = 0;
    await tester.pumpWidget(host(screen(
      transport: t,
      onBlock: () async => blocks++,
    )));
    await tap(tester, find.byKey(const ValueKey('rpt-reason-impersonation')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-reason')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-details')));
    await tap(tester, find.byKey(const ValueKey('rpt-send')));

    expect(find.text(l.rptSentBody(t.sent.single.reportId)), findsOneWidget);
    await tap(tester, find.byKey(const ValueKey('rpt-block')));
    expect(find.text(l.rptBlockConfirmTitle('Mallory')), findsOneWidget);
    await tap(tester, find.text(l.cancel));
    expect(blocks, 0);

    await tap(tester, find.byKey(const ValueKey('rpt-block')));
    await tap(tester, find.text(l.rptBlock));
    expect(blocks, 1);
    expect(find.byKey(const ValueKey('rpt-blocked')), findsOneWidget);
  });

  testWidgets('6. no block action, no block offered', (tester) async {
    big(tester);
    await tester.pumpWidget(host(screen(transport: FakeTransport())));
    await tap(tester, find.byKey(const ValueKey('rpt-reason-spam')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-reason')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-details')));
    await tap(tester, find.byKey(const ValueKey('rpt-send')));
    expect(find.byKey(const ValueKey('rpt-block')), findsNothing);
    expect(find.byKey(const ValueKey('rpt-done')), findsOneWidget);
  });
}
