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
//   7. A report over the relay's byte budget says so, with the size, and
//      cannot go on until something is unticked; the same words at 3 messages
//      of 4-byte characters it fits.
//   8. Every way sending can fail is said in words of its own and can be
//      retried: refused, rate limited, unreachable, too large, not received,
//      not taken (reports off), not secure.
//   9. A block that fails says so and can be tried again.
//  10. The review shows the account id as the field that is sent, and the
//      contact's name only as something shown here.
//  11. A report the relay could not take (store full) says it was not
//      received, offers the configured fallback address, and can be tried
//      again; a received one says the relay received it.
//  12. The child-safety reason says to call 999 or the local emergency
//      number and shows CEOP's address, on the reason step and after
//      sending; no screen of the flow says "anonymous".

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
  String email = '',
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
      email: email,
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
    expect(l.rptNotSent, contains('network address'));
    expect(find.text(l.rptReasonSpam), findsOneWidget);
    expect(find.text(rid), findsOneWidget);
    expect(find.text(l.rptReviewAbout('Mallory')), findsOneWidget);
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

  testWidgets(
      '7. over the byte budget: said with the size, held back until '
      'something is unticked', (tester) async {
    big(tester);
    final t = FakeTransport();
    final heavy = '\u{1F600}' * 4000; // 16 000 bytes each
    final thread = [for (var i = 0; i < 5; i++) msg('h$i', heavy)];
    await tester.pumpWidget(host(screen(
      transport: t,
      kind: ReportTargetKind.message,
      thread: thread,
    )));
    await tap(tester, find.byKey(const ValueKey('rpt-reason-harassment')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-reason')));
    await tap(tester, find.byKey(const ValueKey('rpt-attach')));
    for (var i = 0; i < 3; i++) {
      await tap(tester, find.byKey(ValueKey('rpt-msg-h$i')));
    }
    Finder next() => find.byKey(const ValueKey('rpt-next-details'));
    expect(find.byKey(const ValueKey('rpt-too-large')), findsNothing);
    expect(tester.widget<FilledButton>(next()).onPressed, isNotNull);

    await tap(tester, find.byKey(const ValueKey('rpt-msg-h3')));
    final warn =
        tester.widget<Text>(find.byKey(const ValueKey('rpt-too-large')));
    expect(warn.data, startsWith('This report is '));
    expect(warn.data, contains('over the 48 KB'));
    expect(tester.widget<FilledButton>(next()).onPressed, isNull);

    await tap(tester, find.byKey(const ValueKey('rpt-msg-h3')));
    expect(find.byKey(const ValueKey('rpt-too-large')), findsNothing);
    await tap(tester, next());
    // The review shows every attached message whole, so with messages this
    // long the button is far down a list that builds only what is near the
    // screen: scroll to it, as a person would.
    await tester.scrollUntilVisible(
      find.byKey(const ValueKey('rpt-send')),
      2000,
      scrollable: find.byType(Scrollable).first,
    );
    await tap(tester, find.byKey(const ValueKey('rpt-send')));
    expect(t.sent.single.fitsBudget, isTrue);
    expect(t.sent.single.messages.length, 3);
  });

  for (final c in [
    (ReportOutcome.refused, l.rptFailedRefused),
    (ReportOutcome.unreachable, l.rptFailedUnreachable),
    (ReportOutcome.tooLarge, l.rptFailedTooLarge),
    (ReportOutcome.notReceived, l.rptFailedFull),
    (ReportOutcome.notTaken, l.rptFailedOff),
    (ReportOutcome.rateLimited, l.rptFailedRate),
    (ReportOutcome.insecure, l.rptFailedInsecure),
  ]) {
    testWidgets('8. a failed send, ${c.$1.name}: said, and retried',
        (tester) async {
      big(tester);
      final t = FakeTransport([c.$1, ReportOutcome.sent]);
      await tester.pumpWidget(host(screen(transport: t)));
      await tap(tester, find.byKey(const ValueKey('rpt-reason-spam')));
      await tap(tester, find.byKey(const ValueKey('rpt-next-reason')));
      await tap(tester, find.byKey(const ValueKey('rpt-next-details')));
      await tap(tester, find.byKey(const ValueKey('rpt-send')));
      expect(find.text(c.$2), findsOneWidget);
      expect(find.text(l.rptSentTitle), findsNothing);
      await tap(tester, find.byKey(const ValueKey('rpt-send')));
      expect(t.sent.length, 2);
      expect(find.text(l.rptSentTitle), findsOneWidget);
    });
  }

  testWidgets('9. a block that fails says so and can be tried again',
      (tester) async {
    big(tester);
    var tries = 0;
    await tester.pumpWidget(host(screen(
      transport: FakeTransport(),
      onBlock: () async {
        if (++tries == 1) throw StateError('vault closed');
      },
    )));
    await tap(tester, find.byKey(const ValueKey('rpt-reason-spam')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-reason')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-details')));
    await tap(tester, find.byKey(const ValueKey('rpt-send')));

    await tap(tester, find.byKey(const ValueKey('rpt-block')));
    await tap(tester, find.text(l.rptBlock));
    expect(find.byKey(const ValueKey('rpt-block-failed')), findsOneWidget);
    expect(find.byKey(const ValueKey('rpt-blocked')), findsNothing);
    expect(find.textContaining('vault closed'), findsNothing);

    await tap(tester, find.byKey(const ValueKey('rpt-block')));
    await tap(tester, find.text(l.rptBlock));
    expect(tries, 2);
    expect(find.byKey(const ValueKey('rpt-blocked')), findsOneWidget);
    expect(find.byKey(const ValueKey('rpt-block-failed')), findsNothing);
  });

  testWidgets(
      '10. the account id is what is sent; the name is shown only '
      'as shown here', (tester) async {
    big(tester);
    await tester.pumpWidget(host(screen(transport: FakeTransport())));
    await tap(tester, find.byKey(const ValueKey('rpt-reason-spam')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-reason')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-details')));
    final account = find.byKey(const ValueKey('rpt-field-account'));
    expect(
      find.descendant(of: account, matching: find.text(rid)),
      findsOneWidget,
    );
    expect(
      find.descendant(of: account, matching: find.textContaining('Mallory')),
      findsNothing,
    );
    final about = tester.widget<Text>(find.text(l.rptReviewAbout('Mallory')));
    expect(about.data, contains('shown only here'));
  });

  testWidgets(
      '11. a report the relay could not take: not received, the '
      'fallback is offered, and it can be tried again', (tester) async {
    big(tester);
    final t = FakeTransport([ReportOutcome.notReceived, ReportOutcome.sent]);
    await tester.pumpWidget(host(screen(
      transport: t,
      email: 'reports@example.test',
    )));
    await tap(tester, find.byKey(const ValueKey('rpt-reason-spam')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-reason')));
    await tap(tester, find.byKey(const ValueKey('rpt-next-details')));
    await tap(tester, find.byKey(const ValueKey('rpt-send')));
    expect(find.text(l.rptFailedFull), findsOneWidget);
    expect(l.rptFailedFull, contains('not been received'));
    expect(
        find.text(l.rptEmailFallback('reports@example.test')), findsOneWidget);
    expect(find.text(l.rptSentTitle), findsNothing);

    await tap(tester, find.byKey(const ValueKey('rpt-send')));
    expect(t.sent.length, 2);
    expect(find.text(l.rptFailedFull), findsNothing);
    expect(find.textContaining('received by the relay'), findsOneWidget);
  });

  testWidgets(
      '12. child safety: emergency number and CEOP, before and after '
      'sending; nothing says anonymous', (tester) async {
    big(tester);
    await tester.pumpWidget(host(screen(transport: FakeTransport())));
    expect(find.byKey(const ValueKey('rpt-ceop')), findsNothing);
    await tap(tester, find.byKey(const ValueKey('rpt-reason-child_safety')));
    expect(l.rptChildSafetyNote, contains('999 (UK)'));
    expect(l.rptChildSafetyNote, contains('immediate danger'));
    expect(find.text(l.rptChildSafetyNote), findsOneWidget);
    final ceop = find.byKey(const ValueKey('rpt-ceop'));
    expect(ceop, findsOneWidget);
    expect(
      tester.widget<SelectableText>(ceop).data,
      l.rptChildSafetyCeop(reportCeopUrl),
    );
    expect(reportCeopUrl, 'https://www.ceop.police.uk/Safety-Centre/');

    final seen = <String>[];
    void read() {
      seen.addAll([
        for (final w in tester.widgetList<Text>(find.byType(Text)))
          if (w.data != null) w.data!,
        for (final w in tester.widgetList<SelectableText>(
          find.byType(SelectableText),
        ))
          if (w.data != null) w.data!,
      ]);
    }

    read();
    await tap(tester, find.byKey(const ValueKey('rpt-next-reason')));
    read();
    await tap(tester, find.byKey(const ValueKey('rpt-next-details')));
    read();
    await tap(tester, find.byKey(const ValueKey('rpt-send')));
    read();
    expect(find.byKey(const ValueKey('rpt-ceop')), findsOneWidget,
        reason: 'shown after sending as well');
    expect(find.text(l.rptChildSafetyNote), findsOneWidget);
    expect(
      seen.where((t) => t.toLowerCase().contains('anonym')),
      isEmpty,
      reason: 'the flow does not call a report anonymous',
    );
  });
}
