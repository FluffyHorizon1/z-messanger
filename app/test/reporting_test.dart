// Reporting: the payload a report carries (docs/reporting.md), built and
// sent by lib/core/reporting.dart. Exit criteria:
//
//   1. A report with nothing opted in carries exactly the required fields:
//      no note, no messages, nothing about the reporter.
//   2. Messages are carried only when opted in, only the selected ones, only
//      text, at most the limit, each cut to the limit.
//   3. The time is rounded down to the minute; the note is trimmed and cut;
//      the app version is reduced to x.y.z.
//   4. A report id is 22 base64url characters and differs every time.
//   5. The destination is the relay's own host at /reports, a build-time
//      override only when it is https, and nothing for a malformed address.
//   6. The reasons are the relay's reasons (server/reports.js).
//   7. The HTTP transport posts the JSON with no cookie or credential, and
//      reads each relay answer as the outcome it is.

import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter_test/flutter_test.dart';
import 'package:zapp/core/models.dart';
import 'package:zapp/core/reporting.dart';

const rid = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

ChatMessage msg(
  String mid, {
  String kind = 'text',
  String body = 'hello',
  bool outgoing = false,
  int ts = 1700000000000,
  bool deleted = false,
}) =>
    ChatMessage(
      mid: mid,
      rid: rid,
      outgoing: outgoing,
      kind: kind,
      body: body,
      ts: ts,
      deleted: deleted,
    );

void main() {
  test('1. the minimum report carries only the required fields', () {
    final d = ReportDraft.build(
      kind: ReportTargetKind.user,
      targetRid: rid,
      reason: ReportReason.spam,
      nowMs: 1700000065432,
      appVersion: '4.10.0',
      reportId: 'abcdefghijklmnopqrstuv',
    );
    expect(d.toJson(), {
      'v': 1,
      'reportId': 'abcdefghijklmnopqrstuv',
      'target': {'kind': 'user', 'rid': rid},
      'reason': 'spam',
      'createdAt': 1700000040000,
      'appVersion': '4.10.0',
    });
  });

  test('2. messages only when opted in, only the selected text ones', () {
    final selected = [
      msg('a', body: 'from them'),
      msg('b', body: 'from me', outgoing: true),
      msg('c', kind: 'file', body: 'photo.jpg'),
      msg('d', kind: 'system', body: 'notice'),
      msg('e', deleted: true),
    ];
    ReportDraft build(bool include, List<ChatMessage> sel) => ReportDraft.build(
          kind: ReportTargetKind.message,
          targetRid: rid,
          reason: ReportReason.harassment,
          includeMessages: include,
          selected: sel,
          nowMs: 0,
          appVersion: '1.0.0',
        );

    expect(build(false, selected).toJson().containsKey('messages'), isFalse);
    final on = build(true, selected).toJson()['messages'] as List;
    expect(on, [
      {'from': 'reported', 'sentAt': 1700000000000, 'text': 'from them'},
      {'from': 'reporter', 'sentAt': 1700000000000, 'text': 'from me'},
    ]);

    final many = [for (var i = 0; i < 15; i++) msg('m$i')];
    expect(build(true, many).messages.length, reportMaxMessages);

    final long =
        build(true, [msg('l', body: 'x' * (reportMessageMaxChars + 50))]);
    expect(long.messages.single.text.length, reportMessageMaxChars);

    // Offered for attaching: text only, the most recent 20.
    final thread = [
      for (var i = 0; i < 30; i++) msg('t$i'),
      msg('f', kind: 'file'),
    ];
    final c = reportCandidates(thread);
    expect(c.length, reportCandidateMessages);
    expect(c.last.mid, 't29');
  });

  test('3. time to the minute, note trimmed and cut, version x.y.z', () {
    final d = ReportDraft.build(
      kind: ReportTargetKind.user,
      targetRid: rid,
      reason: ReportReason.other,
      note: '  ${'n' * (reportNoteMaxChars + 10)}  ',
      nowMs: 125999,
      appVersion: '4.10.0+223',
    );
    expect(d.createdAt, 120000);
    expect(d.note!.length, reportNoteMaxChars);
    expect(d.appVersion, '4.10.0');
    expect(reportAppVersion('weird'), '0.0.0');
    final blank = ReportDraft.build(
      kind: ReportTargetKind.user,
      targetRid: rid,
      reason: ReportReason.other,
      note: '   ',
      nowMs: 0,
      appVersion: '1.2.3',
    );
    expect(blank.toJson().containsKey('note'), isFalse);
  });

  test('4. report ids are random 22-character base64url', () {
    final ids = {for (var i = 0; i < 50; i++) newReportId()};
    expect(ids.length, 50);
    for (final id in ids) {
      expect(RegExp(r'^[A-Za-z0-9_-]{22}$').hasMatch(id), isTrue, reason: id);
    }
    expect(newReportId(Random(1)), newReportId(Random(1)));
  });

  test('5. the destination', () {
    expect(
      reportsEndpoint('wss://relay.example.com', override: '').toString(),
      'https://relay.example.com/reports',
    );
    expect(
      reportsEndpoint('ws://127.0.0.1:8080', override: '').toString(),
      'http://127.0.0.1:8080/reports',
    );
    expect(reportsEndpoint('nonsense', override: ''), isNull);
    expect(reportsEndpoint('https://relay.example.com', override: ''), isNull);
    expect(
      reportsEndpoint(
        'wss://relay.example.com',
        override: 'https://reports.example.org/in',
      ).toString(),
      'https://reports.example.org/in',
    );
    expect(
      reportsEndpoint(
        'wss://relay.example.com',
        override: 'http://reports.example.org/in',
      ),
      isNull,
    );
  });

  test('6. the reasons are the relay reasons', () {
    final src = File('../server/reports.js').readAsStringSync();
    final block = RegExp(r'const REASONS = new Set\(\[([^\]]*)\]\)')
        .firstMatch(src)!
        .group(1)!;
    final relay = RegExp(r"'([a-z_]+)'")
        .allMatches(block)
        .map((m) => m.group(1)!)
        .toSet();
    expect(ReportReason.values.map((r) => r.wire).toSet(), relay);
  });

  test('7. the transport posts JSON and reads the answer', () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final seen = <Map<String, Object?>>[];
    var status = 202;
    server.listen((req) async {
      final body = await utf8.decoder.bind(req).join();
      seen.add({
        'method': req.method,
        'path': req.uri.path,
        'type': req.headers.contentType?.mimeType,
        'cookie': req.headers.value('cookie'),
        'authorization': req.headers.value('authorization'),
        'body': jsonDecode(body),
      });
      req.response.statusCode = status;
      await req.response.close();
    });
    try {
      final t = HttpReportTransport(
        Uri.parse('http://127.0.0.1:${server.port}/reports'),
      );
      final d = ReportDraft.build(
        kind: ReportTargetKind.user,
        targetRid: rid,
        reason: ReportReason.spam,
        nowMs: 0,
        appVersion: '1.0.0',
      );
      expect(await t.send(d), ReportOutcome.sent);
      expect(seen.single['method'], 'POST');
      expect(seen.single['path'], '/reports');
      expect(seen.single['type'], 'application/json');
      expect(seen.single['cookie'], isNull);
      expect(seen.single['authorization'], isNull);
      expect(seen.single['body'], d.toJson());

      status = 429;
      expect(await t.send(d), ReportOutcome.rateLimited);
      status = 400;
      expect(await t.send(d), ReportOutcome.refused);
      status = 404;
      expect(await t.send(d), ReportOutcome.unreachable);
      expect(
        await HttpReportTransport(null).send(d),
        ReportOutcome.unreachable,
      );
    } finally {
      await server.close(force: true);
    }
  });
}
