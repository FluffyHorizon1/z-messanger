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
//   7. The HTTP transport posts the JSON with no cookie, credential or
//      user agent, and reads each relay answer as the outcome it is.
//   8. The size is the UTF-8 length of what is sent, held to the relay's
//      48 KB (the same number as server/reports.js): a report of
//      4-byte characters passes a count of characters and fails the bytes,
//      and the transport sends nothing over it.
//   9. A report is sent only over https, or http to a loopback or private
//      address; anything else is refused before a connection is made.
//  10. What the app sends, a real relay accepts and hands back unchanged,
//      and the largest report the app allows is accepted.
//  11. No string of the report flow, in any language, calls a report
//      anonymous; the relay's 503 for a full store is the outcome "not
//      received", and the real relay answers 503 when it is full.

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
        'agent': req.headers.value('user-agent'),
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
      expect(seen.single['agent'], isNull);
      expect(seen.single['body'], d.toJson());

      status = 413;
      expect(await t.send(d), ReportOutcome.tooLarge);
      status = 503;
      expect(await t.send(d), ReportOutcome.notReceived);
      status = 429;
      expect(await t.send(d), ReportOutcome.rateLimited);
      status = 400;
      expect(await t.send(d), ReportOutcome.refused);
      status = 404;
      expect(await t.send(d), ReportOutcome.notTaken);
      status = 500;
      expect(await t.send(d), ReportOutcome.unreachable);
      expect(
        await HttpReportTransport(null).send(d),
        ReportOutcome.unreachable,
      );
    } finally {
      await server.close(force: true);
    }
  });

  ChatMessage heavy(String mid, {int chars = 4000}) =>
      msg(mid, body: '\u{1F600}' * chars, ts: 1700000000000);

  ReportDraft withMessages(List<ChatMessage> ms) => ReportDraft.build(
        kind: ReportTargetKind.message,
        targetRid: rid,
        reason: ReportReason.harassment,
        includeMessages: true,
        selected: ms,
        nowMs: 1700000000000,
        appVersion: '1.0.0',
      );

  test('8. the size is the UTF-8 length, held to the relay\'s budget', () {
    final src = File('../server/reports.js').readAsStringSync();
    final relayBytes = int.parse(
      RegExp(r'bodyBytes:\s*(\d+)\s*\*\s*1024').firstMatch(src)!.group(1)!,
    );
    expect(reportMaxBytes, relayBytes * 1024);

    // 10 messages of 4000 characters: 40 000 characters, which a count of
    // characters lets through, and 160 000 bytes, which the relay refuses.
    final big = withMessages([for (var i = 0; i < 10; i++) heavy('m$i')]);
    expect(
      big.messages.fold<int>(0, (n, m) => n + m.text.runes.length),
      lessThan(reportMaxBytes),
    );
    expect(big.encodedBytes, utf8.encode(jsonEncode(big.toJson())).length);
    expect(big.encodedBytes, greaterThan(reportMaxBytes));
    expect(big.fitsBudget, isFalse);

    // The same report at 3 messages fits, and a bare one fits by far.
    final ok = withMessages([for (var i = 0; i < 3; i++) heavy('m$i')]);
    expect(ok.encodedBytes, lessThanOrEqualTo(reportMaxBytes));
    expect(ok.fitsBudget, isTrue);
    expect(
      withMessages(const []).encodedBytes,
      lessThan(1024),
    );
  });

  test('9. only https, or http to a local address, is sent to', () async {
    bool ok(String u) => reportEndpointAllowed(Uri.parse(u));
    expect(ok('https://relay.example.com/reports'), isTrue);
    expect(ok('http://127.0.0.1:8080/reports'), isTrue);
    expect(ok('http://localhost:8080/reports'), isTrue);
    expect(ok('http://[::1]:8080/reports'), isTrue);
    expect(ok('http://10.0.2.2:8080/reports'), isTrue);
    expect(ok('http://192.168.1.20/reports'), isTrue);
    expect(ok('http://172.16.0.5/reports'), isTrue);
    expect(ok('http://relay.example.com/reports'), isFalse);
    expect(ok('http://8.8.8.8/reports'), isFalse);
    expect(ok('http://172.32.0.5/reports'), isFalse);
    expect(ok('ws://127.0.0.1/reports'), isFalse);
    expect(ok('ftp://relay.example.com/reports'), isFalse);
    expect(ok('https:///reports'), isFalse);

    // Refused before any connection: nothing listens at this address, and a
    // refusal is not a failure to connect.
    final d = withMessages([msg('a')]);
    expect(
      await HttpReportTransport(Uri.parse('http://relay.example.com/reports'))
          .send(d),
      ReportOutcome.insecure,
    );
    // Over the budget is refused without connecting as well.
    final big = withMessages([for (var i = 0; i < 10; i++) heavy('m$i')]);
    expect(
      await HttpReportTransport(Uri.parse('http://127.0.0.1:1/reports'))
          .send(big),
      ReportOutcome.tooLarge,
    );
  });

  test('10. a real relay accepts what the app sends and hands it back',
      () async {
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final port = probe.port;
    await probe.close();
    const token = 'contract-test-token-0123456789abcdefXYZ';
    final relay = await Process.start(
      'node',
      ['server.js'],
      workingDirectory: '../server',
      environment: {
        'PORT': '$port',
        'HOST': '127.0.0.1',
        'LOG_LEVEL': 'silent',
        'REPORTS_TOKEN': token,
      },
    );
    relay.stdout.drain<void>();
    relay.stderr.drain<void>();
    Future<(int, Map<String, Object?>)> call(
      String method,
      String path, {
      Object? body,
    }) async {
      final c = HttpClient();
      try {
        final req = await c.openUrl(
          method,
          Uri.parse('http://127.0.0.1:$port$path'),
        );
        req.headers.set('authorization', 'Bearer $token');
        if (body != null) {
          final bytes = utf8.encode(jsonEncode(body));
          req.headers.contentType = ContentType.json;
          req.contentLength = bytes.length;
          req.add(bytes);
        }
        final res = await req.close();
        final text = await utf8.decoder.bind(res).join();
        return (
          res.statusCode,
          text.isEmpty
              ? <String, Object?>{}
              : (jsonDecode(text) as Map).cast<String, Object?>(),
        );
      } finally {
        c.close(force: true);
      }
    }

    try {
      for (var i = 0; i < 100; i++) {
        try {
          final (code, _) = await call('GET', '/health');
          if (code == 200) break;
        } catch (_) {}
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      final t = HttpReportTransport(
        Uri.parse('http://127.0.0.1:$port/reports'),
      );

      // Emoji and a note: what the byte count is about.
      final d = ReportDraft.build(
        kind: ReportTargetKind.message,
        targetRid: rid,
        reason: ReportReason.harassment,
        note: 'again \u{1F600}',
        includeMessages: true,
        selected: [msg('a', body: 'caf\u00e9 \u{1F600}')],
        nowMs: 1700000000000,
        appVersion: '1.0.0',
      );
      expect(await t.send(d), ReportOutcome.sent);
      final (gc, got) = await call('GET', '/reports');
      expect(gc, 200);
      final held = (got['reports'] as List).cast<Map>();
      expect(held.single['reportId'], d.reportId);
      expect(held.single['reason'], 'harassment');
      expect(held.single['note'], 'again \u{1F600}');
      expect(
        ((held.single['messages'] as List).single as Map)['text'],
        'caf\u00e9 \u{1F600}',
      );
      final (dc, del) = await call('DELETE', '/reports', body: {
        'ids': [d.reportId],
      });
      expect((dc, del['removed']), (200, 1));

      // Near the largest the app allows: 3 messages of 4 000 four-byte
      // characters, which is within 2 KB of the budget.
      final edge = withMessages([for (var i = 0; i < 3; i++) heavy('m$i')]);
      expect(edge.fitsBudget, isTrue);
      expect(
        edge.encodedBytes,
        greaterThan(reportMaxBytes - 2048),
        reason: 'the test is at the edge of the budget',
      );
      expect(await t.send(edge), ReportOutcome.sent);
    } finally {
      relay.kill();
    }
  });

  test('11. no report string says anonymous; a full relay is "not received"',
      () async {
    for (final lang in ['en', 'es']) {
      final arb = (jsonDecode(
        File('lib/l10n/app_$lang.arb').readAsStringSync(),
      ) as Map)
          .cast<String, Object?>();
      final rpt = {
        for (final e in arb.entries)
          if (e.key.startsWith('rpt') && e.value is String) e.key: e.value,
      };
      expect(rpt.length, greaterThan(40),
          reason: 'the report strings were read');
      for (final e in rpt.entries) {
        expect(
          (e.value! as String).toLowerCase(),
          isNot(anyOf(contains('anonym'), contains('anónim'))),
          reason: '$lang ${e.key}',
        );
      }
    }
    expect(
      File('lib/ui/report_screen.dart')
          .readAsStringSync()
          .toLowerCase()
          .contains('anonym'),
      isFalse,
    );

    // A relay whose store is full answers 503 with Retry-After; the app
    // reads that as not received. Store size 1, so the second report of a
    // different id is refused.
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final port = probe.port;
    await probe.close();
    final relay = await Process.start(
      'node',
      ['server.js'],
      workingDirectory: '../server',
      environment: {
        'PORT': '$port',
        'HOST': '127.0.0.1',
        'LOG_LEVEL': 'silent',
        'REPORTS_TOKEN': 'full-store-token-0123456789abcdefXYZ',
        'REPORTS_MAX_STORED': '1',
      },
    );
    relay.stdout.drain<void>();
    relay.stderr.drain<void>();
    try {
      for (var i = 0; i < 100; i++) {
        try {
          final c = HttpClient();
          final res = await (await c.getUrl(
            Uri.parse('http://127.0.0.1:$port/health'),
          ))
              .close();
          await res.drain<void>();
          c.close(force: true);
          if (res.statusCode == 200) break;
        } catch (_) {}
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      final t = HttpReportTransport(
        Uri.parse('http://127.0.0.1:$port/reports'),
      );
      ReportDraft one() => ReportDraft.build(
            kind: ReportTargetKind.user,
            targetRid: rid,
            reason: ReportReason.spam,
            nowMs: 1700000000000,
            appVersion: '1.0.0',
          );
      final first = one();
      expect(await t.send(first), ReportOutcome.sent);
      expect(await t.send(one()), ReportOutcome.notReceived);
      expect(await t.send(first), ReportOutcome.sent, reason: 'a resend');
    } finally {
      relay.kill();
    }
  });
}
