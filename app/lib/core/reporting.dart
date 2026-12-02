import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'models.dart';

// Reporting an account or its messages (Online Safety Act; the store's
// user-generated-content policy). docs/reporting.md is the description of
// record: every field built here is listed there, and the relay's
// server/reports.js refuses anything else.
//
// The relay cannot read a message, so nothing about content leaves this
// device unless the reporter chooses the specific messages to attach. The
// default is none. The reporter's own identity is not in a report: a report
// carries a random id the reporter is shown, and nothing that links it to
// their account, their contacts or their device.

/// Why someone is being reported. [wire] is what the relay is sent; the
/// relay's list (server/reports.js REASONS) must match.
enum ReportReason {
  spam('spam'),
  harassment('harassment'),
  illegal('illegal'),
  childSafety('child_safety'),
  impersonation('impersonation'),
  other('other');

  const ReportReason(this.wire);
  final String wire;
}

/// What is being reported: the account, or one message of theirs (which is
/// still, on the wire, a report about their account; the message is
/// attached only if the reporter chooses).
enum ReportTargetKind { user, message }

/// Limits the relay enforces; the screen enforces them first.
const int reportNoteMaxChars = 1000;
const int reportMaxMessages = 10;
const int reportMessageMaxChars = 4000;

/// How many recent messages the screen offers to attach.
const int reportCandidateMessages = 20;

/// A build-time override for where reports go (`--dart-define
/// Z_REPORTS_URL=https://…/reports`). Empty: the relay this install already
/// dials, at `/reports`.
const String reportsUrlOverride = String.fromEnvironment('Z_REPORTS_URL');

/// A build-time address shown when the relay cannot take a report (`--dart-
/// define Z_REPORTS_EMAIL=…`). Empty in every build until one is chosen, and
/// then no email fallback is offered.
const String reportsEmail = String.fromEnvironment('Z_REPORTS_EMAIL');

/// One message the reporter chose to attach, as it is sent: who wrote it,
/// when, and its text, decrypted on this device. No message id, no
/// attachment, no reactions.
class ReportedMessage {
  final bool fromReported;
  final int sentAt;
  final String text;
  const ReportedMessage({
    required this.fromReported,
    required this.sentAt,
    required this.text,
  });

  Map<String, Object> toJson() => {
        'from': fromReported ? 'reported' : 'reporter',
        'sentAt': sentAt,
        'text': text,
      };
}

/// Whether [m] can be attached to a report: text the reporter can read,
/// not a notice, not deleted, not a file. Photos, videos, files and voice
/// messages are never attached.
bool reportableMessage(ChatMessage m) =>
    (m.kind == 'text' || m.kind == 'gtext') &&
    !m.deleted &&
    m.body.trim().isNotEmpty;

/// The messages the screen offers, newest last: the last
/// [reportCandidateMessages] that [reportableMessage] allows.
List<ChatMessage> reportCandidates(List<ChatMessage> thread) {
  final ok = thread.where(reportableMessage).toList();
  return ok.length <= reportCandidateMessages
      ? ok
      : ok.sublist(ok.length - reportCandidateMessages);
}

/// 16 random bytes, base64url, no padding: 22 characters. Not derived from
/// anything, so it says nothing about who made it.
String newReportId([Random? random]) {
  final r = random ?? Random.secure();
  final bytes = List<int>.generate(16, (_) => r.nextInt(256));
  return base64Url.encode(bytes).replaceAll('=', '');
}

/// The app version as the report carries it: `x.y.z`, no build number, or
/// `0.0.0` when the platform reported something else.
String reportAppVersion(String raw) {
  final m = RegExp(r'^(\d{1,4})\.(\d{1,4})\.(\d{1,4})').firstMatch(raw.trim());
  return m == null ? '0.0.0' : '${m[1]}.${m[2]}.${m[3]}';
}

/// A report, ready to show and send. [toJson] is exactly what leaves the
/// device; the review screen shows the same fields.
class ReportDraft {
  final String reportId;
  final ReportTargetKind kind;
  final String targetRid;
  final ReportReason reason;
  final String? note;
  final List<ReportedMessage> messages;
  final int createdAt;
  final String appVersion;

  ReportDraft._({
    required this.reportId,
    required this.kind,
    required this.targetRid,
    required this.reason,
    required this.note,
    required this.messages,
    required this.createdAt,
    required this.appVersion,
  });

  /// [nowMs] is rounded down to the minute: precise enough to order and
  /// expire reports, too coarse to match against network logs. A note is
  /// trimmed and cut to [reportNoteMaxChars]; [messages] is cut to
  /// [reportMaxMessages], each text to [reportMessageMaxChars]. Messages
  /// are included only when [includeMessages] is true.
  factory ReportDraft.build({
    required ReportTargetKind kind,
    required String targetRid,
    required ReportReason reason,
    String? note,
    bool includeMessages = false,
    List<ChatMessage> selected = const [],
    required int nowMs,
    required String appVersion,
    String? reportId,
  }) {
    final n = note?.trim() ?? '';
    final cutNote = n.isEmpty
        ? null
        : String.fromCharCodes(n.runes.take(reportNoteMaxChars));
    final msgs = !includeMessages
        ? const <ReportedMessage>[]
        : [
            for (final m
                in selected.where(reportableMessage).take(reportMaxMessages))
              ReportedMessage(
                fromReported: !m.outgoing,
                sentAt: m.ts,
                text: String.fromCharCodes(
                  m.body.runes.take(reportMessageMaxChars),
                ),
              ),
          ];
    return ReportDraft._(
      reportId: reportId ?? newReportId(),
      kind: kind,
      targetRid: targetRid,
      reason: reason,
      note: cutNote,
      messages: msgs,
      createdAt: nowMs - nowMs % 60000,
      appVersion: reportAppVersion(appVersion),
    );
  }

  Map<String, Object?> toJson() => {
        'v': 1,
        'reportId': reportId,
        'target': {
          'kind': kind == ReportTargetKind.user ? 'user' : 'message',
          'rid': targetRid,
        },
        'reason': reason.wire,
        if (note != null) 'note': note,
        if (messages.isNotEmpty)
          'messages': [for (final m in messages) m.toJson()],
        'createdAt': createdAt,
        'appVersion': appVersion,
      };

  /// The same report as plain text, for the email fallback.
  String toPlainText() => const JsonEncoder.withIndent('  ').convert(toJson());
}

/// Where a report goes for the relay at [relayUrl]: [reportsUrlOverride]
/// when the build set one, else the relay's own host at `/reports`, over
/// `https` for a `wss` relay and `http` for a `ws` one. Null when neither
/// gives an address, so a malformed one reaches nowhere unexpected.
Uri? reportsEndpoint(String relayUrl, {String override = reportsUrlOverride}) {
  if (override.isNotEmpty) {
    final o = Uri.tryParse(override.trim());
    return (o != null && o.scheme == 'https' && o.hasAuthority) ? o : null;
  }
  final u = Uri.tryParse(relayUrl.trim());
  if (u == null || !u.hasAuthority) return null;
  final scheme = switch (u.scheme) {
    'wss' => 'https',
    'ws' => 'http',
    _ => null,
  };
  if (scheme == null) return null;
  return Uri(
    scheme: scheme,
    host: u.host,
    port: u.hasPort ? u.port : null,
    path: '/reports',
  );
}

/// How a report was, or was not, delivered.
enum ReportOutcome { sent, rateLimited, refused, unreachable }

/// Sends a report. A seam so the screen can be tested without a network.
abstract class ReportTransport {
  Future<ReportOutcome> send(ReportDraft draft);
}

/// `POST` the report as JSON to [endpoint]. No cookie, no account, no
/// header beyond the content type: the relay is told the report and
/// nothing else.
class HttpReportTransport implements ReportTransport {
  final Uri? endpoint;
  final Duration timeout;
  HttpReportTransport(
    this.endpoint, {
    this.timeout = const Duration(seconds: 20),
  });

  @override
  Future<ReportOutcome> send(ReportDraft draft) async {
    final to = endpoint;
    if (to == null) return ReportOutcome.unreachable;
    final client = HttpClient()
      ..connectionTimeout = timeout
      ..userAgent = null;
    try {
      final req = await client.postUrl(to).timeout(timeout);
      req.headers.contentType = ContentType.json;
      req.write(jsonEncode(draft.toJson()));
      final res = await req.close().timeout(timeout);
      await res.drain<void>();
      return switch (res.statusCode) {
        200 || 201 || 202 => ReportOutcome.sent,
        429 => ReportOutcome.rateLimited,
        _ => res.statusCode >= 500 || res.statusCode == 404
            ? ReportOutcome.unreachable
            : ReportOutcome.refused,
      };
    } catch (_) {
      return ReportOutcome.unreachable;
    } finally {
      client.close(force: true);
    }
  }
}
