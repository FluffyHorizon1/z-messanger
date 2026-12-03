import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:package_info_plus/package_info_plus.dart';

import '../core/chat_service.dart';
import '../core/models.dart';
import '../core/reporting.dart';
import '../l10n/app_localizations.dart';
import 'theme.dart';

// Report an account, or one of its messages (docs/reporting.md).
//
// Four steps, each on screen before the next: why; anything to add, and
// whether to attach messages (off unless the reporter turns it on, and then
// only the ones they tick); a review that shows every field the report
// carries, built from the same object that is sent; and, once it is sent,
// its reference and the offer to block.

/// Open the report flow for [rid] from a screen that has a [ChatService].
/// [mid], when given, is the message the reporter long-pressed: the report
/// is about that message, and it is the one ticked if they attach messages.
Future<void> openReport(
  BuildContext context,
  ChatService svc,
  String rid, {
  String? mid,
}) async {
  final contact = svc.contacts[rid];
  if (contact == null) return;
  var version = '0.0.0';
  try {
    version = (await PackageInfo.fromPlatform()).version;
  } catch (_) {}
  if (!context.mounted) return;
  await Navigator.push(
    context,
    MaterialPageRoute<void>(
      builder: (_) => ReportScreen(
        targetRid: rid,
        targetName: contact.name,
        kind: mid == null ? ReportTargetKind.user : ReportTargetKind.message,
        thread: svc.messagesByChat[rid] ?? const [],
        preselectedMid: mid,
        transport: HttpReportTransport(reportsEndpoint(svc.relayUrl)),
        appVersion: version,
        onBlock: () => svc.blockContact(rid),
      ),
    ),
  );
}

enum _Step { reason, details, review, sent }

class ReportScreen extends StatefulWidget {
  final String targetRid;
  final String targetName;
  final ReportTargetKind kind;
  final List<ChatMessage> thread;
  final String? preselectedMid;
  final ReportTransport transport;
  final String appVersion;

  /// Block the reported account. Null: no block is offered.
  final Future<void> Function()? onBlock;

  /// Milliseconds since the epoch; a seam for tests.
  final int Function() clock;

  /// Where an email fallback goes. Empty: none is offered.
  final String email;

  const ReportScreen({
    super.key,
    required this.targetRid,
    required this.targetName,
    required this.kind,
    required this.thread,
    required this.transport,
    required this.appVersion,
    this.preselectedMid,
    this.onBlock,
    this.clock = _now,
    this.email = reportsEmail,
  });

  static int _now() => DateTime.now().millisecondsSinceEpoch;

  @override
  State<ReportScreen> createState() => _ReportScreenState();
}

class _ReportScreenState extends State<ReportScreen> {
  _Step _step = _Step.reason;
  ReportReason? _reason;
  final _note = TextEditingController();
  bool _attach = false;
  late final List<ChatMessage> _candidates = reportCandidates(widget.thread);
  final Set<String> _ticked = {};
  ReportDraft? _draft;
  bool _sending = false;
  ReportOutcome? _failure;
  bool _blocked = false;
  bool _blockFailed = false;

  @override
  void initState() {
    super.initState();
    final pre = widget.preselectedMid;
    if (pre != null && _candidates.any((m) => m.mid == pre)) _ticked.add(pre);
  }

  @override
  void dispose() {
    _note.dispose();
    super.dispose();
  }

  String _reasonText(AppLocalizations l, ReportReason r) => switch (r) {
        ReportReason.spam => l.rptReasonSpam,
        ReportReason.harassment => l.rptReasonHarassment,
        ReportReason.illegal => l.rptReasonIllegal,
        ReportReason.childSafety => l.rptReasonChildSafety,
        ReportReason.impersonation => l.rptReasonImpersonation,
        ReportReason.other => l.rptReasonOther,
      };

  /// A report as it would be sent now, for its size. Its id is a stand-in of
  /// the same length as a real one.
  ReportDraft _preview() => ReportDraft.build(
        kind: widget.kind,
        targetRid: widget.targetRid,
        reason: _reason ?? ReportReason.other,
        note: _note.text,
        includeMessages: _attach,
        selected: [
          for (final m in _candidates)
            if (_ticked.contains(m.mid)) m,
        ],
        nowMs: widget.clock(),
        appVersion: widget.appVersion,
        reportId: 'x' * 22,
      );

  /// What a person reporting a child's safety is told: emergency services
  /// first, then CEOP. The address is text to select, not a link the app
  /// opens (the app has no browser hand-off).
  Widget _childSafetyHelp(AppLocalizations l) => Column(
        key: const ValueKey('rpt-child-safety-help'),
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            l.rptChildSafetyNote,
            style: TextStyle(color: context.z.danger),
          ),
          const SizedBox(height: 8),
          SelectableText(
            l.rptChildSafetyCeop(reportCeopUrl),
            key: const ValueKey('rpt-ceop'),
          ),
        ],
      );

  void _toReview() {
    if (!_preview().fitsBudget) return;
    setState(() {
      _draft = ReportDraft.build(
        kind: widget.kind,
        targetRid: widget.targetRid,
        reason: _reason!,
        note: _note.text,
        includeMessages: _attach,
        selected: [
          for (final m in _candidates)
            if (_ticked.contains(m.mid)) m,
        ],
        nowMs: widget.clock(),
        appVersion: widget.appVersion,
        // A draft rebuilt after going back keeps its id, so a report the
        // relay took before a lost answer is kept once, not twice.
        reportId: _draft?.reportId,
      );
      _failure = null;
      _step = _Step.review;
    });
  }

  Future<void> _send() async {
    final draft = _draft;
    if (draft == null || _sending) return;
    setState(() {
      _sending = true;
      _failure = null;
    });
    final out = await widget.transport.send(draft);
    if (!mounted) return;
    setState(() {
      _sending = false;
      if (out == ReportOutcome.sent) {
        _step = _Step.sent;
      } else {
        _failure = out;
      }
    });
  }

  Future<void> _block() async {
    final l = AppLocalizations.of(context);
    final onBlock = widget.onBlock;
    if (onBlock == null) return;
    final sure = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.rptBlockConfirmTitle(widget.targetName)),
        content: Text(l.rptBlockConfirmBody(widget.targetName)),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: Text(l.cancel),
          ),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: ctx.z.danger),
            onPressed: () => Navigator.pop(ctx, true),
            child: Text(l.rptBlock),
          ),
        ],
      ),
    );
    if (sure != true) return;
    try {
      await onBlock();
    } catch (_) {
      if (mounted) setState(() => _blockFailed = true);
      return;
    }
    if (!mounted) return;
    setState(() {
      _blocked = true;
      _blockFailed = false;
    });
  }

  bool _back() {
    switch (_step) {
      case _Step.details:
        setState(() => _step = _Step.reason);
        return false;
      case _Step.review:
        if (_sending) return false;
        setState(() => _step = _Step.details);
        return false;
      case _Step.reason:
      case _Step.sent:
        return true;
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final body = switch (_step) {
      _Step.reason => _reasonStep(l),
      _Step.details => _detailsStep(l),
      _Step.review => _reviewStep(l),
      _Step.sent => _sentStep(l),
    };
    return PopScope(
      canPop: _step == _Step.reason || _step == _Step.sent,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) _back();
      },
      child: Scaffold(
        appBar: AppBar(
          title: Text(
            _step == _Step.review ? l.rptReviewTitle : l.rptTitle,
          ),
        ),
        body: SafeArea(child: body),
      ),
    );
  }

  Widget _reasonStep(AppLocalizations l) => ListView(
        padding: const EdgeInsets.symmetric(vertical: 12),
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 4, 16, 8),
            child: Text(
              l.rptReasonPrompt(widget.targetName),
              style: Theme.of(context).textTheme.titleMedium,
            ),
          ),
          for (final r in ReportReason.values)
            ListTile(
              key: ValueKey('rpt-reason-${r.wire}'),
              leading: Icon(
                _reason == r
                    ? Icons.radio_button_checked
                    : Icons.radio_button_unchecked,
                color: _reason == r ? context.z.accent : null,
              ),
              title: Text(_reasonText(l, r)),
              selected: _reason == r,
              onTap: () => setState(() => _reason = r),
            ),
          if (_reason == ReportReason.childSafety)
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
              child: _childSafetyHelp(l),
            ),
          Padding(
            padding: const EdgeInsets.all(16),
            child: FilledButton(
              key: const ValueKey('rpt-next-reason'),
              onPressed: _reason == null
                  ? null
                  : () => setState(() => _step = _Step.details),
              child: Text(l.rptNext),
            ),
          ),
        ],
      );

  Widget _detailsStep(AppLocalizations l) => ListView(
        padding: const EdgeInsets.all(16),
        children: [
          TextField(
            key: const ValueKey('rpt-note'),
            controller: _note,
            onChanged: (_) => setState(() {}),
            maxLength: reportNoteMaxChars,
            maxLines: 4,
            minLines: 2,
            decoration: InputDecoration(labelText: l.rptNoteLabel),
          ),
          const SizedBox(height: 8),
          SwitchListTile(
            key: const ValueKey('rpt-attach'),
            contentPadding: EdgeInsets.zero,
            title: Text(l.rptIncludeMessages),
            subtitle: Text(l.rptIncludeMessagesHelp),
            value: _attach,
            onChanged:
                _candidates.isEmpty ? null : (v) => setState(() => _attach = v),
          ),
          if (_candidates.isEmpty)
            Text(l.rptNoMessages)
          else if (_attach) ...[
            Text(l.rptPickMessages(reportMaxMessages)),
            for (final m in _candidates.reversed)
              CheckboxListTile(
                key: ValueKey('rpt-msg-${m.mid}'),
                contentPadding: EdgeInsets.zero,
                value: _ticked.contains(m.mid),
                onChanged: (v) => setState(() {
                  if (v == true) {
                    if (_ticked.length < reportMaxMessages) _ticked.add(m.mid);
                  } else {
                    _ticked.remove(m.mid);
                  }
                }),
                title:
                    Text(m.body, maxLines: 3, overflow: TextOverflow.ellipsis),
                subtitle: Text(
                  m.outgoing ? l.rptFromYou : widget.targetName,
                ),
              ),
          ],
          const SizedBox(height: 16),
          if (!_preview().fitsBudget)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Text(
                l.rptTooLarge(
                  (_preview().encodedBytes / 1024).ceil(),
                  reportMaxBytes ~/ 1024,
                ),
                key: const ValueKey('rpt-too-large'),
                style: TextStyle(color: context.z.danger),
              ),
            ),
          FilledButton(
            key: const ValueKey('rpt-next-details'),
            // Attaching with nothing ticked would send nothing anyway; the
            // button says so by waiting for a tick. A report over the
            // relay's size limit waits for something to be unticked.
            onPressed: (_attach && _ticked.isEmpty) || !_preview().fitsBudget
                ? null
                : _toReview,
            child: Text(l.rptNext),
          ),
        ],
      );

  String _when(int ms) {
    final m = MaterialLocalizations.of(context);
    final t = DateTime.fromMillisecondsSinceEpoch(ms);
    return [
      m.formatShortDate(t),
      m.formatTimeOfDay(TimeOfDay.fromDateTime(t)),
    ].join(' ');
  }

  Widget _field(String label, String value, {Key? key}) => ListTile(
        key: key,
        contentPadding: EdgeInsets.zero,
        title: Text(label, style: Theme.of(context).textTheme.labelLarge),
        subtitle: SelectableText(value),
      );

  Widget _reviewStep(AppLocalizations l) {
    final d = _draft!;
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Text(l.rptReviewAbout(widget.targetName)),
        const SizedBox(height: 8),
        Text(l.rptReviewIntro),
        const SizedBox(height: 8),
        _field(
          l.rptFieldAccount,
          d.targetRid,
          key: const ValueKey('rpt-field-account'),
        ),
        _field(l.rptFieldReason, _reasonText(l, d.reason)),
        _field(l.rptFieldNote, d.note ?? l.rptFieldNone),
        _field(
          l.rptFieldMessages,
          d.messages.isEmpty
              ? l.rptFieldNone
              : l.rptMessagesCount(d.messages.length),
          key: const ValueKey('rpt-field-messages'),
        ),
        for (final m in d.messages)
          Padding(
            padding: const EdgeInsetsDirectional.only(start: 12, bottom: 8),
            child: Text(
              l.rptMessageHeader(
                m.fromReported ? widget.targetName : l.rptFromYou,
                _when(m.sentAt),
                m.text,
              ),
            ),
          ),
        _field(l.rptFieldTime, _when(d.createdAt)),
        _field(l.rptFieldAppVersion, d.appVersion),
        _field(l.rptFieldReportId, d.reportId),
        const SizedBox(height: 8),
        Text(
          l.rptNotSent,
          style: TextStyle(color: context.z.textSecondary),
        ),
        if (_failure != null) ...[
          const SizedBox(height: 12),
          Text(
            switch (_failure!) {
              ReportOutcome.rateLimited => l.rptFailedRate,
              ReportOutcome.refused => l.rptFailedRefused,
              ReportOutcome.tooLarge => l.rptFailedTooLarge,
              ReportOutcome.notReceived => l.rptFailedFull,
              ReportOutcome.notTaken => l.rptFailedOff,
              ReportOutcome.insecure => l.rptFailedInsecure,
              _ => l.rptFailedUnreachable,
            },
            key: const ValueKey('rpt-failure'),
            style: TextStyle(color: context.z.danger),
          ),
          if (widget.email.isNotEmpty) ...[
            const SizedBox(height: 8),
            Text(l.rptEmailFallback(widget.email)),
            TextButton(
              onPressed: () async {
                await Clipboard.setData(ClipboardData(text: d.toPlainText()));
                if (!mounted) return;
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(content: Text(l.rptCopied)),
                );
              },
              child: Text(l.rptCopy),
            ),
          ],
        ],
        const SizedBox(height: 16),
        FilledButton(
          key: const ValueKey('rpt-send'),
          onPressed: _sending ? null : _send,
          child: Text(
            _sending
                ? l.rptSending
                : (_failure == null ? l.rptSend : l.rptRetry),
          ),
        ),
      ],
    );
  }

  Widget _sentStep(AppLocalizations l) => ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Icon(Icons.check_circle_outline, size: 48, color: context.z.accent),
          const SizedBox(height: 12),
          Text(
            l.rptSentTitle,
            textAlign: TextAlign.center,
            style: Theme.of(context).textTheme.titleLarge,
          ),
          const SizedBox(height: 8),
          SelectableText(l.rptSentBody(_draft!.reportId)),
          if (_draft!.reason == ReportReason.childSafety) ...[
            const SizedBox(height: 12),
            _childSafetyHelp(l),
          ],
          const SizedBox(height: 24),
          if (widget.onBlock != null)
            _blocked
                ? Text(
                    l.rptBlocked(widget.targetName),
                    key: const ValueKey('rpt-blocked'),
                  )
                : OutlinedButton.icon(
                    key: const ValueKey('rpt-block'),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: context.z.danger,
                    ),
                    icon: const Icon(Icons.block),
                    label: Text(l.rptBlockOffer(widget.targetName)),
                    onPressed: _block,
                  ),
          if (_blockFailed)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: Text(
                l.rptBlockFailed,
                key: const ValueKey('rpt-block-failed'),
                style: TextStyle(color: context.z.danger),
              ),
            ),
          const SizedBox(height: 12),
          FilledButton(
            key: const ValueKey('rpt-done'),
            // Blocking deleted the conversation this screen was opened
            // from, so there is nothing to go back to but the list.
            onPressed: () => _blocked
                ? Navigator.popUntil(context, (r) => r.isFirst)
                : Navigator.maybePop(context),
            child: Text(l.rptDone),
          ),
        ],
      );
}
