import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import 'package:z_protocol/z_protocol.dart';

import '../l10n/alert_text.dart';
import '../l10n/app_localizations.dart';
import '../l10n/ttl_text.dart';
import '../l10n/when_text.dart';
import '../core/chat_service.dart';
import '../core/key_transparency.dart';
import '../core/models.dart';
import 'disappearing_timer.dart';
import 'report_screen.dart';
import 'theme.dart';

class ContactInfoScreen extends StatefulWidget {
  final String rid;
  const ContactInfoScreen({super.key, required this.rid});

  @override
  State<ContactInfoScreen> createState() => _ContactInfoScreenState();
}

class _ContactInfoScreenState extends State<ContactInfoScreen> {
  String? _safety;
  PqDisplay? _safetyFor;

  @override
  void initState() {
    super.initState();
    final svc = context.read<ChatService>();
    // ADR 0021: opening this screen on a contact whose post-quantum key we do
    // not hold asks for it, so the upgrade does not wait for their next
    // message. Bounded like any re-send; nothing if it is already held.
    svc.requestPqIdentity(widget.rid);
    // Phase 35: a contact whose device list changed is checked against the
    // log at the next scheduled refresh — or now, when the user opens this
    // screen to look at it. A whole refresh of the usual shape, every bucket
    // and decoy, never a question about this contact alone; nothing at all
    // when their list has not changed since the last one.
    svc.kt.checkIfListChanged(widget.rid).ignore();
    _load(svc);
  }

  /// The number is not fixed for the life of the screen: it moves the moment
  /// a post-quantum key arrives and matches (§18.5), or — ADR 0021 — the
  /// moment both sides hold each other's key. Recomputing when what the
  /// number is made of changes is what stops this screen showing the old
  /// number while the rest of the app has moved on — the exact confusion
  /// 13.3 exists to avoid, on the one screen meant to resolve it.
  void _load(ChatService svc) {
    final want = svc.contacts[widget.rid]?.pqDisplay;
    if (want == null || want == _safetyFor) return;
    _safetyFor = want;
    svc.safetyNumberWith(widget.rid).then((s) {
      if (mounted && svc.contacts[widget.rid]?.pqDisplay == want) {
        setState(() => _safety = s);
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final svc = context.watch<ChatService>();
    final contact = svc.contacts[widget.rid];
    if (contact == null) {
      return Scaffold(body: Center(child: Text(l.ciContactRemoved)));
    }
    _load(svc);
    // 44.5 (ADR 0033 §2, decision 3): the link to the device they were added
    // from, said beside the number; and, for a contact added on this version
    // or later, required before the pill says "post-quantum".
    final link = svc.deviceLinkWith(widget.rid);
    final linkRequired = svc.deviceLinkRequired(widget.rid);
    final linkLine = _deviceLinkLine(l, contact, link, linkRequired);
    final pillLink = svc.deviceLinkForPill(widget.rid);

    return Scaffold(
      appBar: AppBar(title: Text(contact.name)),
      body: ListView(
        padding: EdgeInsets.fromLTRB(
          16,
          16,
          16,
          16 + MediaQuery.paddingOf(context).bottom,
        ),
        children: [
          Center(
            child: CircleAvatar(
              radius: 40,
              backgroundColor: context.z.surfaceAlt,
              child: Text(
                contact.name.isNotEmpty ? contact.name[0].toUpperCase() : '?',
                style: TextStyle(
                  fontSize: 32,
                  color: context.z.accent,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ),
          ),
          const SizedBox(height: 8),
          Center(
            child: Text(
              l.ciRoutingId(contact.rid.substring(0, 16)),
              style: TextStyle(
                fontSize: 11,
                fontFamily: 'monospace',
                color: context.z.textSecondary,
              ),
            ),
          ),
          const SizedBox(height: 24),
          if (contact.addedByDevice != null) ...[
            // 13.7: this contact arrived from another of the user's own
            // devices rather than from a scan made here. Saying so is the
            // check on the one thing a linked device can assert with no scan
            // behind it — a chat that appears on its own should look like
            // something that happened, not something the user did.
            _Banner(
              tone: context.z.accent,
              icon: Icons.devices_outlined,
              title: l.ciAddedOnDevice(contact.addedByDevice!),
              body: l.ciAddedOnDeviceBody,
            ),
            const SizedBox(height: 12),
          ],
          if (svc.pqListAlerts[widget.rid] != null) ...[
            // §18.9: the signature that makes their device list unforgeable by
            // a quantum adversary was claimed and never arrived. Nothing is
            // broken today, which is exactly why it has to be said out loud —
            // a list that stays classical for ever looks like nothing at all.
            _Banner(
              tone: context.z.warn,
              icon: Icons.cloud_off_outlined,
              title: l.ciPqSigMissing,
              body: devlistAlertText(
                l,
                svc.pqListAlerts[widget.rid]!,
                contact.name,
              ),
            ),
            const SizedBox(height: 12),
          ],
          if (contact.pqMismatch) ...[
            _Banner(
              tone: context.z.danger,
              icon: Icons.gpp_bad_outlined,
              title: l.ciPqRefused,
              body: l.ciPqRefusedBody(contact.name),
            ),
            const SizedBox(height: 12),
          ],
          if (link == DeviceLink.refused) ...[
            // 44.5 (ADR 0033 §2): the attestation of the device they were
            // added from was refused — for every contact, added before this
            // version or since, as a key that misses its commitment is.
            _Banner(
              key: const ValueKey('ci-device-link-refused-banner'),
              tone: context.z.danger,
              icon: Icons.phonelink_erase_outlined,
              title: l.ciDeviceLinkRefusedTitle,
              body: l.ciDeviceLinkRefusedBody(contact.name),
            ),
            const SizedBox(height: 12),
          ],
          if (link == DeviceLink.keyChanged) ...[
            // 4.9.0 (§18.11): that device's attestation came with another
            // post-quantum account key than the one held for them — not
            // refused, since an honest restore of an old backup does this,
            // and not checked, since nothing here can check it.
            _Banner(
              key: const ValueKey('ci-pq-key-changed-banner'),
              tone: context.z.warn,
              icon: Icons.key_off_outlined,
              title: l.ciPqKeyChangedTitle,
              body: l.ciPqKeyChangedBody(contact.name),
            ),
            const SizedBox(height: 12),
          ],
          if (svc.readerBehind(widget.rid)) ...[
            // ADR 0029: this account's list is v2-only now, and one of their
            // devices has said by what it sends that it runs an older app. A
            // fact about their app, in the neutral tone the "added on another
            // device" notice uses — not an alarm about either account.
            _Banner(
              tone: context.z.accent,
              icon: Icons.info_outline,
              title: l.ciReaderBehind,
              body: l.ciReaderBehindBody(contact.name),
            ),
            const SizedBox(height: 12),
          ],
          // 7.7b (ADR 0006): where this account stands in the transparency
          // log. One line in the good and neutral cases; a banner when it
          // changes what is sent.
          ..._ktSection(context, l, svc, contact),
          // §21.8: added through a handle lookup found, after the fact, to be
          // a history the handle service's witness never saw, or whose answer
          // the witness never confirmed — said beside the number that settles
          // it, until dismissed in the chat.
          if (svc.handles.forkWarningForContact(widget.rid) case final w?) ...[
            _Banner(
              tone: w.isFork ? context.z.danger : context.z.warn,
              icon:
                  w.isFork ? Icons.gpp_bad_outlined : Icons.gpp_maybe_outlined,
              title: w.isFork ? l.hdlForkAfterTitle : l.hdlUnconfirmedTitle,
              body:
                  (w.isFork ? l.hdlForkAfterContact : l.hdlUnconfirmedContact)(
                w.handle,
                whenText(context, w.lookedUpMs),
              ),
            ),
            const SizedBox(height: 12),
          ],
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Icon(Icons.security, size: 18, color: context.z.accent),
                      const SizedBox(width: 8),
                      Text(
                        l.ciSafetyNumber,
                        style: const TextStyle(fontWeight: FontWeight.w700),
                      ),
                      const Spacer(),
                      _AssurancePill(
                        display: contact.pqDisplay,
                        requiredLink: pillLink,
                      ),
                    ],
                  ),
                  const SizedBox(height: 12),
                  if (_safety == null)
                    const Center(child: CircularProgressIndicator())
                  else
                    Center(
                      child: Text(
                        _wrap(_safety!),
                        textAlign: TextAlign.center,
                        style: const TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 16,
                          height: 1.8,
                          letterSpacing: 1,
                        ),
                      ),
                    ),
                  const SizedBox(height: 12),
                  Text(
                    l.ciSafetyCompare,
                    style: TextStyle(
                      fontSize: 12,
                      color: context.z.textSecondary,
                      height: 1.5,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    _pqBlurb(l, contact),
                    style: TextStyle(
                      fontSize: 12,
                      color: context.z.textSecondary,
                      height: 1.5,
                    ),
                  ),
                  // Beside the number, the link to the device they were added
                  // from (44.5, ADR 0033 §2): post-quantum when their account
                  // attested it, or (44.6, §4) when the digits of the
                  // post-quantum invite that added them were compared, which
                  // vouches for its keys; refused; or, once their key is
                  // confirmed, classical. With what it is to a screen reader.
                  if (linkLine != null) ...[
                    const SizedBox(height: 8),
                    Semantics(
                      container: true,
                      excludeSemantics: true,
                      label: l.ciDeviceLinkLabel(linkLine.text),
                      child: Text(
                        linkLine.text,
                        key: ValueKey(linkLine.key),
                        style: TextStyle(
                          fontSize: 12,
                          color: switch (link) {
                            DeviceLink.refused => context.z.danger,
                            DeviceLink.keyChanged => context.z.warn,
                            _ => context.z.textSecondary,
                          },
                          height: 1.5,
                        ),
                      ),
                    ),
                  ],
                  if (contact.assurance == IdentityAssurance.hybrid) ...[
                    const SizedBox(height: 8),
                    Text(
                      // 26.3: "cannot be forged" is said of the keys messages
                      // are encrypted to only when the signature covers them
                      // — a v2-only list (ADR 0017 stage 2); a list signed
                      // today is covered post-quantum for its membership.
                      svc.deviceAssuranceWith(widget.rid) !=
                              DeviceAssurance.hybrid
                          ? l.ciDevListClassical
                          : svc.deviceListCoversKeys(widget.rid)
                              ? l.ciDevListHybridKeys
                              : l.ciDevListHybrid,
                      style: TextStyle(
                        fontSize: 12,
                        color: context.z.textSecondary,
                        height: 1.5,
                      ),
                    ),
                  ],
                  if (svc.verificationWith(widget.rid) !=
                      VerificationState.unverified) ...[
                    const SizedBox(height: 12),
                    _VerificationNotice(
                      state: svc.verificationWith(widget.rid),
                      name: contact.name,
                    ),
                  ],
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: Text(
                      _switchLabel(l, svc.verificationWith(widget.rid)),
                    ),
                    value: svc.verificationWith(widget.rid) ==
                        VerificationState.verified,
                    activeThumbColor: context.z.ok,
                    onChanged: (v) => svc.setVerified(widget.rid, v),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          // 26.3: the card above is about who they are; this is about the
          // messages, which travel on ratchets with a post-quantum state of
          // their own.
          MessagePqNotice.contact(
            l,
            svc.messagePqWith(widget.rid),
            contact.name,
          ),
          const SizedBox(height: 8),
          ListTile(
            leading: const Icon(Icons.timer_outlined),
            title: Text(l.disappearingMessages),
            subtitle: Text(ttlText(l, contact.ttlSec)),
            // Opens the same picker as the chat screen's timer icon; this row
            // used to be the only one here with no onTap, a read-only display
            // between three interactive rows.
            onTap: () => pickDisappearingTimer(context, widget.rid),
          ),
          ListTile(
            leading: const Icon(Icons.edit_outlined),
            title: Text(l.ciRename),
            onTap: () async {
              final ctrl = TextEditingController(text: contact.name);
              final name = await showDialog<String>(
                context: context,
                builder: (ctx) => AlertDialog(
                  title: Text(l.ciRenameContact),
                  content: TextField(controller: ctrl, autofocus: true),
                  actions: [
                    TextButton(
                      onPressed: () => Navigator.pop(ctx),
                      child: Text(l.cancel),
                    ),
                    FilledButton(
                      onPressed: () => Navigator.pop(ctx, ctrl.text.trim()),
                      child: Text(l.save),
                    ),
                  ],
                ),
              );
              if (name != null && name.isNotEmpty) {
                await svc.renameContact(widget.rid, name);
              }
            },
          ),
          ListTile(
            leading: Icon(Icons.refresh, color: context.z.accent),
            title: Text(l.ciResetSession),
            subtitle: Text(l.ciResetSessionHelp),
            onTap: () async {
              // Resetting throws away every ratchet session with the contact
              // and the skipped-message keys, and anything the relay still
              // holds for the old chain can never be decrypted — as
              // destructive as the actions below it, and until now the only
              // one that asked nothing before doing it (the 2026-09-14
              // review's finding 40).
              final sure = await showDialog<bool>(
                context: context,
                builder: (ctx) => AlertDialog(
                  title: Text(l.ciResetTitle),
                  content: Text(l.ciResetBody),
                  actions: [
                    TextButton(
                      onPressed: () => Navigator.pop(ctx, false),
                      child: Text(l.cancel),
                    ),
                    FilledButton(
                      style: FilledButton.styleFrom(
                        backgroundColor: context.z.danger,
                      ),
                      onPressed: () => Navigator.pop(ctx, true),
                      child: Text(l.ciResetConfirm),
                    ),
                  ],
                ),
              );
              if (sure != true) return;
              await svc.resetSecureSession(widget.rid);
              if (context.mounted) {
                ScaffoldMessenger.of(
                  context,
                ).showSnackBar(SnackBar(content: Text(l.ciResetSessionDone)));
              }
            },
          ),
          // Online Safety Act / store policy: a way to report the account
          // (docs/reporting.md). Opens the report flow; nothing is sent
          // until its review screen's button is pressed.
          ListTile(
            key: const ValueKey('ci-report'),
            leading: Icon(Icons.flag_outlined, color: context.z.danger),
            title: Text(l.rptReportContact(contact.name)),
            subtitle: Text(l.rptReportContactHelp),
            onTap: () => openReport(context, svc, widget.rid),
          ),
          ListTile(
            leading: Icon(Icons.delete_outline, color: context.z.danger),
            title: Text(
              l.ciDeleteContact,
              style: TextStyle(color: context.z.danger),
            ),
            onTap: () async {
              // Deleting a contact takes nobody out of a group: a group I
              // am in that names them goes on doing so, and the dialog says
              // what that keeps (`contact_erasure_test` 6).
              final shared = svc.groupsNaming(widget.rid);
              final sure = await showDialog<bool>(
                context: context,
                builder: (ctx) => AlertDialog(
                  title: Text(l.ciDeleteTitle),
                  content: SingleChildScrollView(
                    child: Text(
                      shared.isEmpty
                          ? l.ciDeleteBody
                          : l.ciDeleteBodyInGroups(
                              shared.length,
                              shared.map((g) => g.name).join(', '),
                            ),
                    ),
                  ),
                  actions: [
                    TextButton(
                      onPressed: () => Navigator.pop(ctx, false),
                      child: Text(l.cancel),
                    ),
                    FilledButton(
                      style: FilledButton.styleFrom(
                        backgroundColor: context.z.danger,
                      ),
                      onPressed: () => Navigator.pop(ctx, true),
                      child: Text(l.delete),
                    ),
                  ],
                ),
              );
              if (sure == true && context.mounted) {
                await svc.deleteContact(widget.rid);
                if (context.mounted) {
                  Navigator.popUntil(context, (r) => r.isFirst);
                }
              }
            },
          ),
        ],
      ),
    );
  }

  String _wrap(String safety) {
    final groups = safety.split(' ');
    final lines = <String>[];
    for (var i = 0; i < groups.length; i += 4) {
      lines.add(groups.skip(i).take(4).join('  '));
    }
    return lines.join('\n');
  }
}

/// What the number on screen actually covers, and why (ADR 0021).
///
/// Keyed on [PqDisplay] rather than [IdentityAssurance] because they answer
/// different questions. Assurance is what the key may be TRUSTED for — a
/// candidate confirms nothing until it is compared, so it never reads as
/// hybrid. This is what the sixty digits are DERIVED from, and the user needs
/// both: which number this is, and what confirming it would buy.
///
/// A key a post-quantum invite's reveal carried (44.6) is said to have come
/// that way: it never crossed a session, and nothing was scanned.
String _pqBlurb(AppLocalizations l, Contact c) => switch (c.pqDisplay) {
      PqDisplay.classical => l.ciBlurbClassical,
      PqDisplay.pending => l.ciBlurbPending,
      PqDisplay.waitingForThem => l.ciBlurbWaiting,
      PqDisplay.unverified => l.ciBlurbCandidate,
      PqDisplay.postQuantum =>
        c.pqFromConnect ? l.ciBlurbHybridConnect : l.ciBlurbHybrid,
      PqDisplay.mismatch => l.ciBlurbRefused,
    };

/// 44.5 (ADR 0033 §2): what is said, beside the number, of the link to the
/// device [c] was added from, and the key the line carries — or nothing,
/// while their post-quantum key is not confirmed and nothing is known of the
/// link: no `pqdc` is judged under a key nothing has checked (§18.2), and the
/// blurb above already says what is missing.
///
/// 4.9.0: a `pqdc` that came with another post-quantum account key than the
/// one held for them is said as that, with the banner above: not refused,
/// and not checked.
///
/// Classical reads three ways. For a contact added by a post-quantum invite
/// whose digits were not compared, it says the digits were what would have
/// vouched, since no other attestation is sent to a contact added that way
/// — a contact such an invite adds is not required to be linked, and keeps
/// the pill 44.6 gave it. Otherwise, for a contact added before this
/// version (decision 3: shown) it is a fact that was always so; and for one
/// added since (required) it says the screen waits for the link.
({String text, String key})? _deviceLinkLine(
  AppLocalizations l,
  Contact c,
  DeviceLink link,
  bool required,
) {
  switch (link) {
    case DeviceLink.ceremony:
      return (text: l.ciDeviceLinkConnect, key: 'ci-device-link-connect');
    case DeviceLink.attested:
      return (text: l.ciDeviceLinkAttested, key: 'ci-device-link-attested');
    case DeviceLink.refused:
      return (text: l.ciDeviceLinkRefused, key: 'ci-device-link-refused');
    case DeviceLink.keyChanged:
      return (
        text: l.ciDeviceLinkKeyChanged,
        key: 'ci-device-link-key-changed',
      );
    case DeviceLink.classical:
      if (c.assurance != IdentityAssurance.hybrid) return null;
      final text = c.connectV3
          ? l.ciDeviceLinkClassicalInvite
          : required
              ? l.ciDeviceLinkClassicalRequired
              : l.ciDeviceLinkClassical;
      return (text: text, key: 'ci-device-link-classical');
  }
}

String _switchLabel(AppLocalizations l, VerificationState s) => switch (s) {
      VerificationState.verified => l.ciSwitchVerified,
      VerificationState.upgradedReverify => l.ciSwitchComparedAgain,
      VerificationState.changedUnexpectedly => l.ciSwitchComparedAgain,
      VerificationState.unverified => l.ciSwitchMarkVerified,
    };

/// Which state (§18.3, ADR 0021) this identity is actually in. Shown rather
/// than inferred, because the classical view of a v3 code works perfectly on
/// its own — which makes it very easy to present an identity as post-quantum
/// when all that has happened is a scan.
///
/// The "unconfirmed" pill is deliberately NOT the green one: the number below
/// it is post-quantum, but nothing has checked that the key it was derived
/// from is theirs. Comparing it is what makes it green.
///
/// 44.5 (ADR 0033 decision 3): nor is it green for a contact added on this
/// version or later until the device they were added from is linked
/// post-quantum too ([requiredLink], `ChatService.deviceLinkForPill`): their
/// key can be theirs and confirmed while the device the chat runs on is
/// someone else's, and the number — which covers the two accounts — reads
/// the same either way, so "post-quantum" with the number compared would say
/// more than anything has checked. A contact added before keeps the pill it
/// had (null), and so, as built, does one whose link is then refused
/// (`pillSaysRefusedForEarlierContacts`): the banner and the line say it.
class _AssurancePill extends StatelessWidget {
  final PqDisplay display;
  final DeviceLink? requiredLink;
  const _AssurancePill({required this.display, this.requiredLink});

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final link = requiredLink;
    final (label, tone) = switch (display) {
      PqDisplay.classical => (l.ciPillClassical, context.z.textSecondary),
      PqDisplay.pending => (l.ciPillPqPending, context.z.warn),
      PqDisplay.waitingForThem => (l.ciPillPqWaiting, context.z.textSecondary),
      PqDisplay.unverified => (l.ciPillPqUnconfirmed, context.z.warn),
      PqDisplay.postQuantum when link == DeviceLink.refused => (
          l.ciPillDeviceLinkRefused,
          context.z.danger,
        ),
      PqDisplay.postQuantum
          when link == DeviceLink.classical || link == DeviceLink.keyChanged =>
        (l.ciPillDeviceLinkClassical, context.z.warn),
      PqDisplay.postQuantum => (l.ciPillPq, context.z.ok),
      PqDisplay.mismatch => (l.ciPillPqRefused, context.z.danger),
    };
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: tone.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: tone.withValues(alpha: 0.4)),
      ),
      child: Text(
        label,
        style: TextStyle(
          fontSize: 11,
          color: tone,
          fontWeight: FontWeight.w600,
        ),
      ),
    );
  }
}

/// What the tick is worth, in words. The upgrade case is the whole point:
/// a number that changed is indistinguishable from an attack unless the app
/// says which one this is.
class _VerificationNotice extends StatelessWidget {
  final VerificationState state;
  final String name;
  const _VerificationNotice({required this.state, required this.name});

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return switch (state) {
      VerificationState.verified => _Banner(
          tone: context.z.ok,
          icon: Icons.verified_user_outlined,
          title: l.ciNoticeVerified,
          body: l.ciNoticeVerifiedBody(name),
        ),
      VerificationState.upgradedReverify => _Banner(
          tone: context.z.warn,
          icon: Icons.upgrade,
          title: l.ciNoticeUpgraded,
          body: l.ciNoticeUpgradedBody(name),
        ),
      VerificationState.changedUnexpectedly => _Banner(
          tone: context.z.danger,
          icon: Icons.gpp_maybe_outlined,
          title: l.ciNoticeChanged,
          body: l.ciNoticeChangedBody(name),
        ),
      VerificationState.unverified => const SizedBox.shrink(),
    };
  }
}

List<Widget> _ktSection(
  BuildContext context,
  AppLocalizations l,
  ChatService svc,
  Contact contact,
) {
  final st = svc.kt.statusOf(contact.rid);
  final String body;
  Color tone = context.z.textSecondary;
  IconData icon = Icons.fact_check_outlined;
  if (svc.kt.health == KtHealth.off) {
    body = l.ciKtOff;
  } else if (st == null) {
    body = l.ciKtUnchecked;
  } else {
    switch (st.state) {
      case KtContactState.confirmed:
        body = l.ciKtConfirmed(st.logVersion ?? 0);
        tone = context.z.ok;
      case KtContactState.unlogged:
        body = l.ciKtUnlogged;
      case KtContactState.unconfirmed:
        body = l.ciKtUnconfirmed(st.heldVersion ?? 0, st.logVersion ?? 0);
        tone = context.z.warn;
        icon = Icons.gpp_maybe_outlined;
      case KtContactState.conflict:
        body = l.ciKtConflict(st.logVersion ?? 0);
        tone = context.z.danger;
        icon = Icons.gpp_bad_outlined;
    }
  }
  return [
    _Banner(tone: tone, icon: icon, title: l.ciKtTitle, body: body),
    const SizedBox(height: 12),
  ];
}

class _Banner extends StatelessWidget {
  final Color tone;
  final IconData icon;
  final String title;
  final String body;
  const _Banner({
    super.key,
    required this.tone,
    required this.icon,
    required this.title,
    required this.body,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: tone.withValues(alpha: 0.10),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: tone.withValues(alpha: 0.4)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, size: 18, color: tone),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w700,
                    color: tone,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  body,
                  style: TextStyle(
                    fontSize: 12,
                    height: 1.5,
                    color: context.z.textPrimary,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

/// 26.3: whether the MESSAGES of a chat are protected by the post-quantum key
/// exchange right now — the question the green "Post-quantum" pill does not
/// answer, because the pill is about the identity (ML-DSA-65) and the safety
/// number, not about the ratchets the messages travel on.
///
/// It says no more than the sessions do ([MessagePq]): post-quantum only when
/// every channel the messages use is post-quantum both ways, and otherwise
/// which channels are not, in words. A channel that does not exist yet is
/// not post-quantum, and is said to be so.
class MessagePqNotice extends StatelessWidget {
  final bool protected;
  final String body;

  const MessagePqNotice._({required this.protected, required this.body});

  /// For the chat with [name].
  factory MessagePqNotice.contact(
    AppLocalizations l,
    MessagePq pq,
    String name,
  ) {
    if (pq.all) {
      return MessagePqNotice._(protected: true, body: l.ciMsgPqBody);
    }
    final missing = [
      if (!pq.contact) l.ciMsgChanContact(name),
      if (pq.theirOtherPq < pq.theirOther)
        l.ciMsgChanTheirOther(pq.theirOther - pq.theirOtherPq, name),
      if (pq.minePq < pq.mine) l.ciMsgChanMine(pq.mine - pq.minePq),
    ];
    return MessagePqNotice._(
      protected: false,
      body: l.ciMsgNotYetBody(missing.join(', ')),
    );
  }

  /// For a group: [names] are the members [GroupMessagePq.notYet] lists, as
  /// the group screen names them.
  factory MessagePqNotice.group(
    AppLocalizations l,
    GroupMessagePq pq,
    List<String> names,
  ) {
    if (pq.all) {
      return MessagePqNotice._(protected: true, body: l.grpMsgPqBody);
    }
    final missing = [
      ...names,
      if (pq.minePq < pq.mine) l.ciMsgChanMine(pq.mine - pq.minePq),
    ];
    return MessagePqNotice._(
      protected: false,
      body: l.ciMsgNotYetBody(missing.join(', ')),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final title = protected ? l.ciMsgPqTitle : l.ciMsgNotYetTitle;
    // The protected state in the success colour, the other in the warning
    // one: it is not an alarm — it is normal for the first moments of a
    // chat — but it is a weaker protection than the rest of the screen
    // implies, and it should not look like the good state.
    final tone = protected ? context.z.ok : context.z.warn;
    return Semantics(
      container: true,
      excludeSemantics: true,
      label: [title, body].join('\n'),
      child: Container(
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: tone.withValues(alpha: 0.10),
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: tone.withValues(alpha: 0.4)),
        ),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(
              protected
                  ? Icons.enhanced_encryption_outlined
                  : Icons.lock_clock_outlined,
              size: 18,
              color: tone,
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    title,
                    style: TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w700,
                      color: tone,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    body,
                    style: TextStyle(
                      fontSize: 12,
                      height: 1.5,
                      color: context.z.textPrimary,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
