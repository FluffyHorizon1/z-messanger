import 'dart:typed_data';

import 'identity.dart';
import 'multidevice.dart';
import 'session.dart';
import 'util.dart';

/// Multi-device messaging engine (M2).
///
/// From THIS device's point of view, messaging an account is just running one
/// Double Ratchet per *target device* — where the targets are the contact's
/// devices, plus your OWN other devices (so a message you send is mirrored to
/// your desktop, and one you receive is too). [AccountSession] holds one
/// [Conversation] per target device and does two things:
///
///   * encrypt(plaintext) → fans the message out, producing one opaque payload
///     per target device, each addressed to that device's routing id.
///   * decryptFrom(senderDeviceRid, payload) → routes an inbound payload to the
///     session for the device it came from.
///
/// Every per-device [Conversation] is the existing, audited ratchet — the keys
/// just happen to be device keys instead of identity keys. The relay is
/// untouched: each target routing id is an ordinary mailbox.

/// A device we send to: its public Ed25519 (→ routing id) and X25519 (→ ratchet)
/// keys. Build one from a [DeviceCertificate] in a contact's [AccountBundle].
class DeviceTarget {
  final Uint8List edPub;
  final Uint8List xPub;

  DeviceTarget({required this.edPub, required this.xPub});

  factory DeviceTarget.fromCert(DeviceCertificate c) =>
      DeviceTarget(edPub: c.deviceEdPub, xPub: c.deviceXPub);

  Future<String> routingId() async => b64url(await sha256Bytes(edPub));

  /// A bundle usable by [Conversation]. The binding signature is unused here
  /// (device authenticity is established by the account's [DeviceCertificate]
  /// at the contact layer, not inside the ratchet), so it is left empty.
  ContactBundle asBundle() =>
      ContactBundle(edPub: edPub, xPub: xPub, bindingSig: Uint8List(0));
}

/// One fanned-out ciphertext and the device mailbox it goes to.
class FanoutMessage {
  final String routingId;
  final String payload;
  FanoutMessage(this.routingId, this.payload);
}

class AccountSession {
  /// This device, expressed as a [ZIdentity] over its own device keys.
  final ZIdentity myDevice;

  /// targetDeviceRoutingId → the ratchet with that device.
  final Map<String, Conversation> _convs;

  /// The post-quantum clocks every conversation here runs on, including one
  /// added later ([addTarget]). Required wherever a session is built: these
  /// channels — the self-sync mirror of every message, a contact's other
  /// devices — were built with both at zero until 26.2, and so never re-made
  /// a withheld offer and never re-keyed (PROTOCOL §17.8).
  PqIntervals _intervals;

  AccountSession._(this.myDevice, this._convs, this._intervals);

  /// Build (or rebuild) an account session for a set of target devices.
  static Future<AccountSession> create(
    AccountIdentity me,
    List<DeviceTarget> targets, {
    required PqIntervals intervals,
  }) async {
    final myDevice = await ZIdentity.fromSeeds(
      edSeed: me.deviceEdSeed,
      xSeed: me.deviceXSeed,
    );
    final convs = <String, Conversation>{};
    for (final t in targets) {
      convs[await t.routingId()] = await Conversation.create(
        myDevice,
        t.asBundle(),
        intervals: intervals,
      );
    }
    return AccountSession._(myDevice, convs, intervals);
  }

  /// The clocks; setting them re-applies them to every conversation held.
  PqIntervals get pqIntervals => _intervals;
  set pqIntervals(PqIntervals i) {
    _intervals = i;
    for (final c in _convs.values) {
      c.pqIntervals = i;
    }
  }

  /// The device mailboxes this session will fan out to.
  List<String> get targetRoutingIds => _convs.keys.toList();

  bool hasTarget(String routingId) => _convs.containsKey(routingId);

  /// The conversation with one target device, to read its state — whether
  /// it is post-quantum, and at which generation. Messages go through this
  /// session ([encrypt], [encryptFor], [decryptFrom]), never through the
  /// conversation directly.
  Conversation? targetConversation(String routingId) => _convs[routingId];

  /// Add a newly-learned device (e.g. from a device-list update, M4). No-op if
  /// already present.
  Future<void> addTarget(DeviceTarget t) async {
    final rid = await t.routingId();
    if (_convs.containsKey(rid)) return;
    _convs[rid] = await Conversation.create(
      myDevice,
      t.asBundle(),
      intervals: _intervals,
    );
  }

  /// Forget a revoked/removed device.
  void removeTarget(String routingId) => _convs.remove(routingId);

  /// Open the ratchet with every target device for which THIS device is the
  /// designated initiator, by encrypting one [helloPlaintext] per such device.
  /// This mirrors the contact-add hello: the designated side proactively opens
  /// the session so establishment is deterministic instead of racing the first
  /// real (best-effort) message. Non-initiator targets are skipped — they
  /// establish on receipt. Persist this session's state BEFORE sending (same
  /// rule as [encrypt]).
  Future<List<FanoutMessage>> openInitiatorSessions(
    Uint8List helloPlaintext, {
    int? nowMs,
  }) async {
    final out = <FanoutMessage>[];
    for (final e in _convs.entries) {
      if (e.value.isDesignatedInitiator) {
        out.add(
          FanoutMessage(
            e.key,
            await e.value.encrypt(helloPlaintext, nowMs: nowMs),
          ),
        );
      }
    }
    return out;
  }

  /// Encrypt once per target device. Returns one payload per mailbox; the
  /// caller sends each to its routing id. Persist this session's state BEFORE
  /// sending (same rule as [Conversation.encrypt]).
  ///
  /// Targets in [except] are skipped entirely — their ratchets do not
  /// advance — for a device the transparency log has not confirmed
  /// (PROTOCOL.md §19, ADR 0006's "unconfirmed" state): a message it must
  /// not receive is not encrypted for it, so nothing is lost or skipped when
  /// it is confirmed later.
  Future<List<FanoutMessage>> encrypt(
    Uint8List plaintext, {
    int? nowMs,
    Set<String> except = const {},
  }) async {
    final out = <FanoutMessage>[];
    for (final e in _convs.entries) {
      if (except.contains(e.key)) continue;
      // v2: a pending post-quantum offer rides ahead of the message.
      final offer = await e.value.takePqOfferPayload(nowMs: nowMs);
      if (offer != null) out.add(FanoutMessage(e.key, offer));
      out.add(
        FanoutMessage(e.key, await e.value.encrypt(plaintext, nowMs: nowMs)),
      );
    }
    return out;
  }

  /// Encrypt for exactly ONE target device (by routing id), not the whole fan.
  /// Used to send a device its final device-list removal notice (7.7a) over the
  /// still-open pairwise session, just before the target is forgotten. Returns
  /// null if no session is held for that device. Persist BEFORE sending.
  ///
  /// [sid] pins the session it goes out on ([Conversation.encryptOnSession]):
  /// null, and nothing sent, if that session cannot be sent on.
  Future<FanoutMessage?> encryptFor(
    String routingId,
    Uint8List plaintext, {
    int? nowMs,
    String? sid,
  }) async {
    final conv = _convs[routingId];
    if (conv == null) return null;
    if (sid != null) {
      final p = await conv.encryptOnSession(sid, plaintext, nowMs: nowMs);
      return p == null ? null : FanoutMessage(routingId, p);
    }
    return FanoutMessage(
      routingId,
      await conv.encrypt(plaintext, nowMs: nowMs),
    );
  }

  /// The post-quantum offer due to ONE target device now, if any — the
  /// initial offer (opening a session to carry it if there is none), or one
  /// said again ([Conversation.takePqOfferPayload]). For a caller that needs
  /// that device's channel post-quantum before it sends something, and so
  /// cannot wait for the offer to ride its next message. Null when nothing
  /// is due, when this side does not offer to that device, or when no
  /// session is held for it. Persist BEFORE sending.
  Future<FanoutMessage?> takePqOfferFor(String routingId, {int? nowMs}) async {
    final conv = _convs[routingId];
    if (conv == null) return null;
    final offer = await conv.takePqOfferPayload(nowMs: nowMs);
    return offer == null ? null : FanoutMessage(routingId, offer);
  }

  /// Decrypt an inbound payload known to have come from [senderDeviceRid].
  /// Throws [UnknownSessionException] if we hold no session for that device.
  /// The result may carry a [DecryptResult.pqOfferPayload] that the caller
  /// must send back to [senderDeviceRid].
  Future<DecryptResult> decryptFrom(
    String senderDeviceRid,
    String payload, {
    int? nowMs,
  }) async {
    final conv = _convs[senderDeviceRid];
    if (conv == null) {
      throw UnknownSessionException('no device session for $senderDeviceRid');
    }
    return conv.decrypt(payload, nowMs: nowMs);
  }

  /// Wipe every per-device session (an account-wide "reset secure session").
  void resetAll() {
    for (final c in _convs.values) {
      c.resetSessions();
    }
  }

  /// 26.3: whether messages to and from [routingId] are post-quantum both
  /// ways right now ([Conversation.isPostQuantumBothWays]). False for a
  /// device this session holds no ratchet with: nothing protects what has
  /// not been set up.
  bool postQuantumWith(String routingId) =>
      _convs[routingId]?.isPostQuantumBothWays ?? false;

  Map<String, Object?> toJson() => {
        'convs': {for (final e in _convs.entries) e.key: e.value.toJson()},
      };

  /// [intervals] is required, as for [create]: nothing stored carries them,
  /// so a session restored from the vault or rolled back to a snapshot is
  /// told them again here.
  static Future<AccountSession> fromJson(
    AccountIdentity me,
    Map<String, Object?> j, {
    required PqIntervals intervals,
  }) async {
    final myDevice = await ZIdentity.fromSeeds(
      edSeed: me.deviceEdSeed,
      xSeed: me.deviceXSeed,
    );
    final convs = <String, Conversation>{};
    final raw = (j['convs'] as Map).cast<String, Object?>();
    for (final e in raw.entries) {
      convs[e.key] = await Conversation.fromJson(
        myDevice,
        (e.value as Map).cast<String, Object?>(),
        intervals: intervals,
      );
    }
    return AccountSession._(myDevice, convs, intervals);
  }
}
