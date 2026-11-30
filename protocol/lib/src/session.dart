import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'identity.dart';
import 'messages.dart';
import 'pq.dart';
import 'ratchet.dart';
import 'util.dart';

/// Session establishment and management for one conversation (one contact).
///
/// Handshake ("X3DH without server-stored prekeys" — there is no server
/// storage in Z, so the responder's identity X25519 key stands in for the
/// signed prekey; both identity keys were exchanged and verified out-of-band
/// via contact codes):
///
///   SK = HKDF( 0xFF*32 || DH(IK_A, IK_B) || DH(EK_A, IK_B) )
///
/// The initiator's ephemeral key EK_A provides fresh entropy; the double
/// ratchet takes over from the first reply, adding forward secrecy and
/// post-compromise healing on every round trip.

const String _x3dhInfo = 'Z-X3DH-v1';
const String _adContext = 'Z-AD-v1';

final _x25519 = X25519();

class UnknownSessionException implements Exception {
  final String sid;
  UnknownSessionException(this.sid);
  @override
  String toString() =>
      'UnknownSessionException: no local state for session $sid';
}

Future<Uint8List> _deriveSk(Uint8List dh1, Uint8List dh2) async {
  final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
  final key = await hkdf.deriveKey(
    secretKey: SecretKey(
      concatBytes([Uint8List(32)..fillRange(0, 32, 0xff), dh1, dh2]),
    ),
    nonce: Uint8List(32), // zero salt
    info: utf8.encode(_x3dhInfo),
  );
  return Uint8List.fromList(await key.extractBytes());
}

Future<Uint8List> _deriveAd(
  Uint8List initiatorEdPub,
  Uint8List responderEdPub,
) =>
    sha256Bytes(
      concatBytes([utf8.encode(_adContext), initiatorEdPub, responderEdPub]),
    );

Future<String> sessionIdFromEk(Uint8List ekPub) async =>
    b64url(await sha256Bytes(ekPub)).substring(0, 22);

/// The two clocks that keep a conversation's post-quantum layer alive: how
/// often the offering side rotates the ML-KEM secret (§17.7), and how long an
/// offer nobody has answered — the initial one (§17.4) or a re-key — waits
/// before it is made again.
///
/// Every [Conversation] is built with them, and has to be: they used to be
/// fields defaulting to zero that the app set on the conversations of a
/// person's main chat, so everything else it built — every channel to a
/// linked device, and every conversation rebuilt by a rollback — ran with
/// neither. One withheld offer then kept such a channel classical for good,
/// and none of them ever re-keyed. A required parameter is what makes that
/// impossible to repeat.
class PqIntervals {
  /// The re-key interval; also the bound after which an unanswered re-key
  /// offer is abandoned for a fresh key (§17.7). 0 never re-keys.
  final int rekeyMs;

  /// How long an unanswered offer waits before it is made again. 0 never.
  final int offerRetryMs;

  const PqIntervals({required this.rekeyMs, required this.offerRetryMs});

  /// Neither clock runs: the setting the frozen vectors were generated with,
  /// and that a test driving the timing itself uses. Never a running client's.
  static const PqIntervals disabled = PqIntervals(rekeyMs: 0, offerRetryMs: 0);
}

/// How long the secret of a superseded post-quantum generation, and the
/// positions at which a peer's last classical messages can still arrive, are
/// kept once the peer has been seen on the new key (§17.7): 72 hours.
///
/// That is what out-of-order delivery actually needs. A peer's outbox sends
/// in order per mailbox, so whatever it encrypted under the old key reached
/// the relay before the first thing it encrypted under the new one; and the
/// relay drops every envelope `QUEUE_TTL_HOURS` (72) after it accepted it
/// (§12). Seventy-two hours after the first new-key message arrives, nothing
/// sealed under the old key can still be delivered — so keeping it longer
/// protects no message and only widens what a stolen state reads. It used to
/// be kept until the next re-key: a week, two weeks counting the current one.
const int pqCrossoverMs = 72 * 3600 * 1000;

/// One double-ratchet session. A conversation normally has exactly one; a
/// brief race where both sides initiate simultaneously can create two, which
/// [Conversation] converges deterministically.
class Session {
  final String sid;
  final String initiatorRid;
  final Uint8List ekPub;
  final RatchetState ratchet;
  bool receivedAny; // initiator stops attaching `ek` once a reply arrived
  int lastUsedMs;

  /// v2 post-quantum state for THIS session. It belongs to the session and
  /// not to the conversation: the ML-KEM secret is agreed inside a session's
  /// key schedule, and two sessions of the same pair can be alive at once
  /// (§4 initiation race, and a peer that restored from backup and opened a
  /// fresh one). A shared generation counter could not describe both eras,
  /// and mixing one era's secret into the other's messages makes them
  /// undecryptable.
  final PqState pq;

  Session({
    required this.sid,
    required this.initiatorRid,
    required this.ekPub,
    required this.ratchet,
    this.receivedAny = false,
    this.lastUsedMs = 0,
    PqState? pq,
  }) : pq = pq ?? PqState();

  Map<String, Object?> toJson({bool includeSkipped = true}) => {
        'sid': sid,
        'initiatorRid': initiatorRid,
        'ekPub': b64(ekPub),
        'ratchet': ratchet.toJson(includeSkipped: includeSkipped),
        'receivedAny': receivedAny,
        'lastUsedMs': lastUsedMs,
        'pq': pq.toJson(),
      };

  /// [inheritedPq] is the conversation-level state written by builds before
  /// the per-session split; a stored session without its own `pq` takes it,
  /// which is exactly right because those vaults only ever had one era.
  static Session fromJson(Map<String, Object?> j, {PqState? inheritedPq}) =>
      Session(
        sid: j['sid'] as String,
        initiatorRid: j['initiatorRid'] as String,
        ekPub: unb64(j['ekPub'] as String),
        ratchet: RatchetState.fromJson(
          (j['ratchet'] as Map).cast<String, Object?>(),
        ),
        receivedAny: j['receivedAny'] as bool,
        lastUsedMs: (j['lastUsedMs'] as num).toInt(),
        pq: j['pq'] != null
            ? PqState.fromJson((j['pq'] as Map).cast<String, Object?>())
            : inheritedPq?.clone(),
      );
}

class DecryptResult {
  final Uint8List plaintext;
  final String sid;
  final bool createdNewSession;

  /// v2: a ready-to-send transport payload carrying this side's ML-KEM offer,
  /// produced when the offering side has just heard from the peer for the
  /// first time. The caller sends it to the peer like any other payload
  /// (after persisting the conversation, whose state it advanced). Null when
  /// there is nothing to offer.
  final String? pqOfferPayload;

  /// Whether this message's key was mixed with a post-quantum secret — its
  /// header carried `"pq":1` (§17.2). What the message itself was protected
  /// by, as opposed to [Conversation.isPostQuantum], which describes the
  /// session's next send.
  final bool postQuantum;

  /// Whether this message was read out of the order it was sent in: its key
  /// came from those the ratchet skipped over, so on this session its sender
  /// sent it before a message this side has already read. Nothing on the
  /// wire says so; the receiving ratchet knows it (PROTOCOL §3.6 judges a
  /// contact's device-list claims by it).
  final bool outOfOrder;

  DecryptResult(
    this.plaintext,
    this.sid,
    this.createdNewSession, {
    this.pqOfferPayload,
    this.postQuantum = false,
    this.outOfOrder = false,
  });
}

/// All E2E state for one contact. Serializable; the app persists it
/// (encrypted at rest) after EVERY encrypt/decrypt.
class Conversation {
  final ZIdentity me;
  final ContactBundle them;
  final String myRid;
  final String theirRid;
  final Map<String, Session> sessions;
  String? outboundSid;

  /// Session ids this conversation has retired — reset, or pruned as stale.
  ///
  /// `SK` is a pure function of (IK_A, IK_B, ek), so a session's opening
  /// envelope re-derives the same root key and the same first chain every
  /// time it is replayed. Nothing recorded that a session had ended, so a
  /// relay holding a captured opener could re-create it at will: after an
  /// explicit "reset secure session" the plaintext of that chain was accepted
  /// again, and after a stale session was pruned the re-created one could be
  /// pinned as "the peer lost its state" and take over outbound traffic.
  /// Remembering the ids closes both. Bounded, oldest first out, because it
  /// is persisted with the conversation.
  final List<String> retiredSids;

  /// How many retired ids a conversation keeps. A session is retired by an
  /// explicit reset or by seven days of disuse, so this is years of ordinary
  /// use; what falls off the end is older than any envelope the relay still
  /// holds (`QUEUE_TTL_HOURS`) and older than the app's own replay window.
  static const int maxRetiredSids = 64;

  /// The session the peer was last seen actually using, once they have shown
  /// us they no longer hold the one we were using (see [decrypt]). Null in
  /// the normal case, where [_converge] decides.
  String? pinnedSid;

  /// Post-quantum state for a conversation that has no session yet. Live
  /// state belongs to the session (see [Session.pq]); this only stands in so
  /// [pq] is never null, and is what a pre-split stored conversation loads
  /// into before its sessions inherit it.
  final PqState _idlePq;

  /// v2 post-quantum state of the session we currently send on.
  PqState get pq =>
      (outboundSid == null ? null : sessions[outboundSid!])?.pq ?? _idlePq;

  /// 7.5b: how often the offering side rotates the ML-KEM secret (post-compromise
  /// security for the PQ layer). 0 (what the frozen v2 vectors use) disables
  /// periodic re-keying — the secret is established once. Set from the
  /// [PqIntervals] every conversation is built with; a re-key offer then rides
  /// the next message sent after the interval elapses (no traffic → nothing to
  /// protect → no re-key). 26.2: it is also the bound after which an
  /// unanswered re-key offer is abandoned for a fresh key.
  int pqRekeyIntervalMs = 0;

  /// How long an unanswered INITIAL post-quantum offer waits before it is
  /// made again. 0 disables the retry (what the frozen v2 vectors use).
  ///
  /// §17.4 says an active attacker cannot force a downgrade, and reasons
  /// about *tampering*: the offer is inside the ratchet, `pqct` is in the
  /// AAD, and stripping either only produces an authentication failure. True,
  /// and beside the point — a relay does not have to strip anything. It can
  /// simply **not deliver** the one envelope that carried the offer, which is
  /// a thing every relay can always do (R14, R22). The offer was made once
  /// per session and never again, so one withheld envelope left that
  /// conversation classical for its whole life, silently, on both sides.
  ///
  /// The retry repeats the SAME encapsulation key, regenerated from the
  /// persisted seed: a retry is not a re-key, and a late answer to the first
  /// offer must still be usable. §18 got this right for `pqid` — the
  /// identity offer is re-made for several reasons — and the same reasoning
  /// was never carried back to `pqek`. 26.2: a re-key offer is repeated on
  /// the same clock, for the same reason (§17.7).
  int pqOfferRetryMs = 0;

  /// Both clocks, as one value (see [PqIntervals]).
  PqIntervals get pqIntervals =>
      PqIntervals(rekeyMs: pqRekeyIntervalMs, offerRetryMs: pqOfferRetryMs);
  set pqIntervals(PqIntervals i) {
    pqRekeyIntervalMs = i.rekeyMs;
    pqOfferRetryMs = i.offerRetryMs;
  }

  /// Whether this side takes part in the v2 post-quantum upgrade. Off, the
  /// conversation behaves exactly as protocol v1 (it neither offers nor
  /// accepts ML-KEM keys, but still interoperates with v2 peers, which then
  /// stay classical too). Only the v1 test-vector generator turns it off.
  final bool postQuantum;

  Conversation._(
    this.me,
    this.them,
    this.myRid,
    this.theirRid,
    this.sessions,
    this.outboundSid, {
    PqState? pq,
    this.postQuantum = true,
    List<String>? retiredSids,
  })  : _idlePq = pq ?? PqState(),
        retiredSids = retiredSids ?? <String>[];

  /// Record a session id as retired, so its opener cannot re-create it.
  void _retire(String sid) {
    if (retiredSids.contains(sid)) return;
    retiredSids.add(sid);
    while (retiredSids.length > maxRetiredSids) {
      retiredSids.removeAt(0);
    }
  }

  /// [intervals] is required: see [PqIntervals] for what forgetting it cost.
  static Future<Conversation> create(
    ZIdentity me,
    ContactBundle them, {
    required PqIntervals intervals,
    bool postQuantum = true,
  }) async {
    return Conversation._(
      me,
      them,
      await me.routingId(),
      await them.routingId(),
      {},
      null,
      postQuantum: postQuantum,
    )..pqIntervals = intervals;
  }

  /// True if this side should proactively open the session at contact-add
  /// time (deterministic role assignment prevents most double-initiations).
  bool get isDesignatedInitiator => myRid.compareTo(theirRid) < 0;

  /// v2 roles, fixed per pair: the designated initiator ENCAPSULATES, the
  /// other side OFFERS the ML-KEM key. (Independent of which side happened to
  /// open the DH session first.)
  bool get isPqOfferer => !isDesignatedInitiator;

  /// True once both sides share the ML-KEM secret: every message from here on
  /// is protected against harvest-now-decrypt-later.
  bool get isPostQuantum => pq.established;

  /// 7.5b: the current post-quantum generation (0 after the first
  /// establishment, incremented by each completed re-key).
  int get pqGeneration => pq.gen;

  /// Whether the next [encrypt] would be mixed: the session it would go out
  /// on holds the secret. Not always [isPostQuantum], which reads the session
  /// marked outbound even while it cannot be sent on yet; this reads the one
  /// a send actually uses, and is false when a send would have to open one.
  bool get nextSendIsPostQuantum => _sendableSession()?.pq.established ?? false;

  /// Whether the header of the next [encrypt] would carry the ML-KEM
  /// ciphertext (`pqct`, §17.2): the session a send would go out on holds a
  /// secret it encapsulated and has not yet seen the peer mix with — the
  /// encapsulating side's every message until its peer's first mixed one
  /// arrives, at a session's first mixing and after each re-key (§17.3,
  /// §17.7). Exactly the test [ratchetEncrypt] applies when it builds the
  /// header. The ciphertext's 1 088 bytes leave the 4 096 bucket 767 bytes of
  /// inner message, so a caller keeping something in that bucket (a `pqseal`,
  /// §18.11) asks this first and waits while it is true. False when a send
  /// would have to open a session: a new one starts classical.
  bool get nextSendCarriesPqCiphertext {
    final p = _sendableSession()?.pq;
    return p != null && p.k != null && !p.acked && p.ct != null;
  }

  /// On session [sid] the encapsulating side holds a secret the peer has not
  /// yet been seen using — so its ciphertext rides every message sent there,
  /// and the offering side does not have the secret until one arrives. A
  /// caller with nothing else to say can send something on that session now
  /// ([encryptOnSession]; the self-sync channel does, §17.8) rather than
  /// leave the offerer waiting on the next thing the user happens to do.
  bool pqAnswerOwedOn(String sid) {
    if (!postQuantum || isPqOfferer) return false;
    final s = sessions[sid];
    return s != null &&
        s.ratchet.cks != null &&
        s.pq.established &&
        s.pq.ct != null &&
        !s.pq.acked;
  }

  /// Encrypts on the session [sid] specifically, rather than the one
  /// [encrypt] would choose: an answer to an offer has to carry THAT
  /// session's ciphertext, and right after a double opening (§4) the session
  /// an offer arrived on is not always the one convergence sends on. Null if
  /// that session cannot be sent on. Persist BEFORE sending.
  Future<String?> encryptOnSession(
    String sid,
    Uint8List plaintext, {
    int? nowMs,
  }) async {
    final s = sessions[sid];
    if (s == null || s.ratchet.cks == null) return null;
    return _encryptOn(s, plaintext, nowMs: nowMs);
  }

  /// 26.3: true once messages in BOTH directions are mixed with the ML-KEM
  /// secret — what a screen may honestly call "post-quantum right now".
  ///
  /// [isPostQuantum] alone says only that this side holds the secret, and on
  /// the encapsulating side that is true from the moment it answers the
  /// offer, before the offerer has the ciphertext that gives it the secret:
  /// until then the peer's messages are classical. So the peer must be shown
  /// to hold it too — it offered the key the secret was encapsulated to
  /// (this side is the offerer), it has sent a message mixed with the
  /// current generation ([PqState.acked]), or a re-key has completed, so it
  /// holds an earlier generation's secret and mixes with that until the new
  /// ciphertext reaches it.
  bool get isPostQuantumBothWays {
    final p = pq;
    if (p.k == null) return false;
    return isPqOfferer || p.acked || p.gen > 0;
  }

  String get _designatedInitiatorRid =>
      myRid.compareTo(theirRid) < 0 ? myRid : theirRid;

  void _converge() {
    // A pinned session wins outright: the peer has demonstrably lost or
    // replaced state, and this is the session we last heard them speak on.
    final pinned = pinnedSid;
    if (pinned != null) {
      if (sessions.containsKey(pinned)) {
        outboundSid = pinned;
        return;
      }
      pinnedSid = null; // it was pruned; fall back to the standing rule
    }
    // Prefer the session opened by the designated initiator; both sides apply
    // the same rule, so both settle on the same session.
    Session? preferred;
    for (final s in sessions.values) {
      if (s.initiatorRid == _designatedInitiatorRid) {
        if (preferred == null || s.lastUsedMs > preferred.lastUsedMs) {
          preferred = s;
        }
      }
    }
    if (preferred != null) {
      outboundSid = preferred.sid;
    } else if (sessions.isNotEmpty && outboundSid == null) {
      outboundSid = sessions.values.first.sid;
    }
  }

  Future<Session> _initiateSession() async {
    final ekSeed = randomBytes(32);
    final ekKp = await _x25519.newKeyPairFromSeed(ekSeed);
    final ekPub = Uint8List.fromList((await ekKp.extractPublicKey()).bytes);

    final dh1 = await _dhRaw(me.xSeed, them.xPub); // DH(IK_A, IK_B)
    final dh2 = await _dhRaw(ekSeed, them.xPub); // DH(EK_A, IK_B)
    final sk = await _deriveSk(dh1, dh2);
    final ad = await _deriveAd(me.edPub, them.edPub);

    final ratchet = await ratchetInitInitiator(
      sk: sk,
      theirDhPub: them.xPub,
      ad: ad,
    );
    final session = Session(
      sid: await sessionIdFromEk(ekPub),
      initiatorRid: myRid,
      ekPub: ekPub,
      ratchet: ratchet,
    );
    sessions[session.sid] = session;
    _converge();
    return session;
  }

  /// Build the responder session an opener describes, WITHOUT adding it to
  /// [sessions] or touching [outboundSid]. The caller commits it only once it
  /// has decrypted the opener ([decrypt]): a session whose first message never
  /// decrypts must leave nothing behind, or a stranger's forged opener — which
  /// can never decrypt, lacking the keys — would add a dead session to the map
  /// and, through [_converge], could move outbound traffic onto it.
  Future<Session> _buildResponderSession(Uint8List ekPub) async {
    final dh1 = await _dhRaw(me.xSeed, them.xPub); // DH(IK_B, IK_A)
    final dh2 = await _dhRaw(me.xSeed, ekPub); // DH(IK_B, EK_A)
    final sk = await _deriveSk(dh1, dh2);
    final ad = await _deriveAd(them.edPub, me.edPub); // initiator first

    final ratchet = await ratchetInitResponder(
      sk: sk,
      myXSeed: me.xSeed,
      myXPub: me.xPub,
      ad: ad,
    );
    return Session(
      sid: await sessionIdFromEk(ekPub),
      initiatorRid: theirRid,
      ekPub: Uint8List.fromList(ekPub),
      ratchet: ratchet,
    );
  }

  static Future<Uint8List> _dhRaw(Uint8List seed, Uint8List remotePub) async {
    final kp = await _x25519.newKeyPairFromSeed(seed);
    final secret = await _x25519.sharedSecretKey(
      keyPair: kp,
      remotePublicKey: SimplePublicKey(remotePub, type: KeyPairType.x25519),
    );
    return Uint8List.fromList(await secret.extractBytes());
  }

  /// v2: if this side should offer its ML-KEM key now, returns the offer as
  /// an encrypted transport payload for the caller to send (it is an inner
  /// message of kind `pqek`, so a v1 peer just ignores it): the initial
  /// offer of a session, that offer said again while unanswered (§17.4), a
  /// re-key offer once the interval is due (§17.7), or an unanswered re-key
  /// offer said again or abandoned for a fresh key (§17.7, 26.2). Null when
  /// there is nothing to offer. Persist this conversation BEFORE sending —
  /// this advances a ratchet.
  Future<String?> takePqOfferPayload({int? nowMs}) async {
    if (!postQuantum || !isPqOfferer) return null;
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    // Read the state of the session the offer would actually go out on —
    // which is not always [outboundSid], and must not be created here unless
    // there is something to send.
    final existing = _sendableSession();
    final pq = existing?.pq ?? _idlePq;
    // Initial offer (generation 0), made once per SESSION. The re-key clock
    // starts here, so the interval is measured from establishment rather than
    // the epoch.
    if (!pq.established && !pq.offered) {
      final session = existing ?? await _initiateSession();
      final (seed, ek) = pqGenerate();
      session.pq
        ..dkSeed = seed
        ..offered = true
        ..offerGen = 0
        ..lastRekeyMs = now
        ..offerSinceMs = now;
      final offer = InnerMessage.pqOffer(newMessageId(), now, ek);
      return _encryptOn(session, offer.toBytes(), nowMs: nowMs);
    }
    // The offer was made and has not been answered. One envelope the relay
    // never delivered must not cost this conversation its post-quantum layer
    // for good — see [pqOfferRetryMs]. The key is regenerated from the seed
    // rather than replaced, so this is the same offer said again and an
    // answer to either copy still decapsulates.
    if (!pq.established &&
        existing != null &&
        pqOfferRetryMs > 0 &&
        existing.pq.dkSeed != null &&
        now - existing.pq.lastRekeyMs >= pqOfferRetryMs) {
      final (ek, _) = pqKeyPairFromSeed(existing.pq.dkSeed!);
      existing.pq.lastRekeyMs = now;
      final offer = InnerMessage.pqOffer(newMessageId(), now, ek);
      return _encryptOn(existing, offer.toBytes(), nowMs: nowMs);
    }
    // 26.2: a re-key offer is out and unanswered. Until this, nothing ever
    // made it again — the next re-key waited for an answer to this one — so
    // one envelope the relay never delivered froze re-keying for the life of
    // the session (the peer offline across the relay's 72 hours, or one drop,
    // was enough). It is said again on the retry clock, with the SAME key,
    // like the initial offer (§17.4); and given up once it has gone a whole
    // re-key interval unanswered while the peer kept talking — the bound —
    // for a fresh key offered for the same generation, which is the only
    // one a peer will accept (§17.7). The abandoned key is kept: the peer
    // may have taken it and its answer still be on the way.
    if (existing != null && pq.rekeyOutstanding) {
      final session = existing;
      final p = session.pq;
      if (pqRekeyIntervalMs > 0 &&
          p.offerHeard &&
          now - p.offeredSinceMs >= pqRekeyIntervalMs) {
        final (seed, ek) = pqGenerate();
        p.staleSeeds.add(p.dkSeed!);
        while (p.staleSeeds.length > PqState.maxStaleSeeds) {
          p.staleSeeds.removeAt(0);
        }
        p
          ..dkSeed = seed
          ..lastRekeyMs = now
          ..offerSinceMs = now
          ..offerHeard = false;
        final offer = InnerMessage.pqOffer(
          newMessageId(),
          now,
          ek,
          gen: p.offerGen,
        );
        return _encryptOn(session, offer.toBytes(), nowMs: nowMs);
      }
      if (pqOfferRetryMs > 0 && now - p.lastRekeyMs >= pqOfferRetryMs) {
        final (ek, _) = pqKeyPairFromSeed(p.dkSeed!);
        p.lastRekeyMs = now;
        final offer = InnerMessage.pqOffer(
          newMessageId(),
          now,
          ek,
          gen: p.offerGen,
        );
        return _encryptOn(session, offer.toBytes(), nowMs: nowMs);
      }
      return null;
    }
    // 7.5b re-key offer: established, an interval is set and due, and no offer
    // for a higher generation is already outstanding.
    if (pq.established &&
        pqRekeyIntervalMs > 0 &&
        pq.offerGen <= pq.gen &&
        now - pq.lastRekeyMs >= pqRekeyIntervalMs) {
      final session = existing!; // established implies a sendable session
      final nextGen = session.pq.gen + 1;
      final (seed, ek) = pqGenerate();
      session.pq
        ..dkSeed = seed
        ..offerGen = nextGen
        ..lastRekeyMs = now
        ..offerSinceMs = now
        ..offerHeard = false;
      final offer = InnerMessage.pqOffer(newMessageId(), now, ek, gen: nextGen);
      return _encryptOn(session, offer.toBytes(), nowMs: nowMs);
    }
    return null;
  }

  /// 7.5b: force the offering side to start a re-key now, regardless of the
  /// interval (used by tests and vector generation; also available if the app
  /// wants a user-driven "rotate keys"). No-op off the offerer side.
  Future<String?> forcePqRekey({int? nowMs}) async {
    if (!postQuantum || !isPqOfferer) return null;
    final session = _sendableSession();
    if (session == null || !session.pq.established) return null;
    if (session.pq.offerGen > session.pq.gen) return null; // one outstanding
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    final nextGen = session.pq.gen + 1;
    final (seed, ek) = pqGenerate();
    session.pq
      ..dkSeed = seed
      ..offerGen = nextGen
      ..lastRekeyMs = now
      ..offerSinceMs = now
      ..offerHeard = false;
    final offer = InnerMessage.pqOffer(newMessageId(), now, ek, gen: nextGen);
    return _encryptOn(session, offer.toBytes(), nowMs: nowMs);
  }

  /// Encrypts [plaintext] for this contact, creating a session if none
  /// exists. Returns the opaque transport payload (a base64 string the relay
  /// cannot interpret). Persist this conversation's state BEFORE sending.
  Future<String> encrypt(Uint8List plaintext, {int? nowMs}) async =>
      _encryptOn(await _outboundSession(), plaintext, nowMs: nowMs);

  /// The session outgoing traffic goes on, or null if there is none we can
  /// send on yet.
  Session? _sendableSession() {
    final session = outboundSid == null ? null : sessions[outboundSid!];
    if (session != null && session.ratchet.cks != null) return session;
    // Either no session at all, or we only hold a responder session on which
    // we have not yet received anything (cannot send on it).
    final usable = sessions.values.where((s) => s.ratchet.cks != null).toList()
      ..sort((a, b) => b.lastUsedMs.compareTo(a.lastUsedMs));
    return usable.isNotEmpty ? usable.first : null;
  }

  /// The session outgoing traffic goes on, opening one if there is none.
  Future<Session> _outboundSession() async =>
      _sendableSession() ?? await _initiateSession();

  /// 26.2 (§17.7): what has outlived [pqCrossoverMs] is erased — the previous
  /// generation's secret, and the positions a classical straggler could still
  /// have used. Run before a session is used, either way.
  static void _expirePqWindows(PqState pq, int now) {
    if (pq.oldK != null && pq.oldUntilMs != 0 && now >= pq.oldUntilMs) {
      pq
        ..oldK = null
        ..oldGen = null
        ..oldUntilMs = 0;
    }
    final cls = pq.classicalSkips;
    if (cls != null &&
        cls.isNotEmpty &&
        pq.classicalUntilMs != 0 &&
        now >= pq.classicalUntilMs) {
      cls.clear();
    }
  }

  /// 26.2 (§17.7): after a message from the peer has been read, start the
  /// windows its arrival opens, and note that the peer is talking while a
  /// re-key offer of ours is out. A window starts at the first such moment
  /// and is never pushed back.
  static void _notePqHeard(PqState pq, int now) {
    // Seen on the current generation, with the previous one still held: the
    // previous one is kept 72 hours more, for messages already in flight.
    // A vault from before this rule, with the crossover long done, starts
    // its 72 hours here.
    if (pq.oldK != null && pq.acked && pq.oldUntilMs == 0) {
      pq.oldUntilMs = now + pqCrossoverMs;
    }
    // Seen mixing: classical stragglers have 72 hours.
    if (pq.classicalSkips != null && pq.classicalUntilMs == 0) {
      pq.classicalUntilMs = now + pqCrossoverMs;
    }
    if (pq.rekeyOutstanding) pq.offerHeard = true;
  }

  Future<String> _encryptOn(
    Session session,
    Uint8List plaintext, {
    int? nowMs,
  }) async {
    _expirePqWindows(
      session.pq,
      nowMs ?? DateTime.now().millisecondsSinceEpoch,
    );
    final msg = await ratchetEncrypt(
      session.ratchet,
      plaintext,
      pq: session.pq,
    );
    session.lastUsedMs = nowMs ?? DateTime.now().millisecondsSinceEpoch;

    final payload = <String, Object?>{
      'v': 1,
      't': 'r',
      'sid': session.sid,
      if (session.initiatorRid == myRid && !session.receivedAny)
        'ek': b64(session.ekPub),
      'h': msg.header.toJson(),
      'n': b64(msg.nonce),
      'ct': b64(msg.cipherText),
      'mac': b64(msg.mac),
    };
    return base64Encode(utf8.encode(jsonEncode(payload)));
  }

  /// Decrypts an incoming ratchet payload. May create a responder session on
  /// first contact. Throws [UnknownSessionException] if the payload
  /// references a session this device has no state for (e.g. the sender kept
  /// a session that predates our reinstall) — the app should then open a
  /// fresh session and/or surface a "session reset" notice.
  Future<DecryptResult> decrypt(String transportPayload, {int? nowMs}) async {
    final Map<String, Object?> j;
    try {
      j = jsonDecode(utf8.decode(base64Decode(transportPayload)))
          as Map<String, Object?>;
    } catch (_) {
      throw RatchetDecryptException('malformed payload');
    }
    if (j['v'] != 1 || j['t'] != 'r') {
      throw RatchetDecryptException('unsupported payload type');
    }
    // A wrong-typed field is a malformed payload, not a `TypeError`: an Error
    // escapes the caller's `on RatchetDecryptException`, and one such escape
    // (finding 42) left `chat_service` returning without acknowledging, so a
    // single malformed envelope wedged the mailbox slot for the queue TTL.
    final sid = j['sid'];
    if (sid is! String) throw RatchetDecryptException('malformed payload');
    var created = false;

    var session = sessions[sid];
    // A responder session built from an opener but NOT yet committed: it is
    // added to [sessions] only after its first message decrypts (below), so a
    // failure leaves the conversation exactly as it was.
    Session? pending;
    if (session == null) {
      // A session this conversation has retired is not re-created by its own
      // opening envelope arriving again — that is a replay, and accepting it
      // re-derives the chain it ended. Reported as a drop rather than an
      // unknown session, because there is nothing for the peer to re-open:
      // an unknown session asks for a `hello`, a retired one asks for
      // nothing.
      if (retiredSids.contains(sid)) {
        throw RatchetDecryptException('retired session');
      }
      final ekB64 = j['ek'];
      if (ekB64 == null) throw UnknownSessionException(sid);
      if (ekB64 is! String) {
        throw RatchetDecryptException('malformed ek');
      }
      final Uint8List ekPub;
      try {
        ekPub = unb64(ekB64);
      } catch (_) {
        throw RatchetDecryptException('malformed ek');
      }
      // An ephemeral key is an X25519 public key: 32 bytes. A wrong length
      // can never open a session, and handed to the DH it throws an
      // `ArgumentError` (an Error, not a `RatchetDecryptException`) that used
      // to escape the receiver and leave the opener unacknowledged — a
      // stranger who knew a contact's routing id could wedge the mailbox with
      // one. The length is checked before the key is used, so no session is
      // built and the opener is a drop.
      if (ekPub.length != 32) {
        throw RatchetDecryptException('opener ephemeral key is not 32 bytes');
      }
      if (await sessionIdFromEk(ekPub) != sid) {
        throw RatchetDecryptException('session id does not match ek');
      }
      // Building the responder state runs a DH against the opener's key; a
      // key of the right length but off the curve is still the peer's say-so,
      // so an `ArgumentError` from it is the drop it should be rather than an
      // escaping Error.
      try {
        pending = await _buildResponderSession(ekPub);
      } on ArgumentError {
        throw RatchetDecryptException('malformed opener key');
      }
      session = pending;
      created = true;
    }

    // The wire fields, all fixed-width base64 or a header object. A wrong
    // type, a short field or bad base64 is a malformed payload — the catch
    // turns any Error the casts and `unb64` throw into the documented
    // exception, the way `identity_v3.dart` does for a contact code.
    final RatchetMessage msg;
    try {
      final h = j['h'];
      if (h is! Map) throw const FormatException('header');
      msg = RatchetMessage(
        header: RatchetHeader.fromJson(h.cast<String, Object?>()),
        nonce: unb64(j['n'] as String),
        cipherText: unb64(j['ct'] as String),
        mac: unb64(j['mac'] as String),
      );
    } catch (e) {
      if (e is RatchetDecryptException) rethrow;
      throw RatchetDecryptException('malformed payload');
    }
    final now = nowMs ?? DateTime.now().millisecondsSinceEpoch;
    _expirePqWindows(session.pq, now);
    // Asked before the decrypt, which takes the key out of the ratchet's
    // store ([DecryptResult.outOfOrder]).
    final outOfOrder = ratchetHoldsSkippedKey(session.ratchet, msg);
    // The ratchet step runs on the opener's header, whose `dh` the peer chose
    // and whose length the header parse does not fix: a 31-byte `dh` makes the
    // X25519 ratchet throw an `ArgumentError`. That used to escape — and,
    // because the session had already been added to the map, it left a dead
    // session behind that convergence could pin outbound traffic onto. The
    // session is still uncommitted here, so mapping the Error to the
    // documented exception drops the envelope and leaves nothing behind.
    final Uint8List plain;
    try {
      plain = await ratchetDecrypt(session.ratchet, msg, pq: session.pq);
    } on RatchetDecryptException {
      rethrow;
    } on ArgumentError {
      // A RangeError is an ArgumentError, so an out-of-range header value
      // lands here too.
      throw RatchetDecryptException('malformed ratchet header');
    }
    // Decryption succeeded, so a newly built responder session is real: commit
    // it now (never before — see [_buildResponderSession]).
    if (pending != null) {
      sessions[sid] = pending;
    }
    _notePqHeard(session.pq, now);
    session.receivedAny = true;
    session.lastUsedMs = now;

    // Which session do we answer on? Normally [_converge] decides, and both
    // sides apply the same rule. But a peer that opens a BRAND-NEW session
    // while we hold one that was already carrying traffic in both directions
    // has lost its state — a reinstall, or a restore from backup (§9), which
    // deliberately does not carry session state. Convergence keeps preferring
    // whichever session the designated initiator opened, so unless the peer
    // that restarted happens to be that initiator we would go on replying on
    // a session they cannot decrypt, and every reply would vanish. Pin the
    // one they opened instead.
    //
    // The condition is narrow on purpose: a session that has never received
    // anything is the simultaneous-initiation race (§4), which convergence
    // already resolves, and is left alone.
    //
    // The old session is KEPT. We cannot tell a peer that lost its state from
    // a second device holding the same identity key, and if the first one
    // speaks again we must still be able to read it — dropping the session
    // here would let anyone able to open one session cut the other off. So
    // once a peer has shown us they lose sessions, we simply follow whichever
    // one they actually speak on. Each session carries its own post-quantum
    // secret ([Session.pq]), so the new session re-handshakes from classical
    // while the old one keeps the secret of its own era.
    if (created) {
      if (sessions.values.any((s) => s.sid != sid && s.receivedAny)) {
        pinnedSid = sid;
      }
    } else if (pinnedSid != null && pinnedSid != sid) {
      pinnedSid = sid;
    }
    _converge();

    // v2: the encapsulating side acts on an inbound offer — the initial one and
    // (7.5b) every re-key offer; the offering side makes its offer as soon as
    // it has heard from the peer, and re-key offers ride later messages. Both
    // are scoped to the session the message arrived on.
    if (postQuantum && !isPqOfferer) _acceptPqOffer(session.pq, plain);
    final offerPayload =
        isPqOfferer ? await takePqOfferPayload(nowMs: nowMs) : null;
    return DecryptResult(
      plain,
      sid,
      created,
      pqOfferPayload: offerPayload,
      postQuantum: msg.header.pq,
      outOfOrder: outOfOrder,
    );
  }

  /// If [plain] is a `pqek` offer for the supported algorithm, encapsulate to
  /// it. The initial offer (generation 0) establishes the secret; a re-key
  /// offer (generation gen+1) rotates it, retaining the outgoing generation for
  /// the crossover. Anything malformed or out-of-order is ignored.
  void _acceptPqOffer(PqState pq, Uint8List plain) {
    if (!InnerMessage.looksLikeKind(plain, 'pqek')) return;
    try {
      final inner = InnerMessage.fromBytes(plain);
      if (inner.data['alg'] != pqAlgorithm) return;
      final g = (inner.data['g'] as num?)?.toInt() ?? 0;
      if (pq.k == null) {
        if (g != 0) return; // cannot start mid-generation
      } else {
        if (g != pq.gen + 1) return; // only the next generation rotates
      }
      final ek = unb64(inner.data['ek'] as String);
      final (ct, k) = pqEncapsulate(ek);
      if (pq.k != null) {
        pq.oldGen =
            pq.gen; // retain the outgoing generation across the crossover
        pq.oldK = pq.k;
        pq.oldUntilMs = 0; // until the peer is seen on the new one (§17.7)
      }
      pq
        ..k = k
        ..ct = ct
        ..gen = g
        ..acked = false;
    } catch (_) {
      // Not a usable offer.
    }
  }

  /// Drop sessions unused for [olderThanMs], but never the outbound one.
  void pruneStaleSessions(int nowMs, {int olderThanMs = 7 * 24 * 3600 * 1000}) {
    sessions.removeWhere((sid, s) {
      final drop = sid != outboundSid && nowMs - s.lastUsedMs > olderThanMs;
      if (drop) _retire(sid);
      return drop;
    });
  }

  /// Wipe all sessions (used for an explicit "reset secure session"). The
  /// post-quantum secret is dropped with them and re-established afresh.
  void resetSessions() {
    for (final sid in sessions.keys) {
      _retire(sid);
    }
    sessions.clear();
    outboundSid = null;
    pinnedSid = null;
    _idlePq.copyFrom(PqState());
  }

  Map<String, Object?> toJson({bool includeSkipped = true}) => {
        'them': them.toJson(),
        'outboundSid': outboundSid,
        if (pinnedSid != null) 'pinnedSid': pinnedSid,
        'sessions': {
          for (final e in sessions.entries)
            e.key: e.value.toJson(includeSkipped: includeSkipped),
        },
        if (retiredSids.isNotEmpty) 'retired': retiredSids,
        // The live session's state, also written at this level so a build
        // that predates the per-session split still reads a usable value.
        'pq': pq.toJson(),
      };

  /// [intervals] is required, as for [create]: they are configuration, not
  /// state, so nothing stored carries them — a conversation rebuilt from a
  /// snapshot (a rollback) or from the vault has to be told them again.
  static Future<Conversation> fromJson(
    ZIdentity me,
    Map<String, Object?> j, {
    required PqIntervals intervals,
    bool postQuantum = true,
  }) async {
    final them = ContactBundle.fromJson(
      (j['them'] as Map).cast<String, Object?>(),
    );
    final conv = await create(
      me,
      them,
      intervals: intervals,
      postQuantum: postQuantum,
    );
    final legacyPq = PqState.fromJson(
      (j['pq'] as Map?)?.cast<String, Object?>(),
    );
    conv._idlePq.copyFrom(legacyPq);
    final sess = (j['sessions'] as Map).cast<String, Object?>();
    for (final e in sess.entries) {
      conv.sessions[e.key] = Session.fromJson(
        (e.value as Map).cast<String, Object?>(),
        inheritedPq: legacyPq,
      );
    }
    conv.outboundSid = j['outboundSid'] as String?;
    conv.pinnedSid = j['pinnedSid'] as String?;
    for (final r in (j['retired'] as List? ?? const [])) {
      conv._retire(r as String);
    }
    // Drop a session that never carried anything: no sending chain, no
    // receiving chain and never received. Before the commit-after-decrypt
    // rule above, an opener whose first message failed to decrypt was added
    // to the map anyway and then sat there for good; a vault written by such
    // a build holds that junk, and [_converge] could pin outbound traffic
    // onto it. A real session always has a chain or has received, so this
    // removes only the dead ones. If outbound named one, it is reset and
    // reconverged onto a session that works.
    final dead = <String>[
      for (final e in conv.sessions.entries)
        if (!e.value.receivedAny &&
            e.value.ratchet.cks == null &&
            e.value.ratchet.ckr == null)
          e.key,
    ];
    if (dead.isNotEmpty) {
      for (final sid in dead) {
        conv.sessions.remove(sid);
      }
      if (conv.outboundSid != null &&
          !conv.sessions.containsKey(conv.outboundSid!)) {
        conv.outboundSid = null;
      }
      if (conv.pinnedSid != null &&
          !conv.sessions.containsKey(conv.pinnedSid!)) {
        conv.pinnedSid = null;
      }
      conv._converge();
    }
    return conv;
  }
}
