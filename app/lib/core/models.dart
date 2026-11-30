import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/dart.dart' show DartSha256;
import 'package:z_protocol/z_protocol.dart';

class Contact {
  final String rid;
  final ContactBundle bundle;
  String name;
  int ttlSec; // disappearing-messages timer for this chat (0 = off)
  bool verified; // user compared safety numbers
  final int createdMs;

  /// v3 (§18.2): the 32-byte commitment carried by the `zc3.` code that was
  /// scanned, if it was one. Null for a v1/v2 contact — nothing post-quantum
  /// was promised, so nothing is missing.
  Uint8List? pqCommit;

  /// The contact's ML-DSA-65 account key, once it is ESTABLISHED: it arrived
  /// in-band and matched [pqCommit], or it was a [pqCandidate] the user
  /// confirmed by comparing the post-quantum safety number (ADR 0021). Never
  /// set from an unchecked source: this being non-null is what [assurance]
  /// reports as hybrid, and what device-list and transparency checks use.
  Uint8List? pqPub;

  /// ADR 0021: an ML-DSA-65 key that arrived in-band for a contact we hold NO
  /// commitment for — a classical code, an accepted contact request, or a
  /// record from before v3. It is kept, not dropped, so that the post-quantum
  /// safety number can be shown and compared; the comparison is what confirms
  /// it, and it becomes [pqPub]. Until then it is used for the NUMBER ONLY —
  /// never for [hybridKey], never to verify a device list or a transparency
  /// claim. A quantum adversary forging the classical channel could plant
  /// one; the comparison catches exactly that, the way it catches a classical
  /// substitution.
  Uint8List? pqCandidate;

  /// ADR 0021: the contact has told us they hold OUR post-quantum key — the
  /// `ack` on their `pqid`, or a `pqack`. A [pqCandidate]'s number is shown
  /// only once they have, so the two screens show one number: a peer that
  /// never says so — a build from before this ADR, which drops a key it holds
  /// no commitment for — keeps both screens classical, which is what it shows
  /// itself.
  bool pqAcked;

  /// ADR 0021: we have told THEM we hold their key — a `pqid` sent with `ack`,
  /// or a `pqack`. Until it is set, their next message earns a `pqack`: that
  /// is how a peer whose key we held before either side kept candidates, or
  /// whose ack we were not running new enough code to answer, still learns it.
  bool pqTold;

  /// The safety number the user actually read aloud and confirmed (13.3).
  ///
  /// [verified] records THAT a number was compared; this records WHICH. The
  /// two come apart exactly once in a contact's life, when the identity gains
  /// its post-quantum half and the number moves — and that moment must not
  /// look like a key substitution, nor be papered over with a tick against a
  /// number nobody checked.
  String? verifiedSn;

  /// The ACCOUNT this contact is, when the code said one (§18.7).
  ///
  /// [bundle] describes the DEVICE that was scanned — its keys open the
  /// session and give the routing id — while this is the identity the user
  /// confirmed. Null for every code that predates §18.7, where the device IS
  /// the account (§3.5); [accountEd] is what code should read, and it returns
  /// the bundle's key in that case, so no existing safety number moves.
  Uint8List? accountEdPub;

  /// The account's certificate for [bundle]'s device, present exactly when
  /// [accountEdPub] is. It is the evidence for the claim, kept because a
  /// device this account vouches for is also what a device list is checked
  /// against and what a newly linked device must be told.
  DeviceCertificate? deviceCert;

  /// The key everything a human confirms is anchored to.
  Uint8List get accountEd => accountEdPub ?? bundle.edPub;

  /// Which of my OWN devices added this contact, when it was not this one
  /// (13.7). Null means the user added it here.
  ///
  /// Kept because propagation is the one thing a linked device can assert
  /// that has no scan behind it. The record is insert-only and never
  /// verified, so the worst a rogue device can do is make a chat appear —
  /// and this is what lets the app say where it came from instead of letting
  /// it look like something the user did.
  String? addedByDevice;

  /// A post-quantum key arrived and did NOT match [pqCommit] (§18.2).
  ///
  /// Durable, because the refusal is a fact about this contact and not just a
  /// line in the transcript: the warning is announced once, the contact
  /// screen keeps showing it, and the identity stays pending forever rather
  /// than being retried into acceptance.
  bool pqMismatch;

  /// ADR 0011: this contact was added here by us (a scan, a paste) and we are
  /// still waiting for the other side to accept the request. It clears the
  /// moment any traffic from them arrives — their acceptance, or a message.
  /// While set, the chat is shown as "requested". It says nothing about
  /// authenticity; it is purely "have they answered yet".
  bool requested;

  /// ADR 0027: a code of theirs carried a SIGNED commitment (`pqcs`) — the
  /// one held in [pqCommit], or one that established [pqPub]. From then on
  /// a code for them that carries no signed commitment had it removed, or is
  /// an old code of theirs, and is refused rather than read as less.
  /// Kept in `kv` as `pqcs_<rid>`.
  bool pqcSigned;

  /// 26.3: the commitment a CONNECT ceremony's eight digits covered when the
  /// tick was recorded (`adr/0009`). The key that matches it arrives in-band
  /// afterwards; when it does, the tick moves onto the post-quantum number
  /// with it, because the digits already covered that key. Null for a tick
  /// recorded any other way, which asks for a new comparison as 13.3 says.
  /// Kept in `kv` as `vpqc_<rid>` until the key lands.
  Uint8List? verifiedPqc;

  /// ADR 0027: a commitment from an UNSIGNED code scanned or pasted for this
  /// contact once they were already held. Nothing signs it, so anyone could
  /// have written it, and it is treated as ADR 0021 treats a key nothing
  /// commits to: a candidate. A key that matches it is established; one that
  /// does not is kept as an ordinary candidate, and this is dropped — it is
  /// never a reason to refuse a key. Kept in `kv` as `pqcc_<rid>`.
  Uint8List? pqcHint;

  /// 44.6 (PROTOCOL §20.9): this device added the contact through a CONNECT
  /// invite of version 3, whose reveals carry each account's ML-DSA key and
  /// each device's sealing key. This account's key went to them in this
  /// side's reveal — so this device volunteers no `pqid` to them, nor they
  /// to it (R17) — and theirs came in theirs when their code commits to one
  /// ([pqFromConnect]). Kept in `kv` as `cvia_<rid>`, `{"v":3}` and `"pk":1`
  /// for [pqFromConnect], on this device only: not in a backup, and not
  /// handed to a device linked later, whose own `pqid` carries its own
  /// `pqdc`.
  bool connectV3;

  /// 44.6: [pqPub] was established from that ceremony's reveal, held to the
  /// commitment in their code — not from a `pqid`, which a contact so added
  /// never needs. False for every other contact, and for one whose code
  /// committed to no key, whose key (if one ever arrives) arrives as any
  /// candidate does.
  bool pqFromConnect;

  /// 44.5 (ADR 0033 decision 3): this vault added the contact while running
  /// 44.5 or later — a scan, a paste, an accepted request, an invite, a
  /// handle, a group, or a contact another of this account's devices added —
  /// so the device they were added from must be linked post-quantum before
  /// the screen says "post-quantum" of them. False for every contact added
  /// before, which keeps what it had and is only told of the link. Kept in
  /// `kv` as `dlreq_<rid>`; in a backup and in an enrolment, never in `cadd`.
  bool linkRequired;

  /// 44.5 (ADR 0033 §2, PROTOCOL §18.11): what this device found of the
  /// device they were added from, or null for nothing yet. Kept in `kv` as
  /// `dlink_<rid>`; in a backup and in an enrolment, never in `cadd`.
  DeviceLinkVerdict? deviceLinkVerdict;

  Contact({
    required this.rid,
    required this.bundle,
    required this.name,
    this.ttlSec = 0,
    this.verified = false,
    required this.createdMs,
    this.pqCommit,
    this.pqPub,
    this.pqCandidate,
    this.pqAcked = false,
    this.pqTold = false,
    this.verifiedSn,
    this.pqMismatch = false,
    this.accountEdPub,
    this.deviceCert,
    this.addedByDevice,
    this.requested = false,
    this.pqcSigned = false,
    this.verifiedPqc,
    this.pqcHint,
    this.connectV3 = false,
    this.pqFromConnect = false,
    this.linkRequired = false,
    this.deviceLinkVerdict,
  });

  /// What is actually known about this identity's authenticity.
  ///
  /// The three states are kept apart on purpose (§18.3). The classical view
  /// of a v3 code is byte-for-byte a v1 bundle, so everything keeps working
  /// the moment a code is scanned — which makes it easy to show the identity
  /// as post-quantum before the key has arrived and been checked. It has not.
  IdentityAssurance get assurance {
    // An established key is hybrid however it was established — against a
    // scanned commitment, or by the user comparing the post-quantum number
    // it was a candidate for (ADR 0021). A commitment without a key is
    // pending; neither is classical.
    if (pqPub != null) return IdentityAssurance.hybrid;
    return pqCommit == null
        ? IdentityAssurance.classical
        : IdentityAssurance.pendingPostQuantum;
  }

  /// The contact's account key as a hybrid public key, or null until the
  /// post-quantum half is known and verified. A [pqCandidate] is deliberately
  /// NOT here: this is the key every trust decision reads.
  HybridPublicKey? get hybridKey =>
      pqPub == null ? null : HybridPublicKey(edPub: accountEd, mlPub: pqPub!);

  /// ADR 0021: the post-quantum key the safety NUMBER may use — established,
  /// or a candidate awaiting the comparison that confirms it. Null when
  /// nothing is held, or when a key was refused ([pqMismatch]).
  HybridPublicKey? get numberKey {
    if (pqMismatch) return null;
    final k = pqPub ?? pqCandidate;
    return k == null ? null : HybridPublicKey(edPub: accountEd, mlPub: k);
  }

  /// ADR 0021: whether the post-quantum safety number is the one to show.
  ///
  /// An ESTABLISHED key shows it, as it always has: the commitment came from
  /// a code the user scanned, and a peer that scanned ours shows it too. A
  /// CANDIDATE shows it only once the peer has said it holds our key — then
  /// both sides compute the same number, and comparing it is what confirms
  /// the candidate. A candidate the peer has not acknowledged keeps the
  /// classical number, which is what an older peer shows for us.
  bool get showsPostQuantumNumber {
    if (pqMismatch) return false;
    if (pqPub != null) return true;
    return pqCandidate != null && pqAcked;
  }

  /// What the contact screen says about the post-quantum half (ADR 0021).
  PqDisplay get pqDisplay {
    if (pqMismatch) return PqDisplay.mismatch;
    if (pqPub != null) return PqDisplay.postQuantum;
    if (pqCandidate != null) {
      return pqAcked ? PqDisplay.unverified : PqDisplay.waitingForThem;
    }
    if (pqCommit != null) return PqDisplay.pending;
    return PqDisplay.classical;
  }
}

/// 44.5 (ADR 0033 §2): what a device found of the link to the device a
/// contact was added from.
enum DeviceLinkFinding {
  /// Their account's `pqdc` for that device verified under their ML-DSA key,
  /// established, over its account key, its two keys and the sealing key it
  /// announced (§18.11).
  attested,

  /// The sealing key came in the reveal of a CONNECT ceremony of version 3
  /// whose eight digits this side compared (44.6, §20.9).
  ceremony,

  /// A `pqdc` and a sealing key known to be of one state of that device —
  /// read one after the other on the session the key came on (§18.11) — did
  /// not verify together, the `pqdc` having come with their account key as
  /// held: refused, recorded and said once, as a key that misses its
  /// commitment is (§18.3).
  refused,
}

/// [DeviceLinkFinding] for the sealing key whose SHA-256 is [sk] (§18.11's
/// `sk`): an attestation or a ceremony vouches for that key, and a different
/// key from the device is judged afresh. A refusal stands whatever comes.
class DeviceLinkVerdict {
  final DeviceLinkFinding finding;
  final Uint8List sk;
  const DeviceLinkVerdict(this.finding, this.sk);

  static const Map<DeviceLinkFinding, String> _codes = {
    DeviceLinkFinding.attested: 'pq',
    DeviceLinkFinding.ceremony: 'c3',
    DeviceLinkFinding.refused: 'no',
  };

  /// `{"s":"pq"|"c3"|"no","sk":b64(32 bytes)}`, the `dlink_<rid>` row.
  String encode() => jsonEncode({'s': _codes[finding], 'sk': b64(sk)});

  /// A row [encode] wrote, or null for anything else — an archive and an
  /// enrolment are records from elsewhere, read at start-up.
  static DeviceLinkVerdict? decode(String? text) {
    if (text == null) return null;
    try {
      final j = jsonDecode(text);
      if (j is! Map) return null;
      final s = j['s'], sk = j['sk'];
      if (s is! String || sk is! String) return null;
      final finding = [
        for (final e in _codes.entries)
          if (e.value == s) e.key,
      ];
      final hash = unb64(sk);
      if (finding.length != 1 || hash.length != 32) return null;
      return DeviceLinkVerdict(finding.single, hash);
    } catch (_) {
      return null;
    }
  }
}

/// 44.5: what the contact screen says of the device a contact was added
/// from, beside the number.
enum DeviceLink {
  /// Nothing post-quantum vouches for it: no attestation has arrived, it has
  /// not been checked yet, or their ML-DSA key is not established.
  classical,

  /// Linked post-quantum by its account's `pqdc` (§18.11).
  attested,

  /// Linked post-quantum by a compared CONNECT ceremony of version 3.
  ceremony,

  /// Its attestation was refused.
  refused,

  /// 4.9.0: nothing post-quantum vouches for it, and its `pqdc` came with
  /// another post-quantum account key than the one held for them — their
  /// account drew a new key (a restore from a backup made before 2.2.4, or
  /// from a `.zid`), or an app that is not theirs sent it. Not checked, and
  /// not refused.
  keyChanged,
}

/// How the contact screen presents the post-quantum half (ADR 0021). Distinct
/// from [IdentityAssurance], which is the TRUST model — what the key may be
/// used to check; this is what the number on screen is derived from, and why.
/// They genuinely differ for a candidate: the number is post-quantum while
/// the identity is still classical.
enum PqDisplay {
  /// Classical number shown; no post-quantum key held for them.
  classical,

  /// Classical number shown; a commitment was scanned but the key has not
  /// arrived yet (§18.3 pending).
  pending,

  /// Classical number shown; we hold their key, but they have not said they
  /// hold ours — an older build, or the exchange is still in flight.
  waitingForThem,

  /// Post-quantum number shown, over a candidate: comparing it is the check.
  unverified,

  /// Post-quantum number shown, over an established key.
  postQuantum,

  /// A key was refused (did not match the commitment); the classical number
  /// is shown and the warning stays.
  mismatch,
}

/// Why a contact's code was refused, as a kind, so the screen says it in the
/// reader's language (`lib/l10n/refusal_text.dart`);
/// [ContactCodeRefused.message] is the English, for logs and tests.
///
/// ADR 0027 made the first two kinds. The rest were thrown as English
/// sentences built in the service, which the add screen and the CONNECT tab
/// showed as they were — in every language, and among them the warnings that
/// a code names someone else's key (42.3).
enum ContactCodeRefusal {
  /// A code for a contact whose codes sign their commitment, carrying no
  /// signed one: an old code of theirs, or one somebody stripped.
  commitStripped,

  /// An unsigned commitment that misses the key their app sent: refused as
  /// the code, never held against the key.
  unsignedCommitMismatch,

  /// The code is this account's own (any of its devices'). No name.
  ownCode,

  /// The contact is already held, and the code brings nothing new — or it
  /// came through a CONNECT ceremony, which does not change a held contact.
  alreadyContact,

  /// The code names the device of a contact held under a different identity.
  otherIdentity,

  /// The code names a device that has proved (ADR 0022) it belongs to an
  /// account other than the one the code declares. A proved device does not
  /// change account, so the code is refused and nothing is added. The name is
  /// the one the code suggests, since there is no held contact for it yet.
  provenElsewhere,

  /// A signed commitment other than the one held for the contact: a reset
  /// identity, or a substituted key.
  commitChanged,

  /// The code's commitment does not commit to the key the contact's number
  /// was confirmed over.
  commitMissesConfirmedKey,

  /// The key held for the contact misses the commitment the contact signed in
  /// this code: the key is refused and the contact flagged, as an in-band
  /// mismatch is (the chat's line is a `pqMismatch` system message).
  keyMismatch,

  /// The code did not verify: not a Z contact code, damaged, or altered — a
  /// signature, a device certificate or the commitment's signature failed.
  /// The protocol library's reason, in English, is the message. No name.
  invalidCode,
}

/// A refused contact code, with the reason as a [ContactCodeRefusal]. Still a
/// [FormatException], so every existing handler of a refused code handles it.
class ContactCodeRefused extends FormatException {
  final ContactCodeRefusal kind;

  /// The contact the code was for, as they are named here; empty for
  /// [ContactCodeRefusal.ownCode].
  final String name;

  const ContactCodeRefused(this.kind, this.name, String message)
      : super(message);
}

/// What a CONNECT ceremony of version 3 (PROTOCOL §20.9, 44.6) hands over
/// beside the contact code its peer revealed, for the add that follows it:
/// the peer account's ML-DSA-65 key, present exactly when that code commits
/// to one and already checked against the commitment by the ceremony, and
/// the peer device's sealing key (ADR 0033 §1). Both are as authentic as
/// the eight digits once they are compared; until then, as the code is.
class CeremonyKeys {
  final Uint8List? pqKey;
  final Uint8List sealKey;
  const CeremonyKeys({this.pqKey, required this.sealKey});
}

/// 26.3: whether the messages of a chat are protected by the post-quantum key
/// exchange RIGHT NOW, channel by channel — distinct from [PqDisplay], which
/// is about the identity and the safety number.
///
/// A message to a contact travels on several ratchets: the one with the
/// device the contact was added from, one with each of their other devices,
/// and the self-sync mirror to each of this account's own other devices,
/// which carries every message's content. A channel counts only when it is
/// post-quantum BOTH WAYS (`Conversation.isPostQuantumBothWays`); one that
/// does not exist yet counts as not post-quantum, because nothing protects
/// what has not been set up. So [all] is never more than the session state
/// says.
class MessagePq {
  /// The ratchet with the contact's own device — the one they were added
  /// from.
  final bool contact;

  /// The contact's other devices, and how many of those are post-quantum.
  final int theirOther, theirOtherPq;

  /// This account's own other devices, and how many of those are.
  final int mine, minePq;

  const MessagePq({
    required this.contact,
    this.theirOther = 0,
    this.theirOtherPq = 0,
    this.mine = 0,
    this.minePq = 0,
  });

  /// Every channel the contact's devices are reached on.
  bool get theirs => contact && theirOtherPq == theirOther;

  /// Every channel this chat's messages travel on.
  bool get all => theirs && minePq == mine;
}

/// 26.3: [MessagePq] for a group — the members some of whose channels are not
/// post-quantum yet, and this account's own devices.
class GroupMessagePq {
  /// Routing ids of the members whose own channels are not all post-quantum,
  /// in no particular order. Members who are not contacts here have no
  /// channel at all and are not listed: nothing is sent to them.
  final List<String> notYet;

  /// This account's own other devices, and how many of those are.
  final int mine, minePq;

  const GroupMessagePq({
    required this.notYet,
    required this.mine,
    required this.minePq,
  });

  bool get all => notYet.isEmpty && minePq == mine;
}

/// ADR 0029: where this account stands on the way to v2-only device-list
/// signing (ADR 0017 stage 2b), as this device sees it — the gate a root
/// moves on, made observable in Settings' developer view with nothing
/// leaving the device.
///
/// The devices that read this account's lists are its contacts' devices —
/// the one each contact was added from and every one their list names — and
/// its own other devices. One counts as behind until it has said, on what it
/// sends, that it reads a v2-only list.
class DevlistGate {
  /// The account's lists are signed v2-only (`sig3` alone): it has moved, and
  /// does not move back.
  final bool moved;

  /// This device is the account's root, which signs its lists and makes the
  /// move. A linked device shows what it sees; its root decides.
  final bool decides;

  /// This build lets a root move (`devlistSignV2Only`, the kill switch).
  final bool moveAllowed;

  /// Contacts held, their devices, and how many of those are behind.
  final int contacts, contactDevices, contactDevicesBehind;

  /// This account's other devices, and how many of those are behind.
  final int ownDevices, ownDevicesBehind;

  const DevlistGate({
    required this.moved,
    required this.decides,
    required this.moveAllowed,
    required this.contacts,
    required this.contactDevices,
    required this.contactDevicesBehind,
    required this.ownDevices,
    required this.ownDevicesBehind,
  });

  /// Whether a root would move now: it has not moved, its build allows it,
  /// it holds a contact and has a linked device — the account has something
  /// the move protects (R42 needs a linked device) and someone it has heard
  /// from — and no device that reads its lists is behind.
  bool get open =>
      !moved &&
      decides &&
      moveAllowed &&
      contacts > 0 &&
      ownDevices > 0 &&
      contactDevicesBehind == 0 &&
      ownDevicesBehind == 0;
}

/// ADR 0011: a pending INBOUND contact request — someone who added us and is
/// waiting on our accept/decline. It is not a contact until accepted; the
/// bundle is what they revealed (self-verifying), and accepting adds them from
/// it exactly as a scan would. It carries no assurance of its own: all it says
/// is that whoever holds these keys asked to connect.
class PendingRequest {
  final String rid;
  final String name;
  final ContactBundle bundle;
  final int createdMs;

  /// Phase 38: the handle this request came through, canonical (`nick.digits`),
  /// when it arrived at this account's introduction mailbox rather than its
  /// own — what the Requests screen shows as "via @nick.digits". Null for a
  /// request from someone holding this account's code. Set from the handle
  /// service's record of it, which is what accepting signs the acknowledgement
  /// from.
  String? via;

  /// Phase 39 (ADR 0032 §4): this request came through the account's public
  /// link — "via your public link" — and [via] is null.
  bool viaLink;

  /// Whether it came through either public door, the handle or the link:
  /// what the one cap on such requests counts, apart from requests by code
  /// or invite, and what accepting answers with an acknowledgement.
  bool get viaIntro => via != null || viaLink;

  PendingRequest({
    required this.rid,
    required this.name,
    required this.bundle,
    required this.createdMs,
    this.via,
    this.viaLink = false,
  });
}

class FileMeta {
  final String fid;
  final String name;
  final int size;
  final String mime;
  final String sha256b64;
  bool complete;
  int gotChunks;
  int totalChunks;

  /// 7.4: true when this attachment is a recorded voice message (offer member
  /// `voice`), with its duration in seconds (`dur`). Older clients ignore both
  /// and render a plain audio file attachment.
  final bool voice;
  final int durSec;

  FileMeta({
    required this.fid,
    required this.name,
    required this.size,
    required this.mime,
    required this.sha256b64,
    this.complete = false,
    this.gotChunks = 0,
    this.totalChunks = 0,
    this.voice = false,
    this.durSec = 0,
  });
}

/// Outbound message status progression.
class MsgStatus {
  static const int pending = 0; // waiting in the device outbox
  static const int sent = 1; // accepted by the relay (RAM only)
  static const int delivered = 2; // recipient's device confirmed persistence
  static const int read = 3; // recipient opened the chat (E2E receipt)
}

class ChatMessage {
  final String mid;
  final String rid;
  final bool outgoing;
  final String kind; // 'text' | 'file' | 'system' | 'gtext'
  final String body; // text body, or system notice text
  final String? fid; // for kind == 'file'
  final int ts;
  int status;
  final int expireAtMs; // 0 = never
  FileMeta? file; // populated for file messages when loaded
  final String? senderName; // group messages: display name of the sender

  /// 8.1: the `mid` this message replies to, or null. Only the id is stored
  /// and sent — see [quote] for what is actually shown.
  final String? replyTo;

  /// 8.1c: when the sender last edited this message (0 = never). The
  /// original [ts] is kept, so an edit never reorders a conversation.
  int editedMs;

  /// 8.1c: deleted for everyone — the row survives as a tombstone so the
  /// conversation keeps its shape and replies still resolve.
  bool deleted;

  /// 8.1c: shown as "Forwarded" — set on a message that was passed on rather
  /// than written here.
  final bool forwarded;

  /// 8.1b: reactions on this message, newest sender last. Rebuilt from the
  /// `reactions` table whenever the thread is loaded.
  List<MessageReaction> reactions;

  /// 8.1: a snapshot of the quoted message, resolved locally at load time
  /// from [replyTo]. Null when the quoted message is not (or no longer) in
  /// this device's vault, which renders as an unavailable quote.
  QuotedMessage? quote;

  ChatMessage({
    required this.mid,
    required this.rid,
    required this.outgoing,
    required this.kind,
    required this.body,
    this.fid,
    required this.ts,
    this.status = MsgStatus.pending,
    this.expireAtMs = 0,
    this.file,
    this.senderName,
    this.replyTo,
    this.quote,
    List<MessageReaction>? reactions,
    this.editedMs = 0,
    this.deleted = false,
    this.forwarded = false,
  }) : reactions = reactions ?? [];
}

/// One person's reaction to one message (8.1b).
class MessageReaction {
  final String emoji;
  final String senderRid;
  final bool mine;

  /// Display name of the reacting contact; null for me or an unknown rid.
  final String? senderName;

  const MessageReaction({
    required this.emoji,
    required this.senderRid,
    required this.mine,
    this.senderName,
  });
}

/// What a reply shows of the message it answers (8.1). Built from the
/// receiver's own stored copy — nothing about a quote travels on the wire.
class QuotedMessage {
  final String mid;
  final bool outgoing; // was the quoted message mine?
  final String kind; // 'text' | 'file' | 'gtext'
  final String preview; // body, or the attachment's name
  final String? senderName; // group: who wrote the quoted message

  const QuotedMessage({
    required this.mid,
    required this.outgoing,
    required this.kind,
    required this.preview,
    this.senderName,
  });
}

/// A group chat: pairwise-encrypted fan-out over the existing 1:1 ratchets.
///
/// Who may change it is carried in the list itself (ADR 0019): an **owner**
/// and a set of co-admins, the owner always among them. Co-admins add and
/// remove members and rename; only the owner changes who the admins are. The
/// member list is versioned, and a list is applied only when it arrives over
/// the authenticated channel of someone the list currently held lets issue
/// one — `ChatService.mayIssueGroupList` is that rule, and
/// `ChatService._applyGroupInvite` the rest of it.
///
/// Routing ids here are the ones THIS device holds people under, and `''`
/// stands for me, as it always did for the creator's `adminRid`.
class Group {
  final String gid; // random id; doubles as the thread key in `messages`
  String name;

  /// The owner's routing id; `''` when I am the owner. Before ADR 0019 this
  /// was `adminRid`, the creator, and a record written then still reads as
  /// "owner = creator, admins = {creator}".
  String ownerRid;

  /// Everyone who may issue a list, the owner included; `''` for me. Only an
  /// owner's list changes it: leaving the group or being removed from it
  /// does not, it only makes the role unusable until someone adds them back.
  final Set<String> adminRids;

  /// Who issued the list currently held: `''` when I did, else the admin it
  /// arrived from — what a list at the same versions has to outrank.
  String by;

  /// The version of the ROLES: moved on by the owner alone, on every change
  /// to [ownerRid] or [adminRids] (ADR 0019, PROTOCOL §11.1). Lists are
  /// ordered by `(rolesVer, ver, by)`, so an owner's role change outranks
  /// any membership version a co-admin has reached — including one a
  /// co-admin reached by sending its lists to everyone but the owner. Within
  /// one [rolesVer] the owner and the admins never change.
  int rolesVer;

  final Set<String> memberRids; // other members (never includes me)
  int ver; // membership version (an admin bumps it on every change)
  bool left; // I left or was removed — kept for history, no sending

  /// [listDigest] of the held list as its issuer sent it. Two lists at one
  /// `(rolesVer, ver)` — two co-admins changing the group at once, or one
  /// admin on two of their devices before those have synced — are ranked by
  /// it unless one of them is the owner's, so every device keeps the same
  /// one, whoever it holds their issuers as (PROTOCOL §11.1). `''` in a
  /// record written before it existed.
  String digest;

  /// Whether the held list is the one that moved the roles version to
  /// [rolesVer]. Only such a list's sibling — the same issuer, the same
  /// versions — may carry roles of its own; every other list at [rolesVer]
  /// must keep the held ones.
  bool opensRoles;

  /// What the list I issued last changed, while it is the list held: the
  /// members it added (`add`), the ones it removed (`rm`), and the `name`
  /// it gave, if it renamed. When another list replaces it and undoes any
  /// of that, I am told my change did not stand — whatever that list's
  /// version. Null once the held list is somebody else's.
  Map<String, Object?>? mine;

  /// Lists that could not be applied yet (ADR 0019 "held back"): one per
  /// sender, at most [maxHeld], tried again whenever the held list changes.
  /// Kept here, sealed with the rest of the record, because the envelopes
  /// that carried them have been acknowledged: held only in memory, a
  /// restart lost them for good.
  final List<HeldList> held;
  static const maxHeld = 8;

  /// Member entries — `{b: bundle, n: name}`, as a list carries them — for
  /// members whose CONTACT I deleted, while they are in a group I am in —
  /// and for members this device has blocked, whom a list never makes a
  /// contact (ADR 0024). My
  /// lists must keep naming them: a list of mine that silently dropped a
  /// member would remove them, and one that dropped an admin would be
  /// refused by every member. Gone when they are out of the group, and when
  /// I am ([trimmed]).
  final Map<String, Map<String, Object?>> orphans;

  /// Set once this record, left, has let go of the people in it who are no
  /// longer my contacts — on my leave or removal, and on deleting a contact
  /// it named — so it no longer says who was in the group as its list did.
  /// A trimmed record is never sent as a list again: answering a member who
  /// asks (`gsync`), it would be a list that drops members, and taken, it
  /// would remove them.
  bool trimmed;

  /// What a record I am out of holds in place of its owner, or of whoever
  /// issued the list it holds, once their contact is deleted: a value that
  /// names nobody — never a routing id (43 characters), and never `''`,
  /// which is me. The record keeps its shape — an owner among the admins,
  /// an issuer — without keeping them; the group's screen shows an unknown
  /// owner.
  static const nobody = '-';

  /// ADR 0030: the group's disappearing-messages timer, in seconds, as the
  /// held list states it (`tmr`, PROTOCOL §11.2) — null when the list says
  /// nothing, which reads as off. Part of the list, like the name, so every
  /// member holding one list holds one timer. Once a group has had a timer
  /// its lists carry it, `0` for off; a list from an admin whose app
  /// predates group timers carries none, and turns it off (the screen says
  /// so, and why).
  int? tmr;

  /// What every group message I send now carries as its `ttl` (§6.1).
  int get ttlSec => tmr ?? 0;

  /// [stateDigest] of the held list as its issuer sent it (ADR 0030): what
  /// ranks two lists at one `(rolesVer, ver)` whose [digest]s are equal —
  /// lists that differ only in what that digest leaves out, the timer and
  /// the members' join positions. `''` in a record written before it.
  String stateDigest;

  /// ADR 0030: the position — `(rolesVer, ver)` of the list that added them —
  /// at which each member joined, as the held list names them (an entry's
  /// `e`); `''` is me. A member with none joined when the group was made,
  /// or before positions were written: `(0, 0)`. Compared with [leftAt].
  final Map<String, (int, int)> epochs;

  /// ADR 0030: the leaves this device has heard — who left, and the
  /// position of the membership they left (their [epochs] entry then, or
  /// the one their leave states); `''` is my own. Kept across lists — it is
  /// what no list says — and used to read a list that still names someone
  /// who left: one naming them at that position or an earlier one was
  /// issued before the leave reached its issuer, and they are left out of
  /// it here; one that adds them back names them at its own, later
  /// position. Let go of with the person, when their contact is deleted.
  final Map<String, (int, int)> leftAt;

  Group({
    required this.gid,
    required this.name,
    required this.ownerRid,
    Set<String>? adminRids,
    this.by = '',
    this.rolesVer = 0,
    required this.memberRids,
    this.ver = 1,
    this.left = false,
    this.digest = '',
    this.opensRoles = false,
    this.mine,
    List<HeldList>? held,
    Map<String, Map<String, Object?>>? orphans,
    this.trimmed = false,
    this.tmr,
    this.stateDigest = '',
    Map<String, (int, int)>? epochs,
    Map<String, (int, int)>? leftAt,
  })  : adminRids = {...?adminRids, ownerRid},
        held = held ?? [],
        orphans = orphans ?? {},
        epochs = epochs ?? {},
        leftAt = leftAt ?? {};

  bool get iAmOwner => ownerRid.isEmpty;
  bool get iAmAdmin => adminRids.contains('');

  /// The position nobody's join or leave is earlier than: a member since the
  /// group was made (ADR 0030).
  static const origin = (0, 0);

  /// Orders two positions `(rolesVer, ver)` the way lists are ordered.
  static int comparePos((int, int) a, (int, int) b) =>
      a.$1 != b.$1 ? a.$1.compareTo(b.$1) : a.$2.compareTo(b.$2);

  /// The later of two positions.
  static (int, int) laterPos((int, int) a, (int, int) b) =>
      comparePos(a, b) >= 0 ? a : b;

  /// A position as the wire writes it (`e`, ADR 0030): `[rolesVer, ver]`.
  static List<int> posJson((int, int) p) => [p.$1, p.$2];

  /// A position read from the wire or the vault, or null when [v] is not one:
  /// a list of exactly two whole numbers, neither negative nor above
  /// [maxPosPart].
  static (int, int)? posFrom(Object? v) {
    if (v is! List || v.length != 2) return null;
    final a = v[0], b = v[1];
    if (a is! int || b is! int) return null;
    if (a < 0 || b < 0 || a > maxPosPart || b > maxPosPart) return null;
    return (a, b);
  }

  /// The largest part of a position: the bound a list's versions have.
  static const maxPosPart = 1 << 52;

  /// The digest that ranks two lists at one `(rv, ver)` whose [listDigest]s
  /// are equal (ADR 0030, PROTOCOL §11.2): the unpadded base64url of
  /// SHA-256 over [stateCanonical]'s UTF-8, computed from the list as it
  /// travels. Only ever compared between lists §11.1's digest calls equal —
  /// so two clients that do not read the timer, or the positions, rank
  /// every pair they can tell apart exactly as before.
  static String stateDigestOf(Map<String, Object?> data) => b64url(
        const DartSha256().hashSync(utf8.encode(stateCanonical(data))).bytes,
      );

  /// The bytes [stateDigestOf] hashes: the compact JSON of `[tmr, positions]`
  /// — `tmr` as the list has it (`null` where absent), and `positions` the
  /// sorted strings `"<ed> <rv> <ver>"`, one for each member entry that
  /// carries an `e` (its bundle's `ed`, then the two parts in decimal, a
  /// space between each). Everything in it is ASCII. Pinned in
  /// `docs/vectors/v1/group_state.json` (`group_timers_test` 8).
  static String stateCanonical(Map<String, Object?> data) {
    final ms = data['members'];
    final positions = <String>[];
    if (ms is List) {
      for (final m in ms) {
        if (m is! Map || m['b'] is! Map) continue;
        final ed = (m['b'] as Map)['ed'];
        final p = posFrom(m['e']);
        if (ed is String && p != null) positions.add('$ed ${p.$1} ${p.$2}');
      }
    }
    positions.sort();
    final t = data['tmr'];
    return jsonEncode([t is int ? t : null, positions]);
  }

  /// The digest a list is ranked by among lists at one version, computed
  /// from the list exactly as it travels (`ginvite`'s data), so every device
  /// that receives the same list computes the same value: the unpadded
  /// base64url of SHA-256 over [listCanonical]'s UTF-8.
  static String listDigest(Map<String, Object?> data) => b64url(
        const DartSha256().hashSync(utf8.encode(listCanonical(data))).bytes,
      );

  /// The bytes [listDigest] hashes, as PROTOCOL §11.1 pins them: the compact
  /// JSON of `[gid, name, ver, rv, owner, admins, members]` — each as the
  /// list has it (`null` where absent), `admins` sorted, and `members`
  /// replaced by the sorted `ed` strings of its entries. Display names are
  /// left out: they say nothing about who is in the group. Sorted by UTF-16
  /// code unit, which is plain byte order for the ASCII an honest list
  /// carries; escaped as `jsonEncode` does, which §11.1 spells out.
  /// `docs/vectors/v1/inner_messages.json` records it for three lists
  /// (`group_roles_test` 28).
  static String listCanonical(Map<String, Object?> data) {
    final ms = data['members'];
    final members = <String>[
      if (ms is List)
        for (final m in ms)
          if (m is Map && m['b'] is Map && (m['b'] as Map)['ed'] is String)
            (m['b'] as Map)['ed'] as String,
    ]..sort();
    final as = data['admins'];
    final admins = as is List
        ? ([
            for (final a in as)
              if (a is String) a,
          ]..sort())
        : null;
    return jsonEncode([
      data['gid'],
      data['name'],
      data['ver'],
      data['rv'],
      data['owner'],
      admins,
      members,
    ]);
  }

  Map<String, Object?> toJson() => {
        'gid': gid,
        'name': name,
        // The pre-0019 field, still written: a build from before roles reads
        // the owner as the one admin, which is the nearest thing it has.
        'admin': ownerRid,
        'owner': ownerRid,
        'admins': adminRids.toList(),
        'by': by,
        'rv': rolesVer,
        'members': memberRids.toList(),
        'ver': ver,
        if (left) 'left': true,
        if (digest.isNotEmpty) 'digest': digest,
        if (opensRoles) 'opens': true,
        if (mine != null) 'mine': mine,
        if (held.isNotEmpty) 'held': [for (final h in held) h.toJson()],
        if (orphans.isNotEmpty) 'orphans': orphans,
        if (trimmed) 'trimmed': true,
        if (tmr != null) 'tmr': tmr,
        if (stateDigest.isNotEmpty) 'sdigest': stateDigest,
        if (epochs.isNotEmpty)
          'epochs': {for (final e in epochs.entries) e.key: posJson(e.value)},
        if (leftAt.isNotEmpty)
          'leftAt': {for (final e in leftAt.entries) e.key: posJson(e.value)},
      };

  static Map<String, (int, int)> _positions(Object? v) => {
        if (v is Map)
          for (final e in v.entries)
            if (e.key is String && posFrom(e.value) != null)
              e.key as String: posFrom(e.value)!,
      };

  /// This record as it stands, to [restore] it from: its [toJson], encoded,
  /// so nothing in it is shared with the live record a change then edits in
  /// place ([orphans], [epochs]).
  String snapshot() => jsonEncode(toJson());

  /// Put this record back as [snapshot] held it, every field, in place —
  /// whatever holds this object sees it as it was. For a change that was
  /// made to a group and then not issued (ADR 0036).
  void restore(String snapshot) {
    final o = Group.fromJson(
      (jsonDecode(snapshot) as Map).cast<String, Object?>(),
    );
    name = o.name;
    ownerRid = o.ownerRid;
    adminRids
      ..clear()
      ..addAll(o.adminRids);
    by = o.by;
    rolesVer = o.rolesVer;
    memberRids
      ..clear()
      ..addAll(o.memberRids);
    ver = o.ver;
    left = o.left;
    digest = o.digest;
    opensRoles = o.opensRoles;
    mine = o.mine;
    held
      ..clear()
      ..addAll(o.held);
    orphans
      ..clear()
      ..addAll(o.orphans);
    trimmed = o.trimmed;
    tmr = o.tmr;
    stateDigest = o.stateDigest;
    epochs
      ..clear()
      ..addAll(o.epochs);
    leftAt
      ..clear()
      ..addAll(o.leftAt);
  }

  static Group fromJson(Map<String, Object?> j) {
    final legacyAdmin = j['admin'] as String? ?? '';
    // A record from before ADR 0019 has `admin` and nothing else: its one
    // admin is the owner, the only admin, and the issuer of what it holds.
    if (!j.containsKey('owner')) {
      return Group(
        gid: j['gid'] as String,
        name: j['name'] as String? ?? 'Group',
        ownerRid: legacyAdmin,
        by: legacyAdmin,
        memberRids:
            ((j['members'] as List?) ?? const []).cast<String>().toSet(),
        ver: (j['ver'] as num?)?.toInt() ?? 1,
        left: j['left'] == true,
      );
    }
    final owner = j['owner'] as String? ?? legacyAdmin;
    final mine = j['mine'];
    final held = j['held'];
    final orphans = j['orphans'];
    return Group(
      gid: j['gid'] as String,
      name: j['name'] as String? ?? 'Group',
      ownerRid: owner,
      adminRids: ((j['admins'] as List?) ?? const []).cast<String>().toSet(),
      by: j['by'] as String? ?? owner,
      rolesVer: (j['rv'] as num?)?.toInt() ?? 0,
      memberRids: ((j['members'] as List?) ?? const []).cast<String>().toSet(),
      ver: (j['ver'] as num?)?.toInt() ?? 1,
      left: j['left'] == true,
      digest: j['digest'] as String? ?? '',
      opensRoles: j['opens'] == true,
      mine: mine is Map ? mine.cast<String, Object?>() : null,
      held: [
        if (held is List)
          for (final h in held)
            if (h is Map) HeldList.fromJson(h.cast<String, Object?>()),
      ],
      orphans: {
        if (orphans is Map)
          for (final e in orphans.entries)
            if (e.key is String && e.value is Map)
              e.key as String: (e.value as Map).cast<String, Object?>(),
      },
      trimmed: j['trimmed'] == true,
      tmr: (j['tmr'] as num?)?.toInt(),
      stateDigest: j['sdigest'] as String? ?? '',
      epochs: _positions(j['epochs']),
      leftAt: _positions(j['leftAt']),
    );
  }
}

/// A `ginvite` held back (ADR 0019): who sent it — `''` for my own account's
/// list mirrored from my other device — and its data as it arrived.
class HeldList {
  final String from;
  final Map<String, Object?> data;
  final bool mirrored;
  HeldList(this.from, this.data, this.mirrored);

  /// The sender as the decision names it: `''` for my own account.
  String get sender => mirrored ? '' : from;

  Map<String, Object?> toJson() => {
        'f': from,
        'd': data,
        if (mirrored) 'm': true,
      };

  static HeldList fromJson(Map<String, Object?> j) => HeldList(
        j['f'] as String? ?? '',
        (j['d'] as Map? ?? const {}).cast<String, Object?>(),
        j['m'] == true,
      );
}

class ChatSummary {
  final Contact? contact; // 1:1 chat
  final Group? group; // group chat
  final ChatMessage? last;
  final int unread;
  ChatSummary({this.contact, this.group, this.last, this.unread = 0})
      : assert(contact != null || group != null);

  bool get isGroup => group != null;
  String get rid => group?.gid ?? contact!.rid;
  String get title => group?.name ?? contact!.name;
}

/// A message-search result (7.6). Bodies are decrypted only in memory during
/// the search; nothing about the query or its plaintext is written to disk.
class SearchHit {
  final String rid; // the chat (contact rid or gid)
  final String mid;
  final String title; // chat display name
  final bool isGroup;
  final bool outgoing;
  final String kind; // 'text' | 'gtext' | 'file'
  final String snippet; // a window of the body around the match
  final int ts;
  final String? senderName; // for group messages
  SearchHit({
    required this.rid,
    required this.mid,
    required this.title,
    required this.isGroup,
    required this.outgoing,
    required this.kind,
    required this.snippet,
    required this.ts,
    this.senderName,
  });
}

/// What the tick next to a contact is actually worth (13.3).
///
/// Kept apart from [IdentityAssurance], which is about the identity; this is
/// about the USER's act of checking it, and the two can disagree.
enum VerificationState {
  /// Never compared, or compared by a build that did not record which number.
  unverified,

  /// Compared, and the number shown now is the number that was compared.
  verified,

  /// Compared — but the identity has since gained its post-quantum half, so
  /// the number moved. Expected, one time, for every contact in existence;
  /// the user must be told that plainly and asked to read it again.
  upgradedReverify,

  /// Compared, the number moved, and this build cannot account for it. No
  /// legitimate path produces this: it must be surfaced as the alarming
  /// thing it would be, never smoothed into [upgradedReverify].
  changedUnexpectedly,
}

/// Models a network attacker between two accounts, for tests (§18.9).
///
/// The device-list signature is the single easiest thing on the wire to drop:
/// it is the only ~16 KB envelope an ordinary conversation produces. There is
/// no way to test what a client does about that without being able to produce
/// it, and the alternative — trusting that the detection works — is how
/// detection quietly stops working.
enum PqListSuppression {
  /// Normal: sign, send, and claim.
  none,

  /// Send nothing and claim nothing. NOT an attack — this is a client built
  /// before §18.9, which has a post-quantum identity and never signs lists.
  /// A contact must not be accused over it.
  silent,

  /// Claim to have sent it, and send nothing. This is what a dropped envelope
  /// looks like from the other side, whether the cause was a lost connection
  /// or a relay removing it on purpose.
  claimOnly,
}

enum LinkStatus { disconnected, connecting, connected }
