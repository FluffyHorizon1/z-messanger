import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'ed25519_strict.dart';
import 'util.dart';

const String bindContext = 'z-bind-v1:';

/// v1 relay authentication signs the nonce alone, so a signature says
/// nothing about WHICH relay's nonce it answers: a relay the user was induced
/// to connect to could hand them another relay's nonce as its own challenge
/// and replay the answer there, authenticated as that device (the 2026-09-14
/// review's finding 13). Kept for the frozen v1 vectors; no client signs it
/// any more.
const String authContext = 'z-relay-auth-v1:';

/// v2 puts the relay's authority — what the client dialled, as
/// [relayAuthority] spells it — under the signature, so a signature made for
/// one relay verifies at no other. The nonce is the fixed-width last field.
const String authContextV2 = 'z-relay-auth-v2:';
const String safetyContext = 'z-safety-v1';

/// The relay's name as a client signs it: the host it dialled, lower-case,
/// with the port only when it is not the scheme's default — which is what
/// the client's own Host header says (Dart and Node both omit a default port
/// and lower-case the host), and what the relay reads it back from. An IPv6
/// literal keeps its brackets, as the header has them.
String relayAuthority(String url) {
  final u = Uri.parse(url.trim());
  var host = u.host.toLowerCase();
  if (host.contains(':')) host = '[$host]';
  if (!u.hasPort || u.port == 80 || u.port == 443) return host;
  return '$host:${u.port}';
}

const String contactCodePrefix = 'zc1.';

/// A user's full identity: an Ed25519 signing key pair and an X25519
/// Diffie-Hellman key pair. Private seeds never leave the device.
class ZIdentity {
  final SimpleKeyPair edKeyPair;
  final SimpleKeyPair xKeyPair;
  final Uint8List edSeed;
  final Uint8List xSeed;
  final Uint8List edPub;
  final Uint8List xPub;

  ZIdentity._(
    this.edKeyPair,
    this.xKeyPair,
    this.edSeed,
    this.xSeed,
    this.edPub,
    this.xPub,
  );

  static Future<ZIdentity> generate() async {
    final edSeed = randomBytes(32);
    final xSeed = randomBytes(32);
    return fromSeeds(edSeed: edSeed, xSeed: xSeed);
  }

  static Future<ZIdentity> fromSeeds({
    required Uint8List edSeed,
    required Uint8List xSeed,
  }) async {
    final ed = Ed25519();
    final x = X25519();
    final edKp = await ed.newKeyPairFromSeed(edSeed);
    final xKp = await x.newKeyPairFromSeed(xSeed);
    final edPub = Uint8List.fromList((await edKp.extractPublicKey()).bytes);
    final xPub = Uint8List.fromList((await xKp.extractPublicKey()).bytes);
    return ZIdentity._(edKp, xKp, edSeed, xSeed, edPub, xPub);
  }

  /// Stable routing identifier: SHA-256 of the Ed25519 public key. The relay
  /// only ever sees this hash, never a name, phone number, or email.
  Future<String> routingId() async => b64url(await sha256Bytes(edPub));

  /// Signature binding the X25519 key to the Ed25519 identity.
  Future<Uint8List> bindingSignature() async {
    final sig = await Ed25519().sign(
      concatBytes([utf8.encode(bindContext), xPub]),
      keyPair: edKeyPair,
    );
    return Uint8List.fromList(sig.bytes);
  }

  /// A relay challenge nonce is a fixed 32 bytes (PROTOCOL §12.1). The signing
  /// methods below refuse any other length: the signature concatenates the
  /// authority with the nonce, so a variable-width nonce would blur the
  /// boundary between them, and every relay since v1.0.0 sends exactly 32 —
  /// refusing anything else breaks no real relay.
  static const int _nonceLen = 32;

  /// Sign a relay authentication challenge the v1 way — the nonce alone.
  /// Only the frozen vectors call this now; see [authContext].
  Future<Uint8List> signAuthChallenge(Uint8List nonce) async {
    if (nonce.length != _nonceLen) {
      throw ArgumentError(
        'a relay challenge nonce is $_nonceLen bytes, not ${nonce.length}',
      );
    }
    final sig = await Ed25519().sign(
      concatBytes([utf8.encode(authContext), nonce]),
      keyPair: edKeyPair,
    );
    return Uint8List.fromList(sig.bytes);
  }

  /// Sign a relay authentication challenge for the relay at [authority] and
  /// no other ([relayAuthority] of the URL that was dialled).
  Future<Uint8List> signAuthChallengeV2(
    Uint8List nonce,
    String authority,
  ) async {
    if (nonce.length != _nonceLen) {
      throw ArgumentError(
        'a relay challenge nonce is $_nonceLen bytes, not ${nonce.length}',
      );
    }
    final sig = await Ed25519().sign(
      concatBytes([utf8.encode(authContextV2), utf8.encode(authority), nonce]),
      keyPair: edKeyPair,
    );
    return Uint8List.fromList(sig.bytes);
  }

  Future<ContactBundle> bundle({String? displayName}) async {
    return ContactBundle(
      edPub: edPub,
      xPub: xPub,
      bindingSig: await bindingSignature(),
      displayName: displayName,
    );
  }

  Map<String, Object?> toJson() => {'edSeed': b64(edSeed), 'xSeed': b64(xSeed)};

  static Future<ZIdentity> fromJson(Map<String, Object?> j) => fromSeeds(
        edSeed: unb64(j['edSeed'] as String),
        xSeed: unb64(j['xSeed'] as String),
      );
}

/// The public part of an identity, exchanged out-of-band (QR code / paste).
class ContactBundle {
  final Uint8List edPub;
  final Uint8List xPub;
  final Uint8List bindingSig;
  final String? displayName;

  ContactBundle({
    required this.edPub,
    required this.xPub,
    required this.bindingSig,
    this.displayName,
  });

  Future<String> routingId() async => b64url(await sha256Bytes(edPub));

  /// Verifies that the X25519 key really belongs to the Ed25519 identity —
  /// the binding signature under §21.4's one rule ([ed25519VerifyStrict]),
  /// never the library's lenient verifier — and that both keys are strong
  /// (§2.3, §2.4; the test is §21.4's). An X25519 key of small order is
  /// refused even when signed: every envelope sealed to it would be open to
  /// anyone (§8), and a contact's own signature cannot make that safe for
  /// the people who write to them. An Ed25519 key of small order is one
  /// every signature verifies under — R the identity and S = 0 does, over
  /// any message — so anyone could sign as it: its binding, its requests,
  /// its account's certificates and lists. The doors a contact comes in by
  /// from outside — a scanned or pasted code, a request, a restored backup,
  /// a group's member list, a contact mirrored from one of the account's own
  /// devices — verify here; an account code (`zc2.`) holds its keys to the
  /// same test ([AccountBundle.decode], [DeviceCertificate.verify]).
  Future<bool> verify() async {
    if (!handleStrongEdKey(edPub) || !handleStrongXKey(xPub)) return false;
    return ed25519VerifyStrict(
      edPub,
      concatBytes([utf8.encode(bindContext), xPub]),
      bindingSig,
    );
  }

  /// Encodes as a compact shareable string: `zc1.<base64url(json)>`.
  String encode() {
    final j = <String, Object?>{
      'v': 1,
      'ed': b64(edPub),
      'x': b64(xPub),
      'sig': b64(bindingSig),
      if (displayName != null && displayName!.isNotEmpty) 'name': displayName,
    };
    return contactCodePrefix + b64url(utf8.encode(jsonEncode(j)));
  }

  /// Parses and VERIFIES a contact code. Throws [FormatException] on any
  /// malformed or tampered input — a member of the wrong type included,
  /// which a cast would have thrown as a `TypeError`, past every
  /// `on FormatException` between here and the person scanning.
  static Future<ContactBundle> decode(String code) async {
    final trimmed = code.trim();
    if (!trimmed.startsWith(contactCodePrefix)) {
      throw const FormatException('not a Z contact code');
    }
    final Map<String, Object?> j;
    try {
      j = jsonDecode(
        utf8.decode(
          unb64url(trimmed.substring(contactCodePrefix.length)),
        ),
      ) as Map<String, Object?>;
    } catch (_) {
      throw const FormatException('corrupt contact code');
    }
    if (j['v'] != 1) throw const FormatException('unsupported version');
    final ed = j['ed'], x = j['x'], sig = j['sig'], name = j['name'];
    if (ed is! String || x is! String || sig is! String) {
      throw const FormatException('the code is missing a key or its signature');
    }
    if (name != null && name is! String) {
      throw const FormatException('malformed display name');
    }
    final bundle = ContactBundle(
      edPub: unb64(ed),
      xPub: unb64(x),
      bindingSig: unb64(sig),
      displayName: name as String?,
    );
    if (bundle.edPub.length != 32 || bundle.xPub.length != 32) {
      throw const FormatException('bad key length');
    }
    // Each said apart from a bad signature, which `verify` would also report
    // it as (§2.4, §21.4).
    if (!handleStrongEdKey(bundle.edPub)) {
      throw const FormatException(
        'contact code key refused: not a strong Ed25519 key',
      );
    }
    if (!handleStrongXKey(bundle.xPub)) {
      throw const FormatException(
        'contact code key refused: not a strong X25519 key',
      );
    }
    if (!await bundle.verify()) {
      throw const FormatException(
        'contact code signature invalid (possible tampering)',
      );
    }
    return bundle;
  }

  Map<String, Object?> toJson() => {
        'ed': b64(edPub),
        'x': b64(xPub),
        'sig': b64(bindingSig),
        'name': displayName,
      };

  static ContactBundle fromJson(Map<String, Object?> j) => ContactBundle(
        edPub: unb64(j['ed'] as String),
        xPub: unb64(j['x'] as String),
        bindingSig: unb64(j['sig'] as String),
        displayName: j['name'] as String?,
      );
}

/// A 60-digit safety number both parties can compare out-of-band to rule out
/// machine-in-the-middle key substitution. Symmetric: both devices show the
/// exact same digits.
Future<String> safetyNumber(Uint8List edPubA, Uint8List edPubB) async {
  final lo = _lexLess(edPubA, edPubB) ? edPubA : edPubB;
  final hi = identical(lo, edPubA) ? edPubB : edPubA;
  return safetyNumberFromMaterial(
    concatBytes([lo, hi]),
    context: safetyContext,
  );
}

/// The display derivation shared by every version of the safety number: HKDF
/// over already-ordered key material, rendered as twelve five-digit groups.
///
/// [context] is the HKDF salt and is what keeps versions apart — a v1 and a
/// v3 number for the same pair of people can never coincide, which matters
/// because the v3 change is visible to every user exactly once and must not
/// be mistakable for a key substitution.
Future<String> safetyNumberFromMaterial(
  Uint8List ikm, {
  required String context,
}) async {
  final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 60);
  final key = await hkdf.deriveKey(
    secretKey: SecretKey(ikm),
    nonce: utf8.encode(context),
    info: utf8.encode('display'),
  );
  final bytes = await key.extractBytes();
  final groups = <String>[];
  for (var g = 0; g < 12; g++) {
    var acc = 0;
    for (var i = 0; i < 5; i++) {
      acc = (acc * 256 + bytes[g * 5 + i]) % 100000;
    }
    groups.add(acc.toString().padLeft(5, '0'));
  }
  return groups.join(' ');
}

bool _lexLess(Uint8List a, Uint8List b) {
  for (var i = 0; i < a.length && i < b.length; i++) {
    if (a[i] != b[i]) return a[i] < b[i];
  }
  return a.length < b.length;
}
