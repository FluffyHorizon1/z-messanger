// Protocol v2: post-quantum hybrid (ML-KEM-768 mixed into message keys).

import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:z_protocol/z_protocol.dart';

Uint8List utf8b(String s) => Uint8List.fromList(utf8.encode(s));

Map<String, Object?> headerOf(String payload) =>
    ((jsonDecode(utf8.decode(base64Decode(payload))) as Map)['h'] as Map)
        .cast<String, Object?>();

/// Two conversations with a fixed role assignment: [enc] is the designated
/// initiator (encapsulates), [off] the other side (offers the ML-KEM key).
Future<(Conversation enc, Conversation off)> pair({
  bool encPq = true,
  bool offPq = true,
}) async {
  var a = await ZIdentity.generate();
  var b = await ZIdentity.generate();
  // The designated initiator is the lower routing id: make that `a`.
  if ((await a.routingId()).compareTo(await b.routingId()) > 0) {
    (a, b) = (b, a);
  }
  final enc = await Conversation.create(
    a,
    await b.bundle(),
    postQuantum: encPq,
    intervals: PqIntervals.disabled,
  );
  final off = await Conversation.create(
    b,
    await a.bundle(),
    postQuantum: offPq,
    intervals: PqIntervals.disabled,
  );
  assert(enc.isDesignatedInitiator && off.isPqOfferer);
  return (enc, off);
}

void main() {
  group('ML-KEM-768 wrapper', () {
    test('key generation is deterministic from the seed', () {
      final seed = Uint8List.fromList(List.generate(64, (i) => i));
      final (ek1, dk1) = pqKeyPairFromSeed(seed);
      final (ek2, dk2) = pqKeyPairFromSeed(seed);
      expect(ek1, ek2);
      expect(dk1, dk2);
      expect(ek1.length, 1184);
      expect(dk1.length, 2400);
    });

    test(
        'encapsulate/decapsulate agree; a tampered ciphertext is implicitly '
        'rejected (different secret, no exception)', () {
      final (seed, ek) = pqGenerate();
      final (ct, k) = pqEncapsulate(ek);
      expect(ct.length, 1088);
      expect(k.length, 32);
      expect(pqDecapsulate(seed, ct), k);
      final bad = Uint8List.fromList(ct);
      bad[100] ^= 0x01;
      final kBad = pqDecapsulate(seed, bad);
      expect(kBad, isNot(equals(k)));
      expect(kBad.length, 32);
    });

    test('rejects wrong lengths', () {
      expect(() => pqKeyPairFromSeed(Uint8List(32)), throwsArgumentError);
      expect(() => pqEncapsulate(Uint8List(10)), throwsArgumentError);
      expect(
        () => pqDecapsulate(Uint8List(64), Uint8List(10)),
        throwsArgumentError,
      );
    });
  });

  group('v2 upgrade over a conversation', () {
    test('offer → encapsulate → mixed keys, in one round trip', () async {
      final (enc, off) = await pair();
      expect(enc.isPqOfferer, isFalse);
      expect(off.isPqOfferer, isTrue);

      // Encapsulator opens the session (classical hello).
      final hello = await enc.encrypt(utf8b('hello'));
      expect(headerOf(hello).containsKey('pq'), isFalse);
      final r1 = await off.decrypt(hello);
      expect(utf8.decode(r1.plaintext), 'hello');
      // The offerer answers with its key offer, encrypted like any message.
      expect(r1.pqOfferPayload, isNotNull);
      expect(off.pq.dkSeed, isNotNull);
      expect(off.isPostQuantum, isFalse);

      // The encapsulator consumes the offer silently and now holds K.
      final r2 = await enc.decrypt(r1.pqOfferPayload!);
      expect(InnerMessage.looksLikeKind(r2.plaintext, 'pqek'), isTrue);
      expect(r2.pqOfferPayload, isNull);
      expect(enc.isPostQuantum, isTrue);
      expect(enc.pq.ct, isNotNull);
      expect(enc.pq.acked, isFalse);

      // Its next message is PQ-mixed and carries the ciphertext.
      final m1 = await enc.encrypt(utf8b('first pq message'));
      final h1 = headerOf(m1);
      expect(h1['pq'], 1);
      expect(base64Decode(h1['pqct'] as String).length, 1088);
      final r3 = await off.decrypt(m1);
      expect(utf8.decode(r3.plaintext), 'first pq message');
      expect(off.isPostQuantum, isTrue);
      expect(off.pq.k, enc.pq.k);
      expect(off.pq.dkSeed, isNull, reason: 'decapsulation key is single-use');

      // The offerer's reply is mixed too (flag only, no ciphertext) …
      final m2 = await off.encrypt(utf8b('reply'));
      final h2 = headerOf(m2);
      expect(h2['pq'], 1);
      expect(h2.containsKey('pqct'), isFalse);
      final r4 = await enc.decrypt(m2);
      expect(utf8.decode(r4.plaintext), 'reply');
      // … which tells the encapsulator to stop attaching the ciphertext.
      expect(enc.pq.acked, isTrue);
      final m3 = await enc.encrypt(utf8b('steady state'));
      expect(headerOf(m3)['pq'], 1);
      expect(headerOf(m3).containsKey('pqct'), isFalse);
      expect(utf8.decode((await off.decrypt(m3)).plaintext), 'steady state');
    });

    test(
        'ciphertext keeps riding until the peer proves it holds K, and '
        'out-of-order delivery still works', () async {
      final (enc, off) = await pair();
      final r1 = await off.decrypt(await enc.encrypt(utf8b('hello')));
      await enc.decrypt(r1.pqOfferPayload!);
      final a = await enc.encrypt(utf8b('a'));
      final b = await enc.encrypt(utf8b('b'));
      final c = await enc.encrypt(utf8b('c'));
      for (final p in [a, b, c]) {
        expect(headerOf(p).containsKey('pqct'), isTrue);
      }
      // Deliver c, then a, then b.
      expect(utf8.decode((await off.decrypt(c)).plaintext), 'c');
      expect(off.isPostQuantum, isTrue);
      expect(utf8.decode((await off.decrypt(a)).plaintext), 'a');
      expect(utf8.decode((await off.decrypt(b)).plaintext), 'b');
    });

    test(
      'a tampered ciphertext fails closed and leaves state untouched',
      () async {
        final (enc, off) = await pair();
        final r1 = await off.decrypt(await enc.encrypt(utf8b('hello')));
        await enc.decrypt(r1.pqOfferPayload!);
        final m1 = await enc.encrypt(utf8b('pq'));
        // Flip one byte of pqct inside the payload JSON (it is in the AAD).
        final j = (jsonDecode(utf8.decode(base64Decode(m1))) as Map)
            .cast<String, Object?>();
        final h = (j['h'] as Map).cast<String, Object?>();
        final ct = base64Decode(h['pqct'] as String);
        ct[5] ^= 0xff;
        h['pqct'] = base64Encode(ct);
        final tampered = base64Encode(utf8.encode(jsonEncode(j)));
        await expectLater(
          off.decrypt(tampered),
          throwsA(isA<RatchetDecryptException>()),
        );
        expect(off.isPostQuantum, isFalse);
        expect(off.pq.dkSeed, isNotNull, reason: 'pending key must survive');
        // The genuine message still goes through afterwards.
        expect(utf8.decode((await off.decrypt(m1)).plaintext), 'pq');
        expect(off.isPostQuantum, isTrue);
      },
    );

    test('state survives persistence at every stage', () async {
      var (enc, off) = await pair();
      final encId = enc.me, offId = off.me;
      Future<void> roundTrip() async {
        enc = await Conversation.fromJson(
          encId,
          jsonDecode(jsonEncode(enc.toJson())),
          intervals: PqIntervals.disabled,
        );
        off = await Conversation.fromJson(
          offId,
          jsonDecode(jsonEncode(off.toJson())),
          intervals: PqIntervals.disabled,
        );
      }

      final r1 = await off.decrypt(await enc.encrypt(utf8b('hello')));
      await roundTrip();
      expect(off.pq.dkSeed, isNotNull);
      await enc.decrypt(r1.pqOfferPayload!);
      await roundTrip();
      expect(enc.isPostQuantum, isTrue);
      final m1 = await enc.encrypt(utf8b('one'));
      await roundTrip();
      expect(utf8.decode((await off.decrypt(m1)).plaintext), 'one');
      await roundTrip();
      expect(off.pq.k, enc.pq.k);
      final m2 = await off.encrypt(utf8b('two'));
      await roundTrip();
      expect(utf8.decode((await enc.decrypt(m2)).plaintext), 'two');
      expect(enc.pq.acked, isTrue);
    });

    test(
      'interoperates with a v1 peer on either side (stays classical)',
      () async {
        // v1 offerer: never offers, so nothing changes.
        var (enc, off) = await pair(offPq: false);
        var r = await off.decrypt(await enc.encrypt(utf8b('hi')));
        expect(r.pqOfferPayload, isNull);
        var reply = await off.encrypt(utf8b('yo'));
        expect(headerOf(reply).containsKey('pq'), isFalse);
        expect(utf8.decode((await enc.decrypt(reply)).plaintext), 'yo');
        expect(enc.isPostQuantum, isFalse);

        // v1 encapsulator: receives the offer as an unknown inner kind and
        // ignores it; the v2 offerer never sees a ciphertext.
        (enc, off) = await pair(encPq: false);
        r = await off.decrypt(await enc.encrypt(utf8b('hi')));
        expect(r.pqOfferPayload, isNotNull);
        final offer = await enc.decrypt(r.pqOfferPayload!);
        expect(InnerMessage.fromBytes(offer.plaintext).kind, 'pqek');
        expect(enc.isPostQuantum, isFalse);
        final m = await enc.encrypt(utf8b('still classical'));
        expect(headerOf(m).containsKey('pq'), isFalse);
        expect(
          utf8.decode((await off.decrypt(m)).plaintext),
          'still classical',
        );
        expect(off.isPostQuantum, isFalse);
      },
    );

    test(
      'a pq message cannot be decrypted without the shared secret',
      () async {
        final (enc, off) = await pair();
        final r1 = await off.decrypt(await enc.encrypt(utf8b('hello')));
        await enc.decrypt(r1.pqOfferPayload!);
        final m1 = await enc.encrypt(utf8b('pq'));
        // Simulate a receiver that never got the ciphertext: strip pqct.
        final j = (jsonDecode(utf8.decode(base64Decode(m1))) as Map)
            .cast<String, Object?>();
        (j['h'] as Map).remove('pqct');
        final stripped = base64Encode(utf8.encode(jsonEncode(j)));
        await expectLater(
          off.decrypt(stripped),
          throwsA(isA<RatchetDecryptException>()),
        );
      },
    );

    test('reset drops the secret and the offer is made again', () async {
      final (enc, off) = await pair();
      final r1 = await off.decrypt(await enc.encrypt(utf8b('hello')));
      await enc.decrypt(r1.pqOfferPayload!);
      await off.decrypt(await enc.encrypt(utf8b('pq')));
      expect(off.isPostQuantum, isTrue);
      off.resetSessions();
      enc.resetSessions();
      expect(off.isPostQuantum, isFalse);
      expect(off.pq.offered, isFalse);
      final r2 = await off.decrypt(await enc.encrypt(utf8b('again')));
      expect(r2.pqOfferPayload, isNotNull);
    });

    test('the offerer also offers on its own first send', () async {
      final (enc, off) = await pair();
      // The offerer speaks first: it must hand out the offer before its
      // message so the pair upgrades even if the peer never initiates.
      final offer = await off.takePqOfferPayload();
      expect(offer, isNotNull);
      final msg = await off.encrypt(utf8b('first from offerer'));
      await enc.decrypt(offer!);
      expect(enc.isPostQuantum, isTrue);
      expect(
        utf8.decode((await enc.decrypt(msg)).plaintext),
        'first from offerer',
      );
      final back = await enc.encrypt(utf8b('pq back'));
      expect(headerOf(back)['pq'], 1);
      expect(utf8.decode((await off.decrypt(back)).plaintext), 'pq back');
      expect(off.isPostQuantum, isTrue);
    });
  });

  group('v2 periodic re-key (7.5b)', () {
    // Drive a pair to the established, steady (acked) generation-0 state.
    Future<void> establish(Conversation enc, Conversation off) async {
      final hello = await enc.encrypt(utf8b('hi'));
      final r1 = await off.decrypt(hello);
      await enc.decrypt(r1.pqOfferPayload!); // enc holds K
      final m1 = await enc.encrypt(utf8b('m1'));
      await off.decrypt(m1); // off holds K
      final reply = await off.encrypt(utf8b('r1'));
      await enc.decrypt(reply); // enc.acked = true
      expect(enc.pqGeneration, 0);
      expect(off.pqGeneration, 0);
    }

    test('a re-key rotates the secret and keeps messages flowing', () async {
      final (enc, off) = await pair();
      await establish(enc, off);
      final k0 = Uint8List.fromList(enc.pq.k!);

      // The offerer starts a re-key; the offer rides an ordinary message.
      final offer = await off.forcePqRekey();
      expect(offer, isNotNull);
      expect(off.pq.offerGen, 1);
      final rekeyMsg = await off.encrypt(utf8b('during rekey'));

      // The encapsulator consumes the offer — generation 1, keeping gen 0 for
      // the crossover, and its next message carries the new ciphertext.
      final ro = await enc.decrypt(offer!);
      expect(InnerMessage.looksLikeKind(ro.plaintext, 'pqek'), isTrue);
      expect(enc.pqGeneration, 1);
      expect(enc.pq.oldK, equals(k0));
      // The gen-0 message sent before the rotation still decrypts (old secret).
      expect(
        utf8.decode((await enc.decrypt(rekeyMsg)).plaintext),
        'during rekey',
      );

      final g1 = await enc.encrypt(utf8b('gen one'));
      final h1 = headerOf(g1);
      expect(h1['pqg'], 1);
      expect(base64Decode(h1['pqct'] as String).length, 1088);

      // The offerer decapsulates the new generation and converges on gen 1.
      final r = await off.decrypt(g1);
      expect(utf8.decode(r.plaintext), 'gen one');
      expect(off.pqGeneration, 1);
      expect(off.pq.k, equals(enc.pq.k));
      expect(
        off.pq.k,
        isNot(equals(k0)),
        reason: 'the secret must actually rotate',
      );

      // Steady state on generation 1: mixed, flag pqg=1, ciphertext gone.
      final ack = await off.encrypt(utf8b('ack gen1'));
      await enc.decrypt(ack);
      expect(enc.pq.acked, isTrue);
      final steady = await enc.encrypt(utf8b('steady'));
      expect(headerOf(steady)['pqg'], 1);
      expect(headerOf(steady).containsKey('pqct'), isFalse);
      expect(utf8.decode((await off.decrypt(steady)).plaintext), 'steady');
    });

    test(
      'an out-of-order message from the old generation still decrypts',
      () async {
        final (enc, off) = await pair();
        await establish(enc, off);

        // Encapsulator sends a gen-0 message but it is delayed in the network.
        final delayed = await enc.encrypt(utf8b('delayed gen0'));

        // Meanwhile a full re-key to generation 1 completes.
        final offer = await off.forcePqRekey();
        await enc.decrypt(offer!);
        final g1 = await enc.encrypt(utf8b('gen1 first'));
        await off.decrypt(g1);
        expect(off.pqGeneration, 1);

        // The delayed gen-0 message now arrives: the offerer still holds gen 0
        // as the retained old secret and decrypts it.
        expect(
          utf8.decode((await off.decrypt(delayed)).plaintext),
          'delayed gen0',
        );
      },
    );

    test('the automatic interval offers a re-key on the next send', () async {
      final (enc, off) = await pair();
      await establish(enc, off);
      // lastRekeyMs is 0 until the first rotation, so once an interval is set it
      // is already due: the offerer's next send carries a re-key offer.
      off.pqRekeyIntervalMs = 1;
      final offer = await off.takePqOfferPayload();
      expect(offer, isNotNull);
      expect(off.pq.offerGen, 1);
    });

    test('re-key survives persistence mid-crossover', () async {
      final (enc, off) = await pair();
      await establish(enc, off);
      final offer = await off.forcePqRekey();
      // Round-trip the offerer through JSON with a re-key outstanding.
      final off2 = await Conversation.fromJson(
        off.me,
        jsonDecode(jsonEncode(off.toJson())),
        intervals: PqIntervals.disabled,
      );
      expect(off2.pq.offerGen, 1);
      await enc.decrypt(offer!);
      final g1 = await enc.encrypt(utf8b('after reload'));
      final r = await off2.decrypt(g1);
      expect(utf8.decode(r.plaintext), 'after reload');
      expect(off2.pqGeneration, 1);
    });
  });
}
