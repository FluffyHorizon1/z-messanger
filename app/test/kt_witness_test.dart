// A witness is an address AND a key this device pinned.
//
// The client's §19.5 step 3 asks a witness whether it saw the same head the
// log just served. That question is only worth asking of somebody who is not
// the log, and "somebody" means a key chosen in advance: the record carries
// its own `witness.pub`, so a co-signature checked against that key
// establishes nothing except that whoever answered the address could sign.
// The log's own operator can do that.
//
// Until 2026-09-14 `hasWitness` was the address alone and the pin was an
// optional argument. A self-hoster who set the address and left the key empty
// got a check that runs, shows a tick, and has zero assurance in it.
//
// Criteria, each a test below:
//  1. an address with no key cannot be saved, and the reason names the
//     consequence rather than the rule;
//  2. a key with no address cannot be saved, and neither can a key that is
//     not 32 bytes of base64;
//  3. a configuration that already holds half a witness — written before the
//     rule existed — is not consulted at all: no request is made to it;
//  4. with both pinned, a record co-signed by a DIFFERENT key is not a
//     witness agreeing: nothing is recorded and no fault is raised from it;
//  5. with both pinned, a record co-signed by the pinned key that disagrees
//     with the log about a head of the same size IS a fault;
//  6. a witness address that is not loopback stops a test process making any
//     request at all — the same rule the log's address has had since the
//     suite was found publishing to production.
//
// And a witness AHEAD of the client, against the real log (kt/server.js) on
// loopback. A witness verifies the log every few minutes and the log grows
// in between, so the head a client has just fetched can be smaller than the
// one its witness has just co-signed. That was a fault — "the log served a
// head older than the witness's", permanent until the user resets the log's
// history — raised against an honest log by one publish between two
// requests (the 2026-10-03 analysis; latent while no witness is configured,
// on every client the day one is). PROTOCOL §19.5 step 3 already said what
// to do: a consistency proof between the two sizes, in either direction.
//  7. a witness ahead because the log grew between the client's two
//     requests is not a fork: the log proves the client's head is a prefix
//     of the witness's, and nothing is raised;
//  8. a witness ahead with a head the log's history does not lead to — under
//     the log's own key, over other entries — is a fault, as a witness
//     behind the client always was;
//  9. and a log that has gone back to a smaller history than its witness
//     verified — a restored snapshot, seen from a client — is still caught:
//     it cannot prove the way to the witness's head, and its own current
//     head is smaller than it.
//
// And what ships (2026-10-17):
// 10. the build's defaults pin the public witness: an address and a key
//     together, so Settings would save them as they are; the address the
//     witness's record over https, on a host that is not the log's; the key
//     32 bytes and not the log's own — a witness pinned to the log's key is
//     the log agreeing with itself.
//
// And a witness gone quiet (2026-10-17). The client reaches the public
// witness through the project's own domain, and whatever controls that path
// can withhold the witness's record, or serve an old one, to a reader it
// shows a fork to. The client used to say nothing of either, and recorded
// the witness as agreeing the moment its record verified — before comparing
// it with anything. Now only a current record the log is shown consistent
// with is the witness agreeing, and Settings says when that last happened:
// 11. a record co-signed by the pinned key over a head more than a day old
//     is still checked — the witness's different head at the same size is
//     still a fault — but it is not agreement: `witnessOkMs` is unchanged,
//     and a day after the last current answer the witness is quiet;
// 12. the state over time, on the injected clock: none with no witness and
//     with the log off; pending before the witness first agrees — while it
//     does not answer, and while the log does not prove its head extends the
//     witness's; agreed after; quiet a day after that, and a day after the
//     first question when no answer ever comes; and when `setConfig` changes
//     the witness or removes it, or a build that pins another opens the
//     vault, the old agreement no longer counts — pending again, or none,
//     with both keys gone from the vault;
// 13. Settings shows it, outside developer mode: with the agreement five
//     minutes old the agreed text, two days old the quiet text in the
//     warning tone, and with no witness configured no row at all.
@Timeout(Duration(minutes: 2))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';
import 'package:zapp/core/app_lock.dart';
import 'package:zapp/core/chat_service.dart';
import 'package:zapp/core/key_transparency.dart';
import 'package:zapp/core/prefs.dart';
import 'package:zapp/core/push_service.dart';
import 'package:zapp/core/transport.dart';
import 'package:zapp/core/vault.dart';
import 'package:zapp/l10n/app_localizations.dart';
import 'package:zapp/l10n/when_text.dart';
import 'package:zapp/ui/settings_screen.dart';
import 'package:zapp/ui/theme.dart';
import 'package:z_protocol/z_protocol.dart';

class _NoHost implements KtHost {
  @override
  Future<List<KtContactInput>> ktContacts() async => const [];
  @override
  Future<KtOwnInput?> ktOwn() async => null;
  @override
  Future<bool> ktInstallFromLog(String rid, SignedDeviceList list) async =>
      false;
  @override
  void ktChanged() {}
}

/// Serves one head from the log and one record from the witness address, and
/// remembers every URL it was asked for — criterion 3 is about whether the
/// request happens at all.
class _StubFetcher implements KtFetcher {
  final List<Uri> gets = [];
  String? sth;
  String? witness;
  final String witnessUrl;

  _StubFetcher({required this.witnessUrl});

  @override
  Future<KtResponse> get(Uri url) async {
    gets.add(url);
    if (url.toString() == witnessUrl) {
      return witness == null
          ? KtResponse(404, '{}')
          : KtResponse(200, witness!);
    }
    if (url.path.endsWith('/kt/v1/sth')) {
      return sth == null ? KtResponse(503, '{}') : KtResponse(200, sth!);
    }
    return KtResponse(404, '{}');
  }

  @override
  Future<KtResponse> post(Uri url, String body) async => KtResponse(500, '{}');
}

/// The real log for everything but the witness address, which [witness]
/// answers when — and only when — the client asks it. Remembers every URL.
class _LogFetcher implements KtFetcher {
  final HttpKtFetcher net = HttpKtFetcher();
  final String witnessUrl;
  final Future<KtResponse> Function() witness;
  final List<Uri> gets = [];

  _LogFetcher(this.witnessUrl, this.witness);

  @override
  Future<KtResponse> get(Uri url) async {
    gets.add(url);
    if (url.toString() == witnessUrl) return witness();
    return net.get(url);
  }

  @override
  Future<KtResponse> post(Uri url, String body) => net.post(url, body);
}

Future<SimpleKeyPair> keyFrom(String seed) => Ed25519().newKeyPairFromSeed(
      Uint8List.fromList(utf8.encode(seed.padRight(32, '.')).take(32).toList()),
    );

Future<Uint8List> pubOf(SimpleKeyPair kp) async =>
    Uint8List.fromList((await kp.extractPublicKey()).bytes);

Future<Uint8List> signWith(SimpleKeyPair kp, Uint8List data) async =>
    Uint8List.fromList((await Ed25519().sign(data, keyPair: kp)).bytes);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const witnessUrl = 'http://127.0.0.1:9/sth.json';
  const logUrl = 'http://127.0.0.1:9';
  final temps = <Directory>[];

  late SimpleKeyPair logKey;
  late SimpleKeyPair pinned;
  late SimpleKeyPair impostor;
  late Uint8List logPub;
  late Uint8List pinnedPub;
  late Uint8List impostorPub;

  setUpAll(() async {
    logKey = await keyFrom('the log');
    pinned = await keyFrom('the witness');
    impostor = await keyFrom('not the witness');
    logPub = await pubOf(logKey);
    pinnedPub = await pubOf(pinned);
    impostorPub = await pubOf(impostor);
  });

  tearDownAll(() {
    for (final d in temps) {
      if (d.existsSync()) d.deleteSync(recursive: true);
    }
  });

  Future<Vault> freshVault(String name) async {
    final dir = await Directory.systemTemp.createTemp('z_ktw_$name');
    temps.add(dir);
    return Vault.open(rootOverride: dir);
  }

  /// A head the log really signed, so only the WITNESS side is ever in doubt.
  Future<KtTreeHead> head({
    required int size,
    required int root,
    required int ts,
  }) async {
    final unsigned = KtTreeHead(
      size: size,
      logRoot: Uint8List(32)..[0] = root,
      mapRoot: Uint8List(32)..[1] = root,
      ts: ts,
      sig: Uint8List(64),
    );
    return KtTreeHead(
      size: size,
      logRoot: unsigned.logRoot,
      mapRoot: unsigned.mapRoot,
      ts: ts,
      sig: await signWith(logKey, unsigned.signingInput),
    );
  }

  Future<String> record(
    KtTreeHead h,
    SimpleKeyPair by,
    Uint8List byPub,
  ) async =>
      jsonEncode({
        'sth': h.toJson(),
        'verifiedAt': h.ts,
        'size': h.size,
        'witness': {
          'pub': b64(byPub),
          'sig': b64(await signWith(by, ktWitnessInput(h))),
        },
      });

  Future<KeyTransparency> service(
    KtConfig c,
    KtFetcher f, {
    required int now,
  }) async {
    final v = await freshVault('svc');
    return KeyTransparency(
      vault: v,
      host: _NoHost(),
      fetcher: f,
      config: c,
      now: () => now,
    );
  }

  /// The loopback log above with both halves of a witness pinned: the
  /// address the stub answers, and [key].
  KtConfig pinnedTo(Uint8List key) => KtConfig(
        logUrl: logUrl,
        logPubB64: b64(logPub),
        witnessUrl: witnessUrl,
        witnessPubB64: b64(key),
      );

  /// A service on a clock the test moves, over [vault] or a fresh one.
  Future<KeyTransparency> clocked(
    KtConfig c,
    KtFetcher f,
    int Function() now, {
    Vault? vault,
  }) async =>
      KeyTransparency(
        vault: vault ?? await freshVault('clocked'),
        host: _NoHost(),
        fetcher: f,
        config: c,
        now: now,
      );

  const minute = 60 * 1000;
  const day = 24 * 60 * minute;
  // Noon, 2026-10-17, local time: a date Settings can print.
  final t0 = DateTime(2026, 10, 17, 12).millisecondsSinceEpoch;

  test(
    '1. an address with no key cannot be saved, and the reason is the consequence',
    () async {
      final f = _StubFetcher(witnessUrl: witnessUrl);
      final kt = await service(
        KtConfig(logUrl: logUrl, logPubB64: b64(logPub)),
        f,
        now: 1000,
      );
      await expectLater(
        kt.setConfig(
          KtConfig(
            logUrl: logUrl,
            logPubB64: b64(logPub),
            witnessUrl: witnessUrl,
            witnessPubB64: '',
          ),
        ),
        throwsA(
          isA<KtConfigInvalid>().having(
            (e) => e.reason,
            'reason',
            'urlWithoutKey',
          ),
        ),
      );
      expect(kt.config.witnessUrl, isEmpty, reason: 'and nothing was stored');
    },
  );

  test(
    '2. a key with no address, or a key that is not 32 bytes, cannot be saved',
    () async {
      final f = _StubFetcher(witnessUrl: witnessUrl);
      final kt = await service(
        KtConfig(logUrl: logUrl, logPubB64: b64(logPub)),
        f,
        now: 1000,
      );
      await expectLater(
        kt.setConfig(
          KtConfig(
            logUrl: logUrl,
            logPubB64: b64(logPub),
            witnessUrl: '',
            witnessPubB64: b64(pinnedPub),
          ),
        ),
        throwsA(
          isA<KtConfigInvalid>().having(
            (e) => e.reason,
            'reason',
            'keyWithoutUrl',
          ),
        ),
      );
      await expectLater(
        kt.setConfig(
          KtConfig(
            logUrl: logUrl,
            logPubB64: b64(logPub),
            witnessUrl: witnessUrl,
            witnessPubB64: b64(Uint8List(31)),
          ),
        ),
        throwsA(
          isA<KtConfigInvalid>().having(
            (e) => e.reason,
            'reason',
            'keyNotValid',
          ),
        ),
      );
      // The pair, together, is fine.
      await kt.setConfig(
        KtConfig(
          logUrl: logUrl,
          logPubB64: b64(logPub),
          witnessUrl: witnessUrl,
          witnessPubB64: b64(pinnedPub),
        ),
      );
      expect(kt.config.hasWitness, isTrue);
    },
  );

  test(
    '3. half a witness stored before the rule existed is never asked',
    () async {
      final f = _StubFetcher(witnessUrl: witnessUrl);
      final h = await head(size: 4, root: 7, ts: 900);
      f.sth = jsonEncode(h.toJson());
      // Constructed directly, as a config read back from the vault would be.
      final kt = await service(
        KtConfig(
          logUrl: logUrl,
          logPubB64: b64(logPub),
          witnessUrl: witnessUrl,
        ),
        f,
        now: 1000,
      );
      expect(kt.config.hasWitness, isFalse);
      await kt.check();
      expect(
        f.gets.map((u) => u.toString()),
        isNot(contains(witnessUrl)),
        reason: 'a check with no key behind it must not run at all',
      );
      expect(kt.witnessOkMs, isNull);
      expect(kt.fault, isNull);
    },
  );

  test(
    '4. a record co-signed by a key that was not pinned is not a witness agreeing',
    () async {
      final f = _StubFetcher(witnessUrl: witnessUrl);
      final h = await head(size: 4, root: 7, ts: 900);
      f.sth = jsonEncode(h.toJson());
      // The impostor signs the very head the log served, so the record is
      // internally perfect: the only thing wrong with it is whose key it is.
      f.witness = await record(h, impostor, impostorPub);
      final kt = await service(
        KtConfig(
          logUrl: logUrl,
          logPubB64: b64(logPub),
          witnessUrl: witnessUrl,
          witnessPubB64: b64(pinnedPub),
        ),
        f,
        now: 1000,
      );
      await kt.check();
      expect(
        f.gets.map((u) => u.toString()),
        contains(witnessUrl),
        reason: 'it was asked',
      );
      expect(
        kt.witnessOkMs,
        isNull,
        reason: 'and the answer counted for nothing',
      );
      expect(
        kt.fault,
        isNull,
        reason: 'an unpinned signer is not evidence of a fork either',
      );
      // The same record under the key it is actually signed with does count,
      // which is what shows the refusal above was the pin and not the record.
      final kt2 = await service(
        KtConfig(
          logUrl: logUrl,
          logPubB64: b64(logPub),
          witnessUrl: witnessUrl,
          witnessPubB64: b64(impostorPub),
        ),
        f,
        now: 1000,
      );
      await kt2.check();
      expect(kt2.witnessOkMs, isNotNull);
    },
  );

  test(
    '5. the pinned witness disagreeing about a head of the same size is a fault',
    () async {
      final f = _StubFetcher(witnessUrl: witnessUrl);
      final served = await head(size: 4, root: 7, ts: 900);
      final other = await head(size: 4, root: 9, ts: 900);
      f.sth = jsonEncode(served.toJson());
      f.witness = await record(other, pinned, pinnedPub);
      final kt = await service(
        KtConfig(
          logUrl: logUrl,
          logPubB64: b64(logPub),
          witnessUrl: witnessUrl,
          witnessPubB64: b64(pinnedPub),
        ),
        f,
        now: 1000,
      );
      await kt.check();
      expect(
        kt.witnessOkMs,
        isNull,
        reason:
            'a witness that saw another head did not agree with this one (until 2026-10-17 it was '
            'recorded as agreeing, because the record verified, before it was compared)',
      );
      expect(kt.fault, isNotNull);
      expect(kt.fault!.reason, contains('different head'));
      expect(kt.fault!.kind, KtFaultKind.witness);
    },
  );

  test(
    '6. a witness address off loopback stops a test process making any request',
    () async {
      final f = _StubFetcher(witnessUrl: 'https://witness.example/sth.json');
      f.sth = jsonEncode((await head(size: 4, root: 7, ts: 900)).toJson());
      final kt = await service(
        KtConfig(
          logUrl: logUrl, // loopback, as a test's log must be
          logPubB64: b64(logPub),
          witnessUrl: 'https://witness.example/sth.json',
          witnessPubB64: b64(pinnedPub),
        ),
        f,
        now: 1000,
      );
      expect(
        kt.config.hasWitness,
        isTrue,
        reason: 'the configuration is complete; the address is the problem',
      );
      await kt.check();
      expect(
        f.gets,
        isEmpty,
        reason:
            'a witness on the internet is a stranger this suite must not poll',
      );
    },
  );

  group('a witness ahead of the client, against the real log', () {
    late Process log;
    late String realLogUrl;
    final rng = Random.secure();
    Uint8List random(int n) =>
        Uint8List.fromList(List<int>.generate(n, (_) => rng.nextInt(256)));

    setUpAll(() async {
      HttpOverrides.global = null;
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final port = probe.port;
      await probe.close();
      // The same key as the log above, so a head can be signed by it here
      // when a test needs one the log never served.
      final seed = utf8.encode('the log'.padRight(32, '.')).take(32);
      log = await Process.start(
        'node',
        ['server.js'],
        workingDirectory:
            '${Directory.current.parent.path}${Platform.pathSeparator}kt',
        environment: {
          'KT_SEED': [
            for (final b in seed) b.toRadixString(16).padLeft(2, '0'),
          ].join(),
          'KT_EPHEMERAL': '1',
          'KT_PORT': '$port',
          // The gates are kt/test/publish_limits.test.js's business.
          'PUBLISH_PER_MIN': '1000000',
          'PUBLISH_PER_MIN_TOTAL': '1000000',
          'PUBLISH_PER_ACCT_PER_DAY': '1000000',
          'PUBLISH_NEW_ACCOUNTS_PER_MIN': '1000000',
        },
      );
      log.stdout.drain<void>();
      log.stderr.drain<void>();
      realLogUrl = 'http://127.0.0.1:$port';
      for (var i = 0; i < 100; i++) {
        try {
          final res = await (await HttpClient().getUrl(
            Uri.parse('$realLogUrl/health'),
          ))
              .close();
          await res.drain<void>();
          if (res.statusCode == 200) return;
        } catch (_) {}
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      fail('the log on $port did not start');
    });

    tearDownAll(() async {
      log.kill();
      await log.exitCode;
    });

    final net = HttpKtFetcher();

    /// One publish to the real log, by an account of its own.
    Future<void> publish(String who) async {
      final seed = await sha256Bytes(utf8.encode('witness ahead: $who'));
      final body = await ktPublishRequest(
        accountEdSeed: seed,
        version: 1,
        fp: random(16),
        value: random(64),
      );
      final r = await net.post(
        Uri.parse('$realLogUrl/kt/v1/publish'),
        jsonEncode(body),
      );
      expect(r.status, 201, reason: r.body);
    }

    Future<KtTreeHead> logHead() async => KtTreeHead.fromJson(
          (await net.get(Uri.parse('$realLogUrl/kt/v1/sth'))).json,
        );

    KtConfig configFor(String witness) => KtConfig(
          logUrl: realLogUrl,
          logPubB64: b64(logPub),
          witnessUrl: witness,
          witnessPubB64: b64(pinnedPub),
        );

    /// A head at [size] under the log's own key, over roots its history does
    /// not have.
    Future<KtTreeHead> forgedHead(int size) async {
      final unsigned = KtTreeHead(
        size: size,
        logRoot: random(32),
        mapRoot: random(32),
        ts: DateTime.now().millisecondsSinceEpoch,
        sig: Uint8List(64),
      );
      return KtTreeHead(
        size: size,
        logRoot: unsigned.logRoot,
        mapRoot: unsigned.mapRoot,
        ts: unsigned.ts,
        sig: await signWith(logKey, unsigned.signingInput),
      );
    }

    test(
      '7. a witness ahead because the log grew is not a fork: the log proves the way there',
      () async {
        await publish('7-a');
        await publish('7-b');
        final witnessUrl =
            '$realLogUrl/witness-7/sth.json'; // answered by the fetcher; never reaches the log
        late KtTreeHead witnessed;
        var grown = false;
        final f = _LogFetcher(witnessUrl, () async {
          // Between the client's head and its question to the witness, the log
          // grows and the witness verifies the larger head. That is all it takes.
          if (!grown) {
            grown = true;
            await publish('7-c');
            await publish('7-d');
            witnessed = await logHead();
          }
          return KtResponse(200, await record(witnessed, pinned, pinnedPub));
        });
        final kt = await service(
          configFor(witnessUrl),
          f,
          now: DateTime.now().millisecondsSinceEpoch,
        );
        await kt.check();
        expect(kt.head, isNotNull);
        // The head the client asked the witness about was two entries behind
        // it, and the log was asked to prove that head a prefix of the
        // witness's. (The check goes on to adopt the log's newer head — since
        // phase 35 a bucket answer carries one even for a client with no
        // contacts — which agrees with the witness at its size.)
        final asked = [
          for (final u in f.gets)
            u.query.isEmpty ? u.path : '${u.path}?${u.query}',
        ];
        final w = asked.indexOf(Uri.parse(witnessUrl).path);
        expect(w, greaterThanOrEqualTo(0), reason: 'the witness was asked');
        expect(
          asked[w + 1],
          '/kt/v1/consistency?first=${witnessed.size - 2}&second=${witnessed.size}',
          reason:
              'the witness was two entries ahead of the head adopted, and the log was asked to prove the way there',
        );
        expect(
          kt.fault,
          isNull,
          reason:
              'until 2026-10-04: "the log served a head of size ${kt.head?.size}, older than the witness\'s ${witnessed.size}"',
        );
        expect(kt.witnessOkMs, isNotNull, reason: 'the witness counted');
      },
    );

    test(
      '8. a witness ahead with a head the log does not lead to is a fault',
      () async {
        await publish('8-a');
        final witnessUrl = '$realLogUrl/witness-8/sth.json';
        final f = _LogFetcher(witnessUrl, () async {
          // The log grows by two, so it can answer for that size; the witness's
          // head at that size is under the log's own key and over other entries.
          final base = await logHead();
          await publish('8-b');
          await publish('8-c');
          return KtResponse(
            200,
            await record(await forgedHead(base.size + 2), pinned, pinnedPub),
          );
        });
        final kt = await service(
          configFor(witnessUrl),
          f,
          now: DateTime.now().millisecondsSinceEpoch,
        );
        await kt.check();
        expect(kt.fault, isNotNull);
        expect(kt.fault!.reason, contains('is not a prefix of the'));
        expect(kt.fault!.kind, KtFaultKind.witness);
      },
    );

    test(
      '9. a log gone back below what its witness verified is still caught',
      () async {
        await publish('9-a');
        final current = await logHead();
        // The witness holds a head the log signed at a size the log no longer
        // has — a restored snapshot, seen from a client. The log answers at its
        // old size and cannot prove the way to the witness's head.
        final signed = await forgedHead(current.size + 3);
        final witnessUrl = '$realLogUrl/witness-9/sth.json';
        final f = _LogFetcher(
          witnessUrl,
          () async => KtResponse(200, await record(signed, pinned, pinnedPub)),
        );
        final kt = await service(
          configFor(witnessUrl),
          f,
          now: DateTime.now().millisecondsSinceEpoch,
        );
        await kt.check();
        expect(kt.fault, isNotNull);
        expect(
          kt.fault!.reason,
          contains('smaller than the ${signed.size} its witness verified'),
        );
        expect(kt.fault!.kind, KtFaultKind.witness);
      },
    );
  });

  test(
    "10. the build's defaults pin the public witness: both values, its record over https, a key that is not the log's",
    () {
      const c = KtConfig.defaults;
      expect(c.enabled, isTrue, reason: 'the public log is configured');
      expect(
        c.witnessProblem,
        isNull,
        reason:
            'an address and a key together, so Settings would save them as they are',
      );
      expect(c.hasWitness, isTrue);
      final w = Uri.parse(c.witnessUrl);
      expect(w.scheme, 'https');
      expect(
        w.path,
        '/sth.json',
        reason:
            'the record is fetched at the address as it stands (§19.5 step 3)',
      );
      expect(
        w.host,
        isNot(Uri.parse(c.logUrl).host),
        reason: 'the witness is not the log',
      );
      expect(c.witnessPub, hasLength(32));
      expect(
        b64(c.witnessPub!),
        isNot(b64(c.logPub!)),
        reason:
            "a witness pinned to the log's own key is the log agreeing with itself",
      );
    },
  );

  test(
    '11. a record a day old is still checked, and is not the witness agreeing',
    () async {
      var now = t0;
      final f = _StubFetcher(witnessUrl: witnessUrl);
      final kt = await clocked(pinnedTo(pinnedPub), f, () => now);
      // A current answer: the witness co-signed, a minute ago, the head the
      // log serves.
      final h0 = await head(size: 4, root: 7, ts: t0 - minute);
      f.sth = jsonEncode(h0.toJson());
      f.witness = await record(h0, pinned, pinnedPub);
      await kt.check();
      expect(kt.witnessOkMs, t0);
      expect(kt.witnessState, KtWitnessState.agreed);

      // A day and two minutes on, the log has re-signed its head and the
      // witness's record has not moved: the same record, over a head now a day
      // and three minutes old. A witness that has stopped looks like this; so
      // does whatever stands in front of the witness, serving the record it
      // saw before the fork it is about to show this reader.
      now = t0 + day + 2 * minute;
      f.sth = jsonEncode(
        (await head(size: 4, root: 7, ts: now - minute)).toJson(),
      );
      await kt.check();
      expect(
        kt.fault,
        isNull,
        reason:
            'the old record is consistent with the head, so there is no fork to report',
      );
      expect(
        kt.head!.ts,
        now - minute,
        reason: 'and the head was adopted, as before',
      );
      expect(
        kt.witnessOkMs,
        t0,
        reason:
            'but the witness said nothing about the log since its head: it did not agree with anything',
      );
      expect(
        kt.witnessState,
        KtWitnessState.quiet,
        reason: 'a day after the last current answer',
      );
      expect(kt.witnessQuietSinceMs, t0);

      // Still checked: the same old record, against a log that serves a
      // different head at its size, is the fault it always was.
      final forked = _StubFetcher(witnessUrl: witnessUrl)
        ..sth = jsonEncode(
          (await head(size: 4, root: 9, ts: now - minute)).toJson(),
        )
        ..witness = f.witness;
      final kt2 = await clocked(pinnedTo(pinnedPub), forked, () => now);
      await kt2.check();
      expect(kt2.fault, isNotNull);
      expect(
        kt2.fault!.reason,
        contains('the witness saw a different head of size 4'),
      );
      expect(kt2.fault!.kind, KtFaultKind.witness);
      expect(kt2.witnessOkMs, isNull);
    },
  );

  test(
    '12. none, pending, agreed and quiet over time — and another witness starts again',
    () async {
      // None: no witness, or no log.
      var now = t0;
      final f = _StubFetcher(witnessUrl: witnessUrl);
      expect(
        (await clocked(
          KtConfig(logUrl: logUrl, logPubB64: b64(logPub)),
          f,
          () => now,
        ))
            .witnessState,
        KtWitnessState.none,
      );
      expect(
        (await clocked(KtConfig.off, f, () => now)).witnessState,
        KtWitnessState.none,
      );
      expect(
        (await clocked(
          KtConfig(
            logUrl: '',
            logPubB64: '',
            witnessUrl: witnessUrl,
            witnessPubB64: b64(pinnedPub),
          ),
          f,
          () => now,
        ))
            .witnessState,
        KtWitnessState.none,
        reason: 'a witness of no log is not asked',
      );

      final v = await freshVault('states');
      final kt = await clocked(pinnedTo(pinnedPub), f, () => now, vault: v);
      expect(kt.witnessState, KtWitnessState.pending, reason: 'never asked');

      // Pending while the witness does not answer: asked, so the day starts.
      f.sth = jsonEncode(
        (await head(size: 4, root: 7, ts: now - minute)).toJson(),
      );
      await kt.check();
      expect(f.gets.map((u) => u.toString()), contains(witnessUrl));
      expect(kt.witnessSinceMs, t0);
      expect(kt.witnessOkMs, isNull);
      expect(kt.witnessState, KtWitnessState.pending);

      // Pending while the log does not prove its head extends the witness's: a
      // current record, over a head behind the one held, and the proof between
      // the two never served (this stub serves none). No verdict — and so not
      // the witness agreeing; it used to be.
      now = t0 + 60 * minute;
      f.sth = jsonEncode(
        (await head(size: 4, root: 7, ts: now - minute)).toJson(),
      );
      f.witness = await record(
        await head(size: 2, root: 3, ts: now - 2 * minute),
        pinned,
        pinnedPub,
      );
      await kt.check();
      expect(
        f.gets.map((u) => u.path),
        contains('/kt/v1/consistency'),
        reason: 'the log was asked for the proof',
      );
      expect(kt.fault, isNull);
      expect(kt.witnessOkMs, isNull);
      expect(kt.witnessState, KtWitnessState.pending);

      // Agreed: a current record over the head the log serves.
      now = t0 + 120 * minute;
      final agreedAt = now;
      final h = await head(size: 4, root: 7, ts: now - minute);
      f.sth = jsonEncode(h.toJson());
      f.witness = await record(h, pinned, pinnedPub);
      await kt.check();
      expect(kt.witnessOkMs, agreedAt);
      expect(
        kt.witnessSinceMs,
        t0,
        reason: 'when this device first asked, which an answer does not move',
      );
      expect(kt.witnessState, KtWitnessState.agreed);

      // A day with nothing asked: agreed to the millisecond, then quiet since
      // the agreement.
      now = agreedAt + day;
      expect(kt.witnessState, KtWitnessState.agreed);
      now = agreedAt + day + 1;
      expect(kt.witnessState, KtWitnessState.quiet);
      expect(kt.witnessQuietSinceMs, agreedAt);

      // A witness that never answers is quiet a day after it was first asked.
      var later = t0;
      final silent = _StubFetcher(witnessUrl: witnessUrl)
        ..sth = jsonEncode(
          (await head(size: 4, root: 7, ts: t0 - minute)).toJson(),
        );
      final mute = await clocked(pinnedTo(pinnedPub), silent, () => later);
      await mute.check();
      later = t0 + day;
      expect(mute.witnessState, KtWitnessState.pending);
      later = t0 + day + 1;
      expect(mute.witnessState, KtWitnessState.quiet);
      expect(mute.witnessQuietSinceMs, t0);

      // Saving the same witness again keeps its answer. The log does not
      // answer the check each save starts, so the witness is not asked again
      // meanwhile, and what is left afterwards is what the save left.
      now = agreedAt + 60 * minute;
      f.sth = null;
      await kt.setConfig(pinnedTo(pinnedPub));
      await kt.check(); // queued behind the one the save started
      expect(kt.witnessState, KtWitnessState.agreed);
      expect(await v.kvGet('kt_witness_ok_ms'), '$agreedAt');

      // Another witness: the old one's agreement no longer counts.
      await kt.setConfig(pinnedTo(impostorPub));
      await kt.check();
      expect(kt.witnessOkMs, isNull);
      expect(kt.witnessSinceMs, isNull);
      expect(kt.witnessState, KtWitnessState.pending);
      expect(await v.kvGet('kt_witness_ok_ms'), isNull);
      expect(await v.kvGet('kt_witness_since_ms'), isNull);

      // That witness agrees, and is then removed: its answer goes with it. (A
      // head the log has re-signed since, as an honest log's is by now.)
      final h2 = await head(size: 4, root: 7, ts: now - minute);
      f.sth = jsonEncode(h2.toJson());
      f.witness = await record(h2, impostor, impostorPub);
      await kt.check();
      expect(kt.witnessState, KtWitnessState.agreed);
      f.sth = null;
      await kt.setConfig(KtConfig(logUrl: logUrl, logPubB64: b64(logPub)));
      await kt.check();
      expect(kt.witnessState, KtWitnessState.none);
      expect(kt.witnessOkMs, isNull);
      expect(await v.kvGet('kt_witness_ok_ms'), isNull);
      expect(await v.kvGet('kt_witness_since_ms'), isNull);

      // A build that pins another witness, opening a vault that never saved a
      // configuration of its own: no `setConfig` runs, and the last build's
      // witness's answer is not the new one's either.
      final v2 = await freshVault('rebuild');
      final g = _StubFetcher(witnessUrl: witnessUrl)
        ..sth = jsonEncode(h2.toJson())
        ..witness = await record(h2, pinned, pinnedPub);
      final first = await clocked(pinnedTo(pinnedPub), g, () => now, vault: v2);
      await first.check();
      expect(first.witnessState, KtWitnessState.agreed);
      final rows = await v2.db.query(
        'kv',
        columns: ['k'],
        where: 'k LIKE ?',
        whereArgs: ['%:kt_witness_since_ms'],
      );
      expect(
          rows.map((r) => r['k']),
          [
            's:kt_witness_since_ms',
          ],
          reason: 'sealed, as nothing in Vault.plainKeys is');
      // The same build, started again over it, keeps both.
      final again = await clocked(pinnedTo(pinnedPub), g, () => now, vault: v2);
      await again.load();
      expect(again.witnessOkMs, first.witnessOkMs);
      expect(again.witnessSinceMs, first.witnessSinceMs);
      expect(again.witnessState, KtWitnessState.agreed);
      // Another build's witness does not.
      final rebuilt = await clocked(
        pinnedTo(impostorPub),
        g,
        () => now,
        vault: v2,
      );
      await rebuilt.load();
      expect(rebuilt.witnessOkMs, isNull);
      expect(rebuilt.witnessSinceMs, isNull);
      expect(rebuilt.witnessState, KtWitnessState.pending);
      expect(await v2.kvGet('kt_witness_ok_ms'), isNull);
      expect(await v2.kvGet('kt_witness_since_ms'), isNull);
    },
  );

  group('Settings', () {
    late Directory dir;
    late ChatService svc;

    /// A service that talks to nobody, after `device_hardening_test`'s: a
    /// closed local port for a relay, and the log and its witness on
    /// loopback behind a stub that answers neither — so nothing but the test
    /// moves what the screen shows.
    Future<ChatService> offline(String name) async {
      final vault = await Vault.open(rootOverride: dir);
      final id = await ZIdentity.generate();
      await vault.kvPut('identity', jsonEncode(id.toJson()));
      final s = await ChatService.init(
        vault: vault,
        identity: id,
        displayName: name,
        transport: Transport(identity: id, serverUrl: 'ws://127.0.0.1:1'),
        ktConfig: pinnedTo(pinnedPub),
        ktFetcher: _StubFetcher(witnessUrl: witnessUrl),
        ktNow: () => t0,
      );
      s.kt.scheduled = false;
      // `ktChanged` is how the screen is told; the group queue it also
      // kicks is not this test's, and is empty.
      s.debugPauseGroupFanout = true;
      return s;
    }

    setUp(() async {
      dir = Directory.systemTemp.createTempSync('z_ktw_settings');
      temps.add(dir);
      svc = await offline('Wren');
    });

    tearDown(() async {
      await svc.transport.stop();
      svc.dispose();
      await svc.vault.db.close();
    });

    testWidgets(
      '13. Settings says when the log last agreed with its witness, and when it has gone quiet',
      (t) async {
        final en = lookupAppLocalizations(const Locale('en'));
        final prefs = AppPrefs(root: dir);
        await t.runAsync(prefs.load);
        await t.pumpWidget(
          MultiProvider(
            providers: [
              ChangeNotifierProvider<ChatService>.value(value: svc),
              ChangeNotifierProvider<Transport>.value(value: svc.transport),
              ChangeNotifierProvider<PushService>.value(
                value: PushService(transport: svc.transport, vault: svc.vault),
              ),
              ChangeNotifierProvider<AppLock>.value(
                value: AppLock(root: dir, store: MemorySecretStore()),
              ),
              ChangeNotifierProvider<AppPrefs>.value(value: prefs),
            ],
            child: MaterialApp(
              debugShowCheckedModeBanner: false,
              theme: ZTheme.light(),
              localizationsDelegates: AppLocalizations.localizationsDelegates,
              supportedLocales: AppLocalizations.supportedLocales,
              home: const SettingsScreen(),
            ),
          ),
        );
        await settleUntil(
          t,
          () => find.text(en.stSettings).evaluate().isNotEmpty,
          what: 'the Settings screen',
        );
        expect(
          svc.devMode,
          isFalse,
          reason: 'the row is everyone’s, not a developer’s',
        );

        // The agreement five minutes old.
        svc.kt.witnessOkMs = t0 - 5 * minute;
        svc.ktChanged();
        await t.pump();
        // "Check now" is the row after it, so with that on screen the witness
        // row has been built if there is one.
        await t.scrollUntilVisible(
          find.text(en.stKtCheckNow),
          200,
          scrollable: find.byType(Scrollable).first,
        );
        final ctx = t.element(find.byType(SettingsScreen));
        expect(find.text(en.stKtWitnessCheck), findsOneWidget);
        expect(
          find.text(en.stKtWitnessAgreed(whenText(ctx, t0 - 5 * minute))),
          findsOneWidget,
        );

        // Two days old: quiet since then, in the warning tone.
        svc.kt.witnessOkMs = t0 - 2 * day;
        svc.ktChanged();
        await t.pump();
        expect(
          find.text(en.stKtWitnessQuiet(whenText(ctx, t0 - 2 * day))),
          findsOneWidget,
        );
        final icon = t.widget<Icon>(
          find.descendant(
            of: find.widgetWithText(ListTile, en.stKtWitnessCheck),
            matching: find.byType(Icon),
          ),
        );
        expect(icon.color, ctx.z.warn);

        // No witness configured: no row.
        svc.kt.config = KtConfig(logUrl: logUrl, logPubB64: b64(logPub));
        svc.ktChanged();
        await t.pump();
        expect(
          find.text(en.stKtStatus),
          findsOneWidget,
          reason: 'the rows either side are on screen',
        );
        expect(
          find.text(en.stKtCheckNow),
          findsOneWidget,
          reason: 'the rows either side are on screen',
        );
        expect(find.text(en.stKtWitnessCheck), findsNothing);
        expect(find.textContaining(en.stKtWitnessPending), findsNothing);
      },
    );
  });
}

/// Pump until [cond] holds, letting real work run in between: a widget
/// test's clock is fake, and the vault is real files and a real database.
/// (As `device_hardening_test.dart` has it.)
Future<void> settleUntil(
  WidgetTester t,
  bool Function() cond, {
  required String what,
  Duration timeout = const Duration(seconds: 30),
}) async {
  final deadline = DateTime.now().add(timeout);
  await t.pump();
  while (!cond()) {
    if (DateTime.now().isAfter(deadline)) {
      throw TimeoutException('condition not met: $what', timeout);
    }
    await t.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 40)),
    );
    await t.pump(const Duration(milliseconds: 16));
  }
}
