// §18.9's last paragraph: what happens when the post-quantum signature does
// not arrive.
//
// A device-list signature travels as its own ~16 KB envelope on a delayed
// schedule, which makes it the single easiest thing on the wire for a relay to
// drop: it is the only envelope of that size an ordinary conversation
// produces. Dropping it leaves the list CLASSICALLY verified — everything
// keeps working, nothing fails, and the account quietly never gets the
// protection phase 13 was built for.
//
// It cannot be prevented at the network layer. It can be noticed, and the hard
// part is noticing it without crying wolf: a contact running an older v3 build
// has a post-quantum identity and simply never signs its lists, and treating
// that as an attack would train people to ignore the warning. So the sender
// says, inside the ratchet where it cannot be stripped, that it has SENT the
// signature — and only a claim with no signature behind it is a problem.
@Tags(['integration'])
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart' show DatabaseException;
import 'package:zapp/core/chat_service.dart';
import 'package:zapp/core/system_messages.dart';
import 'package:zapp/core/models.dart';
import 'package:zapp/core/transport.dart';
import 'package:zapp/core/vault.dart';
import 'package:zapp/l10n/alert_text.dart';
import 'package:zapp/l10n/app_localizations_en.dart';
import 'package:z_protocol/z_protocol.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  HttpOverrides.global = null;

  late Process relay;
  late int port;
  final temps = <Directory>[];
  final services = <ChatService>[];

  setUpAll(() async {
    HttpOverrides.global = null;
    final serverDir =
        '${Directory.current.parent.path}${Platform.pathSeparator}server';
    // An OS-assigned free port, as group_test.dart does: the clock formula
    // this replaced gave two suites starting in the same millisecond the
    // same port, and `flutter test` runs files concurrently.
    final portProbe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    port = portProbe.port;
    await portProbe.close();
    relay = await Process.start(
      'node',
      ['server.js'],
      workingDirectory: serverDir,
      environment: {'PORT': '$port', 'LOG_LEVEL': 'silent'},
    );
    for (var i = 0; i < 60; i++) {
      try {
        final res = await (await HttpClient().getUrl(
          Uri.parse('http://127.0.0.1:$port/health'),
        ))
            .close();
        await res.drain<void>();
        if (res.statusCode == 200) return;
      } catch (_) {
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
    }
    fail('relay did not start');
  });

  tearDownAll(() async {
    for (final s in services) {
      await s.transport.stop();
    }
    relay.kill();
    for (final d in temps) {
      if (d.existsSync()) d.deleteSync(recursive: true);
    }
  });

  // Each service runs in an error zone of its own. A service [restart] has
  // stopped can still have work in flight, which then fails against the
  // database [restart] closed under it; that error, from a stopped service,
  // is the one expected here and is dropped. Anything else raised inside a
  // service is kept, and fails the test that was running.
  final stopped = <ChatService>{};
  final strays = <String>[];
  tearDown(() {
    final found = [...strays];
    strays.clear();
    expect(found, isEmpty, reason: 'errors raised inside a running service');
  });

  /// [name]'s service, over the vault at [at] when given — its identity the
  /// one stored there — and in a new one otherwise, started in an error zone
  /// of its own.
  Future<ChatService> start(String name, {Directory? at}) async {
    final dir = at ?? await Directory.systemTemp.createTemp('z_sup_$name');
    if (at == null) temps.add(dir);
    final vault = await Vault.open(rootOverride: dir);
    final stored = await vault.kvGet('identity');
    final id = stored == null
        ? await ZIdentity.generate()
        : await ZIdentity.fromJson(
            (jsonDecode(stored) as Map).cast<String, Object?>(),
          );
    if (stored == null) {
      await vault.kvPut('identity', jsonEncode(id.toJson()));
    }
    final ready = Completer<ChatService>();
    ChatService? made;
    runZonedGuarded(
      () async {
        try {
          final svc = await ChatService.init(
            vault: vault,
            identity: id,
            displayName: name,
            transport: Transport(
              identity: id,
              serverUrl: 'ws://127.0.0.1:$port',
            ),
          );
          made = svc;
          svc.pqListDelay = const Duration(milliseconds: 150);
          svc.devlistGrace = const Duration(seconds: 3);
          services.add(svc);
          ready.complete(svc);
        } catch (e, st) {
          ready.completeError(e, st);
        }
      },
      (e, st) {
        final svc = made;
        if (svc != null &&
            stopped.contains(svc) &&
            e is DatabaseException &&
            e.isDatabaseClosedError()) {
          return;
        }
        strays.add('$name: $e\n$st');
      },
    );
    return ready.future;
  }

  /// [s] stopped and started again over its own vault, as the app restarts.
  Future<ChatService> restart(ChatService s) async {
    final dir = s.vault.root;
    final name = s.displayName;
    stopped.add(s);
    s.dispose();
    await s.transport.stop();
    services.remove(s);
    await s.vault.db.close();
    return start(name, at: dir);
  }

  Future<void> waitUntil(
    bool Function() cond, {
    Duration timeout = const Duration(seconds: 25),
    String what = '',
  }) async {
    final deadline = DateTime.now().add(timeout);
    while (!cond()) {
      if (DateTime.now().isAfter(deadline)) {
        throw TimeoutException('condition not met: $what');
      }
      await Future<void>.delayed(const Duration(milliseconds: 30));
    }
  }

  /// [y] sends [x] a text every 400 ms until the returned function is
  /// called, or for [limit] at most, so a slow runner has room and a loop
  /// that is never stopped still ends. The returned function waits for the
  /// last send to finish.
  Future<void> Function() keepPinging(
    ChatService x,
    ChatService y, {
    Duration limit = const Duration(seconds: 100),
  }) {
    var pinging = true;
    final until = DateTime.now().add(limit);
    final loop = () async {
      for (var i = 0; pinging && DateTime.now().isBefore(until); i++) {
        try {
          await y.sendText(x.myRid, 'ping $i');
        } catch (_) {}
        await Future<void>.delayed(const Duration(milliseconds: 400));
      }
    }();
    addTearDown(() => pinging = false);
    return () async {
      pinging = false;
      await loop;
    };
  }

  /// Two accounts talking, the second with a linked device so it has a list
  /// worth signing.
  Future<(ChatService, ChatService)> pairWithDevice(
    String a,
    String b, {
    PqListSuppression mode = PqListSuppression.none,
  }) async {
    final x = await start(a);
    final y = await start(b);
    // Set BEFORE the list exists: delivery follows signing by 150 ms here, so
    // switching it afterwards would race the thing being modelled.
    y.debugSuppressPqList = mode;
    await waitUntil(
      () => x.transport.isConnected && y.transport.isConnected,
      what: 'connected',
    );
    await x.addContactFromCode(await y.myContactCode());
    await y.addContactFromCode(await x.myContactCode());
    await x.sendText(y.myRid, 'hi');
    await y.sendText(x.myRid, 'hi back');
    final acct = await y.accountIdentity();
    final laptop = await ZIdentity.generate();
    await y.addMyDevice(
      await acct.signDeviceCert(
        deviceEdPub: laptop.edPub,
        deviceXPub: laptop.xPub,
        deviceId: 'laptop',
      ),
    );
    return (x, y);
  }

  test('the honest case raises nothing', () async {
    final (alice, ben) = await pairWithDevice('h1', 'h2');
    await waitUntil(
      () => alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
      what: 'settles',
    );
    await Future<void>.delayed(alice.devlistGrace * 2);
    await ben.sendText(alice.myRid, 'still here');
    await Future<void>.delayed(const Duration(seconds: 1));
    expect(alice.pqListAlerts[ben.myRid], isNull);
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
    'a contact whose client never signs its lists is NOT accused',
    () async {
      // The cry-wolf case, and the reason the claim exists. An older v3 build
      // has a post-quantum identity — it emits `pqid`, so its contacts reach
      // `hybrid` — and simply never signs its device lists. Nothing has been
      // suppressed and nobody is under attack; treating this as an alarm would
      // teach people that the alarm means nothing.
      final (alice, ben) = await pairWithDevice(
        'o1',
        'o2',
        mode: PqListSuppression.silent,
      );
      // Keep talking well past the grace period: an alarm that needed silence
      // to stay quiet would not be worth much.
      for (var i = 0; i < 8; i++) {
        await ben.sendText(alice.myRid, 'hello from an older build $i');
        await Future<void>.delayed(const Duration(milliseconds: 600));
      }

      expect(
        alice.deviceAssuranceWith(ben.myRid),
        DeviceAssurance.classical,
        reason: 'honestly reported as classical…',
      );
      expect(
        alice.pqListAlerts[ben.myRid],
        isNull,
        reason: '…but not as an attack',
      );
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test(
    'a signature dropped in flight is asked for again, not alarmed about',
    () async {
      // Most losses are innocent: a connection dropped mid-send, an outbox that
      // did not flush. Alarming on the first miss would make the alarm noise, so
      // the claim triggers a request first.
      final (alice, ben) = await pairWithDevice(
        'd1',
        'd2',
        mode: PqListSuppression.claimOnly,
      );
      unawaited(() async {
        for (var i = 0; i < 40; i++) {
          try {
            await ben.sendText(alice.myRid, 'ping $i');
          } catch (_) {}
          await Future<void>.delayed(const Duration(milliseconds: 400));
        }
      }());
      await waitUntil(
        () => alice.pqListRequestsSent(ben.myRid) > 0,
        what: 'alice asks for the signature she was told about',
      );
      // Delivery resumes, as it would when the connection recovers.
      ben.debugSuppressPqList = PqListSuppression.none;
      await waitUntil(
        () => alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
        what: 'the repair works',
      );
      expect(
        alice.pqListAlerts[ben.myRid],
        isNull,
        reason: 'a loss that repairs itself is not an attack',
      );
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test(
    'a signature suppressed persistently is surfaced',
    () async {
      // The attack §18.9 names. Ben's client says, inside the ratchet where it
      // cannot be stripped, that it has sent the signature; Alice never receives
      // one, and asking does not help. Something between them is removing the
      // one envelope that carries post-quantum protection, and Alice is told —
      // because a list that stays classical for ever is exactly what an attacker
      // wants and exactly what looks like nothing at all.
      final (alice, ben) = await pairWithDevice(
        's1',
        's2',
        mode: PqListSuppression.claimOnly,
      );
      unawaited(() async {
        for (var i = 0; i < 60; i++) {
          try {
            await ben.sendText(alice.myRid, 'ping $i');
          } catch (_) {}
          await Future<void>.delayed(const Duration(milliseconds: 500));
        }
      }());
      await waitUntil(
        () => alice.pqListAlerts[ben.myRid] != null,
        timeout: const Duration(seconds: 40),
        what: 'alice is told the signature never arrives',
      );
      // A kind, not a sentence: the name is not what is stored (the screen
      // supplies it), and the words are chosen in the reader's language when
      // the banner is drawn.
      expect(
        alice.pqListAlerts[ben.myRid],
        devlistAlertBody(DevlistAlertKind.pqSignatureMissing),
      );
      expect(
        devlistAlertText(
          AppLocalizationsEn(),
          alice.pqListAlerts[ben.myRid]!,
          'Ben',
        ),
        allOf(contains('post-quantum'), contains('Ben')),
      );
      expect(
        alice.deviceAssuranceWith(ben.myRid),
        DeviceAssurance.classical,
        reason: 'and nothing was accepted on the strength of the claim',
      );

      // And it outlives a restart. Ben's list is held here — the claim is
      // judged over it — so the start that drops a banner raised over no list
      // (4.7.1) keeps this one, and the row it stands in.
      expect(
        await alice.vault.kvGet('cdev_${ben.myRid}'),
        isNotNull,
        reason: "the premise: Ben's list is held here",
      );
      final alice2 = await restart(alice);
      expect(
        alice2.pqListAlerts[ben.myRid],
        devlistAlertBody(DevlistAlertKind.pqSignatureMissing),
        reason: 'shown again after the restart',
      );
      expect(
        await alice2.vault.kvGet('pql_alert_${ben.myRid}'),
        devlistAlertBody(DevlistAlertKind.pqSignatureMissing),
        reason: 'and still kept',
      );
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test(
      'a contact deleted and added back in the same run comes back without '
      'the banner the deleted one had', () async {
    // Raised as above. Then Alice deletes Ben and adds him back from his
    // code without restarting: the row the banner stood in went with him
    // (`pql_alert_`), and until 2026-10-29 the banner itself stayed in
    // memory and came back with him.
    final (alice, ben) = await pairWithDevice(
      's7',
      's8',
      mode: PqListSuppression.claimOnly,
    );
    final stopPinging = keepPinging(alice, ben);
    try {
      await waitUntil(
        () => alice.pqListAlerts[ben.myRid] != null,
        timeout: const Duration(seconds: 40),
        what: 'alice is told the signature never arrives',
      );
    } finally {
      await stopPinging();
    }

    await alice.deleteContact(ben.myRid);
    expect(await alice.vault.kvGet('pql_alert_${ben.myRid}'), isNull);
    await alice.addContactFromCode(await ben.myContactCode());
    expect(
      alice.pqListAlerts[ben.myRid],
      isNull,
      reason: 'a contact added back starts from nothing',
    );
  }, timeout: const Timeout(Duration(minutes: 3)));

  // 4.7.1: the claim judged where there is a list to judge it over. An
  // account still at list version 1 — as a new one that has never linked a
  // device is — never sends its list: a contact computes that baseline from the code,
  // and a list goes out only at a later version. Its signature arrives with
  // nothing to verify it over, and every build before this one then failed
  // the claim for good — three requests a run, each answered with a
  // 16 384-bucket `dlpq`, and the banner, on every such contact. The
  // rehearsal of 2026-10-28 found it in vaults from v3.10.1, v4.3.2 and
  // v4.6.0 alike.
  test(
      'a contact still at list version 1, its signature arrived, is neither '
      'asked nor accused', () async {
    final x = await start('sd1');
    final y = await start('sd2');
    await waitUntil(
      () => x.transport.isConnected && y.transport.isConnected,
      what: 'connected',
    );
    await x.addContactFromCode(await y.myContactCode());
    await y.addContactFromCode(await x.myContactCode());
    await x.sendText(y.myRid, 'hi');
    await y.sendText(x.myRid, 'hi back');
    // Its first list signed, as its first log check does, and so delivered.
    await y.ktOwn();
    final deadline = DateTime.now().add(const Duration(seconds: 25));
    while (await x.debugHeldPqListSignature(y.myRid) == null) {
      if (DateTime.now().isAfter(deadline)) {
        fail("the contact's signature never arrived");
      }
      await y.sendText(x.myRid, 'still here');
      await Future<void>.delayed(const Duration(milliseconds: 200));
    }
    expect(
      await x.vault.kvGet('cdev_${y.myRid}'),
      isNull,
      reason: 'a list still at version 1 is never sent',
    );
    // Talk well past the grace: every message claims the signature.
    final until = DateTime.now().add(x.devlistGrace * 2);
    var i = 0;
    while (DateTime.now().isBefore(until)) {
      await y.sendText(x.myRid, 'claim $i');
      i++;
      await Future<void>.delayed(const Duration(milliseconds: 300));
    }
    await waitUntil(
      () => (x.messagesByChat[y.myRid] ?? const <ChatMessage>[]).any(
        (m) => m.body == 'claim ${i - 1}',
      ),
      what: 'the last claim read',
    );
    expect(
      x.pqListRequestsSent(y.myRid),
      0,
      reason: 'nothing asked: the signature it claims is held',
    );
    expect(
      x.pqListAlerts[y.myRid],
      isNull,
      reason: 'and nobody accused of removing it',
    );
    expect(await x.vault.kvGet('pql_alert_${y.myRid}'), isNull);
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
      'a banner an earlier build raised over a contact with no list held '
      'is gone at the next start', () async {
    var x = await start('sd3');
    final y = await start('sd4');
    await waitUntil(
      () => x.transport.isConnected && y.transport.isConnected,
      what: 'connected',
    );
    // x adds y and y never answers, so nothing of y's is in flight at x when
    // x stops: the vault closes under no inbound work.
    await x.addContactFromCode(await y.myContactCode());
    await waitUntil(
      () => y.requests.isNotEmpty,
      what: "x's request reached y, so x has nothing left to send",
    );
    // What a build before 4.7.1 left in the vault for this contact.
    final body = devlistAlertBody(DevlistAlertKind.pqSignatureMissing);
    await x.vault.kvPut('pql_alert_${y.myRid}', body, sensitive: false);
    x = await restart(x);
    expect(x.contacts.containsKey(y.myRid), isTrue);
    expect(await x.vault.kvGet('cdev_${y.myRid}'), isNull);
    expect(
      x.pqListAlerts[y.myRid],
      isNull,
      reason: 'raised on no evidence, so not shown',
    );
    expect(
      await x.vault.kvGet('pql_alert_${y.myRid}'),
      isNull,
      reason: 'and not kept',
    );
  }, timeout: const Timeout(Duration(minutes: 3)));

  // 4.9.2: a signature that has arrived is not missing, whether or not it can
  // be checked here. Builds through 4.9.1 cleared the claim only once the
  // list was hybrid, so a contact of two devices whose post-quantum key was
  // only a candidate here — one added by accepting their request, as the
  // 4.8.1 vaults' Frank accepted Alice's — was asked three times a run, each
  // answered with a 16 384-bucket `dlpq`, and past the grace accused of
  // having it removed.

  /// [y] links a laptop: its list moves to version 2 and goes to its
  /// contacts, and its post-quantum signature over it follows.
  Future<void> linkLaptop(ChatService y) async {
    final acct = await y.accountIdentity();
    final laptop = await ZIdentity.generate();
    await y.addMyDevice(
      await acct.signDeviceCert(
        deviceEdPub: laptop.edPub,
        deviceXPub: laptop.xPub,
        deviceId: 'laptop',
      ),
    );
  }

  /// [y] talks to [x] for twice [x]'s grace — every message claims the
  /// signature it sent — and [x] reads the last of it.
  Future<void> claimPastTheGrace(
    ChatService x,
    ChatService y,
    String tag,
  ) async {
    final until = DateTime.now().add(x.devlistGrace * 2);
    var i = 0;
    while (DateTime.now().isBefore(until)) {
      await y.sendText(x.myRid, '$tag $i');
      i++;
      await Future<void>.delayed(const Duration(milliseconds: 300));
    }
    await waitUntil(
      () => (x.messagesByChat[y.myRid] ?? const <ChatMessage>[]).any(
        (m) => m.body == '$tag ${i - 1}',
      ),
      what: 'the last claim read',
    );
  }

  test(
      'a contact whose key is only a candidate here, added by accepting '
      'their request, its signature arrived, is neither asked nor accused, '
      'and a banner an earlier build raised over one is gone at the next '
      'start', () async {
    var x = await start('cq1');
    final y = await start('cq2');
    await waitUntil(
      () => x.transport.isConnected && y.transport.isConnected,
      what: 'connected',
    );
    // y adds x from x's code, and x accepts y's request: what x holds of y
    // names no commitment, so y's post-quantum key is only a candidate here
    // until the two compare the number (ADR 0021).
    await y.addContactFromCode(await x.myContactCode());
    await waitUntil(
      () => x.requestsByRid.containsKey(y.myRid),
      what: "y's request reached x",
    );
    await x.acceptRequest(y.myRid);
    await linkLaptop(y);
    final deadline = DateTime.now().add(const Duration(seconds: 25));
    var n = 0;
    while (await x.debugHeldPqListSignature(y.myRid) == null ||
        await x.vault.kvGet('cdev_${y.myRid}') == null) {
      if (DateTime.now().isAfter(deadline)) {
        fail("y's list or its signature never reached x");
      }
      await y.sendText(x.myRid, 'list ${n++}');
      await Future<void>.delayed(const Duration(milliseconds: 200));
    }
    expect(
      x.contacts[y.myRid]!.pqPub,
      isNull,
      reason: "the premise: y's key not established here",
    );
    expect(
      x.deviceAssuranceWith(y.myRid),
      DeviceAssurance.classical,
      reason: 'so the signature cannot be checked yet',
    );
    await claimPastTheGrace(x, y, 'claim');
    expect(
      x.pqListAlerts[y.myRid],
      isNull,
      reason: 'nobody accused of removing a signature that came',
    );
    expect(await x.vault.kvGet('pql_alert_${y.myRid}'), isNull);
    expect(
      x.pqListRequestsSent(y.myRid),
      0,
      reason: 'and nothing asked: the signature it claims is held',
    );

    // What a build before 4.9.2 left in the vault for this contact.
    final body = devlistAlertBody(DevlistAlertKind.pqSignatureMissing);
    await x.vault.kvPut('pql_alert_${y.myRid}', body, sensitive: false);
    x = await restart(x);
    expect(
      x.pqListAlerts[y.myRid],
      isNull,
      reason: 'raised over a key not established here, so not shown',
    );
    expect(
      await x.vault.kvGet('pql_alert_${y.myRid}'),
      isNull,
      reason: 'and not kept',
    );

    // Once the two compare the number, the signature held all along makes
    // the list post-quantum, with nothing asked for.
    await waitUntil(
      () => x.contacts[y.myRid]!.showsPostQuantumNumber,
      what: 'the number x and y can compare',
    );
    await x.setVerified(y.myRid, true);
    await waitUntil(
      () => x.deviceAssuranceWith(y.myRid) == DeviceAssurance.hybrid,
      what: "y's list verified post-quantum",
    );
    expect(x.pqListRequestsSent(y.myRid), 0);
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
      'a signature for a list whose update is still on its way is neither '
      'asked for nor reported missing', () async {
    final (alice, ben) = await pairWithDevice('lu1', 'lu2');
    await waitUntil(
      () => alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
      what: 'settles',
    );
    // Ben's next list, at version 3, does not reach Alice yet — his
    // signature over it does, and his messages claim it.
    alice.debugOnDecrypted = (path, from, dec) {
      try {
        return InnerMessage.fromBytes(dec.plaintext).kind == 'devlist';
      } catch (_) {
        return false;
      }
    };
    await linkLaptop(ben);
    final deadline = DateTime.now().add(const Duration(seconds: 25));
    var n = 0;
    // R3: it is kept beside the verified one for version 2, not in its
    // place, until the list it covers installs.
    while ((alice.debugNextPqListVersion(ben.myRid) ?? 0) < 3) {
      if (DateTime.now().isAfter(deadline)) {
        fail("Ben's signature over version 3 never reached Alice");
      }
      await ben.sendText(alice.myRid, 'sig ${n++}');
      await Future<void>.delayed(const Duration(milliseconds: 200));
    }
    expect(
      await alice.heldContactListVersion(ben.myRid),
      2,
      reason: 'the premise: the list it covers is not held yet',
    );
    expect(
      alice.deviceAssuranceWith(ben.myRid),
      DeviceAssurance.hybrid,
      reason: 'and the list that is held stays post-quantum verified',
    );
    await claimPastTheGrace(alice, ben, 'claim');
    expect(
      alice.pqListAlerts[ben.myRid],
      isNull,
      reason: 'nobody accused of removing a signature that came',
    );
    expect(
      alice.pqListRequestsSent(ben.myRid),
      0,
      reason: 'and nothing asked: the signature it claims is held',
    );
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
      'a banner an earlier build raised over a contact whose claimed '
      'signature is held is gone at the next start', () async {
    var (alice, ben) = await pairWithDevice('hs1', 'hs2');
    await waitUntil(
      () => alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
      what: 'settles',
    );
    await claimPastTheGrace(alice, ben, 'claim');
    expect(
      await alice.vault.kvGet('cdl_claims_${ben.myRid}'),
      isNotNull,
      reason: "the premise: Ben's claims of his list are kept",
    );
    // What a build before 4.9.2 could leave for him: one that saw his list
    // classical for a while — an update still on its way — and said his
    // signature never came.
    final body = devlistAlertBody(DevlistAlertKind.pqSignatureMissing);
    await alice.vault.kvPut('pql_alert_${ben.myRid}', body, sensitive: false);
    alice = await restart(alice);
    expect(
      alice.pqListAlerts[ben.myRid],
      isNull,
      reason: 'the signature for every version he claimed is held',
    );
    expect(
      await alice.vault.kvGet('pql_alert_${ben.myRid}'),
      isNull,
      reason: 'and not kept',
    );
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
      'a relay that drops every envelope of the 16 384 bucket on its way to '
      "someone who scanned the contact's code, so that neither their key nor "
      'their list signature arrives, is reported, and the banner outlives a '
      'restart', () async {
    // THREAT_MODEL R3. Two inner messages ride in the 16 384 bucket: the
    // `pqid` that brings an account's post-quantum key (about 7.2 KB) and the
    // `dlpq` that brings its list signature (about 4.7 KB); everything else
    // a conversation sends fits the 4 096 one. A relay dropping that bucket
    // to Alice keeps the key Ben's code committed to from ever being
    // established here, and his signature from ever arriving. The first
    // 4.9.2 change held the banner back until the key was established, so
    // this went unreported; 4.9.1 reported it.
    var alice = await start('d16a');
    final ben = await start('d16b');
    final dropped = <String>{};
    bool relay(String path, String from, DecryptResult dec) {
      // Too large for the 4 096 bucket: it rode in the 16 384 one.
      if (path == 'sync' || dec.plaintext.length <= 4096) return false;
      try {
        dropped.add(InnerMessage.fromBytes(dec.plaintext).kind);
      } catch (_) {
        dropped.add('?');
      }
      return true;
    }

    alice.debugOnDecrypted = relay;
    await waitUntil(
      () => alice.transport.isConnected && ben.transport.isConnected,
      what: 'connected',
    );
    await alice.addContactFromCode(await ben.myContactCode());
    await ben.addContactFromCode(await alice.myContactCode());
    await alice.sendText(ben.myRid, 'hi');
    await ben.sendText(alice.myRid, 'hi back');
    await linkLaptop(ben);
    final stopPinging = keepPinging(alice, ben);
    try {
      await waitUntil(
        () => alice.pqListAlerts[ben.myRid] != null,
        timeout: const Duration(seconds: 90),
        what: 'alice is told the signature never arrives',
      );
    } finally {
      await stopPinging();
    }
    final c = alice.contacts[ben.myRid]!;
    expect(
      c.pqCommit,
      isNotNull,
      reason: "the premise: Ben's code committed to his key",
    );
    expect(c.pqPub, isNull, reason: 'and the key it committed to never came');
    expect(
      dropped,
      unorderedEquals(<String>['pqid', 'dlpq']),
      reason: 'what rode in that bucket: his key and his signature, and '
          'nothing else',
    );
    expect(
      await alice.vault.kvGet('cdev_${ben.myRid}'),
      isNotNull,
      reason: 'his list did come, in the 4 096 bucket',
    );
    expect(
      alice.pqListRequestsSent(ben.myRid),
      3,
      reason: 'asked for three times first',
    );
    expect(
      alice.pqListAlerts[ben.myRid],
      devlistAlertBody(DevlistAlertKind.pqSignatureMissing),
    );
    expect(
      alice.deviceAssuranceWith(ben.myRid),
      DeviceAssurance.classical,
      reason: 'and nothing accepted on the strength of the claim',
    );

    // A code committed to the key, so the start keeps the banner; the relay
    // still drops that bucket.
    alice = await restart(alice);
    alice.debugOnDecrypted = relay;
    expect(
      alice.pqListAlerts[ben.myRid],
      devlistAlertBody(DevlistAlertKind.pqSignatureMissing),
      reason: 'shown again after the restart',
    );
    expect(
      await alice.vault.kvGet('pql_alert_${ben.myRid}'),
      devlistAlertBody(DevlistAlertKind.pqSignatureMissing),
      reason: 'and still kept',
    );
  }, timeout: const Timeout(Duration(minutes: 3)));

  // THREAT_MODEL R3: a claim is held to the highest VERIFIED version. Through
  // 4.9.2 the highest version received was held, verified or not, so a
  // device on the contact's own list — stolen, or their app changed — could
  // send a signature at a version above any their account had signed: every
  // genuine one after it was refused as older, their list stayed classical
  // and the claim was met, so nothing was ever reported.

  /// A list signature from [y]'s account at [version] that no account key
  /// made: what a device of theirs running changed code can send.
  Future<InnerMessage> forgedListSignature(ChatService y, int version) async {
    final acct = (await y.accountIdentity()).accountEdPub;
    return InnerMessage(
      kind: 'dlpq',
      mid: newMessageId(),
      ts: DateTime.now().millisecondsSinceEpoch,
      data: {
        'sig': jsonEncode({
          'acct': base64Encode(acct),
          'ver': version,
          'mlsig': base64Encode(List<int>.filled(mlDsaSignatureBytes, 7)),
        }),
      },
    );
  }

  /// [y] links one more device, [id]: its list moves on a version.
  Future<void> linkDevice(ChatService y, String id) async {
    final acct = await y.accountIdentity();
    final d = await ZIdentity.generate();
    await y.addMyDevice(
      await acct.signDeviceCert(
        deviceEdPub: d.edPub,
        deviceXPub: d.xPub,
        deviceId: id,
      ),
    );
  }

  Future<int> heldPqVersion(ChatService x, String rid) async =>
      int.parse(await x.vault.kvGet('cdev_pq_ver_$rid') ?? '0');

  test(
      'R3: a signature above any version their list has reached neither '
      'displaces the verified one nor holds back a later genuine one',
      () async {
    final (alice, ben) = await pairWithDevice('r3a', 'r3b');
    await waitUntil(
      () => alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
      what: 'settles',
    );
    final verified = await heldPqVersion(alice, ben.myRid);
    expect(verified, greaterThan(1), reason: 'the premise: a list signed');

    await ben.debugSendRawInner(
        alice.myRid, await forgedListSignature(ben, 99));
    await ben.sendText(alice.myRid, 'after the forgery');
    await waitUntil(
      () => (alice.messagesByChat[ben.myRid] ?? const <ChatMessage>[])
          .any((m) => m.body == 'after the forgery'),
      what: 'alice read past the forged signature',
    );
    expect(
      await heldPqVersion(alice, ben.myRid),
      verified,
      reason: 'the unverified higher version is not held over the verified',
    );
    expect(
      alice.deviceAssuranceWith(ben.myRid),
      DeviceAssurance.hybrid,
      reason: 'and the list stays post-quantum verified',
    );

    // Ben's list moves on: his genuine signature over the new version is
    // taken, where 4.9.2 refused it as older than the forged 99.
    await linkDevice(ben, 'tablet');
    final deadline = DateTime.now().add(const Duration(seconds: 25));
    var n = 0;
    while (await heldPqVersion(alice, ben.myRid) != verified + 1 ||
        alice.deviceAssuranceWith(ben.myRid) != DeviceAssurance.hybrid) {
      if (DateTime.now().isAfter(deadline)) {
        fail("Ben's genuine signature over his next list was not taken");
      }
      await ben.sendText(alice.myRid, 'next ${n++}');
      await Future<void>.delayed(const Duration(milliseconds: 200));
    }
    expect(alice.pqListAlerts[ben.myRid], isNull);
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
      'R3: a signature above any version their list has reached does not '
      'meet the claim, and the genuine one still lands', () async {
    final (alice, ben) = await pairWithDevice(
      'r3c',
      'r3d',
      mode: PqListSuppression.claimOnly,
    );
    // Ben's genuine signature never arrives; a forged one far above his
    // list does.
    await ben.debugSendRawInner(
        alice.myRid, await forgedListSignature(ben, 99));
    final stopPinging = keepPinging(alice, ben);
    try {
      await waitUntil(
        () => alice.pqListAlerts[ben.myRid] != null,
        timeout: const Duration(seconds: 90),
        what: 'the claim is not met by the forged signature',
      );
      expect(
        alice.pqListAlerts[ben.myRid],
        devlistAlertBody(DevlistAlertKind.pqSignatureMissing),
      );
      expect(
        alice.pqListRequestsSent(ben.myRid),
        3,
        reason: 'asked for three times first',
      );
      expect(
        alice.deviceAssuranceWith(ben.myRid),
        DeviceAssurance.classical,
        reason: 'and the forged signature verified nothing',
      );

      // Delivery resumes and Ben's list moves on: his genuine signature
      // replaces the forged one, the list is verified and the banner goes.
      ben.debugSuppressPqList = PqListSuppression.none;
      await linkDevice(ben, 'tablet');
      await waitUntil(
        () => alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
        what: "Ben's genuine signature taken over the forged one",
      );
      await waitUntil(
        () => alice.pqListAlerts[ben.myRid] == null,
        what: 'the next claim, met, clears the banner',
      );
      expect(await heldPqVersion(alice, ben.myRid), lessThan(99));
    } finally {
      await stopPinging();
    }
  }, timeout: const Timeout(Duration(minutes: 3)));

  // R3, continued: the acceptance rule at the edges. A signature that
  // verifies over the list held is always taken; while the one held
  // verifies, one that does not never takes its place; one for a list still
  // on its way is kept beside it; and only devices on the list held say how
  // far it can have moved.

  Future<void> waitFor(
    Future<bool> Function() cond, {
    Duration timeout = const Duration(seconds: 25),
    String what = '',
  }) async {
    final deadline = DateTime.now().add(timeout);
    while (!await cond()) {
      if (DateTime.now().isAfter(deadline)) {
        throw TimeoutException('condition not met: $what');
      }
      await Future<void>.delayed(const Duration(milliseconds: 30));
    }
  }

  /// [y] sends [x] a text tagged [tag], and [x] reads it: everything [y]
  /// sent before it has been read too.
  Future<void> readPast(ChatService x, ChatService y, String tag) async {
    await y.sendText(x.myRid, tag);
    await waitUntil(
      () => (x.messagesByChat[y.myRid] ?? const <ChatMessage>[])
          .any((m) => m.body == tag),
      what: '${x.displayName} read "$tag"',
    );
  }

  /// [y] keeps talking to [x] until [cond] holds.
  Future<void> talkUntil(
    ChatService x,
    ChatService y,
    Future<bool> Function() cond, {
    required String what,
    Duration timeout = const Duration(seconds: 25),
  }) async {
    final deadline = DateTime.now().add(timeout);
    var n = 0;
    while (!await cond()) {
      if (DateTime.now().isAfter(deadline)) fail(what);
      try {
        await y.sendText(x.myRid, '$what ${n++}');
      } catch (_) {}
      await Future<void>.delayed(const Duration(milliseconds: 200));
    }
  }

  InnerMessage listSignatureInner(String raw) => InnerMessage(
        kind: 'dlpq',
        mid: newMessageId(),
        ts: DateTime.now().millisecondsSinceEpoch,
        data: {'sig': raw},
      );

  Future<String> forgedRaw(ChatService y, int version) async =>
      (await forgedListSignature(y, version)).data['sig'] as String;

  Future<(ChatService, ChatService, int, String)> settled(
    String a,
    String b,
  ) async {
    final (alice, ben) = await pairWithDevice(a, b);
    await waitUntil(
      () => alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
      what: 'settles',
    );
    final v = await heldPqVersion(alice, ben.myRid);
    expect(v, greaterThan(1), reason: 'the premise: a list signed');
    final held = (await alice.debugHeldPqListSignature(ben.myRid))!;
    return (alice, ben, v, held);
  }

  test(
      'R3: at the version held, a signature that does not verify does not '
      'take the place of one that does, and nothing is asked or reported',
      () async {
    final (alice, ben, v, genuine) = await settled('r3e', 'r3f');
    await ben.debugSendRawInner(alice.myRid, await forgedListSignature(ben, v));
    await readPast(alice, ben, 'after the same-version signature');
    expect(await alice.debugHeldPqListSignature(ben.myRid), genuine);
    expect(await heldPqVersion(alice, ben.myRid), v);
    expect(alice.deviceAssuranceWith(ben.myRid), DeviceAssurance.hybrid);
    await claimPastTheGrace(alice, ben, 'claim');
    expect(alice.pqListAlerts[ben.myRid], isNull);
    expect(alice.pqListRequestsSent(ben.myRid), 0);
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
      'R3: at the version of the list held, a signature that does not verify '
      'is asked for again and reported, the report outlives a restart, and '
      'the genuine one takes its place and clears it', () async {
    var (alice, ben) = await pairWithDevice(
      'r3g',
      'r3h',
      mode: PqListSuppression.claimOnly,
    );
    await waitFor(
      () async =>
          await alice.heldContactListVersion(ben.myRid) > 1 &&
          alice.contacts[ben.myRid]?.pqPub != null,
      what: "Ben's list and key held",
    );
    final v = await alice.heldContactListVersion(ben.myRid);
    await ben.debugSendRawInner(alice.myRid, await forgedListSignature(ben, v));
    final stopPinging = keepPinging(alice, ben);
    try {
      await waitUntil(
        () => alice.pqListAlerts[ben.myRid] != null,
        timeout: const Duration(seconds: 90),
        what: 'a signature at the held version that does not verify does '
            'not meet the claim',
      );
    } finally {
      await stopPinging();
    }
    expect(await heldPqVersion(alice, ben.myRid), v,
        reason: 'the premise: one is held at the version of the list');
    expect(
      alice.pqListAlerts[ben.myRid],
      devlistAlertBody(DevlistAlertKind.pqSignatureMissing),
    );
    expect(alice.pqListRequestsSent(ben.myRid), 3,
        reason: 'asked for three times first');
    expect(alice.deviceAssuranceWith(ben.myRid), DeviceAssurance.classical);

    // The start keeps the report ([_wouldNotRaisePqListAlert]).
    alice = await restart(alice);
    expect(
      alice.pqListAlerts[ben.myRid],
      devlistAlertBody(DevlistAlertKind.pqSignatureMissing),
      reason: 'kept at the next start',
    );
    await waitUntil(
      () => alice.transport.isConnected,
      what: 'alice back online',
    );

    // The genuine signature, at the same version, takes its place.
    ben.debugSuppressPqList = PqListSuppression.none;
    final genuine = (await ben.vault.kvGet('own_list_mlsig'))!;
    await ben.debugSendRawInner(alice.myRid, listSignatureInner(genuine));
    await waitUntil(
      () => alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
      what: 'the genuine signature at the same version is taken',
    );
    expect(await heldPqVersion(alice, ben.myRid), v);
    expect(await alice.debugHeldPqListSignature(ben.myRid), genuine);
    await talkUntil(
      alice,
      ben,
      () async => alice.pqListAlerts[ben.myRid] == null,
      what: 'the next claim, met, clears the report',
    );
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
      'R3: neither an earlier list\'s signature nor one that does not verify '
      'at the version held takes the place of the verified one', () async {
    final (alice, ben, v, older) = await settled('r3i', 'r3j');
    await linkDevice(ben, 'tablet');
    await talkUntil(
      alice,
      ben,
      () async =>
          await heldPqVersion(alice, ben.myRid) == v + 1 &&
          alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
      what: "Ben's next list verified",
    );
    final current = (await alice.debugHeldPqListSignature(ben.myRid))!;
    // The genuine one for the list before, one that is not, and one at the
    // version held that does not verify: none takes the place of the
    // verified one, and none is kept beside it for a list on its way.
    await ben.debugSendRawInner(alice.myRid, listSignatureInner(older));
    await ben.debugSendRawInner(alice.myRid, await forgedListSignature(ben, v));
    await ben.debugSendRawInner(
        alice.myRid, await forgedListSignature(ben, v + 1));
    await readPast(alice, ben, 'after the replays');
    expect(await alice.debugHeldPqListSignature(ben.myRid), current);
    expect(await heldPqVersion(alice, ben.myRid), v + 1);
    expect(alice.deviceAssuranceWith(ben.myRid), DeviceAssurance.hybrid,
        reason: 'the list stays post-quantum verified');
    expect(alice.debugNextPqListVersion(ben.myRid), isNull);
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
      'R3: a device claiming a list far ahead moves a signature for it '
      'beside the verified one, not in its place; the claim is reported; and '
      'once the claim stops, the genuine next list and signature land',
      () async {
    final (alice, ben, v, genuine) = await settled('r3k', 'r3l');
    ben.debugListClaimVersion = 99;
    await talkUntil(
      alice,
      ben,
      () async => await alice.debugPqListReach(ben.myRid) == 99,
      what: 'the claim of version 99 read',
    );
    await ben.debugSendRawInner(
        alice.myRid, await forgedListSignature(ben, 99));
    await readPast(alice, ben, 'after the far signature');
    expect(await alice.debugHeldPqListSignature(ben.myRid), genuine);
    expect(await heldPqVersion(alice, ben.myRid), v);
    expect(alice.deviceAssuranceWith(ben.myRid), DeviceAssurance.hybrid);
    expect(alice.debugNextPqListVersion(ben.myRid), 99,
        reason: 'kept beside the verified one, for a list not held');
    await talkUntil(
      alice,
      ben,
      () async => alice.contactDevlistAlerts[ben.myRid] != null,
      what: 'the claim of a list never delivered is reported (§7.7a)',
    );

    ben.debugListClaimVersion = null;
    await linkDevice(ben, 'tablet');
    await talkUntil(
      alice,
      ben,
      () async =>
          await heldPqVersion(alice, ben.myRid) == v + 1 &&
          alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
      what: "Ben's genuine next list and signature taken",
    );
    await readPast(alice, ben, 'after the next list');
    expect(await alice.debugPqListReach(ben.myRid), v + 1);
    expect(alice.debugNextPqListVersion(ben.myRid), isNull,
        reason: 'the far one went with the claim behind it');
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
      'R3: a device taken off their list no longer says how far it can have '
      'moved', () async {
    final (alice, ben, v, _) = await settled('r3m', 'r3n');
    final acct = await ben.accountIdentity();
    final tablet = await ZIdentity.generate();
    final cert = await acct.signDeviceCert(
      deviceEdPub: tablet.edPub,
      deviceXPub: tablet.xPub,
      deviceId: 'tablet',
    );
    await ben.addMyDevice(cert);
    await talkUntil(
      alice,
      ben,
      () async =>
          await heldPqVersion(alice, ben.myRid) == v + 1 &&
          alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
      what: 'the list with the tablet verified',
    );
    final tabletRid = await cert.routingId();
    await alice.debugRecordClaim(ben.myRid, tabletRid, 99);
    expect(await alice.debugPqListReach(ben.myRid), 99,
        reason: 'the premise: a device on their list speaks for it');

    await ben.removeMyDevice(cert);
    await talkUntil(
      alice,
      ben,
      () async =>
          await alice.heldContactListVersion(ben.myRid) == v + 2 &&
          await heldPqVersion(alice, ben.myRid) == v + 2 &&
          alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
      what: 'the list without the tablet verified',
    );
    expect(await alice.debugPqListReach(ben.myRid), v + 2,
        reason: 'its claim, kept, no longer counts');
    final current = (await alice.debugHeldPqListSignature(ben.myRid))!;
    await ben.debugSendRawInner(
        alice.myRid, await forgedListSignature(ben, 99));
    await readPast(alice, ben, 'after the far signature');
    expect(await alice.debugHeldPqListSignature(ben.myRid), current);
    expect(alice.debugNextPqListVersion(ben.myRid), isNull);
    expect(alice.deviceAssuranceWith(ben.myRid), DeviceAssurance.hybrid);
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
      'R3: signatures read at once are judged one at a time: a lower version '
      'read just after a higher one is judged against it', () async {
    // Nothing is held for Ben, and his devices claim a list at version 5, so
    // a signature at 5 and one at 3 each pass the checks. Judged one after
    // the other, the 3 meets the 5 held and is refused as the older. Judged
    // together, both would be found against an empty slot and the one
    // written last would stay.
    final (alice, ben) = await pairWithDevice(
      'r3o',
      'r3p',
      mode: PqListSuppression.claimOnly,
    );
    await waitFor(
      () async => await alice.heldContactListVersion(ben.myRid) > 1,
      what: "Ben's list held",
    );
    ben.debugListClaimVersion = 5;
    final stopPinging = keepPinging(alice, ben);
    try {
      await waitFor(
        () async => await alice.debugPqListReach(ben.myRid) == 5,
        what: "Ben's devices claim version 5",
      );
    } finally {
      await stopPinging();
    }
    expect(await alice.debugHeldPqListSignature(ben.myRid), isNull,
        reason: 'the premise: nothing is held');
    final five = await forgedRaw(ben, 5);
    final three = await forgedRaw(ben, 3);
    await Future.wait([
      alice.debugReceivePqListSignature(ben.myRid, five),
      alice.debugReceivePqListSignature(ben.myRid, three),
    ]);
    expect(await alice.debugHeldPqListSignature(ben.myRid), five);
    expect(await heldPqVersion(alice, ben.myRid), 5,
        reason: 'the version kept is the version of the signature kept');
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
      'R3: signatures read at once are judged one at a time, and what is '
      'kept is one signature with its own version', () async {
    final (alice, ben, v, genuine) = await settled('r3w', 'r3x');
    final forged = await forgedRaw(ben, v);
    final far = await forgedRaw(ben, v + 5);
    await Future.wait([
      for (var i = 0; i < 12; i++)
        alice.debugReceivePqListSignature(
          ben.myRid,
          switch (i % 3) {
            0 => forged,
            1 => genuine,
            _ => far,
          },
        ),
    ]);
    final held = (await alice.debugHeldPqListSignature(ben.myRid))!;
    expect(held, genuine);
    expect(
      await heldPqVersion(alice, ben.myRid),
      ((jsonDecode(held) as Map)['ver'] as num).toInt(),
      reason: 'the version kept is the version of the signature kept',
    );
    expect(await heldPqVersion(alice, ben.myRid), v);
    expect(alice.deviceAssuranceWith(ben.myRid), DeviceAssurance.hybrid);
    expect(alice.debugNextPqListVersion(ben.myRid), isNull,
        reason: 'one above any version claimed is not kept either');
  }, timeout: const Timeout(Duration(minutes: 3)));

  /// A signature of [y]'s account at [version] made of [fill] bytes: one no
  /// account key made. Distinct [fill]s give distinct signatures.
  Future<String> forgedRawFilled(ChatService y, int version, int fill) async =>
      jsonEncode({
        'acct': base64Encode((await y.accountIdentity()).accountEdPub),
        'ver': version,
        'mlsig': base64Encode(List<int>.filled(mlDsaSignatureBytes, fill)),
      });

  bool Function(String, String, DecryptResult) withholdLists() =>
      (path, from, dec) {
        try {
          return InnerMessage.fromBytes(dec.plaintext).kind == 'devlist';
        } catch (_) {
          return false;
        }
      };

  test(
      'R3: of signatures for a list still on its way, one arriving later at '
      'the same version does not displace the one kept, and the one that '
      'verifies is taken when the list installs', () async {
    final (alice, ben, v, _) = await settled('r3q', 'r3r');
    // Ben's next list does not reach Alice yet; his signature for it does,
    // and his messages claim it.
    alice.debugOnDecrypted = withholdLists();
    await linkDevice(ben, 'tablet');
    await talkUntil(
      alice,
      ben,
      () async =>
          alice.debugNextPqListVersion(ben.myRid) == v + 1 &&
          await alice.debugPqListReach(ben.myRid) == v + 1,
      what: "Ben's signature over his next list kept beside the verified one",
    );
    final genuine = (await ben.vault.kvGet('own_list_mlsig'))!;
    expect(alice.debugNextPqListCount(ben.myRid), 1);

    // Others at the same version, later: kept beside it, up to a few,
    // and none displaces it; a repeat is not kept twice.
    for (var fill = 1; fill <= 6; fill++) {
      await alice.debugReceivePqListSignature(
        ben.myRid,
        await forgedRawFilled(ben, v + 1, fill),
      );
    }
    await alice.debugReceivePqListSignature(ben.myRid, genuine);
    expect(alice.debugNextPqListCount(ben.myRid), 4,
        reason: 'a few at one version are kept, and no more');
    expect(await heldPqVersion(alice, ben.myRid), v);
    expect(alice.deviceAssuranceWith(ben.myRid), DeviceAssurance.hybrid);

    // The list installs: the one that verifies is taken, with nothing asked.
    alice.debugOnDecrypted = null;
    await ben.broadcastMyDeviceList();
    await talkUntil(
      alice,
      ben,
      () async =>
          await heldPqVersion(alice, ben.myRid) == v + 1 &&
          alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
      what: 'the signature kept for the list taken once the list installs',
    );
    // Ben signs his list again each time he sends it, and ML-DSA-65 signing
    // is hedged, so the broadcast above (or any later re-send) makes new
    // bytes over the same list at the same version, and one of those can be
    // the one Alice ends up holding. So what is checked is that the one held
    // is Ben's own, over the list held: not a byte match with the copy taken
    // before the broadcast, which failed about half the time locally and in
    // three CI runs on 3 Dec 2026 (47174376690, 47155722977, 47154870191).
    final held = HybridDeviceListSignature.fromJson(
      (jsonDecode((await alice.debugHeldPqListSignature(ben.myRid))!) as Map)
          .cast<String, Object?>(),
    );
    final benList = SignedDeviceList.fromJson(
      (jsonDecode((await ben.vault.kvGet('own_list_json'))!) as Map)
          .cast<String, Object?>(),
    );
    expect(benList.version, v + 1);
    expect(held.version, v + 1);
    expect(await held.verifies(benList, (await ben.pqAccountPublic())!), isTrue,
        reason: 'the signature held is one Ben made over the list held');
    expect(alice.debugNextPqListVersion(ben.myRid), isNull);
    expect(alice.pqListRequestsSent(ben.myRid), 0,
        reason: 'the claim was met by the signature kept: nothing asked');
    expect(alice.pqListAlerts[ben.myRid], isNull);
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
      'R3: of signatures kept for lists still on their way, one for an earlier '
      'list takes the place of those for a later one, and a later one does '
      'not take theirs', () async {
    final (alice, ben, v, _) = await settled('r3u', 'r3v');
    // Ben's devices claim a list two versions on; none of it is held yet.
    ben.debugListClaimVersion = v + 2;
    await talkUntil(
      alice,
      ben,
      () async => await alice.debugPqListReach(ben.myRid) == v + 2,
      what: 'Ben claims a list two versions on',
    );

    await alice.debugReceivePqListSignature(
      ben.myRid,
      await forgedRawFilled(ben, v + 2, 1),
    );
    await alice.debugReceivePqListSignature(
      ben.myRid,
      await forgedRawFilled(ben, v + 2, 2),
    );
    expect(alice.debugNextPqListVersion(ben.myRid), v + 2);
    expect(alice.debugNextPqListCount(ben.myRid), 2);

    // One for the nearer list takes the place of both: it is the next to
    // install, and any other is asked for again once its own list is held.
    await alice.debugReceivePqListSignature(
      ben.myRid,
      await forgedRawFilled(ben, v + 1, 3),
    );
    expect(alice.debugNextPqListVersion(ben.myRid), v + 1);
    expect(alice.debugNextPqListCount(ben.myRid), 1);

    // One for the later list does not take its place back.
    await alice.debugReceivePqListSignature(
      ben.myRid,
      await forgedRawFilled(ben, v + 2, 4),
    );
    expect(alice.debugNextPqListVersion(ben.myRid), v + 1);
    expect(alice.debugNextPqListCount(ben.myRid), 1);

    // Another for the nearer list is kept beside it.
    await alice.debugReceivePqListSignature(
      ben.myRid,
      await forgedRawFilled(ben, v + 1, 5),
    );
    expect(alice.debugNextPqListVersion(ben.myRid), v + 1);
    expect(alice.debugNextPqListCount(ben.myRid), 2);

    expect(await heldPqVersion(alice, ben.myRid), v);
    expect(alice.deviceAssuranceWith(ben.myRid), DeviceAssurance.hybrid);
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
      'R3: a signature for a list on its way that was not kept is asked for '
      'by the next claim, and lands', () async {
    final (alice, ben, v, _) = await settled('r3s', 'r3t');
    alice.debugOnDecrypted = withholdLists();
    // Ben's signature for his next list is not sent, though his messages
    // say it was; others at that version fill what Alice keeps.
    ben.debugSuppressPqList = PqListSuppression.claimOnly;
    // What Alice asks Ben for, counted as it reaches him: her own count
    // starts again once a claim is met.
    var asked = 0;
    ben.debugOnDecrypted = (path, from, dec) {
      try {
        if (InnerMessage.fromBytes(dec.plaintext).kind == 'dlpqreq') asked++;
      } catch (_) {}
      return false;
    };
    // The claim is Ben's own, made on his messages, as in the other tests: a
    // claim recorded by hand would be replaced by the next message of his
    // that is still on its way, which carries the version he is at.
    ben.debugListClaimVersion = v + 1;
    await talkUntil(
      alice,
      ben,
      () async => await alice.debugPqListReach(ben.myRid) == v + 1,
      what: 'Ben claims his next list',
    );
    for (var fill = 1; fill <= 6; fill++) {
      await alice.debugReceivePqListSignature(
        ben.myRid,
        await forgedRawFilled(ben, v + 1, fill),
      );
    }
    expect(alice.debugNextPqListCount(ben.myRid), 4);
    await linkDevice(ben, 'tablet');
    ben.debugListClaimVersion = null;
    await waitFor(
      () async =>
          await ben.vault.kvGet('dlpq_sent_${alice.myRid}') == '${v + 1}',
      what: 'Ben has said he sent the signature for his next list',
    );

    // Delivery resumes; the list installs, none kept verifies over it, and
    // the claim it comes with is not met: the signature is asked for.
    ben.debugSuppressPqList = PqListSuppression.none;
    alice.debugOnDecrypted = null;
    await ben.broadcastMyDeviceList();
    await talkUntil(
      alice,
      ben,
      () async =>
          await heldPqVersion(alice, ben.myRid) == v + 1 &&
          alice.deviceAssuranceWith(ben.myRid) == DeviceAssurance.hybrid,
      what: "Ben's genuine signature fetched and taken",
    );
    expect(asked, greaterThan(0),
        reason: 'none kept verified, so the signature was asked for');
    expect(asked, lessThanOrEqualTo(3),
        reason: 'and asking is limited to a few times a run');
    expect(alice.debugNextPqListVersion(ben.myRid), isNull);
    expect(alice.pqListAlerts[ben.myRid], isNull);
  }, timeout: const Timeout(Duration(minutes: 3)));
}
