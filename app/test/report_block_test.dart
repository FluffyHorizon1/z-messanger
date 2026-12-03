// Blocking from the report flow (ChatService.blockContact), on real
// ChatServices through a real relay. Exit criteria:
//
//   1. Blocking a contact deletes the contact and blocks the id, together:
//      contacts and blocked never both name it, the block is in the vault
//      and survives a restart, and a request the blocked person makes again
//      never surfaces.
//   2. Blocking someone who is not a contact still blocks them.
//   3. On a second device of the account that holds the person as a
//      contact, the contact is deleted and the id blocked too.
//   4. A word to delete and block is applied to a contact added no later
//      than the word, and not to one added after it; and never to one of
//      the account's own devices.
//   5. A malformed word is ignored.
//   6. A device that was offline applies the contact's `cadd` and then an
//      earlier-dated (but later than the add) `cbd` in order: the contact
//      ends up deleted and blocked. A contact added after the block stays.
//   7. The word is idempotent, and works after a `cblock`.
@Tags(['integration'])
@Timeout(Duration(minutes: 5))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:z_protocol/z_protocol.dart';
import 'package:zapp/core/chat_service.dart';
import 'package:zapp/core/enrollment.dart';
import 'package:zapp/core/key_transparency.dart';
import 'package:zapp/core/relay_url.dart';
import 'package:zapp/core/transport.dart';
import 'package:zapp/core/vault.dart';

typedef Person = ({
  ChatService svc,
  Vault vault,
  Directory dir,
  ZIdentity id,
  String name,
});

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  HttpOverrides.global = null;

  late Process relay;
  late int port;
  final temps = <Directory>[];
  final live = <Person>[];

  setUpAll(() async {
    HttpOverrides.global = null;
    final serverDir =
        '${Directory.current.parent.path}${Platform.pathSeparator}server';
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    port = probe.port;
    await probe.close();
    relay = await Process.start(
      'node',
      ['server.js'],
      workingDirectory: serverDir,
      environment: {'PORT': '$port', 'LOG_LEVEL': 'silent'},
    );
    relay.stdout.drain<void>();
    relay.stderr.drain<void>();
    for (var i = 0; i < 100; i++) {
      try {
        final res = await (await HttpClient().getUrl(
          Uri.parse('http://127.0.0.1:$port/health'),
        ))
            .close();
        await res.drain<void>();
        if (res.statusCode == 200) return;
      } catch (_) {}
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    fail('relay did not start');
  });

  tearDown(() async {
    for (final x in live) {
      x.svc.dispose();
      await x.svc.transport.stop();
    }
    live.clear();
  });

  tearDownAll(() async {
    relay.kill();
    for (final d in temps) {
      if (d.existsSync()) d.deleteSync(recursive: true);
    }
  });

  String relayUrl() => 'ws://127.0.0.1:$port';

  Future<Directory> tempDir(String name) async {
    final d = await Directory.systemTemp.createTemp('z_rb_$name');
    temps.add(d);
    return d;
  }

  Future<Person> boot(Directory dir, String name, {Vault? vault}) async {
    final v = vault ?? await Vault.open(rootOverride: dir);
    final id = await ZIdentity.fromJson(
      (jsonDecode((await v.kvGet('identity'))!) as Map).cast<String, Object?>(),
    );
    final svc = await ChatService.init(
      vault: v,
      identity: id,
      displayName: await v.kvGet('display_name') ?? name,
      transport: Transport(identity: id, serverUrl: relayUrl()),
      ktConfig: KtConfig.off,
      signDevlistV2Only: false,
    );
    svc.pqListDelay = const Duration(milliseconds: 150);
    final x = (svc: svc, vault: v, dir: dir, id: id, name: name);
    live.add(x);
    return x;
  }

  Future<Person> person(String name) async {
    final dir = await tempDir(name);
    final vault = await Vault.open(rootOverride: dir);
    await vault.kvPut(
      'identity',
      jsonEncode((await ZIdentity.generate()).toJson()),
    );
    await vault.kvPut('display_name', name);
    return boot(dir, name, vault: vault);
  }

  Future<Person> restart(Person x) async {
    x.svc.dispose();
    await x.svc.transport.stop();
    await x.vault.db.close();
    live.remove(x);
    return boot(x.dir, x.name);
  }

  Future<void> waitUntil(
    bool Function() cond, {
    Duration timeout = const Duration(seconds: 45),
    required String what,
  }) async {
    final deadline = DateTime.now().add(timeout);
    while (!cond()) {
      if (DateTime.now().isAfter(deadline)) {
        throw TimeoutException('condition not met: $what');
      }
      await Future<void>.delayed(const Duration(milliseconds: 40));
    }
  }

  Future<void> connected(List<Person> people) => waitUntil(
        () => people.every((x) => x.svc.transport.isConnected),
        what: 'everyone connected to the relay',
      );

  Future<void> arrived(Person x, String rid, String body) => waitUntil(
        () => (x.svc.messagesByChat[rid] ?? []).any((m) => m.body == body),
        what: '"$body" in ${x.name}\'s chat with $rid',
      );

  /// [a] and [b] scan each other's codes and speak both ways.
  Future<void> pairUp(Person a, Person b) async {
    await connected([a, b]);
    await a.svc.addContactFromCode(await b.svc.myContactCode());
    await b.svc.addContactFromCode(await a.svc.myContactCode());
    await a.svc.sendText(b.svc.myRid, 'hi ${b.name}');
    await arrived(b, a.svc.myRid, 'hi ${b.name}');
    await b.svc.sendText(a.svc.myRid, 'hi ${a.name}');
    await arrived(a, b.svc.myRid, 'hi ${a.name}');
    await waitUntil(
      () =>
          a.svc.contacts[b.svc.myRid]?.numberKey != null &&
          b.svc.contacts[a.svc.myRid]?.numberKey != null &&
          !a.svc.pqSendPending &&
          !b.svc.pqSendPending,
      what: 'both post-quantum keys landed and the exchange went quiet',
    );
  }

  /// [phone] links a new device by the real ceremony over the relay.
  Future<Person> link(Person phone, String name) async {
    final n = await NewDeviceLink.create();
    final hosted = phone.svc.hostDeviceLink(
      n.code,
      confirmSas: (_) async => true,
    );
    final result = await n.run(
      relayUrl: relayUrl(),
      confirm: (_) async => true,
    );
    expect(result, isNotNull, reason: 'the new device was enrolled');
    expect(await hosted, isTrue, reason: 'the phone linked it');
    final dir = await tempDir(name);
    final vault = await Vault.open(rootOverride: dir);
    await setRelayUrl(vault, relayUrl(), acceptedInsecure: true);
    await installEnrollment(vault, result!, sealingKey: n.sealingKey);
    final x = await boot(dir, name, vault: vault);
    await connected([x]);
    return x;
  }

  Future<List<Map<String, Object?>>> blockedRows(Person x, String rid) =>
      x.vault.db.query('blocked', where: 'rid = ?', whereArgs: [rid]);

  test(
      '1. a contact is deleted and blocked together, the block survives a '
      'restart, and their next request never surfaces', () async {
    var alice = await person('Alice1');
    final bob = await person('Bob1');
    await pairUp(alice, bob);
    final bobRid = bob.svc.myRid;
    expect(alice.svc.contacts.containsKey(bobRid), isTrue);

    await alice.svc.blockContact(bobRid);
    expect(alice.svc.contacts.containsKey(bobRid), isFalse);
    expect(alice.svc.isBlocked(bobRid), isTrue);
    expect(await blockedRows(alice, bobRid), hasLength(1));

    alice = await restart(alice);
    expect(alice.svc.isBlocked(bobRid), isTrue, reason: 'held in the vault');
    expect(alice.svc.contacts.containsKey(bobRid), isFalse);
    expect(
      alice.svc.contacts.containsKey(bobRid) && alice.svc.isBlocked(bobRid),
      isFalse,
      reason: 'contacts and blocked never both name one id',
    );

    // Bob asks again over the relay; Carol asks after him, so that her
    // request being read means his was at the door first.
    final carol = await person('Carol1');
    await connected([alice, bob, carol]);
    await bob.svc.deleteContact(alice.svc.myRid);
    await bob.svc.addContactFromCode(await alice.svc.myContactCode());
    await carol.svc.addContactFromCode(await alice.svc.myContactCode());
    await waitUntil(
      () => alice.svc.requestsByRid.containsKey(carol.svc.myRid),
      what: "Carol's request at Alice",
    );
    await Future<void>.delayed(const Duration(milliseconds: 300));
    expect(
      alice.svc.requestsByRid.containsKey(bobRid),
      isFalse,
      reason: 'a blocked person cannot reach them again',
    );
  });

  test('2. someone who is not a contact is blocked all the same', () async {
    final alice = await person('Alice2');
    final stranger = await person('Stranger2');
    expect(alice.svc.contacts.containsKey(stranger.svc.myRid), isFalse);
    await alice.svc.blockContact(stranger.svc.myRid);
    expect(alice.svc.isBlocked(stranger.svc.myRid), isTrue);
    expect(await blockedRows(alice, stranger.svc.myRid), hasLength(1));
    // And never one of the account's own devices.
    await alice.svc.blockContact(alice.svc.myRid);
    expect(alice.svc.isBlocked(alice.svc.myRid), isFalse);
  });

  test(
      '3. on the account\'s other device the contact is deleted and blocked '
      'too', () async {
    final alice = await person('Alice3');
    final bob = await person('Bob3');
    await pairUp(alice, bob);
    final laptop = await link(alice, 'Alice3-laptop');
    final bobRid = bob.svc.myRid;
    await waitUntil(
      () => laptop.svc.contacts.containsKey(bobRid),
      what: 'the laptop holds Bob as a contact',
    );

    await alice.svc.blockContact(bobRid);
    await waitUntil(
      () =>
          !laptop.svc.contacts.containsKey(bobRid) &&
          laptop.svc.isBlocked(bobRid),
      what: 'the block on the phone holds on the laptop, contact gone',
    );
    expect(await blockedRows(laptop, bobRid), hasLength(1));
    expect(alice.svc.contacts.containsKey(bobRid), isFalse);
  });

  test(
      '4. a word to delete and block leaves a contact added after it, and '
      'never touches the account\'s own devices', () async {
    final alice = await person('Alice4');
    final bob = await person('Bob4');
    await pairUp(alice, bob);
    final bobRid = bob.svc.myRid;
    final added = alice.svc.contacts[bobRid]!.createdMs;
    InnerMessage word(String rid, int ts) => InnerMessage(
          kind: 'cbd',
          mid: newMessageId(),
          ts: ts,
          data: {'rid': rid},
        );

    // Made before Bob was added here: a stale word, so Bob stays.
    await alice.svc.debugApplyMirrored('dev', word(bobRid, added - 60000));
    expect(alice.svc.contacts.containsKey(bobRid), isTrue);
    expect(alice.svc.isBlocked(bobRid), isFalse);

    // The account's own routing id is never blocked.
    await alice.svc.debugApplyMirrored(
      'dev',
      word(alice.svc.myRid, added + 60000),
    );
    expect(alice.svc.isBlocked(alice.svc.myRid), isFalse);

    // Made after: Bob goes, and is blocked.
    await alice.svc.debugApplyMirrored('dev', word(bobRid, added + 60000));
    expect(alice.svc.contacts.containsKey(bobRid), isFalse);
    expect(alice.svc.isBlocked(bobRid), isTrue);
  });

  test('5. a malformed word is ignored', () async {
    final alice = await person('Alice5');
    final bob = await person('Bob5');
    await pairUp(alice, bob);
    final bobRid = bob.svc.myRid;
    for (final data in <Map<String, Object?>>[
      {},
      {'rid': 5},
      {'rid': ''},
      {'rid': 'x' * 300},
    ]) {
      await alice.svc.debugApplyMirrored(
        'dev',
        InnerMessage(
          kind: 'cbd',
          mid: newMessageId(),
          ts: DateTime.now().millisecondsSinceEpoch + 60000,
          data: data,
        ),
      );
    }
    expect(alice.svc.contacts.containsKey(bobRid), isTrue);
    expect(alice.svc.isBlocked(bobRid), isFalse);
  });

  test(
      '6. cadd applied late, then a cbd dated before it was applied: the '
      'contact is deleted and blocked', () async {
    final alice = await person('Alice6');
    final carol = await person('Carol6');
    final dave = await person('Dave6');
    final erin = await person('Erin6');
    await connected([alice]);
    final carolRid = carol.svc.myRid;
    final daveRid = dave.svc.myRid;
    final now = DateTime.now().millisecondsSinceEpoch;

    Future<void> cadd(Person who, int ts) async {
      final bundle = await ContactBundle.decode(await who.svc.myContactCode());
      await alice.svc.debugApplyMirrored(
        'dev',
        InnerMessage(
          kind: 'cadd',
          mid: newMessageId(),
          ts: ts,
          data: {
            'rid': who.svc.myRid,
            'bundle': bundle.toJson(),
            'name': who.name,
          },
        ),
      );
    }

    InnerMessage cbd(String rid, int ts) => InnerMessage(
          kind: 'cbd',
          mid: newMessageId(),
          ts: ts,
          data: {'rid': rid},
        );

    // The phone added Carol a minute ago and blocked her 30 s ago; this
    // device was offline and applies both only now, in that order.
    await cadd(carol, now - 60000);
    expect(alice.svc.contacts.containsKey(carolRid), isTrue);
    expect(
      alice.svc.contacts[carolRid]!.createdMs,
      now - 60000,
      reason: 'dated with when it was added, not when it was applied',
    );
    await alice.svc.debugApplyMirrored('dev', cbd(carolRid, now - 30000));
    expect(alice.svc.contacts.containsKey(carolRid), isFalse);
    expect(alice.svc.isBlocked(carolRid), isTrue);

    // Dave was added after a block word that is dated before the add: he stays.
    await cadd(dave, now - 30000);
    await alice.svc.debugApplyMirrored('dev', cbd(daveRid, now - 60000));
    expect(alice.svc.contacts.containsKey(daveRid), isTrue);
    expect(alice.svc.isBlocked(daveRid), isFalse);

    // A cadd with no usable stamp is dated now, so an earlier block word does
    // not apply to it.
    await cadd(erin, 0);
    expect(alice.svc.contacts[erin.svc.myRid]!.createdMs,
        greaterThanOrEqualTo(now));
    await alice.svc.debugApplyMirrored('dev', cbd(erin.svc.myRid, now - 30000));
    expect(alice.svc.contacts.containsKey(erin.svc.myRid), isTrue);
    expect(alice.svc.isBlocked(erin.svc.myRid), isFalse);
  });

  test('7. the word is idempotent, and applies after a cblock', () async {
    final alice = await person('Alice7');
    final bob = await person('Bob7');
    await pairUp(alice, bob);
    final bobRid = bob.svc.myRid;
    final later = DateTime.now().millisecondsSinceEpoch + 60000;
    InnerMessage word(String kind) => InnerMessage(
          kind: kind,
          mid: newMessageId(),
          ts: later,
          data: {'rid': bobRid},
        );

    // A cblock alone changes nothing while Bob is a contact (ADR 0011);
    // the cbd after it does.
    await alice.svc.debugApplyMirrored('dev', word('cblock'));
    expect(alice.svc.contacts.containsKey(bobRid), isTrue);
    expect(alice.svc.isBlocked(bobRid), isFalse);
    await alice.svc.debugApplyMirrored('dev', word('cbd'));
    expect(alice.svc.contacts.containsKey(bobRid), isFalse);
    expect(alice.svc.isBlocked(bobRid), isTrue);

    // Again: nothing changes, nothing throws.
    await alice.svc.debugApplyMirrored('dev', word('cbd'));
    await alice.svc.debugApplyMirrored('dev', word('cblock'));
    expect(alice.svc.isBlocked(bobRid), isTrue);
    expect(await blockedRows(alice, bobRid), hasLength(1));
  });
}
