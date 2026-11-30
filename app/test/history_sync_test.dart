// 7.6b: a newly linked device receives recent history instead of an empty
// screen. The phone (root) already has a conversation with Carol and a group
// thread; then a laptop is linked. Over the real relay, the laptop must end up
// holding the past direct messages (both directions, in order) and the past
// group messages, without duplicating anything that also arrives live.
@Tags(['integration'])
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:zapp/core/chat_service.dart';
import 'package:zapp/core/transport.dart';
import 'package:zapp/core/vault.dart';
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
    // An OS-assigned free port. The old formula derived the port from the
    // clock, so two suites starting in the same millisecond got the SAME
    // port — and `flutter test` runs files concurrently, so one relay lost
    // the bind and its whole file failed in setUpAll with 'relay did not
    // start'. Asking the OS removes the shared input entirely.
    final portProbe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    port = portProbe.port;
    await portProbe.close();
    relay = await Process.start(
      'node',
      ['server.js'],
      workingDirectory: serverDir,
      environment: {
        'PORT': '$port',
        'LOG_LEVEL': 'silent',
        'METRICS_TOKEN': 'z-apptest-metrics',
      },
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

  Future<Vault> freshVault(String name) async {
    final dir = await Directory.systemTemp.createTemp('z_hs_$name');
    temps.add(dir);
    return Vault.open(rootOverride: dir);
  }

  Future<ChatService> makePrimary(String name, ZIdentity id) async {
    final vault = await freshVault(name);
    await vault.kvPut('identity', jsonEncode(id.toJson()));
    final transport = Transport(
      identity: id,
      serverUrl: 'ws://127.0.0.1:$port',
    );
    final svc = await ChatService.init(
      vault: vault,
      identity: id,
      displayName: name,
      transport: transport,
    );
    services.add(svc);
    return svc;
  }

  Future<ChatService> makeLinked(
    String name,
    ZIdentity devId,
    AccountIdentity account,
    DeviceCertificate devCert,
    DeviceCertificate hostCert,
  ) async {
    final vault = await freshVault(name);
    await vault.kvPut('identity', jsonEncode(devId.toJson()));
    final enrolled = await AccountIdentity.fromEnrollment(
      accountEdPub: account.accountEdPub,
      deviceEdSeed: devId.edSeed,
      deviceXSeed: devId.xSeed,
      deviceId: 'linked',
      deviceCert: devCert,
    );
    await vault.kvPut('account', jsonEncode(enrolled.toJson()));
    await vault.kvPut(
      'my_devices',
      jsonEncode([hostCert.toJson()]),
      sensitive: false,
    );
    final transport = Transport(
      identity: devId,
      serverUrl: 'ws://127.0.0.1:$port',
    );
    final svc = await ChatService.init(
      vault: vault,
      identity: devId,
      displayName: name,
      transport: transport,
    );
    services.add(svc);
    return svc;
  }

  Future<void> waitUntil(
    bool Function() cond, {
    Duration timeout = const Duration(seconds: 25),
    required String what,
  }) async {
    final deadline = DateTime.now().add(timeout);
    while (!cond()) {
      if (DateTime.now().isAfter(deadline)) {
        throw TimeoutException('condition not met: $what');
      }
      await Future<void>.delayed(const Duration(milliseconds: 30));
    }
  }

  /// Envelopes the relay holds that their recipient has not acknowledged.
  /// The RAM store keeps an envelope until it is acknowledged, delivered or
  /// not, so zero means everything sent so far has been taken off the relay
  /// — and handled, since a client acknowledges after handling.
  Future<int> relayUnacked() async {
    // Read from /metrics (z_queued_envelopes) since P1-14 trimmed /health to
    // liveness; /metrics is token-gated and the relay is spawned with
    // METRICS_TOKEN below (single-instance, so the gauge is emitted).
    final req = await HttpClient().getUrl(
      Uri.parse('http://127.0.0.1:$port/metrics'),
    );
    req.headers.set('authorization', 'Bearer z-apptest-metrics');
    final res = await req.close();
    final body = await res.transform(utf8.decoder).join();
    final m = RegExp(
      r'^z_queued_envelopes (\d+)$',
      multiLine: true,
    ).firstMatch(body);
    // Absent means the scrape failed (a wrong token is a 401), not that the
    // relay is empty: fail loudly rather than read it as settled.
    if (m == null) {
      throw StateError(
        'no z_queued_envelopes on /metrics (HTTP ${res.statusCode})',
      );
    }
    return int.parse(m.group(1)!);
  }

  /// Whether any of [services] still has something queued to send.
  Future<bool> anyOutboxPending(List<ChatService> services) async {
    for (final s in services) {
      if ((await s.vault.db.query('outbox', limit: 1)).isNotEmpty) return true;
    }
    return false;
  }

  /// Wait for freshly-added contacts to have finished introducing
  /// themselves, instead of sleeping a second and hoping — the same copied
  /// second, and the same wait that replaced it, as `settled()` in
  /// `replies_test.dart` (whose comments carry the reasoning): a positive
  /// signal first, each side of every pair holding the other's post-quantum
  /// key, which means the requests crossed, the hello landed and a session
  /// exists; then quiescence, the outbox read last and the send flag re-read
  /// after it.
  Future<void> settled(List<ChatService> services) async {
    final deadline = DateTime.now().add(const Duration(seconds: 25));
    while (true) {
      var done = true;
      for (final s in services) {
        for (final o in services) {
          if (identical(s, o)) continue;
          final c = s.contacts[o.myRid];
          if (c == null) continue;
          if (c.pqPub == null && c.pqCandidate == null) done = false;
        }
      }
      if (done) {
        for (final s in services) {
          if ((await s.vault.db.query('outbox', limit: 1)).isNotEmpty) {
            done = false;
            break;
          }
        }
      }
      if (done && services.every((s) => !s.pqSendPending)) return;
      if (DateTime.now().isAfter(deadline)) {
        throw TimeoutException('the contacts never settled');
      }
      await Future<void>.delayed(const Duration(milliseconds: 30));
    }
  }

  List<String> texts(ChatService svc, String rid) => [
        for (final m in svc.messagesByChat[rid] ?? const [])
          if (m.kind == 'text' || m.kind == 'gtext') m.body,
      ];

  test(
    'a newly linked device receives the recent history',
    () async {
      final phoneId = await ZIdentity.generate();
      final phone = await makePrimary('phone', phoneId);
      final carol = await makePrimary('carol', await ZIdentity.generate());
      final dave = await makePrimary('dave', await ZIdentity.generate());
      await waitUntil(
        () =>
            phone.transport.isConnected &&
            carol.transport.isConnected &&
            dave.transport.isConnected,
        what: 'phone, carol and dave connected',
      );
      for (final (a, b) in [(phone, carol), (phone, dave), (carol, dave)]) {
        await a.addContactFromCode(await b.myContactCode());
        await b.addContactFromCode(await a.myContactCode());
      }
      await settled([phone, carol, dave]);

      // History BEFORE any device is linked: a direct thread both ways and a
      // group thread.
      for (var i = 0; i < 5; i++) {
        await phone.sendText(carol.myRid, 'phone $i');
        await carol.sendText(phone.myRid, 'carol $i');
      }
      await waitUntil(
        () =>
            texts(
              phone,
              carol.myRid,
            ).where((t) => t.startsWith('carol')).length ==
            5,
        what: "carol's five messages at the phone",
      );
      final gid = await phone.createGroup('Trip', [carol.myRid, dave.myRid]);
      await waitUntil(
        () => carol.groups.containsKey(gid),
        what: 'the group invite at carol',
      );
      await phone.sendGroupText(gid, 'group from phone');
      await carol.sendGroupText(gid, 'group from carol');
      await waitUntil(
        () => texts(phone, gid).contains('group from carol'),
        what: "carol's group message at the phone",
      );

      // Now link a laptop. It holds Carol (contacts ship with enrollment) but
      // not the group, which this device was never invited to.
      final account = await phone.accountIdentity();
      final laptopId = await ZIdentity.generate();
      final laptopCert = await account.signDeviceCert(
        deviceEdPub: laptopId.edPub,
        deviceXPub: laptopId.xPub,
        deviceId: 'laptop',
      );
      final laptop = await makeLinked(
        'laptop',
        laptopId,
        account,
        laptopCert,
        account.deviceCert,
      );
      await waitUntil(
        () => laptop.transport.isConnected,
        what: 'the laptop connected',
      );
      await laptop.addContactFromCode(await carol.myContactCode());
      await phone.addMyDevice(laptopCert); // triggers the history replay

      // The direct history lands, in order, both directions. Twelve items
      // here (ten direct, two group) and a batch holds a hundred, so the
      // replay is ONE envelope: this wait is the replay having landed, and
      // nothing of it can still be on its way to the assertions below.
      await waitUntil(
        () => texts(laptop, carol.myRid).length >= 10,
        what: 'the replayed direct history at the laptop',
      );
      final got = texts(laptop, carol.myRid);
      expect(got.where((t) => t.startsWith('phone')).toList(), [
        for (var i = 0; i < 5; i++) 'phone $i',
      ]);
      expect(got.where((t) => t.startsWith('carol')).toList(), [
        for (var i = 0; i < 5; i++) 'carol $i',
      ]);
      // Direction survived: the phone's own messages show as outgoing.
      final mine = laptop.messagesByChat[carol.myRid]!.where(
        (m) => m.body.startsWith('phone'),
      );
      expect(mine.every((m) => m.outgoing), isTrue);

      // The group thread was skipped (unknown here) rather than half-created.
      expect(laptop.messagesByChat[gid], isNull);
      expect(laptop.groups.containsKey(gid), isFalse);

      // A message that arrives live after linking is not doubled by the replay.
      await carol.sendText(phone.myRid, 'after link');
      await waitUntil(
        () => texts(laptop, carol.myRid).contains('after link'),
        what: "'after link' at the laptop",
      );
      // It can reach the laptop more than once — straight from Carol once she
      // holds v2, and mirrored by the phone — and every copy is the same
      // message id, which is what keeps it single. A late copy therefore
      // cannot move the two counts below unless de-duplication is broken;
      // what a margin buys is that the late copy has ARRIVED to be counted.
      // That margin was 500 ms after the first copy, a guess. It is now the
      // phone holding the message and the relay holding nothing anyone sent:
      // every copy handed over has been taken off and handled. One gap is
      // stated rather than hidden — a device acknowledges a message a few
      // awaits before it queues the mirror of it, so a quiet relay read
      // inside that gap counts one copy fewer, which can miss a doubling and
      // cannot invent one.
      await waitUntil(
        () => texts(phone, carol.myRid).contains('after link'),
        what: "'after link' at the phone",
      );
      // The outboxes are read BEFORE the relay: an envelope moving between the
      // two is then seen in one or the other, where the other order could
      // read the relay before it arrived and the outbox after it left.
      final quiet = DateTime.now().add(const Duration(seconds: 25));
      while (await anyOutboxPending([phone, carol, dave, laptop]) ||
          await relayUnacked() != 0) {
        if (DateTime.now().isAfter(quiet)) {
          throw TimeoutException(
            'condition not met: every copy of it taken off the relay',
          );
        }
        await Future<void>.delayed(const Duration(milliseconds: 30));
      }
      expect(
        texts(laptop, carol.myRid).where((t) => t == 'after link').length,
        1,
      );
      expect(texts(laptop, carol.myRid).length, 11);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}
