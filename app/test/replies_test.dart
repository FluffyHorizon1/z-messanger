// Replies (8.1). Two halves:
//
//  * the schema migration — a vault written by the pre-8.1 build (schema 1)
//    must open on this build with every message intact and the new columns
//    in place;
//  * the wire behaviour — a reply carries only the quoted message's id, so
//    what the recipient sees is their own stored copy, and an id that names
//    nothing in that conversation degrades to an unavailable quote instead of
//    reaching across chats.
@Tags(['integration'])
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';
import 'package:zapp/core/chat_service.dart';
import 'package:zapp/core/models.dart';
import 'package:zapp/core/transport.dart';
import 'package:zapp/core/vault.dart';
import 'package:z_protocol/z_protocol.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  HttpOverrides.global = null;

  group('schema migration', _migrationTests);
  group('over the wire', _wireTests);
  group('reactions', _reactionTests);
  group('edit, delete and forward', _editDeleteTests);
}

// ---------------------------------------------------------------------------
// A vault from the previous release opens, keeps its messages, and gains the
// 8.1 columns.
// ---------------------------------------------------------------------------
void _migrationTests() {
  test('a schema-1 vault upgrades in place without losing messages', () async {
    final dir = await Directory.systemTemp.createTemp('z_migrate');
    // Build the OLD database by hand: exactly the schema 1 of the shipped
    // build, with a couple of rows in it.
    sqfliteFfiInit();
    final old = await databaseFactoryFfi.openDatabase(
      '${dir.path}/z.db',
      options: OpenDatabaseOptions(
        version: 1,
        onCreate: (db, _) async {
          await db.execute('''
            CREATE TABLE messages(
              mid TEXT NOT NULL, rid TEXT NOT NULL, outgoing INTEGER NOT NULL,
              kind TEXT NOT NULL, enc_body TEXT NOT NULL, fid TEXT,
              ts_ms INTEGER NOT NULL, status INTEGER NOT NULL DEFAULT 0,
              expire_at_ms INTEGER NOT NULL DEFAULT 0,
              receipt_sent INTEGER NOT NULL DEFAULT 0,
              PRIMARY KEY (rid, mid))''');
          await db.execute(
            'CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT NOT NULL)',
          );
          await db.execute(
            '''
            CREATE TABLE contacts(rid TEXT PRIMARY KEY, enc_bundle TEXT NOT NULL,
              enc_name TEXT NOT NULL, ttl_seconds INTEGER NOT NULL DEFAULT 0,
              verified INTEGER NOT NULL DEFAULT 0, created_ms INTEGER NOT NULL)''',
          );
          await db.execute('''
            CREATE TABLE conversations(rid TEXT PRIMARY KEY,
              enc_state TEXT NOT NULL, updated_ms INTEGER NOT NULL)''');
          await db.execute('''
            CREATE TABLE files(fid TEXT PRIMARY KEY, rid TEXT NOT NULL,
              mid TEXT NOT NULL, enc_meta TEXT NOT NULL,
              complete INTEGER NOT NULL DEFAULT 0,
              got_chunks INTEGER NOT NULL DEFAULT 0,
              total_chunks INTEGER NOT NULL DEFAULT 0)''');
          await db.execute('''
            CREATE TABLE chunks(fid TEXT NOT NULL, idx INTEGER NOT NULL,
              payload TEXT NOT NULL, PRIMARY KEY (fid, idx))''');
          await db.execute('''
            CREATE TABLE outbox(seq INTEGER PRIMARY KEY AUTOINCREMENT,
              id TEXT NOT NULL, rid TEXT NOT NULL, payload TEXT NOT NULL,
              created_ms INTEGER NOT NULL)''');
          await db.execute('''
            CREATE TABLE inbox_dedupe(from_rid TEXT NOT NULL, mid TEXT NOT NULL,
              seen_ms INTEGER NOT NULL, PRIMARY KEY (from_rid, mid))''');
        },
      ),
    );
    for (var i = 0; i < 3; i++) {
      await old.insert('messages', {
        'mid': 'old$i',
        'rid': 'peer',
        'outgoing': i % 2,
        'kind': 'text',
        'enc_body': 'sealed-$i', // opaque here; the vault key is not involved
        'ts_ms': 1000 + i,
        'status': 1,
        'expire_at_ms': 0,
      });
    }
    expect(await old.getVersion(), 1);
    await old.close();

    // Open with the current build: onUpgrade runs.
    final vault = await Vault.open(rootOverride: dir);
    expect(await vault.db.getVersion(), Vault.schemaVersion);
    final rows = await vault.db.query(
      'messages',
      columns: ['mid', 'enc_body', 'reply_to'],
      orderBy: 'ts_ms',
    );
    expect(rows.length, 3, reason: 'no message lost in the migration');
    expect(rows.map((r) => r['mid']), ['old0', 'old1', 'old2']);
    expect(rows.first['enc_body'], 'sealed-0');
    expect(
      rows.every((r) => r['reply_to'] == null),
      isTrue,
      reason: 'pre-8.1 messages are simply not replies',
    );
    // The 8.1 columns and table are usable.
    await vault.db.update(
      'messages',
      {'reply_to': 'old0', 'edited_ms': 5},
      where: 'mid = ?',
      whereArgs: ['old2'],
    );
    await vault.db.insert('reactions', {
      'rid': 'peer',
      'mid': 'old0',
      'sender_rid': 'peer',
      'enc_emoji': 'sealed',
      'ts_ms': 1,
    });
    expect(
      (await vault.db.query(
        'messages',
        where: 'mid = ?',
        whereArgs: ['old2'],
      ))
          .first['reply_to'],
      'old0',
    );
    expect((await vault.db.query('reactions')).length, 1);
    await vault.db.close();

    // Re-opening an already-migrated vault is a no-op, not an error.
    final again = await Vault.open(rootOverride: dir);
    expect((await again.db.query('messages')).length, 3);
    await again.db.close();
    dir.deleteSync(recursive: true);
  });

  test('a fresh vault is created at the current schema', () async {
    final dir = await Directory.systemTemp.createTemp('z_fresh');
    final vault = await Vault.open(rootOverride: dir);
    expect(await vault.db.getVersion(), Vault.schemaVersion);
    await vault.db.insert('messages', {
      'mid': 'm1',
      'rid': 'r',
      'outgoing': 1,
      'kind': 'text',
      'enc_body': await vault.seal('hi'),
      'ts_ms': 1,
      'status': 1,
      'expire_at_ms': 0,
      'reply_to': null,
      'edited_ms': 0,
      'deleted': 0,
    });
    expect((await vault.db.query('messages')).length, 1);
    await vault.db.close();
    dir.deleteSync(recursive: true);
  });
}

// ---------------------------------------------------------------------------
// Two real clients through the real relay.
// ---------------------------------------------------------------------------
void _wireTests() {
  late Process relay;
  late int port;
  final temps = <Directory>[];
  final services = <ChatService>[];

  setUpAll(() async {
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

  Future<ChatService> makeClient(String name) async {
    final dir = await Directory.systemTemp.createTemp('z_reply_$name');
    temps.add(dir);
    final vault = await Vault.open(rootOverride: dir);
    final identity = await ZIdentity.generate();
    await vault.kvPut('identity', jsonEncode(identity.toJson()));
    final transport = Transport(
      identity: identity,
      serverUrl: 'ws://127.0.0.1:$port',
    );
    final svc = await ChatService.init(
      vault: vault,
      identity: identity,
      displayName: name,
      transport: transport,
    );
    services.add(svc);
    return svc;
  }

  Future<void> waitUntil(
    bool Function() cond, {
    Duration timeout = const Duration(seconds: 25),
  }) async {
    final deadline = DateTime.now().add(timeout);
    while (!cond()) {
      if (DateTime.now().isAfter(deadline)) {
        throw TimeoutException('condition not met');
      }
      await Future<void>.delayed(const Duration(milliseconds: 30));
    }
  }

  /// Wait for a freshly-added pair (or group) to have finished introducing
  /// themselves, instead of sleeping a second and hoping.
  ///
  /// What the second was covering: the contact requests crossing, the
  /// designated initiator's hello, and the 500 ms post-quantum send debounce
  /// — about two debounces' worth of work on a two-core box, which is why
  /// every test that copied the sleep also copied a `retry:`. None of those
  /// retries was ever added in response to a failure; each arrived in the
  /// same commit as the test it sits on. `pqSendPending` now covers a send
  /// for its whole life rather than only while it is scheduled, so this is
  /// the same wait made observable: every service quiet, and nobody holding
  /// an envelope they have not managed to hand over.
  Future<void> settled(List<ChatService> pair) async {
    final deadline = DateTime.now().add(const Duration(seconds: 25));
    while (true) {
      // A POSITIVE signal first. Quiescence alone is not enough and the
      // difference is not academic: between both sides handing their contact
      // requests to the relay and either of them processing one, every outbox
      // is empty and no timer exists, so a purely negative test would return
      // having waited for none of the things the second it replaced was
      // covering. Each side holding the other's post-quantum key — however it
      // got there, established or candidate (ADR 0021) — means the requests
      // crossed, the hello landed, a session exists and the exchange ran.
      var done = true;
      for (final s in pair) {
        for (final o in pair) {
          if (identical(s, o)) continue;
          // Only the pairs that actually added each other: a three-service
          // fixture where two members share a host but never meet must not
          // wait for a key those two will never exchange.
          final c = s.contacts[o.myRid];
          if (c == null) continue;
          if (c.pqPub == null && c.pqCandidate == null) done = false;
        }
      }
      // THEN quiescence, and in the right order: a send moves timer →
      // in-flight → outbox row, so the outbox is read last and the flag is
      // re-read after it. Sampling the flag first and never again let a send
      // scheduled during the reads slip through.
      if (done) {
        for (final s in pair) {
          if ((await s.vault.db.query('outbox', limit: 1)).isNotEmpty) {
            done = false;
            break;
          }
        }
      }
      if (done && pair.every((s) => !s.pqSendPending)) return;
      if (DateTime.now().isAfter(deadline)) {
        throw TimeoutException('the pair never settled');
      }
      await Future<void>.delayed(const Duration(milliseconds: 30));
    }
  }

  test(
    'a reply travels as an id and is quoted from the receiver\'s own copy',
    () async {
      final alice = await makeClient('alice');
      final bob = await makeClient('bob');
      await waitUntil(
        () => alice.transport.isConnected && bob.transport.isConnected,
      );
      await alice.addContactFromCode(await bob.myContactCode());
      await bob.addContactFromCode(await alice.myContactCode());
      await settled([alice, bob]);

      // Alice asks; Bob replies to that exact message.
      await alice.sendText(bob.myRid, 'are we still on for the hike?');
      await waitUntil(
        () => (bob.messagesByChat[alice.myRid] ?? []).any(
          (m) => m.body.contains('hike'),
        ),
      );
      final asked = bob.messagesByChat[alice.myRid]!.firstWhere(
        (m) => !m.outgoing,
      );
      await bob.sendText(alice.myRid, 'yes — 7am', replyTo: asked.mid);

      // Bob's own copy quotes the message he answered.
      final bobsReply = bob.messagesByChat[alice.myRid]!.firstWhere(
        (m) => m.outgoing,
      );
      expect(bobsReply.replyTo, asked.mid);
      expect(bobsReply.quote!.preview, contains('hike'));
      expect(bobsReply.quote!.outgoing, isFalse, reason: 'Alice wrote it');

      // Alice receives it: the quote is resolved from HER stored copy.
      await waitUntil(
        () => (alice.messagesByChat[bob.myRid] ?? []).any(
          (m) => m.body.contains('7am'),
        ),
      );
      final atAlice = alice.messagesByChat[bob.myRid]!.firstWhere(
        (m) => m.body.contains('7am'),
      );
      expect(atAlice.replyTo, asked.mid);
      expect(atAlice.quote, isNotNull);
      expect(atAlice.quote!.preview, contains('hike'));
      expect(
        atAlice.quote!.outgoing,
        isTrue,
        reason: 'Alice wrote the original',
      );

      // Nothing of the quoted text is stored on the reply row itself: the link
      // is an id, and the body is only the reply's own words.
      final rows = await alice.vault.db.query(
        'messages',
        columns: ['reply_to', 'enc_body'],
        where: 'rid = ? AND mid = ?',
        whereArgs: [bob.myRid, atAlice.mid],
      );
      expect(rows.first['reply_to'], asked.mid);
      expect((rows.first['enc_body'] as String).contains('hike'), isFalse);

      // Reloading from disk resolves the quote again.
      alice.messagesByChat.remove(bob.myRid);
      await alice.loadMessages(bob.myRid);
      expect(
        alice.messagesByChat[bob.myRid]!
            .firstWhere((m) => m.body.contains('7am'))
            .quote!
            .preview,
        contains('hike'),
      );
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  test(
    'a reply id from another chat or an unknown id degrades to no quote',
    () async {
      final me = await makeClient('me');
      final pal = await makeClient('pal');
      final other = await makeClient('other');
      await waitUntil(
        () =>
            me.transport.isConnected &&
            pal.transport.isConnected &&
            other.transport.isConnected,
      );
      for (final c in [pal, other]) {
        await me.addContactFromCode(await c.myContactCode());
        await c.addContactFromCode(await me.myContactCode());
      }
      await settled([me, pal, other]);

      // A message that exists, but in the OTHER conversation.
      await other.sendText(me.myRid, 'secret in another chat');
      await waitUntil(
        () => (me.messagesByChat[other.myRid] ?? []).any(
          (m) => m.body.contains('secret'),
        ),
      );
      final elsewhere = me.messagesByChat[other.myRid]!.first.mid;

      // Pal replies to it from a different conversation: the id must not
      // resolve, so nothing from the other chat can be surfaced (or probed).
      await pal.sendText(me.myRid, 'quoting across chats', replyTo: elsewhere);
      // …and to an id that exists nowhere at all.
      await pal.sendText(me.myRid, 'quoting thin air', replyTo: 'no-such-mid');
      await waitUntil(
        () =>
            (me.messagesByChat[pal.myRid] ?? [])
                .where((m) => !m.outgoing)
                .length >=
            2,
      );

      for (final body in ['across chats', 'thin air']) {
        final m = me.messagesByChat[pal.myRid]!.firstWhere(
          (m) => m.body.contains(body),
        );
        expect(m.quote, isNull, reason: '$body must not resolve');
        expect(m.replyTo, isNull, reason: 'an unusable link is not stored');
      }
      // The other conversation is untouched.
      expect(me.messagesByChat[other.myRid]!.length, 1);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  test('an oversized or malformed reply id is ignored', () async {
    final dir = await Directory.systemTemp.createTemp('z_reply_raw');
    temps.add(dir);
    // The protocol layer alone: a 'rt' that is not a plausible id is dropped
    // before it can reach a query.
    final long = 'x' * 65;
    expect(InnerMessage.text('m', 1, 'hi', replyTo: long).replyTo, isNull);
    expect(InnerMessage.text('m', 1, 'hi', replyTo: '').replyTo, isNull);
    expect(
      InnerMessage.fromBytes(
        Uint8List.fromList(
          utf8.encode('{"k":"text","mid":"m","ts":1,"body":"hi","rt":7}'),
        ),
      ).replyTo,
      isNull,
    );
    // A well-formed one survives the round trip.
    final bytes = InnerMessage.text('m', 1, 'hi', replyTo: 'abc').toBytes();
    expect(InnerMessage.fromBytes(bytes).replyTo, 'abc');
  });
}

// ---------------------------------------------------------------------------
// 8.1b reactions. A reaction is a badge on an existing message: one per
// sender, replaceable, withdrawable, scoped to its conversation, and it never
// becomes a message of its own.
// ---------------------------------------------------------------------------
void _reactionTests() {
  late Process relay;
  late int port;
  final temps = <Directory>[];
  final services = <ChatService>[];

  setUpAll(() async {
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
        // /metrics is token-gated (P1-14); the early-reaction tests read it.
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

  Future<int> metric(String name) async {
    final req = await HttpClient().getUrl(
      Uri.parse('http://127.0.0.1:$port/metrics'),
    );
    req.headers.set('authorization', 'Bearer z-apptest-metrics');
    final res = await req.close();
    final text = await res.transform(utf8.decoder).join();
    if (res.statusCode != 200) {
      throw StateError('/metrics answered HTTP ${res.statusCode}');
    }
    for (final line in const LineSplitter().convert(text)) {
      if (line.startsWith('$name ')) {
        return int.parse(line.substring(name.length + 1).trim());
      }
    }
    return -1;
  }

  Future<ChatService> makeClient(String name) async {
    final dir = await Directory.systemTemp.createTemp('z_react_$name');
    temps.add(dir);
    final vault = await Vault.open(rootOverride: dir);
    final identity = await ZIdentity.generate();
    await vault.kvPut('identity', jsonEncode(identity.toJson()));
    final transport = Transport(
      identity: identity,
      serverUrl: 'ws://127.0.0.1:$port',
    );
    final svc = await ChatService.init(
      vault: vault,
      identity: identity,
      displayName: name,
      transport: transport,
    );
    services.add(svc);
    return svc;
  }

  Future<void> waitUntil(
    FutureOr<bool> Function() cond, {
    Duration timeout = const Duration(seconds: 25),
    String? what,
  }) async {
    final deadline = DateTime.now().add(timeout);
    while (!await cond()) {
      if (DateTime.now().isAfter(deadline)) {
        throw TimeoutException(
          what == null ? 'condition not met' : 'condition not met: $what',
        );
      }
      await Future<void>.delayed(const Duration(milliseconds: 30));
    }
  }

  /// Wait for a freshly-added pair (or group) to have finished introducing
  /// themselves, instead of sleeping a second and hoping.
  ///
  /// What the second was covering: the contact requests crossing, the
  /// designated initiator's hello, and the 500 ms post-quantum send debounce
  /// — about two debounces' worth of work on a two-core box, which is why
  /// every test that copied the sleep also copied a `retry:`. None of those
  /// retries was ever added in response to a failure; each arrived in the
  /// same commit as the test it sits on. `pqSendPending` now covers a send
  /// for its whole life rather than only while it is scheduled, so this is
  /// the same wait made observable: every service quiet, and nobody holding
  /// an envelope they have not managed to hand over.
  Future<void> settled(List<ChatService> pair) async {
    final deadline = DateTime.now().add(const Duration(seconds: 25));
    while (true) {
      // A POSITIVE signal first. Quiescence alone is not enough and the
      // difference is not academic: between both sides handing their contact
      // requests to the relay and either of them processing one, every outbox
      // is empty and no timer exists, so a purely negative test would return
      // having waited for none of the things the second it replaced was
      // covering. Each side holding the other's post-quantum key — however it
      // got there, established or candidate (ADR 0021) — means the requests
      // crossed, the hello landed, a session exists and the exchange ran.
      var done = true;
      for (final s in pair) {
        for (final o in pair) {
          if (identical(s, o)) continue;
          // Only the pairs that actually added each other: a three-service
          // fixture where two members share a host but never meet must not
          // wait for a key those two will never exchange.
          final c = s.contacts[o.myRid];
          if (c == null) continue;
          if (c.pqPub == null && c.pqCandidate == null) done = false;
        }
      }
      // THEN quiescence, and in the right order: a send moves timer →
      // in-flight → outbox row, so the outbox is read last and the flag is
      // re-read after it. Sampling the flag first and never again let a send
      // scheduled during the reads slip through.
      if (done) {
        for (final s in pair) {
          if ((await s.vault.db.query('outbox', limit: 1)).isNotEmpty) {
            done = false;
            break;
          }
        }
      }
      if (done && pair.every((s) => !s.pqSendPending)) return;
      if (DateTime.now().isAfter(deadline)) {
        throw TimeoutException('the pair never settled');
      }
      await Future<void>.delayed(const Duration(milliseconds: 30));
    }
  }

  List<MessageReaction> reactionsOn(ChatService s, String rid, String mid) =>
      s.messagesByChat[rid]!.firstWhere((m) => m.mid == mid).reactions;

  /// The message with [body] that [s] holds in [thread], from memory.
  ChatMessage? findIn(ChatService s, String thread, String body) {
    for (final m in s.messagesByChat[thread] ?? const <ChatMessage>[]) {
      if (m.body == body) return m;
    }
    return null;
  }

  /// Each person's reaction to the message with [body] in [thread] as [s]
  /// holds it in memory: what an open chat shows.
  Map<String, String> onScreen(ChatService s, String thread, String body) => {
        for (final r in findIn(s, thread, body)!.reactions)
          r.senderRid: r.emoji,
      };

  /// The same for message [mid], read back from the vault as a chat screen
  /// opening reads it.
  Future<Map<String, String>> stored(
    ChatService s,
    String thread,
    String mid,
  ) async {
    final page = await s.loadMessages(thread);
    return {
      for (final r in page.firstWhere((m) => m.mid == mid).reactions)
        r.senderRid: r.emoji,
    };
  }

  /// The kind of the inner message an envelope from a contact carried.
  String? kindOf(DecryptResult dec) {
    try {
      return InnerMessage.fromBytes(dec.plaintext).kind;
    } catch (_) {
      return null;
    }
  }

  /// Shuts [s]'s door to [from], as linked_kinds_test 10 does: what [from]
  /// sends it waits there, while everything else reaches it as it comes.
  /// `waiting` is how much waits; `open` lets it in, in the order it came,
  /// and opens the door again.
  ({int Function() waiting, Future<void> Function() open}) shut(
    ChatService s,
    ChatService from,
  ) {
    final deliver = s.transport.onMessage!;
    final held = <(int, RelayInbound)>[];
    var seen = 0;
    s.transport.onMessage = (m) async {
      final n = seen++;
      final opened = m.from.isEmpty
          ? await SealedEnvelope.open(
              myXSeed: s.identity.xSeed,
              myXPub: s.identity.xPub,
              blob: m.payload,
            )
          : null;
      if ((opened?.fromRid ?? m.from) == from.myRid) {
        held.add((n, m));
      } else {
        deliver(m);
      }
    };
    return (
      waiting: () => held.length,
      open: () async {
        s.transport.onMessage = deliver;
        for (final (_, m) in [...held]..sort((x, y) => x.$1.compareTo(y.$1))) {
          await s.debugInbound(m);
        }
      },
    );
  }

  /// Everyone in [all] has sent all they had to, and the relay holds nothing
  /// but the [waiting] envelopes a shut door keeps: whatever else reached one
  /// of them has been taken there.
  Future<void> onlyHeld(
    List<ChatService> all,
    int Function() waiting, {
    required String what,
  }) async {
    var calm = 0;
    await waitUntil(
      () async {
        for (final s in all) {
          await s.flushOutbox();
          if ((await s.vault.db.query('outbox', limit: 1)).isNotEmpty ||
              (await s.vault.db.query('group_fanout', limit: 1)).isNotEmpty) {
            calm = 0;
            return false;
          }
        }
        if (await metric('z_queued_envelopes') != waiting()) {
          calm = 0;
          return false;
        }
        return ++calm >= 3;
      },
      timeout: const Duration(seconds: 90),
      what: what,
    );
  }

  /// A group [owner] makes of [members], each a contact of [owner] — the
  /// invite introduces them to one another — once every member holds it and
  /// nothing is in flight.
  Future<String> groupOf(ChatService owner, List<ChatService> members) async {
    final all = [owner, ...members];
    await waitUntil(
      () => all.every((s) => s.transport.isConnected),
      what: 'everyone connects',
    );
    for (final m in members) {
      await owner.addContactFromCode(await m.myContactCode());
      await m.addContactFromCode(await owner.myContactCode());
    }
    await settled(all);
    final gid = await owner.createGroup('Early', [
      for (final m in members) m.myRid,
    ]);
    await waitUntil(
      () => members.every((m) => m.groups.containsKey(gid)),
      timeout: const Duration(seconds: 60),
      what: 'the group reaches every member',
    );
    await onlyHeld(all, () => 0, what: 'the group has settled');
    return gid;
  }

  test(
    'a reaction rides to the peer, replaces, and withdraws',
    () async {
      final ann = await makeClient('ann');
      final ben = await makeClient('ben');
      await waitUntil(
        () => ann.transport.isConnected && ben.transport.isConnected,
      );
      await ann.addContactFromCode(await ben.myContactCode());
      await ben.addContactFromCode(await ann.myContactCode());
      await settled([ann, ben]);

      await ann.sendText(ben.myRid, 'shipping it today');
      await waitUntil(
        () => (ben.messagesByChat[ann.myRid] ?? []).any(
          (m) => m.body.contains('shipping'),
        ),
      );
      final mid = ben.messagesByChat[ann.myRid]!.first.mid;

      // Ben reacts; Ann sees it on her own copy of the message she sent.
      expect(await ben.toggleReaction(ann.myRid, mid, '👍'), '👍');
      expect(reactionsOn(ben, ann.myRid, mid).single.mine, isTrue);
      await waitUntil(() => reactionsOn(ann, ben.myRid, mid).isNotEmpty);
      var atAnn = reactionsOn(ann, ben.myRid, mid).single;
      expect(atAnn.emoji, '👍');
      expect(atAnn.mine, isFalse);
      expect(atAnn.senderRid, ben.myRid);

      // A reaction is not a message: no row, no unread, no thread of its own.
      final rows = await ann.vault.db.query(
        'messages',
        where: 'rid = ?',
        whereArgs: [ben.myRid],
      );
      expect(rows.length, 1, reason: 'still just the text message');
      expect(ann.unread[ben.myRid] ?? 0, 0);

      // A second reaction from the same sender REPLACES the first.
      expect(await ben.toggleReaction(ann.myRid, mid, '🙏'), '🙏');
      await waitUntil(
        () => reactionsOn(ann, ben.myRid, mid).single.emoji == '🙏',
      );
      expect(reactionsOn(ann, ben.myRid, mid).length, 1);

      // Reacting again with the same emoji withdraws it.
      expect(await ben.toggleReaction(ann.myRid, mid, '🙏'), '');
      expect(reactionsOn(ben, ann.myRid, mid), isEmpty);
      await waitUntil(() => reactionsOn(ann, ben.myRid, mid).isEmpty);

      // It survives a reload from disk.
      expect(await ben.toggleReaction(ann.myRid, mid, '❤️'), '❤️');
      await waitUntil(() => reactionsOn(ann, ben.myRid, mid).isNotEmpty);
      ann.messagesByChat.remove(ben.myRid);
      await ann.loadMessages(ben.myRid);
      expect(reactionsOn(ann, ben.myRid, mid).single.emoji, '❤️');

      // …and the emoji is sealed at rest.
      final stored = await ann.vault.db.query(
        'reactions',
        columns: ['enc_emoji'],
      );
      expect(stored.single['enc_emoji'].toString().contains('❤'), isFalse);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  test(
    'two members react in a group; each is kept separately',
    () async {
      final host = await makeClient('host');
      final m1 = await makeClient('m1');
      final m2 = await makeClient('m2');
      await waitUntil(
        () =>
            host.transport.isConnected &&
            m1.transport.isConnected &&
            m2.transport.isConnected,
      );
      for (final c in [m1, m2]) {
        await host.addContactFromCode(await c.myContactCode());
        await c.addContactFromCode(await host.myContactCode());
      }
      await settled([host, m1, m2]);
      final gid = await host.createGroup('Crew', [m1.myRid, m2.myRid]);
      await waitUntil(
        () => m1.groups.containsKey(gid) && m2.groups.containsKey(gid),
      );
      await host.sendGroupText(gid, 'launch at noon');
      await waitUntil(
        () =>
            (m1.messagesByChat[gid] ?? []).any(
              (m) => m.body.contains('launch'),
            ) &&
            (m2.messagesByChat[gid] ?? []).any(
              (m) => m.body.contains('launch'),
            ),
      );
      final mid = m1.messagesByChat[gid]!
          .firstWhere((m) => m.body.contains('launch'))
          .mid;

      await m1.toggleReaction(gid, mid, '🎉');
      await m2.toggleReaction(gid, mid, '👍');
      await waitUntil(() => reactionsOn(host, gid, mid).length == 2);
      final byRid = {
        for (final r in reactionsOn(host, gid, mid)) r.senderRid: r.emoji,
      };
      expect(byRid[m1.myRid], '🎉');
      expect(byRid[m2.myRid], '👍');
      // One member cannot clobber another's: m1 withdrawing leaves m2's.
      await m1.toggleReaction(gid, mid, '🎉');
      await waitUntil(() => reactionsOn(host, gid, mid).length == 1);
      expect(reactionsOn(host, gid, mid).single.senderRid, m2.myRid);
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test(
    'a reaction to an unknown or cross-chat message is dropped',
    () async {
      final me = await makeClient('rme');
      final pal = await makeClient('rpal');
      final other = await makeClient('rother');
      await waitUntil(
        () =>
            me.transport.isConnected &&
            pal.transport.isConnected &&
            other.transport.isConnected,
      );
      for (final c in [pal, other]) {
        await me.addContactFromCode(await c.myContactCode());
        await c.addContactFromCode(await me.myContactCode());
      }
      await settled([me, pal, other]);

      await other.sendText(me.myRid, 'in the other chat');
      await waitUntil(() => (me.messagesByChat[other.myRid] ?? []).isNotEmpty);
      final elsewhere = me.messagesByChat[other.myRid]!.first.mid;

      // Pal reacts to a message that lives in a different conversation, and to
      // one that does not exist at all. Neither may land.
      // A well-behaved client refuses to send these, so play the hostile peer
      // directly: the receiver's check is what must hold.
      for (final target in [elsewhere, 'no-such-mid']) {
        await pal.sendRawInner(
          me.myRid,
          InnerMessage.reaction(
            newMessageId(),
            DateTime.now().millisecondsSinceEpoch,
            target: target,
            emoji: '👍',
          ),
        );
      }
      await pal.sendText(me.myRid, 'ping'); // ordering barrier
      await waitUntil(
        () => (me.messagesByChat[pal.myRid] ?? []).any((m) => m.body == 'ping'),
      );
      expect(await me.vault.db.query('reactions'), isEmpty);
      // The other conversation is untouched.
      expect(reactionsOn(me, other.myRid, elsewhere), isEmpty);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  test('an oversized or control-laden emoji never reaches the vault', () {
    // Protocol level: the payload is rejected before any storage.
    expect(
      InnerMessage.reaction('m', 1, target: 't', emoji: 'x' * 33).reactionData,
      isNull,
    );
    expect(
      InnerMessage.reaction('m', 1, target: 't', emoji: 'a\nb').reactionData,
      isNull,
    );
    expect(
      InnerMessage.reaction('m', 1, target: '', emoji: '👍').reactionData,
      isNull,
    );
    final ok = InnerMessage.reaction('m', 1, target: 'tgt', emoji: '👍');
    expect(ok.reactionData!.target, 'tgt');
    expect(ok.reactionData!.emoji, '👍');
    // The withdrawal form is valid and carries an empty emoji.
    expect(
      InnerMessage.reaction(
        'm',
        1,
        target: 'tgt',
        emoji: '',
      ).reactionData!.emoji,
      '',
    );
  });

  // 30.3: a group message and a reaction to it reach a member on two
  // pairwise sessions, the author's and the reactor's, and nothing orders
  // the two. Until 2026-10-19 a reaction that came first was dropped, and
  // that member never saw it.
  test(
      'a reaction that reaches me before the group message it names counts '
      'when the message lands', () async {
    final ann = await makeClient('eann');
    final ben = await makeClient('eben');
    final cat = await makeClient('ecat');
    final all = [ann, ben, cat];
    final gid = await groupOf(ann, [ben, cat]);

    // Everything Ben sends Ann waits at her door, his group messages among
    // it, while what Cat says of them reaches her as it comes.
    final door = shut(ann, ben);
    await ben.sendGroupText(gid, 'cake at four');
    await ben.sendGroupText(gid, 'or five');
    await waitUntil(
      () =>
          findIn(cat, gid, 'cake at four') != null &&
          findIn(cat, gid, 'or five') != null,
      timeout: const Duration(seconds: 60),
      what: 'Cat holds both',
    );
    final four = findIn(cat, gid, 'cake at four')!.mid;
    final five = findIn(cat, gid, 'or five')!.mid;

    // Cat reacts to both, and takes the second back.
    var reached = 0;
    ann.debugOnDecrypted = (path, from, dec) {
      if (from == cat.myRid && kindOf(dec) == 'greact') reached++;
      return false;
    };
    expect(await cat.toggleReaction(gid, four, '🎂'), '🎂');
    expect(await cat.toggleReaction(gid, five, '👍'), '👍');
    expect(
      await cat.toggleReaction(gid, five, '👍'),
      '',
      reason: 'reacting again with the same emoji takes it back',
    );
    await waitUntil(
      () => reached >= 3,
      timeout: const Duration(seconds: 60),
      what: "Cat's three reactions reach Ann",
    );
    await onlyHeld(
      all,
      door.waiting,
      what: 'only what Ben sent Ann waits at the relay',
    );
    ann.debugOnDecrypted = null;
    expect(
      findIn(ann, gid, 'cake at four'),
      isNull,
      reason: 'Ann holds neither message yet',
    );

    // Ben's messages land, and each takes what Cat said of it first.
    await door.open();
    expect(
      onScreen(ann, gid, 'cake at four'),
      {cat.myRid: '🎂'},
      reason: "Cat's reaction, which came before the message",
    );
    expect(
      onScreen(ann, gid, 'or five'),
      isEmpty,
      reason: 'the latest reaction held from Cat was her taking it back',
    );
    expect(await stored(ann, gid, four), {cat.myRid: '🎂'});
    expect(await stored(ann, gid, five), isEmpty);
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
    'a reaction held for a message counts only as it would have on '
    'arrival: not from someone no longer in the group, nor in another chat',
    () async {
      final ann = await makeClient('hann');
      final ben = await makeClient('hben');
      final cat = await makeClient('hcat');
      final dan = await makeClient('hdan');
      final all = [ann, ben, cat, dan];
      final gid = await groupOf(ann, [ben, cat, dan]);

      final door = shut(ann, ben);
      await ben.sendGroupText(gid, 'Friday?');
      await waitUntil(
        () =>
            findIn(cat, gid, 'Friday?') != null &&
            findIn(dan, gid, 'Friday?') != null,
        timeout: const Duration(seconds: 60),
        what: 'Cat and Dan hold it',
      );
      final x = findIn(cat, gid, 'Friday?')!.mid;

      // Cat and Dan answer it before Ann holds it.
      var reached = 0;
      ann.debugOnDecrypted = (path, from, dec) {
        if ((from == cat.myRid || from == dan.myRid) &&
            kindOf(dec) == 'greact') {
          reached++;
        }
        return false;
      };
      await cat.toggleReaction(gid, x, '✋');
      await dan.toggleReaction(gid, x, '✋');
      await waitUntil(
        () => reached >= 2,
        timeout: const Duration(seconds: 60),
        what: 'both reactions reach Ann',
      );
      await onlyHeld(
        all,
        door.waiting,
        what: 'only what Ben sent Ann waits at the relay',
      );
      ann.debugOnDecrypted = null;

      // A message of Cat's to Ann in their own chat, under the same id — a
      // client that chose its id badly, or on purpose. It lands, and takes
      // nothing that waits for the group's message (§6.4: an id names nothing
      // outside its conversation).
      await cat.sendRawInner(
        ann.myRid,
        InnerMessage.text(x, DateTime.now().millisecondsSinceEpoch, 'not it'),
      );
      await waitUntil(
        () => findIn(ann, cat.myRid, 'not it') != null,
        timeout: const Duration(seconds: 60),
        what: "Cat's message reaches Ann",
      );
      await onlyHeld(
        all,
        door.waiting,
        what: "Ann has taken Cat's message, and still waits for Ben's",
      );
      expect(findIn(ann, cat.myRid, 'not it')!.mid, x);
      expect(
        onScreen(ann, cat.myRid, 'not it'),
        isEmpty,
        reason: "a reaction held for the group's message lands in no other "
            'chat',
      );

      // Ann takes Dan out of the group while his reaction still waits.
      await ann.removeGroupMember(gid, dan.myRid);
      expect(ann.groups[gid]!.memberRids, isNot(contains(dan.myRid)));

      await door.open();
      expect(
        onScreen(ann, gid, 'Friday?'),
        {cat.myRid: '✋'},
        reason: "Cat's counts; Dan's does not, for he is no longer in the "
            'group',
      );
      expect(onScreen(ann, cat.myRid, 'not it'), isEmpty);
      expect(await stored(ann, gid, x), {cat.myRid: '✋'});
      expect(await stored(ann, cat.myRid, x), isEmpty);
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );
}

// ---------------------------------------------------------------------------
// 8.1c edit / delete-for-everyone / forward. The security property is
// authorship: a peer may only change what it wrote, and in a group — where
// fan-out means anyone can address anyone — that has to be enforced against
// the recorded sender, not against who happens to be asking.
// ---------------------------------------------------------------------------
void _editDeleteTests() {
  late Process relay;
  late int port;
  final temps = <Directory>[];
  final services = <ChatService>[];

  setUpAll(() async {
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

  Future<ChatService> makeClient(String name) async {
    final dir = await Directory.systemTemp.createTemp('z_ed_$name');
    temps.add(dir);
    final vault = await Vault.open(rootOverride: dir);
    final identity = await ZIdentity.generate();
    await vault.kvPut('identity', jsonEncode(identity.toJson()));
    final transport = Transport(
      identity: identity,
      serverUrl: 'ws://127.0.0.1:$port',
    );
    final svc = await ChatService.init(
      vault: vault,
      identity: identity,
      displayName: name,
      transport: transport,
    );
    services.add(svc);
    return svc;
  }

  Future<void> waitUntil(
    bool Function() cond, {
    Duration timeout = const Duration(seconds: 25),
  }) async {
    final deadline = DateTime.now().add(timeout);
    while (!cond()) {
      if (DateTime.now().isAfter(deadline)) {
        throw TimeoutException('condition not met');
      }
      await Future<void>.delayed(const Duration(milliseconds: 30));
    }
  }

  /// Wait for a freshly-added pair (or group) to have finished introducing
  /// themselves, instead of sleeping a second and hoping.
  ///
  /// What the second was covering: the contact requests crossing, the
  /// designated initiator's hello, and the 500 ms post-quantum send debounce
  /// — about two debounces' worth of work on a two-core box, which is why
  /// every test that copied the sleep also copied a `retry:`. None of those
  /// retries was ever added in response to a failure; each arrived in the
  /// same commit as the test it sits on. `pqSendPending` now covers a send
  /// for its whole life rather than only while it is scheduled, so this is
  /// the same wait made observable: every service quiet, and nobody holding
  /// an envelope they have not managed to hand over.
  Future<void> settled(List<ChatService> pair) async {
    final deadline = DateTime.now().add(const Duration(seconds: 25));
    while (true) {
      // A POSITIVE signal first. Quiescence alone is not enough and the
      // difference is not academic: between both sides handing their contact
      // requests to the relay and either of them processing one, every outbox
      // is empty and no timer exists, so a purely negative test would return
      // having waited for none of the things the second it replaced was
      // covering. Each side holding the other's post-quantum key — however it
      // got there, established or candidate (ADR 0021) — means the requests
      // crossed, the hello landed, a session exists and the exchange ran.
      var done = true;
      for (final s in pair) {
        for (final o in pair) {
          if (identical(s, o)) continue;
          // Only the pairs that actually added each other: a three-service
          // fixture where two members share a host but never meet must not
          // wait for a key those two will never exchange.
          final c = s.contacts[o.myRid];
          if (c == null) continue;
          if (c.pqPub == null && c.pqCandidate == null) done = false;
        }
      }
      // THEN quiescence, and in the right order: a send moves timer →
      // in-flight → outbox row, so the outbox is read last and the flag is
      // re-read after it. Sampling the flag first and never again let a send
      // scheduled during the reads slip through.
      if (done) {
        for (final s in pair) {
          if ((await s.vault.db.query('outbox', limit: 1)).isNotEmpty) {
            done = false;
            break;
          }
        }
      }
      if (done && pair.every((s) => !s.pqSendPending)) return;
      if (DateTime.now().isAfter(deadline)) {
        throw TimeoutException('the pair never settled');
      }
      await Future<void>.delayed(const Duration(milliseconds: 30));
    }
  }

  ChatMessage msgOf(ChatService s, String rid, String mid) =>
      s.messagesByChat[rid]!.firstWhere((m) => m.mid == mid);

  test(
    'an edit reaches the peer, is marked, and keeps its place',
    () async {
      final ed = await makeClient('ed');
      final flo = await makeClient('flo');
      await waitUntil(
        () => ed.transport.isConnected && flo.transport.isConnected,
      );
      await ed.addContactFromCode(await flo.myContactCode());
      await flo.addContactFromCode(await ed.myContactCode());
      await settled([ed, flo]);

      await ed.sendText(flo.myRid, 'see you at 6');
      await ed.sendText(flo.myRid, 'bring the tickets');
      await waitUntil(() => (flo.messagesByChat[ed.myRid] ?? []).length >= 2);
      final first = flo.messagesByChat[ed.myRid]!.first;
      final originalTs = first.ts;

      expect(
        await ed.editMessage(flo.myRid, first.mid, 'see you at 7'),
        isTrue,
      );
      await waitUntil(() => msgOf(flo, ed.myRid, first.mid).body.endsWith('7'));
      final atFlo = msgOf(flo, ed.myRid, first.mid);
      expect(atFlo.editedMs, greaterThan(0), reason: 'an edit is never silent');
      expect(atFlo.ts, originalTs, reason: 'editing must not reorder');
      expect(flo.messagesByChat[ed.myRid]!.first.mid, first.mid);
      // The old text is gone from disk, not merely hidden.
      final rows = await flo.vault.db.query(
        'messages',
        columns: ['enc_body'],
        where: 'mid = ?',
        whereArgs: [first.mid],
      );
      expect(
        await flo.vault.unseal(rows.first['enc_body'] as String),
        'see you at 7',
      );

      // Flo cannot edit Ed's message, however she asks.
      await flo.sendRawInner(
        ed.myRid,
        InnerMessage.edit(
          newMessageId(),
          DateTime.now().millisecondsSinceEpoch,
          target: first.mid,
          body: 'I never said this',
        ),
      );
      await flo.sendText(ed.myRid, 'barrier');
      await waitUntil(
        () => (ed.messagesByChat[flo.myRid] ?? []).any(
          (m) => m.body == 'barrier',
        ),
      );
      expect(msgOf(ed, flo.myRid, first.mid).body, 'see you at 7');
      expect(msgOf(ed, flo.myRid, first.mid).editedMs, greaterThan(0));
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  test(
    'delete for everyone tombstones on both sides and takes the blob',
    () async {
      final gus = await makeClient('gus');
      final hal = await makeClient('hal');
      await waitUntil(
        () => gus.transport.isConnected && hal.transport.isConnected,
      );
      await gus.addContactFromCode(await hal.myContactCode());
      await hal.addContactFromCode(await gus.myContactCode());
      await settled([gus, hal]);

      await gus.sendText(hal.myRid, 'oops wrong chat');
      await gus.sendFile(
        hal.myRid,
        'private.pdf',
        Uint8List.fromList(List<int>.filled(2048, 7)),
        'application/pdf',
      );
      await waitUntil(() => (hal.messagesByChat[gus.myRid] ?? []).length >= 2);
      final textMid = hal.messagesByChat[gus.myRid]!
          .firstWhere((m) => m.kind == 'text')
          .mid;
      final fileMsg = hal.messagesByChat[gus.myRid]!.firstWhere(
        (m) => m.kind == 'file',
      );
      await waitUntil(
        () => msgOf(hal, gus.myRid, fileMsg.mid).file?.complete == true,
      );

      await gus.deleteForEveryone(hal.myRid, [textMid, fileMsg.mid]);
      await waitUntil(() => msgOf(hal, gus.myRid, textMid).deleted);
      await waitUntil(() => msgOf(hal, gus.myRid, fileMsg.mid).deleted);

      // Tombstone, not a hole: the row stays so the conversation keeps shape.
      expect(hal.messagesByChat[gus.myRid]!.length, 2);
      expect(msgOf(hal, gus.myRid, textMid).body, isEmpty);
      // Body and attachment are actually gone from disk.
      final rows = await hal.vault.db.query(
        'messages',
        columns: ['enc_body', 'fid'],
        where: 'mid = ?',
        whereArgs: [textMid],
      );
      expect(await hal.vault.unseal(rows.first['enc_body'] as String), '');
      expect(await hal.vault.db.query('files'), isEmpty);
      expect(await hal.vault.db.query('chunks'), isEmpty);
      expect(
        File('${hal.vault.filesDir.path}/${fileMsg.fid}.bin').existsSync(),
        isFalse,
      );
      // The sender's own copy is a tombstone too.
      expect(msgOf(gus, hal.myRid, textMid).deleted, isTrue);

      // Hal cannot delete Gus's remaining messages by asking.
      await gus.sendText(hal.myRid, 'still here');
      await waitUntil(
        () => (hal.messagesByChat[gus.myRid] ?? []).any(
          (m) => m.body == 'still here',
        ),
      );
      final survivor = hal.messagesByChat[gus.myRid]!
          .firstWhere((m) => m.body == 'still here')
          .mid;
      await hal.sendRawInner(
        gus.myRid,
        InnerMessage.deleteForEveryone(
          newMessageId(),
          DateTime.now().millisecondsSinceEpoch,
          targets: [survivor],
        ),
      );
      await hal.sendText(gus.myRid, 'barrier');
      await waitUntil(
        () => (gus.messagesByChat[hal.myRid] ?? []).any(
          (m) => m.body == 'barrier',
        ),
      );
      expect(
        msgOf(gus, hal.myRid, survivor).deleted,
        isFalse,
        reason: 'only the author may delete for everyone',
      );
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  test(
    'a group member cannot edit or delete a neighbour\'s message',
    () async {
      final owner = await makeClient('owner');
      final rogue = await makeClient('rogue');
      final bystander = await makeClient('bystander');
      await waitUntil(
        () =>
            owner.transport.isConnected &&
            rogue.transport.isConnected &&
            bystander.transport.isConnected,
      );
      for (final c in [rogue, bystander]) {
        await owner.addContactFromCode(await c.myContactCode());
        await c.addContactFromCode(await owner.myContactCode());
      }
      // The two members also know each other, so the rogue can address the
      // bystander directly — exactly the position a group member is in.
      await rogue.addContactFromCode(await bystander.myContactCode());
      await bystander.addContactFromCode(await rogue.myContactCode());
      await settled([rogue, bystander]);

      final gid = await owner.createGroup('Board', [
        rogue.myRid,
        bystander.myRid,
      ]);
      await waitUntil(
        () =>
            rogue.groups.containsKey(gid) && bystander.groups.containsKey(gid),
      );
      await owner.sendGroupText(gid, 'the vote is on Thursday');
      await waitUntil(
        () => (bystander.messagesByChat[gid] ?? []).any(
          (m) => m.body.contains('Thursday'),
        ),
      );
      final target = bystander.messagesByChat[gid]!
          .firstWhere((m) => m.body.contains('Thursday'))
          .mid;

      // The rogue is a legitimate member of this group, and sends the
      // bystander a gedit and a gdel naming the OWNER's message.
      await rogue.sendRawInner(
        bystander.myRid,
        InnerMessage.edit(
          newMessageId(),
          DateTime.now().millisecondsSinceEpoch,
          target: target,
          body: 'the vote is cancelled',
          gid: gid,
        ),
      );
      await rogue.sendRawInner(
        bystander.myRid,
        InnerMessage.deleteForEveryone(
          newMessageId(),
          DateTime.now().millisecondsSinceEpoch,
          targets: [target],
          gid: gid,
        ),
      );
      await rogue.sendGroupText(gid, 'barrier');
      await waitUntil(
        () => (bystander.messagesByChat[gid] ?? []).any(
          (m) => m.body == 'barrier',
        ),
      );

      final still = msgOf(bystander, gid, target);
      expect(
        still.body,
        contains('Thursday'),
        reason: 'a member may not rewrite another member\'s message',
      );
      expect(still.editedMs, 0);
      expect(
        still.deleted,
        isFalse,
        reason: 'a member may not delete another member\'s message',
      );

      // The owner CAN edit and delete their own, over the same channel.
      expect(
        await owner.editMessage(gid, target, 'the vote moved to Friday'),
        isTrue,
      );
      await waitUntil(
        () => msgOf(bystander, gid, target).body.contains('Friday'),
      );
      await owner.deleteForEveryone(gid, [target]);
      await waitUntil(() => msgOf(bystander, gid, target).deleted);
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test(
    'forwarding sends a new message marked as forwarded',
    () async {
      final ida = await makeClient('ida');
      final jon = await makeClient('jon');
      final kim = await makeClient('kim');
      await waitUntil(
        () =>
            ida.transport.isConnected &&
            jon.transport.isConnected &&
            kim.transport.isConnected,
      );
      for (final c in [jon, kim]) {
        await ida.addContactFromCode(await c.myContactCode());
        await c.addContactFromCode(await ida.myContactCode());
      }
      await settled([ida, jon, kim]);

      await jon.sendText(ida.myRid, 'the venue changed to the old mill');
      await waitUntil(() => (ida.messagesByChat[jon.myRid] ?? []).isNotEmpty);
      final received = ida.messagesByChat[jon.myRid]!.first;

      await ida.forwardMessage(jon.myRid, received.mid, kim.myRid);
      await waitUntil(() => (kim.messagesByChat[ida.myRid] ?? []).isNotEmpty);
      final atKim = kim.messagesByChat[ida.myRid]!.first;
      expect(atKim.body, contains('old mill'));
      expect(atKim.forwarded, isTrue);
      // A NEW message, not a replay of Jon's: different id, and it is from Ida.
      expect(atKim.mid, isNot(received.mid));
      expect(atKim.outgoing, isFalse);
      // Ida's own copy is marked too, and survives a reload.
      expect(ida.messagesByChat[kim.myRid]!.single.forwarded, isTrue);
      ida.messagesByChat.remove(kim.myRid);
      await ida.loadMessages(kim.myRid);
      expect(ida.messagesByChat[kim.myRid]!.single.forwarded, isTrue);
      // Nothing about Jon travels with it: the marker is a flag, not provenance.
      expect(atKim.senderName, isNull);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}
