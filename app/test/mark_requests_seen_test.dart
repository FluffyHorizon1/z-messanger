// markRequestsSeen when the vault is going away.
//
// The Requests screen schedules the call from a post-frame callback and
// does not await it, so tear-down can close the database under the write.
//
//   1. a closed vault returns normally;
//   2. any other database error still throws.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart' show DatabaseException;
import 'package:z_protocol/z_protocol.dart';
import 'package:zapp/core/chat_service.dart';
import 'package:zapp/core/transport.dart';
import 'package:zapp/core/vault.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  HttpOverrides.global = null;

  final temps = <Directory>[];
  final services = <ChatService>[];

  tearDown(() async {
    for (final s in services) {
      // dispose throws if it is called twice, and a clock it stops can meet
      // a vault this test already closed. The assertions have already run.
      try {
        s.dispose();
      } catch (_) {}
      await s.transport.stop();
      if (s.vault.db.isOpen) await s.vault.db.close();
    }
    services.clear();
    for (final d in temps) {
      if (d.existsSync()) d.deleteSync(recursive: true);
    }
    temps.clear();
  });

  Future<ChatService> open() async {
    final dir = await Directory.systemTemp.createTemp('z_seen_');
    temps.add(dir);
    final vault = await Vault.open(rootOverride: dir);
    final me = await ZIdentity.generate();
    await vault.kvPut('identity', jsonEncode(me.toJson()));
    final svc = await ChatService.init(
      vault: vault,
      identity: me,
      displayName: 'Finn',
      transport: Transport(identity: me, serverUrl: 'ws://127.0.0.1:1'),
    );
    services.add(svc);
    return svc;
  }

  /// One pending request, so [ChatService.markRequestsSeen] has a row to write.
  Future<void> oneRequest(ChatService svc) async {
    final rick = await ZIdentity.generate();
    final creq = await ContactRequest.create(
      me: rick,
      toRid: 'intro-mailbox',
      displayName: 'Rick',
    );
    expect(
      await svc.addHandleRequest(
        creq,
        requesterRid: await rick.routingId(),
        handle: 'finn.42',
      ),
      isTrue,
    );
    expect(svc.debugRequestSeen(await rick.routingId()), isFalse);
  }

  test('1. a closed vault: markRequestsSeen returns', () async {
    final svc = await open();
    await oneRequest(svc);
    await svc.vault.db.close();
    await svc.markRequestsSeen();
  });

  test('2. a database error other than a closed vault still throws', () async {
    final svc = await open();
    await oneRequest(svc);
    // The write of the seen mark is an insert of `requests_meta`. Refuse
    // that insert alone, so the failure is a database error and not the
    // vault having been closed.
    await svc.vault.db.execute('''
      CREATE TRIGGER kv_refuse_requests_meta
      BEFORE INSERT ON kv
      WHEN NEW.k = 's:requests_meta'
      BEGIN
        SELECT RAISE(ABORT, 'requests_meta refused');
      END
    ''');
    Object? thrown;
    try {
      await svc.markRequestsSeen();
    } catch (e) {
      thrown = e;
    }
    expect(thrown, isA<DatabaseException>());
    expect(
      (thrown! as DatabaseException).isDatabaseClosedError(),
      isFalse,
      reason: 'a closed vault is the one error this call swallows: $thrown',
    );
    await svc.vault.db
        .execute('DROP TRIGGER IF EXISTS kv_refuse_requests_meta');
  });
}
