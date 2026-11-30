import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';
import 'package:z_protocol/z_protocol.dart' as zp;

/// The encrypted local vault.
///
/// - A random 256-bit master key lives in the OS keystore (Android Keystore,
///   macOS Keychain, Windows credential store, Linux Secret Service). If the
///   platform keystore is unavailable (e.g. a Linux box with no keyring),
///   the key falls back to a 0600 file next to the database and the UI shows
///   a warning so the user knows.
/// - Every sensitive value (message bodies, names, contact bundles, session
///   state, file metadata) is encrypted cell-by-cell with XChaCha20-Poly1305
///   under the master key before it touches SQLite.
/// - Attachments are stored as separate blobs, each sealed with its own
///   random key, which is itself stored only inside an encrypted cell.
/// - Nothing is ever uploaded anywhere: this vault IS the message store.
/// - With a passphrase set, the master key is wrapped under
///   HKDF(deviceSecret || Argon2id(passphrase)). Biometric unlock (7.8) keeps
///   that Argon2id output — never the passphrase — in the OS keystore and
///   feeds it back through [Vault.open]`(passKey:)` after the OS prompt.
///
/// Thrown by [Vault.open] when the vault is passphrase-protected and no
/// passphrase (or the wrong one) was supplied.
class VaultLockedException implements Exception {
  @override
  String toString() => 'VaultLockedException: a passphrase is required';
}

class WrongPassphraseException implements Exception {
  @override
  String toString() => 'WrongPassphraseException: incorrect passphrase';
}

/// Thrown by [Vault.open] for a database a NEWER build wrote: its schema is
/// past [Vault.schemaVersion]. Nothing has been changed — the version stays
/// what it was, so the newer build opens it as it left it.
///
/// It used to open. SQLite's version is one number, and opening at a lower
/// one sets it there (sqflite's rule when no downgrade handler is given),
/// with every table and column the newer build added still in place; that
/// build's next start then ran its migrations again over columns that
/// already existed, failed on the first, and failed the same way at every
/// start after — a vault that could no longer be opened by any build.
class VaultTooNewException implements Exception {
  final int found;
  final int supported;
  const VaultTooNewException(this.found, this.supported);
  @override
  String toString() => 'VaultTooNewException: this data was saved by a newer '
      'version of Z (schema $found; this build reads up to $supported). '
      'Update Z to open it — nothing has been changed.';
}

/// Result of [Vault.inspect]: whether a vault exists and whether opening it
/// needs the user's passphrase.
class VaultStatus {
  final bool exists;
  final bool requiresPassphrase;
  const VaultStatus({required this.exists, required this.requiresPassphrase});
}

class Vault {
  final Database db;
  final Directory root;
  final Directory filesDir;
  final SecretKey _masterKey;
  final Uint8List
      _masterKeyBytes; // kept so we can re-wrap on passphrase change
  final Uint8List _deviceSecret;
  final bool usedFallbackKeyStore;
  bool _hasPassphrase;

  static final _aead = Xchacha20.poly1305Aead();

  // Argon2id params (OWASP-ish): 19 MiB, t=2, p=1 — matches the .zid backup.
  static Argon2id _kdf() => Argon2id(
        memory: 19 * 1024,
        parallelism: 1,
        iterations: 2,
        hashLength: 32,
      );

  Vault._(
    this.db,
    this.root,
    this.filesDir,
    this._masterKey,
    this._masterKeyBytes,
    this._deviceSecret,
    this.usedFallbackKeyStore,
    this._hasPassphrase,
  );

  bool get hasPassphrase => _hasPassphrase;

  /// The SQL function the outbox's queued payload is measured with (48.3,
  /// the group fan-out's staging bound): `octet_length`, which takes a row's
  /// length from its record header without reading the payload, where this
  /// SQLite has it (3.43 and later; the app bundles 3.52), and `length`
  /// where it does not. Every payload is ASCII, so the two agree. Looked
  /// for once, when the vault opens.
  String get outboxLengthFunction => _outboxLengthFunction;
  String _outboxLengthFunction = 'length';

  /// Test seam: the function [open] looks for as [outboxLengthFunction]'s
  /// first choice. A test names one no SQLite has to open a vault as on a
  /// SQLite without `octet_length`. Nothing in the app sets it.
  @visibleForTesting
  static String debugOctetLengthName = 'octet_length';

  static Future<String> _lengthFunctionOf(Database db) async {
    final name = debugOctetLengthName;
    try {
      await db.rawQuery("SELECT $name('z')");
      return name;
    } catch (_) {
      return 'length';
    }
  }

  /// Database schema version.
  ///
  /// 1 — the original store.
  /// 2 — message interactions (8.1): reply/edit/delete columns on `messages`
  ///     and the `reactions` table.
  /// 3 — 8.1c: `forwarded`, which needs a column of its own — a 1:1 text
  ///     row's sealed body is the bare message, with no envelope to put a
  ///     flag in, and inventing one would misparse ordinary text.
  static const int schemaVersion = 13;

  // Message ids are already stored in the clear (they are the primary key),
  // so `reply_to` — a mid within the same chat — reveals nothing the row
  // layout does not. Bodies and reaction emoji stay sealed.
  static const String _v2MessageColumns = '''
              reply_to TEXT,
              edited_ms INTEGER NOT NULL DEFAULT 0,
              deleted INTEGER NOT NULL DEFAULT 0,
              forwarded INTEGER NOT NULL DEFAULT 0''';

  static const String _createReactions = '''
            CREATE TABLE reactions(
              rid TEXT NOT NULL,
              mid TEXT NOT NULL,
              sender_rid TEXT NOT NULL,
              enc_emoji TEXT NOT NULL,
              ts_ms INTEGER NOT NULL,
              PRIMARY KEY (rid, mid, sender_rid)
            )''';

  /// A vault a newer build wrote: refused, and left exactly as it was.
  ///
  /// Throwing here rolls back the transaction sqflite opens the database in,
  /// so the version is not lowered; the open fails, sqflite closes the
  /// database, and the caller is told why (`VaultTooNewException`). Without
  /// a handler sqflite lowers the version and changes nothing else — see
  /// [VaultTooNewException] for what that used to cost.
  static Future<void> _refuseDowngrade(Database db, int from, int to) async =>
      throw VaultTooNewException(from, to);

  /// Adds [column] (`name TYPE ...`) to [table] unless it is already there.
  ///
  /// A vault can reach a migration with the column present: a build older
  /// than [_refuseDowngrade] opened it, set the version back and left the
  /// newer build's columns in place, so the step that added a column runs a
  /// second time. `ALTER TABLE ... ADD COLUMN` on an existing column throws,
  /// and threw at every start after (the 2026-10-03 analysis, reproduced in
  /// `restore_truth_test.dart` 8). Every step is therefore idempotent.
  static Future<bool> _addColumn(
    Database db,
    String table,
    String column,
  ) async {
    final name = column.split(' ').first;
    final have = await db.rawQuery('PRAGMA table_info($table)');
    if (have.any((r) => r['name'] == name)) return false;
    await db.execute('ALTER TABLE $table ADD COLUMN $column');
    return true;
  }

  /// [create] — a `CREATE TABLE name(...)` statement — unless the table
  /// exists; idempotent for the same reason as [_addColumn].
  static Future<void> _createTable(Database db, String create) => db.execute(
        create.replaceFirst('CREATE TABLE ', 'CREATE TABLE IF NOT EXISTS '),
      );

  /// Schema migrations. Each step is additive (new nullable/defaulted columns
  /// and new tables) so an interrupted upgrade cannot lose messages — and
  /// idempotent, so a step that meets what it adds already there (a vault an
  /// older build set back, see [_addColumn]) does nothing rather than fail.
  /// A vault written by a newer build is refused, not read: [_refuseDowngrade].
  static Future<void> _migrate(Database db, int from, int to) async {
    if (from < 2) {
      for (final column in const [
        'reply_to TEXT',
        'edited_ms INTEGER NOT NULL DEFAULT 0',
        'deleted INTEGER NOT NULL DEFAULT 0',
      ]) {
        await _addColumn(db, 'messages', column);
      }
      await _createTable(db, _createReactions);
    }
    if (from < 3) {
      await _addColumn(db, 'messages', 'forwarded INTEGER NOT NULL DEFAULT 0');
    }
    if (from < 4) {
      // v3 identity (§18). Two columns, both nullable, both meaning "not
      // known yet" when absent:
      //   pq_commit  — the 32-byte commitment from a scanned zc3. code
      //   enc_pq_pub — the ML-DSA key that arrived in-band and matched it
      // A contact with a commitment but no key is pendingPostQuantum; with
      // neither, classical. The pair is what decides which safety number is
      // shown, so neither may be inferred from the other.
      for (final column in const ['pq_commit TEXT', 'enc_pq_pub TEXT']) {
        await _addColumn(db, 'contacts', column);
      }
    }
    if (from < 5) {
      // 13.3. Two more nullable columns on contacts:
      //   verified_sn  — the safety number the user actually compared, so a
      //                  number that has since MOVED can be told apart from
      //                  one that has not. `verified` alone cannot: it says
      //                  a number was checked, not which.
      //   pq_mismatch  — a post-quantum key arrived and did not match the
      //                  commitment. Refusal is durable state; without it
      //                  the warning is re-announced on every retry and the
      //                  contact screen has nothing to show at all.
      // An existing verified contact has no recorded number; ChatService
      // backfills the classical one on first load, since that is what every
      // earlier build showed. See `_backfillVerifiedSn`.
      for (final column in const ['verified_sn TEXT', 'pq_mismatch INTEGER']) {
        await _addColumn(db, 'contacts', column);
      }
    }
    if (from < 6) {
      // 13.6 (§18.7). A contact code describes the DEVICE showing it; a code
      // that also names the ACCOUNT carries these two, together:
      //   acct_ed   — the account's Ed25519 key, what a human confirms
      //   dev_cert  — that account's certificate for the scanned device
      // Absent on every contact added before §18.7, which means the device is
      // the account (§3.5) — the reading that was already implied, so no
      // safety number moves and no device list stops verifying.
      for (final column in const ['acct_ed TEXT', 'dev_cert TEXT']) {
        await _addColumn(db, 'contacts', column);
      }
    }
    if (from < 7) {
      // 13.7: which of MY OWN devices added this contact, when it was not
      // this one. Null — the value for every existing row — means the user
      // added it here, which is what was true of all of them.
      await _addColumn(db, 'contacts', 'added_by TEXT');
    }
    if (from < 8) {
      // 15.3: the group fan-out queue. A group message costs one ratchet
      // encryption per recipient, and the sender used to perform all of them
      // before returning — a fifty-member send blocked the composer for over
      // a second. It is now recorded here first and worked off in the
      // background, which also means a fan-out that does not finish is
      // resumed rather than silently abandoned.
      await _createTable(db, _createGroupFanout);
    }
    if (from < 9) {
      // 15.3: the ratchet's cache of out-of-order message keys moves out of
      // `enc_state` into its own cell. It is receive-side state — sending
      // never reads it — and at its 1536-entry cap it cost about 20 ms per
      // recipient per message to encode and seal on every SEND, roughly
      // doubling a group send.
      //
      // No data migration: a row written before this keeps its cache inside
      // `enc_state`, which still loads, and the next receive writes it here.
      // Nothing is lost in between, because the old location is still read.
      await _addColumn(db, 'conversations', 'enc_skipped TEXT');
    }
    if (from < 10) {
      // 17-review: the relay envelope id stops being the message id.
      //
      // A group send is one InnerMessage fanned to N members, and the outbox
      // row carried the inner `mid` as its id — so N envelopes went to N
      // mailboxes carrying one identical id, which is a membership
      // correlator that needs none of R18's timing analysis. The id is now
      // fresh per row (PROTOCOL §12.2 always said it was "unrelated to
      // `mid`"), so the message a row belongs to has to be written down.
      //
      // `thread_rid` is where the MESSAGE row lives — the group id for a
      // group send, the contact for a 1:1 — which is not the mailbox the
      // envelope goes to, and conflating the two is why a group message's
      // status never reached `sent`.
      var added = false;
      for (final column in const ['mid TEXT', 'thread_rid TEXT']) {
        if (await _addColumn(db, 'outbox', column)) added = true;
      }
      // Backfill exactly the rows the old convention applied to: one whose
      // id matches a pending outgoing message to the same party. Offer and
      // chunk rows already carried a fresh id and are left alone rather than
      // given a mid that names nothing. Only when the columns were added
      // just now: rows written since already say which message they carry.
      if (added) {
        await db.execute('''
        UPDATE outbox SET mid = id, thread_rid = rid
        WHERE EXISTS (SELECT 1 FROM messages m
                      WHERE m.mid = outbox.id AND m.rid = outbox.rid
                        AND m.outgoing = 1)''');
      }
    }
    if (from < 11) {
      // 17-review: who has confirmed each outgoing message.
      //
      // A delivery receipt used to set `status = delivered` and nothing else,
      // so a GROUP message went to the double tick when the FIRST member
      // confirmed — a tick that says "they have it" while four people have
      // not. One row per (message, confirmer) is what "delivered" needs in
      // order to mean what the icon means.
      //
      // No backfill: an existing message keeps the status it has (the tick
      // never moves backwards), and this table fills from the next receipt.
      await _createTable(db, _createDelivery);
    }
    if (from < 12) {
      // ADR 0011: contact requests. Being added stops being silent — a request
      // arrives, and you accept, decline, or block it.
      //   contacts.requested — set on a contact WE added and are waiting for
      //     the other side to answer; clears on their first traffic.
      //   requests           — pending INBOUND requests, not yet contacts.
      //   blocked            — routing ids whose requests and traffic are
      //     dropped in silence.
      await _addColumn(db, 'contacts', 'requested INTEGER NOT NULL DEFAULT 0');
      await _createTable(db, _createRequests);
      await _createTable(db, _createBlocked);
    }
    if (from < 13) {
      // ADR 0021: the post-quantum half can be established in-session.
      //   enc_pq_cand — an ML-DSA key that arrived for a contact we hold no
      //     commitment for; sealed like enc_pq_pub; used for the safety NUMBER
      //     only until the user confirms it by comparison.
      //   pq_acked    — the contact said they hold OUR post-quantum key; a
      //     candidate's number is shown only once they have, so the two
      //     screens show one number.
      //   pq_told     — we have told THEM we hold theirs (a `pqid` with `ack`,
      //     or a `pqack`); until it is set, their next message earns one, so
      //     a side that learned to keep candidates after the exchange ran
      //     still gets told.
      await _addColumn(db, 'contacts', 'enc_pq_cand TEXT');
      await _addColumn(db, 'contacts', 'pq_acked INTEGER NOT NULL DEFAULT 0');
      await _addColumn(db, 'contacts', 'pq_told INTEGER NOT NULL DEFAULT 0');
    }
  }

  /// ADR 0011. One row per pending INBOUND contact request — someone who added
  /// us and is waiting on our accept/decline. Not a contact until accepted; the
  /// bundle and offered name are sealed at rest like a contact's, and the whole
  /// row is erased with the contact if one is later made and then deleted.
  static const String _createRequests = '''
            CREATE TABLE requests(
              rid TEXT PRIMARY KEY,
              enc_bundle TEXT NOT NULL,
              enc_name TEXT NOT NULL,
              created_ms INTEGER NOT NULL
            )''';

  /// ADR 0011. Routing ids we have blocked: a request or any traffic from one
  /// is dropped without a trace. Adding a blocked id as a contact clears it, so
  /// this and `contacts` never both name the same id.
  static const String _createBlocked = '''
            CREATE TABLE blocked(
              rid TEXT PRIMARY KEY,
              created_ms INTEGER NOT NULL
            )''';

  /// One row per (message, recipient) still to be encrypted and queued.
  /// `payload` is the sealed inner message — sealed because it is the message
  /// body, and this table outlives the send.
  /// One row per (outgoing message, the party that confirmed it).
  ///
  /// A 1:1 message has one confirmer and the row is barely worth keeping; a
  /// group message has as many as it has members, and without them the tick
  /// is drawn from the first to answer.
  static const String _createDelivery = '''
            CREATE TABLE delivery(
              mid TEXT NOT NULL,
              thread_rid TEXT NOT NULL,
              from_rid TEXT NOT NULL,
              at_ms INTEGER NOT NULL,
              PRIMARY KEY (mid, thread_rid, from_rid)
            )''';

  static const String _createGroupFanout = '''
            CREATE TABLE group_fanout(
              seq INTEGER PRIMARY KEY AUTOINCREMENT,
              mid TEXT NOT NULL,
              gid TEXT NOT NULL,
              rid TEXT NOT NULL,
              payload TEXT NOT NULL,
              created_ms INTEGER NOT NULL,
              UNIQUE (mid, rid)
            )''';

  static File _configFile(Directory root) =>
      File(p.join(root.path, 'key.json'));

  /// The vault directory for this install (also home to the app-lock
  /// settings, see `AppLock`). Tests pass `rootOverride` instead.
  static Future<Directory> defaultRoot() async =>
      Directory(p.join((await getApplicationSupportDirectory()).path, 'z'));

  /// Reports whether a vault exists here and whether it is passphrase-locked —
  /// without needing the passphrase or opening the database. The bootstrapper
  /// calls this to decide whether to show the unlock screen.
  static Future<VaultStatus> inspect({Directory? rootOverride}) async {
    final root = rootOverride ?? await defaultRoot();
    final cfg = _configFile(root);
    if (await cfg.exists()) {
      try {
        final j = jsonDecode(await cfg.readAsString()) as Map<String, Object?>;
        return VaultStatus(
          exists: true,
          requiresPassphrase: j['hasPassphrase'] == true,
        );
      } catch (_) {
        return const VaultStatus(exists: true, requiresPassphrase: false);
      }
    }
    // No config yet: a legacy install (pre-passphrase) counts as "exists,
    // no passphrase"; a brand-new device counts as not existing.
    final legacy = await _legacyMasterKey(root, deleteAfter: false);
    return VaultStatus(exists: legacy != null, requiresPassphrase: false);
  }

  /// Opens the vault. Supply [passphrase] when [inspect] reported
  /// requiresPassphrase — or, for biometric unlock (7.8), the [passKey]
  /// previously obtained from [passKeyFor] (the Argon2id output for the
  /// current passphrase, so the slow KDF is skipped and the passphrase itself
  /// is never stored). A stale [passKey] — one derived before the passphrase
  /// was changed — fails with [WrongPassphraseException] exactly like a wrong
  /// passphrase. [rootOverride] lets tests use a temp directory.
  static Future<Vault> open({
    String? passphrase,
    Uint8List? passKey,
    Directory? rootOverride,
  }) async {
    final root = rootOverride ?? await defaultRoot();
    final filesDir = Directory(p.join(root.path, 'files'));
    await filesDir.create(recursive: true);

    final (deviceSecret, fallback) = await _loadOrCreateDeviceSecret(root);
    final cfg = _configFile(root);

    Uint8List masterKeyBytes;
    bool hasPass;

    if (await cfg.exists()) {
      final j = jsonDecode(await cfg.readAsString()) as Map<String, Object?>;
      hasPass = j['hasPassphrase'] == true;
      final salt =
          j['salt'] != null ? zp.unb64(j['salt'] as String) : Uint8List(0);
      final havePassphrase = passphrase != null && passphrase.isNotEmpty;
      if (hasPass && !havePassphrase && passKey == null) {
        throw VaultLockedException();
      }
      final wrapKey = hasPass && !havePassphrase
          ? await _deriveWrapKey(deviceSecret, passKey: passKey, salt: salt)
          : await _deriveWrapKey(
              deviceSecret,
              passphrase: hasPass ? passphrase : null,
              salt: salt,
            );
      masterKeyBytes = await _unwrap(j['wrapped'] as String, wrapKey);
    } else {
      // First open with the new scheme: migrate a legacy key or make a new one.
      final legacy = await _legacyMasterKey(root, deleteAfter: true);
      masterKeyBytes = legacy ?? zp.randomBytes(32);
      hasPass = false;
      final wrapKey = await _deriveWrapKey(
        deviceSecret,
        passphrase: null,
        salt: Uint8List(0),
      );
      await _writeConfig(
        root,
        hasPassphrase: false,
        salt: Uint8List(0),
        wrapped: await _wrap(masterKeyBytes, wrapKey),
      );
    }

    sqfliteFfiInit();
    final db = await databaseFactoryFfi.openDatabase(
      p.join(root.path, 'z.db'),
      options: OpenDatabaseOptions(
        version: schemaVersion,
        // Freed pages are overwritten instead of being left with their old
        // contents. A deleted message's BODY is sealed, but its `mid`, `rid`
        // and timestamp are columns in the clear, so a page left behind still
        // says that a message existed in that conversation at that moment —
        // and the sealed body is right there for anyone who later gets the
        // master key. `delete` is supposed to be the end of it.
        //
        // The SQLite that `sqlite3_flutter_libs` bundles is already compiled
        // with this on (`PRAGMA secure_delete` reads 1 before this line), so
        // today it changes nothing. It is here to PIN it: the property the
        // vault needs should not be a dependency's default that a version
        // bump can quietly drop. `delete_message_test.dart` asserts the
        // effect — a deleted row's id is not left in the file — which is what
        // would notice if both this and the default went away.
        //
        // Per-connection, so it is set on every open, and in `onConfigure`
        // because the migration below deletes rows.
        onConfigure: (db) => db.execute('PRAGMA secure_delete = ON'),
        onUpgrade: _migrate,
        onDowngrade: _refuseDowngrade,
        onCreate: (db, v) async {
          await db.execute('''
            CREATE TABLE contacts(
              rid TEXT PRIMARY KEY,
              enc_bundle TEXT NOT NULL,
              enc_name TEXT NOT NULL,
              ttl_seconds INTEGER NOT NULL DEFAULT 0,
              verified INTEGER NOT NULL DEFAULT 0,
              created_ms INTEGER NOT NULL,
              pq_commit TEXT,
              enc_pq_pub TEXT,
              verified_sn TEXT,
              pq_mismatch INTEGER,
              acct_ed TEXT,
              dev_cert TEXT,
              added_by TEXT,
              requested INTEGER NOT NULL DEFAULT 0,
              enc_pq_cand TEXT,
              pq_acked INTEGER NOT NULL DEFAULT 0,
              pq_told INTEGER NOT NULL DEFAULT 0
            )''');
          await db.execute('''
            CREATE TABLE conversations(
              rid TEXT PRIMARY KEY,
              enc_state TEXT NOT NULL,
              -- The ratchet's out-of-order key cache, kept apart from the hot
              -- state so a send never pays to re-seal it. See migration 9.
              enc_skipped TEXT,
              updated_ms INTEGER NOT NULL
            )''');
          await db.execute('''
            CREATE TABLE messages(
              mid TEXT NOT NULL,
              rid TEXT NOT NULL,
              outgoing INTEGER NOT NULL,
              kind TEXT NOT NULL,
              enc_body TEXT NOT NULL,
              fid TEXT,
              ts_ms INTEGER NOT NULL,
              status INTEGER NOT NULL DEFAULT 0,
              expire_at_ms INTEGER NOT NULL DEFAULT 0,
              receipt_sent INTEGER NOT NULL DEFAULT 0,
              $_v2MessageColumns,
              PRIMARY KEY (rid, mid)
            )''');
          await db.execute(
            'CREATE INDEX idx_messages_rid_ts ON messages(rid, ts_ms)',
          );
          await db.execute(_createReactions);
          await db.execute('''
            CREATE TABLE files(
              fid TEXT PRIMARY KEY,
              rid TEXT NOT NULL,
              mid TEXT NOT NULL,
              enc_meta TEXT NOT NULL,
              complete INTEGER NOT NULL DEFAULT 0,
              got_chunks INTEGER NOT NULL DEFAULT 0,
              total_chunks INTEGER NOT NULL DEFAULT 0
            )''');
          await db.execute('''
            CREATE TABLE chunks(
              fid TEXT NOT NULL,
              idx INTEGER NOT NULL,
              payload TEXT NOT NULL,
              PRIMARY KEY (fid, idx)
            )''');
          await db.execute('''
            CREATE TABLE outbox(
              seq INTEGER PRIMARY KEY AUTOINCREMENT,
              id TEXT NOT NULL,
              rid TEXT NOT NULL,
              payload TEXT NOT NULL,
              created_ms INTEGER NOT NULL,
              -- The message this envelope carries, and the thread its row
              -- lives in. Both null for an envelope that is not a message
              -- (a key offer, a file chunk). `id` is the ENVELOPE id and is
              -- fresh per row: it is what the relay sees, and a group send
              -- that reused one id across the fan-out told the relay the
              -- membership (PROTOCOL §12.2).
              mid TEXT,
              thread_rid TEXT
            )''');
          await db.execute(_createGroupFanout);
          await db.execute(_createDelivery);
          await db.execute('''
            CREATE TABLE inbox_dedupe(
              from_rid TEXT NOT NULL,
              mid TEXT NOT NULL,
              seen_ms INTEGER NOT NULL,
              PRIMARY KEY (from_rid, mid)
            )''');
          await db.execute('''
            CREATE TABLE kv(
              k TEXT PRIMARY KEY,
              v TEXT NOT NULL
            )''');
          await db.execute(_createRequests);
          await db.execute(_createBlocked);
        },
      ),
    );
    await _sweepOrphans(db, filesDir);
    // A restore that did not live to clean up after itself. What it leaves
    // is sealed under a key that died with the process (`RestoreSpill`), so
    // this is hygiene rather than the defence — but until 2026-09-17 it was
    // plaintext and nothing collected it, because this sweep walked only
    // the files directory and the spill is not in it.
    shredDir(Directory(p.join(root.path, restoreSpillDirName)));
    final vault = Vault._(
      db,
      root,
      filesDir,
      SecretKey(masterKeyBytes),
      masterKeyBytes,
      deviceSecret,
      fallback,
      hasPass,
    );
    vault._outboxLengthFunction = await _lengthFunctionOf(db);
    await vault._resealStrays();
    return vault;
  }

  /// Seal anything in the plain class that [plainKeys] does not allow there.
  ///
  /// A vault written before the list existed holds `sync_session` and every
  /// `cextra_<rid>` in the clear — the ratchet state, which is the whole
  /// point of the vault. Changing the call sites fixes the next write; this
  /// fixes the ones already on disk, and it is general rather than a
  /// migration for those two keys, so a key that should never have been
  /// plain is put right whatever it was.
  ///
  /// `kvPut` removes the other storage class's row, so the cleartext goes
  /// with the rewrite rather than sitting beside the sealed copy.
  Future<void> _resealStrays() async {
    final rows = await db.query('kv', columns: ['k', 'v']);
    for (final r in rows) {
      final k = r['k'] as String;
      if (!k.startsWith('p:')) continue;
      final key = k.substring(2);
      if (mayBePlain(key)) continue;
      await kvPut(key, r['v'] as String);
    }
  }

  /// Everything that outlived the message it belonged to.
  ///
  /// Until 2026-09-13 `ChatService.deleteMessage` removed the `messages` row
  /// and nothing else, so an attachment's row — which holds its NAME and the
  /// key its blob is sealed under — survived the delete, as did the blob, the
  /// undrained chunks, and the reactions. Backups walk `files` directly, so a
  /// deleted photo went on being exported into every archive taken after it,
  /// under its original filename.
  ///
  /// The delete path is fixed; this clears what earlier builds left, and
  /// catches the crash window between [writeBlob] and the transaction that
  /// records it. Rows first, then the blobs no row names any more.
  /// Where `BackupArchive.import` spills each attachment's sealed frames
  /// while it runs, under the vault root and beside — not inside — the files
  /// directory. Named here so [open] can sweep it.
  static const restoreSpillDirName = 'restore-spill';

  /// Zero and remove every file under [dir], then the directory. Best effort
  /// at every step, as [deleteBlob] is: a file that cannot be overwritten is
  /// still deleted, and one that cannot be deleted does not stop the next.
  static void shredDir(Directory dir) {
    if (!dir.existsSync()) return;
    try {
      for (final e in dir.listSync()) {
        if (e is! File) continue;
        try {
          final len = e.lengthSync();
          e.writeAsBytesSync(Uint8List(len), flush: true);
        } catch (_) {}
        try {
          e.deleteSync();
        } catch (_) {}
      }
    } catch (_) {}
    try {
      dir.deleteSync(recursive: true);
    } catch (_) {}
  }

  static Future<void> _sweepOrphans(Database db, Directory filesDir) async {
    const orphanClause = '''
        NOT EXISTS (SELECT 1 FROM messages m
                    WHERE m.mid = files.mid AND m.rid = files.rid)''';
    await db.delete('files', where: orphanClause);
    await db.rawDelete(
      'DELETE FROM chunks WHERE fid NOT IN (SELECT fid FROM files)',
    );
    await db.rawDelete('''
        DELETE FROM reactions WHERE NOT EXISTS
          (SELECT 1 FROM messages m
           WHERE m.mid = reactions.mid AND m.rid = reactions.rid)''');
    await db.rawDelete('''
        DELETE FROM delivery WHERE NOT EXISTS
          (SELECT 1 FROM messages m
           WHERE m.mid = delivery.mid AND m.rid = delivery.thread_rid)''');

    // Blobs no `files` row names. Named by fid, so the set of live names is
    // one query; anything else in there is not reachable by any code path.
    try {
      final live = {
        for (final r in await db.query('files', columns: ['fid']))
          '${r['fid']}.bin',
      };
      for (final e in filesDir.listSync()) {
        if (e is! File) continue;
        final name = p.basename(e.path);
        if (!name.endsWith('.bin') || live.contains(name)) continue;
        try {
          final len = e.lengthSync();
          e.writeAsBytesSync(Uint8List(len), flush: true);
        } catch (_) {}
        try {
          e.deleteSync();
        } catch (_) {}
      }
    } catch (_) {
      // A missing or unreadable files directory is not a reason to refuse to
      // open the vault.
    }

    // No VACUUM: `secure_delete` has zeroed the pages these deletes freed, so
    // rebuilding the file would reclaim disk and nothing else — and a vault
    // rebuild at every app start is not a price worth paying for that.
  }

  // ------------------------------------------------------------------
  // Passphrase management — re-wraps the (unchanged) master key so that all
  // already-sealed data stays valid. The passphrase never leaves the device.
  // ------------------------------------------------------------------

  /// Sets or replaces the app passphrase. Requires the vault to be unlocked
  /// (it always is once open()). The master key is unchanged.
  Future<void> setPassphrase(String passphrase) async {
    if (passphrase.isEmpty) {
      throw ArgumentError('passphrase must not be empty');
    }
    final salt = zp.randomBytes(16);
    final wrapKey = await _deriveWrapKey(
      _deviceSecret,
      passphrase: passphrase,
      salt: salt,
    );
    await _writeConfig(
      root,
      hasPassphrase: true,
      salt: salt,
      wrapped: await _wrap(_masterKeyBytes, wrapKey),
    );
    _hasPassphrase = true;
  }

  /// Removes the passphrase; the app will open automatically again (device
  /// keystore only).
  Future<void> removePassphrase() async {
    final wrapKey = await _deriveWrapKey(
      _deviceSecret,
      passphrase: null,
      salt: Uint8List(0),
    );
    await _writeConfig(
      root,
      hasPassphrase: false,
      salt: Uint8List(0),
      wrapped: await _wrap(_masterKeyBytes, wrapKey),
    );
    _hasPassphrase = false;
  }

  /// Confirms a candidate passphrase against the stored wrapped key (for a
  /// "confirm current passphrase" step before changing/removing it).
  Future<bool> verifyPassphrase(String passphrase) async {
    try {
      await passKeyFor(passphrase);
      return true;
    } catch (_) {
      return false;
    }
  }

  /// The 32-byte Argon2id output for [passphrase] under the current salt —
  /// the "pass key" that biometric unlock (7.8) keeps in the OS keystore so
  /// the vault can be opened with [open]`(passKey:)` after a successful
  /// biometric prompt. The result is verified against the wrapped master key
  /// first, so a wrong passphrase throws [WrongPassphraseException] rather
  /// than producing a key that could never unlock anything. Throws
  /// [StateError] when no passphrase is set (there is nothing to derive).
  Future<Uint8List> passKeyFor(String passphrase) async {
    final j = jsonDecode(await _configFile(root).readAsString())
        as Map<String, Object?>;
    if (j['hasPassphrase'] != true) {
      throw StateError('no passphrase is set');
    }
    final salt = zp.unb64(j['salt'] as String);
    final passKey = await _argon2(passphrase, salt);
    final wrapKey = await _deriveWrapKey(
      _deviceSecret,
      passKey: passKey,
      salt: salt,
    );
    await _unwrap(j['wrapped'] as String, wrapKey); // WrongPassphraseException
    return passKey;
  }

  // ------------------------------------------------------------------
  // Key wrapping internals
  // ------------------------------------------------------------------

  static Future<Uint8List> _argon2(String passphrase, Uint8List salt) async {
    final k = await _kdf().deriveKey(
      secretKey: SecretKey(utf8.encode(passphrase)),
      nonce: salt,
    );
    return Uint8List.fromList(await k.extractBytes());
  }

  /// K_wrap = HKDF( deviceSecret [|| Argon2id(passphrase, salt)] ). Composing
  /// the device keystore secret with the passphrase means BOTH the device and
  /// the passphrase are needed to unlock — neither alone suffices. The
  /// Argon2id output may be supplied precomputed as [passKey] (biometric
  /// unlock); the derivation is otherwise identical.
  static Future<SecretKey> _deriveWrapKey(
    Uint8List deviceSecret, {
    String? passphrase,
    Uint8List? passKey,
    required Uint8List salt,
  }) async {
    var material = deviceSecret;
    if (passphrase != null && passphrase.isNotEmpty) {
      passKey = await _argon2(passphrase, salt);
    }
    if (passKey != null) {
      if (passKey.length != 32) {
        throw ArgumentError('passKey must be 32 bytes');
      }
      material = Uint8List.fromList([...deviceSecret, ...passKey]);
    }
    final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
    return hkdf.deriveKey(
      secretKey: SecretKey(material),
      nonce: Uint8List(0),
      info: utf8.encode('z-wrap-v1'),
    );
  }

  static Future<String> _wrap(Uint8List masterBytes, SecretKey wrapKey) async {
    final nonce = zp.randomBytes(24);
    final box = await _aead.encrypt(
      masterBytes,
      secretKey: wrapKey,
      nonce: nonce,
    );
    return base64Encode(<int>[...nonce, ...box.cipherText, ...box.mac.bytes]);
  }

  static Future<Uint8List> _unwrap(String blob, SecretKey wrapKey) async {
    final raw = base64Decode(blob);
    final nonce = raw.sublist(0, 24);
    final mac = raw.sublist(raw.length - 16);
    final ct = raw.sublist(24, raw.length - 16);
    try {
      final clear = await _aead.decrypt(
        SecretBox(ct, nonce: nonce, mac: Mac(mac)),
        secretKey: wrapKey,
      );
      return Uint8List.fromList(clear);
    } on SecretBoxAuthenticationError {
      throw WrongPassphraseException();
    }
  }

  static Future<void> _writeConfig(
    Directory root, {
    required bool hasPassphrase,
    required Uint8List salt,
    required String wrapped,
  }) async {
    final j = <String, Object?>{
      'v': 1,
      'hasPassphrase': hasPassphrase,
      if (hasPassphrase) 'salt': zp.b64(salt),
      'wrapped': wrapped,
    };
    await _configFile(root).writeAsString(jsonEncode(j), flush: true);
  }

  /// A device-held secret (in the OS keystore, or a 0600 file fallback). This
  /// is NOT the master key — it only helps wrap it.
  static Future<(Uint8List, bool)> _loadOrCreateDeviceSecret(
    Directory root,
  ) async {
    const storage = FlutterSecureStorage(
      aOptions: AndroidOptions(encryptedSharedPreferences: true),
    );
    try {
      final existing = await storage.read(key: 'z_device_secret');
      if (existing != null) return (zp.unb64(existing), false);
      final fresh = zp.randomBytes(32);
      await storage.write(key: 'z_device_secret', value: zp.b64(fresh));
      final readBack = await storage.read(key: 'z_device_secret');
      if (readBack == zp.b64(fresh)) return (fresh, false);
      throw Exception('keystore write not persisted');
    } catch (_) {
      final f = File(p.join(root.path, '.device'));
      if (await f.exists()) {
        return (zp.unb64((await f.readAsString()).trim()), true);
      }
      final fresh = zp.randomBytes(32);
      await f.writeAsString(zp.b64(fresh), flush: true);
      if (Platform.isLinux || Platform.isMacOS) {
        try {
          await Process.run('chmod', ['600', f.path]);
        } catch (_) {}
      }
      return (fresh, true);
    }
  }

  /// Reads (and optionally clears) a pre-passphrase master key from the old
  /// keystore entry or `.master` file, for one-time migration.
  static Future<Uint8List?> _legacyMasterKey(
    Directory root, {
    required bool deleteAfter,
  }) async {
    const storage = FlutterSecureStorage(
      aOptions: AndroidOptions(encryptedSharedPreferences: true),
    );
    try {
      final existing = await storage.read(key: 'z_master_key');
      if (existing != null) {
        if (deleteAfter) {
          try {
            await storage.delete(key: 'z_master_key');
          } catch (_) {}
        }
        return zp.unb64(existing);
      }
    } catch (_) {}
    final f = File(p.join(root.path, '.master'));
    if (await f.exists()) {
      final bytes = zp.unb64((await f.readAsString()).trim());
      if (deleteAfter) {
        try {
          await f.delete();
        } catch (_) {}
      }
      return bytes;
    }
    return null;
  }

  // ------------------------------------------------------------------
  // Cell encryption
  // ------------------------------------------------------------------

  Future<String> seal(String plaintext) async {
    final nonce = zp.randomBytes(24);
    final box = await _aead.encrypt(
      utf8.encode(plaintext),
      secretKey: _masterKey,
      nonce: nonce,
    );
    return base64Encode(<int>[...nonce, ...box.cipherText, ...box.mac.bytes]);
  }

  Future<String> unseal(String sealed) async {
    final raw = base64Decode(sealed);
    final nonce = raw.sublist(0, 24);
    final mac = raw.sublist(raw.length - 16);
    final ct = raw.sublist(24, raw.length - 16);
    final clear = await _aead.decrypt(
      SecretBox(ct, nonce: nonce, mac: Mac(mac)),
      secretKey: _masterKey,
    );
    return utf8.decode(clear);
  }

  // ------------------------------------------------------------------
  // Encrypted blob storage for attachments
  // ------------------------------------------------------------------

  /// Writes [bytes] encrypted under a fresh random key; returns the key
  /// material to stash inside an encrypted DB cell.
  /// The path a blob lives at, refusing any [fid] that is not one.
  ///
  /// A file id is chosen by whoever SENT the offer (PROTOCOL §7) and arrives
  /// as an ordinary inner field; it was used unchecked as a filename here, so
  /// `../..`, a leading `/` or a Windows drive letter named a path outside
  /// this directory — and `p.join` drops its base entirely when the second
  /// part is absolute. The shape check belongs at the door (`ChatService`
  /// refuses a malformed offer, a malformed chunk and a malformed archive
  /// record), and it belongs here as well, so that a future caller who
  /// forgets cannot put it back.
  File blobFile(String fid) {
    if (!zp.isWellFormedFid(fid)) {
      throw ArgumentError.value(fid, 'fid', 'not a file id (PROTOCOL §7)');
    }
    return File(p.join(filesDir.path, '$fid.bin'));
  }

  Future<Map<String, String>> writeBlob(String fid, Uint8List bytes) async {
    final key = zp.randomBytes(32);
    final nonce = zp.randomBytes(24);
    final box = await _aead.encrypt(
      bytes,
      secretKey: SecretKey(key),
      nonce: nonce,
    );
    // Joined into a typed buffer of exactly the right size, not a spread
    // into a growable `List<int>`: that boxes-by-int-slot at eight bytes an
    // element and doubles its way there, so sealing a 24 MiB attachment cost
    // a few hundred megabytes of churn to write 24. It is on the path of
    // every attachment received, and it was what a restore's memory was
    // actually going to.
    final ct = box.cipherText;
    final mac = box.mac.bytes;
    final out = Uint8List(ct.length + mac.length);
    out.setRange(0, ct.length, ct);
    out.setRange(ct.length, out.length, mac);
    await blobFile(fid).writeAsBytes(out, flush: true);
    return {'k': zp.b64(key), 'n': zp.b64(nonce)};
  }

  Future<Uint8List> readBlob(String fid, Map<String, Object?> keyInfo) async {
    final f = blobFile(fid);
    final raw = await f.readAsBytes();
    final ct = raw.sublist(0, raw.length - 16);
    final mac = raw.sublist(raw.length - 16);
    final clear = await _aead.decrypt(
      SecretBox(ct, nonce: zp.unb64(keyInfo['n'] as String), mac: Mac(mac)),
      secretKey: SecretKey(zp.unb64(keyInfo['k'] as String)),
    );
    return Uint8List.fromList(clear);
  }

  Future<void> deleteBlob(String fid) async {
    // A blob whose id is malformed cannot have been written by `writeBlob`,
    // so there is nothing of ours at that path and nothing to delete. Older
    // vaults may carry such a row from before the check; the row goes, the
    // path is left alone.
    if (!zp.isWellFormedFid(fid)) return;
    final f = blobFile(fid);
    if (await f.exists()) {
      // Best-effort overwrite before unlink (not guaranteed on flash/COW
      // filesystems, but cheap defense in depth).
      try {
        final len = await f.length();
        await f.writeAsBytes(Uint8List(len), flush: true);
      } catch (_) {}
      await f.delete();
    }
  }

  // ------------------------------------------------------------------
  // Simple encrypted kv
  // ------------------------------------------------------------------

  /// The key families that may be written to the `kv` table **unsealed**,
  /// each one a deliberate exception with a reason.
  ///
  /// `sensitive: false` is an opt-out of the sealing this vault's first
  /// paragraph promises, and it was being used as a performance note. Two of
  /// those opt-outs were the double-ratchet state itself — `sync_session`
  /// (the mirror to this account's own devices, which carries every message
  /// the phone sends or receives) and `cextra_<rid>` (the sessions with a
  /// contact's non-primary devices). Both serialise `RatchetState.toJson()`:
  /// the root key, the ratchet private seed, both chain keys and the cached
  /// skipped message keys, base64, in a plain SQLite file. Anyone who read
  /// `z.db` without the vault key could decrypt that traffic and forge
  /// mirrors back into the user's own devices.
  ///
  /// So the exception is declared here rather than at the call site. A key
  /// not on this list cannot be written unsealed at all — [kvPut] throws —
  /// and anything already in the plain class that is not on it is re-sealed
  /// when the vault opens. One list, checked in one place, instead of a
  /// judgement made separately at thirty call sites.
  static const Set<String> plainKeys = {
    // Where this device connects and how it identifies itself locally.
    'server_url', 'device_id', 'dev_mode', 'push_enabled',
    // Backup schedule (the recovery CODE is sealed; these are its timings).
    'backup_interval_days', 'backup_last_ms',
    // This account's own device list and the alerts about it. A device list
    // is public by construction: it is signed and handed to every contact.
    'my_devices', 'my_devlist_version', 'devlist_v2_migrated',
    'devlist_v2only_migrated', // ADR 0017 stage 2b, once its signer is on
    'own_list_v', 'own_list_h', 'own_list_json', 'own_list_mlsig',
    'own_alert', 'own_alert_echo', 'removed_alert',
    // The transparency log's own state: heads, faults and timings, all of
    // which the log serves publicly to anyone who asks it — and the alert
    // about this account's own label, which names a version and a
    // fingerprint the log serves to anyone too. That last one was written
    // `sensitive: false` from the day the alert existed and was never on
    // this list, so `kvPut` threw: the one alert the log exists to raise was
    // never persisted, and the check pass that raised it aborted before the
    // grace pass and the UI notification (the 2026-09-14 review's finding
    // 5). `plaintext_keys_test.dart` now checks every `sensitive: false`
    // call site in `lib/` against this list, so the next one fails in CI
    // rather than on the day it matters.
    'kt_config', 'kt_own_first_v', 'kt_own_known', 'kt_pub_pending',
    'kt_last_fail_ms', 'kt_fault', 'kt_head', 'kt_last_ok_ms',
    'kt_witness_ok_ms', 'kt_pub_done', 'kt_own_alert',
  };

  /// Per-contact families of the same, keyed by routing id — and a routing id
  /// is already plaintext in every table beside this one.
  static const List<String> plainPrefixes = [
    'cdev_', // a contact's device list, its version, floor and when it arrived
    'cdl_alert_', 'cdl_claims_', // the kind of a device-list alert, and claims
    'dlpq_sent_', 'pql_alert_', // the post-quantum list signature (§18.9)
    'ktc_', // what the log says about this contact
    'last_open_', // when this conversation was last opened
  ];

  static bool mayBePlain(String key) =>
      plainKeys.contains(key) ||
      plainPrefixes.any((p) => key.startsWith(p) && key.length > p.length);

  /// With [txn], the write is part of that transaction: keys written in one
  /// are read together by [kvGetMany] — all as they were, or all as written,
  /// never some of each. Nothing else inside it may reach for [db], which
  /// waits for the transaction that is waiting for it.
  Future<void> kvPut(
    String key,
    String value, {
    bool sensitive = true,
    DatabaseExecutor? txn,
  }) async {
    if (!sensitive && !mayBePlain(key)) {
      throw ArgumentError.value(
        key,
        'key',
        'is not declared in Vault.plainKeys; it must be sealed',
      );
    }
    final v = sensitive ? await seal(value) : value;
    final to = txn ?? db;
    // The other storage class's row goes, if there is one. A key rewritten
    // from plain to sealed used to leave the plain copy exactly where it
    // was: `kvGet` preferred the sealed one and every reader saw the right
    // value, so the old cleartext simply sat in the database for the life of
    // the vault. Sealing something that was written in the clear is a thing
    // worth being able to do, and it has to mean the cleartext is gone.
    await to.delete(
      'kv',
      where: 'k = ?',
      whereArgs: [(sensitive ? 'p:' : 's:') + key],
    );
    await to.insert(
        'kv',
        {
          'k': (sensitive ? 's:' : 'p:') + key,
          'v': v,
        },
        conflictAlgorithm: ConflictAlgorithm.replace);
  }

  Future<String?> kvGet(String key) async {
    // One query for both storage classes. This used to try 's:' and then
    // 'p:' as two queries, so every read of a plain value — and every miss,
    // which is what most per-contact keys are at startup — cost two round
    // trips; ChatService.init was paying ~15 of them per contact.
    final rows = await db.query(
      'kv',
      columns: ['k', 'v'],
      where: 'k IN (?, ?)',
      whereArgs: ['s:$key', 'p:$key'],
    );
    if (rows.isEmpty) return null;
    // A key present in both classes prefers the sealed one, as the old
    // two-step lookup did. `kvPut` removes the other class's row, so this is
    // now only reachable for a vault written before it did.
    final row = rows.length == 1
        ? rows.first
        : rows.firstWhere((r) => (r['k'] as String).startsWith('s:'));
    final v = row['v'] as String;
    return (row['k'] as String).startsWith('s:') ? await unseal(v) : v;
  }

  /// [kvGet] for several keys, in one query: what the vault held for all of
  /// them at one moment. Read one after the other, two keys written together
  /// (`kvPut` with one `txn`) could be read one from before the write and the
  /// other from after it. A key the vault does not hold is not in the map.
  Future<Map<String, String>> kvGetMany(List<String> keys) async {
    if (keys.isEmpty) return const <String, String>{};
    final rows = await db.query(
      'kv',
      columns: ['k', 'v'],
      where: 'k IN (${List.filled(keys.length * 2, '?').join(', ')})',
      whereArgs: [
        for (final k in keys) ...['s:$k', 'p:$k'],
      ],
    );
    final out = <String, String>{};
    for (final r in rows) {
      final k = r['k'] as String;
      final v = r['v'] as String;
      final key = k.substring(2);
      if (k.startsWith('s:')) {
        out[key] = await unseal(v);
      } else {
        out.putIfAbsent(key, () => v); // a sealed twin wins, as in kvGet
      }
    }
    return out;
  }

  /// [kvScan] for several prefixes, merged. Startup reads every per-contact
  /// key this way: one query per prefix instead of one (or two) per contact.
  Future<Map<String, String>> kvScanMany(List<String> prefixes) async {
    final out = <String, String>{};
    for (final p in prefixes) {
      out.addAll(await kvScan(p));
    }
    return out;
  }

  /// Every key that starts with [prefix], with its value — one query, for
  /// the startup loops that used to do one (or two) per contact. Keys come
  /// back without the storage-class marker; sealed values are unsealed.
  Future<Map<String, String>> kvScan(String prefix) async {
    final esc = prefix
        .replaceAll(r'\', r'\\')
        .replaceAll('%', r'\%')
        .replaceAll('_', r'\_');
    final rows = await db.query(
      'kv',
      columns: ['k', 'v'],
      where: r"k LIKE ? ESCAPE '\' OR k LIKE ? ESCAPE '\'",
      whereArgs: ['s:$esc%', 'p:$esc%'],
    );
    final out = <String, String>{};
    for (final r in rows) {
      final k = r['k'] as String;
      final v = r['v'] as String;
      final sealed = k.startsWith('s:');
      final key = k.substring(2);
      if (sealed) {
        out[key] = await unseal(v);
      } else {
        out.putIfAbsent(key, () => v); // a sealed twin wins, as in kvGet
      }
    }
    return out;
  }

  /// Removes [key], in both storage classes. With [txn], as part of that
  /// transaction, as for [kvPut].
  Future<void> kvDelete(String key, {DatabaseExecutor? txn}) async {
    final from = txn ?? db;
    for (final prefix in ['s:', 'p:']) {
      await from.delete('kv', where: 'k = ?', whereArgs: [prefix + key]);
    }
  }

  /// Destroys everything: database, attachments, keys.
  ///
  /// Throws if anything is left behind. It used to report success whatever
  /// happened, and the screen calling it then ended the process — so a file
  /// that could not be removed left `key.json` or `z.db` on disk while the
  /// user had been told their device was clean.
  ///
  /// Three things were wrong beyond that, and each is the kind that looks
  /// like it works:
  ///
  ///   * the storage handle was built WITHOUT
  ///     `AndroidOptions(encryptedSharedPreferences: true)`, which every
  ///     write site passes. Under flutter_secure_storage 9.x that is a
  ///     different backing store, so the delete asked the wrong place and
  ///     succeeded at finding nothing there;
  ///   * `z_bio_passkey` — the raw Argon2id output of the user's passphrase,
  ///     which is what unlocks the vault — was not in the list at all;
  ///   * and the overwrite and the delete shared one `try`, so a file whose
  ///     overwrite failed was never even deleted.
  Future<void> wipe() async {
    await db.close();
    // The same handle every write site uses. A delete against a different
    // backing store removes nothing and reports no error.
    const storage = FlutterSecureStorage(
      aOptions: AndroidOptions(encryptedSharedPreferences: true),
    );
    for (final k in secretStorageKeys) {
      try {
        await storage.delete(key: k);
      } catch (_) {
        // Keep going: the remaining keys still have to be tried, and what is
        // left is checked below rather than inferred from this.
      }
    }
    if (await root.exists()) {
      for (final entity in root.listSync(recursive: true).reversed) {
        // Overwrite and delete are separate: a file that cannot be
        // overwritten must still be deleted, and sharing one `try` meant the
        // opposite.
        try {
          if (entity is File) {
            final len = entity.lengthSync();
            entity.writeAsBytesSync(Uint8List(len > 0 ? len : 0), flush: true);
          }
        } catch (_) {}
        try {
          entity.deleteSync();
        } catch (_) {}
      }
      try {
        await root.delete(recursive: true);
      } catch (_) {}
    }
    // Say so if it did not work. The caller ends the process on the strength
    // of this returning.
    if (await root.exists()) {
      final left = root.listSync(recursive: true).length;
      throw StateError(
        'wipe left $left item(s) under ${root.path}: the device is not clean',
      );
    }
  }

  /// Every key this app puts in the platform's secure storage.
  ///
  /// One list, because a wipe that names them one at a time is a wipe that
  /// forgets one: `z_bio_passkey` was written by `AppLock` and deleted by
  /// nothing, and it is the passphrase's Argon2id output — the thing that
  /// unlocks the vault.
  static const secretStorageKeys = <String>[
    'z_device_secret',
    'z_master_key',
    'z_bio_passkey',
  ];
}
