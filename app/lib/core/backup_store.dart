// Where a backup actually goes (9.3).
//
// Two steps, deliberately separate, because they have different failure
// modes and only the first one has to succeed for the user's history to be
// safe:
//
//   1. WRITE. The archive is streamed into the app's own backup folder. This
//      never opens a dialog, never needs the user to be present, and holds
//      neither the archive nor any attachment in memory — which is what lets
//      the scheduled export of 9.5 use exactly the same path.
//   2. HAND OVER. The finished file is copied wherever the user says. This
//      needs a picker, so it needs a person, and on mobile the platform
//      makes us hold the whole file in memory (see `FileExport`).
//
// Splitting them means a backup that was taken but not yet exported is still
// a backup: it survives an app update or a reinstall-over, though not a lost
// phone, and the UI can say exactly that. It also means the relay is never
// anywhere near a backup, which `docs/BACKUP.md` states as an anti-goal
// rather than an omission.
//
// The folder sits beside the vault, and everything in it is already sealed
// under the recovery code — the archive key never touches this class. On
// iOS this directory must be excluded from iCloud backup along with the
// vault itself; see the iOS brief.

import 'dart:async';
import 'dart:io';

import 'package:z_protocol/z_protocol.dart';

import 'archive.dart';
import 'file_export.dart';
import 'vault.dart';

/// One archive sitting in the app's backup folder.
class StoredBackup {
  final File file;
  final DateTime takenAt;
  final int bytes;
  const StoredBackup(this.file, this.takenAt, this.bytes);

  String get name => file.uri.pathSegments.last;
}

/// Where [BackupStore.write] puts an archive's bytes: its temporary file,
/// written a piece at a time. The first write the file refuses, a full disk
/// most likely, is kept, the bytes after it are let go, and the flush that
/// ends the archive still finishes, so that the refusal is thrown to the
/// caller by [throwIfRefused] rather than lost.
class _ArchiveFile implements StreamConsumer<List<int>> {
  _ArchiveFile(this._file);

  final RandomAccessFile _file;
  Object? _refusal;
  StackTrace? _trace;

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    await for (final bytes in stream) {
      if (_refusal != null) continue;
      try {
        await _file.writeFrom(bytes);
      } catch (e, st) {
        _refusal = e;
        _trace = st;
      }
    }
  }

  /// Throws the first write the file refused, if one was.
  void throwIfRefused() {
    final refusal = _refusal;
    if (refusal != null) Error.throwWithStackTrace(refusal, _trace!);
  }

  @override
  Future<void> close() => _file.close();
}

class BackupStore {
  /// Archives older than the newest [keep] are pruned after a successful
  /// write, so an automatic export cannot fill the device. One spare covers
  /// the case where the newest turns out to be unreadable.
  static const int keep = 2;

  static const String _prefix = 'z-backup-';
  static const String _ext = '.zbk';

  final Vault vault;
  final Directory dir;
  BackupStore._(this.vault, this.dir);

  /// The write under way in each backup folder, by the folder's path:
  /// [write] runs one at a time per folder, whichever [BackupStore] it is
  /// called on — the Backup screen and the schedule each open their own.
  static final Map<String, Future<void>> _writing = {};

  static Future<BackupStore> open(Vault vault) async {
    final d = Directory('${vault.root.path}${Platform.pathSeparator}backups');
    if (!await d.exists()) await d.create(recursive: true);
    return BackupStore._(vault, d);
  }

  /// Streams a fresh archive into the backup folder and returns it. The file
  /// is built under a temporary name and renamed only once the terminator
  /// has been written, so a crash or a full disk leaves no half-archive that
  /// a later restore could mistake for a whole one.
  ///
  /// A write that fails, however it fails, throws to the caller, removes
  /// its temporary file, and leaves the archives already there as they were.
  /// Until 2026-10-31 the file was written through `File.openWrite`, whose
  /// sink reports a failure that comes while nothing is flushing it only on
  /// its `done`, where nothing listened, and then never finishes a flush: a
  /// folder that could not be written, or a full disk, was an uncaught error
  /// and a backup that waited for ever. A write that failed part-way left
  /// its `.partial` behind.
  ///
  /// Writes to one folder go one at a time, each waiting for the one before
  /// it, and each under a stamp after the newest archive there: one whose
  /// time is in the newest's second, or before it, takes the second after
  /// the newest, so that the pruning that follows the write keeps it. Until
  /// 2026-11-01 two writes in one second — a backup made in the second the
  /// schedule ran at start-up — shared the temporary file: both wrote into
  /// it, the first to finish renamed it and returned it, the other went on
  /// writing into it and then failed, and what the first returned opened
  /// with the other's code, not its own. From then until 2026-11-02 a write
  /// took the next second no archive had, which could be one an archive
  /// had been pruned from: sorted after the two kept, it was pruned by its
  /// own write, which then failed.
  Future<StoredBackup> write({
    required RecoveryCode code,
    DateTime? now,
    void Function(ArchiveProgress)? onProgress,
  }) async {
    final folder = dir.absolute.path;
    final before = _writing[folder];
    final mine = Completer<void>();
    _writing[folder] = mine.future;
    try {
      if (before != null) await before;
      return await _writeOne(code: code, now: now, onProgress: onProgress);
    } finally {
      mine.complete();
      if (identical(_writing[folder], mine.future)) _writing.remove(folder);
    }
  }

  Future<StoredBackup> _writeOne({
    required RecoveryCode code,
    DateTime? now,
    void Function(ArchiveProgress)? onProgress,
  }) async {
    var at = now ?? DateTime.now();
    String stampAt(DateTime t) => '${t.year.toString().padLeft(4, '0')}'
        '${t.month.toString().padLeft(2, '0')}'
        '${t.day.toString().padLeft(2, '0')}-'
        '${t.hour.toString().padLeft(2, '0')}'
        '${t.minute.toString().padLeft(2, '0')}'
        '${t.second.toString().padLeft(2, '0')}';
    File targetAt(DateTime t) =>
        File('${dir.path}${Platform.pathSeparator}$_prefix${stampAt(t)}$_ext');
    // After the newest archive there, in the order [list] gives and
    // [_prune] keeps: a time in the newest's second, or before it — taken
    // before this write waited for the one ahead of it, or on a clock set
    // back — moves on to the second after the newest. So no archive is
    // renamed over another, and the prune that follows keeps this one. The
    // stamps are compared, and the second added, as the names count them.
    final all = await list();
    if (all.isNotEmpty) {
      final t = all.first.takenAt;
      if (stampAt(at).compareTo(stampAt(t)) <= 0) {
        at = DateTime(t.year, t.month, t.day, t.hour, t.minute, t.second + 1);
      }
    }
    final stamp = stampAt(at);
    final partial = File(
      '${dir.path}${Platform.pathSeparator}'
      '.$_prefix$stamp$_ext.partial',
    );
    final target = targetAt(at);

    try {
      // Opened here, so that a folder that cannot be written fails to the
      // caller at once.
      final file = _ArchiveFile(await partial.open(mode: FileMode.write));
      final sink = IOSink(file);
      try {
        await BackupArchive.export(
          vault: vault,
          code: code,
          out: sink,
          onProgress: onProgress,
        );
        await sink.flush();
        file.throwIfRefused();
      } finally {
        await sink.close();
      }
      // Only now is it an archive.
      await partial.rename(target.path);
    } catch (_) {
      try {
        if (await partial.exists()) await partial.delete();
      } catch (_) {
        // What the caller is told is the write's failure, either way.
      }
      rethrow;
    }
    await _prune();
    return StoredBackup(target, at, await target.length());
  }

  /// The archives on hand, newest first.
  ///
  /// Ordering comes from the stamp in the name, not from the file's mtime.
  /// Several archives can land inside one filesystem timestamp tick, and
  /// mtime is also whatever a restore or a file copy last set it to — and
  /// this order decides which archives [_prune] deletes, so getting it wrong
  /// loses the wrong backup. A name we cannot read falls back to mtime and
  /// sorts last rather than being dropped.
  Future<List<StoredBackup>> list() async {
    final out = <StoredBackup>[];
    if (!await dir.exists()) return out;
    await for (final e in dir.list()) {
      if (e is! File) continue;
      final n = e.uri.pathSegments.last;
      if (!n.startsWith(_prefix) || !n.endsWith(_ext)) continue;
      final st = await e.stat();
      out.add(StoredBackup(e, stampOf(n) ?? st.modified, st.size));
    }
    out.sort((a, b) => b.takenAt.compareTo(a.takenAt));
    return out;
  }

  /// `z-backup-YYYYMMDD-HHMMSS.zbk` -> when it was taken, or null if the
  /// name is not one of ours.
  static DateTime? stampOf(String fileName) {
    final m = RegExp(
      r'^'
      r'z-backup-'
      r'(\d{8})-(\d{6})'
      r'\.zbk$',
    ).firstMatch(fileName);
    if (m == null) return null;
    final d = m.group(1)!, t = m.group(2)!;
    return DateTime.tryParse(
      '${d.substring(0, 4)}-${d.substring(4, 6)}-'
      '${d.substring(6, 8)} ${t.substring(0, 2)}:${t.substring(2, 4)}:'
      '${t.substring(4, 6)}',
    );
  }

  /// The most recent archive, or null if none has been taken.
  Future<StoredBackup?> latest() async {
    final all = await list();
    return all.isEmpty ? null : all.first;
  }

  Future<void> _prune() async {
    final all = await list();
    for (final old in all.skip(keep)) {
      try {
        await old.file.delete();
      } catch (_) {
        // A file we cannot delete is not worth failing a good backup over.
      }
    }
    // Abandoned partials from an interrupted run.
    if (await dir.exists()) {
      await for (final e in dir.list()) {
        if (e is File && e.uri.pathSegments.last.endsWith('.partial')) {
          try {
            if (DateTime.now().difference((await e.stat()).modified).inHours >
                1) {
              await e.delete();
            }
          } catch (_) {}
        }
      }
    }
  }

  /// Copies [backup] wherever the user chooses. Returns the destination, or
  /// null if they cancelled. Throws [SaveTooLargeException] when the
  /// platform's dialog cannot carry a file that size — the archive is still
  /// in the backup folder, which is what the caller should say. The dialog's
  /// title is [dialogTitle], in the reader's words, which the caller has:
  /// until 2026-10-31 it was English whatever the reader's language.
  static Future<String?> handToUser(
    StoredBackup backup, {
    required String dialogTitle,
  }) =>
      FileExport.saveExistingFile(
        source: backup.file,
        dialogTitle: dialogTitle,
        fileName: backup.name,
      );
}

/// Automatic re-export (9.5). Off by default, and off is the honest default:
/// a backup the user did not ask for is a copy of their history they did not
/// know existed.
///
/// **Where the recovery code lives, and why that is defensible.** An
/// automatic backup cannot stop to ask for a code, so turning this on stores
/// the code sealed in the vault. That is a real trade and worth stating
/// plainly: anyone who can open the vault can then also open every archive
/// this device wrote. But anyone who can open the vault already has the
/// plaintext history — the archive tells them nothing new. What the code
/// protects is the archive *once it has left the device*: on a memory stick,
/// in a sync folder, in someone's cloud storage. That threat is untouched by
/// keeping a copy behind the vault's own encryption.
///
/// The user is told this, can turn it off, and turning it off forgets the
/// stored code — after which automatic backups stop rather than silently
/// carrying on with a code nobody can produce.
class BackupSchedule {
  static const _kInterval = 'backup_interval_days';
  static const _kCode = 'backup_code';
  static const _kLast = 'backup_last_ms';

  final Vault vault;
  const BackupSchedule(this.vault);

  /// 0 means off.
  Future<int> intervalDays() async =>
      int.tryParse(await vault.kvGet(_kInterval) ?? '0') ?? 0;

  Future<DateTime?> lastRun() async {
    final ms = int.tryParse(await vault.kvGet(_kLast) ?? '');
    return ms == null ? null : DateTime.fromMillisecondsSinceEpoch(ms);
  }

  /// Turns automatic backup on, reusing the code the user has already
  /// written down. Storing it is what makes an unattended run possible.
  ///
  /// The code and the interval are written in one transaction: a store that
  /// refuses either throws, and leaves both as they were. Until 2026-11-01
  /// they were separate writes, and a store that refused the interval, and
  /// then the code's removal, kept the code with the schedule off.
  Future<void> enable({required RecoveryCode code, int everyDays = 7}) async {
    if (everyDays <= 0) throw ArgumentError('everyDays must be positive');
    await vault.db.transaction((txn) async {
      await vault.kvPut(_kCode, b64(code.entropy), txn: txn);
      await vault.kvPut(_kInterval, '$everyDays', sensitive: false, txn: txn);
    });
  }

  /// Turns it off and forgets the stored code, in one transaction: a store
  /// that refuses either throws, and leaves the schedule on with its code.
  /// Until 2026-11-01 they were separate writes, and a store that refused to
  /// forget the code, and then to set the interval back, left the schedule
  /// off with the code it was asked to forget.
  Future<void> disable() async {
    await vault.db.transaction((txn) async {
      await vault.kvPut(_kInterval, '0', sensitive: false, txn: txn);
      await vault.kvDelete(_kCode, txn: txn);
    });
  }

  Future<RecoveryCode?> storedCode() async {
    final raw = await vault.kvGet(_kCode);
    if (raw == null) return null;
    try {
      return RecoveryCode(unb64(raw));
    } catch (_) {
      return null;
    }
  }

  /// Whether a run is due at [now], given the interval and the last run.
  /// Pure, so the policy is testable without a clock or a vault.
  static bool isDue({
    required int intervalDays,
    required DateTime? lastRun,
    required DateTime now,
  }) {
    if (intervalDays <= 0) return false;
    if (lastRun == null) return true;
    return !now.isBefore(lastRun.add(Duration(days: intervalDays)));
  }

  /// Takes a backup if one is due. Returns it, or null if the schedule is
  /// off, not yet due, or the stored code has gone. Never throws for a
  /// missing code — a schedule that cannot run quietly does nothing rather
  /// than interrupting the app.
  Future<StoredBackup?> runIfDue(BackupStore store, {DateTime? now}) async {
    final at = now ?? DateTime.now();
    if (!isDue(
      intervalDays: await intervalDays(),
      lastRun: await lastRun(),
      now: at,
    )) {
      return null;
    }
    final code = await storedCode();
    if (code == null) return null;
    final backup = await store.write(code: code, now: at);
    await vault.kvPut(_kLast, '${at.millisecondsSinceEpoch}', sensitive: false);
    return backup;
  }
}
