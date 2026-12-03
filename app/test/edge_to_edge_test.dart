// Edge-to-edge (Android 15+, target SDK 35): the system bars are
// transparent overlays, so every screen has to keep its own content out of
// the bottom band. These tests give the screens a viewport with a fake
// 48-px navigation bar inset and a height too small for the content, then
// check that the last element can still be scrolled fully above that band.

import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';
import 'package:z_protocol/z_protocol.dart';
import 'package:zapp/l10n/app_localizations.dart';
import 'package:zapp/core/app_lock.dart';
import 'package:zapp/core/chat_service.dart';
import 'package:zapp/core/key_transparency.dart';
import 'package:zapp/core/transport.dart';
import 'package:zapp/core/vault.dart';
import 'package:zapp/ui/backup_screen.dart';
import 'package:zapp/ui/handle_screen.dart';
import 'package:zapp/ui/lock_screen.dart';
import 'package:zapp/ui/unlock_screen.dart';

const _size = Size(360, 420);
const _inset = 48.0;

Widget _host(Widget child) => MediaQuery(
      data: const MediaQueryData(
        size: _size,
        padding: EdgeInsets.only(top: 24, bottom: _inset),
      ),
      child: MaterialApp(
        localizationsDelegates: AppLocalizations.localizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        home: child,
      ),
    );

// Both screens autofocus a text field whose cursor blinks forever, so the
// tests settle with a few timed pumps instead of pumpAndSettle.
Future<void> _settle(WidgetTester tester) async {
  for (var i = 0; i < 6; i++) {
    await tester.pump(const Duration(milliseconds: 100));
  }
}

Future<void> _scrollToEnd(WidgetTester tester) async {
  final scrollable = find.byType(Scrollable).first;
  await tester.drag(scrollable, const Offset(0, -2000));
  await _settle(tester);
}

void main() {
  setUp(() {
    // The tests run at exactly the logical size above.
    TestWidgetsFlutterBinding.ensureInitialized();
  });

  testWidgets('unlock screen: the footer clears the navigation bar', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(_size);
    await tester.pumpWidget(_host(UnlockScreen(onUnlock: (_) async {})));
    await _settle(tester);
    await _scrollToEnd(tester);
    final footer = find.textContaining('never sent anywhere');
    expect(footer, findsOneWidget);
    final bottom = tester.getBottomLeft(footer).dy;
    expect(
      bottom,
      lessThanOrEqualTo(_size.height - _inset),
      reason: 'the last line must sit above the system bar band',
    );
  });

  testWidgets(
    'lock screen: the passphrase fallback clears the navigation bar',
    (tester) async {
      await tester.binding.setSurfaceSize(_size);
      // Sync: testWidgets runs under FakeAsync, where real I/O never resolves.
      final dir = Directory.systemTemp.createTempSync('z_e2e');
      final lock = AppLock(
        root: dir,
        gate: _NoGate(),
        store: MemorySecretStore(),
      )..lockNow();
      await tester.pumpWidget(
        _host(LockScreen(lock: lock, verifyPassphrase: (_) async => false)),
      );
      await _settle(tester);
      // Below the fold in this small viewport: bring it on screen first.
      await tester.ensureVisible(find.text('Use passphrase instead'));
      await _settle(tester);
      await tester.tap(find.text('Use passphrase instead'));
      await _settle(tester);
      await _scrollToEnd(tester);
      final button = find.text('Unlock with passphrase');
      expect(button, findsOneWidget);
      expect(
        tester.getBottomLeft(button).dy,
        lessThanOrEqualTo(_size.height - _inset),
      );
      dir.deleteSync(recursive: true);
    },
  );

  // The native side: the activity declares edge-to-edge before the window
  // exists, so Android 14 and below draw like Android 15 and Play sees it.
  test('MainActivity enables edge-to-edge before super.onCreate', () {
    final src = File(
      'android/app/src/main/kotlin/com/zmessenger/www/MainActivity.kt',
    ).readAsStringSync();
    final call = src.indexOf('enableEdgeToEdge()');
    final sup = src.indexOf('super.onCreate(');
    expect(call, isNonNegative);
    expect(sup, greaterThan(call));
  });

  // The screens whose lists set their own padding (which replaces the
  // automatic inset) need the service behind them.
  group('screens over a service', () {
    final dirs = <Directory>[];
    final services = <ChatService>[];

    Future<ChatService> service() async {
      final dir = Directory.systemTemp.createTempSync('z_e2e_svc');
      dirs.add(dir);
      final vault = await Vault.open(rootOverride: dir);
      final id = await ZIdentity.generate();
      await vault.kvPut('identity', jsonEncode(id.toJson()));
      final svc = await ChatService.init(
        vault: vault,
        identity: id,
        displayName: 'Finn',
        transport: Transport(identity: id, serverUrl: 'ws://127.0.0.1:1'),
        ktConfig: KtConfig.off,
      );
      services.add(svc);
      return svc;
    }

    tearDown(() async {
      for (final s in services) {
        s.dispose();
        await s.transport.stop();
        await s.vault.db.close();
      }
      services.clear();
      for (final d in dirs) {
        if (d.existsSync()) d.deleteSync(recursive: true);
      }
      dirs.clear();
    });

    // A small viewport, so every one of these lists overflows and scrolls.
    Future<void> lastLineClearsTheBar(
      WidgetTester tester,
      Widget Function() screen,
    ) async {
      await tester.binding.setSurfaceSize(const Size(360, 300));
      late ChatService svc;
      await tester.runAsync(() async => svc = await service());
      await tester.pumpWidget(
        ChangeNotifierProvider<ChatService>.value(
          value: svc,
          child: _host(screen()),
        ),
      );
      // Real time for the screen's own asynchronous setup.
      for (var i = 0; i < 5; i++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 50)),
        );
        await tester.pump(const Duration(milliseconds: 100));
      }
      // A lazy list estimates its length until the end is built: keep going.
      final scrollable = find.byType(Scrollable).first;
      ScrollPosition position() =>
          tester.state<ScrollableState>(scrollable).position;
      for (var i = 0; i < 10; i++) {
        position().jumpTo(position().maxScrollExtent);
        await _settle(tester);
      }
      expect(position().pixels, position().maxScrollExtent);
      expect(
        _lowestText(tester),
        lessThanOrEqualTo(300 - _inset),
        reason: 'the last line must sit above the system bar band',
      );
    }

    testWidgets('backup screen: the list clears the navigation bar', (
      tester,
    ) async {
      await lastLineClearsTheBar(tester, () => const BackupScreen());
    });

    testWidgets('handles screen: the list clears the navigation bar', (
      tester,
    ) async {
      await lastLineClearsTheBar(tester, () => const HandleScreen());
    });
  });
}

// The lowest text on screen: after a scroll to the end, the last line of the
// last element.
double _lowestText(WidgetTester tester) {
  var lowest = 0.0;
  for (final e in find.byType(Text).evaluate()) {
    if (!e.renderObject!.attached) continue;
    final b = tester.getBottomLeft(find.byWidget(e.widget)).dy;
    if (b > lowest) lowest = b;
  }
  return lowest;
}

class _NoGate implements BiometricGate {
  @override
  Future<bool> get isAvailable async => true;
  @override
  Future<GateResult> authenticate(String reason) async => GateResult.cancelled;
}
