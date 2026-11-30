import 'dart:async';
import 'dart:convert';
import 'dart:io' show Platform;
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:firebase_messaging/firebase_messaging.dart';
import 'package:flutter/foundation.dart' show kIsWeb, visibleForTesting;
import 'package:flutter/material.dart';

import 'l10n/app_localizations.dart';
import 'l10n/failure_text.dart';
import 'l10n/lock_text.dart';
import 'package:flutter/services.dart'
    show SystemChrome, SystemUiMode, SystemUiOverlayStyle;
import 'package:provider/provider.dart';
import 'package:z_protocol/z_protocol.dart';

import 'core/app_lock.dart';
import 'core/chat_service.dart';
import 'core/connect_invites.dart';
import 'core/deep_links.dart';
import 'core/desktop_audio.dart';
import 'core/picked_file.dart';
import 'core/prefs.dart';
import 'core/push_service.dart';
import 'core/release_log.dart';
import 'core/relay_url.dart';
import 'core/screen_security.dart';
import 'core/transport.dart';
import 'core/vault.dart';
import 'ui/home_screen.dart';
import 'ui/invite_link_watcher.dart';
import 'ui/lock_screen.dart';
import 'ui/onboarding_screen.dart';
import 'ui/theme.dart';
import 'ui/unlock_screen.dart';
import 'ui/voice_widgets.dart';

void main() => startApp();

/// [main], with the two things a test of the start must control open to it:
/// the operating system the audio backend is chosen for, and the call that
/// loads that backend — a test passes one that fails the way a Linux machine
/// without libmpv does (P1-18). Production passes neither.
@visibleForTesting
void startApp({String? operatingSystem, MediaKitLoader? loadAudio}) {
  WidgetsFlutterBinding.ensureInitialized();
  // 42.5: a release build writes nothing of its own to the system log — an
  // error's text is where routing ids and message ids would be.
  quietReleaseLog();
  // 24.1: register the media_kit audio backend on Linux/Windows (a no-op on
  // every other platform), so voice notes play on desktop instead of falling
  // back to the Save action. Bytes still reach the player over just_audio's
  // loopback server, never a plaintext file — see core/desktop_audio.dart.
  // It cannot stop the app from starting: a backend that fails to load leaves
  // playback off and the app says so (VoicePlaybackNotice, below).
  initDesktopAudio(
    operatingSystem ?? (kIsWeb ? '' : Platform.operatingSystem),
    load: loadAudio,
  );
  if (!kIsWeb && Platform.isAndroid) {
    // Register the background wake-ping handler (desktop has no FCM).
    FirebaseMessaging.onBackgroundMessage(zPushBackgroundHandler);
    // Edge-to-edge on every Android version, not just 15+ where it is the
    // default for apps targeting SDK 35: the system bars become transparent
    // overlays and every screen insets its own content (SafeArea / the
    // MediaQuery padding that ListView and Scaffold apply themselves).
    // The bar icons' brightness follows the theme: see the AnnotatedRegion
    // in _shell.
    SystemChrome.setEnabledSystemUIMode(SystemUiMode.edgeToEdge);
    // Sweep the file picker's cache once at start, for copies an earlier
    // build left behind: the picker hands over a plaintext copy of every
    // chosen file in the app's cache directory, and until 2.8.4 nothing ever
    // deleted it. The attach path clears it per pick (chat_screen.dart);
    // this is the one-off for what is already there.
    FilePicker.platform.clearTemporaryFiles().catchError((_) => null);
  }
  // 42.2: and the camera/gallery picker's, which nothing swept: a photo
  // taken while Android killed the app in the background, a capture
  // cancelled. Android only — it decides that itself (core/picked_file.dart).
  unawaited(sweepPickersAtStart());
  runApp(const ZApp());
}

class ZApp extends StatelessWidget {
  const ZApp({super.key});

  @override
  Widget build(BuildContext context) {
    // NOTE: the Bootstrapper builds the MaterialApp itself so that, once the
    // service is up, the providers sit ABOVE the Navigator — pushed routes
    // must be able to see ChatService/Transport.
    return const Bootstrapper();
  }
}

/// [overlay] (the screen lock, 7.8) is laid over the Navigator through
/// `builder`, so whatever the user had open survives the lock: the routes
/// underneath are kept, just hidden, unfocused and pointer-blocked. The
/// wrapper chain is always present (only its flags change) so the Navigator
/// keeps its place in the tree — and its stack — when the lock comes and
/// goes. The overlay gets its own Overlay so text fields inside it work
/// without the Navigator's.
///
/// [banner] is a strip above every screen — the voice-playback notice
/// (P1-18) is the one there is — and sits under the lock like everything
/// else. The column that holds it is always there, so the Navigator keeps
/// its place when the banner is dismissed too.
MaterialApp _shell({
  required Widget home,
  Widget? overlay,
  Widget? banner,
  required ThemeMode mode,
}) =>
    MaterialApp(
      title: 'Z',
      debugShowCheckedModeBanner: false,
      // 15.4: strings come from lib/l10n/*.arb. Only the pre-account screens
      // are migrated so far; the rest are still literals in the widgets and
      // `tool/check_l10n.py` reports how many remain per file.
      localizationsDelegates: AppLocalizations.localizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      theme: ZTheme.light(),
      darkTheme: ZTheme.dark(),
      themeMode: mode,
      builder: (context, child) {
        // Transparent system bars whose icons match the palette in effect
        // (an AppBar overrides this for its own screen, as it should).
        final dark = Theme.of(context).brightness == Brightness.dark;
        return AnnotatedRegion<SystemUiOverlayStyle>(
          value: SystemUiOverlayStyle(
            statusBarColor: Colors.transparent,
            statusBarIconBrightness: dark ? Brightness.light : Brightness.dark,
            statusBarBrightness: dark ? Brightness.dark : Brightness.light,
            systemNavigationBarColor: Colors.transparent,
            systemNavigationBarDividerColor: Colors.transparent,
            systemNavigationBarContrastEnforced: false,
            systemNavigationBarIconBrightness:
                dark ? Brightness.light : Brightness.dark,
          ),
          child: Stack(
            fit: StackFit.expand,
            children: [
              ExcludeFocus(
                excluding: overlay != null,
                child: ExcludeSemantics(
                  excluding: overlay != null,
                  child: IgnorePointer(
                    ignoring: overlay != null,
                    child: Column(
                      children: [
                        if (banner != null) banner,
                        Expanded(
                            key: const ValueKey('navigator'), child: child!),
                      ],
                    ),
                  ),
                ),
              ),
              if (overlay != null) Overlay.wrap(child: overlay),
            ],
          ),
        );
      },
      home: home,
    );

/// Opens the encrypted vault, loads (or asks the user to create) an identity,
/// then boots the chat service.
class Bootstrapper extends StatefulWidget {
  const Bootstrapper({super.key});

  @override
  State<Bootstrapper> createState() => _BootstrapperState();
}

class _BootstrapperState extends State<Bootstrapper>
    with WidgetsBindingObserver {
  Vault? _vault;
  ChatService? _service;
  ConnectInvites? _invites;
  DeepLinks? _links;
  PushService? _push;
  AppLock? _appLock;
  AppPrefs? _prefs;
  // 42.1: FLAG_SECURE while the vault is open, and while the unlock screen
  // shows the passphrase (core/screen_security.dart).
  ScreenSecurity? _screen;
  bool _needsOnboarding = false;
  bool _locked = false; // vault exists but needs a passphrase
  bool _biometricOffered = false; // biometric unlock is on: offer the prompt
  UnlockError? _unlockError;
  bool _unlocking = false;
  Object? _fatal;
  // P1-18: the voice-playback notice, once dismissed, stays away for this
  // run; it is back at the next start for as long as libmpv is missing.
  bool _voiceNoticeDismissed = false;

  /// The strip shown above every screen when the voice backend could not
  /// load (core/desktop_audio.dart), until it is dismissed.
  Widget? get _banner =>
      voicePlayback == VoicePlayback.unavailable && !_voiceNoticeDismissed
          ? VoicePlaybackNotice(
              onDismiss: () => setState(() => _voiceNoticeDismissed = true),
            )
          : null;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _boot();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _appLock?.removeListener(_onLockChanged);
    _prefs?.removeListener(_onLockChanged);
    _screen?.dispose();
    super.dispose();
  }

  void _onLockChanged() {
    if (mounted) setState(() {});
  }

  @override
  void didChangeLocales(List<Locale>? locales) {
    // The device's language changed under a running app: the screens follow
    // it by themselves, and the OS prompt's words follow it from here.
    _appLock?.prompts = lockPromptsFor(deviceLocalizations(locales));
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final lock = _appLock;
    final wasLocked = lock?.locked ?? false;
    lock?.onLifecycle(state);
    if (state == AppLifecycleState.resumed) {
      _service?.transport.nudge();
      _service?.flushOutbox();
      // Pending connect invites poll only while the app is in front (17.3):
      // each round is a throwaway identity connecting to the relay, which is
      // not worth doing from the background for a ceremony nobody is
      // looking at.
      _invites?.resume();
      // The handle's introduction mailbox likewise (phase 38): drained a few
      // seconds after the app comes to the front, then on a jittered timer.
      _service?.handles.onForeground();
      // Phase 41: notifications may have been allowed or taken away in the
      // system's settings while the app was behind; push follows the answer.
      _push?.onResume();
      // A transparency refresh the app slept through is caught up a few
      // seconds from now, never at this instant (phase 35).
      _service?.kt.onForeground();
    } else if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.hidden) {
      _invites?.pause();
      _service?.handles.onBackground();
      // Came back to an app that was already locked (the prompt had been
      // dismissed before leaving): ask again. A lock that was just applied
      // by onLifecycle prompts itself when its screen appears.
      if (lock != null && wasLocked && lock.locked && !lock.authInFlight) {
        lock.requestUnlock(passphraseFallback: _vault?.hasPassphrase ?? false);
      }
    }
  }

  Future<void> _boot() async {
    try {
      final root = await Vault.defaultRoot();
      // Theme first: every screen below, unlock and lock included, uses it.
      final prefs = AppPrefs(root: root);
      await prefs.load();
      prefs.addListener(_onLockChanged);
      _prefs = prefs;
      _screen = ScreenSecurity(prefs);

      final lock = AppLock(root: root);
      // 42.3: the OS prompt's words in the device's language — the first
      // prompt can come before anything is drawn (biometric unlock at launch).
      lock.prompts = lockPromptsFor(deviceLocalizations());
      await lock.load();
      lock.addListener(_onLockChanged);
      _appLock = lock;

      final status = await Vault.inspect();
      if (status.requiresPassphrase) {
        // The passphrase is the gate at launch. With biometric unlock on,
        // try the OS prompt first; the passphrase screen stays the fallback.
        _biometricOffered = lock.settings.biometricUnlock;
        setState(() => _locked = true);
        if (_biometricOffered) await _tryBiometricUnlock();
        return;
      }
      // No passphrase: the screen lock (if on) gates the launch. The vault
      // opens and the service starts underneath the lock screen meanwhile.
      if (lock.settings.screenLock) lock.lockNow();
      await _openAndStart(null);
    } catch (e) {
      setState(() => _fatal = e);
    }
  }

  /// Biometric unlock of a passphrase vault (7.8): the OS prompt releases
  /// the stored pass key, which opens the vault without the passphrase.
  Future<void> _tryBiometricUnlock() async {
    final lock = _appLock;
    if (lock == null || _unlocking) return;
    setState(() {
      _unlocking = true;
      _unlockError = null;
    });
    try {
      final passKey = await lock.passKeyAfterPrompt();
      if (passKey == null) {
        // Cancelled / unavailable / nothing stored: back to the passphrase.
        if (mounted) setState(() => _unlocking = false);
        return;
      }
      await _openAndStart(null, passKey: passKey);
    } on WrongPassphraseException {
      // Stale pass key (passphrase changed without re-enrolling): forget it.
      await lock.disableBiometricUnlock();
      if (mounted) {
        setState(() {
          _unlocking = false;
          _biometricOffered = false;
          _unlockError = const BiometricStale();
        });
      }
    } on BiometricKeyInvalidatedException {
      // The hardware key was reset (biometrics re-enrolled); already off.
      if (mounted) {
        setState(() {
          _unlocking = false;
          _biometricOffered = false;
          _unlockError = const BiometricInvalidated();
        });
      }
    } on VaultTooNewException catch (e) {
      if (mounted) setState(() => _fatal = e);
    } catch (e) {
      if (mounted) {
        setState(() {
          _unlocking = false;
          _unlockError = UnexpectedUnlockError(e);
        });
      }
    }
  }

  Future<void> _openAndStart(String? passphrase, {Uint8List? passKey}) async {
    final vault = await Vault.open(passphrase: passphrase, passKey: passKey);
    // Before anything from the vault can be drawn: from here the window is
    // kept from screenshots and the recent-apps card (42.1).
    await _screen?.vaultOpened();
    // Typing the passphrase (or passing the biometric prompt) satisfies the
    // screen lock too — no second prompt at launch.
    if (passphrase != null || passKey != null) _appLock?.markAuthenticated();
    final idJson = await vault.kvGet('identity');
    if (idJson == null) {
      setState(() {
        _vault = vault;
        _locked = false;
        _needsOnboarding = true;
      });
      return;
    }
    await _startService(vault, idJson);
  }

  Future<void> _tryUnlock(String passphrase) async {
    setState(() {
      _unlocking = true;
      _unlockError = null;
    });
    try {
      await _openAndStart(passphrase);
    } on WrongPassphraseException {
      setState(() {
        _unlocking = false;
        _unlockError = const WrongPassphrase();
      });
    } on VaultTooNewException catch (e) {
      // Not a wrong passphrase and not something trying again fixes: the
      // full-screen message says what does.
      setState(() => _fatal = e);
    } catch (e) {
      setState(() {
        _unlocking = false;
        _unlockError = UnexpectedUnlockError(e);
      });
    }
  }

  Future<void> _startService(Vault vault, String idJson) async {
    final identity = await ZIdentity.fromJson(
      (jsonDecode(idJson) as Map).cast<String, Object?>(),
    );
    final name = await vault.kvGet('display_name') ?? 'Me';
    final serverUrl = await relayUrlFor(vault);
    final transport = Transport(identity: identity, serverUrl: serverUrl);
    final service = await ChatService.init(
      vault: vault,
      identity: identity,
      displayName: name,
      transport: transport,
    );
    // Preload chat previews (1:1 and group threads).
    for (final rid in [...service.contacts.keys, ...service.groups.keys]) {
      await service.loadMessages(rid);
    }
    // Push (Android): registers this device's wake token with the relay.
    final push = PushService(transport: transport, vault: vault);
    unawaited(push.init());
    // Connect invites (17.3) and the links that carry them (17.3b). Started
    // here rather than in a provider so an invite tapped while the app was
    // closed is picked up as soon as there is a service to hand it to.
    final invites = ConnectInvites(service);
    // Given the app lock: a link that arrives behind it — at a launch with
    // the screen lock on, or as the app comes back after its time — waits
    // for it, rather than writing an invite into the vault and pushing its
    // screen under the lock's.
    final links = DeepLinks(
      invites,
      introLinks: () => service.handles.linksEnabled,
      lock: _appLock,
    );
    unawaited(links.start());
    // The app is in front when this runs: start carrying whatever survived
    // the restart, and keep doing so until it leaves the foreground.
    invites.resume();
    setState(() {
      _vault = vault;
      _service = service;
      _invites = invites;
      _links = links;
      _push = push;
      _locked = false;
      _needsOnboarding = false;
      _unlocking = false;
    });
  }

  Future<void> _onboardingDone() async {
    final vault = _vault!;
    final idJson = await vault.kvGet('identity');
    await _startService(vault, idJson!);
  }

  @override
  Widget build(BuildContext context) {
    final mode = _prefs?.themeMode ?? ThemeMode.system;
    if (_fatal != null) {
      return _shell(
        mode: mode,
        banner: _banner,
        // Builder: the palette lives in the MaterialApp below this widget.
        home: Builder(
          builder: (ctx) {
            final l = AppLocalizations.of(ctx);
            return Scaffold(
              body: Center(
                child: Padding(
                  padding: const EdgeInsets.all(24),
                  // Said in the reader's language, from what failed —
                  // never the error's text (`startupFailureText`).
                  child: Text(
                    startupFailureText(l, _fatal!),
                    textAlign: TextAlign.center,
                    style: TextStyle(color: ctx.z.danger),
                  ),
                ),
              ),
            );
          },
        ),
      );
    }
    if (_locked) {
      return _shell(
        mode: mode,
        banner: _banner,
        home: UnlockScreen(
          onUnlock: _tryUnlock,
          onBiometric: _biometricOffered ? _tryBiometricUnlock : null,
          // The passphrase shown in the clear is kept from capture by the
          // same controller that keeps the open vault (42.1), setting or no
          // setting (core/screen_security.dart says why).
          onPassphraseShown: (shown) async {
            await _screen?.passphraseShown(shown);
          },
          busy: _unlocking,
          error: _unlockError,
        ),
      );
    }
    if (_needsOnboarding && _vault != null) {
      return _shell(
        mode: mode,
        banner: _banner,
        home: OnboardingScreen(vault: _vault!, onDone: _onboardingDone),
      );
    }
    final lock = _appLock;
    final overlay = lock != null && lock.locked
        ? LockScreen(
            lock: lock,
            verifyPassphrase: (_vault?.hasPassphrase ?? false)
                ? (p) => _vault!.verifyPassphrase(p)
                : null,
          )
        : null;
    final service = _service;
    if (service == null) {
      return _shell(
        mode: mode,
        banner: _banner,
        home: Builder(
          builder: (ctx) => Scaffold(
            body: Center(
              child: Text(
                'Z',
                style: TextStyle(
                  fontSize: 64,
                  fontWeight: FontWeight.w900,
                  color: ctx.z.accent,
                ),
              ),
            ),
          ),
        ),
        overlay: overlay,
      );
    }
    return MultiProvider(
      providers: [
        ChangeNotifierProvider<ChatService>.value(value: service),
        ChangeNotifierProvider<Transport>.value(value: service.transport),
        ChangeNotifierProvider<PushService>.value(value: _push!),
        ChangeNotifierProvider<AppLock>.value(value: lock!),
        ChangeNotifierProvider<AppPrefs>.value(value: _prefs!),
        // Pending connect invites (17.3), and the deep links that open them.
        // Both are made in _startService, beside the service they run
        // against, so a link tapped while the app was closed is handled as
        // soon as there is anything to handle it with.
        ChangeNotifierProvider<ConnectInvites>.value(value: _invites!),
        Provider<DeepLinks>.value(value: _links!),
      ],
      child: _shell(
        mode: mode,
        banner: _banner,
        home: const InviteLinkWatcher(child: HomeScreen()),
        overlay: overlay,
      ),
    );
  }
}
