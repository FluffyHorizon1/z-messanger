import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:intl/intl.dart' as intl;

import 'app_localizations_en.dart';
import 'app_localizations_es.dart';

// ignore_for_file: type=lint

/// Callers can lookup localized strings with an instance of AppLocalizations
/// returned by `AppLocalizations.of(context)`.
///
/// Applications need to include `AppLocalizations.delegate()` in their app's
/// `localizationDelegates` list, and the locales they support in the app's
/// `supportedLocales` list. For example:
///
/// ```dart
/// import 'l10n/app_localizations.dart';
///
/// return MaterialApp(
///   localizationsDelegates: AppLocalizations.localizationsDelegates,
///   supportedLocales: AppLocalizations.supportedLocales,
///   home: MyApplicationHome(),
/// );
/// ```
///
/// ## Update pubspec.yaml
///
/// Please make sure to update your pubspec.yaml to include the following
/// packages:
///
/// ```yaml
/// dependencies:
///   # Internationalization support.
///   flutter_localizations:
///     sdk: flutter
///   intl: any # Use the pinned version from flutter_localizations
///
///   # Rest of dependencies
/// ```
///
/// ## iOS Applications
///
/// iOS applications define key application metadata, including supported
/// locales, in an Info.plist file that is built into the application bundle.
/// To configure the locales supported by your app, you’ll need to edit this
/// file.
///
/// First, open your project’s ios/Runner.xcworkspace Xcode workspace file.
/// Then, in the Project Navigator, open the Info.plist file under the Runner
/// project’s Runner folder.
///
/// Next, select the Information Property List item, select Add Item from the
/// Editor menu, then select Localizations from the pop-up menu.
///
/// Select and expand the newly-created Localizations item then, for each
/// locale your application supports, add a new item and select the locale
/// you wish to add from the pop-up menu in the Value field. This list should
/// be consistent with the languages listed in the AppLocalizations.supportedLocales
/// property.
abstract class AppLocalizations {
  AppLocalizations(String locale)
      : localeName = intl.Intl.canonicalizedLocale(locale.toString());

  final String localeName;

  static AppLocalizations of(BuildContext context) {
    return Localizations.of<AppLocalizations>(context, AppLocalizations)!;
  }

  static const LocalizationsDelegate<AppLocalizations> delegate =
      _AppLocalizationsDelegate();

  /// A list of this localizations delegate along with the default localizations
  /// delegates.
  ///
  /// Returns a list of localizations delegates containing this delegate along with
  /// GlobalMaterialLocalizations.delegate, GlobalCupertinoLocalizations.delegate,
  /// and GlobalWidgetsLocalizations.delegate.
  ///
  /// Additional delegates can be added by appending to this list in
  /// MaterialApp. This list does not have to be used at all if a custom list
  /// of delegates is preferred or required.
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates =
      <LocalizationsDelegate<dynamic>>[
    delegate,
    GlobalMaterialLocalizations.delegate,
    GlobalCupertinoLocalizations.delegate,
    GlobalWidgetsLocalizations.delegate,
  ];

  /// A list of this localizations delegate's supported locales.
  static const List<Locale> supportedLocales = <Locale>[
    Locale('en'),
    Locale('es')
  ];

  /// Button that submits the typed passphrase on the unlock screen.
  ///
  /// In en, this message translates to:
  /// **'Unlock'**
  String get unlockTitle;

  /// Label on the passphrase field.
  ///
  /// In en, this message translates to:
  /// **'Passphrase'**
  String get unlockPassphraseLabel;

  /// Instruction shown above the passphrase field.
  ///
  /// In en, this message translates to:
  /// **'Enter your passphrase to unlock this device.'**
  String get unlockPrompt;

  /// Unlock-screen error: the stored biometric pass key is stale (the passphrase changed without re-enrolling), so biometric unlock was turned off.
  ///
  /// In en, this message translates to:
  /// **'Biometric unlock is out of date — enter your passphrase, then turn it on again in Settings.'**
  String get unlockBiometricStale;

  /// Unlock-screen error: the device's biometric hardware key was invalidated (fingerprints or face re-enrolled), so biometric unlock is off.
  ///
  /// In en, this message translates to:
  /// **'Your fingerprints or face changed, so biometric unlock was reset. Enter your passphrase, then turn it on again in Settings.'**
  String get unlockBiometricInvalidated;

  /// Full-screen message at launch when the local encrypted store was written by a newer build than this one (the app was downgraded). The store is left exactly as it was; updating the app opens it again.
  ///
  /// In en, this message translates to:
  /// **'The data on this device was saved by a newer version of Z. Update Z to open it — nothing has been changed.'**
  String get vaultTooNew;

  /// Full-screen message at launch, no passphrase set: the key this device keeps for Z's storage does not open it (WrongPassphraseException at a start with no passphrase). One line in the reader's language, never the error's own text.
  ///
  /// In en, this message translates to:
  /// **'Z could not unlock its storage on this device with the key this device keeps for it, so it cannot open your chats. Nothing has been deleted.'**
  String get startupFailedKey;

  /// Full-screen message at launch: Z's storage — its files or its database — could not be opened or read. One line in the reader's language, never the error's own text.
  ///
  /// In en, this message translates to:
  /// **'Z could not open its storage on this device. Check that the device has space free, then start Z again.'**
  String get startupFailedStorage;

  /// Full-screen message at launch for any other failure. One line in the reader's language, never the error's own text.
  ///
  /// In en, this message translates to:
  /// **'Z could not start on this device. Close it and start it again.'**
  String get startupFailedOther;

  /// Unlock-screen error that is not a wrong passphrase or a biometric key: Z's storage — its files or its database — could not be opened or read. Never the error's own text.
  ///
  /// In en, this message translates to:
  /// **'This device could not open Z\'s storage. Check that it has space free, then try again.'**
  String get unlockFailedStorage;

  /// Unlock-screen error that is not a wrong passphrase or a biometric key: the system's secure storage, or its biometric prompt, refused (a PlatformException). Never the error's own text.
  ///
  /// In en, this message translates to:
  /// **'This device\'s secure storage did not answer. Try again.'**
  String get unlockFailedKeystore;

  /// Unlock-screen error for anything else that is not a wrong passphrase or a biometric key. Never the error's own text.
  ///
  /// In en, this message translates to:
  /// **'Z could not unlock. Try again; if it keeps failing, close Z and start it again.'**
  String get unlockFailedOther;

  /// Screen-reader label for the reveal control. Says what it DOES, not what the icon looks like.
  ///
  /// In en, this message translates to:
  /// **'Show passphrase'**
  String get unlockShowPassphrase;

  /// Screen-reader label for the same control once the passphrase is visible.
  ///
  /// In en, this message translates to:
  /// **'Hide passphrase'**
  String get unlockHidePassphrase;

  /// Offers the biometric path instead of typing.
  ///
  /// In en, this message translates to:
  /// **'Use fingerprint / face'**
  String get unlockUseBiometrics;

  /// The honest note under the field. 'THIS device' is emphasised deliberately: users assume a passphrase is checked by a server, and it is not. Keep that emphasis when translating.
  ///
  /// In en, this message translates to:
  /// **'Your passphrase unlocks the encrypted vault on THIS device only. It is never sent anywhere, and there is no way to recover it — if you forget it, restore your identity from a .zid backup.'**
  String get unlockFootnote;

  /// Heading on the screen shown when the app is locked.
  ///
  /// In en, this message translates to:
  /// **'Locked'**
  String get lockedTitle;

  /// Retries the biometric prompt.
  ///
  /// In en, this message translates to:
  /// **'Unlock'**
  String get lockUnlock;

  /// Shown while the OS biometric prompt is up.
  ///
  /// In en, this message translates to:
  /// **'Waiting…'**
  String get lockWaiting;

  /// Reveals the passphrase fallback. Only shown when the vault has a passphrase.
  ///
  /// In en, this message translates to:
  /// **'Use passphrase instead'**
  String get lockUsePassphraseInstead;

  /// Submits the passphrase fallback.
  ///
  /// In en, this message translates to:
  /// **'Unlock with passphrase'**
  String get lockUnlockWithPassphrase;

  /// The user dismissed the OS prompt.
  ///
  /// In en, this message translates to:
  /// **'Unlock cancelled.'**
  String get lockCancelled;

  /// The biometric attempt failed for a reason other than cancellation.
  ///
  /// In en, this message translates to:
  /// **'Could not verify. Try again, or use your passphrase.'**
  String get lockCouldNotVerify;

  /// The typed passphrase did not open the vault.
  ///
  /// In en, this message translates to:
  /// **'Incorrect passphrase. Try again.'**
  String get lockIncorrectPassphrase;

  /// Shown when the device offers no authentication method at all.
  ///
  /// In en, this message translates to:
  /// **'No fingerprint, face or device PIN is available on this device.'**
  String get lockNoBiometrics;

  /// Screen-reader label for the play control on a voice message.
  ///
  /// In en, this message translates to:
  /// **'Play voice note'**
  String get voicePlay;

  /// Screen-reader label for the same control while it is playing.
  ///
  /// In en, this message translates to:
  /// **'Pause voice note'**
  String get voicePause;

  /// Shown when the audio player cannot start. The voice note is intact; only in-app playback is unavailable, so the user is pointed at saving it.
  ///
  /// In en, this message translates to:
  /// **'Playback isn\'t available on this device — save the file instead.'**
  String get voiceNoPlayback;

  /// Screen-reader label and tooltip for a voice message's control when the desktop audio library could not be loaded at start-up (P1-18). Tapping it explains why; the message itself is intact and can be saved.
  ///
  /// In en, this message translates to:
  /// **'Voice playback is off on this computer'**
  String get voicePlaybackOff;

  /// Linux only: shown at start-up above the first screen, and when a voice message's control is tapped, when the system's libmpv could not be loaded (P1-18). The package names are literal (libmpv2, libmpv1, mpv-libs, mpv) and must not be translated; distribution names stay as they are. Recording still works; only playback is off.
  ///
  /// In en, this message translates to:
  /// **'Voice messages can\'t play on this computer: libmpv, the library Z plays them with, isn\'t installed. Install it with your package manager — libmpv2 on Debian and Ubuntu (libmpv1 on older releases), mpv-libs on Fedora, mpv on Arch — then restart Z. Everything else works, and a voice message can still be saved from its menu.'**
  String get voiceNoLibmpvLinux;

  /// Windows only: the same notice as voiceNoLibmpvLinux, for when the libmpv-2.dll that ships beside Z's program file is missing or broken (P1-18). The file name is literal and must not be translated.
  ///
  /// In en, this message translates to:
  /// **'Voice messages can\'t play on this computer: libmpv-2.dll, which comes with Z, is missing or could not be loaded. Unpack the Z download again with all of its files kept together, then restart Z. Everything else works, and a voice message can still be saved from its menu.'**
  String get voiceNoLibmpvWindows;

  /// Placeholder in the search field.
  ///
  /// In en, this message translates to:
  /// **'Search messages…'**
  String get searchHint;

  /// Screen-reader label for the control that empties the search field.
  ///
  /// In en, this message translates to:
  /// **'Clear search'**
  String get searchClear;

  /// Shown before anything is typed. The second half is a security statement and the point of it is that no query reaches a server; keep that meaning.
  ///
  /// In en, this message translates to:
  /// **'Search your messages. Everything is decrypted on this device only for the search — nothing leaves it.'**
  String get searchIntro;

  /// Empty state. {query} is what the user typed.
  ///
  /// In en, this message translates to:
  /// **'No messages match “{query}”.'**
  String searchNoResults(String query);

  /// Prefixes a search hit the user sent themselves, in a group thread. Keep the trailing space.
  ///
  /// In en, this message translates to:
  /// **'You: '**
  String get searchYouPrefix;

  /// Prefixes a search hit sent by someone else in a group thread. Keep the trailing space; the separator may differ by language.
  ///
  /// In en, this message translates to:
  /// **'{name}: '**
  String searchSenderPrefix(String name);

  /// Screen-reader label for the search control in the app bar.
  ///
  /// In en, this message translates to:
  /// **'Search messages'**
  String get homeSearch;

  /// Screen-reader label for the create-group control.
  ///
  /// In en, this message translates to:
  /// **'New group'**
  String get homeNewGroup;

  /// Screen-reader label for the settings control.
  ///
  /// In en, this message translates to:
  /// **'Settings'**
  String get homeSettings;

  /// Label on the button that opens the add-contact screen.
  ///
  /// In en, this message translates to:
  /// **'Add contact'**
  String get homeAddContact;

  /// Connection status: connected to the relay. Lower case on purpose — it sits inline in a status row.
  ///
  /// In en, this message translates to:
  /// **'relay linked'**
  String get relayLinked;

  /// Connection status: still connecting.
  ///
  /// In en, this message translates to:
  /// **'linking…'**
  String get relayLinking;

  /// Connection status: not connected. Messages still queue locally.
  ///
  /// In en, this message translates to:
  /// **'offline'**
  String get relayOffline;

  /// Empty state heading on the conversation list.
  ///
  /// In en, this message translates to:
  /// **'No conversations yet'**
  String get homeEmptyTitle;

  /// Empty state body. 'a channel you trust' is the security point — the codes must not be exchanged over something an attacker controls.
  ///
  /// In en, this message translates to:
  /// **'Exchange contact codes in person or over a channel you trust, then every message is end-to-end encrypted and stored only on your two devices.'**
  String get homeEmptyBody;

  /// Preview text for a conversation with no messages yet.
  ///
  /// In en, this message translates to:
  /// **'Say hello — the line is encrypted.'**
  String get chatPreviewEmpty;

  /// Conversation-list preview of a group message from someone else.
  ///
  /// In en, this message translates to:
  /// **'{name}: {body}'**
  String chatPreviewSender(String name, String body);

  /// Dismisses a banner or alert.
  ///
  /// In en, this message translates to:
  /// **'Dismiss'**
  String get dismiss;

  /// Confirmation after adding a contact. The second sentence is the nudge to verify; it is advice, not an alarm.
  ///
  /// In en, this message translates to:
  /// **'{name} added. Compare safety numbers when you can.'**
  String contactAdded(String name);

  /// Confirmation after scanning the code of someone already in the contact list (ADR 0021). Nothing was added; the record gained the post-quantum commitment the code carries, which is what lets the post-quantum safety number be shown. 'commitment' is the protocol's term — the code holds a hash of the key, not the key.
  ///
  /// In en, this message translates to:
  /// **'{name} was already in your contacts — their post-quantum commitment was taken from this code.'**
  String contactUpgraded(String name);

  /// ADR 0027: confirmation after scanning an older-format code of someone already held, before their key has arrived. Unlike contactUpgraded, the commitment was NOT taken as binding — anyone could have written it — and the sentence says what it is used for instead.
  ///
  /// In en, this message translates to:
  /// **'{name} was already in your contacts. The post-quantum commitment in this code is not signed, so it will only be used if the key their app sends matches it.'**
  String contactUpgradedUnsigned(String name);

  /// Tab: show my own contact code. Upper case in the design.
  ///
  /// In en, this message translates to:
  /// **'MY CODE'**
  String get addMyCode;

  /// Tab: paste a contact code as text.
  ///
  /// In en, this message translates to:
  /// **'PASTE'**
  String get addPaste;

  /// Tab: scan a contact code with the camera.
  ///
  /// In en, this message translates to:
  /// **'SCAN'**
  String get addScan;

  /// Explains the code is safe to share. The emphasis on PUBLIC is deliberate — people assume a code is a secret.
  ///
  /// In en, this message translates to:
  /// **'Have your contact scan this QR code, or send them the text code over a channel you trust. Codes contain only PUBLIC keys.'**
  String get addMyCodeHelp;

  /// Copies my contact code to the clipboard.
  ///
  /// In en, this message translates to:
  /// **'Copy code'**
  String get addCopyCode;

  /// Confirmation that the code is on the clipboard.
  ///
  /// In en, this message translates to:
  /// **'Code copied'**
  String get addCodeCopied;

  /// Button on the MY CODE tab (24.3) that hands the contact code to the platform's share sheet, or the clipboard where there is none (every platform but Android today).
  ///
  /// In en, this message translates to:
  /// **'Share'**
  String get addShareCode;

  /// Button on the PASTE tab (24.3) that picks an image file and reads a contact code out of the QR in it — the way to use a QR on a platform with no camera scan.
  ///
  /// In en, this message translates to:
  /// **'Open a QR image'**
  String get addOpenImage;

  /// Shown when the chosen image had no readable QR code, could not be read, or the platform has no image decoder (24.3). Load-bearing: it is a quiet 'nothing found', not an error the user did something wrong.
  ///
  /// In en, this message translates to:
  /// **'No code found in that image.'**
  String get addNoCodeInImage;

  /// Label on the field where a pasted code goes.
  ///
  /// In en, this message translates to:
  /// **'Their contact code'**
  String get addTheirCode;

  /// Label on the optional local-name field. The name they chose is used if this is blank.
  ///
  /// In en, this message translates to:
  /// **'Name (optional — overrides theirs)'**
  String get addNameOverride;

  /// Button that checks the code's signature and adds the contact.
  ///
  /// In en, this message translates to:
  /// **'Verify & add'**
  String get addVerifyAndAdd;

  /// Statement under the add button about what the app checks. Until ADR 0027 it said 'a tampered code is rejected', which was not true: nothing signed the post-quantum commitment, and the display name is not signed at all. Codes from a current version sign the commitment and codes from older versions do not, so the post-quantum part is checked in three places rather than 'rejected' outright — and each of the three is real. Keep 'only a suggestion': the name is not checked by anything.
  ///
  /// In en, this message translates to:
  /// **'The code\'s signatures are checked before the contact is added, and a code whose keys were altered is rejected. Its post-quantum part is checked too: against its own signature where it carries one, against anything you already hold for them, and against their key when it arrives. The name in a code is only a suggestion.'**
  String get addSignatureNote;

  /// ADR 0027: a code for someone whose codes are known to sign their post-quantum commitment, carrying no signed one. Both explanations are named because both happen; the instruction is the safe one either way.
  ///
  /// In en, this message translates to:
  /// **'This code is missing the signed post-quantum commitment that {name}\'s codes carry. It may be an old code of theirs, or someone removed it. Nothing was changed — ask {name} for their current code.'**
  String addRefusedCommitStripped(String name);

  /// ADR 0027: an unsigned commitment (a code from an older version, or one whose signature was removed) that disagrees with the key already held. 'Nothing was changed' is the point: before ADR 0027 this flagged the contact 'do not rely on this chat' for good, on the word of whoever wrote the code.
  ///
  /// In en, this message translates to:
  /// **'The post-quantum commitment in this code does not match the key {name}\'s app sent, and nothing in the code signs it, so it may have been altered. Nothing was changed. Compare the safety number with {name} instead.'**
  String addRefusedUnsignedCommit(String name);

  /// 42.3: the pasted or scanned code is this account's own — any of its devices'. Nothing is added.
  ///
  /// In en, this message translates to:
  /// **'That is your own contact code.'**
  String get addRefusedOwnCode;

  /// 42.3: a code for someone already in the contact list that brings nothing new, or someone already held answering a connect invite (the ceremony never changes a contact already held). {name} is the contact as named on this device.
  ///
  /// In en, this message translates to:
  /// **'{name} is already in your contacts.'**
  String addRefusedAlreadyContact(String name);

  /// 42.3 security warning: the code names the device of {name}, a contact already held, but a different identity key. A device does not change identity, so the code is refused and the contact left as it was.
  ///
  /// In en, this message translates to:
  /// **'This code is for a different identity than the one you hold for {name}. Nothing was changed.'**
  String addRefusedOtherIdentity(String name);

  /// 42.3 security warning (ADR 0022): the device named by this code has already proved possession of a different account's key than the account this code declares. A proved device does not change account, so the code is refused and nothing is added. {name} is the name the code suggests — there is no held contact for it yet.
  ///
  /// In en, this message translates to:
  /// **'The device in this code has already proved it belongs to a different account than {name} claims here. Nothing was added — do not trust this code.'**
  String addRefusedProvenElsewhere(String name);

  /// 42.3 security warning: the code carries a SIGNED post-quantum commitment other than the one held for {name}. Either they reset their identity (the honest path is deleting and re-adding them) or the key was substituted. 'commitment' is the protocol's term — the code holds a hash of the key.
  ///
  /// In en, this message translates to:
  /// **'The post-quantum commitment in this code is not the one you hold for {name}. If they reset their identity, delete the contact and add them again; otherwise do not trust this code.'**
  String addRefusedCommitChanged(String name);

  /// 42.3 security warning: the key behind {name}'s post-quantum safety number was confirmed by comparing it, and the commitment in this code does not commit to it. The code is what is wrong; nothing was changed.
  ///
  /// In en, this message translates to:
  /// **'The post-quantum commitment in this code does not match the key you confirmed for {name}. Do not trust this code.'**
  String addRefusedCommitMissesKey(String name);

  /// 42.3 security warning, the strongest of these: {name}'s app sent a post-quantum key, and the commitment {name} signed in this code does not match it — evidence of a substituted key. The key is refused, the contact flagged and a warning put in the chat; this sentence says so at the moment of the scan.
  ///
  /// In en, this message translates to:
  /// **'The post-quantum key held for {name} does not match the commitment in this code. It has been refused and the contact is flagged. Do not rely on this chat until you have spoken to {name} on another channel.'**
  String addRefusedKeyMismatch(String name);

  /// 42.3: the code failed the protocol's checks — not a contact code, unreadable, or a signature, certificate or commitment signature that does not verify (possible tampering). One sentence for all of them: what the person should do is the same.
  ///
  /// In en, this message translates to:
  /// **'This code did not verify: it is not a Z contact code, or it was damaged or changed after its owner made it. Nothing was added — ask them for their code again.'**
  String get addRefusedInvalidCode;

  /// Add contact: a code that verified could not be added — the store refused a write. One line, never the error's own text.
  ///
  /// In en, this message translates to:
  /// **'This device could not add the contact. Check that it has space free, then try again.'**
  String get addFailedOther;

  /// Instruction on the camera scanning screen.
  ///
  /// In en, this message translates to:
  /// **'Point the camera at their Z code.'**
  String get addScanPrompt;

  /// Conversation-list preview of an attachment. The paperclip leads in left-to-right scripts; a right-to-left layout may want it after the name, which is why this is a whole string rather than a prefix.
  ///
  /// In en, this message translates to:
  /// **'📎 {name}'**
  String chatPreviewFile(String name);

  /// Validation: the connection test was pressed with an empty address.
  ///
  /// In en, this message translates to:
  /// **'Enter your relay address first.'**
  String get onbEnterRelayFirst;

  /// Result of a successful connection test.
  ///
  /// In en, this message translates to:
  /// **'Connected — the relay is reachable.'**
  String get onbRelayReachable;

  /// Validation: continue was pressed with no display name. The parenthetical answers the unspoken 'who can see this'.
  ///
  /// In en, this message translates to:
  /// **'Pick a display name (only your contacts ever see it).'**
  String get onbPickName;

  /// File-picker title when restoring.
  ///
  /// In en, this message translates to:
  /// **'Choose your Z backup'**
  String get onbChooseBackup;

  /// The chosen file is not a .zbk or .zid.
  ///
  /// In en, this message translates to:
  /// **'That file is not a Z backup.'**
  String get onbNotABackup;

  /// Restore failed. Deliberately does NOT say which of the two, because saying so would tell an attacker holding the file whether a guess was close.
  ///
  /// In en, this message translates to:
  /// **'Restore failed: wrong secret, or the file is damaged.'**
  String get onbRestoreFailed;

  /// A recovery code typed (restore, the backup's check, automatic backup) has the wrong number of characters once its ZBK prefix, spaces and dashes are taken out. {total} is how many a code has, {count} how many this one had.
  ///
  /// In en, this message translates to:
  /// **'A recovery code is {total} characters, and this one has {count}. Check what you typed, then try again.'**
  String recoveryCodeLength(int total, int count);

  /// A recovery code typed holds a character that is in no code (Crockford base32 has no U, for one). {character} is that character, as the code was read, in capitals.
  ///
  /// In en, this message translates to:
  /// **'\"{character}\" is not part of a recovery code. Check what you typed, then try again.'**
  String recoveryCodeCharacter(String character);

  /// A recovery code typed has the right length and characters, but its last character, a checksum, does not match: a typo somewhere.
  ///
  /// In en, this message translates to:
  /// **'That recovery code has a typo. Check the characters, then try again.'**
  String get recoveryCodeTypo;

  /// Restore refused on sight, before the recovery code is asked for: the chosen .zbk archive is of a newer format version than this build can read. Updating the app and choosing the same file again restores it.
  ///
  /// In en, this message translates to:
  /// **'This backup was made by a newer version of Z. Update Z first, then restore it — the backup itself is untouched.'**
  String get onbBackupTooNew;

  /// Label on the recovery-code field.
  ///
  /// In en, this message translates to:
  /// **'Recovery code'**
  String get onbRecoveryCode;

  /// Help text under the recovery-code field.
  ///
  /// In en, this message translates to:
  /// **'The 25-character code you saved when you made this backup.'**
  String get onbRecoveryCodeHelp;

  /// Dismisses a dialog without acting.
  ///
  /// In en, this message translates to:
  /// **'Cancel'**
  String get cancel;

  /// Confirms a restore.
  ///
  /// In en, this message translates to:
  /// **'Restore'**
  String get onbRestore;

  /// Dialog title when the archive is passphrase-protected rather than code-protected.
  ///
  /// In en, this message translates to:
  /// **'Backup passphrase'**
  String get onbBackupPassphrase;

  /// Label on a passphrase field.
  ///
  /// In en, this message translates to:
  /// **'Passphrase'**
  String get passphrase;

  /// Confirms a passphrase entry.
  ///
  /// In en, this message translates to:
  /// **'Unlock'**
  String get unlock;

  /// Label on the display-name field.
  ///
  /// In en, this message translates to:
  /// **'Display name'**
  String get onbDisplayName;

  /// Help text: the name travels in the contact code, not to a server.
  ///
  /// In en, this message translates to:
  /// **'Shared only inside your encrypted contact code'**
  String get onbDisplayNameHelp;

  /// Label on the relay field, shown only with developer options open.
  ///
  /// In en, this message translates to:
  /// **'Relay address (developer)'**
  String get onbRelayAddress;

  /// Help text under the relay field.
  ///
  /// In en, this message translates to:
  /// **'Custom or self-hosted relay. Leave as-is to use the default zmessengers.com relay.'**
  String get onbRelayHelp;

  /// The connection test is in flight.
  ///
  /// In en, this message translates to:
  /// **'Testing…'**
  String get onbTesting;

  /// Starts a connection test against the relay address.
  ///
  /// In en, this message translates to:
  /// **'Test connection'**
  String get onbTestConnection;

  /// Primary action: generate a new identity and finish onboarding.
  ///
  /// In en, this message translates to:
  /// **'Create my identity'**
  String get onbCreateIdentity;

  /// The first screen: creating the identity failed — the store refused a write, or the app could not start on it. One line, never the error's own text.
  ///
  /// In en, this message translates to:
  /// **'This device could not set up your identity. Check that it has space free, then try again.'**
  String get onbCreateFailed;

  /// Secondary action: restore an existing identity from a .zbk or .zid.
  ///
  /// In en, this message translates to:
  /// **'Restore from a backup'**
  String get onbRestoreFromBackup;

  /// Secondary action: become an additional device of an account that already exists.
  ///
  /// In en, this message translates to:
  /// **'Link to an existing account'**
  String get onbLinkExisting;

  /// Collapses the developer section.
  ///
  /// In en, this message translates to:
  /// **'Hide developer options'**
  String get onbHideDevOptions;

  /// Expands the developer section.
  ///
  /// In en, this message translates to:
  /// **'Developer options'**
  String get onbDevOptions;

  /// Footnote on the onboarding screen. Both halves matter: it is generated here, and it does not leave in the clear.
  ///
  /// In en, this message translates to:
  /// **'Your identity is a cryptographic key pair generated on this device. It never leaves it unencrypted.'**
  String get onbIdentityNote;

  /// Validation on the create-group screen.
  ///
  /// In en, this message translates to:
  /// **'Pick a group name and at least one member.'**
  String get grpNeedNameAndMember;

  /// Title of the create-group screen.
  ///
  /// In en, this message translates to:
  /// **'New group'**
  String get grpNew;

  /// Label on the group-name field.
  ///
  /// In en, this message translates to:
  /// **'Group name'**
  String get grpName;

  /// Help text: the name is shared with members, and there is no group key — each member gets their own encrypted copy.
  ///
  /// In en, this message translates to:
  /// **'Members see this name. Messages are end-to-end encrypted to each member individually.'**
  String get grpNameHelp;

  /// Empty state: a group needs contacts to invite.
  ///
  /// In en, this message translates to:
  /// **'Add some contacts first.'**
  String get grpAddContactsFirst;

  /// Create button, with the number of members selected.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{Create group (1 member)} other{Create group ({count} members)}}'**
  String grpCreateWithCount(int count);

  /// Opens the add-members screen, and titles it.
  ///
  /// In en, this message translates to:
  /// **'Add members'**
  String get grpAddMembers;

  /// Confirms an addition.
  ///
  /// In en, this message translates to:
  /// **'Add'**
  String get add;

  /// Confirmation dialog title.
  ///
  /// In en, this message translates to:
  /// **'Leave this group?'**
  String get grpLeaveTitle;

  /// Confirmation dialog body. The second sentence matters: leaving does not delete what you already have.
  ///
  /// In en, this message translates to:
  /// **'You will stop receiving its messages. Your copy of the history stays on this device.'**
  String get grpLeaveBody;

  /// Confirms leaving a group.
  ///
  /// In en, this message translates to:
  /// **'Leave'**
  String get grpLeave;

  /// Shown after leaving and deleting a group.
  ///
  /// In en, this message translates to:
  /// **'Group removed'**
  String get grpRemoved;

  /// Subtitle on a group you have left.
  ///
  /// In en, this message translates to:
  /// **'You are no longer in this group'**
  String get grpNoLongerIn;

  /// Subtitle on the group screen. The clause after the separator is the design statement: no group key, one encrypted copy per member.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 member · every message is end-to-end encrypted to each member} other{{count} members · every message is end-to-end encrypted to each member}}'**
  String grpMemberCount(int count);

  /// The current user's row in the member list, when they created the group.
  ///
  /// In en, this message translates to:
  /// **'You (admin)'**
  String get grpYouAdmin;

  /// The current user's row in the member list.
  ///
  /// In en, this message translates to:
  /// **'You'**
  String get grpYou;

  /// A member whose contact record is missing.
  ///
  /// In en, this message translates to:
  /// **'Unknown'**
  String get grpUnknown;

  /// Badge next to the member who administers the group. Lower case: it sits as a chip, not a sentence.
  ///
  /// In en, this message translates to:
  /// **'admin'**
  String get grpAdmin;

  /// Removes the selected member.
  ///
  /// In en, this message translates to:
  /// **'Remove from group'**
  String get grpRemoveFromGroup;

  /// Title of the confirmation before removing a group member.
  ///
  /// In en, this message translates to:
  /// **'Remove member?'**
  String get grpRemoveTitle;

  /// The warning before removing a group member. {name} is the member's display name. The change is signed and fanned out to every member.
  ///
  /// In en, this message translates to:
  /// **'{name} will be removed from the group for everyone, and cannot be added back without a new invitation. There is no undo.'**
  String grpRemoveBody(String name);

  /// Confirm button on the remove-member dialog.
  ///
  /// In en, this message translates to:
  /// **'Remove'**
  String get grpRemoveConfirm;

  /// Action in the group screen's menu.
  ///
  /// In en, this message translates to:
  /// **'Leave group'**
  String get grpLeaveGroup;

  /// Footnote on the group screen. This is the whole group design in three clauses; keep all three.
  ///
  /// In en, this message translates to:
  /// **'Groups have no server-side existence: the relay never learns the group\'s name or member list. Each message is sent as separate end-to-end encrypted copies over your verified 1:1 channels.'**
  String get grpFootnote;

  /// The group screen's version of ciMsgPqBody, under ciMsgPqTitle: every member's channels, and the user's own other devices, are post-quantum both ways. A group message is one pairwise copy per member, so this is only true when it is true of each of them. It does not say 'with every member': a member who is not a contact on this device is sent nothing, so has no channel to describe.
  ///
  /// In en, this message translates to:
  /// **'New messages in this group, in both directions, are protected by the post-quantum key exchange (ML-KEM-768) as well as X25519, on every device they reach.'**
  String get grpMsgPqBody;

  /// Connection test failed. {url} is the normalised address that was tried. 'Live' is the wording a hosting dashboard uses; keep it recognisable.
  ///
  /// In en, this message translates to:
  /// **'Could not reach a relay at {url}.\nCheck the address and that it shows Live in your host dashboard.'**
  String onbRelayUnreachableAt(String url);

  /// Heading on the pairing confirmation step.
  ///
  /// In en, this message translates to:
  /// **'Compare the safety code'**
  String get linkCompareTitle;

  /// Instruction above the SAS code. BOTH is emphasised because comparing on one screen proves nothing.
  ///
  /// In en, this message translates to:
  /// **'This exact code must show on BOTH devices:'**
  String get linkCompareBody;

  /// The whole point of the SAS. A mismatch is the machine-in-the-middle case, and the user must be told to stop rather than to retry.
  ///
  /// In en, this message translates to:
  /// **'If they differ, cancel — someone may be intercepting the link.'**
  String get linkCompareWarn;

  /// Rejects the pairing because the codes did not match.
  ///
  /// In en, this message translates to:
  /// **'They differ — cancel'**
  String get linkTheyDiffer;

  /// Confirms the codes matched and completes the link.
  ///
  /// In en, this message translates to:
  /// **'They match'**
  String get linkTheyMatch;

  /// Success confirmation after linking.
  ///
  /// In en, this message translates to:
  /// **'Device linked. It now carries your account and contacts.'**
  String get linkDone;

  /// The pairing was abandoned, by either side.
  ///
  /// In en, this message translates to:
  /// **'Link cancelled.'**
  String get linkCancelled;

  /// On the existing device (Settings → Linked devices → Link a device), when the new device speaks an older pairing ceremony. {version} is the pairing version it spoke, 1 or 2. Linking needs both devices on this version or later, and there is no fallback to the older ceremony, so the person must be told which device to update: the one being added.
  ///
  /// In en, this message translates to:
  /// **'The device you are adding is running an older version of Z: it asked to link with pairing version {version}, which this version no longer answers. Update Z on that device, then link it again.'**
  String linkNewDeviceOlder(int version);

  /// On the new device, when nothing answered. The likeliest cause is that the device it is linking from runs an older version, which listens where an older pairing ceremony speaks; this version never falls back to it. Says which device to update — the one the person is linking from — and the other likely cause, a code not yet entered there. And the one this device cannot see: someone else who saw the code took the other device's side of the link over before this device got there, which that device then says; this device keeps its code across attempts, so the person gets a new one by going back and choosing "Link to an existing account" (onbLinkExisting) again.
  ///
  /// In en, this message translates to:
  /// **'Your other device did not answer. It may be running an older version of Z, which cannot link with this one: update Z on the device you are linking from, then start again. If it is up to date, check that this device\'s code was entered there. If it says another connection took over the link, someone else may have seen this code: go back, choose \"Link to an existing account\" again for a new code, and keep it to yourself.'**
  String get linkHostMayBeOlder;

  /// On the new device, after an attempt that got as far as the other device's answer. Each attempt past that point is spent and the next one needs a new code, which the screen now shows; the person must enter the new one, not the old.
  ///
  /// In en, this message translates to:
  /// **'This device now shows a new code: enter it on your other device to try again.'**
  String get linkNewCode;

  /// On either linking screen, when the link stopped for a reason no other message names: the other device broke a rule of the ceremony, or something this device did not expect went wrong. Never followed by the error's own text, which is in English and means nothing to the reader.
  ///
  /// In en, this message translates to:
  /// **'The link failed. Start again on both devices.'**
  String get linkFailedOther;

  /// On either linking screen, when this device could not open its connection to the relay at all: no network, nothing listening at the relay's address, an address that answers but is not a relay, or a secure connection that could not be made.
  ///
  /// In en, this message translates to:
  /// **'This device could not reach the relay. Check that it is online and that the relay address is right, then start again on both devices.'**
  String get linkRelayUnreachable;

  /// On the existing device (Link a device), when what was typed into the pairing code field cannot be a pairing code: too short, or too few of its characters are ones a code has. Nothing was sent.
  ///
  /// In en, this message translates to:
  /// **'That is not a pairing code. Enter the whole code the new device shows, then try again.'**
  String get linkNotACode;

  /// On the existing device, after its person confirmed the codes match: the new device never said its person confirmed too — they said the codes differ, or did not answer within the wait (about forty seconds). The account was not sent and nothing was linked; the person starts again on both devices.
  ///
  /// In en, this message translates to:
  /// **'The new device did not confirm the code in time, or its person said the codes differ, so nothing was sent to it. Start again on both devices, and confirm on both within about forty seconds of each other.'**
  String get linkPeerUnconfirmed;

  /// On the existing device, when its person confirmed the codes long after the new device's person did: the new device stops waiting for the account about forty seconds after its own confirmation, so it would have stopped before the account reached it. Nothing was sent and nothing linked.
  ///
  /// In en, this message translates to:
  /// **'The new device stopped waiting for this one, so nothing was sent to it. Start again on both devices, and confirm on both within about forty seconds of each other.'**
  String get linkPeerGaveUp;

  /// On the existing device, after the account was sent: the new device never reported it installed — it had stopped waiting, or could not open or install it — so it was not added. Sometimes the new device installed the account all the same: its report of that was lost, the connection to the relay closed once the account had gone, or installing took longer than this device waits. That device is not on the account; wiping it (Settings → Wipe everything, as stWipe words it) puts it back to where it can be linked again, with no reinstall.
  ///
  /// In en, this message translates to:
  /// **'The new device did not finish linking, and this device has not added it. Start again on both devices. If the new device shows your chats anyway, it is not on your account: on it, open Settings → Wipe everything, then link it again.'**
  String get linkPeerUnfinished;

  /// On the existing device, when its own connection to the relay closed after it began sending the account and before the new device reported it installed. This device cannot tell whether the account reached the relay, so the new device may have it or may be waiting for it; nothing was added. A new device that shows the person's chats anyway is not on the account, and is wiped (Settings → Wipe everything, as stWipe words it) before it is linked again.
  ///
  /// In en, this message translates to:
  /// **'This device\'s connection to the relay dropped while it was sending your account, before the new device said it had it, so this device has not added it: your account may or may not have reached the new device. Start again on both devices. If the new device shows your chats anyway, it is not on your account: on it, open Settings → Wipe everything, then link it again.'**
  String get linkEnrolmentInterrupted;

  /// On the existing device, when the relay refused the frame that carries the account to the new device — its store was full, or it was taking too much from this device at once. Nothing reached the new device and nothing was added.
  ///
  /// In en, this message translates to:
  /// **'The relay did not take your account for the new device, so nothing was sent and this device has not added it. Start again on both devices in a little while.'**
  String get linkEnrolmentRefused;

  /// On the new device, after its person confirmed the codes match: the device it is linking from never sent the account within the wait — its person said the codes differ, confirmed too late or left its link screen, or it stopped, or its connection to the relay dropped while it sent the account, or the relay did not take it. Nothing was installed.
  ///
  /// In en, this message translates to:
  /// **'Your other device did not send your account in time: its person may have said the codes differ, confirmed too late or left its link screen, or it could not get your account to the relay. Start again on both devices, and confirm on both within about forty seconds of each other.'**
  String get linkNoEnrolment;

  /// On either linking screen, when a wait ran out that no other message explains: the other device, or the relay, did not answer in time.
  ///
  /// In en, this message translates to:
  /// **'The link timed out. Check that both devices are online, then start again on both.'**
  String get linkTimedOut;

  /// On either linking screen, when this device's connection to the relay closed in the middle of the link.
  ///
  /// In en, this message translates to:
  /// **'The connection to the relay was lost during the link. Check that both devices are online, then start again on both.'**
  String get linkConnectionLost;

  /// On the new device, after the account arrived: it did not open — it was spoiled on its way, or broke a rule every account sent this way keeps — or saving it on this device failed. Nothing was linked, and the other device has not added this one; the person starts again on both devices.
  ///
  /// In en, this message translates to:
  /// **'This device could not open or install the account your other device sent, so it is not linked. Check that this device has space free, then start again on both devices.'**
  String get linkInstallFailed;

  /// On the new device, when the relay closed its connection because another connection logged in as this link's mailbox. That mailbox comes from the pairing code alone, so whoever did it has seen the code. That connection can tell the other device that this one confirmed and installed the account, so the other device may list this one although it is not linked; the person revokes it there (Settings → Linked devices, as stSettings and stLinkedDevices word them). This device shows a new code for the next attempt.
  ///
  /// In en, this message translates to:
  /// **'Another connection took over this link, so this device is not linked: someone else may have seen the code. Start again on both devices with the new code, and keep it to yourself. If your other device lists this one anyway, revoke it there, under Settings → Linked devices.'**
  String get linkTakenOver;

  /// On the existing device, when the relay closed its connection because another connection logged in as this link's mailbox — someone else who has seen the pairing code. Nothing was added, and this device will not use that code again; the new device is closed the same way if it is still linking, and then shows a new code, and otherwise is sent back for one ("Link to an existing account", as onbLinkExisting words it). The new device may have installed the account all the same; it is not on the account, and is wiped (Settings → Wipe everything, as stWipe words it) before it is linked again.
  ///
  /// In en, this message translates to:
  /// **'Another connection took over this link, so this device has not added the new one: someone else may have seen the code, and this device will not use it again. Start again with a new code: if the new device still shows the old one, go back there and choose \"Link to an existing account\" again. If the new device shows your chats anyway, it is not on your account: on it, open Settings → Wipe everything, then link it again.'**
  String get linkHostTakenOver;

  /// On the existing device (Link a device), when the code typed is one it saw taken over in an earlier attempt: someone else logged in as that link's mailbox, and still has the code. Nothing was sent. The person gets a new code on the new device by going back and choosing "Link to an existing account" (onbLinkExisting) again.
  ///
  /// In en, this message translates to:
  /// **'This device will not use that code again: another connection took over a link with it, so someone else may have seen it. On the new device, go back and choose \"Link to an existing account\" again for a new code, then enter that one here.'**
  String get linkCodeSpent;

  /// On the existing device (Link a device), when the code typed is one whose link here ended without linking once the relay had said it took this device's answer for the new device: stopped (its person left the screen, or entered the code again), the digits said to differ, a wait run out, or a connection dropped. The new device takes no second answer, so the code cannot link. Nothing was sent. The person gets a new code on the new device by going back and choosing "Link to an existing account" (onbLinkExisting) again.
  ///
  /// In en, this message translates to:
  /// **'That code was used in a link that did not finish: the new device already has this device\'s answer to it, and will not take another. On the new device, go back and choose \"Link to an existing account\" again for a new code, then enter that one here.'**
  String get linkCodeAnswered;

  /// Title of the screen that adds a device, and the action that opens it.
  ///
  /// In en, this message translates to:
  /// **'Link a device'**
  String get linkADevice;

  /// Instructions on the existing device. The quoted phrase must match the button label on the other screen.
  ///
  /// In en, this message translates to:
  /// **'On the device you want to add, install Z and choose \"Link to an existing account\". It will show a pairing code — enter it here.'**
  String get linkHostHelp;

  /// Label on the pairing-code field.
  ///
  /// In en, this message translates to:
  /// **'Pairing code'**
  String get linkPairingCode;

  /// Button that starts pairing from the entered code.
  ///
  /// In en, this message translates to:
  /// **'Link device'**
  String get linkDeviceAction;

  /// Reassures on the link-device screen that linking establishes the verified connection AND that messages and contacts now sync live across a person's own devices (self-sync is wired).
  ///
  /// In en, this message translates to:
  /// **'Your linked devices stay in sync: the messages you send and receive appear on all of them, and your contacts come across too. Linking sets up the trusted, verified connection they travel over.'**
  String get linkSyncNote;

  /// Title of the screen on the device being added.
  ///
  /// In en, this message translates to:
  /// **'Link to an account'**
  String get linkToAccount;

  /// Instructions on the new device. The menu path must match the real one.
  ///
  /// In en, this message translates to:
  /// **'On your existing device, open Settings → Linked devices → \"Link a device\", then enter the code below.'**
  String get linkJoinHelp;

  /// Copies the shown code to the clipboard.
  ///
  /// In en, this message translates to:
  /// **'Copy code'**
  String get copyCode;

  /// Label on the relay field in the developer section.
  ///
  /// In en, this message translates to:
  /// **'Relay address (developer)'**
  String get relayAddressDev;

  /// Help text under the relay field on the linking screen.
  ///
  /// In en, this message translates to:
  /// **'Custom or self-hosted relay. Leave as-is for the default zmessengers.com relay.'**
  String get relayHelpLink;

  /// Collapses the developer section.
  ///
  /// In en, this message translates to:
  /// **'Hide developer options'**
  String get hideDevOptions;

  /// Expands the developer section.
  ///
  /// In en, this message translates to:
  /// **'Developer options'**
  String get devOptions;

  /// Begins pairing from the new device.
  ///
  /// In en, this message translates to:
  /// **'Start linking'**
  String get linkStart;

  /// Confirmation dialog title for revoking a linked device.
  ///
  /// In en, this message translates to:
  /// **'Revoke this device?'**
  String get linkRevokeTitle;

  /// Confirmation body. {device} is the device's id. Irreversibility is the point of the warning.
  ///
  /// In en, this message translates to:
  /// **'Messages will stop syncing to \"{device}\", and your contacts will no longer deliver to it. This can\'t be undone — to use that device again you would link it fresh.'**
  String linkRevokeBody(String device);

  /// Confirms revoking a device.
  ///
  /// In en, this message translates to:
  /// **'Revoke'**
  String get revoke;

  /// Title of the linked-devices list.
  ///
  /// In en, this message translates to:
  /// **'Linked devices'**
  String get linkedDevices;

  /// Empty state on the linked-devices list.
  ///
  /// In en, this message translates to:
  /// **'No other devices linked yet.'**
  String get linkNoneYet;

  /// Shown on a device that is not the account root. It cannot administer the device list.
  ///
  /// In en, this message translates to:
  /// **'This is a linked device. Adding or revoking devices is done from your main device — the one that created the account.'**
  String get linkNotRoot;

  /// Footnote explaining what revocation does: it is a re-signed list, not a request to a server.
  ///
  /// In en, this message translates to:
  /// **'Each device has its own keys. Revoking one re-signs your device list so your contacts immediately stop trusting it.'**
  String get linkRevokeNote;

  /// Marks the row for the device you are holding.
  ///
  /// In en, this message translates to:
  /// **'This device'**
  String get linkThisDevice;

  /// Shows the start of a device's key fingerprint. The ellipsis means it is truncated.
  ///
  /// In en, this message translates to:
  /// **'Key {fingerprint}…'**
  String linkKeyFingerprint(String fingerprint);

  /// Action that revokes the selected device.
  ///
  /// In en, this message translates to:
  /// **'Revoke device'**
  String get linkRevokeDevice;

  /// Title of the backup screen.
  ///
  /// In en, this message translates to:
  /// **'Backup'**
  String get backupTitle;

  /// Status when no backup has been made.
  ///
  /// In en, this message translates to:
  /// **'No backup yet'**
  String get backupNoneYet;

  /// Status line; {when} is a relative time such as 'yesterday'.
  ///
  /// In en, this message translates to:
  /// **'Last backup {when}'**
  String backupLastTaken(String when);

  /// Shown when there is no backup. It states the consequence plainly because there is no recovery path to fall back on.
  ///
  /// In en, this message translates to:
  /// **'Your messages live only on this device. If you lose it, they are gone — there is no copy on any server.'**
  String get backupNoneBody;

  /// Shown when a backup exists but may not have been copied off the device. {size} is e.g. '4.2 MB'.
  ///
  /// In en, this message translates to:
  /// **'{size} · kept on this device. Save a copy somewhere else so a lost phone does not take it with them.'**
  String backupExistsBody(String size);

  /// A backup is being written.
  ///
  /// In en, this message translates to:
  /// **'Working…'**
  String get backupWorking;

  /// Starts a backup.
  ///
  /// In en, this message translates to:
  /// **'Create a backup'**
  String get backupCreate;

  /// Explains what goes into a backup and what protects it.
  ///
  /// In en, this message translates to:
  /// **'Every message, contact, group and attachment, encrypted with a recovery code only you hold.'**
  String get backupCreateHelp;

  /// Exports the latest backup through the platform file picker.
  ///
  /// In en, this message translates to:
  /// **'Save a copy…'**
  String get backupSaveCopy;

  /// Why to export: a backup on the lost phone is no backup.
  ///
  /// In en, this message translates to:
  /// **'Put the latest backup somewhere off this device.'**
  String get backupSaveCopyHelp;

  /// Toggle for scheduled backups.
  ///
  /// In en, this message translates to:
  /// **'Back up automatically'**
  String get backupAuto;

  /// Shown when automatic backup is on. The second sentence is the trade-off being accepted.
  ///
  /// In en, this message translates to:
  /// **'Every {days} days, using the recovery code you saved. That code is kept on this device to make it possible.'**
  String backupAutoOnHelp(int days);

  /// Shown when automatic backup is off, stating what turning it on costs.
  ///
  /// In en, this message translates to:
  /// **'Off. Turning it on stores your recovery code on this device, so a backup can run without you.'**
  String get backupAutoOffHelp;

  /// The long explanation at the foot of the backup screen. Two paragraphs, separated by a blank line: what a restore does and does not do, then where the encryption happens and what losing the code means. Keep both, and keep 'which is the point' — the irrecoverability is a design choice, not a shortcoming.
  ///
  /// In en, this message translates to:
  /// **'A backup restores your history onto a new device. It does not restore your live conversations — those re-handshake by themselves the first time you message someone, and the other person sees nothing unusual.\n\nThe backup never touches the relay. It is encrypted here, on this device, and only the recovery code opens it. Lose the code and the file cannot be opened by anyone — there is no server-side way in, which is the point.'**
  String get backupFootnote;

  /// First stage of writing a backup.
  ///
  /// In en, this message translates to:
  /// **'Preparing…'**
  String get backupPreparing;

  /// Progress stage.
  ///
  /// In en, this message translates to:
  /// **'Packing messages…'**
  String get backupPackingMessages;

  /// Progress stage.
  ///
  /// In en, this message translates to:
  /// **'Packing attachments…'**
  String get backupPackingAttachments;

  /// Last stage of writing a backup.
  ///
  /// In en, this message translates to:
  /// **'Finishing…'**
  String get backupFinishing;

  /// Success confirmation.
  ///
  /// In en, this message translates to:
  /// **'Backup created. Save a copy somewhere safe.'**
  String get backupCreated;

  /// The backup could not be written: the store full or not writable, or the vault refusing a read. One line in the reader's language, never the error's own text.
  ///
  /// In en, this message translates to:
  /// **'The backup could not be written. Check that this device has space free, then try again.'**
  String get backupFailed;

  /// Confirms turning scheduled backups off, and that the stored code is gone with it.
  ///
  /// In en, this message translates to:
  /// **'Automatic backup off. The stored code was erased.'**
  String get backupAutoOff;

  /// Confirms turning scheduled backups on.
  ///
  /// In en, this message translates to:
  /// **'Z will back up every 7 days with that code.'**
  String get backupAutoOn;

  /// The export through the file picker succeeded.
  ///
  /// In en, this message translates to:
  /// **'Copy saved.'**
  String get backupCopySaved;

  /// The export failed but the backup itself is fine. Says where it is rather than implying it did not happen.
  ///
  /// In en, this message translates to:
  /// **'That backup is too large for this device\'s file picker. It is still saved in the app as {name}.'**
  String backupTooLargeForPicker(String name);

  /// The backup was written, but handing a copy to the place the person chose failed: the save dialog, or writing the file there. Names the Save a copy… row (backupSaveCopy). One line, never the error's own text.
  ///
  /// In en, this message translates to:
  /// **'The backup is made, but this device could not save a copy there. Try Save a copy… again, or choose another place.'**
  String get backupSaveFailed;

  /// A file size in kilobytes.
  ///
  /// In en, this message translates to:
  /// **'{kb} KB'**
  String sizeKb(String kb);

  /// A file size in megabytes.
  ///
  /// In en, this message translates to:
  /// **'{mb} MB'**
  String sizeMb(String mb);

  /// Relative time, under a minute ago.
  ///
  /// In en, this message translates to:
  /// **'just now'**
  String get timeJustNow;

  /// Relative time in minutes.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 min ago} other{{count} min ago}}'**
  String timeMinutesAgo(int count);

  /// Relative time in hours.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 h ago} other{{count} h ago}}'**
  String timeHoursAgo(int count);

  /// Relative time, one day ago.
  ///
  /// In en, this message translates to:
  /// **'yesterday'**
  String get timeYesterday;

  /// Relative time in days, always two or more.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, other{{count} days ago}}'**
  String timeDaysAgo(int count);

  /// Title of the dialog showing a freshly generated recovery code.
  ///
  /// In en, this message translates to:
  /// **'Your recovery code'**
  String get backupCodeTitle;

  /// Instruction with the recovery code. 'separate from the backup file' matters: either alone is harmless, together they are the whole history.
  ///
  /// In en, this message translates to:
  /// **'Write this down and keep it somewhere separate from the backup file itself. It is the only thing that opens the backup.'**
  String get backupCodeWriteDown;

  /// The second half of the recovery-code warning. It explains WHY irrecoverability is a feature; a translation that makes it sound like an apology loses the point.
  ///
  /// In en, this message translates to:
  /// **'Nobody can recover it for you — not us, not the relay, not with a court order. That is deliberate, and it is the reason nobody can be compelled to hand over your messages either.'**
  String get backupCodeNobodyCan;

  /// Copies text to the clipboard.
  ///
  /// In en, this message translates to:
  /// **'Copy'**
  String get copy;

  /// Confirms the code is on the clipboard.
  ///
  /// In en, this message translates to:
  /// **'Code copied'**
  String get codeCopied;

  /// Confirms the user has recorded the recovery code, and dismisses the dialog.
  ///
  /// In en, this message translates to:
  /// **'I have written it down'**
  String get backupCodeWritten;

  /// The typed code is well-formed but is not the code for this backup — so the user has a code, just the wrong one.
  ///
  /// In en, this message translates to:
  /// **'That is a valid code, but not this one.'**
  String get backupWrongCode;

  /// Returns to the previous step of a multi-step dialog without cancelling it. Distinct from cancel, which abandons the whole flow.
  ///
  /// In en, this message translates to:
  /// **'Back'**
  String get back;

  /// Submits the current step of a dialog. Generic; used where the action is self-evident from the dialog above it.
  ///
  /// In en, this message translates to:
  /// **'Confirm'**
  String get confirm;

  /// Title of the dialog asking the user to re-type the recovery code they were just shown, to prove they recorded it.
  ///
  /// In en, this message translates to:
  /// **'Type it back'**
  String get backupConfirmTitle;

  /// Explains why the code must be typed back. The second sentence is load-bearing: without it users retype in a panic about exact formatting, and the check is in fact case- and separator-insensitive.
  ///
  /// In en, this message translates to:
  /// **'So we know it is written down correctly. Capitals, spacing and dashes do not matter.'**
  String get backupConfirmBody;

  /// Title of the dialog asking for a recovery code the user ALREADY has, in order to turn on automatic backup. The English matches backupCodeTitle but the situation is the opposite one — that dialog hands out a new code, this one asks for an existing one — so a locale that distinguishes giving from asking must render them differently.
  ///
  /// In en, this message translates to:
  /// **'Your recovery code'**
  String get backupAskCodeTitle;

  /// The cost of turning on automatic backup, stated before the user agrees to it. The clause after the dash is the whole warning: storing the code trades some of the backup's independence from the device for convenience. A translation that drops it turns an informed choice into a silent one.
  ///
  /// In en, this message translates to:
  /// **'Type the code you saved. It is stored on this device so a backup can run on its own — anyone who can already open this app could then open your backup files too.'**
  String get backupAskCodeBody;

  /// Confirms turning automatic backup on, using the code just typed.
  ///
  /// In en, this message translates to:
  /// **'Turn on'**
  String get backupAskCodeTurnOn;

  /// Commits an edit made in a dialog. Generic.
  ///
  /// In en, this message translates to:
  /// **'Save'**
  String get save;

  /// Confirms a destructive action in a dialog. Generic; the dialog above it says what is being deleted.
  ///
  /// In en, this message translates to:
  /// **'Delete'**
  String get delete;

  /// Shown in place of the whole contact screen when the contact was deleted while the screen was open — a state, not a confirmation of an action the user just took.
  ///
  /// In en, this message translates to:
  /// **'Contact removed'**
  String get ciContactRemoved;

  /// The first 16 characters of the contact's routing id, shown small under their name for support and debugging. 'routing id' is the protocol's term (§18.7) and is deliberately not translated into a friendlier word: it is the mailbox address, not an account name.
  ///
  /// In en, this message translates to:
  /// **'routing id: {id}…'**
  String ciRoutingId(String id);

  /// Banner heading. {device} is the name of ANOTHER of the user's own devices, the one that added this contact. Not the contact's device.
  ///
  /// In en, this message translates to:
  /// **'Added on {device}'**
  String ciAddedOnDevice(String device);

  /// Why a contact the user does not remember adding is present. The second sentence is the actionable half: a linked device can assert a contact with no scan behind it, so the user is asked to do the scan's job themselves.
  ///
  /// In en, this message translates to:
  /// **'This contact came from another of your devices, so no code was scanned here. Compare the safety number below before you rely on it.'**
  String get ciAddedOnDeviceBody;

  /// Banner heading (§18.9). The body is supplied by the service. Nothing is broken — the wording should read as unfinished, not as failed.
  ///
  /// In en, this message translates to:
  /// **'A post-quantum signature never arrived'**
  String get ciPqSigMissing;

  /// Banner heading for the serious case: a post-quantum key was offered and rejected. 'refused' is active on purpose — the app did something, rather than something being missing.
  ///
  /// In en, this message translates to:
  /// **'Post-quantum key refused'**
  String get ciPqRefused;

  /// The most serious message on the screen. Three clauses are load-bearing: the key was REJECTED (nothing unsafe was accepted); the identity was NOT upgraded (so the old guarantees still hold); and substitution is one of two live explanations, stated without deciding which. A translation that softens 'someone is substituting keys' into a generic error leaves the user with no reason to act.
  ///
  /// In en, this message translates to:
  /// **'A post-quantum key arrived for {name} that does not match the code you scanned, so it was rejected and their identity was NOT upgraded. Either something is broken at their end, or someone is substituting keys. Compare the number below before trusting this chat.'**
  String ciPqRefusedBody(String name);

  /// Heading of the card holding the 60-digit number. This is the app's name for it throughout — keep one term per locale.
  ///
  /// In en, this message translates to:
  /// **'Safety number'**
  String get ciSafetyNumber;

  /// How to use the number, and what it proves. '60' is fixed by the protocol, not by the locale. 'not even the relay' is the point of the whole screen: the relay is Z's own server, and the number is what makes trusting it unnecessary.
  ///
  /// In en, this message translates to:
  /// **'Compare these 60 digits with the ones on their device (in person or on a call you trust). If they match, no one is sitting between you — not even the relay.'**
  String get ciSafetyCompare;

  /// Shown when the contact's device list carries a verified post-quantum signature over its membership only — every list signed today (ADR 0017 stage 1). The first sentence is what that signature covers: which devices are in the set ('taken out of it' names the attack of removing a device so a message reaches fewer places than the user believes). The second is what it does not: a linked device's ratchet key is covered by the classical signature alone until stage 2b, so the sentence must not say the set 'cannot be forged'. The device they were added from is not exposed, which is why it says 'linked devices'.
  ///
  /// In en, this message translates to:
  /// **'Their device list is signed post-quantum too, so no device can be added to the set you send to, or taken out of it, without that signature failing. It does not yet cover the key each of their linked devices receives messages on: that key is signed classically only, so someone holding their account key — or, one day, a quantum computer — could swap it without anything here changing.'**
  String get ciDevListHybrid;

  /// The same fact in its unfinished state. 'That is correct today' must survive translation: without it this reads as a warning, and it is not one.
  ///
  /// In en, this message translates to:
  /// **'Their device list is signed classically only. That is correct today; the post-quantum signature for it travels separately and may not have arrived yet.'**
  String get ciDevListClassical;

  /// Shown instead of ciDevListHybrid when the contact's list is v2-only (ADR 0017 stage 2, signed with sig3 alone): only then does the post-quantum signature also cover each device's ratchet key, and only then is 'cannot be forged' true of the keys messages are encrypted to.
  ///
  /// In en, this message translates to:
  /// **'Their device list is signed post-quantum too, including the key each of their devices receives messages on, so the set you send to cannot be forged or quietly changed.'**
  String get ciDevListHybridKeys;

  /// Neutral notice title on a contact's screen (ADR 0029): the user's account now signs its device list in the v2-only form, and one of this contact's devices runs an app that has not said it can read that form. Informational, not an alarm about either account.
  ///
  /// In en, this message translates to:
  /// **'Their app may not read your device list'**
  String get ciReaderBehind;

  /// Body of ciReaderBehind. The user's account moved to the v2-only device list and does not move back; an app older than 3.9.9 cannot parse that list, so it only reaches the device it added the user from, and its transparency check may report the user's account until the contact updates. Apps from 3.9.9 read it but do not say so.
  ///
  /// In en, this message translates to:
  /// **'Your device list is now signed in the newer form, which apps older than 3.9.9 cannot read, and {name}\'s app has not said it can read it. If it is that old, it cannot reach your other devices and may warn them about your account until they update. Nothing is wrong with either account.'**
  String ciReaderBehindBody(String name);

  /// Heading of the line under the safety-number card that says whether MESSAGES are protected by the post-quantum key exchange right now (26.3). Deliberately not the same words as ciPillPq, which is about the identity: this one is about the ratchets the messages travel on.
  ///
  /// In en, this message translates to:
  /// **'Messages: post-quantum'**
  String get ciMsgPqTitle;

  /// Shown when every channel this chat's messages travel on — their device, their other devices, the user's own other devices — is post-quantum both ways. 'New' is load-bearing: messages sent before the exchange completed were not covered, and the sentence must not claim they were.
  ///
  /// In en, this message translates to:
  /// **'New messages in this chat, in both directions, are protected by the post-quantum key exchange (ML-KEM-768) as well as X25519, on every device they reach.'**
  String get ciMsgPqBody;

  /// Heading when at least one channel this chat (or group) uses has not completed the post-quantum key exchange. Normal right after two people connect; not an alarm, and it must not read as one.
  ///
  /// In en, this message translates to:
  /// **'Messages: not post-quantum yet'**
  String get ciMsgNotYetTitle;

  /// Body under ciMsgNotYetTitle. {channels} is a comma-separated list built from ciMsgChanContact, ciMsgChanTheirOther and ciMsgChanMine (or, in a group, member names). The last sentence is the reason it matters (harvest-now-decrypt-later) and must stay; it does not promise the exchange will complete, because a channel can stay classical. 'Not yet ... in both directions' and 'some or all' rather than 'X25519 alone': the side that answered the offer covers its own messages at once, before the other side can, so in that state one direction is protected and the other is not, and the sentence has to be true of it too.
  ///
  /// In en, this message translates to:
  /// **'The post-quantum key exchange has not completed with {channels}, so messages there are not yet protected by it in both directions. It needs messages to go both ways; until it completes, someone recording that traffic today could read some or all of it with a future quantum computer.'**
  String ciMsgNotYetBody(String channels);

  /// One item in ciMsgNotYetBody's list: the device the contact was added from.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s device'**
  String ciMsgChanContact(String name);

  /// One item in ciMsgNotYetBody's list: how many of the contact's linked devices have not completed the exchange.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 of {name}\'s other devices} other{{count} of {name}\'s other devices}}'**
  String ciMsgChanTheirOther(int count, String name);

  /// One item in ciMsgNotYetBody's list: how many of the user's OWN other devices (which receive a copy of every message) have not completed it.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 of your other devices} other{{count} of your other devices}}'**
  String ciMsgChanMine(int count);

  /// Row label opening the rename dialog.
  ///
  /// In en, this message translates to:
  /// **'Rename'**
  String get ciRename;

  /// Title of the rename dialog. The name is local to this device and is never sent to the contact or the relay.
  ///
  /// In en, this message translates to:
  /// **'Rename contact'**
  String get ciRenameContact;

  /// Row label for the session reset.
  ///
  /// In en, this message translates to:
  /// **'Reset secure session'**
  String get ciResetSession;

  /// When to use the reset. The parenthesis is the only guidance a user has for a control they should almost never touch.
  ///
  /// In en, this message translates to:
  /// **'Start a fresh encryption session (use if messages stop decrypting)'**
  String get ciResetSessionHelp;

  /// Confirms the reset happened. Past tense: the work is already done.
  ///
  /// In en, this message translates to:
  /// **'Secure session reset'**
  String get ciResetSessionDone;

  /// Title of the confirmation before resetting the secure session with a contact.
  ///
  /// In en, this message translates to:
  /// **'Reset secure session?'**
  String get ciResetTitle;

  /// The warning before resetting a session: it is destructive (in-flight messages for the old chain become undecryptable) and should be rare.
  ///
  /// In en, this message translates to:
  /// **'This throws away the current encryption session with this contact. Anything already on its way that hasn\'t arrived yet may be lost. Only do this if messages have stopped decrypting.'**
  String get ciResetBody;

  /// Confirm button on the reset-session dialog.
  ///
  /// In en, this message translates to:
  /// **'Reset'**
  String get ciResetConfirm;

  /// Row label, shown in the danger colour. It names both things that go, because deleting a contact elsewhere in most apps does not take the messages.
  ///
  /// In en, this message translates to:
  /// **'Delete contact & all messages'**
  String get ciDeleteContact;

  /// Title of the delete confirmation.
  ///
  /// In en, this message translates to:
  /// **'Delete everything?'**
  String get ciDeleteTitle;

  /// The last warning before an irreversible delete, for a contact no group you are in names. 'THIS device' is capitalised because other linked devices keep their copies. The group sentence is there because it is true of every contact: deleting one removes your one-to-one chat, not what a group chat holds of them — their messages, reactions and receipts there, and the chat's own lines that name them. A group you have left keeps nothing else of them: deleting the contact takes them out of its record. The final clause explains that irrecoverability is the design, not a limitation — the same argument as the backup recovery code.
  ///
  /// In en, this message translates to:
  /// **'This wipes the contact, your chat with them and every attachment in it from THIS device. Anything a group\'s chat holds of them stays in that chat. There is no server copy to restore from — that is the point.'**
  String get ciDeleteBody;

  /// The delete warning instead of ciDeleteBody when a group the user is in still names this contact. {groups} is those groups' names joined with commas; {count} is how many there are. It has to say exactly what is kept and why, because the plain warning ('wipes the contact') is not the whole truth here: each group keeps the person's routing id, public key and name (the group's lists must go on naming every member, or the next list would remove them), and a change another admin makes to the group re-adds them as a contact, as groups do for every member. Removing them from the group, or leaving it, is how to drop them. 'routing id' is the protocol's term, as in ciRoutingId.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{This wipes the contact, your chat with them and every attachment in it from THIS device, but not what the group {groups} holds of them: deleting a contact takes nobody out of a group.} other{This wipes the contact, your chat with them and every attachment in it from THIS device, but not what the groups {groups} hold of them: deleting a contact takes nobody out of a group.}} Because a group goes on naming its members, this device keeps their routing id, public key and name in each group\'s record; and while they are in a group, a change made to it by someone else — or by you on another device — adds them back as a contact, as it does any member. Removing them from the group, or leaving it, drops them from its record. Anything a group\'s chat holds of them stays in that chat. There is no server copy to restore from — that is the point.'**
  String ciDeleteBodyInGroups(int count, String groups);

  /// What the safety number covers when the contact is classical-only. 'nothing further to check' is reassurance: this is a complete state, not a partial one. Ed25519 is an algorithm name and stays as it is.
  ///
  /// In en, this message translates to:
  /// **'This identity is signed with Ed25519. Their app has not published a post-quantum key, so there is nothing further to check.'**
  String get ciBlurbClassical;

  /// The pre-emptive explanation of a number that is going to move. This exists so that when it moves, the user has already been told why — 'that is the upgrade, not tampering' is the sentence doing that work, and must not be dropped or softened.
  ///
  /// In en, this message translates to:
  /// **'The code you scanned promised a post-quantum key that has not arrived yet. When it does, this number changes ONCE — that is the upgrade, not tampering, and you will be asked to compare it again. Until then only the Ed25519 half is covered.'**
  String get ciBlurbPending;

  /// The complete state. 'matched the commitment in the code you scanned' is what distinguishes this from simply having received a key: the scanned code bound it in advance. Ed25519 and ML-DSA-65 are algorithm names.
  ///
  /// In en, this message translates to:
  /// **'Covers both halves of both identities: Ed25519 and ML-DSA-65. The post-quantum key arrived over the encrypted session and matched the commitment in the code you scanned.'**
  String get ciBlurbHybrid;

  /// The complete state for a contact added by a post-quantum invite (PROTOCOL 20.9), shown instead of ciBlurbHybrid, which says the key arrived over the session from a scanned code — here it came inside the invite's ceremony itself, before any session. Load-bearing: 'matched the commitment in their code' (the code bound the key in advance, as for a scan) and 'the same secret the eight digits come from' (comparing the digits covers what the key came under). Ed25519 and ML-DSA-65 are algorithm names.
  ///
  /// In en, this message translates to:
  /// **'Covers both halves of both identities: Ed25519 and ML-DSA-65. Their post-quantum key came in the invite\'s own exchange, sealed under keys from the same secret the eight digits come from, and matched the commitment in their code.'**
  String get ciBlurbHybridConnect;

  /// Shown under the safety number for a contact added by a post-quantum invite whose eight digits the user compared and confirmed (ADR 0033 section 4): the device they were added from needs no further post-quantum attestation, because the invite's ceremony carried its keys. Load-bearing: 'you compared' — it is said only after a confirmed comparison, never for an invite added without one — and 'linked post-quantum', the property itself. 'The device' is the contact's device, not the reader's.
  ///
  /// In en, this message translates to:
  /// **'The device you added them from is linked post-quantum: its keys came sealed in the invite\'s exchange, and the eight digits you compared vouch for that exchange.'**
  String get ciDeviceLinkConnect;

  /// Shown under the safety number when the device the contact was added from (the one whose code was scanned or pasted, or whose request was accepted) carried its account's post-quantum attestation and it verified under the contact's confirmed ML-DSA key (ADR 0033 section 2). Load-bearing: 'linked post-quantum', the property, and 'checked out' — the signature was verified, not just received. 'The device' is the contact's device, not the reader's.
  ///
  /// In en, this message translates to:
  /// **'The device you added them from is linked post-quantum: their account vouched for its keys with its post-quantum signature, and that signature checked out.'**
  String get ciDeviceLinkAttested;

  /// Shown under the safety number, for a contact added before this version, when nothing post-quantum vouches for the device they were added from (ADR 0033 section 2 and decision 3: shown, not required). It must read as a fact, not a warning: the second sentence says nothing changed for this contact, which is true — only the saying of it is new. Ed25519 is an algorithm name.
  ///
  /// In en, this message translates to:
  /// **'The device you added them from is linked classically: only an Ed25519 signature says it belongs to their account. That has always been so for a contact added this way; this line only says it.'**
  String get ciDeviceLinkClassical;

  /// Shown under the safety number, for a contact added on this version or later, when nothing post-quantum vouches for the device they were added from yet (ADR 0033 decision 3: required). Three things must survive: 'yet' (it usually arrives on its own within the first messages), that the screen withholds 'post-quantum' until it does, and that comparing the number does not supply it — the number covers the two accounts, not the device. '4.7' is the first version of the app that sends the signature.
  ///
  /// In en, this message translates to:
  /// **'The device you added them from is linked classically: their account has not vouched for it with its post-quantum signature here yet. Until it does, this screen does not call them post-quantum, even once you have compared the number. An app older than 4.7 never sends one.'**
  String get ciDeviceLinkClassicalRequired;

  /// Shown under the safety number, for a contact added by a post-quantum invite (CONNECT version 3) whose eight digits were not compared, in place of ciDeviceLinkClassical and ciDeviceLinkClassicalRequired (ADR 0033 section 4): the digits are what vouch for the keys an invite's exchange carries, no other post-quantum signature is sent to a contact added this way, and comparing the safety number does not supply it — the number covers the two accounts, not the device. Such a contact keeps the pill the invite gave it (decision 3 does not require its link), so this line must not say that the screen holds back "post-quantum".
  ///
  /// In en, this message translates to:
  /// **'The device you added them from is linked classically: its keys came in the invite\'s exchange, and only comparing that invite\'s eight digits would have vouched for them. Nothing post-quantum is sent later for a device added this way, and comparing the number does not vouch for it: the number covers your two accounts, not this device.'**
  String get ciDeviceLinkClassicalInvite;

  /// Shown under the safety number when the attestation for the device the contact was added from failed to verify and was refused (ADR 0033 section 2). The banner above explains what to do; this line states the outcome. 'refused' is active, as in ciPqRefused.
  ///
  /// In en, this message translates to:
  /// **'The post-quantum signature their account sent for the device you added them from did not check out, so it was refused: the device is not linked post-quantum.'**
  String get ciDeviceLinkRefused;

  /// Shown under the safety number when the attestation of the device the contact was added from came in a message naming another post-quantum account key than the one held for them (4.9.0, PROTOCOL section 18.11) — their account drew a new key, as restoring an old backup does. Load-bearing: the device is linked CLASSICALLY, and the signature was NOT refused (an honest restore does this) — only not checkable. The banner ciPqKeyChangedTitle above says what to do.
  ///
  /// In en, this message translates to:
  /// **'The device you added them from is linked classically: its post-quantum signature came with a different post-quantum key from the one you hold for them, so it cannot be checked here.'**
  String get ciDeviceLinkKeyChanged;

  /// What a screen reader says for the device-link line under the safety number (ADR 0033 section 2): a short heading, then {line}, which is that line's own text (one of the ciDeviceLink... strings). The link is between the contact's account and the device they were added from.
  ///
  /// In en, this message translates to:
  /// **'Device link: {line}'**
  String ciDeviceLinkLabel(String line);

  /// Banner heading on the contact screen when their device's post-quantum signature came with another post-quantum account key than the one held for them (4.9.0). Deliberately not 'refused': nothing was refused, and an honest restore of an old backup is the usual cause.
  ///
  /// In en, this message translates to:
  /// **'Their post-quantum key changed'**
  String get ciPqKeyChangedTitle;

  /// Body of ciPqKeyChangedTitle. Load-bearing: the two live explanations (an old backup restored; an app that is not theirs), stated without deciding which; that nothing is checked, so the device link is classical and their device list stays verified classically; and the way to take the new key, with its cost (the chat on this device goes). A translation must not call anything refused or tell the reader to compare the number: the number on this device is for the key it holds, not the new one.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s app now signs with a different post-quantum key from the one this device holds for them. Restoring a backup made before version 2.2.4, or a .zid backup, does that; so would an app that is not theirs. Nothing signed with that key can be checked here, so the device you added them from stays linked classically, and their device list stays verified classically. Speak to them another way. If they restored such a backup, deleting them and adding them again from their code takes their new key, and deletes your chat with them on this device.'**
  String ciPqKeyChangedBody(String name);

  /// Banner heading on a contact's screen when the post-quantum attestation for the device they were added from did not verify and was refused (ADR 0033 section 2). Serious, in the danger colour, as ciPqRefused is.
  ///
  /// In en, this message translates to:
  /// **'Device link refused'**
  String get ciDeviceLinkRefusedTitle;

  /// Body of ciDeviceLinkRefusedTitle. Load-bearing: the signature was REFUSED (nothing was accepted on its strength); the two live explanations, stated without deciding which; and that comparing the safety number does NOT settle it, because the number covers the account keys and the attack it may be (a device standing in for the contact's own) leaves the number genuine. A translation that tells the reader to compare the number instead misleads them.
  ///
  /// In en, this message translates to:
  /// **'A post-quantum signature arrived saying the device you added {name} from belongs to their account, and it does not match that device\'s keys, so it was refused. Either something is broken at their end, or the device is not theirs. Comparing the number cannot tell which: it covers your two accounts, not this device. Speak to them another way before you rely on this chat.'**
  String ciDeviceLinkRefusedBody(String name);

  /// One side holds the other's post-quantum key and is waiting for the reverse (ADR 0021). The load-bearing part is 'the same number their device is showing': the reason for waiting is that the two screens must never disagree, which is the whole point of a safety number. 'at once' matters too — the user should not go looking for a button. Nothing is wrong here; do not translate it as a warning.
  ///
  /// In en, this message translates to:
  /// **'Their post-quantum key has arrived, but they do not have yours yet, so the number below is still the Ed25519 one — the same number their device is showing. It becomes the post-quantum number on both devices at once, as soon as each of you holds the other\'s key.'**
  String get ciBlurbWaiting;

  /// The candidate state (ADR 0021), and the most important new string on this screen. Three things must survive translation: the number IS the post-quantum one; nothing has verified the key yet, so this is not the same as the hybrid state; and the comparison itself is the verification rather than a formality. 'IS the check' carries that last point.
  ///
  /// In en, this message translates to:
  /// **'The number below covers both halves of both identities, but this app has not been able to check their post-quantum key against anything — you added them from a code that predates it, or they sent it after you added them. Comparing this number IS the check: if it matches on their device, the key is theirs, and confirming it below records that.'**
  String get ciBlurbCandidate;

  /// Label of the verification toggle when it is on. A control label, not a heading — ciNoticeVerified is the heading with the same English.
  ///
  /// In en, this message translates to:
  /// **'Verified'**
  String get ciSwitchVerified;

  /// Label of the verification toggle after the number has moved, under BOTH the expected upgrade and the unexplained change. The user is asserting an action they performed, so it stays first-person.
  ///
  /// In en, this message translates to:
  /// **'I have compared it again'**
  String get ciSwitchComparedAgain;

  /// Label of the verification toggle when nothing has been verified yet.
  ///
  /// In en, this message translates to:
  /// **'Mark as verified'**
  String get ciSwitchMarkVerified;

  /// Pill beside the safety-number heading. 'Classical' means pre-quantum cryptography, not 'traditional' or 'standard'.
  ///
  /// In en, this message translates to:
  /// **'Classical'**
  String get ciPillClassical;

  /// Pill for an identity that has promised a post-quantum key and not yet delivered it.
  ///
  /// In en, this message translates to:
  /// **'Post-quantum pending'**
  String get ciPillPqPending;

  /// Pill for an identity covered by both algorithms. Kept short to fit the pill; the blurb below carries the detail.
  ///
  /// In en, this message translates to:
  /// **'Post-quantum'**
  String get ciPillPq;

  /// Shown under the safety number when a key has been refused (§18.2). Before ADR 0021 this case borrowed ciBlurbPending, which says the key 'has not arrived yet' and that the coming change 'is the upgrade, not tampering' — the opposite of the red banner directly above it. It must not reassure: the number is classical, that is deliberate, and the refusal does not clear itself.
  ///
  /// In en, this message translates to:
  /// **'A post-quantum key arrived for them and did NOT match the code you scanned, so it was refused. The number below is the Ed25519 one — the only number left that means anything here. Nothing will upgrade this identity until the refusal is resolved; read the warning above.'**
  String get ciBlurbRefused;

  /// Pill beside the safety-number heading for a contact whose post-quantum key was refused, in the danger colour. Deliberately NOT the same words as the ciPqRefused banner above it — the banner explains, the pill labels, and repeating a sentence verbatim in both makes the screen read as an error message printed twice.
  ///
  /// In en, this message translates to:
  /// **'Key refused'**
  String get ciPillPqRefused;

  /// Pill beside the safety-number heading, in the warning colour, in place of ciPillPq for a contact added on this version whose post-quantum key is confirmed but whose device link is not post-quantum yet (ADR 0033 decision 3): the screen does not say 'Post-quantum' until the device is linked post-quantum too. Short, to fit the pill; ciDeviceLinkClassicalRequired below explains.
  ///
  /// In en, this message translates to:
  /// **'Device link classical'**
  String get ciPillDeviceLinkClassical;

  /// Pill beside the safety-number heading, in the danger colour, in place of ciPillPq for a contact added on this version whose device link was refused (ADR 0033 section 2 and decision 3). Deliberately NOT the same words as the ciDeviceLinkRefusedTitle banner above it, as ciPillPqRefused is not ciPqRefused's: the banner explains, the pill labels.
  ///
  /// In en, this message translates to:
  /// **'Link refused'**
  String get ciPillDeviceLinkRefused;

  /// Pill (ADR 0021) for: we hold their post-quantum key, they do not hold ours, so both screens still show the classical number. 'them' is the contact. Nothing is wrong and nothing is asked of the user — keep it neutral, not a warning.
  ///
  /// In en, this message translates to:
  /// **'Waiting for them'**
  String get ciPillPqWaiting;

  /// Pill (ADR 0021) for the post-quantum number shown over a key nothing has checked yet — comparing the number is what checks it. Both halves matter: it IS post-quantum, and it is NOT yet confirmed. Shown in the warning colour, never the success one, precisely so it cannot be mistaken for ciPillPq.
  ///
  /// In en, this message translates to:
  /// **'Post-quantum, unconfirmed'**
  String get ciPillPqUnconfirmed;

  /// Banner heading confirming a verification still holds. Same English as ciSwitchVerified but this is a heading over a body, not a control label.
  ///
  /// In en, this message translates to:
  /// **'Verified'**
  String get ciNoticeVerified;

  /// Confirms the number on screen is the one that was checked. Present tense and specific: the guarantee is about THIS number, not about the contact in general.
  ///
  /// In en, this message translates to:
  /// **'This is the number you compared with {name}.'**
  String ciNoticeVerifiedBody(String name);

  /// Banner heading for the expected, one-time change. The 'here is why' half is what stops the heading reading as an alarm.
  ///
  /// In en, this message translates to:
  /// **'The number changed — here is why'**
  String get ciNoticeUpgraded;

  /// The benign explanation of a changed safety number — the case a user cannot distinguish from an attack without being told. Both halves must survive: this is not tampering, AND the old verification no longer applies. Dropping the first causes needless alarm; dropping the second lets a stale tick stand. {name} takes an English possessive here; render it however the locale forms one.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s identity gained a post-quantum key, so the number is now derived from both halves. That is an upgrade, and it happens once. It is not a sign that anyone tampered with anything — but the number you checked before no longer applies, so please read this one out and compare it again.'**
  String ciNoticeUpgradedBody(String name);

  /// Banner heading for the case that is not the known upgrade. It says the app cannot explain rather than naming an attack, because it does not know — an honest 'cannot explain' is what earns the user's attention for the body.
  ///
  /// In en, this message translates to:
  /// **'The number changed and this app cannot explain why'**
  String get ciNoticeChanged;

  /// The most serious wording on the screen after ciPqRefusedBody. It rules out the innocent explanation explicitly — without that clause the user has no way to tell this apart from ciNoticeUpgradedBody — then gives one instruction. 'in person or on a call you trust' rules out doing it over the channel that may itself be compromised.
  ///
  /// In en, this message translates to:
  /// **'The number you verified with {name} is not the one shown now, and this is not the one-time post-quantum upgrade. Do not rely on the previous verification. Compare the number below in person or on a call you trust before continuing.'**
  String ciNoticeChangedBody(String name);

  /// The feature's name, used wherever it is referred to: the contact-info row, the chat toolbar tooltip and the timer picker's heading. One term per locale.
  ///
  /// In en, this message translates to:
  /// **'Disappearing messages'**
  String get disappearingMessages;

  /// The user, named as an author or actor — over a quoted message, in a reaction tooltip. Second person, not a name.
  ///
  /// In en, this message translates to:
  /// **'You'**
  String get you;

  /// A size in bytes, for a file too small to show in KB.
  ///
  /// In en, this message translates to:
  /// **'{b} B'**
  String sizeB(String b);

  /// Shown when the OS refused microphone access. States the missing permission, not a fault in the app.
  ///
  /// In en, this message translates to:
  /// **'Microphone permission is needed to record.'**
  String get chatMicPermission;

  /// Shown when starting the recorder threw for any reason other than permission.
  ///
  /// In en, this message translates to:
  /// **'Recording isn\'t available on this device.'**
  String get chatRecordingUnavailable;

  /// A recording under half a second was discarded as a misfire rather than sent.
  ///
  /// In en, this message translates to:
  /// **'Voice message too short.'**
  String get chatVoiceTooShort;

  /// Tapping a quote whose original is beyond the jump window. The message exists; the screen will not scroll to it.
  ///
  /// In en, this message translates to:
  /// **'That message is too far back to jump to.'**
  String get chatTooFarBack;

  /// Title of the edit dialog.
  ///
  /// In en, this message translates to:
  /// **'Edit message'**
  String get chatEditTitle;

  /// Hint in the edit dialog's text field.
  ///
  /// In en, this message translates to:
  /// **'Message'**
  String get chatEditHint;

  /// The edit was refused — too old, or already deleted. Not an error in the app.
  ///
  /// In en, this message translates to:
  /// **'That message can no longer be edited.'**
  String get chatEditExpired;

  /// Title of the confirmation for a delete that is also requested of the other side.
  ///
  /// In en, this message translates to:
  /// **'Delete for everyone?'**
  String get chatDeleteEveryoneTitle;

  /// The honest limit of 'delete for everyone'. 'asked to' (not 'made to') and the last sentence are the point: this is a request the other app honours, and nothing recalls what a person already saw. A translation that promises more than that misleads.
  ///
  /// In en, this message translates to:
  /// **'The message is removed here and the other side is asked to remove it too. Anyone who already read it may have kept a copy — no app can undo that.'**
  String get chatDeleteEveryoneBody;

  /// Forwarding is impossible because this is the user's only conversation.
  ///
  /// In en, this message translates to:
  /// **'No other conversation to forward to.'**
  String get chatNoForwardTarget;

  /// Heading of the sheet listing conversations to forward into.
  ///
  /// In en, this message translates to:
  /// **'Forward to'**
  String get chatForwardTo;

  /// Confirms the forward was queued.
  ///
  /// In en, this message translates to:
  /// **'Forwarded.'**
  String get chatForwarded;

  /// ADR 0036. Title of the dialog shown before a file is sent to a group when sending it will upload 128 MB or more, because every member and each of the sender's other devices is sent a copy of its own.
  ///
  /// In en, this message translates to:
  /// **'A large upload'**
  String get chatGroupUploadTitle;

  /// ADR 0036. Body of the large-upload dialog, before a file is sent to a group. {mb} is the upload in megabytes (millions of bytes), rounded up; {count} is how many copies are sent: the group's members and the sender's other devices.
  ///
  /// In en, this message translates to:
  /// **'This file will upload about {mb} MB ({count, plural, =1{to 1 recipient} other{to {count} recipients}}). Each member of the group, and each of your other devices, is sent a copy of its own.'**
  String chatGroupUploadBody(int mb, int count);

  /// ADR 0036. The large-upload dialog's button that sends the file to the group anyway.
  ///
  /// In en, this message translates to:
  /// **'Send'**
  String get chatGroupUploadSend;

  /// ADR 0036. Title of the dialog shown when a file is not sent to a group because sending it would upload more than the limit.
  ///
  /// In en, this message translates to:
  /// **'Too large for this group'**
  String get chatGroupUploadRefusedTitle;

  /// ADR 0036. Body of the dialog shown when a file is not sent to a group. {mb} is the upload it would have been, in megabytes (millions of bytes), rounded up; {count} is how many copies: the group's members and the sender's other devices; {limit} is the most a group file may upload, in megabytes. Nothing was sent.
  ///
  /// In en, this message translates to:
  /// **'This file would upload about {mb} MB ({count, plural, =1{to 1 recipient} other{to {count} recipients}}): more than the {limit} MB the public relay can hold for everyone at once. Nothing was sent. Send a smaller file, or send it to fewer people.'**
  String chatGroupUploadRefusedBody(int mb, int count, int limit);

  /// ADR 0036. Body of the large-upload dialog before a recorded voice message is sent to a group; its title is chatGroupUploadTitle. {mb} is the upload in megabytes (millions of bytes), rounded up; {count} is how many copies are sent: the group's members and the sender's other devices.
  ///
  /// In en, this message translates to:
  /// **'This voice message will upload about {mb} MB ({count, plural, =1{to 1 recipient} other{to {count} recipients}}). Each member of the group, and each of your other devices, is sent a copy of its own.'**
  String chatGroupVoiceUploadBody(int mb, int count);

  /// ADR 0036. Body of the dialog shown when a recorded voice message is not sent to a group because it would upload more than the limit; its title is chatGroupUploadRefusedTitle. The recording is kept in the composer of this chat, with Send and Discard, while the chat is open. {mb} is the upload it would have been, in megabytes (millions of bytes), rounded up; {count} is how many copies: the group's members and the sender's other devices; {limit} is the most a group file may upload, in megabytes.
  ///
  /// In en, this message translates to:
  /// **'This voice message would upload about {mb} MB ({count, plural, =1{to 1 recipient} other{to {count} recipients}}): more than the {limit} MB the public relay can hold for everyone at once. It has not been sent, and is kept here until you send it or discard it. Record a shorter one, or send it to fewer people.'**
  String chatGroupVoiceUploadRefusedBody(int mb, int count, int limit);

  /// ADR 0036. Shown in the composer beside a recorded voice message to a group that has not gone yet (its cost was cancelled, or the group's budget refused it), next to the Discard and Send buttons.
  ///
  /// In en, this message translates to:
  /// **'Not sent yet: send it or discard it'**
  String get chatVoiceHeld;

  /// Disappearing-messages timer disabled. Shown as a picker option and as the current setting.
  ///
  /// In en, this message translates to:
  /// **'Off'**
  String get ttlOff;

  /// A disappearing-messages timer, in seconds.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 second} other{{count} seconds}}'**
  String ttlSeconds(int count);

  /// A disappearing-messages timer, in minutes.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 minute} other{{count} minutes}}'**
  String ttlMinutes(int count);

  /// A disappearing-messages timer, in hours.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 hour} other{{count} hours}}'**
  String ttlHours(int count);

  /// A disappearing-messages timer, in days.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 day} other{{count} days}}'**
  String ttlDays(int count);

  /// A disappearing-messages timer, in weeks.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 week} other{{count} weeks}}'**
  String ttlWeeks(int count);

  /// Shown in place of the chat when its contact or group was deleted while the screen was open.
  ///
  /// In en, this message translates to:
  /// **'Conversation removed'**
  String get chatConversationRemoved;

  /// Under a group's name in the chat header. The count includes the user.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 member · end-to-end encrypted} other{{count} members · end-to-end encrypted}}'**
  String chatGroupSubtitle(int count);

  /// Under a contact's name when the safety number was compared and still covers the identity shown. 'verified' is a claim about the number the user checked, not about the contact.
  ///
  /// In en, this message translates to:
  /// **'end-to-end encrypted · verified'**
  String get chatSubVerified;

  /// Under a contact's name after the one-time post-quantum upgrade moved the number: the old tick no longer covers it, and the user is asked to compare again.
  ///
  /// In en, this message translates to:
  /// **'end-to-end encrypted · re-verify'**
  String get chatSubReverify;

  /// Under a contact's name when the number moved for a reason the app cannot explain. Deliberately neutral; the contact-info screen carries the warning.
  ///
  /// In en, this message translates to:
  /// **'end-to-end encrypted · number changed'**
  String get chatSubNumberChanged;

  /// Under a contact's name when nothing has been verified.
  ///
  /// In en, this message translates to:
  /// **'end-to-end encrypted'**
  String get chatSubEncrypted;

  /// Replaces the composer in a group the user left or was removed from.
  ///
  /// In en, this message translates to:
  /// **'You are no longer in this group. History stays on this device; no new messages can be sent or received.'**
  String get chatLeftGroupNotice;

  /// Beside the timer while a voice note records. The clause after the ellipsis answers the question people ask about voice: yes, this too.
  ///
  /// In en, this message translates to:
  /// **'Recording… sent encrypted, like everything'**
  String get chatRecordingHint;

  /// Tooltip: throw the recording away without sending.
  ///
  /// In en, this message translates to:
  /// **'Discard'**
  String get chatDiscard;

  /// Tooltip: stop recording and send.
  ///
  /// In en, this message translates to:
  /// **'Send voice message'**
  String get chatSendVoice;

  /// Tooltip on the paperclip.
  ///
  /// In en, this message translates to:
  /// **'Attach a file'**
  String get chatAttachFile;

  /// Attach menu (continuous-b, Android): capture a photo with the camera and send it as an attachment.
  ///
  /// In en, this message translates to:
  /// **'Take a photo'**
  String get chatAttachCamera;

  /// Attach menu (continuous-b, Android): pick an image or a video from the device gallery.
  ///
  /// In en, this message translates to:
  /// **'Photo or video'**
  String get chatAttachGallery;

  /// Attach menu (continuous-b, Android): the generic file browser, the same path used directly on other platforms.
  ///
  /// In en, this message translates to:
  /// **'File'**
  String get chatAttachFileOption;

  /// Hint in the composer. 'Encrypted' is deliberate: the field itself says what happens to what is typed in it.
  ///
  /// In en, this message translates to:
  /// **'Encrypted message…'**
  String get chatInputHint;

  /// Hint in the composer while replying to a message.
  ///
  /// In en, this message translates to:
  /// **'Reply…'**
  String get chatReplyHint;

  /// Tooltip on the microphone.
  ///
  /// In en, this message translates to:
  /// **'Record a voice message'**
  String get chatRecordVoice;

  /// Small label above a bubble whose message was forwarded from elsewhere.
  ///
  /// In en, this message translates to:
  /// **'Forwarded'**
  String get chatForwardedLabel;

  /// Placeholder body of a message the user deleted for everyone.
  ///
  /// In en, this message translates to:
  /// **'You deleted this message'**
  String get chatYouDeleted;

  /// Placeholder body of a message the sender deleted for everyone.
  ///
  /// In en, this message translates to:
  /// **'This message was deleted'**
  String get chatTheyDeleted;

  /// Under a bubble whose send failed permanently. The second half is an instruction.
  ///
  /// In en, this message translates to:
  /// **'Failed to send — tap to retry'**
  String get chatFailedTapRetry;

  /// Tooltip on a quick-reaction button when that emoji is already the user's reaction. Read by screen readers; the glyph alone says nothing.
  ///
  /// In en, this message translates to:
  /// **'Remove {emoji} reaction'**
  String chatRemoveReaction(String emoji);

  /// Tooltip on a quick-reaction button.
  ///
  /// In en, this message translates to:
  /// **'React with {emoji}'**
  String chatReactWith(String emoji);

  /// A reaction chip under a bubble when more than one person reacted: the emoji and how many. Order can be swapped for a locale that reads the other way.
  ///
  /// In en, this message translates to:
  /// **'{emoji} {count}'**
  String chatReactionChip(String emoji, int count);

  /// Message action.
  ///
  /// In en, this message translates to:
  /// **'Reply'**
  String get chatReply;

  /// Message action: copies the body to the clipboard.
  ///
  /// In en, this message translates to:
  /// **'Copy text'**
  String get chatCopyText;

  /// Message action.
  ///
  /// In en, this message translates to:
  /// **'Forward'**
  String get chatForward;

  /// Message action, own messages only.
  ///
  /// In en, this message translates to:
  /// **'Edit'**
  String get chatEdit;

  /// Message action, own messages only. Opens the confirmation whose body states the limit.
  ///
  /// In en, this message translates to:
  /// **'Delete for everyone'**
  String get chatDeleteForEveryone;

  /// Action on a failed message.
  ///
  /// In en, this message translates to:
  /// **'Retry send'**
  String get chatRetrySend;

  /// The retry itself was refused.
  ///
  /// In en, this message translates to:
  /// **'Could not retry this message.'**
  String get chatRetryFailed;

  /// Action on a failed message: removes the local row only.
  ///
  /// In en, this message translates to:
  /// **'Delete for me'**
  String get chatDeleteForMe;

  /// A reactor whose name is not known, in a reaction tooltip.
  ///
  /// In en, this message translates to:
  /// **'Someone'**
  String get chatSomeone;

  /// The other party as author of a quoted message, when the sender's name is not known.
  ///
  /// In en, this message translates to:
  /// **'Them'**
  String get chatThem;

  /// Reply bar heading when the quoted message is the user's own. A separate string from chatReplyingTo because 'yourself' inflects differently from a name in most languages.
  ///
  /// In en, this message translates to:
  /// **'Replying to yourself'**
  String get chatReplyingToSelf;

  /// Reply bar heading when the quoted message's sender has no known name.
  ///
  /// In en, this message translates to:
  /// **'Replying to them'**
  String get chatReplyingToThem;

  /// Reply bar heading. {name} is the quoted message's sender.
  ///
  /// In en, this message translates to:
  /// **'Replying to {name}'**
  String chatReplyingTo(String name);

  /// Tooltip on the reply bar's close button.
  ///
  /// In en, this message translates to:
  /// **'Cancel reply'**
  String get chatCancelReply;

  /// Quote block whose original message is no longer held.
  ///
  /// In en, this message translates to:
  /// **'Message unavailable'**
  String get chatMessageUnavailable;

  /// Semantic label for an inline image attachment whose file name is unknown.
  ///
  /// In en, this message translates to:
  /// **'Image'**
  String get chatImage;

  /// Title of the OS save dialog for an attachment. 'decrypted' is a warning: what leaves the app is plaintext.
  ///
  /// In en, this message translates to:
  /// **'Save decrypted copy'**
  String get chatSaveDialogTitle;

  /// Confirms the attachment was written outside the app, and repeats that the copy is not encrypted.
  ///
  /// In en, this message translates to:
  /// **'Saved (decrypted copy)'**
  String get chatSavedDecrypted;

  /// The line under the wordmark on the first screen. It is the brand's own claim, in the brand's own words ('No account. No phone number. No server storage.' on the artwork); keep the three short sentences and the line break after the first.
  ///
  /// In en, this message translates to:
  /// **'Zero-trust messaging.\nNo accounts. No phone number. No server storage.'**
  String get onbTagline;

  /// Generic confirm on a dialog with nothing more specific to say.
  ///
  /// In en, this message translates to:
  /// **'OK'**
  String get ok;

  /// Screen title.
  ///
  /// In en, this message translates to:
  /// **'Settings'**
  String get stSettings;

  /// Section header. Rendered in capitals by the widget; write it in normal case.
  ///
  /// In en, this message translates to:
  /// **'Profile'**
  String get stProfile;

  /// Row label and the title of the dialog that edits it.
  ///
  /// In en, this message translates to:
  /// **'Display name'**
  String get stDisplayName;

  /// After renaming. The second sentence is the useful half: the name is baked into the contact code, so existing contacts do not see the change and new ones need a new code.
  ///
  /// In en, this message translates to:
  /// **'Saved. Share a fresh contact code so new contacts see it.'**
  String get stDisplayNameSaved;

  /// Section header.
  ///
  /// In en, this message translates to:
  /// **'Appearance'**
  String get stAppearance;

  /// Row label for the light/dark/system choice.
  ///
  /// In en, this message translates to:
  /// **'Theme'**
  String get stTheme;

  /// Theme option: follow the OS. Keep short — three of these share one row.
  ///
  /// In en, this message translates to:
  /// **'System'**
  String get stThemeSystem;

  /// Theme option.
  ///
  /// In en, this message translates to:
  /// **'Light'**
  String get stThemeLight;

  /// Theme option.
  ///
  /// In en, this message translates to:
  /// **'Dark'**
  String get stThemeDark;

  /// Section header.
  ///
  /// In en, this message translates to:
  /// **'Connection'**
  String get stConnection;

  /// Row label. 'Relay' is the app's word for its server throughout — it relays ciphertext and holds nothing.
  ///
  /// In en, this message translates to:
  /// **'Relay'**
  String get stRelay;

  /// Relay status. 'zero-knowledge' is the claim: the link is up and the relay still learns nothing from it.
  ///
  /// In en, this message translates to:
  /// **'Connected — zero-knowledge link up'**
  String get stRelayConnected;

  /// Relay status.
  ///
  /// In en, this message translates to:
  /// **'Connecting…'**
  String get stRelayConnecting;

  /// Relay status, with no error to show.
  ///
  /// In en, this message translates to:
  /// **'Offline'**
  String get stRelayOffline;

  /// Settings, the relay's status: not connected, and the last try could not reach the relay at all — no network, nothing listening, no secure connection to be had, or no answer in time.
  ///
  /// In en, this message translates to:
  /// **'Offline: this device cannot reach the relay'**
  String get stRelayOfflineUnreachable;

  /// Settings, the relay's status: not connected, and the last try reached a relay but could not sign in to it — the relay refused its sign-in, or it is too old for this version to sign in to.
  ///
  /// In en, this message translates to:
  /// **'Offline: this device could not sign in to the relay'**
  String get stRelayOfflineRefused;

  /// Section header.
  ///
  /// In en, this message translates to:
  /// **'Devices'**
  String get stDevices;

  /// Row label, opens the device list.
  ///
  /// In en, this message translates to:
  /// **'Linked devices'**
  String get stLinkedDevices;

  /// Under the linked-devices row.
  ///
  /// In en, this message translates to:
  /// **'See the devices on your account, link a new one, or revoke one you no longer use.'**
  String get stLinkedDevicesHelp;

  /// Section header.
  ///
  /// In en, this message translates to:
  /// **'Notifications'**
  String get stNotifications;

  /// Toggle label.
  ///
  /// In en, this message translates to:
  /// **'Push notifications'**
  String get stPush;

  /// Under the push toggle when push is on and notifications are allowed: what push sends, and to whom. The privacy claims are exact: the relay holds a token from this device; Google (Firebase Cloud Messaging) is asked to wake the device; the wake carries no message and no sender; Google learns only that the device was woken and when; 30 days. A translation that implies the notification shows the message, or that Google learns who wrote, contradicts the design.
  ///
  /// In en, this message translates to:
  /// **'When a message waits for you while Z is closed, the relay asks Google\'s Firebase Cloud Messaging to wake this device, using a token this device gave it. The wake carries no message and no sender: Google learns that this device was woken, and when. The relay keeps the token until 30 days after this device was last online, or until you turn push off.'**
  String get stPushOnHelp;

  /// Under the push toggle when push is off and the relay has confirmed it forgot this device's token.
  ///
  /// In en, this message translates to:
  /// **'Off. The relay holds no push token for this device and nothing wakes it: Z fetches your messages when you open it.'**
  String get stPushOffHelp;

  /// Under the push toggle when push was turned off but the relay has not yet confirmed it forgot the token (the device was offline). 'may still wake it' is the honest part: until the relay hears, it can.
  ///
  /// In en, this message translates to:
  /// **'Off. The relay will be told to forget this device\'s push token the next time this device is online; until then it may still wake it.'**
  String get stPushOffPendingHelp;

  /// Under the push toggle when push is on in Z but the user has not allowed notifications in the operating system: nothing is registered with the relay.
  ///
  /// In en, this message translates to:
  /// **'Notifications are not allowed for Z, so this device is not registered for push and nothing wakes it: Z fetches your messages when you open it. Allow notifications for Z in Android\'s settings to use push.'**
  String get stPushNotAllowedHelp;

  /// Under the push toggle when notifications were taken away after push had registered, and the relay has not yet confirmed it forgot the token.
  ///
  /// In en, this message translates to:
  /// **'Notifications are not allowed for Z, so push is off. The relay will be told to forget this device\'s push token the next time this device is online; until then it may still wake it.'**
  String get stPushNotAllowedPendingHelp;

  /// Section header.
  ///
  /// In en, this message translates to:
  /// **'Privacy'**
  String get stPrivacy;

  /// Toggle label: whether this device tells people who write to you that their message arrived, and that you read it.
  ///
  /// In en, this message translates to:
  /// **'Delivery and read receipts'**
  String get stReceipts;

  /// Under the receipts toggle when it is on. The timing (5 seconds to a minute, at random, or with your next message once 5 seconds have passed) is exact and is what keeps a receipt from pointing at the message it answers. 'This device only': each linked device has its own setting.
  ///
  /// In en, this message translates to:
  /// **'People who write to you see a second tick when their message reaches this device, and the ticks change colour once you have read it. Each receipt waits between 5 seconds and a minute, chosen at random — or, once 5 seconds have passed, goes with your next message to them — so it never leaves the moment a message arrives. This device only.'**
  String get stReceiptsOnHelp;

  /// Under the receipts toggle when it is off. The honest cost: senders see one tick even for messages that did arrive.
  ///
  /// In en, this message translates to:
  /// **'Off. This device tells nobody when their message arrives or when you read it, so they see one tick, never two, even once it has arrived. Your other devices answer for themselves.'**
  String get stReceiptsOffHelp;

  /// Section header.
  ///
  /// In en, this message translates to:
  /// **'Security'**
  String get stSecurity;

  /// Warning row shown when the vault key could not be placed in the system keychain.
  ///
  /// In en, this message translates to:
  /// **'OS keystore unavailable'**
  String get stKeystoreUnavailable;

  /// What the fallback means and how to leave it. 'GNOME Keyring' and 'KWallet' are product names.
  ///
  /// In en, this message translates to:
  /// **'The vault key is stored in a restricted file instead of the system keychain. Install/enable a keyring (e.g. GNOME Keyring / KWallet on Linux) and re-create your identity for hardware-backed protection.'**
  String get stKeystoreUnavailableHelp;

  /// Informational row label.
  ///
  /// In en, this message translates to:
  /// **'Where your messages live'**
  String get stWhereMessagesLive;

  /// The storage claim in one sentence each for the device and the relay. 'RAM only until delivery, never on disk' is the relay's whole promise; keep it exact. XChaCha20-Poly1305 is an algorithm name.
  ///
  /// In en, this message translates to:
  /// **'Only in this device\'s encrypted vault (XChaCha20-Poly1305, key in the OS keystore). The relay holds ciphertext in RAM only until delivery, never on disk.'**
  String get stWhereMessagesLiveHelp;

  /// Toggle label for the biometric/PIN gate on opening the app.
  ///
  /// In en, this message translates to:
  /// **'Screen lock'**
  String get stScreenLock;

  /// Under the toggle when it is on. {after} is a duration such as '1 minute' or '15 minutes'.
  ///
  /// In en, this message translates to:
  /// **'Z asks for your fingerprint, face or device PIN when it opens and after {after} in the background.'**
  String stScreenLockOnHelp(String after);

  /// Under the toggle when it is on and the lock-after setting is 0 — the sentence for 'immediately', which does not fit the {after} slot in any language.
  ///
  /// In en, this message translates to:
  /// **'Z asks for your fingerprint, face or device PIN when it opens and as soon as it goes to the background.'**
  String get stScreenLockOnImmediateHelp;

  /// Under the toggle when it is off. The second sentence pre-empts the worry that a locked app is an offline app.
  ///
  /// In en, this message translates to:
  /// **'Ask for your fingerprint, face or device PIN to open Z. Messages still arrive while it is locked.'**
  String get stScreenLockOffHelp;

  /// Row label and dialog title for how long the app may sit in the background before it locks.
  ///
  /// In en, this message translates to:
  /// **'Lock after'**
  String get stLockAfter;

  /// Lock-after option: lock the moment the app goes to the background.
  ///
  /// In en, this message translates to:
  /// **'Immediately'**
  String get lockImmediately;

  /// 42.1, Android only: toggle for keeping Z's window from capture while the vault is open (FLAG_SECURE) — no screenshots or screen recordings, and a blank card in the recent-apps screen. Not the screen lock above it, which asks for a fingerprint or PIN.
  ///
  /// In en, this message translates to:
  /// **'Screen security'**
  String get stScreenSecurity;

  /// Under the screen-security toggle when it is on, which it is until the person turns it off.
  ///
  /// In en, this message translates to:
  /// **'Screenshots and screen recordings of Z are blocked, and the recent-apps screen shows a blank card instead of your chats.'**
  String get stScreenSecurityOnHelp;

  /// Under the toggle when it is off: what turning it off costs. The last clause matters — the system takes the recent-apps picture as Z leaves the screen, before the screen lock is drawn, so the lock does not hide it.
  ///
  /// In en, this message translates to:
  /// **'Screenshots are allowed. A screenshot is a copy of the chat outside Z, in your gallery, and the recent-apps screen shows the chat you were in — even with the screen lock on.'**
  String get stScreenSecurityOffHelp;

  /// 42.3: the reason line of the system's fingerprint / face / PIN prompt when Z opens or comes back from the background. Short: the system shows it under a title of its own.
  ///
  /// In en, this message translates to:
  /// **'Unlock Z'**
  String get lockPromptUnlock;

  /// The reason line of the system prompt shown once when the screen lock is turned on, so that nobody turns on a lock they cannot open.
  ///
  /// In en, this message translates to:
  /// **'Confirm to enable screen lock'**
  String get lockPromptEnableScreenLock;

  /// The reason line of the system prompt shown when unlocking with biometrics is turned on for a passphrase-protected vault.
  ///
  /// In en, this message translates to:
  /// **'Confirm to enable biometric unlock'**
  String get lockPromptEnableBiometric;

  /// Row label when a passphrase is set.
  ///
  /// In en, this message translates to:
  /// **'App passphrase — on'**
  String get stPassphraseOn;

  /// Row label when no passphrase is set.
  ///
  /// In en, this message translates to:
  /// **'App passphrase — off'**
  String get stPassphraseOff;

  /// Under the passphrase row when one is set.
  ///
  /// In en, this message translates to:
  /// **'This device asks for your passphrase on launch. Tap to change or remove it.'**
  String get stPassphraseOnHelp;

  /// Under the passphrase row when none is set. 'never sent anywhere' is the claim to keep.
  ///
  /// In en, this message translates to:
  /// **'Add a passphrase that unlocks the app on this device. Combined with the device keystore; never sent anywhere.'**
  String get stPassphraseOffHelp;

  /// Toggle label when the biometric key is sealed by secure hardware (Android). 'hardware-bound' is a stronger guarantee than the plain form and the suffix must not be dropped.
  ///
  /// In en, this message translates to:
  /// **'Unlock with biometrics — hardware-bound'**
  String get stBiometricBound;

  /// Toggle label when the biometric key is held in the ordinary keystore.
  ///
  /// In en, this message translates to:
  /// **'Unlock with biometrics'**
  String get stBiometric;

  /// First sentence of the biometric help, shared by both variants below; note the trailing space, which joins it to the next sentence.
  ///
  /// In en, this message translates to:
  /// **'Open the vault with your fingerprint or face instead of typing the passphrase. '**
  String get stBiometricLead;

  /// The hardware-bound case. Two facts: the key is unusable without a fresh biometric prompt, and it is invalidated by a biometric change. Both are what 'hardware-bound' means.
  ///
  /// In en, this message translates to:
  /// **'The key that opens it is sealed by this device\'s secure hardware and can only be used right after the system prompt — copying the app\'s data does not reveal it. Re-enrolling a fingerprint or face resets it.'**
  String get stBiometricBoundBody;

  /// The ordinary-keystore case, and it is a warning: convenience here costs something, and the sentence says exactly what. 'never the passphrase itself' and 'no longer needs your passphrase' must both survive.
  ///
  /// In en, this message translates to:
  /// **'While this is on, a key derived from your passphrase (never the passphrase itself) sits in this device\'s keystore — so on THIS device, someone who can break into the keystore no longer needs your passphrase. Turning it off deletes that key.'**
  String get stBiometricUnboundBody;

  /// Row label, opens the backup screen.
  ///
  /// In en, this message translates to:
  /// **'Backup'**
  String get stBackup;

  /// Under the backup row.
  ///
  /// In en, this message translates to:
  /// **'Everything — messages, contacts, groups, attachments — encrypted with a recovery code only you hold.'**
  String get stBackupHelp;

  /// Section header.
  ///
  /// In en, this message translates to:
  /// **'Developer'**
  String get stDeveloper;

  /// Toggle label.
  ///
  /// In en, this message translates to:
  /// **'Developer mode'**
  String get stDevMode;

  /// Under the developer toggle.
  ///
  /// In en, this message translates to:
  /// **'Reveal the custom relay address, for a self-hosted or test relay. Off by default — Z uses its built-in relay.'**
  String get stDevModeHelp;

  /// Row label showing the relay URL in developer mode.
  ///
  /// In en, this message translates to:
  /// **'Relay address'**
  String get stRelayAddress;

  /// Title of the dialog that edits the relay URL.
  ///
  /// In en, this message translates to:
  /// **'Relay server URL'**
  String get stRelayUrlTitle;

  /// Confirms the relay URL dialog.
  ///
  /// In en, this message translates to:
  /// **'Connect'**
  String get stConnect;

  /// Section header for the irreversible action.
  ///
  /// In en, this message translates to:
  /// **'Danger zone'**
  String get stDangerZone;

  /// Row label, shown in the danger colour.
  ///
  /// In en, this message translates to:
  /// **'Wipe everything'**
  String get stWipe;

  /// Under the wipe row.
  ///
  /// In en, this message translates to:
  /// **'Destroys identity, contacts, messages and keys on this device.'**
  String get stWipeHelp;

  /// Dialog title shown when a full wipe left files behind.
  ///
  /// In en, this message translates to:
  /// **'Some of it could not be deleted'**
  String get stWipeFailedTitle;

  /// Dialog body shown when a full wipe left files behind: what the user can do about it.
  ///
  /// In en, this message translates to:
  /// **'Part of your data is still on this device, so nothing was reported as wiped. Close the app, make sure it is not running, and try again — or delete the app, which removes its files with it.'**
  String get stWipeFailedBody;

  /// Title of the wipe confirmation.
  ///
  /// In en, this message translates to:
  /// **'Wipe everything?'**
  String get stWipeTitle;

  /// The last warning before an irreversible wipe. 'no server has a copy' is the design restated as a consequence.
  ///
  /// In en, this message translates to:
  /// **'Your identity, contacts, messages and attachments will be destroyed on this device. Without a .zid backup your identity is unrecoverable — no server has a copy.'**
  String get stWipeBody;

  /// Confirms the wipe.
  ///
  /// In en, this message translates to:
  /// **'Wipe'**
  String get stWipeAction;

  /// Footer under the settings list. Two lines; the second is the brand claim in three parts.
  ///
  /// In en, this message translates to:
  /// **'Z — zero-trust messenger\nNo accounts · No analytics · No server storage'**
  String get stFooter;

  /// The running build's version, shown in the settings footer (24.4). Read from the platform bundle via package_info_plus.
  ///
  /// In en, this message translates to:
  /// **'Version {version}'**
  String stVersion(String version);

  /// Heading of the non-blocking notice at the top of Settings (24.4) shown only when the relay's /latest.json reported a newer version than the one running.
  ///
  /// In en, this message translates to:
  /// **'Update available'**
  String get stUpdateTitle;

  /// Body of the update notice (24.4). Names the newer version and states there is no in-app updater (THREAT_MODEL R8); the download URL follows on its own line as selectable text. 'by design' is load-bearing: it is a deliberate choice, not a missing feature.
  ///
  /// In en, this message translates to:
  /// **'Z {version} is available. Z has no in-app updater, by design — get it from:'**
  String stUpdateBody(String version);

  /// After enabling screen lock.
  ///
  /// In en, this message translates to:
  /// **'Screen lock on. Z will ask before opening.'**
  String get stScreenLockOn;

  /// Screen lock could not be enabled because the OS has no credential to gate with.
  ///
  /// In en, this message translates to:
  /// **'Set up a fingerprint, face or device PIN in your system settings first.'**
  String get stScreenLockUnavailable;

  /// The system biometric prompt was cancelled or failed, so nothing changed.
  ///
  /// In en, this message translates to:
  /// **'Not enabled — the prompt was not completed.'**
  String get stPromptNotCompleted;

  /// Title of the new-passphrase dialog.
  ///
  /// In en, this message translates to:
  /// **'Backup passphrase'**
  String get stBackupPassphraseTitle;

  /// Label on the first passphrase field, stating the minimum.
  ///
  /// In en, this message translates to:
  /// **'Passphrase (12+ characters)'**
  String get stPassphraseMinLabel;

  /// Label on the second passphrase field.
  ///
  /// In en, this message translates to:
  /// **'Repeat'**
  String get stRepeat;

  /// Validation: under the minimum.
  ///
  /// In en, this message translates to:
  /// **'Use at least 12 characters.'**
  String get stPassphraseTooShort;

  /// Validation: the two fields differ.
  ///
  /// In en, this message translates to:
  /// **'Passphrases do not match.'**
  String get stPassphraseMismatch;

  /// Confirms the new passphrase.
  ///
  /// In en, this message translates to:
  /// **'Encrypt & save'**
  String get stEncryptAndSave;

  /// After disabling biometric unlock. The second half matters: the key is gone, not merely unused.
  ///
  /// In en, this message translates to:
  /// **'Biometric unlock off — the stored key was deleted.'**
  String get stBiometricOff;

  /// Title of the secret prompt when enabling biometric unlock.
  ///
  /// In en, this message translates to:
  /// **'Enter your passphrase'**
  String get stEnterPassphrase;

  /// After enabling biometric unlock.
  ///
  /// In en, this message translates to:
  /// **'Biometric unlock on.'**
  String get stBiometricOn;

  /// The typed passphrase did not verify.
  ///
  /// In en, this message translates to:
  /// **'Incorrect passphrase.'**
  String get stIncorrectPassphrase;

  /// Settings: turning on biometric unlock failed — the system's prompt or keystore refused. One line, never the error's own text.
  ///
  /// In en, this message translates to:
  /// **'Biometric unlock could not be turned on. Check that this device has a fingerprint, face or screen lock set up, then try again.'**
  String get stCouldNotEnable;

  /// After setting a passphrase for the first time.
  ///
  /// In en, this message translates to:
  /// **'Passphrase set. You\'ll be asked for it next launch.'**
  String get stPassphraseSet;

  /// Sheet action.
  ///
  /// In en, this message translates to:
  /// **'Change passphrase'**
  String get stChangePassphrase;

  /// Sheet action.
  ///
  /// In en, this message translates to:
  /// **'Remove passphrase'**
  String get stRemovePassphrase;

  /// Title of the secret prompt before changing or removing.
  ///
  /// In en, this message translates to:
  /// **'Enter current passphrase'**
  String get stEnterCurrentPassphrase;

  /// After a change.
  ///
  /// In en, this message translates to:
  /// **'Passphrase changed.'**
  String get stPassphraseChanged;

  /// After removal. The second sentence states the consequence plainly.
  ///
  /// In en, this message translates to:
  /// **'Passphrase removed. The app opens automatically now.'**
  String get stPassphraseRemoved;

  /// System message in the chat when an offered post-quantum key was refused. The same warning the contact screen carries; 'has not been upgraded' and the instruction to compare must survive. {name} takes an English possessive here.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s post-quantum key does not match the code you scanned. Their identity has not been upgraded — compare safety numbers before trusting this chat.'**
  String sysPqMismatch(String name);

  /// System message in the chat, said once, when the post-quantum attestation for the device the contact was added from failed to verify (ADR 0033 section 2). The contact screen carries the same warning (ciDeviceLinkRefusedBody). {name} takes an English possessive here.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s account sent a post-quantum signature for the device you added them from, and it does not match that device\'s keys, so it was refused. The device is not linked post-quantum.'**
  String sysDeviceLinkRefused(String name);

  /// System message after the user reset the encryption session.
  ///
  /// In en, this message translates to:
  /// **'Secure session was reset.'**
  String get sysSessionReset;

  /// System message: the user disabled the timer.
  ///
  /// In en, this message translates to:
  /// **'You turned off disappearing messages.'**
  String get sysTtlOffYou;

  /// System message: the user set the timer. {duration} is already in words, e.g. '5 minutes'.
  ///
  /// In en, this message translates to:
  /// **'You set disappearing messages to {duration}.'**
  String sysTtlSetYou(String duration);

  /// System message when inbound messages failed to decrypt because this device no longer holds the session (e.g. after a restore from backup) and a fresh one was opened. One notice per episode carries the count. The second sentence is the instruction; the parenthesis says what the app did.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{A message could not be decrypted (session reset). Ask them to resend.} other{{count} messages could not be decrypted (session reset). Ask them to resend.}}'**
  String sysDecryptFailed(int count);

  /// System message: the contact disabled the timer.
  ///
  /// In en, this message translates to:
  /// **'{name} turned off disappearing messages.'**
  String sysTtlOffThem(String name);

  /// System message: the contact set the timer.
  ///
  /// In en, this message translates to:
  /// **'{name} set disappearing messages to {duration}.'**
  String sysTtlSetThem(String name, String duration);

  /// System message in a group (ADR 0030): the user, an admin, set the group's disappearing-messages timer. {duration} is already in words, e.g. '5 minutes'. The second sentence is load-bearing: a member on an older build ignores the timer, keeps every message and sends messages that never disappear; the app cannot tell who that is.
  ///
  /// In en, this message translates to:
  /// **'You set disappearing messages to {duration}. A member whose app is older than this version keeps the messages, and theirs do not disappear.'**
  String sysGroupTtlSetYou(String duration);

  /// System message in a group (ADR 0030): the admin {by} (a contact) set the group's disappearing-messages timer. {duration} is already in words. The second sentence is load-bearing: a member on an older build ignores the timer.
  ///
  /// In en, this message translates to:
  /// **'{by} set disappearing messages to {duration}. A member whose app is older than this version keeps the messages, and theirs do not disappear.'**
  String sysGroupTtlSetBy(String by, String duration);

  /// System message in a group (ADR 0030) the user was just added to, or added back to, that already has a disappearing-messages timer. {duration} is already in words. The second sentence is load-bearing: a member on an older build ignores the timer.
  ///
  /// In en, this message translates to:
  /// **'Disappearing messages are on in this group: {duration}. A member whose app is older than this version keeps the messages, and theirs do not disappear.'**
  String sysGroupTtlIs(String duration);

  /// System message in a group (ADR 0030): the admin {by} changed the group (an add, a removal, a rename) with a list that carried no timer, which turns the group's timer off — their app predates group timers, or had not heard of this timer. Said instead of 'turned off', which they did not choose to do.
  ///
  /// In en, this message translates to:
  /// **'Disappearing messages are now off: {by}\'s change to the group came without the group\'s timer. An app older than this version cannot carry it.'**
  String sysGroupTtlDroppedBy(String by);

  /// System message when an inbound attachment's authentication failed. 'discarded' is deliberate — nothing unverified was kept.
  ///
  /// In en, this message translates to:
  /// **'An attachment failed integrity checks and was discarded.'**
  String get sysAttachmentDiscarded;

  /// System message in a group the user left.
  ///
  /// In en, this message translates to:
  /// **'You left the group.'**
  String get sysLeftYou;

  /// System message: the user created the group. {name} is the group's name, in quotes.
  ///
  /// In en, this message translates to:
  /// **'You created \"{name}\".'**
  String sysCreatedYou(String name);

  /// System message: the user added members. {names} is a list of names joined for display.
  ///
  /// In en, this message translates to:
  /// **'You added {names}.'**
  String sysAddedYou(String names);

  /// System message: the user removed a member.
  ///
  /// In en, this message translates to:
  /// **'You removed {name}.'**
  String sysRemovedYou(String name);

  /// System message: an admin removed the user from the group.
  ///
  /// In en, this message translates to:
  /// **'You were removed from \"{name}\".'**
  String sysRemovedFrom(String name);

  /// System message: {by} (a contact) added the user to the group {name}.
  ///
  /// In en, this message translates to:
  /// **'{by} added you to \"{name}\".'**
  String sysAddedToBy(String by, String name);

  /// System message when the member list changed in a way with no single actor to name.
  ///
  /// In en, this message translates to:
  /// **'Group membership updated.'**
  String get sysMembershipUpdated;

  /// System message: a member left.
  ///
  /// In en, this message translates to:
  /// **'{name} left the group.'**
  String sysMemberLeft(String name);

  /// Stands in for a member whose name is not known, inside another sentence (lower case, mid-sentence).
  ///
  /// In en, this message translates to:
  /// **'a member'**
  String get sysAMember;

  /// Stands in for an actor whose name is not known, at the start of a sentence.
  ///
  /// In en, this message translates to:
  /// **'Someone'**
  String get sysSomeone;

  /// System message: a member whose name is not known left. A whole sentence rather than sysMemberLeft with a stand-in, because the stand-in would begin the sentence.
  ///
  /// In en, this message translates to:
  /// **'A member left the group.'**
  String get sysUnknownMemberLeft;

  /// Chat banner (ADR 0006, 'unconfirmed' past the grace period). Not an accusation: the account may simply be on an older app. Says plainly which devices go without messages.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s newest device list is not in the transparency log. The devices only that list added are not receiving your messages until it is.'**
  String ktBannerHeld(String name);

  /// Chat banner (ADR 0006, 'conflict'). The strongest state: either the account is under attack or the log is lying about it. 'Held' means not sent, not lost.
  ///
  /// In en, this message translates to:
  /// **'The transparency log and {name}\'s devices disagree about their device list. Your messages to them are held until they agree, or until you choose to send anyway.'**
  String ktBannerConflict(String name);

  /// Group chat banner: the named members are in transparency conflict, so the message did not reach them.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{Messages to {names} are held: the transparency log disagrees with their device list, so this message has not reached them.} other{Messages to {names} are held: the transparency log disagrees with their device lists, so this message has not reached them.}}'**
  String ktBannerGroupHeld(String names, int count);

  /// Button on the conflict banner: lifts the hold for this contact until the state changes.
  ///
  /// In en, this message translates to:
  /// **'Send anyway'**
  String get ktSendAnyway;

  /// Replaces the message composer while a transparency conflict holds sends.
  ///
  /// In en, this message translates to:
  /// **'Messages to this contact are held — see the notice above.'**
  String get ktComposerHeld;

  /// Loud alert on the home screen (ADR 0006 self-monitoring): the T1/T2 signal, actionable only by the owner.
  ///
  /// In en, this message translates to:
  /// **'A device list you did not issue has been published to the transparency log for your account (version {v}). Check your linked devices now.'**
  String homeKtOwnAlert(int v);

  /// Home-screen alert for a log fault, after the fault's own sentence (ktFaultHead and the others): what it means while it stands, and where its details are.
  ///
  /// In en, this message translates to:
  /// **'Nothing new is being confirmed. Settings › Transparency log has the details.'**
  String get homeKtFault;

  /// A transparency log fault (KtFaultKind.head): the log's signed head could not be read, was signed by another key, or does not extend the head this device holds — a fork, a log gone back, a consistency proof missing or not proving it. Settings' transparency status, and the first sentence of the home screen's alert. The log client's own English words for it are behind stKtFaultDetails, never here.
  ///
  /// In en, this message translates to:
  /// **'The transparency log served a signed head this device cannot accept: it cannot be read, is not signed with the log\'s key, or does not continue the history this device already holds.'**
  String get ktFaultHead;

  /// A transparency log fault (KtFaultKind.witness): the log's head and the one its pinned witness verified do not agree. Where ktFaultHead is shown.
  ///
  /// In en, this message translates to:
  /// **'The transparency log and its witness disagree about the log\'s history.'**
  String get ktFaultWitness;

  /// A transparency log fault (KtFaultKind.label): an entry this device read in the log's map, for a contact or for this account, is left out of it or moved back by a head that covers it. Where ktFaultHead is shown.
  ///
  /// In en, this message translates to:
  /// **'The transparency log contradicts itself: an entry it served before is now missing from it, or has gone back to an older one.'**
  String get ktFaultLabel;

  /// A transparency log fault (KtFaultKind.ownAccount): the log's lookup or history for this account did not verify, or was not a readable answer. Where ktFaultHead is shown.
  ///
  /// In en, this message translates to:
  /// **'The transparency log\'s answer about your own account does not verify, or cannot be read.'**
  String get ktFaultOwnAccount;

  /// A transparency log fault (KtFaultKind.contacts): the buckets this device asked for its contacts, the bucket it asked to size the log, or the entries they name did not verify, or were not readable answers. Where ktFaultHead is shown.
  ///
  /// In en, this message translates to:
  /// **'The transparency log\'s answers for checking your contacts do not verify, or cannot be read.'**
  String get ktFaultContacts;

  /// A transparency log fault recorded before faults had a kind (KtFaultKind.other). Where ktFaultHead is shown.
  ///
  /// In en, this message translates to:
  /// **'The transparency log served something this device cannot accept.'**
  String get ktFaultOther;

  /// Home-screen notice after a day without the log. Reassuring in tone: messaging works, the extra check is what is missing.
  ///
  /// In en, this message translates to:
  /// **'The transparency log has not been reachable since {when}. Device lists are being checked by your contacts\' devices alone in the meantime.'**
  String homeKtUnreachable(String when);

  /// Loud owner-account alarm (T1/T2): the account's own device list went backwards a version, signed by a device holding the account key. {sent} is the version received, {held} the higher version this device already holds.
  ///
  /// In en, this message translates to:
  /// **'Your main device published an older device list (v{sent}) than this device already holds (v{held}). The newer list was signed by another device holding your account key. If that wasn\'t you, reset your identity now.'**
  String homeOwnOlderList(int sent, int held);

  /// Loud owner-account alarm: a contact holds a device list for this account that this device never issued.
  ///
  /// In en, this message translates to:
  /// **'A contact was given a device list for your account that this device never issued. A device holding your account key may have enrolled another device. If that wasn\'t you, reset your identity now.'**
  String get homeOwnUnissued;

  /// Loud owner-account alarm (T3): a contact told this device it was removed from its own account's device list. {v} is the device-list version that removed it.
  ///
  /// In en, this message translates to:
  /// **'This device was removed from your account (device list v{v}). If you did not do this, your account key may be compromised — reset your identity.'**
  String homeRemovedDevice(int v);

  /// Card heading on the contact screen.
  ///
  /// In en, this message translates to:
  /// **'Transparency log'**
  String get ciKtTitle;

  /// Contact screen line, the good state.
  ///
  /// In en, this message translates to:
  /// **'Confirmed: their device list (version {v}) is the one in the log.'**
  String ciKtConfirmed(int v);

  /// Contact screen line. Neutral: not a warning.
  ///
  /// In en, this message translates to:
  /// **'Not in the log. This account has never published a device list — an older app, or one that has not been online since updating.'**
  String get ciKtUnlogged;

  /// Contact screen line while an in-band list waits for the log.
  ///
  /// In en, this message translates to:
  /// **'Their newest device list (version {held}) is not in the log yet; the log has version {log}.'**
  String ciKtUnconfirmed(int held, int log);

  /// Contact screen line for a conflict.
  ///
  /// In en, this message translates to:
  /// **'The log holds a different device list at version {v} than their devices sent. Messages to them are held.'**
  String ciKtConflict(int v);

  /// Contact screen line when the client is inert.
  ///
  /// In en, this message translates to:
  /// **'No transparency log is configured on this device.'**
  String get ciKtOff;

  /// Contact screen line before the first successful check.
  ///
  /// In en, this message translates to:
  /// **'Not checked yet.'**
  String get ciKtUnchecked;

  /// Settings section header.
  ///
  /// In en, this message translates to:
  /// **'Transparency log'**
  String get stTransparency;

  /// Row label for the log's health.
  ///
  /// In en, this message translates to:
  /// **'Status'**
  String get stKtStatus;

  /// Health value: no log URL or key.
  ///
  /// In en, this message translates to:
  /// **'Not configured'**
  String get stKtHealthOff;

  /// Health value before the first check.
  ///
  /// In en, this message translates to:
  /// **'Not checked yet'**
  String get stKtHealthUnknown;

  /// Health value: the last accepted head, when it was accepted and how many entries the log had.
  ///
  /// In en, this message translates to:
  /// **'Verified {when} — {n} entries'**
  String stKtHealthOk(String when, int n);

  /// Health value: no head accepted for longer than the threshold.
  ///
  /// In en, this message translates to:
  /// **'Unreachable since {when}'**
  String stKtHealthUnreachable(String when);

  /// Settings, under the transparency status while a log fault stands: the row that opens the log client's own words for the fault — the evidence, kept as it was recorded — to pass on.
  ///
  /// In en, this message translates to:
  /// **'What the log client recorded'**
  String get stKtFaultDetails;

  /// Subtitle of stKtFaultDetails.
  ///
  /// In en, this message translates to:
  /// **'Its own words for this fault, to pass on to whoever runs the log'**
  String get stKtFaultDetailsHelp;

  /// The dialog stKtFaultDetails opens, above the client's own words, which are shown as recorded and not translated: they are the evidence. Names the Copy button (copy).
  ///
  /// In en, this message translates to:
  /// **'The log client\'s own words for this fault, as it recorded them. Copy puts them on the clipboard with the heads it compared, for whoever runs the log or reviews this device.'**
  String get stKtFaultDetailsBody;

  /// Snackbar once Copy in the fault's details has put the client's words and the heads it compared on the clipboard.
  ///
  /// In en, this message translates to:
  /// **'Copied, with the heads the client compared.'**
  String get stKtFaultCopied;

  /// Row label, below Status, for whether the log is being checked against its witness: a copy of the log that somebody else runs, there to catch the log showing different people different histories.
  ///
  /// In en, this message translates to:
  /// **'Witness check'**
  String get stKtWitnessCheck;

  /// Witness check value: the last time the witness's record was current and the log's head was shown consistent with it. {when} is a date and time.
  ///
  /// In en, this message translates to:
  /// **'The log agreed with its witness {when}'**
  String stKtWitnessAgreed(String when);

  /// Witness check value before the witness has first agreed with the log, during its first day of being asked.
  ///
  /// In en, this message translates to:
  /// **'Not checked against its witness yet'**
  String get stKtWitnessPending;

  /// Witness check value, shown as a warning: for more than a day the witness has not agreed with the log over a current record — it could not be reached, or answered only with a record a day old or more, which is what a witness that stopped, or one being withheld, looks like. {when} is a date and time: its last agreement, or when this device first asked it. Load-bearing clause: the second sentence, which says the protection is not working until then.
  ///
  /// In en, this message translates to:
  /// **'No current answer from the witness since {when}. Until it answers, the log is not being checked against it.'**
  String stKtWitnessQuiet(String when);

  /// Row action: run a check immediately.
  ///
  /// In en, this message translates to:
  /// **'Check now'**
  String get stKtCheckNow;

  /// Snackbar after a manual check.
  ///
  /// In en, this message translates to:
  /// **'Checked.'**
  String get stKtChecked;

  /// Developer-mode row: the log's URL.
  ///
  /// In en, this message translates to:
  /// **'Log address'**
  String get stKtLogAddress;

  /// Dialog title for editing the log URL.
  ///
  /// In en, this message translates to:
  /// **'Transparency log URL'**
  String get stKtLogUrlTitle;

  /// Developer-mode row: the pinned key, base64.
  ///
  /// In en, this message translates to:
  /// **'Log public key'**
  String get stKtLogKey;

  /// Dialog title for editing the pinned key.
  ///
  /// In en, this message translates to:
  /// **'Log public key (base64)'**
  String get stKtLogKeyTitle;

  /// Developer-mode row: the witness's address and pinned key, or empty.
  ///
  /// In en, this message translates to:
  /// **'Witness'**
  String get stKtWitness;

  /// Label of the URL field in the witness dialog.
  ///
  /// In en, this message translates to:
  /// **'Witness record URL'**
  String get stKtWitnessTitle;

  /// Title of the dialog that edits the witness address and key together.
  ///
  /// In en, this message translates to:
  /// **'Witness'**
  String get stKtWitnessEdit;

  /// Explains in the witness dialog why the two fields are saved together. The security wording matters: this is the reason the pair cannot be half-set.
  ///
  /// In en, this message translates to:
  /// **'A witness is an address and the key you pin for it. Both, or neither — an address alone would let whoever answers it co-sign with a key you never chose.'**
  String get stKtWitnessHelp;

  /// Refusal shown when a witness URL is given with no key. States the consequence rather than the rule.
  ///
  /// In en, this message translates to:
  /// **'That address needs a key. Without one, whoever answers it agrees with the log using a key you never pinned, and the check means nothing.'**
  String get stKtWitnessNeedsKey;

  /// Refusal shown when a witness key is given with no URL.
  ///
  /// In en, this message translates to:
  /// **'That key needs an address. On its own it is never used.'**
  String get stKtWitnessNeedsUrl;

  /// Refusal shown when the witness key is not a 32-byte base64 value.
  ///
  /// In en, this message translates to:
  /// **'A witness key is 32 bytes, written in base64.'**
  String get stKtWitnessBadKey;

  /// Dialog title for editing the witness key.
  ///
  /// In en, this message translates to:
  /// **'Witness public key (base64)'**
  String get stKtWitnessKeyTitle;

  /// Shown in place of an empty witness address or key.
  ///
  /// In en, this message translates to:
  /// **'none'**
  String get stKtNone;

  /// Developer-mode row: discard the accepted head and any fault, and start from the log's current head.
  ///
  /// In en, this message translates to:
  /// **'Forget the log\'s history'**
  String get stKtReset;

  /// Subtitle for the reset row. A reset is how a fork would be hidden, so the wording discourages it.
  ///
  /// In en, this message translates to:
  /// **'Start again from the log\'s current head. Only after changing logs deliberately, or once a fault has been reported.'**
  String get stKtResetHelp;

  /// Confirmation dialog title for the reset.
  ///
  /// In en, this message translates to:
  /// **'Forget the log\'s history?'**
  String get stKtResetConfirm;

  /// Developer-mode row title in Settings › Transparency log (ADR 0029): how this account signs its device list, and how far it is from moving to the v2-only form.
  ///
  /// In en, this message translates to:
  /// **'Device-list signing'**
  String get stDevlistSigning;

  /// Developer-mode row, first line, before the move (ADR 0017 stage 1): the list carries the old and the new classical signature so apps of every age read it; the post-quantum signature covers the device set but not each device's encryption key.
  ///
  /// In en, this message translates to:
  /// **'Dual-signed, so every app can read it. Its post-quantum signature covers which devices are on it, not their keys.'**
  String get stDevlistDual;

  /// Developer-mode row, first line, after the move (ADR 0017 stage 2b): the list carries only the new signature, and the post-quantum signature and the fingerprint now cover each device's encryption key too. The move is one way.
  ///
  /// In en, this message translates to:
  /// **'Signed v2-only. Its post-quantum signature and fingerprint cover every device\'s keys.'**
  String get stDevlistMoved;

  /// Developer-mode row: how many of the user's contacts' devices have not yet said (inside the encrypted channel) that they can read a v2-only device list. Nothing is sent anywhere to count them.
  ///
  /// In en, this message translates to:
  /// **'Contacts\' devices not yet capable: {count}'**
  String stDevlistContactsBehind(int count);

  /// Developer-mode row: how many of this account's own other devices (linked devices, or the main device when this is a linked one) have not yet said they can read a v2-only device list.
  ///
  /// In en, this message translates to:
  /// **'Your other devices not yet capable: {count}'**
  String stDevlistOwnBehind(int count);

  /// Developer-mode row, last line, on the main device while devices are still not capable: the account moves on its own, without the user doing anything, once every device counted above is.
  ///
  /// In en, this message translates to:
  /// **'Moves to v2-only by itself when both are 0.'**
  String get stDevlistWaiting;

  /// Developer-mode row, last line, in the moment between every device being capable and the move finishing.
  ///
  /// In en, this message translates to:
  /// **'Moving to v2-only now.'**
  String get stDevlistMoving;

  /// Developer-mode row, last line, on a main device with no linked device or no contact: the move only protects accounts with a linked device, and waits until it has heard from someone.
  ///
  /// In en, this message translates to:
  /// **'Moves once this account has a linked device and a contact, and every one of them is capable.'**
  String get stDevlistNeedsBoth;

  /// Developer-mode row, last line, when the build's kill switch for the move is thrown: an account that has not moved stays as it is (one that has moved stays moved).
  ///
  /// In en, this message translates to:
  /// **'Moving is switched off in this build.'**
  String get stDevlistSwitchedOff;

  /// Developer-mode row, last line, on a linked device: only the main device signs the account's device list, so it makes the move; this device shows what it can see.
  ///
  /// In en, this message translates to:
  /// **'Your main device decides when to move.'**
  String get stDevlistRootDecides;

  /// Dialog confirm button for the log settings.
  ///
  /// In en, this message translates to:
  /// **'Save'**
  String get stKtSave;

  /// Developer-mode row: opens the screen that times every primitive on this device.
  ///
  /// In en, this message translates to:
  /// **'Cryptography benchmark'**
  String get stCryptoBench;

  /// Subtitle under the benchmark row.
  ///
  /// In en, this message translates to:
  /// **'Time every primitive Z uses, on this device'**
  String get stCryptoBenchHelp;

  /// Progress line while the benchmark runs; n is how many rows have landed.
  ///
  /// In en, this message translates to:
  /// **'Measuring… {n} done'**
  String cbRunning(int n);

  /// Progress line once the benchmark has finished.
  ///
  /// In en, this message translates to:
  /// **'Done — {n} measurements'**
  String cbDone(int n);

  /// Explanatory note above the results.
  ///
  /// In en, this message translates to:
  /// **'Every line is pure Dart: the app wires in no platform implementation. The Argon2id line is what a passphrase unlock costs here. Medians; the phone\'s clock and thermal state move them.'**
  String get cbNote;

  /// Button: copies the results as a Markdown table.
  ///
  /// In en, this message translates to:
  /// **'Copy as table'**
  String get cbCopy;

  /// Snackbar after copying.
  ///
  /// In en, this message translates to:
  /// **'Copied'**
  String get cbCopied;

  /// Button: reruns the benchmark.
  ///
  /// In en, this message translates to:
  /// **'Run again'**
  String get cbAgain;

  /// Tab: invite someone you cannot meet in person. Upper case in the design, like the other three tabs.
  ///
  /// In en, this message translates to:
  /// **'CONNECT'**
  String get addConnect;

  /// Explains the CONNECT tab. 'even one you do not trust' is the load-bearing clause: it is what makes this different from pasting a code, and the reason the digit comparison exists.
  ///
  /// In en, this message translates to:
  /// **'For someone you cannot stand next to. Send them a one-time invite over any channel — even one you do not trust — then compare eight digits to prove nobody was in the middle.'**
  String get connectIntro;

  /// Button: generate a one-time invite to send to someone.
  ///
  /// In en, this message translates to:
  /// **'Create an invite'**
  String get connectCreate;

  /// Heading above the field where an invite someone sent you is pasted.
  ///
  /// In en, this message translates to:
  /// **'Open an invite'**
  String get connectOpenTitle;

  /// Label of the field that accepts either rendering of an invite.
  ///
  /// In en, this message translates to:
  /// **'Invite link or code'**
  String get connectOpenField;

  /// Button: start the ceremony for the invite that was just pasted.
  ///
  /// In en, this message translates to:
  /// **'Open'**
  String get connectOpen;

  /// Copies the invite link to the clipboard.
  ///
  /// In en, this message translates to:
  /// **'Copy link'**
  String get connectShareLink;

  /// Copies the printed invite code to the clipboard.
  ///
  /// In en, this message translates to:
  /// **'Copy code'**
  String get connectShareCode;

  /// Confirmation that the invite is on the clipboard.
  ///
  /// In en, this message translates to:
  /// **'Copied'**
  String get connectCopied;

  /// Label above the invite rendered as a URL.
  ///
  /// In en, this message translates to:
  /// **'Link'**
  String get connectLinkLabel;

  /// Label above the invite rendered as letters to read aloud.
  ///
  /// In en, this message translates to:
  /// **'Code'**
  String get connectCodeLabel;

  /// Says the two renderings are one secret, so nobody sends both thinking they are separate steps.
  ///
  /// In en, this message translates to:
  /// **'The link and the code are the same invite. Send whichever suits the channel.'**
  String get connectSameSecret;

  /// The invite's two limits. Both are load-bearing: the invite is a bearer token until it is used, so whoever opens it first is who you will be connected to.
  ///
  /// In en, this message translates to:
  /// **'Works once, and expires after 24 hours.'**
  String get connectOneTime;

  /// State of an invite that has been created but not yet answered.
  ///
  /// In en, this message translates to:
  /// **'Waiting for them to open it'**
  String get connectPending;

  /// State of an invite that has been opened and is part-way through the exchange.
  ///
  /// In en, this message translates to:
  /// **'Waiting for them'**
  String get connectPendingOpened;

  /// State of an invite older than 24 hours. It will not be completed.
  ///
  /// In en, this message translates to:
  /// **'Expired'**
  String get connectExpired;

  /// State of an invite that was stopped because something did not check out.
  ///
  /// In en, this message translates to:
  /// **'Refused'**
  String get connectAborted;

  /// Removes a pending invite from the list.
  ///
  /// In en, this message translates to:
  /// **'Discard'**
  String get connectDiscard;

  /// Asks the relay whether anything has arrived for the pending invites yet.
  ///
  /// In en, this message translates to:
  /// **'Check now'**
  String get connectCheck;

  /// Shown under a pending invite when the last attempt to carry it forward failed at the relay: it could not be reached, or did not answer in time. A step the relay refused has a line of its own. The invite is kept and retried on its own; load-bearing clause: it says the app will keep trying, so the person does not discard a working invite. No detail of the failure is shown.
  ///
  /// In en, this message translates to:
  /// **'Could not reach the relay — will keep trying.'**
  String get connectFailedRelay;

  /// Shown under a pending invite when this device's own storage refused to save the invite's progress (a full disk, a locked or closed database) — not a problem with the relay. The invite is kept in memory and saved again at the next attempt; load-bearing clause: it says the app will keep trying, and it points at the device's storage, not the network.
  ///
  /// In en, this message translates to:
  /// **'This device could not save this invite\'s progress — will keep trying. If this goes on, check that the device has free storage.'**
  String get connectFailedVault;

  /// Shown under a pending invite when the last attempt to carry it forward failed in a way the app does not name: a fault on this device, not the relay. The invite is kept and retried on its own; load-bearing clause: it says the app will keep trying. No detail of the failure is shown.
  ///
  /// In en, this message translates to:
  /// **'Something went wrong on this device — will keep trying.'**
  String get connectFailedOther;

  /// Shown on the CONNECT tab when what was pasted into the invite field is not a Z invite this version can read — not a link or a code of any version it knows. It tells the person to paste the whole link or code they were sent.
  ///
  /// In en, this message translates to:
  /// **'That is not a Z invite. Paste the whole link or code you were sent.'**
  String get connectNotAnInvite;

  /// Shown on the CONNECT tab when the invite pasted is one this device already has open: it is in the list of pending invites below the field, and nothing new is added.
  ///
  /// In en, this message translates to:
  /// **'That invite is already open: it is in the list below.'**
  String get connectAlreadyOpen;

  /// Shown on the CONNECT tab when a post-quantum invite cannot be opened because this run of the app could not load one of the device's keys (its sealing key) from its storage when it started. Restarting the app reads the key again.
  ///
  /// In en, this message translates to:
  /// **'This device could not load one of its keys, so it cannot open this invite. Restart Z, then try again.'**
  String get connectNoSealingKey;

  /// Shown on the CONNECT tab, or under the comparison, when this device's own storage refused to save an invite just made, opened or answered (a full disk, a locked or closed database). The invite is kept in memory and saved with the next write that works; load-bearing clause: it is kept, so the person need not make or open it again.
  ///
  /// In en, this message translates to:
  /// **'This device could not save the invite yet. It is kept, and saved at the next chance; if this goes on, check that the device has free storage.'**
  String get connectSaveFailed;

  /// Shown on the CONNECT tab, or under the comparison, when an action on an invite failed in a way the app does not name. No detail is shown; the person can try the action again.
  ///
  /// In en, this message translates to:
  /// **'That did not work. Try again.'**
  String get connectActionFailed;

  /// Shown when there are no pending invites.
  ///
  /// In en, this message translates to:
  /// **'No invites waiting.'**
  String get connectNoInvites;

  /// Heading of the screen shown when both sides have revealed and the eight digits are ready.
  ///
  /// In en, this message translates to:
  /// **'Compare these digits'**
  String get connectConfirmTitle;

  /// ADR 0012 bearer-token consent line, shown above the safety-number comparison on the connect completion screen. An invite link is a bearer token until spent, so the person who accepted may not be who the inviter sent it to; this states that and points to the stop action. Names who actually accepted.
  ///
  /// In en, this message translates to:
  /// **'{name} took your invite. Whoever had the link could have taken it — so if this is not who you meant to reach, stop below instead of adding them.'**
  String connectWhoAccepted(String name);

  /// ADR 0020, shown to the person who OPENED an invite, above the eight digits, when the link is also to a group. Load-bearing: it must say plainly, before the digits, that going ahead also joins a group. Which group is learned only once connected, because the link itself says nothing about it.
  ///
  /// In en, this message translates to:
  /// **'This invite also adds you to a group. You will see which one once you are connected, and you can leave it whenever you like.'**
  String get connectGroupNotice;

  /// ADR 0020, shown to the person who MADE a group invite link, on the comparison screen, naming the group (only ever on their own screen). The person who opened it joins only once they also go ahead on their own device.
  ///
  /// In en, this message translates to:
  /// **'This link is for \"{group}\": if you go ahead, they join the group as soon as they go ahead on their side too.'**
  String connectGroupLinkGoAhead(String group);

  /// ADR 0020, shown to the person who MADE a group invite link, on the comparison screen, when whoever opened it runs an app from before group links, which could not tell them the invite was to a group. Load-bearing: they will NOT be added to the group, only as a contact.
  ///
  /// In en, this message translates to:
  /// **'Their app is too old to join a group from a link. If you go ahead they will be a contact only — add them to \"{group}\" by hand.'**
  String connectGroupLinkTooOld(String group);

  /// ADR 0020, shown to the person who MADE a group invite link, on the comparison screen, when they may no longer add members to that group (demoted, or out of it). Load-bearing: the link adds nobody to the group; going ahead makes whoever opened it a contact only.
  ///
  /// In en, this message translates to:
  /// **'You can no longer add members to \"{group}\", so if you go ahead they will be a contact only.'**
  String connectGroupLinkNotAdmin(String group);

  /// ADR 0020, on a pending invite card on the screen of the person who made it: this invite is a link to the named group. Discarding the invite revokes the link, and then it adds nobody.
  ///
  /// In en, this message translates to:
  /// **'Group link: \"{group}\"'**
  String connectGroupLinkLabel(String group);

  /// ADR 0020, switch on the comparison screen of the person who OPENED a group invite link, shown only when the invite said it is also to a group: on (the default) means going ahead also joins the group; off means they become a contact only, and the one who made the link is told so.
  ///
  /// In en, this message translates to:
  /// **'Also join the group'**
  String get connectJoinGroup;

  /// ADR 0020, shown under the join switch when it is off: going ahead (matched or not compared) makes the person a contact only, and the one who made the link is told they chose not to join the group.
  ///
  /// In en, this message translates to:
  /// **'You will be {name}\'s contact only, and {name} will be told you chose not to join.'**
  String connectJoinGroupOff(String name);

  /// ADR 0020, shown to the person who MADE a group invite link, on the comparison screen, when the link's 24 hours have already passed. Load-bearing: going ahead makes whoever opened it a contact only; the link no longer adds anyone.
  ///
  /// In en, this message translates to:
  /// **'This link\'s 24 hours are over: if you go ahead they will be a contact only, not added to \"{group}\".'**
  String connectGroupLinkExpired(String group);

  /// ADR 0020, shown after going ahead on a group invite link with someone already in the contact list: the existing contact is left exactly as it was — not replaced, and not marked as compared.
  ///
  /// In en, this message translates to:
  /// **'{name} was already your contact, and nothing about them changed.'**
  String connectAlreadyContact(String name);

  /// ADR 0020, shown to the person who OPENED a group invite link and went ahead to join, when they already had the link's maker as a contact: the contact is left exactly as it was, and they join the group when the maker's device adds them.
  ///
  /// In en, this message translates to:
  /// **'{name} was already your contact, and nothing about them changed. You join the group once {name}\'s device adds you.'**
  String connectAlreadyContactJoining(String name);

  /// ADR 0020, heading of a list on the CONNECT tab: people who answered a group invite link this device made, whom this device will add to the group once their go-ahead arrives within the link's 24 hours.
  ///
  /// In en, this message translates to:
  /// **'Waiting to join your groups'**
  String get connectLinkWaitsTitle;

  /// ADR 0020, one row of the list of people this device is waiting to add from a group invite link: who, and to which group (shown on this device only).
  ///
  /// In en, this message translates to:
  /// **'{name}, to \"{group}\"'**
  String connectLinkWait(String name, String group);

  /// ADR 0020, button on a row of the list of people this device is waiting to add from a group invite link: stop waiting, so the link adds nobody. They stay a contact.
  ///
  /// In en, this message translates to:
  /// **'Stop waiting'**
  String get connectLinkWaitStop;

  /// ADR 0020, shown when the person taps "Stop waiting" on a row of the list of people this device is waiting to add from a group invite link, but the answer had come and the add had already begun in the meantime. Load-bearing: it must say plainly that the stop did NOT take effect and that {name} is being added to {group}.
  ///
  /// In en, this message translates to:
  /// **'Too late to stop: {name} had already said yes, and is being added to \"{group}\".'**
  String connectLinkWaitTooLate(String name, String group);

  /// Explains what the comparison proves. 'exactly the same' and the list of who is excluded are both load-bearing: the whole value of the ceremony is in this step being done properly.
  ///
  /// In en, this message translates to:
  /// **'Read these eight digits to {name} on a call, or in person. They must see exactly the same. If they do, nobody is in the middle — not the relay, not the network, not whoever could see the message that carried the invite.'**
  String connectConfirmBody(Object name);

  /// Button: the two people read the same digits. Adds the contact as verified.
  ///
  /// In en, this message translates to:
  /// **'They match'**
  String get connectMatch;

  /// Button: add the contact now and compare later. The contact is added unverified.
  ///
  /// In en, this message translates to:
  /// **'We have not compared yet'**
  String get connectNotYet;

  /// Button: the digits differed. Nothing is added and the invite is stopped.
  ///
  /// In en, this message translates to:
  /// **'They do not match'**
  String get connectMismatch;

  /// Confirmation after a matched comparison.
  ///
  /// In en, this message translates to:
  /// **'{name} added and verified'**
  String connectAdded(Object name);

  /// Confirmation after adding without comparing. The 'but not verified' half must survive translation: it is the honest state, and the user needs to know the tick is missing.
  ///
  /// In en, this message translates to:
  /// **'{name} added, but not verified'**
  String connectAddedUnverified(Object name);

  /// Explains what an unverified contact means and where to fix it. Shown after adding without comparing.
  ///
  /// In en, this message translates to:
  /// **'Nobody compared the digits, so this contact is unverified. Compare safety numbers from their chat whenever you can.'**
  String get connectUnverifiedNote;

  /// Confirmation after a mismatch. Must be unambiguous that no contact exists.
  ///
  /// In en, this message translates to:
  /// **'Stopped. Nothing was added.'**
  String get connectStopped;

  /// Explains a mismatch and what to do. 'Do not try the same invite again' is load-bearing: a retry would meet the same attacker.
  ///
  /// In en, this message translates to:
  /// **'If the digits differ, someone is relaying between you. Do not try the same invite again — make a new one and send it another way.'**
  String get connectMismatchWarning;

  /// Heading above the list of invites that have been created or opened and are not finished yet.
  ///
  /// In en, this message translates to:
  /// **'Invites in flight'**
  String get connectPendingTitle;

  /// Banner on a chat when a contact's own devices give inconsistent answers about their device list. 'may not be theirs' is the load-bearing clause: it says an extra device may belong to somebody else. {name} takes an English possessive here.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s devices disagree about their device list. One of them may not be theirs — check with them before continuing.'**
  String alertDlConflict(String name);

  /// Banner on a chat when a contact's device list regressed to an older version, which an honest client never does. 'replaying an old list' must survive: it names the attack. {name} takes an English possessive here.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s device list went backwards a version. One of their devices may be replaying an old list — check with them.'**
  String alertDlRollback(String name);

  /// Banner on a chat when none of a contact's devices will confirm the device list this phone holds for them — a split view. 'this device was given' means the reader's own phone. {name} takes an English possessive here.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s devices don\'t confirm the device list this device was given. One of their devices may not be theirs — check with them before continuing.'**
  String alertDlUnconfirmed(String name);

  /// Banner on a chat when a contact's device claims a newer device list than this phone holds and the list itself never came. 'could not be verified' must survive: the new device is not being trusted. {name} takes an English possessive here.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s device list changed but the update never arrived. Their new device could not be verified.'**
  String alertDlMissingUpdate(String name);

  /// Banner on a contact's screen when the post-quantum signature over their device list was claimed inside the ratchet and never delivered (PROTOCOL 18.9). Both halves must survive: nothing is broken today, and a future quantum adversary is what it protects against. {name} takes an English possessive here.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s app says it sent the post-quantum signature for its device list, and it has not arrived. Their device list is still verified classically, which works today but is what a future quantum adversary could forge. Something on the network may be removing it.'**
  String alertDlPqMissing(String name);

  /// Banner on a contact's chat and screen when that contact's device list named a device this phone already holds for ANOTHER contact (PROTOCOL 3.4), so the list was refused. It must accuse neither person: the app cannot tell which of the two lists is wrong, and the one refused may be the honest one. Both names must appear. {name} and {other} take English possessives here.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s device list names a device that {other}\'s list also names, so it was not used. A device belongs to one account, and Z cannot tell which of them is right — check with both of them.'**
  String alertDlShared(String name, String other);

  /// The same banner as alertDlShared when the other contact has since been deleted, so there is no second name to show. Accuses nobody. {name} takes an English possessive here.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s device list names a device that another account\'s list also named, so it was not used. A device belongs to one account — check with them.'**
  String alertDlSharedAnother(String name);

  /// Banner on a contact's chat and screen when that contact's device list named one of the reader's OWN devices (PROTOCOL 3.4), so the list was refused. 'your own devices' means the reader's phone or a device linked to it. {name} takes an English possessive here.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s device list names one of your own devices, so it was not used. A device belongs to one account — check with them.'**
  String alertDlSharedMine(String name);

  /// Banner on a contact's chat and screen when that contact's device list named a device that has PROVED, with its own signature, that it belongs to ANOTHER contact's account (ADR 0022, PROTOCOL 3.4), so the first contact's list was refused — or stopped being used, when the proof arrived after it. Unlike alertDlShared the app knows which list is wrong: the device signed for {other}'s account, and nothing signed for {name}'s. It must not say that {name} is lying (their account key may have been misused, or their app modified), only that their list is the one not used and that they are the one to ask. Both names must appear. {name} and {other} take English possessives here.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s device list names a device that has proved it belongs to {other}\'s account, so {name}\'s list is not used. A device belongs to one account — ask {name} about it.'**
  String alertDlClaimed(String name, String other);

  /// The same banner as alertDlClaimed when the other contact has since been deleted, so there is no second name to show. {name} takes an English possessive here.
  ///
  /// In en, this message translates to:
  /// **'{name}\'s device list names a device that has proved it belongs to another account, so {name}\'s list is not used. A device belongs to one account — ask {name} about it.'**
  String alertDlClaimedAnother(String name);

  /// Title of the dialog shown before connecting to a public relay address that begins ws:// rather than wss://.
  ///
  /// In en, this message translates to:
  /// **'This relay is not using TLS'**
  String get relayInsecureTitle;

  /// Body of the dialog shown before connecting to a public ws:// relay, and the same notice beside the Test button. Both halves are load-bearing: the metadata IS exposed, and the contents are NOT. Do not soften either into the other. {url} is the normalized address.
  ///
  /// In en, this message translates to:
  /// **'{url} is a plain ws:// address, so anyone on the network between you and it can see which mailbox you are collecting from and how often — the pattern of who you talk to, though never what you say. Message contents stay end-to-end encrypted whatever the transport. Use wss:// for any relay that is not on your own network.'**
  String relayInsecureBody(String url);

  /// Button that accepts the cleartext relay and continues. Deliberately not the default action.
  ///
  /// In en, this message translates to:
  /// **'Connect anyway'**
  String get relayInsecureUseAnyway;

  /// How long an invite has before it stops working, in whole hours. Rounded DOWN, so it never promises more time than there is.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 hour left} other{{count} hours left}}'**
  String connectExpiresHours(int count);

  /// How long an invite has before it stops working, in whole minutes, for the last hour of its life. Rounded down.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 minute left} other{{count} minutes left}}'**
  String connectExpiresMinutes(int count);

  /// Shown for the last minute of an invite's life, when a number of minutes would read as zero.
  ///
  /// In en, this message translates to:
  /// **'Less than a minute left'**
  String get connectExpiresSoon;

  /// Label above the invite rendered as a QR code. The third rendering of the same one secret, not a second invite.
  ///
  /// In en, this message translates to:
  /// **'As a QR code'**
  String get connectQrLabel;

  /// Button that hands the invite link to the system share sheet — a message, an email, whatever the device offers.
  ///
  /// In en, this message translates to:
  /// **'Share'**
  String get connectShareSheet;

  /// Shown when the platform has no share sheet, so the link was copied instead. Says which happened rather than failing silently.
  ///
  /// In en, this message translates to:
  /// **'No share sheet here — the link is on the clipboard instead.'**
  String get connectSharedToClipboard;

  /// ADR 0024, status line of an invite that arrived by tapping a link and is waiting for the person's yes. Load-bearing: 'nothing sent yet' must stay true and plain — until they press Connect, nothing about this invite has left the device.
  ///
  /// In en, this message translates to:
  /// **'Opened from a link — nothing sent yet'**
  String get connectHeldStatus;

  /// ADR 0024, shown on an invite opened from a link, before the person says yes. Load-bearing: it must say that connecting SENDS the person's contact code, to whoever made the invite (which may not be who they think), and that an unexpected invite should be discarded.
  ///
  /// In en, this message translates to:
  /// **'Connecting sends your contact code to whoever made this invite, and then the two of you compare eight digits. If you were not expecting an invite, discard it.'**
  String get connectHeldBody;

  /// ADR 0024, button on an invite opened from a link: the person's yes. Pressing it is what lets the ceremony start; nothing is sent before.
  ///
  /// In en, this message translates to:
  /// **'Connect'**
  String get connectHeldGo;

  /// ADR 0024, shown above the digits for an invite made by a version of Z from before invites were bound to their secret. Load-bearing: 'even the relay' — for such an invite, skipping the comparison trusts the relay as well as whoever carried the link.
  ///
  /// In en, this message translates to:
  /// **'This invite was made by an older version of Z. Until you compare the digits, even the relay could be in the middle.'**
  String get connectOldInvite;

  /// Title of the screen listing people who have added you and are waiting for you to accept or decline (ADR 0011 contact requests).
  ///
  /// In en, this message translates to:
  /// **'Requests'**
  String get requestsTitle;

  /// Tappable strip above the chat list summarising pending contact requests. Opens the Requests screen.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 person wants to connect} other{{count} people want to connect}}'**
  String requestsBanner(int count);

  /// Subtitle under a requester's name in the Requests list.
  ///
  /// In en, this message translates to:
  /// **'Wants to connect'**
  String get requestsWantsToConnect;

  /// Honest note on the Requests screen. A request proves someone holding these keys asked to connect, and nothing about who they are; verification is still the separate safety-number step. Must not imply an accepted request is verified.
  ///
  /// In en, this message translates to:
  /// **'Accepting adds them to your chats. It does not confirm who they are — compare safety numbers for that.'**
  String get requestsNote;

  /// Shown on the Requests screen when nobody is currently waiting.
  ///
  /// In en, this message translates to:
  /// **'No requests right now'**
  String get requestsEmpty;

  /// Button that accepts a contact request: adds the person and opens the chat.
  ///
  /// In en, this message translates to:
  /// **'Accept'**
  String get requestAccept;

  /// Button that declines a contact request: it is dropped, silently, and nothing is added.
  ///
  /// In en, this message translates to:
  /// **'Decline'**
  String get requestDecline;

  /// Button that blocks the requester: this request and every future one from them are dropped without a trace.
  ///
  /// In en, this message translates to:
  /// **'Block'**
  String get requestBlock;

  /// Small label on a chat you started that the other person has not accepted yet. It clears the moment they reply. Says nothing about verification — only that they have not answered.
  ///
  /// In en, this message translates to:
  /// **'Requested'**
  String get chatRequested;

  /// Shown in the video bubble when the inline player cannot start. The video is intact; only in-app playback is unavailable, so the user is pointed at saving it.
  ///
  /// In en, this message translates to:
  /// **'This video can\'t be played here — save it and open it in another app.'**
  String get videoNoPlayback;

  /// Tooltip/label of the play button on a received video, read by screen readers.
  ///
  /// In en, this message translates to:
  /// **'Play video'**
  String get chatPlayVideo;

  /// Tooltip/label of the pause button while a received video is playing.
  ///
  /// In en, this message translates to:
  /// **'Pause video'**
  String get chatPauseVideo;

  /// Fallback description of a video attachment when it has no file name.
  ///
  /// In en, this message translates to:
  /// **'Video'**
  String get chatVideo;

  /// System message in a group the user administers, after they rename it.
  ///
  /// In en, this message translates to:
  /// **'You renamed the group to \"{name}\".'**
  String sysRenamedYou(String name);

  /// System message: the admin {by} (a contact) renamed the group to {name}.
  ///
  /// In en, this message translates to:
  /// **'{by} renamed the group to \"{name}\".'**
  String sysRenamedBy(String by, String name);

  /// Tooltip of the edit button on the group info screen (admin only), and the title of the rename dialog.
  ///
  /// In en, this message translates to:
  /// **'Rename group'**
  String get grpRename;

  /// System message in a group the user owns, after they make a member an admin (ADR 0019).
  ///
  /// In en, this message translates to:
  /// **'You made {name} an admin.'**
  String sysPromotedYou(String name);

  /// System message in a group the user owns, after they take a member's admin role away. The member stays in the group.
  ///
  /// In en, this message translates to:
  /// **'You removed {name} as an admin.'**
  String sysDemotedYou(String name);

  /// System message after the user hands ownership of a group to a member.
  ///
  /// In en, this message translates to:
  /// **'You made {name} the owner.'**
  String sysTransferredYou(String name);

  /// System message: the owner {by} made the member {name} an admin (both contacts).
  ///
  /// In en, this message translates to:
  /// **'{by} made {name} an admin.'**
  String sysPromotedBy(String by, String name);

  /// System message: the owner {by} made the user an admin of the group.
  ///
  /// In en, this message translates to:
  /// **'{by} made you an admin.'**
  String sysPromotedMeBy(String by);

  /// System message: the owner {by} took the admin role away from {name}, who stays a member.
  ///
  /// In en, this message translates to:
  /// **'{by} removed {name} as an admin.'**
  String sysDemotedBy(String by, String name);

  /// System message: the owner {by} took the user's admin role away. The user stays in the group.
  ///
  /// In en, this message translates to:
  /// **'{by} removed you as an admin.'**
  String sysDemotedMeBy(String by);

  /// System message: the owner {by} handed the group to {name}, who owns it now.
  ///
  /// In en, this message translates to:
  /// **'{by} made {name} the owner.'**
  String sysOwnerBy(String by, String name);

  /// System message: the owner {by} handed the group to the user, who owns it now.
  ///
  /// In en, this message translates to:
  /// **'{by} made you the owner.'**
  String sysOwnerMeBy(String by);

  /// System message: the previous owner {name} handed the group over and gave up their own admin role in the same step.
  ///
  /// In en, this message translates to:
  /// **'{name} is no longer an admin.'**
  String sysSteppedDown(String name);

  /// System message to an admin whose change to a group (an add, a removal, a rename) was replaced by another admin's list that undoes it — a race the other admin won, or a later change from an admin who had not seen it: the group now shows the other change, and theirs must be redone on top of it.
  ///
  /// In en, this message translates to:
  /// **'{by}\'s change to the group replaced yours, which did not stand. Make it again if you still want it.'**
  String sysChangeOverriddenBy(String by);

  /// System message to an admin whose change to a group, made on this device, was replaced by a change they made on another of their own devices before the two had synced: the group now shows the other change.
  ///
  /// In en, this message translates to:
  /// **'A change made on your other device at the same moment replaced this one, which did not stand. Make it again if you still want it.'**
  String get sysChangeOverriddenMine;

  /// System message (ADR 0020) in a group, on the device of someone who joined it from a group invite link: {by}, who made the link, added them to the group {name}.
  ///
  /// In en, this message translates to:
  /// **'{by} added you to \"{name}\" from the link you opened.'**
  String sysAddedFromLinkBy(String by, String name);

  /// System message (ADR 0020) in a group, on the device of the person who made a group invite link: {name} opened it, agreed on their side, and was added.
  ///
  /// In en, this message translates to:
  /// **'{name} joined from your invite link.'**
  String sysLinkJoined(String name);

  /// System message (ADR 0020) in a group, on the device of the person who made a group invite link: whoever opened it runs an app from before group links, which could not tell them it was a group invite, so they are only a contact. Worded "is your contact", not "was added": a group link goes ahead with someone who was a contact already.
  ///
  /// In en, this message translates to:
  /// **'{name} is your contact, but was not added to this group: their app is too old to join from a link. Add them by hand.'**
  String sysLinkTooOld(String name);

  /// System message (ADR 0020) on the device of the person who made a group invite link: no go-ahead from the person who opened it reached this device within the link's 24 hours — they stopped at the digits, never answered, or their answer came too late — so they are only a contact. It says what this device knows, not why. Worded "is your contact", not "was added": a group link goes ahead with someone who was a contact already.
  ///
  /// In en, this message translates to:
  /// **'{name} is your contact, but was not added to this group: their go-ahead did not reach you within the invite link\'s 24 hours. Add them by hand if you still want them here.'**
  String sysLinkExpired(String name);

  /// System message (ADR 0020) on the device of the person who made a group invite link: they are no longer an admin of the group, or have left it, so the link adds nobody and the person who opened it is only a contact. Worded "is your contact", not "was added": a group link goes ahead with someone who was a contact already.
  ///
  /// In en, this message translates to:
  /// **'{name} is your contact, but was not added to this group: you can no longer add members to it.'**
  String sysLinkRefused(String name);

  /// System message (ADR 0020) in a group, on the device of the person who made a group invite link: whoever opened it went ahead as a contact and chose not to join the group. Worded "is your contact", not "is now your contact": a group link goes ahead with someone who was a contact already.
  ///
  /// In en, this message translates to:
  /// **'{name} is your contact, and chose not to join this group.'**
  String sysLinkDeclined(String name);

  /// System message (ADR 0020) in a group, on the device of the person who made a group invite link: they stopped waiting for this person's go-ahead, so the link adds nobody.
  ///
  /// In en, this message translates to:
  /// **'You stopped waiting for {name} to join from your invite link. They are still your contact.'**
  String sysLinkCancelled(String name);

  /// System message (ADR 0036) in a group, on the device of the admin who tried to add people: the group would then have had more than {max} members, the admin included, so nobody was added and nothing was sent.
  ///
  /// In en, this message translates to:
  /// **'Nobody was added: a group can have at most {max} members.'**
  String sysGroupFull(int max);

  /// System message (ADR 0020, ADR 0036) in a group, on the device of the person who made a group invite link: whoever opened it went ahead, but by then the group was full, so the link added nobody and they are only a contact. Worded "is your contact", as the other group-link messages are.
  ///
  /// In en, this message translates to:
  /// **'{name} is your contact, but was not added to this group: a group can have at most {max} members.'**
  String sysLinkFull(String name, int max);

  /// System message (ADR 0036) in a group, on the device of the admin who tried to change it (an add, a removal, a rename, a role or the timer): the member list that change sends would be larger than a relay can carry, so the change was not made, here or anywhere.
  ///
  /// In en, this message translates to:
  /// **'This change was not made: the group\'s member list would be too large to deliver, so nothing was sent.'**
  String get sysListTooLarge;

  /// Label of the user's own row on the group info screen when they own the group: the one person who can change who the admins are.
  ///
  /// In en, this message translates to:
  /// **'You (owner)'**
  String get grpYouOwner;

  /// Small tag next to a member's name on the group info screen: this member owns the group.
  ///
  /// In en, this message translates to:
  /// **'owner'**
  String get grpOwner;

  /// Tooltip of the per-member menu the owner sees on the group info screen, offering make admin, remove as admin and make owner.
  ///
  /// In en, this message translates to:
  /// **'Change role'**
  String get grpChangeRole;

  /// Menu item (owner only): give this member the admin role — they can then add and remove members and rename the group.
  ///
  /// In en, this message translates to:
  /// **'Make admin'**
  String get grpMakeAdmin;

  /// Menu item (owner only): take this member's admin role away. They stay in the group.
  ///
  /// In en, this message translates to:
  /// **'Remove as admin'**
  String get grpRemoveAdmin;

  /// Menu item (owner only) and confirm button: hand the group to this member, who becomes its owner.
  ///
  /// In en, this message translates to:
  /// **'Make owner'**
  String get grpMakeOwner;

  /// Title of the dialog confirming an ownership transfer.
  ///
  /// In en, this message translates to:
  /// **'Make {name} the owner?'**
  String grpTransferTitle(String name);

  /// Body of the dialog confirming an ownership transfer: what the new owner gets and that the step is not undoable by the user.
  ///
  /// In en, this message translates to:
  /// **'{name} will be the only person who can change who the admins are. You cannot take this back — only the new owner can give it back to you.'**
  String grpTransferBody(String name);

  /// Checkbox in the ownership-transfer dialog, on by default: the user keeps the admin role after handing over ownership. Off, the same step also removes them as an admin.
  ///
  /// In en, this message translates to:
  /// **'Stay on as an admin'**
  String get grpTransferKeepAdmin;

  /// Title of the leave dialog shown to a group's owner instead of the plain one.
  ///
  /// In en, this message translates to:
  /// **'You own this group'**
  String get grpLeaveOwnerTitle;

  /// Body of the leave dialog shown to a group's owner: what leaving without a transfer freezes, and the offer to transfer first.
  ///
  /// In en, this message translates to:
  /// **'If you leave now, nobody will be able to change who the admins are. The admins can still add, remove and rename. Make someone else the owner first?'**
  String get grpLeaveOwnerBody;

  /// Button in the owner's leave dialog: leave without transferring ownership.
  ///
  /// In en, this message translates to:
  /// **'Leave anyway'**
  String get grpLeaveAnyway;

  /// Button in the owner's leave dialog: pick a member to hand the group to before leaving.
  ///
  /// In en, this message translates to:
  /// **'Transfer ownership'**
  String get grpTransferFirst;

  /// Title of the dialog listing the members the owner can hand the group to.
  ///
  /// In en, this message translates to:
  /// **'New owner'**
  String get grpPickNewOwner;

  /// Shown to a group's owner on a linked device (not the one holding the account): making admins, removing them and handing the group on are done on the main device, so that two devices never change the roles at once.
  ///
  /// In en, this message translates to:
  /// **'Admins and ownership can only be changed on your main device.'**
  String get grpRolesOnMainDevice;

  /// Role label for an admin who has left the group or was removed from it: they keep the role on paper and cannot use it from outside; the owner can take it away.
  ///
  /// In en, this message translates to:
  /// **'admin, no longer in the group'**
  String get grpAdminNotMember;

  /// Body of the leave dialog shown to a group's owner on a linked device, where ownership cannot be transferred: what leaving freezes, and where a transfer can be made.
  ///
  /// In en, this message translates to:
  /// **'If you leave now, nobody will be able to change who the admins are. The admins can still add, remove and rename. To hand the group on first, use your main device.'**
  String get grpLeaveOwnerBodyLinked;

  /// Warning in the ownership-transfer dialog: a member on an old build does not know they own the group, so the roles stay frozen until they update. The app cannot tell which version a member runs, so this is shown for every transfer.
  ///
  /// In en, this message translates to:
  /// **'If {name} still has a version of Z from before group admins, nobody will be able to change who the admins are until they update.'**
  String grpTransferOldBuild(String name);

  /// ADR 0020, button on the group info screen for anyone who may add members: makes a one-time connect invite that also brings whoever opens it into this group.
  ///
  /// In en, this message translates to:
  /// **'Invite to group by link'**
  String get grpInviteByLink;

  /// ADR 0020, note under the invite-by-link button. Load-bearing: one-time and 24 hours; the bearer-token fact that whoever opens it first is who joins; and that the link carries nothing about the group.
  ///
  /// In en, this message translates to:
  /// **'Works once, for 24 hours. Whoever opens it first becomes your contact, and joins this group once they agree. The link itself says nothing about the group.'**
  String get grpInviteByLinkNote;

  /// ADR 0030, under the group's disappearing-messages row on the group info screen, for a member who is not an admin: the timer is changed by whoever may change the group.
  ///
  /// In en, this message translates to:
  /// **'Only an admin can change this.'**
  String get grpTtlAdminsOnly;

  /// ADR 0030, in the disappearing-messages picker for a group: the honest limit — a member on an older build ignores the group's timer, keeps every message, and what they send never disappears.
  ///
  /// In en, this message translates to:
  /// **'A member whose app is older than this version keeps the messages, and theirs do not disappear.'**
  String get grpTtlOldBuild;

  /// ADR 0036. On the new-group screen and in the add-members dialog once as many people are picked as the group can take; and the error when a new group would have too many members.
  ///
  /// In en, this message translates to:
  /// **'A group can have at most {max} members, you included.'**
  String grpMaxMembers(int max);

  /// ADR 0036. At the top of the add-members dialog: how many more people this group can take before it has the most members a group can have.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{Room for 1 more member.} other{Room for {count} more members.}}'**
  String grpRoomFor(int count);

  /// ADR 0036. On the group screen of a group with the most members a group can have; the add-members and invite-by-link buttons are off.
  ///
  /// In en, this message translates to:
  /// **'This group has {max} members, the most a group can have. Nobody can be added unless someone leaves or is removed.'**
  String grpFullNote(int max);

  /// ADR 0036. On the group screen of a group with more members than a group can have — one an older or modified version of Z made that large. It can only shrink: removals, renames, roles and the timer still work, and adding does not.
  ///
  /// In en, this message translates to:
  /// **'Over the limit: this group has {count} members, more than the {max} a group can have now. Members can still be removed and the group renamed, but nobody can be added.'**
  String grpOverLimit(int count, int max);

  /// ADR 0036. Error on the new-group screen: the member list the new group would send, with its name, is larger than a relay can carry, so nothing was created.
  ///
  /// In en, this message translates to:
  /// **'Could not create the group: its member list would be too large to deliver.'**
  String get grpCreateTooLarge;

  /// Settings section header (phase 38): the account's handle, a name people can find you by.
  ///
  /// In en, this message translates to:
  /// **'Handle'**
  String get stHandleSection;

  /// Settings row and its meaning: the account's handle (a name like @alex.42 that people can find you by). Opens the handle screen.
  ///
  /// In en, this message translates to:
  /// **'Your handle'**
  String get hdlYourHandle;

  /// Settings row subtitle when this build has no handle service configured, so handles cannot be used at all.
  ///
  /// In en, this message translates to:
  /// **'Not available in this version'**
  String get hdlRowUnavailable;

  /// Settings row subtitle on a linked device: only the account's main device can hold and manage a handle.
  ///
  /// In en, this message translates to:
  /// **'Held by your main device'**
  String get hdlRowLinked;

  /// Settings row subtitle when the account has no handle: how people reach you without one.
  ///
  /// In en, this message translates to:
  /// **'None. People add you with your code or an invite'**
  String get hdlRowNone;

  /// Settings row subtitle: the handle is claimed and will be published to the handle service shortly (a deliberate random delay).
  ///
  /// In en, this message translates to:
  /// **'@{handle}, waiting to be published'**
  String hdlRowPending(String handle);

  /// Settings row subtitle: a claim restored from a backup that has not been published from this device.
  ///
  /// In en, this message translates to:
  /// **'@{handle}, not published'**
  String hdlRowHeld(String handle);

  /// Settings row subtitle: the handle exists but is not taking requests.
  ///
  /// In en, this message translates to:
  /// **'@{handle}, paused'**
  String hdlRowPaused(String handle);

  /// Settings row subtitle: somebody else's claim of this handle reached the handle service first.
  ///
  /// In en, this message translates to:
  /// **'@{handle}, taken by someone else'**
  String hdlRowTaken(String handle);

  /// Settings row subtitle: the handle's recovery code was used and it now belongs to another key; this device cannot change it.
  ///
  /// In en, this message translates to:
  /// **'@{handle}, held by another key'**
  String hdlRowLost(String handle);

  /// Developer-mode settings row: the address of the handle log (the service that holds handles).
  ///
  /// In en, this message translates to:
  /// **'Handle service address'**
  String get stHdlLogAddress;

  /// Developer-mode settings row: the public key this device pins for the handle log.
  ///
  /// In en, this message translates to:
  /// **'Handle service key'**
  String get stHdlLogKey;

  /// Title of the developer dialog editing the handle log's address.
  ///
  /// In en, this message translates to:
  /// **'Handle service URL'**
  String get stHdlLogUrlTitle;

  /// Title of the developer dialog editing the handle log's pinned public key, written in base64.
  ///
  /// In en, this message translates to:
  /// **'Handle service public key (base64)'**
  String get stHdlLogKeyTitle;

  /// Settings row label, in the Handle section, for whether the handle service is being checked against its witness: a copy of the service that somebody else runs, there to catch it showing different people different records.
  ///
  /// In en, this message translates to:
  /// **'Handle witness'**
  String get stHdlWitness;

  /// Handle witness value when no witness is configured for the handle service, or no handle service is, so nothing is checked against one. Shown in developer mode.
  ///
  /// In en, this message translates to:
  /// **'Off: nothing is checked against a witness'**
  String get stHdlWitnessOff;

  /// Handle witness value before the witness has first agreed with the handle service: not asked yet, or asked for less than a day without an answer that counts.
  ///
  /// In en, this message translates to:
  /// **'No answer from its witness yet'**
  String get stHdlWitnessPending;

  /// Handle witness value: the last time the witness's record was current and a lookup's answer was shown consistent with it. {when} is a date and time.
  ///
  /// In en, this message translates to:
  /// **'The handle service agreed with its witness {when}'**
  String stHdlWitnessAgreed(String when);

  /// Handle witness value, shown as a warning: lookups have asked the witness for more than a day without it agreeing over a current record — it could not be reached, or answered only with a record a day old or more, which is what a witness that stopped, or one being withheld, looks like. {when} is a date and time: its last agreement, or the first lookup that asked it without one. Load-bearing clause: the second sentence, which says the protection is not working until then.
  ///
  /// In en, this message translates to:
  /// **'No current answer from the witness since {when}. Until it answers, the handle service is not being checked against it.'**
  String stHdlWitnessQuiet(String when);

  /// Handle witness value, shown as an alarm in the danger tone: the last time a lookup was refused because the handle service's signed answer contradicted its witness's co-signed record — two histories under one key, which is how a service shows different people different records for a handle. {when} is a date and time. It stays until the witness next agrees with the service. Load-bearing: nothing from that answer was used or sent.
  ///
  /// In en, this message translates to:
  /// **'The handle service showed this device a history its witness did not see, at {when}. Nothing from that answer was used or sent.'**
  String stHdlWitnessForked(String when);

  /// Handle witness value, shown as an alarm in the danger tone, in place of stHdlWitnessForked: a lookup was refused because the handle service showed this device a history its witness did not see — two histories under one key — and an earlier answer, one a request was sent on, came with a head that history extends and that no witness record has confirmed, so the request may have gone to a mailbox of the service's own. That request, or the contact its acceptance added, carries a warning that the answer was never confirmed. {when} is the date and time of the refused lookup. Load-bearing: it must not say that nothing was used or sent, and it points to the warning on the request or contact.
  ///
  /// In en, this message translates to:
  /// **'The handle service showed this device a history its witness did not see, at {when}. A request you sent on an earlier answer may have relied on that history: see the warning on it.'**
  String stHdlWitnessForkedRelied(String when);

  /// Handle witness value, shown as an alarm in the danger tone, found after the fact: when the person looked a handle up, the witness had not yet seen the head the handle service answered under, and its record, fetched later, contradicts that head, or a head the service itself signed later does — so the service showed this device a history the witness never saw, and the request the person sent on that lookup may have gone to a mailbox of the service's own rather than to the handle's owner. {handle} is the handle without the @; {when} is the date and time of the lookup. It stays until the person dismisses the warning on the contact, or the request or contact is deleted — the witness agreeing later does not clear it. Load-bearing: the request may have reached someone else, and comparing safety numbers is what tells.
  ///
  /// In en, this message translates to:
  /// **'The handle service showed this device a history its witness never saw when you looked up @{handle} on {when}. The request sent then may have reached someone else: compare safety numbers with whoever answers it.'**
  String stHdlWitnessForkedAfter(String handle, String when);

  /// Handle witness value, shown in the warning tone: the handle service's answer to a lookup the person sent a request on was never confirmed by its witness — this device kept it for the witness to check and gave up after 30 days, ran out of room for it, or the witness was changed. Nothing shows the answer was wrong. {handle} is the handle without the @; {when} is the date and time of the lookup. It stays until the person dismisses the warning on the contact, or the request or contact is deleted. Weaker than stHdlWitnessForkedAfter, and said only when no fork stands. Load-bearing: comparing safety numbers is what tells.
  ///
  /// In en, this message translates to:
  /// **'The handle service\'s answer when you looked up @{handle} on {when} was never confirmed by its witness: compare safety numbers with whoever answers the request you sent then.'**
  String stHdlWitnessUnconfirmed(String handle, String when);

  /// Developer-mode row in the Handle section, and the title of its dialog: the address of the handle service witness's record and the public key pinned for it, edited and saved together.
  ///
  /// In en, this message translates to:
  /// **'Handle witness address and key'**
  String get stHdlWitnessPin;

  /// Title of the handle screen.
  ///
  /// In en, this message translates to:
  /// **'Your handle'**
  String get hdlTitle;

  /// Shown on every handle surface when this build has no handle service configured. Plain and complete: nothing about handles works yet.
  ///
  /// In en, this message translates to:
  /// **'Handles are not available yet. This version of Z has no handle service set up, so you cannot claim a handle or find anyone by one.'**
  String get hdlUnavailable;

  /// Shown on a linked device: in this version only the account's main device holds and manages the handle; contacts made through it still sync to this device.
  ///
  /// In en, this message translates to:
  /// **'Only your main device can hold a handle. Claim or manage it there; the people you meet through it appear here too.'**
  String get hdlLinkedDevice;

  /// Opening paragraph of the handle screen when the account has none: what a handle is.
  ///
  /// In en, this message translates to:
  /// **'A handle is a name people can find you by, like @alex.42. It is optional, and you can pause it or give it up later.'**
  String get hdlIntro;

  /// What claiming a handle makes public, stated before the claim: requests from anyone, an inbox separate from the account, the handle's existence public, and the operators seeing the device's IP address. Load-bearing; keep every clause.
  ///
  /// In en, this message translates to:
  /// **'Anyone can look a handle up and send it a request. Requests go to an inbox of the handle\'s own, not to your account, and you decide whether to accept each one. A handle is public: anyone can learn that it exists, and the people who run the handle service and the relay can see your device\'s internet address when you claim, check or use it.'**
  String get hdlWhatItShows;

  /// Button on the handle screen: start claiming a handle.
  ///
  /// In en, this message translates to:
  /// **'Claim a handle'**
  String get hdlClaim;

  /// Button on the handle screen: take a handle back with its recovery code.
  ///
  /// In en, this message translates to:
  /// **'Recover a handle'**
  String get hdlRecover;

  /// Label of the field for the name part of a handle (the part before the dot and digits).
  ///
  /// In en, this message translates to:
  /// **'Name'**
  String get hdlNickLabel;

  /// Helper text under the handle name field: the rules for the name part.
  ///
  /// In en, this message translates to:
  /// **'3 to 20 letters, digits or _, starting with a letter'**
  String get hdlNickHelp;

  /// Choice in the claim form: let the app pick two random digits for the handle.
  ///
  /// In en, this message translates to:
  /// **'Random digits'**
  String get hdlDigitsRandom;

  /// Choice in the claim form: type the digits of the handle yourself.
  ///
  /// In en, this message translates to:
  /// **'Choose digits'**
  String get hdlDigitsChoose;

  /// Label of the field for the digits part of a handle.
  ///
  /// In en, this message translates to:
  /// **'Digits (2 to 6)'**
  String get hdlDigitsLabel;

  /// Button in the claim form: check whether the handle is free.
  ///
  /// In en, this message translates to:
  /// **'Check'**
  String get hdlCheck;

  /// Result in the claim form: nobody holds this handle.
  ///
  /// In en, this message translates to:
  /// **'@{handle} is free.'**
  String hdlAvailable(String handle);

  /// Result in the claim form: somebody already holds this handle.
  ///
  /// In en, this message translates to:
  /// **'@{handle} is taken.'**
  String hdlTaken(String handle);

  /// Shown when several random digit choices were all taken.
  ///
  /// In en, this message translates to:
  /// **'Every random choice was taken. Try again, or choose the digits.'**
  String get hdlNoneFree;

  /// Button after a taken result: pick other random digits and check again.
  ///
  /// In en, this message translates to:
  /// **'Try other digits'**
  String get hdlTryOtherDigits;

  /// Button that claims the free handle shown.
  ///
  /// In en, this message translates to:
  /// **'Claim @{handle}'**
  String hdlClaimThis(String handle);

  /// Title of the dialog that shows the handle's recovery code once.
  ///
  /// In en, this message translates to:
  /// **'Your handle\'s recovery code'**
  String get hdlCodeTitle;

  /// Body of the recovery-code dialog. Load-bearing: shown once and not stored; the only way back; and whoever holds it can take the handle.
  ///
  /// In en, this message translates to:
  /// **'Write this down and keep it somewhere safe. It is shown once and Z does not keep it. It is the only way to get @{handle} back if you lose this device, and anyone who has it can take the handle, so keep it private.'**
  String hdlCodeBody(String handle);

  /// Screen-reader label for the recovery code shown in the dialog.
  ///
  /// In en, this message translates to:
  /// **'Recovery code'**
  String get hdlSemCode;

  /// Button closing the recovery-code dialog once the code is written down.
  ///
  /// In en, this message translates to:
  /// **'I have written it down'**
  String get hdlCodeWritten;

  /// Title of the dialog where the recovery code is typed back to prove it was written down.
  ///
  /// In en, this message translates to:
  /// **'Type the code back'**
  String get hdlCodeConfirmTitle;

  /// Body of the confirm-code dialog: why the code is typed back, and that nothing is published before.
  ///
  /// In en, this message translates to:
  /// **'This makes sure it was written down correctly. Nothing is published until you do.'**
  String get hdlCodeConfirmBody;

  /// Label of the field where a handle's recovery code is typed.
  ///
  /// In en, this message translates to:
  /// **'Recovery code'**
  String get hdlCodeLabel;

  /// Error in the confirm-code dialog: what was typed is not the code shown.
  ///
  /// In en, this message translates to:
  /// **'That is not the code that was shown.'**
  String get hdlCodeWrong;

  /// The handle is claimed and waits for its publish time. minutes: whole minutes left.
  ///
  /// In en, this message translates to:
  /// **'{minutes, plural, =0{@{handle} will be published in a moment.} =1{@{handle} will be published in about a minute.} other{@{handle} will be published in about {minutes} minutes.}}'**
  String hdlPendingBody(String handle, int minutes);

  /// Why a claim is not published at once: a random delay so its timing cannot be linked to the person's other activity; and that the app must be open to publish it.
  ///
  /// In en, this message translates to:
  /// **'It is published later on purpose, at a random moment, so that the time you claimed it cannot be matched with anything else you did in Z. Keep Z open until then.'**
  String get hdlPendingWhy;

  /// Button: drop a claim that has not been published.
  ///
  /// In en, this message translates to:
  /// **'Cancel claim'**
  String get hdlCancelClaim;

  /// Shown for a claim restored from a backup: a restore never publishes anything by itself, so the person decides.
  ///
  /// In en, this message translates to:
  /// **'This claim was waiting to be published when the backup you restored was made. It has not been published from this device.'**
  String get hdlHeldBody;

  /// Button: publish a claim restored from a backup.
  ///
  /// In en, this message translates to:
  /// **'Publish now'**
  String get hdlPublishNow;

  /// Shown for a claim the handle service refused as taken, when reading the handle back to see whose it is was refused because the service's answer contradicted its witness's co-signed record. The claim is kept for the person to publish again or cancel. Load-bearing: nothing was published for them.
  ///
  /// In en, this message translates to:
  /// **'The handle service answered that @{handle} is taken, but then showed a history its witness did not see, so who holds the handle cannot be told from it. Nothing was published for you. You can publish the claim again, or cancel it.'**
  String hdlClaimForked(String handle);

  /// Shown when the claim lost the race to the handle service.
  ///
  /// In en, this message translates to:
  /// **'Someone else claimed @{handle} before your claim was published. Nothing was published for you.'**
  String hdlTakenBody(String handle);

  /// Button after a lost claim: claim the same name with other digits.
  ///
  /// In en, this message translates to:
  /// **'Choose other digits'**
  String get hdlChooseOther;

  /// Button after a lost claim: forget it.
  ///
  /// In en, this message translates to:
  /// **'Dismiss'**
  String get hdlDismiss;

  /// Status of a published handle, and what limits spam: each request needs a proof of work.
  ///
  /// In en, this message translates to:
  /// **'Taking requests. Each request costs its sender some work, which makes sending them in bulk slow from a phone, though not from fast computers.'**
  String get hdlLiveBody;

  /// Load-bearing reminder on the handle screen: a handle proves nothing about identity; the safety number does.
  ///
  /// In en, this message translates to:
  /// **'A handle is not a verification: whoever you meet through it, compare safety numbers to be sure who they are.'**
  String get hdlNotVerification;

  /// Warning: the relay does not support introduction mailboxes, so it neither checks the proof of work on requests nor hands it to the phone, which therefore drops every request.
  ///
  /// In en, this message translates to:
  /// **'Your relay is too old to guard this handle\'s inbox or to pass on the work each request carries, so requests through your handle cannot reach this phone. Handles need an up-to-date relay.'**
  String get hdlRelayUnguarded;

  /// Warning: the relay refused to guard the handle's inbox because it guards its maximum number already (intro_full).
  ///
  /// In en, this message translates to:
  /// **'Your relay is not guarding this handle\'s inbox right now: it is already guarding as many inboxes as it can, so it takes requests without checking their work.'**
  String get hdlRelayFull;

  /// Warning: the relay refused this phone's request to guard the handle's inbox for now, because it was asked too often (rate_limited); an existing guard may still hold.
  ///
  /// In en, this message translates to:
  /// **'Your relay may not be guarding this handle\'s inbox right now: it was asked too often, and is asked again at the next check.'**
  String get hdlRelayPaced;

  /// Shown under a warning that the relay is not guarding the handle's inbox: the phone itself checks each request's proof of work.
  ///
  /// In en, this message translates to:
  /// **'This phone still checks the work on every request that comes through your handle, and drops any request without it.'**
  String get hdlStampsChecked;

  /// On the handle screen, when either count is nonzero: what the phone's own checks dropped over the ledger's five days — envelopes without a valid proof of work, and copies of requests already decided. Hints that a flood is answered by raising the work per request.
  ///
  /// In en, this message translates to:
  /// **'In the last five days this phone dropped {unstamped, plural, =1{one request that came} other{{unstamped} requests that came}} without the work your handle asks for, and refused {copies, plural, =1{one copy} other{{copies} copies}} of requests it had already decided. Large numbers mean someone is flooding your handle; more work per request slows them down.'**
  String hdlInboxDrops(int unstamped, int copies);

  /// Warning on the handle screen when a day's ledger of decided requests reached its cap: copies of requests past the cap are not recognised. cap is the number of requests a day the ledger holds.
  ///
  /// In en, this message translates to:
  /// **'On one of those days more requests came than this phone can remember ({cap}), so a copy of one of the rest could be filed again. If this goes on, ask for more work per request.'**
  String hdlInboxSaturated(int cap);

  /// Shown when the handle service names this device's owner key with an inbox key it does not hold: the handle is lost to this device until it is recovered with its code.
  ///
  /// In en, this message translates to:
  /// **'@{handle}\'s inbox was moved to a key this device does not hold, by another copy of this account restored from an older backup or by someone who has its keys, so this device has stopped reading it. Its recovery code brings the handle back here, on new keys.'**
  String hdlIntroUnknown(String handle);

  /// Tooltip of the copy button next to the handle.
  ///
  /// In en, this message translates to:
  /// **'Copy handle'**
  String get hdlCopy;

  /// Snackbar after copying the handle.
  ///
  /// In en, this message translates to:
  /// **'Handle copied'**
  String get hdlCopied;

  /// Screen-reader label for the handle shown on the handle screen.
  ///
  /// In en, this message translates to:
  /// **'Your handle, @{handle}'**
  String hdlSemHandle(String handle);

  /// Button: stop taking requests through the handle.
  ///
  /// In en, this message translates to:
  /// **'Pause'**
  String get hdlPause;

  /// What pausing does.
  ///
  /// In en, this message translates to:
  /// **'Stop taking requests. People who look it up are told it is paused.'**
  String get hdlPauseHelp;

  /// Button: take requests through the handle again.
  ///
  /// In en, this message translates to:
  /// **'Resume'**
  String get hdlResume;

  /// Status of a paused handle.
  ///
  /// In en, this message translates to:
  /// **'Paused: people who look it up are told so, and cannot send requests.'**
  String get hdlPausedBody;

  /// Button and confirmation title: give the handle a new inbox (new introduction keys).
  ///
  /// In en, this message translates to:
  /// **'New inbox'**
  String get hdlRotate;

  /// What a new inbox does.
  ///
  /// In en, this message translates to:
  /// **'Give the handle a new inbox, to end a wave of unwanted requests. The handle stays the same, and requests already waiting stay.'**
  String get hdlRotateHelp;

  /// Row and dialog title: how much proof of work a request to the handle must carry.
  ///
  /// In en, this message translates to:
  /// **'Work per request'**
  String get hdlDifficulty;

  /// Explanation in the work-per-request dialog.
  ///
  /// In en, this message translates to:
  /// **'How much work a request costs whoever sends it. More stops more spam and makes everyone who asks wait longer.'**
  String get hdlDifficultyHelp;

  /// Work level 16 bits: what a sender waits.
  ///
  /// In en, this message translates to:
  /// **'Lowest: a fraction of a second'**
  String get hdlPow16;

  /// Work level 18 bits.
  ///
  /// In en, this message translates to:
  /// **'Low: under a second'**
  String get hdlPow18;

  /// Work level 20 bits, the default.
  ///
  /// In en, this message translates to:
  /// **'Normal: about a second, a few on a slow phone'**
  String get hdlPow20;

  /// Work level 22 bits.
  ///
  /// In en, this message translates to:
  /// **'High: several seconds'**
  String get hdlPow22;

  /// Work level 24 bits.
  ///
  /// In en, this message translates to:
  /// **'Highest: up to a minute on a slow phone'**
  String get hdlPow24;

  /// Button (destructive): give the handle up for good.
  ///
  /// In en, this message translates to:
  /// **'Give up handle'**
  String get hdlRetire;

  /// Title of the confirmation before giving the handle up.
  ///
  /// In en, this message translates to:
  /// **'Give up @{handle}?'**
  String hdlRetireConfirmTitle(String handle);

  /// Body of the give-up confirmation. Load-bearing: unreachable, keys forgotten, the name stays in the append-only log, only the code brings it back.
  ///
  /// In en, this message translates to:
  /// **'Nobody will be able to reach you through it, and this device forgets its keys. The name stays in the public log and nobody else can claim it; only its recovery code can bring it back.'**
  String get hdlRetireConfirmBody;

  /// Shown when the handle service names another owner for the handle.
  ///
  /// In en, this message translates to:
  /// **'@{handle} is now held by another key: its recovery code was used. This device can no longer change it.'**
  String hdlLostBody(String handle);

  /// Button: forget a handle this device can no longer manage.
  ///
  /// In en, this message translates to:
  /// **'Forget it'**
  String get hdlForget;

  /// Title of the recover dialog.
  ///
  /// In en, this message translates to:
  /// **'Recover a handle'**
  String get hdlRecoverTitle;

  /// Body of the recover dialog: what recovering does.
  ///
  /// In en, this message translates to:
  /// **'Enter the handle and its recovery code. The handle moves to this account with new keys, and you get a new code.'**
  String get hdlRecoverBody;

  /// Label of the handle field in the recover dialog.
  ///
  /// In en, this message translates to:
  /// **'Handle'**
  String get hdlHandleLabel;

  /// Button in the recover dialog.
  ///
  /// In en, this message translates to:
  /// **'Recover'**
  String get hdlRecoverAction;

  /// Snackbar after a successful recovery.
  ///
  /// In en, this message translates to:
  /// **'@{handle} is yours again.'**
  String hdlRecovered(String handle);

  /// A typed handle is empty.
  ///
  /// In en, this message translates to:
  /// **'Type a handle, like alex.42.'**
  String get hdlBadEmpty;

  /// A typed handle contains a character no handle has (anything but a-z, 0-9 and _, including look-alike letters from other alphabets). char: that character.
  ///
  /// In en, this message translates to:
  /// **'“{char}” cannot be in a handle. Use a to z, 0 to 9 and _.'**
  String hdlBadCharacter(String char);

  /// A typed handle has no .digits part.
  ///
  /// In en, this message translates to:
  /// **'Add the digits after a dot, like alex.42.'**
  String get hdlBadMissingDigits;

  /// A typed handle has something other than digits after the dot.
  ///
  /// In en, this message translates to:
  /// **'Only digits go after the dot.'**
  String get hdlBadDigitsNotDigits;

  /// A typed handle uses a reserved name (support, admin and the like), which nobody can claim or look up.
  ///
  /// In en, this message translates to:
  /// **'That name is reserved.'**
  String get hdlBadReserved;

  /// The name part is too short.
  ///
  /// In en, this message translates to:
  /// **'The name needs at least 3 characters.'**
  String get hdlBadNickShort;

  /// The name part is too long.
  ///
  /// In en, this message translates to:
  /// **'The name can have at most 20 characters.'**
  String get hdlBadNickLong;

  /// The name part starts with a digit or _.
  ///
  /// In en, this message translates to:
  /// **'The name must start with a letter.'**
  String get hdlBadNickStart;

  /// The name part has __.
  ///
  /// In en, this message translates to:
  /// **'The name cannot have two _ in a row.'**
  String get hdlBadNickDoubleUnderscore;

  /// The name part ends with _.
  ///
  /// In en, this message translates to:
  /// **'The name cannot end with _.'**
  String get hdlBadNickEndUnderscore;

  /// One digit after the dot.
  ///
  /// In en, this message translates to:
  /// **'A handle has at least 2 digits.'**
  String get hdlBadDigitsShort;

  /// More than six digits after the dot.
  ///
  /// In en, this message translates to:
  /// **'A handle has at most 6 digits.'**
  String get hdlBadDigitsLong;

  /// The handle service could not be reached or answered with an error.
  ///
  /// In en, this message translates to:
  /// **'Could not reach the handle service. Try again later.'**
  String get hdlErrUnreachable;

  /// The handle service's answer failed verification against the pinned key or was incomplete.
  ///
  /// In en, this message translates to:
  /// **'The handle service\'s answer did not check out, so nothing it said was used.'**
  String get hdlErrBadAnswer;

  /// The handle service's signed answer is more than 24 hours old by this device's clock: a stopped service, an old answer served again, or a wrong clock.
  ///
  /// In en, this message translates to:
  /// **'The handle service\'s answer was signed more than a day ago, so nothing it said was used. Check this device\'s date and time, or try again later.'**
  String get hdlErrStale;

  /// A lookup refused because the handle service's signed answer contradicts its witness's co-signed record: two histories under one key, which is how a service shows different people different records for a handle. Load-bearing: nothing was sent — no request went to whatever the lookup found.
  ///
  /// In en, this message translates to:
  /// **'The handle service showed a different history from the one its witness saw. Nothing was sent, and nothing it answered was used.'**
  String get hdlErrForked;

  /// The handle service refused an entry for a reason waiting will not fix.
  ///
  /// In en, this message translates to:
  /// **'The handle service refused that.'**
  String get hdlErrRefused;

  /// Somebody else holds the handle.
  ///
  /// In en, this message translates to:
  /// **'Someone else holds that handle.'**
  String get hdlErrTaken;

  /// The log moved on between reading the handle and publishing to it.
  ///
  /// In en, this message translates to:
  /// **'The handle changed while you were doing that. Try again.'**
  String get hdlErrChanged;

  /// The handle service names another owner.
  ///
  /// In en, this message translates to:
  /// **'That handle is held by another key now.'**
  String get hdlErrLost;

  /// The request could not be sent: the relay is unreachable.
  ///
  /// In en, this message translates to:
  /// **'Not connected to the relay. Try again when you are online.'**
  String get hdlErrNotConnected;

  /// The relay refused the request's proof-of-work stamp twice.
  ///
  /// In en, this message translates to:
  /// **'The relay did not accept the request\'s proof of work. Nothing was delivered; try again later.'**
  String get hdlErrPowRefused;

  /// The relay refused the request for another reason.
  ///
  /// In en, this message translates to:
  /// **'The relay refused the request.'**
  String get hdlErrRelayRefused;

  /// A request to a paused handle was not sent.
  ///
  /// In en, this message translates to:
  /// **'That handle is paused, so nothing was sent.'**
  String get hdlErrPaused;

  /// The handle is not in the handle service.
  ///
  /// In en, this message translates to:
  /// **'Nobody holds that handle.'**
  String get hdlErrNotClaimed;

  /// The recovery code does not match the handle's commitment.
  ///
  /// In en, this message translates to:
  /// **'That code does not recover this handle.'**
  String get hdlErrWrongCode;

  /// What was typed does not parse as a recovery code.
  ///
  /// In en, this message translates to:
  /// **'That is not a recovery code. Check it and try again.'**
  String get hdlErrBadCode;

  /// A backup code (ZBK-) was typed where a handle's code (ZHR-) belongs.
  ///
  /// In en, this message translates to:
  /// **'That is a backup recovery code. A handle has a code of its own, starting ZHR.'**
  String get hdlErrBackupCode;

  /// Claiming or recovering a second handle is refused.
  ///
  /// In en, this message translates to:
  /// **'This account already has a handle.'**
  String get hdlErrAlreadyHasOne;

  /// A management action with no published handle.
  ///
  /// In en, this message translates to:
  /// **'There is no handle here to change.'**
  String get hdlErrNoHandle;

  /// Tab of the add-contact screen: find someone by their handle.
  ///
  /// In en, this message translates to:
  /// **'Handle'**
  String get addHandle;

  /// Intro of the find-by-handle tab.
  ///
  /// In en, this message translates to:
  /// **'If someone told you their handle, find them here and send a request. They decide whether to accept.'**
  String get hdlFindHelp;

  /// Label of the field where the handle to find is typed.
  ///
  /// In en, this message translates to:
  /// **'Their handle'**
  String get hdlFindLabel;

  /// Example handle shown as a hint in the find field. Keep the @name.digits shape; the name may be localised.
  ///
  /// In en, this message translates to:
  /// **'@alex.42'**
  String get hdlFindHint;

  /// Button: look the handle up.
  ///
  /// In en, this message translates to:
  /// **'Find'**
  String get hdlFind;

  /// Button label while the handle is being looked up.
  ///
  /// In en, this message translates to:
  /// **'Looking it up…'**
  String get hdlLookingUp;

  /// The handle exists and takes requests.
  ///
  /// In en, this message translates to:
  /// **'Found @{handle}.'**
  String hdlFound(String handle);

  /// Load-bearing note under a found handle, where it is read: a handle proves nothing about who someone is.
  ///
  /// In en, this message translates to:
  /// **'A handle is not a verification. If they accept, compare safety numbers to be sure who they are.'**
  String get hdlFoundNote;

  /// Button: send a contact request to the handle found.
  ///
  /// In en, this message translates to:
  /// **'Send request'**
  String get hdlSendRequest;

  /// Button label while the request's proof of work is computed and sent.
  ///
  /// In en, this message translates to:
  /// **'Sending. This takes a few seconds on purpose…'**
  String get hdlSending;

  /// Snackbar after the request was sent.
  ///
  /// In en, this message translates to:
  /// **'Request sent to @{handle}. If they accept, they will appear in your chats.'**
  String hdlRequestSent(String handle);

  /// The handle is not in the handle service (proved by the lookup).
  ///
  /// In en, this message translates to:
  /// **'Nobody has claimed @{handle}.'**
  String hdlNotFound(String handle);

  /// The handle exists but is paused; nothing is sent.
  ///
  /// In en, this message translates to:
  /// **'@{handle} is paused: its owner is not taking requests right now.'**
  String hdlFoundPaused(String handle);

  /// The record found for the handle failed its checks.
  ///
  /// In en, this message translates to:
  /// **'The handle service\'s answer for @{handle} did not check out. Nothing was sent.'**
  String hdlFoundInvalid(String handle);

  /// The handle's owner key is not the one this device found before, and the record is not a recovery this device can check. Nothing is sent.
  ///
  /// In en, this message translates to:
  /// **'@{handle} now names a different owner than when you last looked it up, and the handle service\'s answer does not show a recovery that explains it. Nothing was sent.'**
  String hdlFoundChangedOwner(String handle);

  /// The handle service went back on what it showed this device before for the handle (an older version, a different record at the same version, or the handle gone). Nothing is sent.
  ///
  /// In en, this message translates to:
  /// **'The handle service now shows @{handle} differently than before: an older record, another one in its place, or none at all. Nothing was sent.'**
  String hdlFoundChangedHistory(String handle);

  /// Note under a handle whose owner or history changed: the two explanations, and what to do before trusting it.
  ///
  /// In en, this message translates to:
  /// **'Its owner may have recovered it with their code, or the handle service may have changed it. Ask them some other way before you look it up as new.'**
  String get hdlChangedNote;

  /// Button: forget what this device found for the handle before and take what the handle service shows now, as for a first lookup.
  ///
  /// In en, this message translates to:
  /// **'Look it up as new'**
  String get hdlLookUpAsNew;

  /// The handle looked up is this account's own.
  ///
  /// In en, this message translates to:
  /// **'That is your own handle.'**
  String get hdlFoundOwn;

  /// Screen-reader label for the lookup result.
  ///
  /// In en, this message translates to:
  /// **'Handle @{handle}'**
  String hdlSemFound(String handle);

  /// Heading of the list of handles this device sent requests to.
  ///
  /// In en, this message translates to:
  /// **'Waiting for an answer'**
  String get hdlWaiting;

  /// Button: stop waiting for an answer from a handle.
  ///
  /// In en, this message translates to:
  /// **'Forget'**
  String get hdlForgetRequest;

  /// Shown in the danger tone under a request the person sent to a handle and is still waiting on, when the handle service's answer to the lookup it was sent on was found, later, to be a history the service's witness never saw — so the request may have gone to a mailbox of the service's own rather than the handle's owner. {handle} is the handle without the @; {when} is the date and time of the lookup. Forgetting the request clears it. Load-bearing: the request may have reached someone else, and comparing safety numbers is what tells.
  ///
  /// In en, this message translates to:
  /// **'The handle service showed a history its witness never saw when you looked up @{handle} on {when}. This request may have reached someone else: if it is accepted, compare safety numbers before you trust whoever accepted it.'**
  String hdlForkAfterRequest(String handle, String when);

  /// Shown in the danger tone on a contact added because they accepted a request the person sent through a handle, when the handle service's answer to that lookup was found, later, to be a history the service's witness never saw — so the account that accepted may be one the service chose, not the handle's owner. Shown at the top of their chat, where the person can dismiss it, and on their contact screen above the safety number. {handle} is the handle without the @; {when} is the date and time of the lookup. Load-bearing: compare safety numbers with this contact.
  ///
  /// In en, this message translates to:
  /// **'The handle service showed a history its witness never saw when you looked up @{handle} on {when}. Your request may have reached someone else: compare safety numbers with this contact before you trust them.'**
  String hdlForkAfterContact(String handle, String when);

  /// Title, in the danger tone, of the warning on a contact's screen when the handle lookup that led to them was found, later, to be a history the handle service's witness never saw. The sentence under it says what happened and what to do.
  ///
  /// In en, this message translates to:
  /// **'The handle service may have sent your request to someone else'**
  String get hdlForkAfterTitle;

  /// Shown in the warning tone under a request the person sent to a handle and is still waiting on, when the handle service's answer to the lookup it was sent on was never confirmed by the service's witness: this device kept that answer for the witness to check, and gave up after 30 days, or ran out of room for it, or the witness was changed. Nothing shows the answer was wrong; nothing showed it was right. {handle} is the handle without the @; {when} is the date and time of the lookup. Forgetting the request clears it. Must read as weaker than the fork warning (hdlForkAfterRequest), and must not say the service did anything wrong. Load-bearing: comparing safety numbers is what tells.
  ///
  /// In en, this message translates to:
  /// **'The handle service\'s answer when you looked up @{handle} on {when} was never confirmed by its witness. If this request is accepted, compare safety numbers before you trust whoever accepted it.'**
  String hdlUnconfirmedRequest(String handle, String when);

  /// Shown in the warning tone on a contact added because they accepted a request the person sent through a handle, when the handle service's answer to that lookup was never confirmed by the service's witness (see hdlUnconfirmedRequest). Shown at the top of their chat, where the person can dismiss it, and on their contact screen above the safety number. {handle} is the handle without the @; {when} is the date and time of the lookup. Load-bearing: compare safety numbers with this contact.
  ///
  /// In en, this message translates to:
  /// **'The handle service\'s answer when you looked up @{handle} on {when} was never confirmed by its witness. Compare safety numbers with this contact before you trust them.'**
  String hdlUnconfirmedContact(String handle, String when);

  /// Title, in the warning tone, of the warning on a contact's screen when the handle lookup that led to them was never confirmed by the handle service's witness. The sentence under it says what happened and what to do. Weaker than hdlForkAfterTitle: nothing was found wrong.
  ///
  /// In en, this message translates to:
  /// **'The handle service\'s answer was never confirmed'**
  String get hdlUnconfirmedTitle;

  /// On a pending request that came through the account's handle: which handle the person found the account by.
  ///
  /// In en, this message translates to:
  /// **'Via @{handle}'**
  String requestsVia(String handle);

  /// System line in a chat: the owner of a handle you sent a request to accepted, proven by the handle's own key; who they are is for the safety number to confirm.
  ///
  /// In en, this message translates to:
  /// **'@{handle} accepted. Compare safety numbers to verify.'**
  String sysHandleAccepted(String handle);

  /// Settings section header for the account's public introduction link (ADR 0032). Shown only in a build with public links on.
  ///
  /// In en, this message translates to:
  /// **'Public link'**
  String get stLinkSection;

  /// Settings row title, and the title of the screen where the account's public link is made and managed.
  ///
  /// In en, this message translates to:
  /// **'Your public link'**
  String get plinkYourLink;

  /// Settings row subtitle when the account has no public link.
  ///
  /// In en, this message translates to:
  /// **'None. Make one to be reachable from a web page or a card'**
  String get plinkRowNone;

  /// Settings row subtitle when the account's public link is in use.
  ///
  /// In en, this message translates to:
  /// **'Taking requests'**
  String get plinkRowLive;

  /// Settings row subtitle when a restore brought the public link back and it waits for the person to use it again.
  ///
  /// In en, this message translates to:
  /// **'Back from a restore, not in use until you say'**
  String get plinkRowHeld;

  /// On a linked device, the public-link screen says only the main device holds the link.
  ///
  /// In en, this message translates to:
  /// **'Only your main device can hold your public link. Make or manage it there; the people you meet through it appear here too.'**
  String get plinkLinkedDevice;

  /// First paragraph of the public-link screen before a link exists: what a link is for.
  ///
  /// In en, this message translates to:
  /// **'A public link lets anyone who has it ask to connect with you: put it on a web page, in an email signature or on a printed card. It names nothing, not you and not your account, and you decide whom to accept.'**
  String get plinkIntro;

  /// Second paragraph before a link exists: where requests go, what each side shows the other, and that a link proves nothing about who anyone is.
  ///
  /// In en, this message translates to:
  /// **'Requests through the link go to an inbox of its own, not to your account. Whoever sends one shows you their name and contact code, and accepting shows them yours. A link verifies nothing: compare safety numbers with anyone you accept.'**
  String get plinkWhatItShows;

  /// Button: make the account's public link. Nothing is sent when it is made.
  ///
  /// In en, this message translates to:
  /// **'Make my link'**
  String get plinkMake;

  /// On the public-link screen while the link is in use.
  ///
  /// In en, this message translates to:
  /// **'Taking requests. They arrive under Requests, marked as coming through your public link. Each one costs its sender some work.'**
  String get plinkLiveBody;

  /// Load-bearing note on the public-link screen: a link is only as good as the page it is on.
  ///
  /// In en, this message translates to:
  /// **'A link verifies nothing. Whoever controls the page your link is on can put another link in its place, so compare safety numbers with anyone you accept.'**
  String get plinkNotVerification;

  /// Button: copy the public link to the clipboard.
  ///
  /// In en, this message translates to:
  /// **'Copy link'**
  String get plinkCopy;

  /// Snackbar after the public link was copied.
  ///
  /// In en, this message translates to:
  /// **'Link copied'**
  String get plinkCopied;

  /// Button: copy the public link as an HTML anchor carrying rel=noreferrer, to paste into a web page.
  ///
  /// In en, this message translates to:
  /// **'Copy for a web page'**
  String get plinkCopyWeb;

  /// Snackbar after the web-page copy of the link was copied.
  ///
  /// In en, this message translates to:
  /// **'Copied, ready to paste into a web page'**
  String get plinkCopiedWeb;

  /// Explains what the web-page copy adds and why (the Referer header would name the page to the relay's host). rel="noreferrer" is HTML and stays as it is.
  ///
  /// In en, this message translates to:
  /// **'The copy for a web page opens the link with rel=\"noreferrer\", so a browser that follows it does not tell Z\'s server which page it came from.'**
  String get plinkWebHelp;

  /// Screen-reader label for the QR code of the public link.
  ///
  /// In en, this message translates to:
  /// **'QR code of your public link'**
  String get plinkSemQr;

  /// Action on the public-link screen: make the relay ask more work of every request, at once. Its subtitle says the level asked now.
  ///
  /// In en, this message translates to:
  /// **'Ask more work'**
  String get plinkAskMore;

  /// Help in the dialog that raises the work asked of senders through the public link.
  ///
  /// In en, this message translates to:
  /// **'How much work the relay asks of each request, from what is printed on the link up to the most. The link itself does not change: a sender learns of it when the relay refuses their request, and sends once more with more work.'**
  String get plinkAskMoreHelp;

  /// On the public-link screen once more work is asked than the link prints. {level} is the printed level, in words.
  ///
  /// In en, this message translates to:
  /// **'Every copy of your link still asks the work printed on it ({level}); senders learn of the raise when the relay refuses them.'**
  String plinkAskedMore(String level);

  /// Action and confirm button: a new public link in place of the current one.
  ///
  /// In en, this message translates to:
  /// **'Replace link'**
  String get plinkReplace;

  /// What replacing the public link does; also the confirmation text.
  ///
  /// In en, this message translates to:
  /// **'A new link in place of this one, to end a wave of unwanted requests. Every copy of the old link stops working, without telling anyone who has one; requests already waiting stay.'**
  String get plinkReplaceHelp;

  /// Action and confirm button: remove the public link, with no new one.
  ///
  /// In en, this message translates to:
  /// **'Withdraw link'**
  String get plinkWithdraw;

  /// Title of the confirmation before the public link is withdrawn.
  ///
  /// In en, this message translates to:
  /// **'Withdraw your public link?'**
  String get plinkWithdrawConfirmTitle;

  /// Body of the confirmation before the public link is withdrawn.
  ///
  /// In en, this message translates to:
  /// **'Every copy of it stops working, without telling anyone who has one. Requests already waiting stay, and you can make a new link later.'**
  String get plinkWithdrawConfirmBody;

  /// On the public-link screen after a restore: the link is held until the person says to use it again, and why.
  ///
  /// In en, this message translates to:
  /// **'This link came back with a backup you restored, and is not in use: the device the backup came from may have replaced or withdrawn it since, and there is nothing to ask. Use it again only if it is still the link you hand out.'**
  String get plinkHeldBody;

  /// Action: put a public link that came back with a restore back in use.
  ///
  /// In en, this message translates to:
  /// **'Use it again'**
  String get plinkUseAgain;

  /// The relay answered the link's intro frame as a relay that predates introduction mailboxes.
  ///
  /// In en, this message translates to:
  /// **'Your relay is too old to guard this link\'s inbox or to pass on the work each request carries, so requests through your link cannot reach this phone. Public links need an up-to-date relay.'**
  String get plinkRelayUnguarded;

  /// The relay refused the link's flag because it holds as many as it can.
  ///
  /// In en, this message translates to:
  /// **'Your relay is not guarding this link\'s inbox right now: it is already guarding as many inboxes as it can, so it takes requests without checking their work.'**
  String get plinkRelayFull;

  /// The relay paced the link's flag frame.
  ///
  /// In en, this message translates to:
  /// **'Your relay may not be guarding this link\'s inbox right now: it was asked too often, and is asked again at the next check.'**
  String get plinkRelayPaced;

  /// Shown under any of the relay warnings: the phone's own check of each request's work holds whatever the relay does.
  ///
  /// In en, this message translates to:
  /// **'This phone still checks the work on every request that comes through your link, and drops any request without it.'**
  String get plinkStampsChecked;

  /// On the public-link screen, when either count is nonzero: what the phone's own checks dropped over five days, for the link and the handle together (one ledger serves both, so no door is named).
  ///
  /// In en, this message translates to:
  /// **'In the last five days this phone dropped {unstamped, plural, =1{one request that came} other{{unstamped} requests that came}} without the work it had to carry, and refused {copies, plural, =1{one copy} other{{copies} copies}} of requests it had already decided. Large numbers mean someone is flooding you; more work per request slows them down.'**
  String plinkInboxDrops(int unstamped, int copies);

  /// On a pending request that came through the account's public link.
  ///
  /// In en, this message translates to:
  /// **'Via your public link'**
  String get requestsViaLink;

  /// Title of the screen a public link opens on, before anything is sent.
  ///
  /// In en, this message translates to:
  /// **'A public link'**
  String get plinkOpenTitle;

  /// Load-bearing, on the screen a public link opens on, before Send request: what sending shows the link's owner (THREAT_MODEL R48).
  ///
  /// In en, this message translates to:
  /// **'Someone published this link so that people can ask to connect with them. If you send a request, whoever made the link will see your name and your contact code.'**
  String get plinkOpenBody;

  /// Load-bearing, on the screen a public link opens on: a link proves nothing about whose it is.
  ///
  /// In en, this message translates to:
  /// **'A link verifies nothing: anyone can put one on a page, and whoever controls the page can change it. If they accept, compare safety numbers to be sure who they are.'**
  String get plinkOpenNote;

  /// On the screen of a public link opened again: a request through it is waiting for an answer, sent this many days ago.
  ///
  /// In en, this message translates to:
  /// **'You sent a request through this link {days, plural, =0{earlier today} =1{a day ago} other{{days} days ago}}.'**
  String plinkOpenSent(int days);

  /// After 30 days with no answer to a request sent through a public link: a printed link cannot be updated, so a copy whose owner moved on fails without a word.
  ///
  /// In en, this message translates to:
  /// **'No answer in 30 days: the link may have been replaced or withdrawn.'**
  String get plinkUnanswered;

  /// A public link this account made, opened on this device: recognised, and nothing is sent.
  ///
  /// In en, this message translates to:
  /// **'This is your own public link. Nothing was sent.'**
  String get plinkOwn;

  /// Snackbar after a request was sent through a public link.
  ///
  /// In en, this message translates to:
  /// **'Request sent. If they accept, they will appear in your chats.'**
  String get plinkRequestSent;

  /// A public link of a version this build cannot read (zi2. and later).
  ///
  /// In en, this message translates to:
  /// **'This link was made by a newer version of Z. Update Z to open it.'**
  String get plinkErrNewer;

  /// A public link whose characters, length or check are wrong: a copy damaged on its way.
  ///
  /// In en, this message translates to:
  /// **'This link is damaged: a character is missing or wrong. Copy it again from where you found it.'**
  String get plinkErrDamaged;

  /// A public link whose work or keys no reader takes.
  ///
  /// In en, this message translates to:
  /// **'This is not a link Z can send a request through.'**
  String get plinkErrInvalid;

  /// In the list of requests waiting for an answer: one sent through a public link, shown by the start of its code.
  ///
  /// In en, this message translates to:
  /// **'Public link {code}'**
  String plinkWaitingEntry(String code);

  /// Under the handle search field, in a build with public links on: the field takes a link too.
  ///
  /// In en, this message translates to:
  /// **'You can also paste someone\'s public link here.'**
  String get plinkFindAlso;

  /// System line in a chat: the owner of a public link you sent a request through accepted, proven by the link's own key; who they are is for the safety number to confirm.
  ///
  /// In en, this message translates to:
  /// **'Accepted through their public link. Compare safety numbers to verify.'**
  String get sysIntroLinkAccepted;

  /// Shown in a chat or on the new-group screen when this device's own storage refused to save what the person did — a message sent, a message forwarded, a reaction, a group made (a full disk, a locked or closed database). Not a problem with the network or the other person; load-bearing clause: it points at the device's storage. No detail of the failure is shown.
  ///
  /// In en, this message translates to:
  /// **'This device\'s storage refused to save that. If this goes on, check that the device has free storage.'**
  String get chatFailedStorage;

  /// Shown in a chat when a file or a voice message is over the most one message can carry, and nothing was sent. {limit} is that size, written as the app writes sizes (for example "24.0 MB").
  ///
  /// In en, this message translates to:
  /// **'That is over {limit}, the most one message can carry, so nothing was sent.'**
  String chatFileTooLarge(String limit);

  /// Shown in a chat when a message — text, a voice message or a file — could not be sent, for a reason the app does not name. No detail of the failure is shown; the person can send it again.
  ///
  /// In en, this message translates to:
  /// **'The message could not be sent. Try again.'**
  String get chatSendFailedOther;

  /// Shown in a chat when forwarding a message to another conversation failed, for a reason the app does not name. No detail of the failure is shown; the person can try again.
  ///
  /// In en, this message translates to:
  /// **'The message could not be forwarded. Try again.'**
  String get chatForwardFailedOther;

  /// Shown in a chat when adding, changing or withdrawing a reaction to a message failed, for a reason the app does not name. No detail of the failure is shown; the person can try again.
  ///
  /// In en, this message translates to:
  /// **'The reaction could not be changed. Try again.'**
  String get chatReactionFailedOther;

  /// Shown in a chat when the camera or the photo library refused Z because the person has not allowed Z to use it. Load-bearing clause: it says where to allow it — this device's own settings, not Z's.
  ///
  /// In en, this message translates to:
  /// **'Z is not allowed to use the camera or your photos. Allow it in this device\'s settings, then try again.'**
  String get chatAttachNoAccess;

  /// Shown in a chat when taking a photo, or choosing a photo or a video from the library, failed for a reason the app does not name. No detail of the failure is shown; the person can try again.
  ///
  /// In en, this message translates to:
  /// **'The camera or the photo library could not be opened. Try again.'**
  String get chatAttachFailed;

  /// Shown in a chat when saving the decrypted copy of a file or a voice message failed. No detail of the failure is shown; the person can try again.
  ///
  /// In en, this message translates to:
  /// **'The file could not be saved. Try again.'**
  String get chatSaveFailedOther;

  /// Shown on the new-group screen when the group could not be made, for a reason the app does not name. No detail of the failure is shown; the person can try again.
  ///
  /// In en, this message translates to:
  /// **'The group could not be created. Try again.'**
  String get grpCreateFailedOther;

  /// Shown on the CONNECT tab when discarding a pending invite, or stopping the wait for someone who answered a group invite link, could not be saved because this device's own storage refused the write (a full disk, a locked or closed database). Nothing was discarded or stopped: the invite, or the wait, is as it was, and the person can press again; load-bearing clause: nothing has changed. No detail of the failure is shown.
  ///
  /// In en, this message translates to:
  /// **'This device could not save that, so nothing has changed. Try again; if this goes on, check that the device has free storage.'**
  String get connectNotSaved;

  /// Shown under a pending invite when the last attempt to carry it forward reached the relay and the relay refused it — the other side's mailbox there full, too many attempts at once, the relay's storage full. Not a relay that could not be reached, which has a line of its own. The invite is kept and retried on its own; load-bearing clause: it says the app will keep trying, so the person does not discard a working invite. No detail of the failure is shown.
  ///
  /// In en, this message translates to:
  /// **'The relay was reached but refused this step — will keep trying.'**
  String get connectFailedRefused;

  /// On the existing device (Link a device), when the code typed is one that has already linked a device here: a code links once, and the device it linked has moved on. Nothing was sent. To link another device, the person gets a new code on it by choosing "Link to an existing account" (onbLinkExisting).
  ///
  /// In en, this message translates to:
  /// **'That code has already linked a device to your account. To link another device, choose \"Link to an existing account\" on it for a new code, then enter that one here.'**
  String get linkCodeLinked;

  /// Title of the system's save dialog that Save a copy… opens, for where the copy of the backup goes. In the reader's language; until 4.9.1 it was English whatever the language.
  ///
  /// In en, this message translates to:
  /// **'Save your Z backup'**
  String get backupSaveDialogTitle;

  /// Backup: turning automatic backups on failed because this device's store refused to keep the recovery code (a full disk, a closed or locked database). Nothing changed: they stay off, with no code kept. One line, never the error's own text.
  ///
  /// In en, this message translates to:
  /// **'This device could not store the code, so automatic backups stay off. Check that it has space free, then try again.'**
  String get backupAutoNotOn;

  /// Backup: turning automatic backups off failed because this device's store refused the change (a full disk, a closed or locked database). Nothing changed: they stay on, with their code. One line, never the error's own text.
  ///
  /// In en, this message translates to:
  /// **'This device could not change the setting, so automatic backups stay on. Try again.'**
  String get backupAutoNotOff;

  /// Shown in a chat when the file browser, opened to choose a file to send, failed for a reason the app does not name. Nothing was sent; no detail of the failure is shown, and the person can try again.
  ///
  /// In en, this message translates to:
  /// **'The file browser could not be opened. Try again.'**
  String get chatPickFailed;

  /// Shown in a chat when a file was chosen in the file browser but the copy it handed over could not be read. Nothing was sent; no detail of the failure is shown, and the person can try again.
  ///
  /// In en, this message translates to:
  /// **'The file you chose could not be read, so nothing was sent. Try again.'**
  String get chatPickReadFailed;

  /// Under the name of a file in a chat while it is still arriving: how many of its parts have come so far, and how many it has. {got} and {total} are those two numbers. Replaced by the file's size once every part has come.
  ///
  /// In en, this message translates to:
  /// **'Receiving {got} of {total}…'**
  String chatFileReceiving(int got, int total);

  /// Contact info: the row that opens the report flow for this contact. {name} is the contact's name.
  ///
  /// In en, this message translates to:
  /// **'Report {name}'**
  String rptReportContact(String name);

  /// Contact info: under rptReportContact. Says who receives a report: the operators of the relay the app uses.
  ///
  /// In en, this message translates to:
  /// **'Tell the people who run this relay about this account'**
  String get rptReportContactHelp;

  /// In a message's menu (long-press), for a message someone else sent: opens the report flow with this message ready to attach.
  ///
  /// In en, this message translates to:
  /// **'Report'**
  String get rptReportMessage;

  /// Title of the report screens.
  ///
  /// In en, this message translates to:
  /// **'Report'**
  String get rptTitle;

  /// Report, first step: the question above the list of reasons. {name} is the reported contact's name.
  ///
  /// In en, this message translates to:
  /// **'Why are you reporting {name}?'**
  String rptReasonPrompt(String name);

  /// Report reason.
  ///
  /// In en, this message translates to:
  /// **'Spam or a scam'**
  String get rptReasonSpam;

  /// Report reason.
  ///
  /// In en, this message translates to:
  /// **'Harassment or abuse'**
  String get rptReasonHarassment;

  /// Report reason.
  ///
  /// In en, this message translates to:
  /// **'Illegal content'**
  String get rptReasonIllegal;

  /// Report reason: content or behaviour that puts a child at risk.
  ///
  /// In en, this message translates to:
  /// **'A child's safety'**
  String get rptReasonChildSafety;

  /// Report reason: impersonation.
  ///
  /// In en, this message translates to:
  /// **'Pretending to be someone else'**
  String get rptReasonImpersonation;

  /// Report reason: none of the others.
  ///
  /// In en, this message translates to:
  /// **'Something else'**
  String get rptReasonOther;

  /// Report: shown under the reasons when the child-safety reason is chosen. Load-bearing clauses: if anyone is in immediate danger, call 999 (UK) or the local emergency number; a report here is not seen straight away.
  ///
  /// In en, this message translates to:
  /// **'If anyone is in immediate danger, call 999 (UK) or your local emergency number. A report here is not seen straight away.'**
  String get rptChildSafetyNote;

  /// Report: the button that goes to the next step.
  ///
  /// In en, this message translates to:
  /// **'Next'**
  String get rptNext;

  /// Report, second step: label of the optional free-text note.
  ///
  /// In en, this message translates to:
  /// **'Anything else they should know (optional)'**
  String get rptNoteLabel;

  /// Report, second step: the switch that attaches messages. Off by default.
  ///
  /// In en, this message translates to:
  /// **'Attach messages'**
  String get rptIncludeMessages;

  /// Report, second step: under rptIncludeMessages. Load-bearing clauses: nothing is sent while it is off; only the ticked messages' text when on; it goes to the relay's operators, outside end-to-end encryption, and is kept for a limited time even if the message disappears; media never.
  ///
  /// In en, this message translates to:
  /// **'Off: no message is sent. On: the text of the messages you tick is sent to the people who run this relay, outside end-to-end encryption, and kept for a limited time even if the message later disappears. Photos, videos, files and voice messages are never sent.'**
  String get rptIncludeMessagesHelp;

  /// Report, second step: when the conversation has no text message that could be attached.
  ///
  /// In en, this message translates to:
  /// **'There are no text messages here to attach.'**
  String get rptNoMessages;

  /// Report, second step: above the list of messages to tick. {max} is how many can be attached.
  ///
  /// In en, this message translates to:
  /// **'Tick the messages to attach (up to {max}).'**
  String rptPickMessages(int max);

  /// Report: who wrote a message, when it was the person reporting.
  ///
  /// In en, this message translates to:
  /// **'You'**
  String get rptFromYou;

  /// Report, review step: title.
  ///
  /// In en, this message translates to:
  /// **'Check what will be sent'**
  String get rptReviewTitle;

  /// Report, review step: above the fields. Load-bearing clause: nothing else is sent.
  ///
  /// In en, this message translates to:
  /// **'This is everything the report contains. Nothing else is sent.'**
  String get rptReviewIntro;

  /// Report, review step: label of the reported account's id, which is what is sent. Their name on this device is not sent.
  ///
  /// In en, this message translates to:
  /// **'Account reported'**
  String get rptFieldAccount;

  /// Report, review step: label.
  ///
  /// In en, this message translates to:
  /// **'Reason'**
  String get rptFieldReason;

  /// Report, review step: label.
  ///
  /// In en, this message translates to:
  /// **'Your note'**
  String get rptFieldNote;

  /// Report, review step: a field with nothing in it (no note, no messages).
  ///
  /// In en, this message translates to:
  /// **'None'**
  String get rptFieldNone;

  /// Report, review step: label.
  ///
  /// In en, this message translates to:
  /// **'Messages attached'**
  String get rptFieldMessages;

  /// Report, review step: how many messages are attached.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 message} other{{count} messages}}'**
  String rptMessagesCount(int count);

  /// Report, review step: one attached message. {author} is who wrote it, {when} when, {text} its text exactly as sent.
  ///
  /// In en, this message translates to:
  /// **'{author} · {when}\n{text}'**
  String rptMessageHeader(String author, String when, String text);

  /// Report, review step: label of the report's time, which is sent rounded to the minute.
  ///
  /// In en, this message translates to:
  /// **'Time (to the minute)'**
  String get rptFieldTime;

  /// Report, review step: label.
  ///
  /// In en, this message translates to:
  /// **'App version'**
  String get rptFieldAppVersion;

  /// Report, review step: label of the random reference the report carries.
  ///
  /// In en, this message translates to:
  /// **'Report reference'**
  String get rptFieldReportId;

  /// Report, review step: what a report never contains, and what the relay's operators can still see. Load-bearing; keep every item, including that the network address is visible to the relay's operators.
  ///
  /// In en, this message translates to:
  /// **'Not sent: your name or account, your contacts, your device, your location. The people who run the relay can still see the network address a report comes from.'**
  String get rptNotSent;

  /// Report, review step: the button that sends.
  ///
  /// In en, this message translates to:
  /// **'Send report'**
  String get rptSend;

  /// Report, review step: the button while sending.
  ///
  /// In en, this message translates to:
  /// **'Sending…'**
  String get rptSending;

  /// Report, review step: the button after a failed send.
  ///
  /// In en, this message translates to:
  /// **'Try again'**
  String get rptRetry;

  /// Report: the relay refused because of its rate limit.
  ///
  /// In en, this message translates to:
  /// **'Too many reports have been sent from here recently. Try again later.'**
  String get rptFailedRate;

  /// Report: the relay refused the report as malformed.
  ///
  /// In en, this message translates to:
  /// **'The relay did not accept this report, so nothing was kept.'**
  String get rptFailedRefused;

  /// Report: the relay could not be reached, or takes no reports.
  ///
  /// In en, this message translates to:
  /// **'The report could not be sent. Check your connection and try again.'**
  String get rptFailedUnreachable;

  /// Report: after a failed send, when the build names an email address for reports. {email} is that address.
  ///
  /// In en, this message translates to:
  /// **'You can also send it by email to {email}: copy the report and paste it into a message.'**
  String rptEmailFallback(String email);

  /// Report: copies the report's text, for the email fallback.
  ///
  /// In en, this message translates to:
  /// **'Copy report'**
  String get rptCopy;

  /// Report: confirmation that the report was copied.
  ///
  /// In en, this message translates to:
  /// **'Report copied.'**
  String get rptCopied;

  /// Report, last step: title.
  ///
  /// In en, this message translates to:
  /// **'Report sent'**
  String get rptSentTitle;

  /// Report, last step. {id} is the report's random reference. Load-bearing clauses: the relay received the report and it will be reviewed (nothing more is promised); the report does not include the reporter's identity, and the relay's operators can still see the network address it came from.
  ///
  /// In en, this message translates to:
  /// **'Your report was received by the relay and will be reviewed. Your reference is {id}. The report does not include your identity, but the people who run the relay can see the network address it came from. Keep this reference if you want to follow it up.'**
  String rptSentBody(String id);

  /// Report, last step: the offer to also block. {name} is the reported contact's name.
  ///
  /// In en, this message translates to:
  /// **'Block {name}'**
  String rptBlockOffer(String name);

  /// Report: title of the dialog confirming a block.
  ///
  /// In en, this message translates to:
  /// **'Block {name}?'**
  String rptBlockConfirmTitle(String name);

  /// Report: body of the dialog confirming a block. Load-bearing clauses: the contact and the conversation are deleted, on the other linked devices too, though a device on an older version may keep the contact; new requests are refused.
  ///
  /// In en, this message translates to:
  /// **'This deletes {name} and your conversation with them from this account, including on your other linked devices (a device on an older version may keep the contact), and refuses any request they send you again.'**
  String rptBlockConfirmBody(String name);

  /// Report: the dialog's button that blocks.
  ///
  /// In en, this message translates to:
  /// **'Block'**
  String get rptBlock;

  /// Report, last step: after blocking.
  ///
  /// In en, this message translates to:
  /// **'{name} is blocked.'**
  String rptBlocked(String name);

  /// Report, last step: closes the report.
  ///
  /// In en, this message translates to:
  /// **'Done'**
  String get rptDone;

  /// Report, review step: above the fields. {name} is the reported contact's name on this device, which is not sent.
  ///
  /// In en, this message translates to:
  /// **'About {name}. This name is shown only here: the report carries the account id below, not the name.'**
  String rptReviewAbout(String name);

  /// Report, second step: shown when the report as it would be sent is over the relay's size limit. {size} and {max} are kilobytes. Load-bearing clause: what to do about it.
  ///
  /// In en, this message translates to:
  /// **'This report is {size} KB, over the {max} KB the relay accepts. Untick some messages or shorten your note.'**
  String rptTooLarge(int size, int max);

  /// Report: the relay refused the report as too large.
  ///
  /// In en, this message translates to:
  /// **'This report is too large for the relay to accept. Go back and untick some messages or shorten your note.'**
  String get rptFailedTooLarge;

  /// Report: the app refused to send because the destination is not https and not a local or private address.
  ///
  /// In en, this message translates to:
  /// **'This relay address is not secure (https), so the report was not sent. A report is only sent over https, or to an address on your own device or network.'**
  String get rptFailedInsecure;

  /// Report, last step: blocking failed. No detail is shown.
  ///
  /// In en, this message translates to:
  /// **'Blocking did not complete. Try again.'**
  String get rptBlockFailed;

  /// Report: shown under the child-safety note. {url} is CEOP's reporting page, shown as text to copy. Load-bearing clause: CEOP is the UK route for reporting online child sexual abuse.
  ///
  /// In en, this message translates to:
  /// **'To report online child sexual abuse or exploitation in the UK, use CEOP (National Crime Agency): {url}'**
  String rptChildSafetyCeop(String url);

  /// Report: the relay answered that it cannot take reports right now (its store is full). Load-bearing clause: the report was NOT received.
  ///
  /// In en, this message translates to:
  /// **'Your report has not been received: the relay could not take it right now. Try again later.'**
  String get rptFailedFull;

  /// Report: the relay answered 404, so reports are off there. Load-bearing clauses: the report was NOT received, and a retry will not help.
  ///
  /// In en, this message translates to:
  /// **'This relay is not taking reports, so your report has not been received. Trying again will not help.'**
  String get rptFailedOff;
}

class _AppLocalizationsDelegate
    extends LocalizationsDelegate<AppLocalizations> {
  const _AppLocalizationsDelegate();

  @override
  Future<AppLocalizations> load(Locale locale) {
    return SynchronousFuture<AppLocalizations>(lookupAppLocalizations(locale));
  }

  @override
  bool isSupported(Locale locale) =>
      <String>['en', 'es'].contains(locale.languageCode);

  @override
  bool shouldReload(_AppLocalizationsDelegate old) => false;
}

AppLocalizations lookupAppLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'en':
      return AppLocalizationsEn();
    case 'es':
      return AppLocalizationsEs();
  }

  throw FlutterError(
      'AppLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
      'an issue with the localizations generation tool. Please file an issue '
      'on GitHub with a reproducible sample app and the gen-l10n configuration '
      'that was used.');
}
