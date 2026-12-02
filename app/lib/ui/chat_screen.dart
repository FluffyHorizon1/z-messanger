import 'dart:io';
import 'dart:typed_data';

import 'dart:async';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:image_picker/image_picker.dart';
import 'package:intl/intl.dart';
import 'package:provider/provider.dart';
import 'package:record/record.dart';

import '../l10n/app_localizations.dart';
import '../l10n/alert_text.dart';
import '../l10n/chat_text.dart';
import '../l10n/system_text.dart';
import '../l10n/when_text.dart';
import '../core/chat_service.dart';
import '../core/file_export.dart';
import '../core/key_transparency.dart';
import '../core/models.dart';
import '../core/inline_video.dart';
import '../core/picked_file.dart';
import 'disappearing_timer.dart';
import '../core/voice.dart';
import 'contact_info_screen.dart';
import 'report_screen.dart';
import 'group_screens.dart';
import 'theme.dart';
import 'video_widgets.dart';
import 'voice_widgets.dart';

class ChatScreen extends StatefulWidget {
  final String rid;

  /// 7.6: open with this message on screen (a search hit). When it is too far
  /// back to load directly the chat simply opens at the newest messages.
  final String? focusMid;
  const ChatScreen({super.key, required this.rid, this.focusMid});

  @override
  State<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen> {
  final _input = TextEditingController();
  final _inputFocus = FocusNode();
  final _scroll = ScrollController();
  bool _sending = false;
  bool _loadingOlder = false;

  // Voice-message capture (7.4): PCM streams into RAM only; the WAV is built
  // in memory and enters the normal encrypted-attachment pipeline.
  final AudioRecorder _recorder = AudioRecorder();
  StreamSubscription<Uint8List>? _recSub;
  final BytesBuilder _pcm = BytesBuilder();
  Timer? _recTimer;
  int _recElapsedMs = 0;
  bool _recording = false;

  // 7.6: the search hit being shown, tinted for a moment so the eye finds it.
  String? _highlightMid;
  Timer? _highlightTimer;

  // Read once: dispose() must not look up ancestors (the element is already
  // deactivated there, which is an assertion failure in debug builds).
  late final ChatService _svc;

  @override
  void initState() {
    super.initState();
    _scroll.addListener(_maybeLoadOlder);
    final svc = _svc = context.read<ChatService>();
    final focus = widget.focusMid;
    if (focus != null) {
      svc.loadMessagesAround(widget.rid, focus).then((found) async {
        if (!found) await svc.loadMessages(widget.rid);
        svc.markChatOpened(widget.rid);
        if (found) {
          _jumpToStart();
          _flashHighlight(focus);
        } else {
          _jumpToEnd();
        }
      });
    } else {
      svc.loadMessages(widget.rid).then((_) {
        svc.markChatOpened(widget.rid);
        _jumpToEnd();
      });
    }
  }

  /// With a reversed list the loaded window's OLDEST message — the search hit
  /// — sits at maxScrollExtent. Jump there once laid out, and once more a
  /// frame later so the estimate settles as the rows are built.
  void _jumpToStart() {
    void jump() {
      if (_scroll.hasClients) _scroll.jumpTo(_scroll.position.maxScrollExtent);
    }

    WidgetsBinding.instance.addPostFrameCallback((_) {
      jump();
      WidgetsBinding.instance.addPostFrameCallback((_) => jump());
    });
  }

  void _flashHighlight(String mid) {
    _highlightTimer?.cancel();
    setState(() => _highlightMid = mid);
    _highlightTimer = Timer(const Duration(milliseconds: 2500), () {
      if (mounted) setState(() => _highlightMid = null);
    });
  }

  /// With a reversed list, scrolling towards maxScrollExtent = scrolling into
  /// the past. Page older history in before the user hits the top.
  Future<void> _maybeLoadOlder() async {
    if (_loadingOlder || !_scroll.hasClients) return;
    if (_scroll.position.pixels < _scroll.position.maxScrollExtent - 400) {
      return;
    }
    final svc = context.read<ChatService>();
    if (svc.hasMoreByChat[widget.rid] != true) return;
    _loadingOlder = true;
    try {
      await svc.loadOlderMessages(widget.rid);
    } finally {
      _loadingOlder = false;
    }
  }

  @override
  void dispose() {
    _svc.markChatClosed(widget.rid);
    _input.dispose();
    _inputFocus.dispose();
    _scroll.dispose();
    _recTimer?.cancel();
    _recSub?.cancel();
    _recorder.dispose();
    _highlightTimer?.cancel();
    super.dispose();
  }

  Future<void> _startRecording() async {
    final messenger = ScaffoldMessenger.of(context);
    final l = AppLocalizations.of(context);
    try {
      if (!await _recorder.hasPermission()) {
        messenger.showSnackBar(SnackBar(content: Text(l.chatMicPermission)));
        return;
      }
      // Stream raw PCM into memory — the recording never touches disk.
      final stream = await _recorder.startStream(
        const RecordConfig(
          encoder: AudioEncoder.pcm16bits,
          sampleRate: voiceSampleRate,
          numChannels: 1,
        ),
      );
      _pcm.clear();
      _recSub = stream.listen(_pcm.add);
      _recTimer = Timer.periodic(const Duration(milliseconds: 250), (_) {
        if (mounted) setState(() => _recElapsedMs += 250);
      });
      setState(() {
        _recording = true;
        _recElapsedMs = 0;
      });
    } catch (_) {
      messenger.showSnackBar(
        SnackBar(content: Text(l.chatRecordingUnavailable)),
      );
    }
  }

  Future<void> _stopRecording({required bool send}) async {
    final svc = context.read<ChatService>();
    final messenger = ScaffoldMessenger.of(context);
    final l = AppLocalizations.of(context);
    _recTimer?.cancel();
    _recTimer = null;
    try {
      await _recorder.stop();
    } catch (_) {}
    await _recSub?.cancel();
    _recSub = null;
    final pcm = _pcm.takeBytes();
    if (mounted) setState(() => _recording = false);
    if (!send) return;
    // Under half a second of audio is a misfire, not a message.
    if (pcm.length < voiceSampleRate) {
      messenger.showSnackBar(SnackBar(content: Text(l.chatVoiceTooShort)));
      return;
    }
    final wav = wavFromPcm16(pcm);
    final dur = pcm16DurationSec(pcm.length);
    if (svc.groups.containsKey(widget.rid)) {
      await _sendGroupVoice(wav, dur);
      return;
    }
    if (wav.length > maxAttachmentBytes) {
      messenger.showSnackBar(
        SnackBar(content: Text(l.chatFileTooLarge(_attachmentLimit(l)))),
      );
      return;
    }
    try {
      await svc.sendVoiceNote(widget.rid, wav, dur, mime: 'audio/wav');
      _jumpToEnd();
    } catch (e) {
      messenger.showSnackBar(
        SnackBar(content: Text(chatFailureText(l, ChatAction.send, e))),
      );
    }
  }

  /// 48.3: a voice message to a group recorded and not yet gone — the person
  /// cancelled the cost, or the group's budget refused it, or the send
  /// failed. Kept in the composer, with Send and Discard, until it goes or
  /// they discard it; in memory only, as a recording is, so leaving the chat
  /// discards it, as it does a text typed and not sent.
  ({Uint8List wav, int dur})? _heldVoice;
  bool _sendingVoice = false;

  /// Send a recorded voice message to this group, within its budget
  /// ([_groupUploadGoes]); if it does not go, it is kept ([_heldVoice]).
  Future<void> _sendGroupVoice(Uint8List wav, int dur) async {
    if (_sendingVoice) return;
    final svc = context.read<ChatService>();
    final messenger = ScaffoldMessenger.of(context);
    final l = AppLocalizations.of(context);
    void keep() {
      if (mounted) setState(() => _heldVoice = (wav: wav, dur: dur));
    }

    _sendingVoice = true;
    try {
      if (wav.length > maxAttachmentBytes) {
        keep();
        messenger.showSnackBar(
          SnackBar(content: Text(l.chatFileTooLarge(_attachmentLimit(l)))),
        );
        return;
      }
      if (!await _groupUploadGoes(widget.rid, wav.length, voice: true)) {
        keep();
        return;
      }
      await svc.sendGroupVoiceNote(widget.rid, wav, dur, mime: 'audio/wav');
      if (mounted) setState(() => _heldVoice = null);
      _jumpToEnd();
    } on GroupFileOverBudget catch (e) {
      keep();
      await _showGroupUploadRefused(e.cost, voice: true);
    } catch (e) {
      keep();
      messenger.showSnackBar(
        SnackBar(content: Text(chatFailureText(l, ChatAction.send, e))),
      );
    } finally {
      _sendingVoice = false;
    }
  }

  void _jumpToEnd() {
    // The list is reversed, so offset 0 IS the newest message.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_scroll.hasClients) _scroll.jumpTo(0);
    });
  }

  /// 8.1: the message the composer is currently replying to (null = none).
  /// Only its id is sent; the quote a recipient sees comes from their own
  /// copy of that message.
  ChatMessage? _replyTo;

  void _startReply(ChatMessage msg) {
    setState(() => _replyTo = msg);
    _inputFocus.requestFocus();
  }

  /// Opens the conversation at the quoted message and flashes it, reusing the
  /// jump machinery search results use.
  Future<void> _goToQuoted(String mid) async {
    final svc = context.read<ChatService>();
    final messenger = ScaffoldMessenger.of(context);
    final l = AppLocalizations.of(context);
    if (svc.messagesByChat[widget.rid]?.any((m) => m.mid == mid) ?? false) {
      _flashHighlight(mid);
      return;
    }
    if (await svc.loadMessagesAround(widget.rid, mid)) {
      _jumpToStart();
      _flashHighlight(mid);
    } else {
      messenger.showSnackBar(SnackBar(content: Text(l.chatTooFarBack)));
    }
  }

  Future<void> _editMessage(ChatMessage msg) async {
    final l = AppLocalizations.of(context);
    final ctrl = TextEditingController(text: msg.body);
    final next = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.chatEditTitle),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          maxLines: 5,
          minLines: 1,
          decoration: InputDecoration(hintText: l.chatEditHint),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: Text(l.cancel),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, ctrl.text.trim()),
            child: Text(l.save),
          ),
        ],
      ),
    );
    if (!mounted || next == null || next.isEmpty || next == msg.body) return;
    final ok = await context.read<ChatService>().editMessage(
          widget.rid,
          msg.mid,
          next,
        );
    if (!ok && mounted) {
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(SnackBar(content: Text(l.chatEditExpired)));
    }
  }

  Future<void> _deleteForEveryone(ChatMessage msg) async {
    final l = AppLocalizations.of(context);
    final sure = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.chatDeleteEveryoneTitle),
        content: Text(l.chatDeleteEveryoneBody),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: Text(l.cancel),
          ),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: ctx.z.danger),
            onPressed: () => Navigator.pop(ctx, true),
            child: Text(l.delete),
          ),
        ],
      ),
    );
    if (sure != true || !mounted) return;
    await context.read<ChatService>().deleteForEveryone(widget.rid, [msg.mid]);
  }

  Future<void> _forward(ChatMessage msg) async {
    final svc = context.read<ChatService>();
    final messenger = ScaffoldMessenger.of(context);
    final l = AppLocalizations.of(context);
    final targets = <({String rid, String name, bool group})>[
      for (final g in svc.groups.values)
        if (!g.left && g.gid != widget.rid)
          (rid: g.gid, name: g.name, group: true),
      for (final c in svc.contacts.values)
        if (c.rid != widget.rid) (rid: c.rid, name: c.name, group: false),
    ];
    if (targets.isEmpty) {
      messenger.showSnackBar(SnackBar(content: Text(l.chatNoForwardTarget)));
      return;
    }
    final to = await showModalBottomSheet<String>(
      context: context,
      builder: (ctx) => SafeArea(
        child: ListView(
          shrinkWrap: true,
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 14, 16, 6),
              child: Text(
                l.chatForwardTo,
                style: TextStyle(
                  fontWeight: FontWeight.w700,
                  color: ctx.z.accent,
                ),
              ),
            ),
            for (final t in targets)
              ListTile(
                leading: Icon(t.group ? Icons.group : Icons.person_outline),
                title: Text(t.name),
                onTap: () => Navigator.pop(ctx, t.rid),
              ),
          ],
        ),
      ),
    );
    if (to == null) return;
    try {
      // A file forwarded to a group is a group file (48.3).
      final size = msg.kind == 'file' ? msg.file?.size : null;
      if (size != null &&
          svc.groups.containsKey(to) &&
          !await _groupUploadGoes(to, size)) {
        return;
      }
      await svc.forwardMessage(widget.rid, msg.mid, to);
      messenger.showSnackBar(SnackBar(content: Text(l.chatForwarded)));
    } on GroupFileOverBudget catch (e) {
      await _showGroupUploadRefused(e.cost);
    } catch (e) {
      messenger.showSnackBar(
        SnackBar(content: Text(chatFailureText(l, ChatAction.forward, e))),
      );
    }
  }

  Future<void> _react(String mid, String emoji) async {
    final l = AppLocalizations.of(context);
    try {
      await context.read<ChatService>().toggleReaction(widget.rid, mid, emoji);
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(chatFailureText(l, ChatAction.react, e))),
        );
      }
    }
  }

  Future<void> _send() async {
    final typed = _input.text;
    final text = typed.trim();
    if (text.isEmpty || _sending) return;
    final l = AppLocalizations.of(context);
    // What is in the composer stays there, as typed and with the message it
    // answers, until it has gone: a text that does not go is not typed
    // again. Until 2026-11-01 the composer was emptied, and the reply let
    // go, before the send, and a text the vault refused was lost with them.
    final replying = _replyTo;
    setState(() => _sending = true);
    try {
      final svc = context.read<ChatService>();
      if (svc.groups.containsKey(widget.rid)) {
        await svc.sendGroupText(widget.rid, text, replyTo: replying?.mid);
      } else {
        await svc.sendText(widget.rid, text, replyTo: replying?.mid);
      }
      if (mounted) {
        // Gone: out of the composer, and the reply with it — unless the
        // person has typed on, or picked another message to answer, since.
        if (_input.text == typed) _input.clear();
        if (identical(_replyTo, replying)) setState(() => _replyTo = null);
      }
      _jumpToEnd();
    } on KtSendHeldException {
      // The composer is replaced while a conflict holds sends; a send that
      // still reached here (a race with the check) is simply not made.
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(chatFailureText(l, ChatAction.send, e))),
        );
      }
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  /// The attach button. Android has a camera and a photo library worth
  /// reaching directly, so it offers Camera / Gallery / File (continuous-b);
  /// every other platform goes straight to the file browser — where
  /// image_picker would land anyway, and whose camera/gallery need per-platform
  /// config (iOS usage strings, macOS entitlements) the file picker does not.
  Future<void> _attach() async {
    if (!Platform.isAndroid) {
      await _attachFile();
      return;
    }
    final l = AppLocalizations.of(context);
    final choice = await showModalBottomSheet<String>(
      context: context,
      builder: (ctx) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            ListTile(
              leading: const Icon(Icons.photo_camera_outlined),
              title: Text(l.chatAttachCamera),
              onTap: () => Navigator.pop(ctx, 'camera'),
            ),
            ListTile(
              leading: const Icon(Icons.photo_library_outlined),
              title: Text(l.chatAttachGallery),
              onTap: () => Navigator.pop(ctx, 'gallery'),
            ),
            ListTile(
              leading: const Icon(Icons.insert_drive_file_outlined),
              title: Text(l.chatAttachFileOption),
              onTap: () => Navigator.pop(ctx, 'file'),
            ),
          ],
        ),
      ),
    );
    switch (choice) {
      case 'camera':
        await _attachFromPicker(camera: true);
      case 'gallery':
        await _attachFromPicker(camera: false);
      case 'file':
        await _attachFile();
    }
  }

  /// The file browser, on every platform. Reads the bytes, then deletes the
  /// picker's plaintext copy at once — on Android the picker COPIES the chosen
  /// file into the app cache and returns that, and a copy left there outlives
  /// the sweeper, the disappearing timer and "reset identity" alike.
  Future<void> _attachFile() async {
    final messenger = ScaffoldMessenger.of(context);
    final l = AppLocalizations.of(context);
    final Uint8List? bytes;
    final PlatformFile? f;
    try {
      // Moot for a pick of any type, which the picker never compresses —
      // but an image pick with compression on writes a copy into the shared
      // Pictures folder on Android, so no pick in the app leaves it on (42.2).
      final picked = await FilePicker.platform.pickFiles(
        withData: true,
        allowCompression: false,
      );
      f = picked?.files.single;
      var read = f?.bytes;
      if (read == null && f?.path != null) {
        read = await File(f!.path!).readAsBytes();
      }
      bytes = read;
    } catch (e) {
      // The file browser's own failure, or a copy it handed over that could
      // not be read: said in the reader's words, and nothing sent. Until
      // 2026-11-01 it went uncaught, and the screen said nothing.
      if (mounted) {
        messenger.showSnackBar(
          SnackBar(content: Text(chatFailureText(l, ChatAction.pickFile, e))),
        );
      }
      return;
    } finally {
      // Whether or not the read worked: a copy that could not be read is
      // still a copy (42.2).
      await _clearPickerCache();
    }
    if (f == null || bytes == null) return;
    await _sendPicked(f.name, bytes, _guessMime(f.name));
  }

  /// Camera or gallery, via image_picker (Android). Picked media rides the same
  /// sealed-attachment pipeline as any file; the picker's plaintext copy is
  /// deleted as soon as the bytes are read.
  Future<void> _attachFromPicker({required bool camera}) async {
    final messenger = ScaffoldMessenger.of(context);
    final l = AppLocalizations.of(context);
    XFile? x;
    try {
      final picker = ImagePicker();
      x = camera
          ? await picker.pickImage(source: ImageSource.camera)
          : await picker.pickMedia(); // one image or video from the library
    } catch (e) {
      if (mounted) {
        messenger.showSnackBar(
          SnackBar(content: Text(chatFailureText(l, ChatAction.attach, e))),
        );
      }
      return;
    }
    if (x == null) return; // cancelled
    // Read the bytes and delete the picker's plaintext copy in one step.
    final bytes = await readAndDeletePicked(File(x.path));
    await _sendPicked(x.name, bytes, x.mimeType ?? _guessMime(x.name));
  }

  /// Seal and send bytes already in memory, direct or group. Shared by every
  /// attach path, so the size cap (enforced in sendFile) and the error handling
  /// live in one place.
  Future<void> _sendPicked(String name, Uint8List bytes, String mime) async {
    if (!mounted) return;
    final svc = context.read<ChatService>();
    final messenger = ScaffoldMessenger.of(context);
    final l = AppLocalizations.of(context);
    // The service refuses it too; said here before anything is asked of it.
    if (bytes.length > maxAttachmentBytes) {
      messenger.showSnackBar(
        SnackBar(content: Text(l.chatFileTooLarge(_attachmentLimit(l)))),
      );
      return;
    }
    try {
      if (svc.groups.containsKey(widget.rid)) {
        if (!await _groupUploadGoes(widget.rid, bytes.length)) return;
        await svc.sendGroupFile(widget.rid, name, bytes, mime);
      } else {
        await svc.sendFile(widget.rid, name, bytes, mime);
      }
      _jumpToEnd();
    } on GroupFileOverBudget catch (e) {
      await _showGroupUploadRefused(e.cost);
    } catch (e) {
      messenger.showSnackBar(
        SnackBar(content: Text(chatFailureText(l, ChatAction.send, e))),
      );
    }
  }

  /// ADR 0036 §4 (48.3): whether a [size]-byte file goes to the group [gid].
  /// A group file goes to every member and to each of my other devices, one
  /// copy each. Under [ChatService.groupFileNoticeFrom] of upload it goes
  /// without a word; from there the person is told what it will upload, and
  /// to how many, and chooses; past [ChatService.groupFileLimit] it does not
  /// go, and they are told why. The service refuses it too, whichever way it
  /// comes ([GroupFileOverBudget]). A file to one contact never comes here.
  /// [voice]: it is a voice message, and the dialogs say so.
  Future<bool> _groupUploadGoes(
    String gid,
    int size, {
    bool voice = false,
  }) async {
    if (!mounted) return false;
    final cost = context.read<ChatService>().groupFileCost(gid, size);
    if (cost.refused) {
      await _showGroupUploadRefused(cost, voice: voice);
      return false;
    }
    if (!cost.notice) return true;
    final l = AppLocalizations.of(context);
    final go = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.chatGroupUploadTitle),
        content: Text(
          voice
              ? l.chatGroupVoiceUploadBody(cost.megabytes, cost.recipients)
              : l.chatGroupUploadBody(cost.megabytes, cost.recipients),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: Text(l.cancel),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: Text(l.chatGroupUploadSend),
          ),
        ],
      ),
    );
    return go == true && mounted;
  }

  /// A group file past its budget, in the reader's words: what it would
  /// have uploaded, to how many, and the limit — and that nothing was sent;
  /// for a voice message, that it is kept ([_heldVoice]).
  Future<void> _showGroupUploadRefused(
    GroupFileCost cost, {
    bool voice = false,
  }) async {
    if (!mounted) return;
    final l = AppLocalizations.of(context);
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(l.chatGroupUploadRefusedTitle),
        content: Text(
          voice
              ? l.chatGroupVoiceUploadRefusedBody(
                  cost.megabytes,
                  cost.recipients,
                  cost.limitMegabytes,
                )
              : l.chatGroupUploadRefusedBody(
                  cost.megabytes,
                  cost.recipients,
                  cost.limitMegabytes,
                ),
        ),
        actions: [
          FilledButton(onPressed: () => Navigator.pop(ctx), child: Text(l.ok)),
        ],
      ),
    );
  }

  /// Delete the picker's plaintext copies. Best effort: a failure here must
  /// not stop the send, and the next pick tries again.
  Future<void> _clearPickerCache() async {
    try {
      await FilePicker.platform.clearTemporaryFiles();
    } catch (_) {}
  }

  String _guessMime(String name) {
    final ext = name.split('.').last.toLowerCase();
    return switch (ext) {
      'jpg' || 'jpeg' => 'image/jpeg',
      'png' => 'image/png',
      'gif' => 'image/gif',
      'webp' => 'image/webp',
      'pdf' => 'application/pdf',
      'mp4' => 'video/mp4',
      'mp3' => 'audio/mpeg',
      'txt' => 'text/plain',
      _ => 'application/octet-stream',
    };
  }

  Future<void> _pickTimer() => pickDisappearingTimer(context, widget.rid);

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final svc = context.watch<ChatService>();
    final group = svc.groups[widget.rid];
    final contact = svc.contacts[widget.rid];
    if (contact == null && group == null) {
      return Scaffold(body: Center(child: Text(l.chatConversationRemoved)));
    }
    final isGroup = group != null;
    final title = isGroup ? group.name : contact!.name;
    // "verified" here means the tick still covers the number being shown
    // (13.3). A contact whose identity was upgraded has a tick that no longer
    // does, and saying "verified" anyway is the claim this phase exists to
    // stop making.
    final subtitle = isGroup
        ? l.chatGroupSubtitle(group.memberRids.length + 1)
        : switch (svc.verificationWith(widget.rid)) {
            VerificationState.verified => l.chatSubVerified,
            VerificationState.upgradedReverify => l.chatSubReverify,
            VerificationState.changedUnexpectedly => l.chatSubNumberChanged,
            VerificationState.unverified => l.chatSubEncrypted,
          };
    final messages = svc.messagesByChat[widget.rid] ?? [];

    return Scaffold(
      appBar: AppBar(
        titleSpacing: 0,
        title: InkWell(
          onTap: () => Navigator.push(
            context,
            MaterialPageRoute(
              builder: (_) => isGroup
                  ? GroupInfoScreen(gid: widget.rid)
                  : ContactInfoScreen(rid: widget.rid),
            ),
          ),
          child: Row(
            children: [
              CircleAvatar(
                radius: 18,
                backgroundColor: context.z.surfaceAlt,
                child: isGroup
                    ? Icon(Icons.group, size: 20, color: context.z.accent)
                    : Text(
                        title.isNotEmpty ? title[0].toUpperCase() : '?',
                        style: TextStyle(
                          color: context.z.accent,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      title,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 16,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    Row(
                      children: [
                        Icon(Icons.lock, size: 10, color: context.z.ok),
                        const SizedBox(width: 4),
                        Flexible(
                          child: Text(
                            subtitle,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 11,
                              color: context.z.textSecondary,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
        actions: [
          if (!isGroup)
            IconButton(
              icon: Icon(
                contact!.ttlSec > 0 ? Icons.timer : Icons.timer_outlined,
                color: contact.ttlSec > 0
                    ? context.z.accent
                    : context.z.textSecondary,
              ),
              tooltip: l.disappearingMessages,
              onPressed: _pickTimer,
            )
          // ADR 0030: a group's timer, shown to every member and set by an
          // admin — for anyone else the control says what it is and does
          // nothing, as the group screen's row does.
          else if (!group.left)
            IconButton(
              icon: Icon(
                group.ttlSec > 0 ? Icons.timer : Icons.timer_outlined,
                color: group.ttlSec > 0
                    ? context.z.accent
                    : context.z.textSecondary,
              ),
              tooltip: l.disappearingMessages,
              onPressed:
                  svc.mayIssueGroupList(widget.rid, '') ? _pickTimer : null,
            ),
        ],
      ),
      body: Column(
        children: [
          if (!isGroup && svc.contactDevlistAlerts[widget.rid] != null)
            _DevlistBanner(
              // The service stores a kind; the name is supplied here, from
              // the contact, and was never written to the vault unsealed —
              // and so is the second name an alert about a device two
              // contacts both list carries (it stores a routing id).
              message: devlistAlertText(
                l,
                svc.contactDevlistAlerts[widget.rid]!,
                contact!.name,
                nameOf: (r) => svc.contacts[r]?.name,
              ),
              onDismiss: () => svc.acknowledgeContactDevlistAlert(widget.rid),
            ),
          // §21.8: a contact the acceptance of a handle request added, when
          // the lookup it was sent on was found, after the fact, to be a
          // history the handle service's witness never saw — or its answer
          // was never confirmed by the witness. The transparency strip's
          // shape, in the danger tone for a fork and the warning tone for the
          // other, until the person dismisses it.
          if (svc.handles.forkWarningForContact(widget.rid) case final w?
              when !isGroup)
            _KtBanner(
              tone: w.isFork ? context.z.danger : context.z.warn,
              icon: w.isFork ? Icons.gpp_bad : Icons.gpp_maybe,
              message:
                  (w.isFork ? l.hdlForkAfterContact : l.hdlUnconfirmedContact)(
                w.handle,
                whenText(context, w.lookedUpMs),
              ),
              action: l.dismiss,
              onAction: () => svc.handles.dismissForkWarning(w),
            ),
          // 7.7b: what the transparency log says about this contact's device
          // list, when it says something that changes what is sent (ADR
          // 0006). A conflict holds messages and offers "send anyway"; an
          // unconfirmed list past the grace period names the devices that go
          // without. Neither is dismissable: they are states, not alerts.
          if (!isGroup && svc.kt.sendsHeld(widget.rid))
            _KtBanner(
              tone: context.z.danger,
              icon: Icons.gpp_bad,
              message: l.ktBannerConflict(contact!.name),
              action: l.ktSendAnyway,
              onAction: () => svc.kt.acknowledgeConflict(widget.rid),
            )
          else if (!isGroup && svc.kt.heldRids(widget.rid).isNotEmpty)
            _KtBanner(
              tone: context.z.warn,
              icon: Icons.gpp_maybe,
              message: l.ktBannerHeld(contact!.name),
            ),
          // The group's version of the same state. Every banner above is
          // gated on this NOT being a group, and the kinds a conflict holds
          // include every group kind — so a group message to a member in
          // conflict stayed pending for everyone with nothing on screen to
          // say why, and no way to answer it: "send anyway" lives on the 1:1
          // screen, and a group member's 1:1 chat is not somewhere the user
          // has any reason to go.
          if (isGroup && svc.groupSendsHeldFor.isNotEmpty)
            _KtBanner(
              tone: context.z.danger,
              icon: Icons.gpp_bad,
              message: l.ktBannerGroupHeld(
                svc.groupSendsHeldNames.join(', '),
                svc.groupSendsHeldNames.length,
              ),
              action: l.ktSendAnyway,
              onAction: () async {
                for (final rid in svc.groupSendsHeldFor.toList()) {
                  await svc.kt.acknowledgeConflict(rid);
                }
                await svc.retryGroupFanout();
              },
            ),
          Expanded(
            child: ListView.builder(
              controller: _scroll,
              // Reversed: index 0 = newest, pinned to the bottom. This keeps
              // the view anchored while older pages prepend, and new messages
              // appear at the bottom without any manual jumping.
              reverse: true,
              padding: const EdgeInsets.symmetric(vertical: 12),
              itemCount: messages.length,
              itemBuilder: (context, i) {
                final msg = messages[messages.length - 1 - i];
                return _MessageRow(
                  msg: msg,
                  key: ValueKey(msg.mid),
                  highlighted: msg.mid == _highlightMid,
                  canReply: !(isGroup && group.left),
                  onReply: () => _startReply(msg),
                  onQuoteTap: _goToQuoted,
                  onReact: (isGroup && group.left)
                      ? null
                      : (emoji) => _react(msg.mid, emoji),
                  onEdit: () => _editMessage(msg),
                  onDelete: () => _deleteForEveryone(msg),
                  onForward: () => _forward(msg),
                  // A message someone else sent, in a conversation with one
                  // contact: the report names its sender's account. A group
                  // message's sender is reported from their own contact.
                  onReport: (isGroup || msg.outgoing || msg.kind == 'system')
                      ? null
                      : () =>
                          openReport(context, svc, widget.rid, mid: msg.mid),
                );
              },
            ),
          ),
          if (isGroup && group.left)
            SafeArea(
              child: Padding(
                padding: EdgeInsets.all(14),
                child: Text(
                  l.chatLeftGroupNotice,
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontSize: 12,
                    color: context.z.textSecondary,
                  ),
                ),
              ),
            )
          else if (!isGroup && svc.kt.sendsHeld(widget.rid))
            SafeArea(
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: Text(
                  l.ktComposerHeld,
                  textAlign: TextAlign.center,
                  style: TextStyle(
                    fontSize: 12,
                    color: context.z.textSecondary,
                  ),
                ),
              ),
            )
          else if (_recording)
            SafeArea(
              child: Padding(
                padding: const EdgeInsets.fromLTRB(16, 4, 8, 8),
                child: Row(
                  children: [
                    Icon(Icons.mic, color: context.z.danger),
                    const SizedBox(width: 10),
                    Text(
                      describeDuration(_recElapsedMs ~/ 1000),
                      style: const TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        l.chatRecordingHint,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12,
                          color: context.z.textSecondary,
                        ),
                      ),
                    ),
                    IconButton(
                      icon: Icon(
                        Icons.delete_outline,
                        color: context.z.textSecondary,
                      ),
                      tooltip: l.chatDiscard,
                      onPressed: () => _stopRecording(send: false),
                    ),
                    const SizedBox(width: 4),
                    IconButton.filled(
                      style: IconButton.styleFrom(
                        backgroundColor: context.z.accent,
                        foregroundColor: context.z.onAccent,
                      ),
                      icon: const Icon(Icons.arrow_upward),
                      tooltip: l.chatSendVoice,
                      onPressed: () => _stopRecording(send: true),
                    ),
                  ],
                ),
              ),
            )
          else if (_heldVoice case final held?)
            // 48.3: a group voice message that has not gone yet, kept.
            SafeArea(
              child: Padding(
                padding: const EdgeInsets.fromLTRB(16, 4, 8, 8),
                child: Row(
                  children: [
                    Icon(Icons.mic_none, color: context.z.textSecondary),
                    const SizedBox(width: 10),
                    Text(
                      describeDuration(held.dur),
                      style: const TextStyle(
                        fontSize: 15,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        l.chatVoiceHeld,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12,
                          color: context.z.textSecondary,
                        ),
                      ),
                    ),
                    IconButton(
                      icon: Icon(
                        Icons.delete_outline,
                        color: context.z.textSecondary,
                      ),
                      tooltip: l.chatDiscard,
                      onPressed: () => setState(() => _heldVoice = null),
                    ),
                    const SizedBox(width: 4),
                    IconButton.filled(
                      style: IconButton.styleFrom(
                        backgroundColor: context.z.accent,
                        foregroundColor: context.z.onAccent,
                      ),
                      icon: const Icon(Icons.arrow_upward),
                      tooltip: l.chatSendVoice,
                      onPressed: () => _sendGroupVoice(held.wav, held.dur),
                    ),
                  ],
                ),
              ),
            )
          else
            SafeArea(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (_replyTo != null)
                    _ReplyBar(
                      msg: _replyTo!,
                      onCancel: () => setState(() => _replyTo = null),
                    ),
                  Padding(
                    padding: const EdgeInsets.fromLTRB(8, 4, 8, 8),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.end,
                      children: [
                        IconButton(
                          tooltip: l.chatAttachFile,
                          icon: Icon(
                            Icons.attach_file,
                            color: context.z.textSecondary,
                          ),
                          onPressed: _attach,
                        ),
                        Expanded(
                          child: TextField(
                            controller: _input,
                            focusNode: _inputFocus,
                            minLines: 1,
                            maxLines: 6,
                            textInputAction: TextInputAction.send,
                            onSubmitted: (_) => _send(),
                            decoration: InputDecoration(
                              hintText: _replyTo == null
                                  ? l.chatInputHint
                                  : l.chatReplyHint,
                              contentPadding: const EdgeInsets.symmetric(
                                horizontal: 16,
                                vertical: 12,
                              ),
                            ),
                          ),
                        ),
                        IconButton(
                          icon: Icon(
                            Icons.mic_none,
                            color: context.z.textSecondary,
                          ),
                          tooltip: l.chatRecordVoice,
                          onPressed: _startRecording,
                        ),
                        const SizedBox(width: 4),
                        IconButton.filled(
                          style: IconButton.styleFrom(
                            backgroundColor: context.z.accent,
                            foregroundColor: context.z.onAccent,
                          ),
                          icon: const Icon(Icons.arrow_upward),
                          onPressed: _send,
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }
}

class _MessageRow extends StatelessWidget {
  final ChatMessage msg;
  final bool highlighted;

  /// 8.1: false in a group you have left — history stays readable, but
  /// there is nothing to reply into.
  final bool canReply;
  final VoidCallback? onReply;
  final void Function(String mid)? onQuoteTap;

  /// 8.1b: toggles my reaction with the given emoji.
  final void Function(String emoji)? onReact;

  /// 8.1c.
  final VoidCallback? onEdit;
  final VoidCallback? onDelete;
  final VoidCallback? onForward;
  final VoidCallback? onReport;

  const _MessageRow({
    super.key,
    required this.msg,
    this.highlighted = false,
    this.canReply = true,
    this.onReply,
    this.onQuoteTap,
    this.onReact,
    this.onEdit,
    this.onDelete,
    this.onForward,
    this.onReport,
  });

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    if (msg.kind == 'system') {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 8, horizontal: 32),
        child: Text(
          systemText(l, msg.body),
          textAlign: TextAlign.center,
          style: TextStyle(fontSize: 12, color: context.z.textSecondary),
        ),
      );
    }
    final mine = msg.outgoing;
    final failed = mine && msg.status == -1;
    return Align(
      alignment: mine ? Alignment.centerRight : Alignment.centerLeft,
      child: GestureDetector(
        onTap: failed ? () => _showFailedMenu(context) : null,
        onLongPress:
            (canReply && !msg.deleted) ? () => _showActions(context) : null,
        child: Container(
          margin: EdgeInsets.only(
            left: mine ? 64 : 12,
            right: mine ? 12 : 64,
            top: 2,
            bottom: 2,
          ),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          decoration: BoxDecoration(
            color: mine ? context.z.mineBubble : context.z.theirsBubble,
            border: highlighted
                ? Border.all(color: context.z.accent, width: 1.5)
                : null,
            borderRadius: BorderRadius.only(
              topLeft: const Radius.circular(16),
              topRight: const Radius.circular(16),
              bottomLeft: Radius.circular(mine ? 16 : 4),
              bottomRight: Radius.circular(mine ? 4 : 16),
            ),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.end,
            mainAxisSize: MainAxisSize.min,
            children: [
              if (!mine && msg.senderName != null)
                Align(
                  alignment: Alignment.centerLeft,
                  child: Padding(
                    padding: const EdgeInsets.only(bottom: 2),
                    child: Text(
                      msg.senderName!,
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w700,
                        color: context.z.accent,
                      ),
                    ),
                  ),
                ),
              // 8.1: the quote is rendered from THIS device's copy of the
              // message being answered — never from anything the sender sent.
              if (msg.replyTo != null)
                _QuoteBlock(
                  quote: msg.quote,
                  mine: mine,
                  onTap: msg.quote == null
                      ? null
                      : () => onQuoteTap?.call(msg.quote!.mid),
                ),
              if (msg.forwarded && !msg.deleted)
                Align(
                  alignment: Alignment.centerLeft,
                  child: Padding(
                    padding: const EdgeInsets.only(bottom: 3),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Icon(
                          Icons.shortcut,
                          size: 12,
                          color: context.z.textSecondary,
                        ),
                        const SizedBox(width: 4),
                        Text(
                          l.chatForwardedLabel,
                          style: TextStyle(
                            fontSize: 11,
                            fontStyle: FontStyle.italic,
                            color: context.z.textSecondary,
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              // Left-aligned: a quote widens the bubble past the body, and
              // text hanging off the right edge reads as a mistake.
              Align(
                alignment: Alignment.centerLeft,
                child: msg.deleted
                    ? Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Icon(
                            Icons.block,
                            size: 14,
                            color: context.z.textSecondary,
                          ),
                          const SizedBox(width: 6),
                          Text(
                            mine ? l.chatYouDeleted : l.chatTheyDeleted,
                            style: TextStyle(
                              fontSize: 14,
                              fontStyle: FontStyle.italic,
                              color: context.z.textSecondary,
                            ),
                          ),
                        ],
                      )
                    : (msg.kind == 'file'
                        ? _FileBody(msg: msg)
                        : Text(
                            msg.body,
                            style: const TextStyle(fontSize: 15, height: 1.3),
                          )),
              ),
              const SizedBox(height: 4),
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (msg.expireAtMs > 0) ...[
                    Icon(
                      Icons.timer_outlined,
                      size: 11,
                      color: context.z.textSecondary,
                    ),
                    const SizedBox(width: 3),
                  ],
                  if (msg.editedMs > 0 && !msg.deleted) ...[
                    Text(
                      'edited',
                      style: TextStyle(
                        fontSize: 10,
                        fontStyle: FontStyle.italic,
                        color: context.z.textSecondary,
                      ),
                    ),
                    const SizedBox(width: 4),
                  ],
                  Text(
                    DateFormat.Hm().format(
                      DateTime.fromMillisecondsSinceEpoch(msg.ts),
                    ),
                    style: TextStyle(
                      fontSize: 10,
                      color: context.z.textSecondary,
                    ),
                  ),
                  if (mine) ...[
                    const SizedBox(width: 4),
                    _StatusTicks(status: msg.status),
                  ],
                ],
              ),
              if (failed)
                Padding(
                  padding: EdgeInsets.only(top: 2),
                  child: Text(
                    l.chatFailedTapRetry,
                    style: TextStyle(fontSize: 10, color: context.z.danger),
                  ),
                ),
              if (msg.reactions.isNotEmpty)
                Align(
                  alignment: Alignment.centerLeft,
                  child: _ReactionChips(
                    reactions: msg.reactions,
                    onTap: onReact,
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }

  void _showActions(BuildContext context) {
    final l = AppLocalizations.of(context);
    final mine = msg.reactions.where((r) => r.mine).map((r) => r.emoji).toSet();
    showModalBottomSheet<void>(
      context: context,
      // A list that scrolls when the sheet is shorter than its items — a
      // short screen, large text. Until 2026-11-01 it was a column that did
      // not: it overflowed at 800×600, and at 360×640 with text at twice its
      // size Edit and Delete for everyone could not be reached.
      builder: (ctx) => SafeArea(
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              if (onReact != null)
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 6),
                  // The sheet's width, so that six that fit are spread across
                  // it as they were; and a row that wraps where six do not —
                  // a narrow screen, large text — rather than overflowing it.
                  child: SizedBox(
                    width: double.infinity,
                    child: Wrap(
                      alignment: WrapAlignment.spaceEvenly,
                      children: [
                        for (final emoji in ChatService.quickReactions)
                          IconButton(
                            // Announced as "React with X", and as selected
                            // when it is the one already on this message —
                            // an emoji glyph alone tells a screen-reader
                            // user neither.
                            tooltip: mine.contains(emoji)
                                ? l.chatRemoveReaction(emoji)
                                : l.chatReactWith(emoji),
                            // The one already on this message reads as
                            // selected.
                            style: mine.contains(emoji)
                                ? IconButton.styleFrom(
                                    backgroundColor: ctx.z.accentDim,
                                  )
                                : null,
                            onPressed: () {
                              Navigator.pop(ctx);
                              onReact!(emoji);
                            },
                            icon: Text(
                              emoji,
                              style: const TextStyle(fontSize: 22),
                            ),
                          ),
                      ],
                    ),
                  ),
                ),
              ListTile(
                leading: Icon(Icons.reply, color: ctx.z.accent),
                title: Text(l.chatReply),
                onTap: () {
                  Navigator.pop(ctx);
                  onReply?.call();
                },
              ),
              // Save is the only way to get a file (or a voice note) off the
              // device where the inline player cannot play it — desktop has no
              // audio backend. It had no entry here, so the player's own "save
              // the file instead" notice pointed at nothing.
              if (msg.kind == 'file' && (msg.file?.complete ?? false))
                ListTile(
                  leading: Icon(Icons.download_outlined, color: ctx.z.accent),
                  title: Text(l.save),
                  onTap: () {
                    Navigator.pop(ctx);
                    saveAttachment(context, msg.file!.fid, msg.file!.name);
                  },
                ),
              if (msg.kind != 'file')
                ListTile(
                  leading: Icon(
                    Icons.copy_outlined,
                    color: ctx.z.textSecondary,
                  ),
                  title: Text(l.chatCopyText),
                  onTap: () {
                    Clipboard.setData(ClipboardData(text: msg.body));
                    Navigator.pop(ctx);
                  },
                ),
              if (onForward != null)
                ListTile(
                  leading: Icon(Icons.shortcut, color: ctx.z.textSecondary),
                  title: Text(l.chatForward),
                  onTap: () {
                    Navigator.pop(ctx);
                    onForward!();
                  },
                ),
              if (onReport != null)
                ListTile(
                  leading: Icon(Icons.flag_outlined, color: ctx.z.danger),
                  title: Text(l.rptReportMessage),
                  onTap: () {
                    Navigator.pop(ctx);
                    onReport!();
                  },
                ),
              // Editing and deleting for everyone are for my own messages.
              if (msg.outgoing && onEdit != null && msg.kind != 'file')
                ListTile(
                  leading: Icon(
                    Icons.edit_outlined,
                    color: ctx.z.textSecondary,
                  ),
                  title: Text(l.chatEdit),
                  onTap: () {
                    Navigator.pop(ctx);
                    onEdit!();
                  },
                ),
              if (msg.outgoing && onDelete != null)
                ListTile(
                  leading: Icon(Icons.delete_outline, color: ctx.z.danger),
                  title: Text(
                    l.chatDeleteForEveryone,
                    style: TextStyle(color: ctx.z.danger),
                  ),
                  onTap: () {
                    Navigator.pop(ctx);
                    onDelete!();
                  },
                ),
            ],
          ),
        ),
      ),
    );
  }

  void _showFailedMenu(BuildContext context) {
    final chat = context.read<ChatService>();
    final l = AppLocalizations.of(context);
    showModalBottomSheet<void>(
      context: context,
      // A list that scrolls when the sheet is shorter than its items, as the
      // message's own sheet is ([_showActions]). Until 2026-11-01 it was a
      // column that did not: at 360×640 with text at three times its size
      // it overflowed, and in Spanish Delete for me could not be reached.
      builder: (ctx) => SafeArea(
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              if (msg.kind == 'text')
                ListTile(
                  leading: Icon(Icons.refresh, color: context.z.accent),
                  title: Text(l.chatRetrySend),
                  onTap: () async {
                    Navigator.pop(ctx);
                    final ok = await chat.retryFailedSend(msg.rid, msg.mid);
                    if (!ok && context.mounted) {
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(content: Text(l.chatRetryFailed)),
                      );
                    }
                  },
                ),
              ListTile(
                leading: Icon(Icons.delete_outline, color: context.z.danger),
                title: Text(l.chatDeleteForMe),
                onTap: () {
                  Navigator.pop(ctx);
                  chat.deleteMessage(msg.rid, msg.mid);
                },
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// Reaction chips under a bubble (8.1b): one chip per distinct emoji with a
/// count, mine outlined. Tapping toggles my own reaction with that emoji.
class _ReactionChips extends StatelessWidget {
  final List<MessageReaction> reactions;
  final void Function(String emoji)? onTap;
  const _ReactionChips({required this.reactions, this.onTap});

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final counts = <String, int>{};
    final mine = <String>{};
    final who = <String, List<String>>{};
    for (final r in reactions) {
      counts[r.emoji] = (counts[r.emoji] ?? 0) + 1;
      if (r.mine) mine.add(r.emoji);
      who
          .putIfAbsent(r.emoji, () => [])
          .add(r.mine ? l.you : (r.senderName ?? l.chatSomeone));
    }
    return Padding(
      padding: const EdgeInsets.only(top: 6),
      child: Wrap(
        spacing: 4,
        runSpacing: 4,
        children: [
          for (final e in counts.keys)
            Tooltip(
              message: who[e]!.join(', '),
              child: InkWell(
                onTap: onTap == null ? null : () => onTap!(e),
                borderRadius: BorderRadius.circular(12),
                child: Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 7,
                    vertical: 2,
                  ),
                  decoration: BoxDecoration(
                    color: context.z.surfaceAlt,
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(
                      color: mine.contains(e)
                          ? context.z.accent
                          : context.z.divider,
                    ),
                  ),
                  child: Text(
                    counts[e]! > 1 ? l.chatReactionChip(e, counts[e]!) : e,
                    style: const TextStyle(fontSize: 12),
                  ),
                ),
              ),
            ),
        ],
      ),
    );
  }
}

/// The bar above the composer while a reply is being written (8.1).
class _ReplyBar extends StatelessWidget {
  final ChatMessage msg;
  final VoidCallback onCancel;
  const _ReplyBar({required this.msg, required this.onCancel});

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    // Three strings, not "Replying to " + a word: "yourself" and a name do
    // not take the same grammar in most languages.
    final heading = msg.outgoing
        ? l.chatReplyingToSelf
        : (msg.senderName == null
            ? l.chatReplyingToThem
            : l.chatReplyingTo(msg.senderName!));
    return Container(
      margin: const EdgeInsets.fromLTRB(12, 6, 12, 0),
      padding: const EdgeInsets.fromLTRB(10, 8, 4, 8),
      decoration: BoxDecoration(
        color: context.z.surfaceAlt,
        borderRadius: BorderRadius.circular(10),
        border: Border(left: BorderSide(color: context.z.accent, width: 3)),
      ),
      child: Row(
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(
                  heading,
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                    color: context.z.accent,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  msg.kind == 'file' ? l.chatPreviewFile(msg.body) : msg.body,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 12,
                    color: context.z.textSecondary,
                  ),
                ),
              ],
            ),
          ),
          IconButton(
            icon: Icon(Icons.close, size: 18, color: context.z.textSecondary),
            tooltip: l.chatCancelReply,
            onPressed: onCancel,
          ),
        ],
      ),
    );
  }
}

/// The quoted message shown inside a reply's bubble (8.1). [quote] is null
/// when this device has no copy of the quoted message — it expired, was never
/// received, or arrived before this feature — which is shown honestly rather
/// than guessed at.
class _QuoteBlock extends StatelessWidget {
  final QuotedMessage? quote;
  final bool mine;
  final VoidCallback? onTap;
  const _QuoteBlock({required this.quote, required this.mine, this.onTap});

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final q = quote;
    final unavailable = q == null;
    final who = unavailable
        ? l.chatMessageUnavailable
        : (q.outgoing ? l.you : (q.senderName ?? l.chatThem));
    return GestureDetector(
      onTap: onTap,
      child: Container(
        width: double.infinity,
        margin: const EdgeInsets.only(bottom: 6),
        padding: const EdgeInsets.fromLTRB(8, 6, 8, 6),
        decoration: BoxDecoration(
          color: (mine ? context.z.bg : context.z.surface).withValues(
            alpha: 0.55,
          ),
          borderRadius: BorderRadius.circular(8),
          border: Border(
            left: BorderSide(
              color: unavailable ? context.z.textSecondary : context.z.accent,
              width: 3,
            ),
          ),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(
              who,
              style: TextStyle(
                fontSize: 11,
                fontWeight: FontWeight.w700,
                fontStyle: unavailable ? FontStyle.italic : null,
                color: unavailable ? context.z.textSecondary : context.z.accent,
              ),
            ),
            if (!unavailable) ...[
              const SizedBox(height: 2),
              Text(
                q.kind == 'file' ? l.chatPreviewFile(q.preview) : q.preview,
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(fontSize: 12, color: context.z.textSecondary),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _StatusTicks extends StatelessWidget {
  final int status;
  const _StatusTicks({required this.status});

  @override
  Widget build(BuildContext context) {
    return switch (status) {
      -1 => Icon(Icons.error_outline, size: 12, color: context.z.danger),
      MsgStatus.pending => Icon(
          Icons.schedule,
          size: 12,
          color: context.z.textSecondary,
        ),
      MsgStatus.sent => Icon(
          Icons.check,
          size: 12,
          color: context.z.textSecondary,
        ),
      MsgStatus.delivered => Icon(
          Icons.done_all,
          size: 12,
          color: context.z.textSecondary,
        ),
      _ => Icon(Icons.done_all, size: 12, color: context.z.accent),
    };
  }
}

class _FileBody extends StatefulWidget {
  final ChatMessage msg;
  const _FileBody({required this.msg});

  @override
  State<_FileBody> createState() => _FileBodyState();
}

class _FileBodyState extends State<_FileBody> {
  Uint8List? _imageBytes;
  bool _loadingPreview = false;

  bool get _isImage =>
      (widget.msg.file?.mime ?? '').startsWith('image/') &&
      (widget.msg.file?.complete ?? false);

  /// continuous-b (playback): a complete video plays inline, on Android — the
  /// platform the capture half targets and the one with a video_player
  /// implementation we ship. Elsewhere it stays the file card + Save. The
  /// bytes reach the player over a loopback server, never a file (ADR 0018).
  bool get _isVideo =>
      (widget.msg.file?.mime ?? '').startsWith('video/') &&
      (widget.msg.file?.complete ?? false) &&
      inlineVideoFor(Platform.operatingSystem);

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final f = widget.msg.file;
    if (f == null) {
      return Text('…', style: TextStyle(color: context.z.textSecondary));
    }
    // 7.4: a complete voice message renders as an inline player; while chunks
    // are still arriving it shows the ordinary receiving card below.
    if (f.voice && f.complete) {
      return VoiceNoteBody(fid: f.fid, meta: f);
    }
    if (_isImage && _imageBytes == null && !_loadingPreview) {
      _loadingPreview = true;
      context
          .read<ChatService>()
          .readAttachment(f.fid)
          .then((b) => mounted ? setState(() => _imageBytes = b) : null)
          .catchError((_) {});
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        if (_isVideo)
          VideoNoteBody(fid: f.fid, meta: f)
        else if (_imageBytes != null)
          ClipRRect(
            borderRadius: BorderRadius.circular(8),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 260, maxHeight: 260),
              // The file name is the only description we have of an
              // image we cannot see into; it beats "image".
              child: Image.memory(
                _imageBytes!,
                fit: BoxFit.cover,
                semanticLabel: widget.msg.file?.name ?? l.chatImage,
              ),
            ),
          )
        else
          Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                Icons.insert_drive_file_outlined,
                size: 28,
                color: context.z.accent,
              ),
              const SizedBox(width: 8),
              Flexible(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      f.name,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    Text(
                      f.complete
                          ? _size(l, f.size)
                          : l.chatFileReceiving(f.gotChunks, f.totalChunks),
                      style: TextStyle(
                        fontSize: 11,
                        color: context.z.textSecondary,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        if (f.complete)
          Padding(
            padding: const EdgeInsets.only(top: 6),
            child: TextButton.icon(
              style: TextButton.styleFrom(
                padding: EdgeInsets.zero,
                minimumSize: const Size(0, 28),
                foregroundColor: context.z.accent,
              ),
              icon: const Icon(Icons.download, size: 14),
              label: Text(l.save, style: const TextStyle(fontSize: 12)),
              onPressed: () => _save(context, f.fid, f.name),
            ),
          ),
      ],
    );
  }

  String _size(AppLocalizations l, int bytes) {
    if (bytes < 1024) return l.sizeB('$bytes');
    if (bytes < 1024 * 1024) return l.sizeKb((bytes / 1024).toStringAsFixed(1));
    return l.sizeMb((bytes / 1024 / 1024).toStringAsFixed(1));
  }

  Future<void> _save(BuildContext context, String fid, String name) =>
      saveAttachment(context, fid, name);
}

/// Decrypt an attachment and hand it to the platform's save dialog. Top-level
/// so both the file card's own Save button and the message action sheet (for a
/// voice note, whose inline player cannot play on a desktop without an audio
/// backend) reach the one path — the action sheet had no Save item, so the
/// "save the file instead" notice pointed at nothing (the 2026-09-14 review
/// sweep's finding).
Future<void> saveAttachment(
  BuildContext context,
  String fid,
  String name,
) async {
  final svc = context.read<ChatService>();
  final messenger = ScaffoldMessenger.of(context);
  final l = AppLocalizations.of(context);
  try {
    final bytes = await svc.readAttachment(fid);
    // Who writes the bytes differs per platform; FileExport knows.
    final path = await FileExport.saveBytes(
      dialogTitle: l.chatSaveDialogTitle,
      fileName: name,
      bytes: bytes,
    );
    if (path != null) {
      messenger.showSnackBar(SnackBar(content: Text(l.chatSavedDecrypted)));
    }
  } catch (e) {
    messenger.showSnackBar(
      SnackBar(content: Text(chatFailureText(l, ChatAction.save, e))),
    );
  }
}

/// The most one message can carry ([maxAttachmentBytes]), as the app writes
/// a size.
String _attachmentLimit(AppLocalizations l) =>
    l.sizeMb((maxAttachmentBytes / 1024 / 1024).toStringAsFixed(1));

/// The transparency log's strip (7.7b): a state rather than an alert, so it
/// has no dismiss — a conflict offers "send anyway" instead.
class _KtBanner extends StatelessWidget {
  final Color tone;
  final IconData icon;
  final String message;
  final String? action;
  final VoidCallback? onAction;
  const _KtBanner({
    required this.tone,
    required this.icon,
    required this.message,
    this.action,
    this.onAction,
  });

  @override
  Widget build(BuildContext context) {
    return Material(
      color: tone.withValues(alpha: 0.12),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(14, 10, 10, 10),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(icon, size: 18, color: tone),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                message,
                style: const TextStyle(fontSize: 12.5, height: 1.35),
              ),
            ),
            if (action != null) ...[
              const SizedBox(width: 6),
              TextButton(onPressed: onAction, child: Text(action!)),
            ],
          ],
        ),
      ),
    );
  }
}

/// A dismissible warning strip shown at the top of a chat when this contact's
/// device-list gossip (7.7a) turned up something the user should check.
class _DevlistBanner extends StatelessWidget {
  final String message;
  final VoidCallback onDismiss;
  const _DevlistBanner({required this.message, required this.onDismiss});

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return Material(
      color: context.z.warn.withValues(alpha: 0.12),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(14, 10, 6, 10),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(Icons.gpp_maybe, size: 18, color: context.z.warn),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                message,
                style: const TextStyle(fontSize: 12.5, height: 1.35),
              ),
            ),
            IconButton(
              icon: const Icon(Icons.close, size: 18),
              tooltip: l.dismiss,
              color: context.z.textSecondary,
              onPressed: onDismiss,
            ),
          ],
        ),
      ),
    );
  }
}
