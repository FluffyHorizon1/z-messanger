// 17.3 — the CONNECT tab: adding somebody you cannot stand next to.
//
// The other three tabs hand a code across a gap the user has already decided
// to trust: a QR between two screens, or a paste over a channel they picked.
// This one assumes the opposite. The invite travels over whatever the two
// people have — WhatsApp, SMS, a work chat — and the design answers that with
// three things: the invite is one-time, it is short-lived, and it ends in
// eight digits the two people compare out loud. Until those digits are
// compared, "somebody answered the invite" is all anyone knows.
//
// So most of what is tested here is about what the app says and what it
// refuses to do, not about cryptography — that is `protocol/`'s, and 17.1 and
// 17.2 have it.
//
// Criteria, each a test below:
//  1. generating an invite shows both renderings, and they are ONE secret —
//     a link and a code that can drift apart is a bug reported as "the code
//     doesn't work";
//  2. opening a https://www.zmessengers.com/i#… link routes into the ceremony,
//     and the fragment never leaves the device: no network is touched to
//     consume it, and no request is ever made to that host;
//  3. a pending invite survives the app being killed and still completes —
//     an invite sent at lunchtime may be opened at midnight;
//  4. confirming the digits marks the contact verified, and adding without
//     comparing lands it unverified AND says so on screen — and either way a
//     connect-added contact is not left showing as a pending request (0012);
//  5. a mismatch offers only "stop": no path from a failed comparison ends
//     with a contact, and the invite is spent so it cannot be retried into
//     the same attacker;
//  6. every new string is in both ARBs, with a description that names the
//     load-bearing clause;
//  7. the ceremony carries itself: with the app in front, neither person
//     presses anything and both reach the digits — until 2026-09-17 the only
//     thing that ran a round was the tab opening or "Check now", so two
//     people had to press it alternately, in the right order, four times;
//  8. two rounds asked for at once are one round: a second pump joins the
//     one in flight, because two steps on one run can pick two ephemerals,
//     the relay keeps one and the run the other, and the invite is spent on
//     a mismatch nobody produced;
//  9. a relay that cannot be reached is said so on the card, and the invite
//     is kept for the next try rather than read as "waiting for them";
// 10. a stored invite this build cannot read costs that invite alone: of
//     three, one whose peer revealed a code under an Ed25519 key of small
//     order (PROTOCOL §2.4), the other two load, and once another invite
//     is made the vault still holds all three, that one as it was — until
//     2026-10-28 one such record left none loaded, and the next save wrote
//     the shorter list over the vault's copy;
// 11. an app killed while its invite waits for the other side resumes
//     where the invite got to — the acceptor after posting its message 2,
//     the inviter after posting its message 3, or both, or the acceptor
//     while its pass is still running, at another pending invite's round —
//     and the two meet at one string: until 2026-10-28 a round that moved
//     the run without changing what the card shows was not written down, so
//     a side killed came back to the record from before it and waited for a
//     message the relay no longer held, and with both killed the acceptor
//     spent the invite at message 3; and until 2026-10-29 what a pass did
//     was written down once every pending invite's round had run, so a kill
//     during a later one's lost it all the same. And one whose link drops as
//     the acceptor posts message 2, or as the inviter posts message 3 —
//     before the relay has it, or after, its answer lost — goes on the
//     same, that message posted again as it was: until 2026-10-29 the run
//     moved past drawing it and nothing posted it again, so both cards said
//     "waiting" until the invite expired; and until then a round that threw
//     was written down only when its failure was new, so an inviter whose
//     round had dropped already came back after a restart to the record
//     before its message 3 and made another. And an app killed in the
//     middle of the round that posts its message 2 or 3, once the relay has
//     taken it and before the round is over, goes on from that message:
//     until 2026-10-29 nothing of a round reached the vault until it was
//     over, so the acceptor came back to the record from before it, drew a
//     second message 2, which the relay dropped for the first it held, and
//     spent the invite at message 3; and the inviter made a second message 3.
//     And one killed in the round that reaches the digits, after that round
//     has written the run down and before it writes what it returned, reads
//     back at the digits. And one whose vault refused every write of the
//     round that drew its message 2 or 3 — the write before the post, and
//     the one after the round threw, so the round ended before the post —
//     writes the run down before its next round posts that message, and
//     killed once the relay has it goes on from it: until 2026-10-29 that
//     post went out over the record from before the message was drawn, so
//     the acceptor came back to it, drew a second message 2 and spent the
//     invite at message 3, and the inviter made a second message 3;
// 12. a write the vault refuses ends neither the pass nor the polls: of two
//     pending invites, the second's round still runs in the pass in which
//     the first's writes were refused, and the pass is over without
//     throwing; and the first pass after resume meeting one leaves the
//     polls armed, so once the vault takes writes again both sides reach
//     the digits with nobody pressing anything. Until 2026-10-30 the
//     refused write after a round that threw left the pass there, before
//     the next invite's round and before the polls were armed: the first
//     pass after resume that met one stopped the polls for as long as the
//     app stayed in front;
// 13. no CONNECT screen shows an exception's text, in either language: a
//     write the vault refuses — the open's, and a round's on the card — a
//     relay that cannot be reached, a code that is not an invite, an
//     invite already open and an answer to the digits that fails in a way
//     nobody named each say so in a line of their own, in English and in
//     Spanish. Until 2026-10-31 the card said "Could not reach the relay"
//     and then the failure's own text, a write the vault refused among
//     them, and the tab and the comparison showed an action's exception as
//     it came;
// 14. a ConnectInvites disposed while a pass is in flight carries nothing
//     forward after it: the pass ends with the round it is in, arms no poll
//     and tells nobody, and a pump after it starts nothing. Until
//     2026-10-31 the pass went on to the next invite's round and armed the
//     polls as it ended, and they ran rounds for as long as the isolate
//     lived;
// 15. a discard the vault refuses leaves the invite as it was — on the
//     card, in memory and in the vault, carried forward — and says so in a
//     line of its own, in English and in Spanish; pressed again once the
//     vault takes writes, the invite goes from all three. Until 2026-10-31
//     the refusal went uncaught, the invite gone from memory and still in
//     the vault;
// 16. so does a stop to a group link's wait: refused by the vault, the wait
//     is still held, listed and in the vault, and the screen says so in a
//     line of its own, in both languages; stopped again, it goes. Until
//     2026-10-31 the refusal went uncaught, the wait gone from memory and
//     still in the vault;
// 17. a step the relay refuses — the other side's mailbox there full — is
//     said on the card as the relay's refusal, not as a relay that could
//     not be reached, in English and in Spanish, and once the relay takes
//     it nothing is said. Until 2026-10-31 the card said "Could not reach
//     the relay";
// 18. an invite made or opened on the tab while the vault refuses its
//     writes, and an invite said yes to then, is carried forward like any
//     other, with no other invite pending: a round as the press ends, and
//     the polls' after it; and once the vault takes writes, the ceremonies
//     reach their digits and every invite is in its vault. Until 2026-11-01
//     the write's refusal was thrown before the polls were armed, and the
//     tab's round after it was not run, so such an invite had no round
//     until the next resume, "Check now" or the tab opened again;
// 19. every refusal PROTOCOL §12.2 names, a code it does not name, an
//     error frame that names none and an authentication refused are each
//     the relay's refusal, read from the code the relay sent, and a link
//     lost is a relay that could not be reached. Until 2026-11-01 the
//     relay client's message was matched against the codes this build
//     knew, so a code it did not know, and an error frame that named none,
//     read as a relay that could not be reached;
// 20. a ConnectInvites put away while a write of its invites is out answers
//     as the vault did, and tells nobody after: an invite made, opened or
//     said yes to, discarded or stopped at a mismatch, with the vault
//     refusing the write and taking it. Until 2026-11-01 each told its
//     listeners after the write whether or not it had been put away, which
//     in a debug build is an assertion in place of the vault's answer.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';
import 'package:z_protocol/z_protocol.dart';
import 'package:zapp/core/chat_service.dart';
import 'package:zapp/core/models.dart';
import 'package:zapp/core/connect_invites.dart';
import 'package:zapp/core/transport.dart';
import 'package:zapp/core/vault.dart';
import 'package:zapp/l10n/app_localizations.dart';
import 'package:zapp/ui/connect_tab.dart';
import 'package:zapp/ui/theme.dart';

typedef Person = ({ChatService svc, Vault vault, ConnectInvites invites});

/// An `HttpOverrides` that lets nothing construct an HTTP client and counts the
/// attempts. Opening an invite parses a fragment the browser never sent to a
/// server; the point of criterion 2 is that consuming it touches no network at
/// all, so under this override the open must complete having created zero
/// clients. If a future edit adds an `HttpClient().getUrl(...)` to
/// `ConnectInvites.open` — leaking the fragment (the whole bearer secret) to
/// the landing host — the construction throws here and the test fails, where
/// before nothing watched (the 2026-09-14 review's finding 37).
class _NoNetwork extends HttpOverrides {
  int created = 0;
  @override
  HttpClient createHttpClient(SecurityContext? context) {
    created++;
    throw const SocketException('consuming an invite must touch no network');
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  // The widget binding replaces HttpClient with one that answers 400 to
  // everything, which would fail the relay's health probe below.
  HttpOverrides.global = null;

  late Process relay;
  late int port;
  final temps = <Directory>[];
  final live = <Person>[];

  // A link to the relay that drops once, where it is told to (criterion
  // 11): the connection carrying the post of the ceremony envelope [dropAt]
  // names is cut there — before the relay has it, or, when [relayTakes],
  // once the relay has taken it and before its answer is back. Every send
  // it carries is written down in [linkSends]. With [holdAt] instead, the
  // relay's answer to that post is held back and the connection left open,
  // and `taken` is completed with the means to cut it: the relay has the
  // message, and the app that posted it has not heard. With [refuseAt]
  // instead (criteria 17 and 19), that post never reaches the relay: it is
  // answered once with a refusal in the relay's words — its `code`, or none
  // when that is null, and the post's `id` when [named], as the five
  // refusals of an envelope carry it (§12.2) — and the relay's day and a
  // difficulty for `pow_required`. With [refuseAuth], the next
  // authentication is answered with that code instead (criterion 19).
  late HttpServer link;
  ({String id, bool relayTakes})? dropAt;
  ({String id, Completer<void Function()> taken})? holdAt;
  ({String id, String? code, bool named})? refuseAt;
  String? refuseAuth;
  final linkSends = <Map<String, Object?>>[];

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
    Map<String, Object?>? frame(dynamic d) {
      if (d is! String) return null;
      try {
        final j = jsonDecode(d);
        return j is Map ? j.cast<String, Object?>() : null;
      } catch (_) {
        return null;
      }
    }

    link = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    link.listen((req) async {
      final WebSocket down;
      try {
        down = await WebSocketTransformer.upgrade(req);
      } catch (_) {
        req.response.statusCode = HttpStatus.badRequest;
        await req.response.close();
        return;
      }
      // The Host header passed on, as a front passes it: the client signs
      // its authentication over the address it dialled (§12.1).
      final up = await WebSocket.connect(
        'ws://127.0.0.1:$port',
        headers: {'host': req.headers.value('host') ?? ''},
      );
      String? answerLost;
      var dead = false; // cut: nothing more goes either way
      void cut() {
        dead = true;
        unawaited(down.close());
        unawaited(up.close());
      }

      down.listen(
        (d) {
          if (dead) return;
          final f = frame(d);
          final drop = dropAt;
          final authRefused = refuseAuth;
          if (f != null && f['t'] == 'auth' && authRefused != null) {
            refuseAuth = null;
            down.add(jsonEncode({'t': 'error', 'code': authRefused}));
            return;
          }
          if (f != null && f['t'] == 'send') {
            linkSends.add(f);
            final refuse = refuseAt;
            if (refuse != null && f['id'] == refuse.id) {
              refuseAt = null;
              down.add(
                jsonEncode({
                  't': 'error',
                  if (refuse.code != null) 'code': refuse.code,
                  if (refuse.named) 'id': refuse.id,
                  if (refuse.code == 'pow_required') ...{
                    'bits': 16,
                    'day': 20393,
                  },
                }),
              );
              return;
            }
            if (drop != null && f['id'] == drop.id) {
              dropAt = null;
              if (!drop.relayTakes) {
                cut();
                return;
              }
              answerLost = drop.id;
            }
          }
          up.add(d);
        },
        onDone: () => up.close(),
        onError: (_) => up.close(),
      );
      up.listen(
        (d) {
          if (dead) return;
          final f = frame(d);
          if (answerLost != null &&
              f != null &&
              f['t'] == 'sent' &&
              f['id'] == answerLost) {
            answerLost = null;
            cut();
            return;
          }
          final hold = holdAt;
          if (hold != null &&
              f != null &&
              f['t'] == 'sent' &&
              f['id'] == hold.id) {
            holdAt = null;
            hold.taken.complete(cut);
            return;
          }
          down.add(d);
        },
        onDone: () => down.close(),
        onError: (_) => down.close(),
      );
    });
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
    for (final p in live) {
      p.invites.pause();
      await p.svc.transport.stop();
      await p.vault.db.close();
    }
    await link.close(force: true);
    relay.kill();
    for (final d in temps) {
      if (d.existsSync()) d.deleteSync(recursive: true);
    }
  });

  Future<Person> open(
    Directory dir,
    ZIdentity id,
    String name, {
    String? url,
    Duration? pollEvery,
  }) async {
    final vault = await Vault.open(rootOverride: dir);
    await vault.kvPut('identity', jsonEncode(id.toJson()));
    final transport = Transport(
      identity: id,
      serverUrl: url ?? 'ws://127.0.0.1:$port',
    );
    final svc = await ChatService.init(
      vault: vault,
      identity: id,
      displayName: name,
      transport: transport,
    );
    final person = (
      svc: svc,
      vault: vault,
      invites: ConnectInvites(
        svc,
        pollEvery: pollEvery ?? ConnectInvites.defaultPollEvery,
      ),
    );
    live.add(person);
    return person;
  }

  Future<Person> person(String name, {String? url, Duration? pollEvery}) async {
    final dir = await Directory.systemTemp.createTemp('z_ci_');
    temps.add(dir);
    return open(
      dir,
      await ZIdentity.generate(),
      name,
      url: url,
      pollEvery: pollEvery,
    );
  }

  /// The app being killed and relaunched: nothing in memory survives.
  Future<Person> restart(
    Person p,
    Directory dir,
    ZIdentity id,
    String name, {
    String? url,
  }) async {
    await p.svc.transport.stop();
    p.svc.dispose();
    await p.vault.db.close();
    live.remove(p);
    return open(dir, id, name, url: url);
  }

  /// [p]'s vault refusing every write of its invites until [allowWrites],
  /// as SQLite refuses a write it cannot make; nothing else in the vault is
  /// touched. (`s:` is the vault's prefix for a sealed key.)
  Future<void> refuseWrites(Person p) => p.vault.db.execute(
        'CREATE TEMP TRIGGER refuse_invites BEFORE INSERT ON kv '
        "WHEN NEW.k = 's:connect_invites' "
        "BEGIN SELECT RAISE(ABORT, 'database is locked'); END",
      );
  Future<void> allowWrites(Person p) =>
      p.vault.db.execute('DROP TRIGGER refuse_invites');

  /// Step both sides until the ceremony is done or we give up.
  Future<void> danceTo(Person a, Person b, {int rounds = 6}) async {
    for (var i = 0; i < rounds; i++) {
      await a.invites.pump();
      await b.invites.pump();
      final done = a.invites.invites.any((x) => x.sas != null) &&
          b.invites.invites.any((x) => x.sas != null);
      if (done) return;
    }
  }

  /// The tab, wired to a person, with no relay to reach. Everything below
  /// that is about what is on screen mounts through this.
  Widget tab(Person p, Widget child, {Locale? locale}) => MultiProvider(
        providers: [
          ChangeNotifierProvider<ChatService>.value(value: p.svc),
          ChangeNotifierProvider<ConnectInvites>.value(value: p.invites),
        ],
        child: MaterialApp(
          locale: locale,
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          theme: ZTheme.dark(),
          home: Scaffold(body: child),
        ),
      );

  /// Rebuild until [cond] holds, letting real work happen in between: a
  /// widget test's clock is fake and never advances a socket, a database or
  /// a key generation on its own, and the ARB-backed screens here do all
  /// three behind a single tap.
  /// The condition is checked against the WIDGET TREE, never against the
  /// model behind it: a model that has changed and a screen that has not is
  /// exactly the bug these tests exist to catch, and waiting on the model
  /// would hide it. `pumpAndSettle` is deliberately not used at the end —
  /// it advances the fake clock until nothing is scheduled, which runs a
  /// SnackBar's four seconds out and dismisses the message being asserted.
  Future<void> settleUntil(
    WidgetTester t,
    bool Function() cond, {
    Duration timeout = const Duration(seconds: 30),
  }) async {
    final deadline = DateTime.now().add(timeout);
    await t.pump(const Duration(milliseconds: 50));
    while (!cond() && DateTime.now().isBefore(deadline)) {
      await t.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 100)),
      );
      await t.pump(const Duration(milliseconds: 50));
    }
    await t.pump(const Duration(milliseconds: 350));
  }

  /// The tab runs a round behind every action, and no test here ends with
  /// one in flight. Each of [all]'s passes is joined — [ConnectInvites.pump]
  /// hands back the one running, or runs one, which here is over at once —
  /// and both clocks are let run until every one is over: the real one for
  /// the socket and the vault, the test's for any timer a round set. Until
  /// 2026-10-30 this slept a second and pumped 40 s of the test's clock.
  Future<void> drain(WidgetTester t, List<ConnectInvites> all) async {
    var open = all.length;
    final failures = <Object>[];
    for (final invites in all) {
      unawaited(
        invites.pump().then(
          (_) => open--,
          onError: (Object e) {
            failures.add(e);
            open--;
          },
        ),
      );
    }
    final deadline = DateTime.now().add(const Duration(seconds: 30));
    while (open > 0) {
      if (DateTime.now().isAfter(deadline)) {
        fail('a round the tab started was still in flight after 30 s');
      }
      await t.runAsync(
        () => Future<void>.delayed(const Duration(milliseconds: 20)),
      );
      await t.pump(const Duration(seconds: 1));
    }
    if (failures.isNotEmpty) fail('a round the tab started threw: $failures');
  }

  testWidgets(
    '1. an invite has two renderings and one secret',
    (t) async {
      // No relay for this one: making an invite and rendering it is local work,
      // and nothing here should need a network to happen.
      late Person alice;
      await t.runAsync(
        () async => alice = await person('Alice', url: 'ws://127.0.0.1:1'),
      );

      await t.pumpWidget(tab(alice, const ConnectTab()));
      await t.pumpAndSettle();
      expect(find.text('Create an invite'), findsOneWidget);
      expect(
        find.textContaining('Works once'),
        findsOneWidget,
        reason: 'the two limits are on screen before an invite is made',
      );
      expect(find.text('No invites waiting.'), findsOneWidget);

      await t.tap(find.text('Create an invite'));
      await settleUntil(
        t,
        () => find.byType(SelectableText).evaluate().isNotEmpty,
      );

      final invite = alice.invites.invites.single;
      // BOTH renderings are shown, and the screen says they are one invite.
      expect(
        find.byWidgetPredicate(
          (w) => w is SelectableText && w.data == invite.link,
        ),
        findsOneWidget,
        reason: 'the link is on screen',
      );
      expect(
        find.byWidgetPredicate(
          (w) => w is SelectableText && w.data == invite.code,
        ),
        findsOneWidget,
        reason: 'and so is the code',
      );
      expect(find.textContaining('the same invite'), findsOneWidget);

      // A link and a printed code, computed from the same ten bytes.
      expect(invite.link, startsWith('https://www.zmessengers.com/i#'));
      // An invite made now is version 2 (ADR 0024): its marker, then base32.
      expect(invite.code, matches(RegExp(r'^9[A-Z2-7-]{16,}$')));
      final fromLink = ConnectCode.fromLink(invite.link);
      final fromCode = ConnectCode.parse(invite.code);
      expect(fromLink, isNotNull);
      expect(b64(fromLink!.secret), b64(invite.run.code.secret));
      expect(
        b64(fromCode.secret),
        b64(invite.run.code.secret),
        reason: 'the two renderings are one invite, not two',
      );

      // And the app accepts either of them back.
      for (final rendering in [invite.link, invite.code]) {
        final parsed = ConnectInvites.parseInvite(rendering);
        expect(parsed, isNotNull);
        expect(b64(parsed!.secret), b64(invite.run.code.secret));
      }
      expect(ConnectInvites.parseInvite('not an invite'), isNull);
      await drain(t, [alice.invites]);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  test('2. an invite link is consumed entirely on the device', () async {
    // A service whose relay is a port nothing is listening on. If opening a
    // link needed the network — to resolve the URL, to fetch the page, to ask
    // anything of zmessengers.com — this could not work at all.
    final offline = await person('Offline', url: 'ws://127.0.0.1:1');
    final maker = await person('Maker');
    final invite = await maker.invites.create();

    // Consume the link with all network construction forbidden and counted, so
    // "no network is touched to consume it" is asserted, not merely asserted in
    // prose. `open` makes no request, so nothing is constructed.
    final net = _NoNetwork();
    final previous = HttpOverrides.current;
    HttpOverrides.global = net;
    final PendingInvite opened;
    try {
      opened = await offline.invites.open(invite.link);
    } finally {
      HttpOverrides.global = previous;
    }
    expect(
      net.created,
      0,
      reason: 'consuming the invite constructed no HTTP client — the '
          'fragment never left the device',
    );
    expect(
      b64(opened.run.code.secret),
      b64(invite.run.code.secret),
      reason: 'the code in the fragment is what the ceremony runs on',
    );
    expect(opened.mine, isFalse);
    expect(offline.invites.invites, contains(opened));

    // Nothing about the invite is addressed to the host in the link: the only
    // endpoint this ceremony will ever contact is the relay the app is
    // configured for.
    expect(offline.svc.transport.serverUrl, 'ws://127.0.0.1:1');
    expect(
      invite.link.contains(ConnectCode.parse(invite.code).text),
      isFalse,
      reason: 'the link carries the raw secret, not the printed rendering',
    );

    // A pump against the dead relay changes nothing and throws nothing: an
    // unreachable relay is not a fact about the invite.
    await offline.invites.pump();
    expect(offline.invites.invites.length, 1);
    expect(opened.sas, isNull);

    // The same invite cannot be opened twice on one device.
    await expectLater(
      offline.invites.open(invite.link),
      throwsA(isA<FormatException>()),
    );
  });

  test(
    '3. a pending invite survives the app being killed, and completes',
    () async {
      final dir = await Directory.systemTemp.createTemp('z_ci_restart_');
      temps.add(dir);
      final id = await ZIdentity.generate();
      var alice = await open(dir, id, 'Alice');
      final bob = await person('Bob');

      // Alice makes an invite over lunch and posts it.
      final invite = await alice.invites.create();
      final link = invite.link;
      await alice.invites.pump();

      // Her phone is killed. Everything in memory is gone.
      alice = await restart(alice, dir, id, 'Alice');
      await alice.invites.load();
      expect(
        alice.invites.invites,
        hasLength(1),
        reason: 'the invite was read back out of the vault',
      );
      expect(
        alice.invites.invites.single.link,
        link,
        reason: 'and it is the same invite, not a new one',
      );

      // Midnight. Bob opens the link and the ceremony finishes without Alice
      // touching anything — she was not even running when he started.
      await bob.invites.open(link);
      await danceTo(alice, bob);

      final aliceSide = alice.invites.invites.single;
      final bobSide = bob.invites.invites.single;
      expect(aliceSide.sas, isNotNull);
      expect(
        bobSide.sas,
        aliceSide.sas,
        reason: 'both screens show the same digits',
      );
      expect(aliceSide.sas, matches(RegExp(r'^\d{4} \d{4}$')));
      expect(aliceSide.peer?.displayName, 'Bob');
      expect(bobSide.peer?.displayName, 'Alice');
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test(
    '4. confirming marks the contact verified; not comparing says so',
    () async {
      final alice = await person('Alice');
      final bob = await person('Bob');
      final invite = await alice.invites.create();
      await bob.invites.open(invite.link);
      await danceTo(alice, bob);
      expect(alice.invites.invites.single.sas, isNotNull);

      // Alice read the digits and they matched.
      final added = await alice.invites.confirm(alice.invites.invites.single);
      expect(added.name, 'Bob');
      final contact = alice.svc.contacts[added.rid]!;
      expect(contact.verified, isTrue);
      expect(
        contact.verifiedSn,
        isNotNull,
        reason: 'a tick must never stand without the number behind it (13.3)',
      );
      expect(
        contact.verifiedSn,
        await alice.svc.safetyNumberWith(added.rid),
        reason: 'and it is the number this pair actually has, so every reader '
            'of verified_sn treats a connect-verified contact like a scanned one',
      );
      expect(alice.svc.verificationWith(added.rid), VerificationState.verified);
      // ADR 0012: the ceremony added both sides, so it is not a one-sided add —
      // the chat must not linger as "requested".
      expect(
        contact.requested,
        isFalse,
        reason: 'a connect-added contact is not a pending request',
      );
      // The invite is spent and gone from the list either way.
      expect(alice.invites.invites, isEmpty);

      // Bob did not compare anything: he added Alice and the app says the
      // contact is unverified rather than implying the ceremony verified it.
      final bobAdded = await bob.invites.defer(bob.invites.invites.single);
      final bobContact = bob.svc.contacts[bobAdded.rid]!;
      expect(bobContact.verified, isFalse);
      expect(bobContact.verifiedSn, isNull);
      expect(
        bob.svc.verificationWith(bobAdded.rid),
        VerificationState.unverified,
      );
      expect(
        bobContact.requested,
        isFalse,
        reason: 'unverified, but still not a pending request (ADR 0012)',
      );
      expect(bob.invites.invites, isEmpty);
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  testWidgets(
    '5. a mismatch offers only stop, and adds nothing',
    (t) async {
      late Person alice;
      late PendingInvite ready;
      // The ceremony is real sockets and real timers, and a widget test's fake
      // clock never advances them: it runs outside the fake zone.
      await t.runAsync(() async {
        alice = await person('Alice');
        final bob = await person('Bob');
        final invite = await alice.invites.create();
        await bob.invites.open(invite.link);
        await danceTo(alice, bob);
        ready = alice.invites.invites.single;
      });
      expect(ready.sas, isNotNull);

      // Pump it the way the CONNECT tab shows it — inside a scroll view
      // (connect_tab.dart wraps its body in one), so the panel's natural height
      // is not clipped to a bare 800x600 test viewport.
      await t.pumpWidget(
        tab(
          alice,
          SingleChildScrollView(child: ConnectConfirmPanel(invite: ready)),
        ),
      );
      await t.pumpAndSettle();

      // The digits are on screen, and so is the warning about what a mismatch
      // means — before the user has to decide anything.
      expect(find.text(ready.sas!), findsOneWidget);
      expect(
        find.textContaining('someone is relaying between you'),
        findsOneWidget,
      );
      expect(
        find.textContaining('Do not try the same invite again'),
        findsOneWidget,
      );

      // Exactly three ways out, and only one of them is a mismatch.
      expect(find.text('They match'), findsOneWidget);
      expect(find.text('We have not compared yet'), findsOneWidget);
      expect(find.text('They do not match'), findsOneWidget);
      // Criterion 4's on-screen half: what "not yet" costs is stated before the
      // user picks it, not discovered afterwards.
      expect(find.textContaining('this contact is unverified'), findsOneWidget);

      await t.tap(find.text('They do not match'));
      await settleUntil(
        t,
        () => find.textContaining('Nothing was added').evaluate().isNotEmpty,
      );

      // Nothing was added, and there is no second chance on this invite: a
      // retry would meet whoever produced the mismatch.
      expect(alice.svc.contacts, isEmpty);
      expect(alice.invites.invites, isEmpty);
      expect(
        find.text('They match'),
        findsNothing,
        reason: 'the panel is gone; there is no path back to adding',
      );
      expect(find.textContaining('Nothing was added'), findsOneWidget);
      await drain(t, [alice.invites]);
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test(
    '7. the ceremony carries itself: nobody presses anything',
    () async {
      // Both apps are in front, and neither person touches the tab again after
      // the first tap. Fast poll so the test is not a minute of waiting.
      const fast = Duration(milliseconds: 400);
      final alice = await person('Alice', pollEvery: fast);
      final bob = await person('Bob', pollEvery: fast);
      alice.invites.resume();
      bob.invites.resume();

      final invite = await alice.invites.create();
      await bob.invites.open(invite.link);

      // No pump() from here on. The two polls carry it: x1, x2, x3, x4. Five
      // rounds of a second and a half each on a quiet machine; the budget is
      // for the loaded CI runner, not for this one.
      //
      // Waited for is what is asserted below: each side at the digits AND the
      // round that reached them over, `confirm` what it returned. The digits
      // come first — the run's session is set inside the round, which then
      // writes the run down and acknowledges what it read before it returns
      // what the invite's progress is set from — so a wait for the digits
      // alone could end with a poll's round still in flight, its invite's
      // progress still `waiting`.
      PendingInvite? only(Person p) =>
          p.invites.invites.length == 1 ? p.invites.invites.single : null;
      bool there(PendingInvite? i) =>
          i != null && i.sas != null && i.progress == ConnectProgress.confirm;
      String state(PendingInvite? i) => i == null
          ? 'no single invite'
          : '${i.progress.name}, digits ${i.sas ?? 'none'}, '
              'failure ${i.lastFailure ?? 'none'}';
      final deadline = DateTime.now().add(const Duration(seconds: 120));
      while (!(there(only(alice)) && there(only(bob)))) {
        if (DateTime.now().isAfter(deadline)) {
          fail(
            'the polls never brought both sides to the digits with their '
            'rounds over: inviter ${state(only(alice))}; acceptor '
            '${state(only(bob))}',
          );
        }
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      alice.invites.pause();
      bob.invites.pause();
      // A pass still in flight — the one that set the progress may still be
      // writing it to the vault — joined, so nothing of either app's is left
      // running.
      await Future.wait([alice.invites.pump(), bob.invites.pump()]);

      final a = alice.invites.invites.single, b = bob.invites.invites.single;
      expect(
        a.sas,
        isNotNull,
        reason: 'the inviter reached the digits unaided',
      );
      expect(b.sas, a.sas, reason: 'and so did the acceptor, the same digits');
      expect(a.lastFailure, isNull);
      expect(b.lastFailure, isNull);
      expect(a.progress, ConnectProgress.confirm);
      expect(b.progress, ConnectProgress.confirm);
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test(
    '8. two rounds asked for at once are one round',
    () async {
      final alice = await person('Alice');
      final bob = await person('Bob');
      final invite = await alice.invites.create();
      await alice.invites.pump(); // x1 is in Bob's mailbox
      await bob.invites.open(invite.link);

      // The poll and the button, in the same instant: the second call is the
      // first call's future, not a second step on the same run.
      final one = bob.invites.pump();
      final two = bob.invites.pump();
      expect(
        identical(one, two),
        isTrue,
        reason: 'a pump asked for while one is in flight joins it',
      );
      await Future.wait([one, two]);
      // And a pump asked for AFTER it finished is a new one.
      final three = bob.invites.pump();
      expect(identical(three, one), isFalse);
      await three;

      await danceTo(alice, bob);
      final a = alice.invites.invites.single, b = bob.invites.invites.single;
      expect(
        b.progress,
        isNot(ConnectProgress.aborted),
        reason: 'one ephemeral was chosen, so the reveal opened',
      );
      expect(a.sas, isNotNull);
      expect(b.sas, a.sas);
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  testWidgets(
    '9. a relay that cannot be reached is said so, and the invite kept',
    (t) async {
      late Person alice;
      await t.runAsync(
        () async => alice = await person('Alice', url: 'ws://127.0.0.1:1'),
      );
      await t.pumpWidget(tab(alice, const ConnectTab()));
      await t.pumpAndSettle();

      await t.tap(find.text('Create an invite'));
      // The tab pumps behind the tap; the socket is refused at once.
      await settleUntil(
        t,
        () => find.textContaining('keep trying').evaluate().isNotEmpty,
      );

      final invite = alice.invites.invites.single;
      expect(
        invite.lastFailure,
        isNotNull,
        reason: 'the refusal was recorded rather than swallowed',
      );
      expect(
        invite.progress,
        ConnectProgress.waiting,
        reason: 'and it is not a fact about the invite, which is kept',
      );
      expect(
        find.textContaining('Could not reach the relay'),
        findsOneWidget,
        reason: 'the card says why, not only "waiting for them"',
      );
      expect(
        find.text('Waiting for them to open it'),
        findsOneWidget,
        reason: 'the state line is still the state, not the failure',
      );
      // The invite is still on offer: a refused round is not an expired token.
      expect(
        find.byWidgetPredicate(
          (w) => w is SelectableText && w.data == invite.link,
        ),
        findsOneWidget,
      );
      await drain(t, [alice.invites]);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  test('6. every new string is in both locales, with a description', () async {
    final root = Directory.current.path;
    final en = jsonDecode(File('$root/lib/l10n/app_en.arb').readAsStringSync())
        as Map<String, Object?>;
    final es = jsonDecode(File('$root/lib/l10n/app_es.arb').readAsStringSync())
        as Map<String, Object?>;
    final keys = en.keys
        .where((k) => k.startsWith('connect') || k == 'addConnect')
        .toList();
    expect(
      keys.length,
      greaterThanOrEqualTo(30),
      reason: 'the CONNECT tab has strings and they are all in the ARB',
    );

    for (final k in keys) {
      final meta = en['@$k'];
      expect(meta, isA<Map>(), reason: '$k has no metadata');
      final description = (meta as Map)['description'] as String?;
      expect(description, isNotNull, reason: '$k has no description');
      expect(
        description!.length,
        greaterThan(20),
        reason: '$k: a translator cannot render a string from four words',
      );
      expect(es[k], isNotNull, reason: '$k is missing from Spanish');
      expect(
        (es[k] as String).trim(),
        isNotEmpty,
        reason: '$k is empty in Spanish',
      );
      expect(
        es[k],
        isNot(en[k]),
        reason: '$k was copied through rather than translated',
      );
    }

    // The clauses that carry the security meaning are named as load-bearing,
    // so a translator knows which words cannot be smoothed away (15.4).
    final flagged = keys
        .where(
          (k) => ((en['@$k'] as Map)['description'] as String).contains(
            'load-bearing',
          ),
        )
        .toList();
    expect(
      flagged.length,
      greaterThanOrEqualTo(4),
      reason: 'the security wording is marked, not left to be guessed',
    );

    // And the Spanish carries them: the one-time rule, the unverified state
    // and the do-not-retry instruction all survive the translation.
    expect(es['connectOneTime'] as String, contains('una sola vez'));
    expect(es['connectAddedUnverified'] as String, contains('sin verificar'));
    expect(es['connectMismatchWarning'] as String, contains('No vuelvas'));
  });

  test(
      '10. a stored invite this build cannot read costs that invite alone, '
      'and is written back as it was', () async {
    final dir = await Directory.systemTemp.createTemp('z_ci_unread_');
    temps.add(dir);
    final id = await ZIdentity.generate();
    var alice = await open(dir, id, 'Alice');
    for (var i = 0; i < 3; i++) {
      await alice.invites.create();
    }
    Future<List<Map<String, Object?>>> stored() async => [
          for (final r
              in jsonDecode((await alice.vault.kvGet('connect_invites'))!)
                  as List)
            (r as Map).cast<String, Object?>(),
        ];
    final three = await stored();
    expect(three, hasLength(3));

    // The second as a build from before 2026-10-28 kept it once its peer
    // had revealed a code under the Ed25519 point of order 2, "signed" with
    // R the identity and S = 0: that build's verifier took the code, and
    // this one's refuses it.
    final peer = ContactBundle(
      edPub: Uint8List.fromList([
        0xec,
        for (var i = 0; i < 30; i++) 0xff,
        0x7f,
      ]),
      xPub: (await ZIdentity.generate()).xPub,
      bindingSig: Uint8List(64)..[0] = 1,
      displayName: 'Mallory',
    ).encode();
    final unread = {
      ...three[1],
      'run': {
        ...(three[1]['run'] as Map).cast<String, Object?>(),
        'session': {
          'key': b64(randomBytes(32)),
          'sas': '1234 5678',
          'peer': peer,
        },
      },
    };
    await alice.vault.kvPut(
      'connect_invites',
      jsonEncode([three[0], unread, three[2]]),
    );

    alice = await restart(alice, dir, id, 'Alice');
    await alice.invites.load();
    expect(
      alice.invites.invites.map((i) => i.id),
      [three[0]['id'], three[2]['id']],
      reason: 'the two that parse are read, and only they',
    );

    final made = await alice.invites.create();
    final kept = await stored();
    expect(
      kept.map((r) => r['id']),
      unorderedEquals([for (final r in three) r['id'], made.id]),
      reason: 'the vault still holds all three, and the one just made',
    );
    expect(
      kept.singleWhere((r) => r['id'] == unread['id']),
      equals(unread),
      reason: 'the one that does not parse, as it was',
    );
  }, timeout: const Timeout(Duration(minutes: 2)));

  test(
      '11. an app killed while its invite waits for the other side resumes '
      'where the invite got to', () async {
    // One invite for each way of being killed. Where it ended: both sides
    // at one string, or what each side's card was left at. [midPass]: the
    // acceptor is killed during its pass rather than after it — once this
    // invite's round has run, before the round of another invite it holds,
    // each at least a poll (ConnectRun.step's 1.5 s).
    Future<String> killed({
      required bool acceptor,
      required bool inviter,
      bool midPass = false,
    }) async {
      final aDir = await Directory.systemTemp.createTemp('z_ci_wait_a_');
      final bDir = await Directory.systemTemp.createTemp('z_ci_wait_b_');
      temps
        ..add(aDir)
        ..add(bDir);
      final aId = await ZIdentity.generate(), bId = await ZIdentity.generate();
      var alice = await open(aDir, aId, 'Alice');
      var bob = await open(bDir, bId, 'Bob');

      final invite = await alice.invites.create();
      await alice.invites.pump(); // message 1 waits for Bob
      final mine = await bob.invites.open(invite.link);
      // Bob's round reads message 1 and posts message 2: the ephemeral his
      // commitment covers is drawn now, and message 1 is acknowledged away.
      // Nothing on his card changes — it was waiting, and waits.
      if (midPass) {
        // Bob holds another invite, opened after this one — Carol's, which
        // she has not posted yet — so its round comes next in his pass. The
        // app is killed there, and nothing more of that pass runs.
        final carol = await person('Carol');
        await bob.invites.open((await carol.invites.create()).link);
        final there = Completer<void>(), killedThere = Completer<void>();
        bob.invites.debugBeforeRound = (i) async {
          if (i.id == mine.id) return;
          there.complete();
          await killedThere.future;
          throw StateError('the app was killed');
        };
        final pass = bob.invites.pump();
        await there.future;
        expect(mine.progress, ConnectProgress.waiting);
        bob = await restart(bob, bDir, bId, 'Bob');
        killedThere.complete();
        await expectLater(pass, throwsStateError);
        await bob.invites.load();
      } else {
        await bob.invites.pump();
        expect(bob.invites.invites.single.progress, ConnectProgress.waiting);
        if (acceptor) {
          bob = await restart(bob, bDir, bId, 'Bob');
          await bob.invites.load();
        }
      }
      // Alice's round reads message 2 and posts message 3: the reply it
      // answers is taken in now, and acknowledged away. Her card waits too.
      await alice.invites.pump();
      expect(alice.invites.invites.single.progress, ConnectProgress.waiting);
      if (inviter) {
        alice = await restart(alice, aDir, aId, 'Alice');
        await alice.invites.load();
      }

      await danceTo(bob, alice);
      final a = alice.invites.invites.single;
      final b = bob.invites.invites.singleWhere((i) => i.id == mine.id);
      if (a.sas != null && a.sas == b.sas) return 'one string';
      final why = b.run.abortReason;
      return 'acceptor ${b.progress.name}${why == null ? '' : ' ($why)'}, '
          'inviter ${a.progress.name}';
    }

    // One invite for each way its link drops, both people through [link]:
    // as Bob, the acceptor, posts message 2 ([at] z-connect-c2), or as
    // Alice, the inviter, posts message 3 (z-connect-c3) — before the relay
    // has it, or, when [relayTakes], after, with only its answer lost.
    // [again]: Alice's round before that one dropped too, at message 1, so
    // her card already said what the dropped round says; [kill]: her app is
    // killed after the round that dropped. Where it ended, as for [killed],
    // and how many different messages went under the id that dropped.
    Future<String> dropped(
      String at, {
      bool relayTakes = false,
      bool again = false,
      bool kill = false,
    }) async {
      final via = 'ws://127.0.0.1:${link.port}';
      final aDir = await Directory.systemTemp.createTemp('z_ci_drop_a_');
      temps.add(aDir);
      final aId = await ZIdentity.generate();
      var alice = await open(aDir, aId, 'Alice', url: via);
      final bob = await person('Bob', url: via);
      linkSends.clear();

      final invite = await alice.invites.create();
      await alice.invites.pump(); // message 1 waits for Bob
      if (again) {
        dropAt = (id: 'z-connect-c1', relayTakes: false);
        await alice.invites.pump(); // and is posted again, and that drops
        expect(alice.invites.invites.single.lastFailure, isNotNull);
      }
      final mine = await bob.invites.open(invite.link);
      if (at == 'z-connect-c2') dropAt = (id: at, relayTakes: relayTakes);
      await bob.invites.pump();
      if (at == 'z-connect-c3') {
        dropAt = (id: at, relayTakes: relayTakes);
        await alice.invites.pump();
      }
      expect(dropAt, isNull, reason: 'the link dropped at $at');
      final dropping =
          at == 'z-connect-c2' ? mine : alice.invites.invites.single;
      expect(
        dropping.lastFailure,
        isNotNull,
        reason: 'the card says the round did not get through',
      );
      expect(dropping.progress, ConnectProgress.waiting);
      if (kill) {
        alice = await restart(alice, aDir, aId, 'Alice', url: via);
        await alice.invites.load();
      }

      await danceTo(bob, alice);
      final a = alice.invites.invites.single;
      final b = bob.invites.invites.single;
      final ended = a.sas != null && a.sas == b.sas
          ? 'one string'
          : 'acceptor ${b.progress.name}, inviter ${a.progress.name}';
      final drawn = {
        for (final f in linkSends)
          if (f['id'] == at) f['payload'],
      }.length;
      return drawn == 1 ? ended : '$ended, $at drawn $drawn times';
    }

    // One invite for each side killed in the middle of the round that
    // posts its message — Bob's message 2 ([at] z-connect-c2), Alice's
    // message 3 (z-connect-c3) — once the relay has taken it and before the
    // round is over: [link] holds the relay's answer back while the app is
    // killed, so nothing the round would have done after the post happens.
    // Where it ended, and how many different messages went under that id.
    Future<String> killedMidRound(String at) async {
      final via = 'ws://127.0.0.1:${link.port}';
      final aDir = await Directory.systemTemp.createTemp('z_ci_mid_a_');
      final bDir = await Directory.systemTemp.createTemp('z_ci_mid_b_');
      temps
        ..add(aDir)
        ..add(bDir);
      final aId = await ZIdentity.generate(), bId = await ZIdentity.generate();
      var alice = await open(aDir, aId, 'Alice', url: via);
      var bob = await open(bDir, bId, 'Bob', url: via);
      linkSends.clear();

      final invite = await alice.invites.create();
      await alice.invites.pump(); // message 1 waits for Bob
      await bob.invites.open(invite.link);
      final acceptorDies = at == 'z-connect-c2';
      if (!acceptorDies) await bob.invites.pump(); // message 2 waits too
      final taken = Completer<void Function()>();
      holdAt = (id: at, taken: taken);
      final round = (acceptorDies ? bob : alice).invites.pump();
      final cut = await taken.future.timeout(const Duration(seconds: 30));
      if (acceptorDies) {
        bob = await restart(bob, bDir, bId, 'Bob', url: via);
        await bob.invites.load();
      } else {
        alice = await restart(alice, aDir, aId, 'Alice', url: via);
        await alice.invites.load();
      }
      // The killed app's connection goes with it, and what was left of its
      // round finds its vault closed.
      cut();
      await round.then((_) {}, onError: (Object _) {});

      await danceTo(bob, alice);
      final a = alice.invites.invites.single;
      final b = bob.invites.invites.single;
      final why = b.run.abortReason;
      final ended = a.sas != null && a.sas == b.sas
          ? 'one string'
          : 'acceptor ${b.progress.name}${why == null ? '' : ' ($why)'}, '
              'inviter ${a.progress.name}';
      final drawn = {
        for (final f in linkSends)
          if (f['id'] == at) f['payload'],
      }.length;
      return drawn == 1 ? ended : '$ended, $at drawn $drawn times';
    }

    // One invite for each side whose vault refuses every write of the round
    // that draws its message — Bob's message 2 ([at] z-connect-c2), Alice's
    // message 3 (z-connect-c3): the write before the post, and the one after
    // the round threw — so that round ends before the post, nothing of it
    // written down. The next round posts the message, and the app is killed
    // with the relay holding it, before that round is over ([link] holds the
    // relay's answer back). Where it ended, and how many different messages
    // went under that id.
    Future<String> vaultRefused(String at) async {
      final via = 'ws://127.0.0.1:${link.port}';
      final aDir = await Directory.systemTemp.createTemp('z_ci_refused_a_');
      final bDir = await Directory.systemTemp.createTemp('z_ci_refused_b_');
      temps
        ..add(aDir)
        ..add(bDir);
      final aId = await ZIdentity.generate(), bId = await ZIdentity.generate();
      var alice = await open(aDir, aId, 'Alice', url: via);
      var bob = await open(bDir, bId, 'Bob', url: via);
      linkSends.clear();

      final invite = await alice.invites.create();
      await alice.invites.pump(); // message 1 waits for Bob
      await bob.invites.open(invite.link);
      final acceptorRefused = at == 'z-connect-c2';
      if (!acceptorRefused) await bob.invites.pump(); // message 2 waits too
      final refusing = acceptorRefused ? bob : alice;
      await refuseWrites(refusing);
      await refusing.invites.pump();
      await allowWrites(refusing);
      expect(
        refusing.invites.invites.single.lastFailure,
        ConnectFailure.vault,
        reason: 'the write before the post was refused, and ended the round',
      );
      expect(
        linkSends.where((f) => f['id'] == at),
        isEmpty,
        reason: 'before the post',
      );
      final taken = Completer<void Function()>();
      holdAt = (id: at, taken: taken);
      final round = refusing.invites.pump();
      final cut = await taken.future.timeout(const Duration(seconds: 30));
      if (acceptorRefused) {
        bob = await restart(bob, bDir, bId, 'Bob', url: via);
        await bob.invites.load();
      } else {
        alice = await restart(alice, aDir, aId, 'Alice', url: via);
        await alice.invites.load();
      }
      cut();
      await round.then((_) {}, onError: (Object _) {});

      await danceTo(bob, alice);
      final a = alice.invites.invites.single;
      final b = bob.invites.invites.single;
      final why = b.run.abortReason;
      final ended = a.sas != null && a.sas == b.sas
          ? 'one string'
          : 'acceptor ${b.progress.name}${why == null ? '' : ' ($why)'}, '
              'inviter ${a.progress.name}';
      final drawn = {
        for (final f in linkSends)
          if (f['id'] == at) f['payload'],
      }.length;
      return drawn == 1 ? ended : '$ended, $at drawn $drawn times';
    }

    // Killed in the round that reached the digits once that round had
    // written the run down, before acknowledging what it read, and before
    // it wrote what the round returned: the vault holds the run with its
    // session beside the progress from before the round. It reads back at
    // the digits.
    Future<String> killedAtTheDigits() async {
      final bDir = await Directory.systemTemp.createTemp('z_ci_digits_b_');
      temps.add(bDir);
      final bId = await ZIdentity.generate();
      final alice = await person('Alice');
      var bob = await open(bDir, bId, 'Bob');
      final invite = await alice.invites.create();
      await alice.invites.pump(); // message 1 waits for Bob
      await bob.invites.open(invite.link);
      await danceTo(bob, alice);
      final stored = [
        for (final r
            in jsonDecode((await bob.vault.kvGet('connect_invites'))!) as List)
          (r as Map).cast<String, Object?>(),
      ];
      expect(stored.single['progress'], 'confirm');
      await bob.vault.kvPut(
        'connect_invites',
        jsonEncode([
          ...stored.map((r) => {...r, 'progress': 'waiting'}),
        ]),
      );
      bob = await restart(bob, bDir, bId, 'Bob');
      await bob.invites.load();
      final a = alice.invites.invites.single;
      final b = bob.invites.invites.single;
      return b.sas != null &&
              b.sas == a.sas &&
              b.progress == ConnectProgress.confirm
          ? 'one string'
          : 'acceptor ${b.progress.name}, its digits '
              '${b.sas == null ? 'gone' : 'kept'}';
    }

    expect(
      [
        await killed(acceptor: true, inviter: false),
        await killed(acceptor: false, inviter: true),
        await killed(acceptor: true, inviter: true),
        await killed(acceptor: true, inviter: false, midPass: true),
        await dropped('z-connect-c2'),
        await dropped('z-connect-c3'),
        await dropped('z-connect-c3', again: true, kill: true),
        await dropped('z-connect-c2', relayTakes: true),
        await killedMidRound('z-connect-c2'),
        await killedMidRound('z-connect-c3'),
        await killedAtTheDigits(),
        await vaultRefused('z-connect-c2'),
        await vaultRefused('z-connect-c3'),
      ],
      [for (var i = 0; i < 13; i++) 'one string'],
      reason: 'the acceptor killed after its message 2, the inviter after '
          'its message 3, both, and the acceptor while its pass was still '
          "at another invite's round; the link dropped as message 2 was "
          'posted, as message 3 was, as message 3 was after a round that '
          'dropped already and with the app killed after, and as message 2 '
          'was with the relay holding it; and the acceptor killed after '
          'the relay took its message 2, the inviter after it took its '
          'message 3, each before its round was over, and the acceptor in '
          'the round that reached the digits, after it was written down '
          'and before what it returned was; and the acceptor killed after '
          'the relay took its message 2, the inviter after it took its '
          'message 3, each posted by the round after one whose every write '
          'the vault refused, which ended before its post',
    );
  }, timeout: const Timeout(Duration(minutes: 8)));

  test(
    '12. a write the vault refuses ends neither the pass nor the polls',
    () async {
      final ended = <String>[];

      // Bob holds two invites, each with its message 1 waiting, and his vault
      // refuses every write of the invites: the first invite's round draws
      // its message 2, and the write before the post is refused, then the
      // write after the round threw. The pass goes on to the second invite's
      // round all the same, and is over without throwing.
      {
        final alice = await person('Alice'), carol = await person('Carol');
        final bob = await person('Bob');
        final fromAlice = await alice.invites.create();
        await alice.invites.pump();
        final fromCarol = await carol.invites.create();
        await carol.invites.pump();
        await bob.invites.open(fromAlice.link);
        await bob.invites.open(fromCarol.link);
        final rounds = <String>[];
        bob.invites.debugBeforeRound = (i) async =>
            rounds.add(i.code == fromAlice.code ? "Alice's" : "Carol's");
        await refuseWrites(bob);
        Object? thrown;
        try {
          await bob.invites.pump();
        } catch (e) {
          thrown = e;
        }
        await allowWrites(bob);
        ended.add(
          'rounds: $rounds; the pass '
          '${thrown == null ? 'over' : 'threw'}; cards: ${[
            for (final i in bob.invites.invites)
              i.lastFailure == ConnectFailure.vault
                  ? 'refused'
                  : '${i.lastFailure?.name}'
          ]}',
        );
      }

      // Both apps in front, their polls running. Bob's vault refuses the
      // first pass after resume, which has his message 2 to write down; once
      // his card says so the vault takes writes again, and nobody presses
      // anything. The polls carry both sides to the digits.
      {
        Future<String> polls() async {
          const fast = Duration(milliseconds: 400);
          final alice = await person('Alice', pollEvery: fast);
          final bob = await person('Bob', pollEvery: fast);
          final invite = await alice.invites.create();
          await alice.invites.pump(); // message 1 waits for Bob
          await bob.invites.open(invite.link);
          await refuseWrites(bob);
          alice.invites.resume();
          bob.invites.resume();
          final refused = DateTime.now().add(const Duration(seconds: 60));
          while (bob.invites.invites.single.lastFailure == null) {
            if (DateTime.now().isAfter(refused)) {
              return "Bob's card never said the refusal";
            }
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
          await allowWrites(bob);
          bool there(Person p) =>
              p.invites.invites.single.progress == ConnectProgress.confirm;
          final deadline = DateTime.now().add(const Duration(seconds: 90));
          while (!(there(alice) && there(bob)) &&
              DateTime.now().isBefore(deadline)) {
            await Future<void>.delayed(const Duration(milliseconds: 100));
          }
          alice.invites.pause();
          bob.invites.pause();
          await Future.wait([alice.invites.pump(), bob.invites.pump()]);
          final a = alice.invites.invites.single,
              b = bob.invites.invites.single;
          return there(alice) && there(bob) && a.sas == b.sas
              ? 'both at the digits'
              : 'Alice ${a.progress.name}, Bob ${b.progress.name}';
        }

        // What the polls threw that nobody caught: a pass a timer started
        // has nobody to throw to.
        final errors = <String>[];
        final over = Completer<String>();
        runZonedGuarded(
          () => polls().then(
            over.complete,
            onError: (Object e) => over.complete('the case threw: $e'),
          ),
          (e, _) => errors.add('$e'),
        );
        ended.add(
          '${await over.future}; uncaught errors from the polls: '
          '${errors.length}',
        );
      }

      expect(ended, [
        "rounds: [Alice's, Carol's]; the pass over; cards: [refused, refused]",
        'both at the digits; uncaught errors from the polls: 0',
      ]);
    },
    timeout: const Timeout(Duration(minutes: 4)),
  );

  testWidgets(
    '13. no CONNECT screen shows an exception\'s text, in either language',
    (t) async {
      await t.binding.setSurfaceSize(const Size(800, 2400));
      addTearDown(() => t.binding.setSurfaceSize(null));
      final root = Directory.current.path;
      // An exception's own words: its type, or what dart:io, SQLite and the
      // service put in one — what these screens showed until 2026-10-31.
      final leak = RegExp(
        'Exception|Bad state|errno|sqlite_error|OS Error|'
        'that is not a Z invite|that invite is already open|'
        'stopped after the add',
      );
      final seen = <String>[];
      const failures = [
        ('a write the vault refused, opening', 'connectSaveFailed'),
        ('a write the vault refused, in a round', 'connectFailedVault'),
        ('not an invite', 'connectNotAnInvite'),
        ('an invite already open', 'connectAlreadyOpen'),
        ('a relay that cannot be reached', 'connectFailedRelay'),
        ('an answer that failed otherwise', 'connectActionFailed'),
      ];

      for (final lang in const ['en', 'es']) {
        final locale = Locale(lang);
        final l = lookupAppLocalizations(locale);
        // The line each failure is said in, from the ARB the screens read.
        final arb =
            jsonDecode(File('$root/lib/l10n/app_$lang.arb').readAsStringSync())
                as Map<String, Object?>;
        // What the person reads: every Text and SelectableText on the screen.
        List<String> texts() => [
              for (final w in t.widgetList<Text>(find.byType(Text)))
                w.data ?? w.textSpan?.toPlainText() ?? '',
              for (final w in t.widgetList<SelectableText>(
                find.byType(SelectableText),
              ))
                w.data ?? w.textSpan?.toPlainText() ?? '',
            ];
        void said(int n) {
          final (what, key) = failures[n];
          final own = arb[key] as String?;
          final shown = own != null && find.text(own).evaluate().isNotEmpty;
          final leaked = texts().where(leak.hasMatch).toList();
          seen.add(
            '$lang, $what: ${shown ? 'its own line' : 'not its line'}; '
            'exception text: ${leaked.isEmpty ? 'none' : leaked.first}',
          );
        }

        // A press, and the screen let run until its button takes presses
        // again: the action behind it over.
        bool idle(String label) => (t.widget(
              find
                  .ancestor(
                    of: find.text(label),
                    matching: find.byWidgetPredicate(
                      (w) => w is ButtonStyleButton,
                    ),
                  )
                  .first,
            ) as ButtonStyleButton)
                .enabled;
        Future<void> press(String label) async {
          await t.tap(find.text(label));
          await t.pump();
          await settleUntil(t, () => idle(label));
        }

        late Person alice, bob, dee;
        late String link;
        await t.runAsync(() async {
          alice = await person('Alice$lang');
          bob = await person('Bob$lang');
          dee = await person('Dee$lang', url: 'ws://127.0.0.1:1');
          final invite = await alice.invites.create();
          await alice.invites.pump(); // message 1 waits for Bob
          link = invite.link;
        });

        // Bob's vault refuses every write of the invites: his open's, and
        // then his round's, which draws his message 2.
        await t.pumpWidget(tab(bob, const ConnectTab(), locale: locale));
        await t.pump();
        await t.runAsync(() => refuseWrites(bob));
        await t.enterText(find.byType(TextField), link);
        await press(l.connectOpen);
        said(0);
        // The tab runs his invite's round after the open, as after any open
        // (criterion 18), on this test's clock; this is the next.
        await drain(t, [bob.invites]);
        await t.pump();
        said(1);
        await t.runAsync(() => allowWrites(bob));
        // A code that is not an invite, and the invite he has open already.
        await t.enterText(find.byType(TextField), 'not an invite');
        await press(l.connectOpen);
        said(2);
        await t.enterText(find.byType(TextField), link);
        await press(l.connectOpen);
        said(3);

        // Dee's relay is a port nothing listens on.
        await t.pumpWidget(tab(dee, const ConnectTab(), locale: locale));
        await t.pump();
        await press(l.connectCreate);
        await t.runAsync(() => dee.invites.pump());
        await t.pump();
        said(4);

        // At the digits, Alice's answer fails after the add, as nothing
        // names (the seam that stops it there).
        // Bob's run has had its rounds on this test's clock, and has them
        // there to the digits.
        bool atDigits(Person p) =>
            p.invites.invites.every((x) => x.sas != null);
        for (var i = 0; i < 8 && !(atDigits(alice) && atDigits(bob)); i++) {
          await drain(t, [alice.invites, bob.invites]);
        }
        final ready = alice.invites.invites.single;
        await t.pumpWidget(
          tab(
            alice,
            SingleChildScrollView(child: ConnectConfirmPanel(invite: ready)),
            locale: locale,
          ),
        );
        await t.pump();
        // The press's own work runs on this test's clock, which no socket
        // should be opened under: Alice's link is down while it runs, as in
        // group_invite_link_test.
        await t.runAsync(() => alice.svc.transport.stop());
        alice.invites.debugStopAfterAdd = true;
        await press(l.connectMatch);
        said(5);
        alice.invites.debugStopAfterAdd = false;
        await t.pump(const Duration(seconds: 5)); // the snackbar's time
        await t.pumpWidget(const SizedBox());
        await drain(t, [alice.invites, bob.invites, dee.invites]);
      }

      expect(seen, [
        for (final lang in const ['en', 'es'])
          for (final (what, _) in failures)
            '$lang, $what: its own line; exception text: none',
      ]);
    },
    timeout: const Timeout(Duration(minutes: 4)),
  );

  test(
      '14. a ConnectInvites disposed with a pass in flight carries nothing '
      'forward after it', () async {
    const poll = Duration(milliseconds: 1234);
    final alice = await person('Alice');
    final bob = await person('Bob', pollEvery: poll);
    // Bob's own invite first, whose round changes nothing it writes down;
    // then Alice's, her message 1 waiting, whose round draws his message 2
    // and is written down and told.
    await bob.invites.create();
    final fromAlice = await alice.invites.create();
    await alice.invites.pump();
    await bob.invites.open(fromAlice.link);

    var rounds = 0;
    final hold = Completer<void>();
    bob.invites.debugBeforeRound = (_) async {
      rounds++;
      if (rounds == 1) await hold.future;
    };
    // The polls a pass arms once it is over, counted from dispose() on: the
    // pass runs in this zone, and the timer of [poll]'s period is theirs.
    var disposed = false;
    var armed = 0;
    final zone = Zone.current.fork(
      specification: ZoneSpecification(
        createPeriodicTimer: (self, parent, z, period, f) {
          if (disposed && period == poll) armed++;
          return parent.createPeriodicTimer(z, period, f);
        },
      ),
    );
    zone.run(bob.invites.resume); // the first pass, held in its first round
    final until = DateTime.now().add(const Duration(seconds: 30));
    while (rounds == 0) {
      if (DateTime.now().isAfter(until)) fail('the pass reached no round');
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    final pass = bob.invites.pump(); // that pass, joined
    disposed = true;
    bob.invites.dispose();
    hold.complete();
    String ended;
    try {
      await pass;
      ended = 'over';
    } catch (e) {
      ended = 'threw ${e.runtimeType}';
    }
    final after = rounds - 1;
    final before = rounds;
    String again;
    try {
      await bob.invites.pump();
      again = 'began ${rounds - before} rounds';
    } catch (e) {
      again = 'began ${rounds - before} rounds, then threw ${e.runtimeType}';
    }
    // Whatever was armed, stopped, so nothing of this runs on after it.
    bob.invites.pause();
    bob.invites.debugBeforeRound = null;
    expect(
      'rounds begun after dispose(): $after; polls armed after it: $armed; '
          'the pass: $ended; a pump after it: $again',
      'rounds begun after dispose(): 0; polls armed after it: 0; the pass: '
          'over; a pump after it: began 0 rounds',
    );
  }, timeout: const Timeout(Duration(minutes: 2)));

  /// The line [key] of the ARB [lang]'s screens read, or null when it has
  /// none: read from the ARB rather than the generated class, so that the
  /// criteria below say the same of a build that has no such line.
  String? arbLine(String lang, String key) => (jsonDecode(
        File(
          '${Directory.current.path}/lib/l10n/app_$lang.arb',
        ).readAsStringSync(),
      ) as Map<String, Object?>)[key] as String?;

  /// Whether the line [key] of [lang]'s ARB is on screen.
  bool showing(String lang, String key) {
    final line = arbLine(lang, key);
    return line != null && find.text(line).evaluate().isNotEmpty;
  }

  /// The snackbar that is up, put away for the next.
  Future<void> dismissSnackBar(WidgetTester t) async {
    t
        .state<ScaffoldMessengerState>(find.byType(ScaffoldMessenger))
        .removeCurrentSnackBar();
    await t.pump();
  }

  testWidgets(
    '15. a discard the vault refuses leaves the invite as it was, and says '
    'so',
    (t) async {
      // Tall enough for the whole of the card, Discard at its foot.
      await t.binding.setSurfaceSize(const Size(800, 2400));
      addTearDown(() => t.binding.setSurfaceSize(null));
      final seen = <String>[];
      for (final lang in const ['en', 'es']) {
        final locale = Locale(lang);
        final l = lookupAppLocalizations(locale);
        late Person dee;
        late String id;
        await t.runAsync(() async {
          dee = await person('Dee$lang', url: 'ws://127.0.0.1:1');
          id = (await dee.invites.create()).id;
        });
        await t.pumpWidget(tab(dee, const ConnectTab(), locale: locale));
        await t.pump();
        await drain(t, [dee.invites]); // the round the tab began, over
        final discard = find.text(l.connectDiscard);
        // Where the invite is: in memory, and whether its run goes on; on
        // screen; in the vault.
        Future<String> where() async {
          final held = dee.invites.invites.where((i) => i.id == id).firstOrNull;
          final raw = await t.runAsync(
            () => dee.vault.kvGet('connect_invites'),
          );
          final stored = raw != null &&
              (jsonDecode(raw) as List).any((e) => (e as Map)['id'] == id);
          final memory = held == null
              ? 'gone from memory'
              : held.run.finished
                  ? 'in memory, ended'
                  : 'in memory, carried forward';
          return '$memory; '
              '${discard.evaluate().isEmpty ? 'no card' : 'its card shown'}; '
              '${stored ? 'in the vault' : 'not in the vault'}';
        }

        await t.runAsync(() => refuseWrites(dee));
        await t.tap(discard);
        await settleUntil(t, () => find.byType(SnackBar).evaluate().isNotEmpty);
        final own = showing(lang, 'connectNotSaved');
        seen.add(
          '$lang, refused: ${own ? 'its own line' : 'not its line'}; '
          '${await where()}',
        );
        await dismissSnackBar(t);
        await t.runAsync(() => allowWrites(dee));
        await t.tap(discard);
        await settleUntil(t, () => discard.evaluate().isEmpty);
        seen.add('$lang, pressed again: ${await where()}');
        await t.pumpWidget(const SizedBox());
      }

      expect(seen, [
        for (final lang in const ['en', 'es']) ...[
          '$lang, refused: its own line; in memory, carried forward; its card '
              'shown; in the vault',
          '$lang, pressed again: gone from memory; no card; not in the vault',
        ],
      ]);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  testWidgets(
    '16. a stop to a group link\'s wait that the vault refuses leaves the '
    'wait as it was, and says so',
    (t) async {
      final seen = <String>[];
      for (final lang in const ['en', 'es']) {
        final locale = Locale(lang);
        final l = lookupAppLocalizations(locale);
        late Person owen;
        late String id;
        // Owen made a group link, and went ahead with whoever answered it:
        // their go-ahead is awaited.
        await t.runAsync(() async {
          owen = await person('Owen$lang', url: 'ws://127.0.0.1:1');
          final joiner = await ZIdentity.generate();
          final code = (await joiner.bundle(displayName: 'Jo')).encode();
          await owen.svc.addContactFromCode(code);
          final rid = await (await ContactBundle.decode(code)).routingId();
          final gid = await owen.svc.createGroup('Book club', [rid]);
          final waiting = await owen.svc.expectLinkJoin(
            rid,
            gid,
            issuedMs: DateTime.now().millisecondsSinceEpoch,
            joinerKnows: true,
            tag: Uint8List.fromList(
              List.generate(connectGoAheadTagBytes, (i) => i + 1),
            ),
          );
          expect(waiting, LinkJoinOutcome.waiting);
          id = owen.svc.pendingLinkJoins.single.id;
        });
        await t.pumpWidget(tab(owen, const ConnectLinkWaits(), locale: locale));
        await t.pump();
        final stop = find.text(l.connectLinkWaitStop);
        Future<String> where() async {
          final raw = await t.runAsync(() => owen.vault.kvGet('group_links'));
          final stored = raw != null &&
              ((jsonDecode(raw) as Map)['adds'] as Map).containsKey(id);
          final held = owen.svc.pendingLinkJoins.any((w) => w.id == id);
          return '${held ? 'awaited' : 'not awaited'}; '
              '${stop.evaluate().isEmpty ? 'not listed' : 'listed'}; '
              '${stored ? 'in the vault' : 'not in the vault'}';
        }

        await t.runAsync(
          () => owen.vault.db.execute(
            'CREATE TEMP TRIGGER refuse_links BEFORE INSERT ON kv '
            "WHEN NEW.k = 's:group_links' "
            "BEGIN SELECT RAISE(ABORT, 'database is locked'); END",
          ),
        );
        await t.tap(stop);
        await settleUntil(t, () => find.byType(SnackBar).evaluate().isNotEmpty);
        final own = showing(lang, 'connectNotSaved');
        seen.add(
          '$lang, refused: ${own ? 'its own line' : 'not its line'}; '
          '${await where()}',
        );
        await dismissSnackBar(t);
        await t.runAsync(
          () => owen.vault.db.execute('DROP TRIGGER refuse_links'),
        );
        await t.tap(stop);
        await settleUntil(t, () => stop.evaluate().isEmpty);
        seen.add('$lang, stopped again: ${await where()}');
        await t.pumpWidget(const SizedBox());
      }

      expect(seen, [
        for (final lang in const ['en', 'es']) ...[
          '$lang, refused: its own line; awaited; listed; in the vault',
          '$lang, stopped again: not awaited; not listed; not in the vault',
        ],
      ]);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  testWidgets(
    '17. a step the relay refuses is said as its refusal, not as a relay '
    'that could not be reached',
    (t) async {
      final via = 'ws://127.0.0.1:${link.port}';
      final seen = <String>[];
      for (final lang in const ['en', 'es']) {
        final locale = Locale(lang);
        // What the card says of the last round.
        String card() => showing(lang, 'connectFailedRefused')
            ? 'the relay refused it'
            : showing(lang, 'connectFailedRelay')
                ? 'the relay could not be reached'
                : 'nothing';
        late Person alice;
        await t.runAsync(() async {
          alice = await person('Alice$lang', url: via);
          await alice.invites.create();
          // Message 1 refused as the relay refuses a send to a mailbox that
          // holds all it may (§12.4).
          refuseAt = (id: 'z-connect-c1', code: 'queue_full', named: true);
          await alice.invites.pump();
        });
        expect(refuseAt, isNull, reason: 'the post met the refusal');
        await t.pumpWidget(tab(alice, const ConnectTab(), locale: locale));
        await t.pump();
        seen.add('$lang, its mailbox full: ${card()}');
        // The round the tab began posts it again, and the relay takes it.
        await drain(t, [alice.invites]);
        await t.pump();
        seen.add('$lang, taken: ${card()}');
        await t.pumpWidget(const SizedBox());
      }

      expect(seen, [
        for (final lang in const ['en', 'es']) ...[
          '$lang, its mailbox full: the relay refused it',
          '$lang, taken: nothing',
        ],
      ]);
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );

  testWidgets(
      '18. an invite made, opened or said yes to while the vault refuses its '
      'writes is carried forward from then on', (t) async {
    await t.binding.setSurfaceSize(const Size(800, 2400));
    addTearDown(() => t.binding.setSurfaceSize(null));
    final l = lookupAppLocalizations(const Locale('en'));
    const poll = Duration(milliseconds: 300);
    final seen = <String>[];
    final rounds = <String, int>{};
    late Person alice, bob, dee;
    await t.runAsync(() async {
      alice = await person('Alice', pollEvery: poll);
      bob = await person('Bob', pollEvery: poll);
      dee = await person('Dee', pollEvery: poll);
      for (final (name, p) in [('Alice', alice), ('Bob', bob), ('Dee', dee)]) {
        p.invites.debugBeforeRound =
            (_) async => rounds[name] = (rounds[name] ?? 0) + 1;
        // In front, as the app is, with nothing pending: no poll is armed.
        p.invites.resume();
        await p.invites.pump();
      }
    });

    // [button] pressed on [p]'s tab while [p]'s vault refuses every write of
    // the invites: whether a round ran before the press was over, and
    // whether the polls ran more after it.
    Future<String> refusedPress(
      String name,
      Person p,
      Finder button, {
      String? typed,
    }) async {
      await t.pumpWidget(tab(p, const ConnectTab()));
      await t.pump();
      await drain(t, [p.invites]); // the round the tab begins as it opens
      await t.runAsync(() => refuseWrites(p));
      if (typed != null) await t.enterText(find.byType(TextField), typed);
      final before = rounds[name] ?? 0;
      await t.tap(button);
      // Over once the tab says what the vault did.
      await settleUntil(t, () => showing('en', 'connectSaveFailed'));
      final atOnce = (rounds[name] ?? 0) - before;
      // A negative check over a window where nothing comes: twenty seconds
      // is many polls of [poll], and each round a second and a half.
      await settleUntil(
        t,
        () => (rounds[name] ?? 0) - before > atOnce,
        timeout: const Duration(seconds: 20),
      );
      final later = (rounds[name] ?? 0) - before - atOnce;
      return '${atOnce > 0 ? 'a round as the press ended' : 'no round as the press ended'}, '
          '${later > 0 ? 'rounds after it' : 'none after it in 20 s'}';
    }

    seen.add(
      'Alice makes one: '
      '${await refusedPress('Alice', alice, find.text(l.connectCreate))}',
    );
    final link = alice.invites.invites.single.link;
    seen.add(
      'Bob opens it: ${await refusedPress('Bob', bob, find.text(l.connectOpen), typed: link)}',
    );

    // Dee holds one of Alice's, opened from a link and waiting for a yes.
    late String held;
    await t.runAsync(() async {
      await allowWrites(alice);
      held = (await alice.invites.create()).link;
      await dee.invites.open(held, consented: false);
    });
    final yes = find.text(l.connectHeldGo);
    seen.add('Dee says yes to one: ${await refusedPress('Dee', dee, yes)}');

    // The vault takes writes again: nothing pressed, and nothing lost.
    await t.runAsync(() async {
      await allowWrites(bob);
      await allowWrites(dee);
    });
    await t.pumpWidget(const SizedBox());
    bool atDigits(Person p) =>
        p.invites.invites.isNotEmpty &&
        p.invites.invites.every((i) => i.sas != null);
    for (var i = 0;
        i < 12 && !(atDigits(alice) && atDigits(bob) && atDigits(dee));
        i++) {
      await drain(t, [alice.invites, bob.invites, dee.invites]);
    }
    final a = alice.invites.invites;
    final aBob = a.firstWhere((x) => x.link == link);
    final aDee = a.firstWhere((x) => x.link == held);
    Future<bool> stored(Person p) async {
      final raw = (await t.runAsync(() => p.vault.kvGet('connect_invites')));
      final ids = raw == null
          ? <Object?>{}
          : {for (final e in jsonDecode(raw) as List) (e as Map)['id']};
      return p.invites.invites.every((i) => ids.contains(i.id));
    }

    final allStored =
        await stored(alice) && await stored(bob) && await stored(dee);
    String pair(PendingInvite x, Person other) =>
        x.sas != null && x.sas == other.invites.invites.single.sas
            ? 'at one string'
            : 'not at the digits';
    seen.add(
      'once the vault takes writes: Alice and Bob '
      '${pair(aBob, bob)}, Alice and Dee ${pair(aDee, dee)}; '
      '${allStored ? 'every invite in its vault' : 'not every invite in its vault'}',
    );
    for (final p in [alice, bob, dee]) {
      p.invites.pause();
    }
    await drain(t, [alice.invites, bob.invites, dee.invites]);

    expect(seen, [
      'Alice makes one: a round as the press ended, rounds after it',
      'Bob opens it: a round as the press ended, rounds after it',
      'Dee says yes to one: a round as the press ended, rounds after it',
      'once the vault takes writes: Alice and Bob at one string, Alice and '
          'Dee at one string; every invite in its vault',
    ]);
  }, timeout: const Timeout(Duration(minutes: 5)));

  test(
    '19. every refusal PROTOCOL §12.2 names, and one it does not, is the '
    'relay\'s refusal; a link lost is a relay that could not be reached',
    () async {
      final alice = await person('Alice', url: 'ws://127.0.0.1:${link.port}');
      final invite = await alice.invites.create();
      // §12.2's codes; the five that refuse an envelope name it.
      const codes = [
        'rate_limited',
        'bad_json',
        'internal',
        'bad_auth',
        'not_authed',
        'bad_send',
        'too_large',
        'bad_push',
        'unknown_frame',
        'queue_full',
        'store_full',
        'pow_required',
        'bad_intro',
        'push_refused',
        'intro_full',
        'bad_ikey',
        'anon_only',
      ];
      const named = {
        'too_large',
        'bad_send',
        'queue_full',
        'store_full',
        'pow_required',
      };
      final seen = <String>[];
      // One round, its failure read from the card's kind.
      Future<void> round(String what) async {
        invite.lastFailure = null;
        await alice.invites.pump();
        seen.add('$what: ${invite.lastFailure?.name ?? 'carried forward'}');
      }

      for (final code in codes) {
        refuseAt = (
          id: 'z-connect-c1',
          code: code,
          named: named.contains(code),
        );
        await round(code);
        expect(refuseAt, isNull, reason: 'message 1 met $code');
      }
      // A code no relay this build knows of sends.
      refuseAt = (id: 'z-connect-c1', code: 'mailbox_moved', named: true);
      await round('mailbox_moved, a code §12.2 does not name');
      // An error frame that names no code, with the envelope's id and without.
      refuseAt = (id: 'z-connect-c1', code: null, named: true);
      await round('an error naming no code, with the id');
      refuseAt = (id: 'z-connect-c1', code: null, named: false);
      await round('an error naming no code, without it');
      refuseAuth = 'bad_auth';
      await round('the authentication refused');
      expect(refuseAuth, isNull, reason: 'the authentication met the refusal');
      dropAt = (id: 'z-connect-c1', relayTakes: false);
      await round('the link lost as message 1 goes');

      expect(seen, [
        for (final code in codes) '$code: refused',
        'mailbox_moved, a code §12.2 does not name: refused',
        'an error naming no code, with the id: refused',
        'an error naming no code, without it: refused',
        'the authentication refused: refused',
        'the link lost as message 1 goes: relay',
      ]);
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test(
      '20. a ConnectInvites put away while a write of its invites is out '
      'answers as the vault did', () async {
    const steps = [
      'makes one',
      'opens one',
      'says yes to one',
      'discards one',
      'stops one at a mismatch',
    ];
    final alice = await person('Alice');
    final seen = <String>[];
    for (final refused in const [true, false]) {
      for (final step in steps) {
        final bob = await person('Bob');
        // What the step needs, made before the vault's lock is held; and
        // nothing the step does before its write reads the vault — its
        // invites loaded, its own code at hand.
        await bob.invites.load();
        bob.invites.debugMyCode = await bob.svc.myContactCode();
        String? link;
        PendingInvite? held;
        switch (step) {
          case 'opens one':
            link = (await alice.invites.create()).link;
          case 'says yes to one':
            held = await bob.invites.open(
              (await alice.invites.create()).link,
              consented: false,
            );
          case 'discards one' || 'stops one at a mismatch':
            held = await bob.invites.create();
        }
        if (refused) await refuseWrites(bob);
        // The vault's lock held by the test, so that the step's write waits
        // for it while the ConnectInvites is put away.
        final gate = Completer<void>();
        final holding = Completer<void>();
        final hold = bob.vault.db.transaction((txn) async {
          holding.complete();
          await gate.future;
        });
        await holding.future;
        final before = bob.invites.invites.length;
        final Future<Object?> doing = switch (step) {
          'makes one' => bob.invites.create(),
          'opens one' => bob.invites.open(link!),
          'says yes to one' => bob.invites.consent(held!),
          'discards one' => bob.invites.discard(held!),
          _ => bob.invites.mismatch(held!),
        };
        // Its write is out once what it changes in memory has changed,
        // which each step does just before it writes.
        bool out() => switch (step) {
              'makes one' || 'opens one' => bob.invites.invites.length > before,
              'says yes to one' => held!.consented,
              _ => bob.invites.invites.length < before,
            };
        final until = DateTime.now().add(const Duration(seconds: 30));
        while (!out()) {
          if (DateTime.now().isAfter(until)) {
            fail('$step: its write never began');
          }
          await Future<void>.delayed(const Duration(milliseconds: 5));
        }
        bob.invites.dispose();
        gate.complete();
        await hold;
        String answered;
        try {
          await doing;
          answered = 'done';
        } on ConnectWriteRefused {
          answered = 'the vault refused';
        } catch (e) {
          answered = 'threw "${'$e'.split('\n').first}"';
        }
        if (refused) await allowWrites(bob);
        seen.add('${refused ? 'refused' : 'taken'}, Bob $step: $answered');
      }
    }

    expect(seen, [
      for (final step in steps) 'refused, Bob $step: the vault refused',
      for (final step in steps) 'taken, Bob $step: done',
    ]);
  }, timeout: const Timeout(Duration(minutes: 3)));
}
