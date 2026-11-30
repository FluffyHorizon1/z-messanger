'use strict';

// Static pages the relay serves alongside the WebSocket endpoint.
//
// These exist so zmessengers.com can host the public site — landing page,
// privacy policy (Google Play requires a public privacy-policy URL) and the
// pages the ad sitelinks point at — without any extra hosting. Everything is
// an embedded string: no filesystem reads, no templating, nothing dynamic, so
// the relay's zero-disk guarantee is untouched.
//
// COLOURS: the custom properties below are the app's own palettes, copied
// from app/lib/ui/theme.dart. Both are WCAG AA verified by app/tool/contrast.py
// and server/test/pages.test.js fails if the two ever drift apart, so the site
// cannot quietly stop matching the product.

const STYLE = `
  /* No webfont. A request to a third party on a page that says Z collects
     nothing would be a contradiction, so the type is what the reader already
     has: a system sans for prose, and the system monospace as the voice of the
     machine — the mark, the relay frame, anything the software itself says. */
  :root {
    color-scheme: dark light;
    --bg: #050810; --surface: #0A1220; --surface-alt: #111C2C;
    --accent: #00B4FF; --on-accent: #031626;
    --text: #E9F1F8; --text-dim: #7C91A6; --divider: #15202E;
    --ok: #3DD68C; --warn: #FFB300; --danger: #FF6B70;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    --mono: ui-monospace, "SF Mono", SFMono-Regular, "Cascadia Mono", Menlo, Consolas, monospace;
    --rule: color-mix(in srgb, var(--accent) 26%, transparent);
    --wash: color-mix(in srgb, var(--accent) 8%, transparent);
  }
  @media (prefers-color-scheme: light) {
    :root {
      --bg: #F3F7FB; --surface: #FFFFFF; --surface-alt: #E9F1F8;
      --accent: #006FA8; --on-accent: #FFFFFF;
      --text: #0A1628; --text-dim: #4E6274; --divider: #D5DEE7;
      --ok: #1B7036; --warn: #8A5300; --danger: #C1272D;
    }
  }
  * { margin: 0; padding: 0; box-sizing: border-box; }
  html { -webkit-text-size-adjust: 100%; }
  body {
    background: var(--bg); color: var(--text);
    font-family: var(--sans); font-size: 17px; line-height: 1.6;
    -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 660px; margin: 0 auto; padding: 32px 22px 96px; }
  a { color: var(--accent); text-decoration: none; }
  p a, li a { border-bottom: 1px solid var(--rule); }
  a:hover { color: var(--accent); }
  p a:hover, li a:hover { border-bottom-color: var(--accent); }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; border-radius: 3px; }

  /* Navigation: the mark is set in mono because it is the software's own
     name for itself, and the links sit on the baseline beside it. */
  nav {
    display: flex; align-items: baseline; flex-wrap: wrap; gap: 6px 18px;
    padding-bottom: 18px; border-bottom: 1px solid var(--divider);
  }
  nav .mark {
    font-family: var(--mono); font-weight: 600; font-size: 19px;
    color: var(--accent); letter-spacing: 0.06em; margin-right: 8px;
  }
  nav a { color: var(--text-dim); font-size: 13.5px; }
  nav a:hover, nav a[aria-current] { color: var(--text); }
  nav a[aria-current] { box-shadow: 0 1px 0 var(--accent); }

  h1 {
    font-size: 33px; font-weight: 650; line-height: 1.12;
    margin: 34px 0 14px; letter-spacing: -0.021em; text-wrap: balance;
  }
  h2 {
    font-size: 15px; font-weight: 650; margin: 44px 0 12px;
    letter-spacing: -0.005em; color: var(--text);
    padding-top: 14px; border-top: 1px solid var(--divider);
  }
  h3 { font-size: 16px; font-weight: 650; margin: 22px 0 4px; }
  p, li { color: var(--text-dim); }
  p { margin: 11px 0; max-width: 62ch; }
  .lead { font-size: 19px; line-height: 1.5; color: var(--text); text-wrap: pretty; }
  .muted { color: var(--text-dim); font-size: 14px; }
  ul { padding-left: 19px; margin: 12px 0; max-width: 62ch; }
  li { margin: 8px 0; }
  b, strong { color: var(--text); font-weight: 650; }

  /* The relay frame: the one loud element on the site. Everything the server
     holds for a message in flight, set as the software would print it. */
  .frame {
    font-family: var(--mono); font-size: 13.5px; line-height: 1.75;
    background: var(--surface); border: 1px solid var(--divider);
    border-left: 2px solid var(--accent);
    border-radius: 4px; padding: 16px 18px; margin: 22px 0 10px;
    overflow-x: auto; color: var(--text-dim);
  }
  .frame .k { color: var(--accent); }
  .frame .v { color: var(--text); }
  .frame .gone {
    color: var(--danger); background: color-mix(in srgb, var(--danger) 11%, transparent);
    padding: 0 5px; border-radius: 3px;
  }
  .caption { font-size: 13.5px; color: var(--text-dim); margin: 0 0 4px; }

  .card {
    background: var(--surface); border: 1px solid var(--divider);
    border-radius: 8px; padding: 16px 18px; margin: 12px 0;
  }
  .card h3 { margin-top: 0; }
  .card p { margin-bottom: 0; }
  .grid { display: grid; gap: 12px; }
  @media (min-width: 620px) { .grid.two { grid-template-columns: 1fr 1fr; } }

  .btns { display: flex; flex-wrap: wrap; gap: 10px; margin: 24px 0 10px; }
  .btn {
    display: inline-block; padding: 11px 18px; border-radius: 7px;
    background: var(--accent); color: var(--on-accent);
    font-weight: 650; font-size: 15px; border: 1px solid var(--accent);
  }
  .btn.alt { background: transparent; color: var(--text); border-color: var(--divider); }
  .btn.alt:hover { border-color: var(--rule); }
  .btn:hover { filter: brightness(1.07); }

  code {
    font-family: var(--mono); font-size: 0.87em;
    background: var(--surface-alt); border: 1px solid var(--divider);
    border-radius: 4px; padding: 1px 5px; color: var(--text);
  }
  pre {
    background: var(--surface); border: 1px solid var(--divider);
    border-left: 2px solid var(--divider);
    border-radius: 4px; padding: 14px 16px; margin: 14px 0;
    overflow-x: auto; font-size: 13.5px; font-family: var(--mono);
    line-height: 1.7;
  }
  pre code { background: none; border: none; padding: 0; }

  /* Numbers only where the content really is a sequence. */
  .steps { counter-reset: s; list-style: none; padding-left: 0; }
  .steps li {
    counter-increment: s; position: relative;
    padding-left: 34px; margin: 15px 0;
  }
  .steps li::before {
    content: counter(s); position: absolute; left: 0; top: 2px;
    font-family: var(--mono); font-size: 13px; font-weight: 600;
    color: var(--accent);
  }
  .yes::before, .no::before {
    font-family: var(--mono); font-weight: 600; margin-right: 9px;
  }
  .yes::before { content: "\\2713"; color: var(--ok); }
  .no::before  { content: "\\2715"; color: var(--danger); }
  .note {
    background: var(--wash); border: 1px solid var(--divider);
    border-left: 2px solid var(--warn);
    padding: 13px 16px; margin: 20px 0; border-radius: 0 6px 6px 0;
  }
  .note p:first-child { margin-top: 0; }
  .note p:last-child { margin-bottom: 0; }

  /* Off-screen until focused, so keyboard users can skip the nav. */
  .skip {
    position: absolute; left: 8px; top: 8px; z-index: 2;
    padding: 8px 12px; border-radius: 6px;
    background: var(--accent); color: var(--on-accent); font-weight: 650;
    transform: translateY(-200%);
  }
  .skip:focus { transform: none; }

  footer { margin-top: 60px; border-top: 1px solid var(--divider); padding-top: 20px; }
  footer .cols { display: flex; flex-wrap: wrap; gap: 7px 20px; margin-bottom: 14px; }
  footer a { font-size: 13.5px; color: var(--text-dim); }
  footer a:hover { color: var(--text); }
  @media (prefers-reduced-motion: reduce) { * { transition: none !important; animation: none !important; } }
`;

const RELEASES = 'https://github.com/FluffyHorizon1/z-messanger/releases/latest';
const PLAY = 'https://play.google.com/store/apps/details?id=com.zmessenger.www';
const REPO = 'https://github.com/FluffyHorizon1/z-messanger';

// Every page that is served. The footer is generated from this list, so a page
// can never be added without becoming reachable, and the ad sitelinks can never
// point at a path the relay does not answer.
// The tab icon. Same mark and colours as the app launcher icon, but with a
// heavier stroke: the launcher glyph covers about three per cent of its tile,
// which disappears at the 16px a browser tab actually renders. Both formats
// are embedded, so the relay still reads nothing from disk — SVG for anything
// modern, and ICO for the browsers and bookmark managers that only ever ask
// for /favicon.ico.
const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
<rect width="64" height="64" rx="14" fill="#050810"/>
<path d="M17 16h30v8L31 40h16v8H17v-8l16-16H17z" fill="#00B4FF"/>
</svg>
`;

const FAVICON_ICO = Buffer.from(
  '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',
  'base64'
);

const PAGES = [
  ['/how-it-works', 'How it works'],
  ['/privacy', 'Privacy'],
  ['/download', 'Download'],
  ['/security', 'Security'],
  ['/verify', 'Verify contacts'],
  ['/features', 'Features'],
  ['/self-host', 'Self-host'],
  ['/devices', 'Devices'],
  ['/backup', 'Backup'],
  ['/about', 'About'],
];

const nav = (here) =>
  `<nav><a class="mark" href="/" aria-label="Z home">Z</a>` +
  PAGES.slice(0, 6)
    .map(
      ([href, label]) =>
        `<a href="${href}"${here === href ? ' aria-current="page"' : ''}>${label}</a>`
    )
    .join('') +
  `</nav>`;

const footer = () =>
  `<footer><div class="cols">` +
  PAGES.map(([href, label]) => `<a href="${href}">${label}</a>`).join('') +
  `</div><p class="muted">Z is made by Secured Cyber Solutions Limited in London. ` +
  `<a href="${REPO}">Source on GitHub</a> · relay status <a href="/health">/health</a></p></footer>`;

// The apex 301s to www (render.ha.yaml). Canonical and Open Graph must name
// the URL that answers 200, or search results keep the redirect.
const ORIGIN = 'https://www.zmessengers.com';

const canonicalUrl = (path) => `${ORIGIN}${path === '/' ? '/' : path}`;

const page = (path, title, description, body) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="${description}">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="alternate icon" href="/favicon.ico" sizes="16x16 32x32 48x48">
<link rel="apple-touch-icon" href="/favicon.svg">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#050810">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#F3F7FB">
<link rel="canonical" href="${canonicalUrl(path)}">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${description}">
<meta property="og:type" content="website">
<meta property="og:url" content="${canonicalUrl(path)}">
<meta property="og:site_name" content="Z">
<meta property="og:locale" content="en_GB">
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="${title}">
<meta name="twitter:description" content="${description}">
<title>${title}</title>
<style>${STYLE}</style>
</head>
<body><div class="wrap"><a class="skip" href="#content">Skip to content</a>${nav(path)}<main id="content">${body}</main>${footer()}</div></body>
</html>`;

// ---------------------------------------------------------------------------

const LANDING_HTML = page(
  '/',
  'Z — zero-trust messenger',
  'Zero-trust end-to-end encrypted messenger. No accounts, no phone number, no server storage.',
  `
  <h1>A messenger whose server has nothing worth taking.</h1>
  <p class="lead">Z has no accounts, no phone numbers and no server-side
  storage. Here is everything our relay holds while a message of yours is in
  flight — the whole record, not a summary of it.</p>

  <div class="frame">{ <span class="k">"t"</span>: <span class="v">"msg"</span>,
  <span class="k">"id"</span>: <span class="v">"01JB7QM4XK2VZP"</span>,
  <span class="k">"payload"</span>: <span class="v">"zs1.kR9mQx…"</span>,
  <span class="k">"ts"</span>: <span class="v">1757538142</span> }<br>
  <span class="gone">no "from" field</span></div>
  <p class="caption">An identifier, a padded blob it cannot read, a timestamp —
  held in memory, deleted on delivery. There is no sender field because the
  relay is never told who sent it, and no account to attach it to.</p>

  <div class="btns">
    <a class="btn" href="/download">Get Z</a>
    <a class="btn alt" href="/how-it-works">See how it works</a>
  </div>
  <p class="muted">On <a href="${PLAY}">Google Play</a>, and as a direct
  download for Android, Windows, macOS and Linux. Every release ships SHA-256
  checksums so you can verify what you downloaded.</p>

  <h2>What makes Z different</h2>
  <div class="grid two">
    <div class="card"><h3>The server knows nothing</h3>
    <p>The relay holds ciphertext addressed to opaque mailbox IDs, in RAM, until
    delivery. It is never told who sent a message, never writes to disk, and
    keeps no account list — because none exists. A full copy of the server
    reveals no messages and no names.</p></div>

    <div class="card"><h3>Verifiable, not just promised</h3>
    <p>The protocol is published in full, pinned by test vectors that three
    independent implementations reproduce on every change. You can check the
    claims rather than take them.</p></div>

    <div class="card"><h3>Ready for quantum</h3>
    <p>From a conversation's first round trip, every message key mixes in an
    ML-KEM-768 secret, so the messages after it, captured today, stay closed to
    a future quantum computer. The opening exchange and a few other steps —
    adding a contact, linking a device — are still classical, and the threat
    model lists them. Identities carry an ML-DSA-65 key beside the classical
    one.</p></div>

    <div class="card"><h3>Your devices, one identity</h3>
    <p>Link a laptop to your phone by comparing a short code. Both send and
    receive, and later messages are mirrored end-to-end encrypted. A newly
    linked device starts with recent text, not every attachment, and a lost
    device can be revoked — your contacts stop trusting it once they receive
    the new list.</p></div>
  </div>

  <h2>What we don't collect</h2>
  <ul>
    <li class="no">No phone number or email address, and no username unless you choose to claim a handle — there is no sign-up.</li>
    <li class="no">No contact list stored on our servers, and no access to your address book — though the transparency log learns which groups of accounts your app checks (<a href="/privacy">privacy policy</a>).</li>
    <li class="no">No analytics, no advertising SDKs, no crash reporting.</li>
    <li class="yes">Only ciphertext, briefly, in memory. <a href="/privacy">Privacy policy</a>
    · <a href="${REPO}/blob/main/docs/DATA_MAP.md">the published data map</a>.</li>
  </ul>

  <h2>Run it yourself</h2>
  <p>This page is served by the Z relay itself. Personal self-hosting is
  expressly permitted: <code>docker compose up</code> in the repository's
  <code>server/</code> directory, then point the app at your own address.
  <a href="/self-host">How to self-host</a>.</p>
`
);

const HOW_IT_WORKS_HTML = page(
  '/how-it-works',
  'How Z works — keys, ratchets and a relay that knows nothing',
  'Keys are made on your device. The relay only moves sealed envelopes it cannot read and cannot attribute.',
  `
  <h1>How it works</h1>
  <p class="lead">Z has no accounts, so there is nothing to log into and nothing
  for a server to hold. Everything below happens on the two devices in a
  conversation; the relay is a dumb, forgetful post box in between.</p>

  <h2>Your identity is a key pair, not a record</h2>
  <p>When you first open Z it generates two key pairs on the device: one for
  signing, one for key agreement. They are written into an encrypted vault
  whose key lives in your operating system's keystore. Nothing is registered
  anywhere. Your address on the relay is a <b>hash</b> of your public key — a
  mailbox ID, not a name, not a number.</p>

  <h2>Adding a contact</h2>
  <ol class="steps">
    <li>You share a contact code — a QR code or a short string — in person or
    over any channel you like.</li>
    <li>Their app checks the signature inside the code, which proves the two
    keys in it belong together.</li>
    <li>The first message establishes a shared secret using an X3DH-style
    handshake. Inside the conversation that follows, the two devices agree an
    ML-KEM-768 post-quantum secret and mix it into every message key from then
    on, so recorded traffic after that first round trip stays safe against a
    future quantum computer.</li>
    <li>From then on every message advances a <b>double ratchet</b>: keys move
    forward constantly, so a key compromised today unlocks neither yesterday's
    messages nor tomorrow's.</li>
  </ol>

  <h2>What the relay sees</h2>
  <div class="card">
  <p>Each envelope arrives <b>sealed</b>: an anonymous outer layer addressed to
  the recipient's mailbox, with the sender's identity inside the encrypted
  payload. The relay is not told who sent it. Envelopes are padded to fixed
  size buckets, so their length says little about their contents. Queued mail
  is held in memory only, dropped the moment the recipient confirms it, and
  expires within 72 hours regardless.</p>
  <p class="muted">The relay never writes to disk — its code is tested to
  contain no disk-write calls. Queued mail lives in memory: the relay's own,
  or, where a deployment runs more than one copy behind one address, a shared
  store the host also keeps in memory with saving switched off. Restarting
  that memory erases everything it held.</p>
  </div>

  <h2>Groups, files and voice notes</h2>
  <p>A group has no group key. Each message is encrypted separately to each
  member over the same one-to-one sessions, so group traffic inherits the same
  forward secrecy and each envelope is indistinguishable from direct traffic
  at the relay. The <em>burst</em> of them is not: every member's mailbox
  receives its copy within a fraction of a second, every time, and a relay
  that keeps timestamps can work out which mailboxes belong together — we
  measured it, and the threat model says so (R18). Files and voice notes are
  encrypted once under a random per-file key that travels inside the
  conversation, then relayed as fixed-size chunks.</p>

  <h2>What this does not protect against</h2>
  <p>A compromised device. If someone controls your phone, encryption in
  transit is beside the point — they can read what you can read. Disappearing
  messages and the encrypted vault protect a lost or seized device, not one
  running someone else's software. Timing. The relay is never told who sent an
  envelope, but it sees when each mailbox is busy, and mailboxes that are
  always busy together — a group's members, one person's phone and laptop —
  are groupable from that alone. We state the limits plainly on the
  <a href="/security">security page</a>.</p>
`
);

const FEATURES_HTML = page(
  '/features',
  'Z features — voice notes, files, groups and disappearing messages',
  'Voice notes, files and groups. Disappearing messages, replies, reactions and search — all end-to-end encrypted.',
  `
  <h1>Features</h1>
  <p class="lead">Everything here is end-to-end encrypted, including the parts
  most messengers treat as metadata.</p>

  <div class="grid two">
    <div class="card"><h3>Messages</h3>
    <p>Text, replies that quote from your own copy, emoji reactions, editing
    with an honest "edited" marker, delete for everyone, and forwarding.</p></div>

    <div class="card"><h3>Voice notes</h3>
    <p>Record and play voice messages. Audio is captured and played back in
    memory — plaintext audio never touches your disk.</p></div>

    <div class="card"><h3>Files, photos and video</h3>
    <p>Attachments are encrypted under a per-file key and streamed in uniform
    chunks, in direct chats and in groups. Video plays inline on Android;
    elsewhere the file card and Save stay.</p></div>

    <div class="card"><h3>Groups</h3>
    <p>Text, attachments and voice notes. No group key to leak: every message
    is encrypted separately to each member.</p></div>

    <div class="card"><h3>Disappearing messages</h3>
    <p>Set a timer per conversation. Messages are deleted on both sides when it
    expires — a convenience against a lost device, not against a compromised
    one.</p></div>

    <div class="card"><h3>Search and jump</h3>
    <p>Search your history locally. Cells stay sealed on disk and are decrypted
    only in memory; a hit opens the chat at the matched message.</p></div>

    <div class="card"><h3>App lock</h3>
    <p>Require a fingerprint, face or your device PIN to open Z, and again after
    a chosen time in the background, on Android, macOS and Windows. Linux
    builds do not offer it. On Android the key is bound to the hardware
    keystore.</p></div>

    <div class="card"><h3>Light and dark</h3>
    <p>Follows your system, or pick one. Every text and background pair in both
    palettes clears WCAG AA contrast, checked automatically.</p></div>
  </div>

  <h2>And the parts you can check</h2>
  <ul>
    <li><a href="/devices">Multiple devices</a> on one identity, with revocation.</li>
    <li><a href="/backup">Encrypted backup</a> to a file only your recovery code opens.</li>
    <li><a href="/verify">Safety numbers</a> to catch a key substitution yourself.</li>
    <li><a href="/self-host">Self-hosting</a> the relay on your own hardware.</li>
  </ul>
`
);

const DOWNLOAD_HTML = page(
  '/download',
  'Download Z — free, no account needed',
  'Free, no account needed. Android, Windows, macOS and Linux, with SHA-256 checksums for every build.',
  `
  <h1>Download</h1>
  <p class="lead">Free, and there is no account to create. Install it, and you
  are ready to message in seconds.</p>

  <div class="btns">
    <a class="btn" href="${PLAY}">Android — Google Play</a>
    <a class="btn alt" href="${RELEASES}">Android (APK)</a>
    <a class="btn alt" href="${RELEASES}">Windows</a>
    <a class="btn alt" href="${RELEASES}">macOS</a>
    <a class="btn alt" href="${RELEASES}">Linux</a>
  </div>
  <p class="muted">Android 7.0 or newer. Play keeps you updated automatically;
  the APK is there if you would rather not use Play. It is built from the same
  source, but it is not the same file: Google re-signs the Play copy, so neither
  installs over the other — to switch, make a backup, uninstall, install the
  other and restore. Play can also be several versions behind the APK. Desktop
  builds are unsigned for now, so your system may warn on first run.</p>

  <h2>Verify what you downloaded</h2>
  <p>Every release publishes <code>SHA256SUMS.txt</code> alongside the files.
  Checking takes one command and proves the file you have is the file that was
  built:</p>
  <pre><code>sha256sum -c SHA256SUMS.txt --ignore-missing</code></pre>
  <p class="muted">On macOS use <code>shasum -a 256</code>; on Windows,
  <code>Get-FileHash</code> in PowerShell.</p>

  <h2>Google Play</h2>
  <p>Z is on Google Play as
  <a href="${PLAY}">Z Messenger</a>. The Play build comes from the same source
  but is not the APK above: Google re-signs it with the key it holds (Play App
  Signing) and serves its own split of it, so it cannot be checked against the
  published checksums. The APK above can be, and it can be rebuilt from the
  source and compared, as
  <a href="${REPO}/blob/main/docs/REPRODUCIBLE_BUILDS.md">reproducible builds</a>
  describes.</p>
  <p class="muted">Google Play and the Google Play logo are trademarks of
  Google LLC.</p>

  <h2>Or build it yourself</h2>
  <p>The source is published and the protocol is fully specified, so you can
  build from the <a href="${REPO}">repository</a> rather than trusting a binary
  at all. Personal self-hosting of the relay is expressly permitted; see
  <a href="/self-host">self-hosting</a>.</p>
`
);

const SECURITY_HTML = page(
  '/security',
  'Z security design — the published threat model',
  'Read the published threat model, including what Z cannot do. The protocol is specified and pinned by test vectors.',
  `
  <h1>Security design</h1>
  <p class="lead">A security claim you cannot check is marketing. The protocol
  is published in full, the test vectors are in the repository, and the
  threat model states the limits as plainly as the strengths.</p>

  <h2>What Z is designed to withstand</h2>
  <ul>
    <li class="yes">A hostile or seized relay: it holds only ciphertext, in RAM,
    addressed to hashes — and with sealed sender it is not told who sent
    what.</li>
    <li class="yes">Recorded messages decrypted later, including by a quantum
    computer: from a conversation's first round trip, every message key mixes
    in an ML-KEM-768 secret. The opening exchange, contact requests, the invite
    ceremony and linking a device are classical; the threat model lists
    them.</li>
    <li class="yes">A stolen key: the double ratchet moves keys forward
    constantly, so a compromise reaches neither past nor future messages.</li>
    <li class="yes">A substituted key: safety numbers let two people detect it
    themselves, and device-list changes are gossiped between contacts so a
    silently added device is visible.</li>
    <li class="yes">A lost device: the vault is encrypted, optionally behind
    biometrics or a passphrase, and can be wiped.</li>
  </ul>

  <h2>What it cannot do</h2>
  <div class="note">
  <p>These are real limits, not hypotheticals, and they are in the published
  threat model rather than buried:</p>
  <ul>
    <li class="no"><b>A compromised device defeats everything.</b> Disappearing
    messages and local encryption protect a lost phone, not one running an
    attacker's software.</li>
    <li class="no"><b>The relay sees transient metadata.</b> IP addresses,
    timing and padded sizes pass through memory. Z does not record or analyse
    them, and nothing is stored to hand over — but a network observer still
    sees that a device is talking to a relay.</li>
    <li class="no"><b>Trust starts out of band.</b> If a contact code is
    swapped before it reaches you, you verified the wrong person. That is what
    <a href="/verify">safety numbers</a> exist to catch.</li>
    <li class="no"><b>The transparency log's witness is new, and the app
    watches it only in Settings.</b> Device-list changes are published to a public,
    append-only key-transparency log; the app pins the log's key and, from the
    release that carries it, the key of a witness somebody outside the project
    runs, which checks the log and co-signs what it has verified. The app
    reaches that witness through our own domain. When the witness goes quiet
    (no answer, or only a record a day old) the app says so in Settings, not
    on the home screen, so on that path a reader who never opens Settings is
    still trusting us not to show the
    log selectively. <a href="/verify">Safety numbers</a> and contact gossip
    catch a swapped key regardless.</li>
    <li class="no"><b>Group membership is asserted by the group's admin</b>
    over their authenticated channel — there is no cryptographic group
    state.</li>
    <li class="no"><b>The transparency log learns which groups of accounts you
    check.</b> Checking a contact's device list means asking the log about
    them. The app asks for groups of 32 to 64 accounts at a time, among decoy
    groups it keeps, and never for anyone by name — so whoever runs it, us for
    the built-in log, learns which groups you ask about, not who your contacts
    are; versions before 4.1.0 asked by name. It is on by default;
    Developer mode in Settings turns it off.</li>
    <li class="no"><b>Cloudflare sits in front of this service.</b> It
    terminates the encrypted connection to the relay and the log, so it sees
    connection metadata — your IP address, the mailbox IDs you use and send to,
    and which groups of accounts you ask the log about — though never message
    contents.</li>
  </ul>
  </div>

  <h2>How the claims are checked</h2>
  <p>The wire protocol is frozen and specified byte by byte, and pinned by
  known-answer test vectors. Those vectors are reproduced on every change by
  three independent implementations: the app's own, a clean-room implementation
  written from the specification alone that shares no code with it, and
  reference implementations of the post-quantum primitives. If any of them
  disagrees, the build fails.</p>

  <h2>Independent audit</h2>
  <p>Z has <b>not yet</b> had an external security audit. The scope brief and
  the threat model are published so that one can start from a clear statement
  of what is claimed. We would rather say this plainly than imply an assurance
  that does not exist.</p>

  <div class="btns">
    <a class="btn alt" href="${REPO}/blob/main/docs/THREAT_MODEL.md">Threat model</a>
    <a class="btn alt" href="${REPO}/blob/main/docs/PROTOCOL.md">Protocol spec</a>
    <a class="btn alt" href="${REPO}/blob/main/docs/AUDIT_SCOPE.md">Audit scope</a>
  </div>
`
);

const VERIFY_HTML = page(
  '/verify',
  'Verify your contacts — compare safety numbers',
  'Compare safety numbers to catch a key swap yourself. It takes a few seconds and needs no trust in us.',
  `
  <h1>Verify your contacts</h1>
  <p class="lead">Encryption protects a conversation with whoever holds the
  keys. Verifying is how you confirm that whoever holds them is the person you
  think it is — without trusting us, the relay, or the network.</p>

  <h2>How to compare</h2>
  <ol class="steps">
    <li>Open the conversation, then the contact's name.</li>
    <li>You will each see a <b>safety number</b>: sixty digits derived from
    both identities. It is the same on both devices, in the same order.</li>
    <li>Compare it in person, or over a channel you already trust — read it
    aloud, or scan the QR code, which does the comparison for you.</li>
    <li>Mark them verified. Z remembers, and tells you if it ever changes.</li>
  </ol>

  <h2>What it means when the number changes</h2>
  <p>It means the keys behind the conversation changed. There are innocent
  reasons — a reinstall, a restored backup, a new identity after a lost phone —
  and one that is not: someone substituting their key for your contact's.
  Z cannot tell these apart, which is exactly why it shows you rather than
  deciding for you. Ask them, over a different channel, before continuing.</p>

  <div class="note">
  <p><b>The number is tied to the person, not the device.</b> Linking a laptop
  to your account does not change it, so a change is always worth a question.
  Once a contact's post-quantum identity has arrived and been checked, the
  number covers that too — it never claims more than has actually been
  verified.</p>
  </div>

  <h2>Device changes are visible too</h2>
  <p>Your app tells your contacts which devices belong to you, signed by your
  account key, and their apps compare what they are told against what they hear
  from your other devices. A device added without your knowledge does not stay
  quiet — see <a href="/devices">devices</a>.</p>
`
);

const DEVICES_HTML = page(
  '/devices',
  'Z on multiple devices — phone and desktop, one identity',
  'Phone and desktop on one identity, still end-to-end encrypted, with revocation your contacts respect.',
  `
  <h1>Multiple devices</h1>
  <p class="lead">Use Z on your phone and your desktop at the same time, on one
  identity, with no server-side account to make it work.</p>

  <h2>Linking a device</h2>
  <ol class="steps">
    <li>On the new device, choose to link to an existing one.</li>
    <li>Scan the QR code shown, or type the pairing code.</li>
    <li>Compare the eight digits that appear on both screens, then confirm. That
    comparison is what stops a machine in the middle.</li>
    <li>The new device receives your account identity and your contacts over
    that verified channel, plus recent history so it does not start empty.</li>
  </ol>

  <h2>How it stays end-to-end encrypted</h2>
  <p>Each device has its own keys and its own session with each of your
  contacts' devices — there is no shared key copied around, and the relay learns
  nothing about which mailboxes belong to the same person. Messages you send
  and receive are mirrored to your own devices over those same encrypted
  sessions.</p>

  <h2>Your contacts always see one identity</h2>
  <p>The <a href="/verify">safety number</a> is anchored to your account rather
  than to whichever device is in your hand, so linking a laptop does not make
  you look like a different person, and a genuine key substitution still stands
  out.</p>

  <h2>Removing a device</h2>
  <p>Remove a lost or retired device and your app publishes a new signed device
  list. Your contacts stop sending to it as soon as they receive that, and their
  apps flag a device that tries to speak for you afterwards. Removals are
  distributed so that a device cannot suppress the notice of its own
  removal.</p>
`
);

const BACKUP_HTML = page(
  '/backup',
  'Encrypted backup — your history, your recovery code',
  'Your history, your recovery code. We cannot restore it for you, because we never hold it.',
  `
  <h1>Encrypted backup</h1>
  <p class="lead">Back your history up to a single encrypted file, and restore
  it on a new device. The file is protected by a recovery code that only you
  ever see.</p>

  <h2>How it works</h2>
  <ul>
    <li>Z writes a <code>.zbk</code> archive: your messages, attachments,
    contacts and identity, encrypted with a key derived from a 25-character
    recovery code using Argon2id.</li>
    <li>The code is shown once, and you type it back before the archive is
    written — the last moment a mis-copied code can be fixed.</li>
    <li>The archive streams, so a large history never has to fit in memory, and
    a truncated or altered file fails outright rather than restoring a quietly
    incomplete history.</li>
    <li>You choose where it goes. Z does not upload it anywhere.</li>
  </ul>

  <div class="note">
  <p><b>Lose the code and the archive is gone.</b> There is no copy, no reset
  link and no support route, because there is no account and no server-side
  storage to hold one. That is the trade that makes the backup safe to keep
  anywhere — treat the code like a key, not a password.</p>
  </div>

  <h2>Restoring</h2>
  <p>Install Z on the new device, choose restore, pick the file and enter the
  code. History and contacts come back; sessions do not — your device
  re-establishes them with each contact, so no key material is ever replayed.
  Contacts may see your safety number change, which is why
  <a href="/verify">verification</a> exists.</p>

  <h2>Automatic backups</h2>
  <p>Optional, and off by default. Enabling it stores your recovery code in the
  encrypted vault, because an unattended backup cannot ask you for one. That
  is a real trade-off and the app says so where you switch it on rather than
  leaving it implicit.</p>
`
);

const SELF_HOST_HTML = page(
  '/self-host',
  'Self-host the Z relay — one command, your hardware',
  'Run the relay yourself: one command, your hardware, and the app points wherever you tell it.',
  `
  <h1>Self-host the relay</h1>
  <p class="lead">The relay is deliberately small and stateless. Running your
  own means your traffic never touches ours — and the page you are reading is
  served by the relay itself, so you can see what you would be running.</p>

  <h2>One command</h2>
  <pre><code>git clone ${REPO}
cd z-messanger/server
docker compose up -d</code></pre>
  <p>Then in the app: Settings → Developer mode → relay address, and enter
  <code>wss://your-host</code>. Anyone you talk to needs to be reachable
  through the same relay, so point your contacts at it too.</p>

  <h2>What it needs</h2>
  <ul>
    <li>Node 20+ or Docker, and a TLS certificate for a public deployment.</li>
    <li>Memory proportional to queued mail, not to your history: nothing is
    stored, and queues expire.</li>
    <li>No database. No disk. There is nothing to back up, which is the
    point.</li>
  </ul>

  <h2>Worth knowing</h2>
  <ul>
    <li>Queued mail lives in RAM and expires after <code>QUEUE_TTL_HOURS</code>
    (72 by default), per envelope. A restart drops it — the relay's own
    restart on a single instance, or the shared store's where several
    instances coordinate through one (<code>render.ha.yaml</code>), which is
    why a relay redeploy there no longer loses what is in flight.</li>
    <li>Rate limits and queue caps are environment variables, so a small host
    stays bounded under load.</li>
    <li><code>/health</code> reports liveness and <code>/metrics</code> exposes
    aggregate delivery counters only — no per-user data.</li>
    <li>Multiple instances can share presence through Redis if you need more
    than one.</li>
  </ul>

  <div class="note">
  <p>Z is source-available, not open source: personal self-hosting is expressly
  permitted, and commercial use or redistribution needs written permission. The
  licence is in the repository.</p>
  </div>
`
);

const ABOUT_HTML = page(
  '/about',
  'About Z — built in London by Secured Cyber Solutions Limited',
  'Built in London by Secured Cyber Solutions Limited, an independent security company.',
  `
  <h1>About</h1>
  <p class="lead">Z is built by <b>Secured Cyber Solutions Limited</b>, an independent
  security company in London.</p>

  <h2>Why it exists</h2>
  <p>Most messengers ask you to trust an operator: to hold your phone number,
  your contact graph and your account, and not to look. Z is an attempt to
  build one where that trust is not required — where the server is designed to
  be useless to an attacker who takes it, and where the claims are specified
  precisely enough that someone else can check them.</p>

  <h2>How it is built</h2>
  <p>The protocol is published and frozen, the test vectors are in the
  repository, and every change is re-verified by independent implementations
  before it ships. Design decisions that affect the security model are written
  down as records in the open, including the ones that record a mistake and
  its correction.</p>

  <h2>Licence</h2>
  <p>Source-available under the Z Messenger Licence: you may read it, build it
  and self-host it for personal use. Commercial use and redistribution need
  written permission.</p>

  <h2>Contact</h2>
  <p>Security reports and everything else:
  <!--email_off--><a href="mailto:support@securedcybersolutions.co.uk">support@securedcybersolutions.co.uk</a><!--email_on-->. If you are
  reporting a vulnerability, say so in the subject line and we will reply
  before doing anything else.</p>
`
);

const PRIVACY_HTML = page(
  '/privacy',
  'Z — privacy policy',
  "No number, email or contacts. See the full data map of what exists and where it lives.",
  `
  <h1>Privacy policy</h1>
  <p class="muted">Effective 29 November 2026 · applies to the Z app, the relay
  service at zmessengers.com and the transparency log at kt.zmessengers.com</p>

  <p>Z is built so that, wherever it can be, we <i>cannot</i> know things about
  you, rather than merely promising not to look — and where we can, this page
  says so. It describes exactly what data exists, where it lives, and what the
  operator of the relay and the transparency log, and Cloudflare in front of
  both, can and cannot see.</p>

  <h2>What we never collect</h2>
  <ul>
    <li>No accounts, passwords, phone numbers or email addresses — the app has
    no registration at all. A <a href="#handles">handle</a>, a public name
    people can find you by, exists only if you choose to claim one.</li>
    <li>No message content: every message and attachment is end-to-end
    encrypted on your device (double-ratchet, forward-secret). The relay can
    never decrypt it and holds no keys.</li>
    <li>No contact lists, address-book access, or social graph stored on our
    servers — contacts exist only inside your device's encrypted vault. The
    transparency log does learn which groups of accounts your app checks your
    contacts among: see below.</li>
    <li>No analytics, no advertising, no tracking SDKs, no crash reporting.</li>
  </ul>

  <h2>What exists on your device</h2>
  <p>Your identity keys, contacts, messages and attachments are stored only on
  your device, in a vault encrypted with XChaCha20-Poly1305. The vault key
  lives in your operating system's keystore, optionally protected by an app
  passphrase or your device's biometrics. "Wipe everything" in Settings
  destroys all of it irreversibly. An <a href="/backup">encrypted backup</a> is
  written only when you ask for one, and only where you choose to put it.</p>

  <h2>What the relay handles, and for how long</h2>
  <p>To move a message from you to a recipient, the relay momentarily handles:
  ciphertext (undecryptable to it), the opaque mailbox ID it is addressed to
  (a hash, not a key or a name), and the network connection carrying it.
  Envelopes are sealed, so the relay is not told which mailbox sent them,
  and padded to fixed size buckets. Queued ciphertext for offline recipients is
  held <b>in RAM only</b>, is deleted the moment the recipient confirms
  delivery, and expires after at most 72 hours. The relay writes nothing to
  disk — its code is tested to contain no disk-write calls. This service runs
  as two copies behind one address, which share queued mail through a store
  the host keeps in memory with saving switched off and no public address; the
  same ciphertext, the same operator, the same host, and nothing written down
  anywhere. Restarting that memory erases everything it held. Operational logs
  contain aggregate connection counts only, never message data.</p>

  <h2>The transparency log</h2>
  <p>To check that the devices your contacts' apps announce are the ones their
  accounts published, the app uses a public transparency log at
  kt.zmessengers.com. It is on by default. When your account's device list
  changes, the app publishes it there: your account's public key, the list's
  version and fingerprint, and the list itself, sealed under a key derived from
  your public key — which we receive with it, so we can read it. And the app
  checks your contacts there up to four times a day — at a random time, or,
  on a phone almost always, a few seconds after you open the app, because a
  phone is rarely running at the random time the check is due — from
  your IP address, asking for groups of 32 to 64 accounts at a time, padded
  with decoy groups it keeps, and never for a contact by name. So the log's
  operator, which is us, and its host see which groups your IP address asks
  about — your contacts' among decoys they cannot tell apart — and when you
  add a contact outside them, and, since on a phone the check almost always
  runs just after you open the app, roughly when you open it, up to four
  times a day — but not your contact list. Versions of the app
  before 4.1.0 asked for each contact by name, which did show it. The log
  keeps what is published for good; that is what makes it a log. The log
  service does not record requests;
  the infrastructure in front of it keeps request logs under its own terms. You
  can point the app at another log, or at none, in Settings once Developer mode
  is on.</p>

  <h2 id="handles">Handles (optional)</h2>
  <p>A handle is a name, like @alex.42, that people can look up to send you a
  contact request. The app never asks you for one. This build is not pointed
  at a handle service, so it says handles are not available and sends nothing
  about them. A handle service can be running without this build using it.
  You can claim one, pause it, give it a new inbox or give it up only once a
  build is configured for a service, or you set one yourself in Settings once
  Developer mode is on. Nothing about handles is sent anywhere until you
  claim one or look one up.</p>
  <p>If you claim a handle, the app publishes a record of it to a public
  handle log: keys made for the handle — never your account's key — how much
  work a request to it must cost, and a commitment to its recovery code, under
  a label computed from the handle, with the hour it was published. The
  recovery code itself is shown to you once and stored nowhere, by us or by
  the app. Anyone can look a handle up. The log keeps every record for good,
  as a log must; giving a handle up publishes a last record that takes no
  requests. When you claim, change or look up a handle, the log's operator
  sees your IP address — and of a lookup, only a group of 32 to 64 handles,
  not which one. Requests to your handle go to an inbox at the relay made for
  the handle, not to your own mailbox: the relay sees how many arrive and when,
  and the IP address your device reads them from. A request you send to a
  handle carries your display name and public key to whoever holds it.</p>

  <h2>Push notifications (Android)</h2>
  <p>Push is on by default on Android, and used only if you allow Z
  notifications. Then the app registers an opaque Firebase Cloud Messaging
  token with the relay, so it can send a <b>content-free wake signal</b>
  ("you have mail") when a message arrives while the app is closed. Without
  that permission nothing is registered, and if you take it away later the
  app withdraws its registration the next time it starts or comes back to the
  front. The notification contains no message content and no sender. The
  token is held in relay RAM until 30 days after your app last connected, and
  is deleted when you turn push off in Settings — if you do that while your
  phone is offline, as soon as it is back. Delivery of the
  wake signal is performed by Google Firebase under
  <a href="https://firebase.google.com/support/privacy">Google's privacy
  terms</a>; Google never receives message content. With push off, none of
  this exists.</p>

  <h2>What the operator could technically observe</h2>
  <p>Honesty requires stating this: like any server on the internet, a running
  relay can transiently observe connection metadata — the IP address of a
  connection and the timing of encrypted envelopes passing through RAM. Z does
  not record, store, or analyse this, and its RAM-only design means there is no
  historical record to hand over: a subpoena for stored data would yield
  nothing, because nothing is stored. Sealed sender and size padding are
  implemented, so an envelope in transit does not identify its sender and its
  length reveals little; what remains is that a mailbox is active — and the
  timing of delivery receipts. The app holds each receipt back for a random
  five seconds to a minute, so a single one no longer pairs a sender with a
  recipient; a pattern over many messages still can, and you can turn
  receipts off.</p>
  <p>This service — the relay and the transparency log — is reached through
  Cloudflare, which terminates the encrypted connection (TLS) in front of it.
  Cloudflare therefore sees, beside your IP address, the same connection
  metadata the relay does: the mailbox ID your device connects as, the mailbox
  each envelope is addressed to and its padded size, your push token, and
  which groups of accounts your app asks the log about. It never sees message
  contents, which are end-to-end encrypted inside that connection. Running
  your own relay and log removes it from the path.</p>

  <h2>Your choices</h2>
  <ul>
    <li>Turn push off in Settings; the app works fully without it.</li>
    <li>Turn delivery and read receipts off in Settings › Privacy; the people
    who write to you then see one tick, never two.</li>
    <li>Turn the transparency log off, or point it at your own, in Settings
    once Developer mode is on.</li>
    <li>Claim a handle only if you want to be found by one; pause it or give
    it up in Settings at any time.</li>
    <li><a href="/self-host">Point the app at your own relay</a> so no traffic
    touches ours.</li>
    <li>Delete everything at any time with Settings → Wipe everything. There is
    nothing server-side to request deletion of — except a handle's public
    record, if you claimed one, which the handle log keeps; wiping the app
    does not give the handle up, so give it up first.</li>
  </ul>

  <h2>Children</h2>
  <p>Z is not directed at children under 13, and we do not knowingly collect
  information from anyone — child or adult.</p>

  <h2>Changes &amp; contact</h2>
  <p>Material changes to this policy will be published at this address with an
  updated effective date. Questions:
  <!--email_off--><a href="mailto:support@securedcybersolutions.co.uk">support@securedcybersolutions.co.uk</a><!--email_on-->.</p>
`
);

/**
 * Digital Asset Links for Android App Links (17.3b).
 *
 * With this file served at /.well-known/assetlinks.json, Android verifies the
 * link on install and opens https://www.zmessengers.com/i#<code> straight in the
 * app. Without it there is no chooser on Android 12 or later: an unverified
 * https filter is never offered, the link opens in the browser, and the /i
 * page below is what the person sees — so that page tells them how to hand
 * the invite to the app by hand. Verification also needs the file fetched
 * from the exact host in the link with a 200, not through a redirect.
 *
 * The fingerprint is NOT in this repository, and not because it is secret —
 * it is published in this very file — but because it belongs to the Play App
 * Signing key, which only the account holder can read out of the Play
 * Console. It arrives as ANDROID_CERT_SHA256 (comma-separated for a key
 * rotation, which needs both listed at once); with it unset the route is not
 * served at all, which is the honest answer: an unverifiable claim about
 * which app owns these links is worse than no claim.
 *
 * Returns null when there is nothing to say.
 */
function androidAssetLinks(raw) {
  const prints = String(raw || '')
    .split(',')
    .map((s) => s.trim().toUpperCase())
    .filter((s) => /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(s));
  if (prints.length === 0) return null;
  return `${JSON.stringify(
    [
      {
        relation: ['delegate_permission/common.handle_all_urls'],
        target: {
          namespace: 'android_app',
          package_name: 'com.zmessenger.www',
          sha256_cert_fingerprints: prints,
        },
      },
    ],
    null,
    2
  )}\n`;
}

/**
 * The latest published version, for the in-app "you're behind" check (24.4).
 *
 * Served at /latest.json only when Z_LATEST_VERSION is set — 404 otherwise, the
 * same honest shape as assetlinks above: an unset version is no claim, not a
 * claim of "0", so a self-hoster who does not set it simply never prompts their
 * users. Read at request time, so setting it is a restart, not a redeploy.
 *
 * The value is the operator's to set on each release. A string that is not a
 * plain semver is treated as unset, so a typo cannot ship a junk "latest" to
 * every client. The body carries the version and the releases page and nothing
 * per-user: the client derives this URL from the relay it already dials
 * (§24.4), so no new host is contacted and the request names nobody.
 *
 * Returns null when there is nothing to say.
 */
function latestJson(raw) {
  const v = String(raw || '').trim();
  if (!/^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(v)) return null;
  return `${JSON.stringify({ version: v, url: RELEASES }, null, 2)}\n`;
}

const INVITE_HTML = page(
  '/i',
  'Someone invited you to Z',
  'You have been invited to Z, a messenger with no account and no phone number. Install it, open the invite again, and the app finishes adding your contact.',
  `
  <h1>Someone invited you to Z</h1>
  <p class="lead">Z is a messenger with no account, no phone number and a
  relay that holds nothing. Install it, open this link again, and the app
  finishes adding whoever invited you.</p>

  <div class="btns">
    <a class="btn" href="${PLAY}">Get Z — Google Play</a>
    <a class="btn alt" href="${RELEASES}">Android (APK)</a>
  </div>
  <p class="muted">Android 7.0 or newer. Windows, macOS and Linux builds are
  on the <a href="/download">download page</a>.</p>

  <h2>Already have Z, and it did not open?</h2>
  <p>Copy this page's address, open Z, go to <strong>Add contact →
  CONNECT</strong>, paste it into <strong>I have an invite</strong> and tap
  Open. The invite is the part after the <code>#</code>; Z reads it from the
  link and never sends it anywhere.</p>

  <h2>This page never received your invite</h2>
  <p>The invite is the part of the link after the <code>#</code>. Browsers do
  not send that part to a server — it reached your device and stopped there.
  So this page is the same page everyone gets: it cannot tell that an invite
  exists, or who sent it. That is not a promise we are asking you to take on
  trust; it is how the web works, and your browser's network tab will show
  you the request that was made.</p>

  <h2>What happens when you open it in the app</h2>
  <p>The invite works once and then expires. Finishing it shows you and the
  person who invited you the same eight-digit number: read it to each other,
  and if it matches, nobody was in the middle — not us, not the network, not
  whoever could see the message that carried the link. If it does not match,
  the app's only offer is to stop.
  <a href="/how-it-works">How it works</a>.</p>
  <p class="muted">Nobody invited you? <a href="/download">Install Z</a> and
  you can invite someone yourself. Google Play and the Google Play logo are
  trademarks of Google LLC.</p>
`
);

/**
 * The page a public introduction link lands on (39.2; ADR 0032, PROTOCOL
 * §21.9): `https://www.zmessengers.com/c#zi1.<code>`.
 *
 * Unlisted, like /i: a link is something somebody published, not a place to
 * browse to. The code is in the fragment, which no browser sends, so this is
 * the same page for every link, and no script on it could read the code even
 * if one were added (none is: the site has no scripts, which
 * server/test/pages.test.js holds over every route). No build's Android
 * filter claims /c yet — the release that turns links on adds it — so this
 * is what a tap opens until then, and what a build too old to read a link
 * opens after: it says to open the link in Z, or update Z, and paste it there.
 * And it says, as the app does before anything is sent, that a link verifies
 * nothing.
 */
const LINK_HTML = page(
  '/c',
  'A public link to someone on Z',
  'This is a public link to someone on Z, a messenger with no account and no phone number. Open it in Z, or update Z and paste it there. A link verifies nothing.',
  `
  <h1>A public link to someone on Z</h1>
  <p class="lead">Somebody published this link so that people can ask to
  connect with them on Z, a messenger with no account, no phone number and a
  relay that holds nothing. Open it in Z to send them a request.</p>

  <div class="btns">
    <a class="btn" href="${PLAY}">Get Z — Google Play</a>
    <a class="btn alt" href="${RELEASES}">Android (APK)</a>
  </div>
  <p class="muted">Android 7.0 or newer. Windows, macOS and Linux builds are
  on the <a href="/download">download page</a>.</p>

  <h2>Already have Z, and it did not open?</h2>
  <p>Copy this page's address, open Z, go to <strong>Add contact →
  Paste</strong>, paste it and tap the button. If Z says it cannot read it,
  update Z first: public links are newer than the version you have. The link
  is the part after the <code>#</code>; Z reads it there and sends nothing
  until you say so.</p>

  <h2>A link verifies nothing</h2>
  <p>Anyone can put a link on a page, and whoever controls the page can change
  it. If you send a request, whoever made the link sees your name and your
  contact code, and nothing else happens unless they accept. If they do,
  compare safety numbers with them before you trust that they are who the page
  says. <a href="/verify">How verifying works</a>.</p>

  <h2>This page never received the link</h2>
  <p>The link's code is the part after the <code>#</code>. Browsers do not send
  that part to a server, so this page is the same page everyone gets: it cannot
  tell which link brought you here, or whose it is.</p>
  <p class="muted">Google Play and the Google Play logo are trademarks of
  Google LLC.</p>
`
);

// path → html, used by the server's request listener and by the tests.
const ROUTES = new Map([
  ['/', LANDING_HTML],
  ['/index.html', LANDING_HTML],
  ['/how-it-works', HOW_IT_WORKS_HTML],
  ['/privacy', PRIVACY_HTML],
  ['/download', DOWNLOAD_HTML],
  ['/security', SECURITY_HTML],
  ['/verify', VERIFY_HTML],
  ['/features', FEATURES_HTML],
  ['/self-host', SELF_HOST_HTML],
  ['/devices', DEVICES_HTML],
  ['/backup', BACKUP_HTML],
  ['/about', ABOUT_HTML],
  ['/i', INVITE_HTML],
  ['/c', LINK_HTML],
]);

// Trailing-slash forms answer identically, so a sitelink cannot 404 on a
// stray slash.
for (const [path, html] of [...ROUTES]) {
  if (path !== '/' && !path.endsWith('/')) ROUTES.set(`${path}/`, html);
}

// RFC 9116. Served at /.well-known/security.txt so a researcher who has found
// something does not have to guess where to send it — the commonest reason a
// report never arrives is that there was nowhere obvious to put it.
//
// `Expires` is mandatory and is a promise that this file is still being
// looked after. server/test/security_txt.test.js FAILS once it is in the past,
// so the file cannot quietly rot into a dead contact address.
const SECURITY_TXT = `# Z (z-messanger) — security contact
# Policy, scope and safe harbour: https://github.com/FluffyHorizon1/z-messanger/blob/main/docs/VDP.md

Contact: https://github.com/FluffyHorizon1/z-messanger/security/advisories/new
Contact: mailto:support@securedcybersolutions.co.uk
Expires: 2027-09-09T00:00:00.000Z
Preferred-Languages: en
Canonical: https://www.zmessengers.com/.well-known/security.txt
Policy: https://github.com/FluffyHorizon1/z-messanger/blob/main/docs/VDP.md
Acknowledgments: https://github.com/FluffyHorizon1/z-messanger/blob/main/docs/VDP.md#thanks
`;

// Crawlers. Cloudflare may prepend its own content-signals comment when the
// origin does not serve this file; a real robots.txt is what carries the
// sitemap. /health and /metrics are operational, not pages.
const ROBOTS_TXT = `User-agent: *
Allow: /

Disallow: /health
Disallow: /metrics
Disallow: /latest.json

Sitemap: ${ORIGIN}/sitemap.xml
`;

const SITEMAP_XML = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${['/', ...PAGES.map(([path]) => path), '/i', '/c']
  .map((path) => `  <url><loc>${canonicalUrl(path)}</loc></url>`)
  .join('\n')}
</urlset>
`;

module.exports = {
  LANDING_HTML, PRIVACY_HTML, SECURITY_TXT,
  FAVICON_SVG, FAVICON_ICO,
  ROUTES, PAGES, STYLE, androidAssetLinks, latestJson,
  ROBOTS_TXT, SITEMAP_XML, ORIGIN,
};
