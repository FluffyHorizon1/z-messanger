'use strict';

// The relay doubles as the host for zmessengers.com's public pages: the
// landing page, the privacy policy (Google Play requires a public
// privacy-policy URL) and the pages the search ads link to. These must be
// served without touching disk and without disturbing /health or the
// WebSocket endpoint.
//
// Two failure modes are specifically guarded here. A sitelink pointing at a
// path the relay does not answer is an ad disapproval, so every listed page
// and every internal link is fetched. And the site's palette is the app's
// palette — it is checked against app/lib/ui/theme.dart so the two cannot
// drift apart silently.

const test = require('node:test');
const assert = require('node:assert');
const http = require('http');

const { createServer } = require('../server.js');

let httpServer, port;

function get(path) {
  return new Promise((resolve, reject) => {
    http
      .get(`http://127.0.0.1:${port}${path}`, (res) => {
        let body = '';
        res.on('data', (d) => (body += d));
        res.on('end', () =>
          resolve({
            status: res.statusCode,
            type: res.headers['content-type'],
            body,
          })
        );
      })
      .on('error', reject);
  });
}

test.before(async () => {
  ({ httpServer } = createServer({ pushSender: null }));
  await new Promise((res) => httpServer.listen(0, '127.0.0.1', res));
  port = httpServer.address().port;
});

test.after(async () => {
  if (httpServer.closeAllConnections) httpServer.closeAllConnections();
  await new Promise((res) => httpServer.close(res));
});

test('/ serves the landing page as HTML', async () => {
  const r = await get('/');
  assert.strictEqual(r.status, 200);
  assert.ok(r.type.includes('text/html'));
  // Assert the hero exists, not its wording — copy changes should not fail
  // this, but a landing page that lost its headline should.
  assert.ok(/<h1>[^<]{20,}<\/h1>/.test(r.body), 'landing hero missing');
  assert.ok(r.body.includes('/privacy'), 'privacy link missing');
});

test('/privacy serves the privacy policy as HTML', async () => {
  const r = await get('/privacy');
  assert.strictEqual(r.status, 200);
  assert.ok(r.type.includes('text/html'));
  assert.ok(r.body.includes('Privacy policy'), 'title missing');
  assert.ok(r.body.includes('RAM only'), 'RAM-only statement missing');
  assert.ok(r.body.includes('Firebase'), 'push disclosure missing');
});

test('/health still serves relay stats as JSON', async () => {
  const r = await get('/health');
  assert.strictEqual(r.status, 200);
  const j = JSON.parse(r.body);
  assert.strictEqual(j.ok, true);
  assert.strictEqual(j.storage, 'ram-only');
});

test('unknown paths 404 with the plain relay banner', async () => {
  const r = await get('/nope');
  assert.strictEqual(r.status, 404);
  assert.ok(r.body.includes('Z relay'));
});

const { PAGES, ROUTES, STYLE } = require('../pages.js');

// Every path that serves a full page, including the ones deliberately absent
// from PAGES (and therefore from the nav and footer): /i is reached from an
// invite link, and /c from a public introduction link (39.2), never by
// browsing, but they are still public pages and the site-wide sweeps below
// must cover them.
const UNLISTED = ['/i', '/c'];
const ALL_PAGES = ['/', ...PAGES.map(([path]) => path), ...UNLISTED];

test('every page in the site list is served as HTML, with nav and footer', async () => {
  for (const [path, label] of PAGES) {
    const r = await get(path);
    assert.strictEqual(r.status, 200, `${path} (${label}) did not serve`);
    assert.ok(r.type.includes('text/html'), `${path} is not HTML`);
    assert.ok(r.body.includes('<nav>'), `${path} has no nav`);
    assert.ok(r.body.includes('<main id="content">'), `${path} has no main landmark`);
    assert.ok(r.body.includes('class="skip" href="#content"'), `${path} has no skip link`);
    assert.ok(r.body.includes('<footer>'), `${path} has no footer`);
    assert.ok(
      r.body.includes(`<link rel="canonical" href="https://www.zmessengers.com${path}">`),
      `${path} has no canonical URL`
    );
    assert.ok(/<meta name="description" content="[^"]{40,}">/.test(r.body),
      `${path} has no usable meta description`);
  }
});

test('trailing-slash forms answer too (a sitelink must not 404 on a slash)', async () => {
  for (const [path] of PAGES) {
    const r = await get(`${path}/`);
    assert.strictEqual(r.status, 200, `${path}/ did not serve`);
  }
});

test('every internal link on every page resolves to a served route', async () => {
  const seen = new Set();
  for (const path of ALL_PAGES) {
    const r = await get(path);
    for (const m of r.body.matchAll(/href="(\/[^"#]*)"/g)) {
      const target = m[1];
      if (seen.has(target)) continue;
      seen.add(target);
      const hit = await get(target);
      assert.strictEqual(hit.status, 200, `${path} links to ${target}, which is ${hit.status}`);
    }
  }
  assert.ok(seen.size >= PAGES.length, 'suspiciously few internal links checked');
});

test('the site palette is the app palette (app/lib/ui/theme.dart)', () => {
  const fs = require('fs');
  const path = require('path');
  const themePath = path.join(__dirname, '..', '..', 'app', 'lib', 'ui', 'theme.dart');
  const theme = fs.readFileSync(themePath, 'utf8');
  // Both palettes appear in theme.dart in order: dark first, then light.
  const tokenPairs = (name) =>
    [...theme.matchAll(new RegExp(`${name}: Color\\(0xFF([0-9A-Fa-f]{6})\\)`, 'g'))].map(
      (m) => `#${m[1].toUpperCase()}`
    );
  const checks = [
    ['bg', '--bg'], ['surface', '--surface'], ['surfaceAlt', '--surface-alt'],
    ['accent', '--accent'], ['onAccent', '--on-accent'],
    ['textPrimary', '--text'], ['textSecondary', '--text-dim'],
    ['divider', '--divider'], ['ok', '--ok'], ['warn', '--warn'], ['danger', '--danger'],
  ];
  const cssValues = (v) =>
    [...STYLE.matchAll(new RegExp(`${v}: (#[0-9A-Fa-f]{6});`, 'g'))].map((m) =>
      m[1].toUpperCase()
    );
  for (const [dartName, cssVar] of checks) {
    const fromDart = tokenPairs(dartName);
    const fromCss = cssValues(cssVar);
    assert.strictEqual(fromDart.length, 2, `${dartName}: expected dark + light in theme.dart`);
    assert.strictEqual(fromCss.length, 2, `${cssVar}: expected dark + light in the stylesheet`);
    assert.deepStrictEqual(fromCss, fromDart, `${cssVar} does not match theme.dart ${dartName}`);
  }
});

test('the stylesheet follows the system colour scheme', async () => {
  const r = await get('/');
  assert.ok(r.body.includes('color-scheme: dark light'), 'color-scheme not declared');
  assert.ok(
    r.body.includes('@media (prefers-color-scheme: light)'),
    'no light-scheme block'
  );
  assert.ok(
    r.body.includes('<meta name="theme-color" media="(prefers-color-scheme: light)"'),
    'no light theme-color'
  );
});

test('the browser chrome colour matches the palette too', async () => {
  const r = await get('/');
  // These are hardcoded in the <head> rather than read from the CSS variables,
  // so the palette test above does not cover them — and they were left on the
  // previous brand when the app rebranded.
  const bgDark = /--bg: (#[0-9A-Fa-f]{6});/.exec(STYLE)[1];
  const bgLight = /--bg: (#[0-9A-Fa-f]{6});/g;
  const both = [...STYLE.matchAll(/--bg: (#[0-9A-Fa-f]{6});/g)].map((m) => m[1]);
  assert.strictEqual(both.length, 2, 'expected a dark and a light --bg');
  assert.ok(
    r.body.includes(`<meta name="theme-color" media="(prefers-color-scheme: dark)" content="${both[0]}">`),
    `dark theme-color does not match --bg ${both[0]}`
  );
  assert.ok(
    r.body.includes(`<meta name="theme-color" media="(prefers-color-scheme: light)" content="${both[1]}">`),
    `light theme-color does not match --bg ${both[1]}`
  );
});

test('the site does not claim an audit it has not had', async () => {
  const r = await get('/security');
  assert.ok(/not yet<\/b> had an external security audit/.test(r.body),
    'the security page must state the audit status plainly');
});

test('the download page routes Android to the live Play listing', async () => {
  const r = await get('/download');
  assert.ok(
    r.body.includes('https://play.google.com/store/apps/details?id=com.zmessenger.www'),
    'no link to the Play listing'
  );
  assert.ok(
    /trademarks of\s+Google LLC/.test(r.body),
    'Play trademark attribution missing'
  );
  assert.ok(
    !/in preparation|coming soon/i.test(r.body),
    'the page still says the listing is pending'
  );
  // The APK stays reachable: Play is a route to the app, not the only one.
  assert.ok(r.body.includes('releases/latest'), 'direct download removed');
});

test('no page claims the Play listing is still pending', async () => {
  for (const path of ALL_PAGES) {
    const r = await get(path);
    assert.ok(
      !/(Play listing|listing) is in preparation|Play listing coming soon/i.test(r.body),
      `${path} still describes Play as pending`
    );
  }
});

test('every repository document the site links to actually exists', () => {
  const fs = require('fs');
  const path = require('path');
  const root = path.join(__dirname, '..', '..');
  const linked = new Set();
  for (const [, html] of ROUTES) {
    for (const m of html.matchAll(/href="[^"]*\/blob\/main\/([^"]+)"/g)) linked.add(m[1]);
  }
  assert.ok(linked.size > 0, 'no repository documents linked — did the links change shape?');
  for (const rel of linked) {
    assert.ok(fs.existsSync(path.join(root, rel)), `the site links to ${rel}, which is not in the repo`);
  }
});

test('nothing the site serves carries a personal address', async () => {
  // The public contact is the company support address on the Play listing,
  // not anyone's personal mailbox. This covers the pages and security.txt.
  for (const path of ALL_PAGES) {
    const r = await get(path);
    assert.ok(
      !/finnianbond|@gmail\.com/i.test(r.body),
      `${path} carries a personal address`
    );
  }
  const sec = await get('/.well-known/security.txt');
  assert.ok(!/finnianbond|@gmail\.com/i.test(sec.body), 'security.txt carries a personal address');
  assert.ok(
    sec.body.includes('mailto:support@securedcybersolutions.co.uk'),
    'security.txt lost its support contact'
  );
});

function getBuf(path) {
  return new Promise((resolve, reject) => {
    http
      .get(`http://127.0.0.1:${port}${path}`, (res) => {
        const chunks = [];
        res.on('data', (d) => chunks.push(d));
        res.on('end', () =>
          resolve({
            status: res.statusCode,
            type: res.headers['content-type'],
            length: Number(res.headers['content-length']),
            body: Buffer.concat(chunks),
          })
        );
      })
      .on('error', reject);
  });
}

function pngSize(buf) {
  assert.strictEqual(buf.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
  assert.strictEqual(buf.toString('ascii', 12, 16), 'IHDR');
  return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
}

test('the tab icon is served in both formats, and every page points at it', async () => {
  const svg = await get('/favicon.svg');
  assert.strictEqual(svg.status, 200);
  assert.ok(svg.type.includes('image/svg+xml'), `favicon.svg served as ${svg.type}`);
  assert.ok(svg.body.includes('<svg'), 'favicon.svg is not SVG');

  const ico = await get('/favicon.ico');
  assert.strictEqual(ico.status, 200, 'browsers request /favicon.ico whether or not it is linked');
  assert.ok(ico.type.includes('image/x-icon'), `favicon.ico served as ${ico.type}`);

  for (const path of ALL_PAGES) {
    const r = await get(path);
    assert.ok(
      r.body.includes('<link rel="icon" href="/favicon.svg"'),
      `${path} has no tab icon`
    );
    assert.ok(
      r.body.includes('<link rel="apple-touch-icon" href="/apple-touch-icon.png"'),
      `${path} still points the home-screen icon at the SVG`
    );
    assert.ok(!r.body.includes('apple-touch-icon" href="/favicon.svg"'),
      `${path} still uses the SVG as an apple touch icon`);
  }
});

test('the share image and the home-screen icon are small PNGs of the right size', async () => {
  const { OG_PNG, APPLE_TOUCH_PNG } = require('../pages.js');
  const og = await getBuf('/og.png');
  assert.strictEqual(og.status, 200);
  assert.ok(og.type.includes('image/png'), og.type);
  assert.deepStrictEqual(pngSize(og.body), { width: 1200, height: 630 });
  assert.ok(og.body.equals(OG_PNG));
  // A flat card. Well under a photo, so a share fetch is not a download.
  assert.ok(og.body.length < 80 * 1024, `og.png is ${og.body.length} bytes`);

  const icon = await getBuf('/apple-touch-icon.png');
  assert.strictEqual(icon.status, 200);
  assert.ok(icon.type.includes('image/png'), icon.type);
  assert.deepStrictEqual(pngSize(icon.body), { width: 180, height: 180 });
  assert.ok(icon.body.equals(APPLE_TOUCH_PNG));
  assert.ok(icon.body.length < 16 * 1024, `touch icon is ${icon.body.length} bytes`);

  const share = 'https://www.zmessengers.com/og.png';
  for (const path of ALL_PAGES) {
    const r = await get(path);
    assert.ok(r.body.includes(`<meta property="og:image" content="${share}">`), `${path} og:image`);
    assert.ok(r.body.includes('<meta property="og:image:width" content="1200">'), `${path} width`);
    assert.ok(r.body.includes('<meta property="og:image:height" content="630">'), `${path} height`);
    assert.ok(
      r.body.includes('<meta property="og:image:alt" content="Z. A messenger whose server has nothing worth taking.">'),
      `${path} alt`
    );
    assert.ok(r.body.includes('<meta name="twitter:card" content="summary_large_image">'), `${path} card`);
    assert.ok(r.body.includes(`<meta name="twitter:image" content="${share}">`), `${path} twitter image`);
    // The image is same-origin, which is what img-src 'self' allows.
    assert.ok(!/og:image" content="https?:\/\/(?!www\.zmessengers\.com)/.test(r.body),
      `${path} share image is not same-origin`);
  }
  const home = await getWithHeaders('/');
  assert.ok(home.headers['content-security-policy'].includes("img-src 'self'"));
});

test('copy matches what this version of the app actually does', async () => {
  const pages = [];
  for (const path of ALL_PAGES) pages.push({ path, body: (await get(path)).body });
  const all = pages.map((p) => p.body).join('\n');

  const features = pages.find((p) => p.path === '/features').body.replace(/\s+/g, ' ');
  assert.ok(/plays inline on Android and macOS/.test(features), 'inline video platforms');
  assert.ok(/Windows and Linux it stays a file card with Save/.test(features), 'desktop video');
  assert.ok(/is Android only/.test(features), 'camera and gallery');
  assert.ok(!/Video plays inline on Android;/.test(features), 'old Android-only video sentence');
  assert.ok(/largest file Z sends is 24 MiB/.test(features), 'file cap on features');

  const how = pages.find((p) => p.path === '/how-it-works').body.replace(/\s+/g, ' ');
  assert.ok(how.includes('The largest file Z sends is 24 MiB'), 'file cap on how-it-works');

  for (const { path, body } of pages) {
    assert.ok(!/quantum-proof/i.test(body), `${path} says quantum-proof`);
    assert.ok(!/Ready for quantum/.test(body), `${path} implies the product is quantum-ready`);
    assert.ok(!/\bopen source\b/i.test(body.replace(/not open\s+source/gi, '')),
      `${path} calls Z open source`);
    assert.ok(!/blob\/v4\.9\.2\//.test(body), `${path} links a release tag for a current document`);
  }

  const home = pages.find((p) => p.path === '/').body;
  assert.ok(home.includes('Reproducible Android builds'), 'home does not scope reproducible builds');
  assert.ok(home.includes('there is no iOS build'), 'home omits the missing iOS build');
  assert.ok(home.includes('is optional: from version 4.11.0 you can choose to claim one'), 'home says handles are optional');
  assert.ok(!home.includes('does not offer handles'), 'home still says handles are not offered');
  const privacy = pages.find((p) => p.path === '/privacy').body;
  assert.ok(/handle[\s\S]{0,400}witness[\s\S]{0,200}IP address/.test(privacy), 'privacy says the witness sees your IP address');
  assert.ok(privacy.includes('same operator'), 'privacy does not call the witness independent');
  assert.ok(/about\s+every 15 minutes while the app is open/.test(privacy), 'privacy says a handle holder contacts the witness while the app is open');
  assert.ok(/Nothing goes to either if\s+you never claim or look up a handle/.test(privacy), 'privacy keeps handles optional');
  assert.ok(!/independent witness/i.test(privacy), 'privacy claims an independent witness');
  assert.ok(home.includes('Post-quantum after the first round trip'), 'PQ heading');

  const download = pages.find((p) => p.path === '/download').body;
  assert.ok(download.includes('reproducible Android builds'), 'download scopes the rebuild');
  assert.ok(download.includes('desktop builds have not been measured'), 'desktop measured');
  assert.ok(download.includes('There is no iOS build'), 'download iOS');
  assert.ok(download.includes('Windows, macOS and Linux builds are unsigned'), 'desktop signing');
  assert.ok(download.includes('blob/main/SECURITY.md'), 'fingerprints point at main');
  assert.ok(download.includes('SHA256SUMS.txt'), 'checksums stay');
  assert.ok(!/>reproducible builds</.test(download), 'unscoped reproducible-builds link text');

  const security = pages.find((p) => p.path === '/security').body.replace(/\s+/g, ' ');
  assert.ok(security.includes('Reproducible Android builds'), 'security scopes the rebuild');
  assert.ok(/from a conversation's first round trip/i.test(security), 'PQ starts after the round trip');

  const about = pages.find((p) => p.path === '/about').body;
  assert.ok(/not open\s+source/.test(about), 'about states the licence');

  assert.ok(!/voice call|video call/i.test(all), 'the site offers calls');
});

test('the privacy policy says what a live handle sends, and who sees it', async () => {
  // From 4.11.0 the app pins the handle log and its witness
  // (app/lib/core/handles.dart). A phone that holds a live handle reads the
  // handle's record from the log before every read of its inbox — 3 to 30
  // seconds after the app comes to the front, then every 10 to 20 minutes
  // while it stays there (_recordBeforeDrain, then _resolve) — and asks the
  // witness only when the record it holds is ten minutes old: so the log is
  // asked at least as often as the witness. Both hosts are reached through
  // Cloudflare. While the log holds fewer than 32 handles a lookup asks for
  // all of them (handleBitsFor is 0 below 64), and a handle given up stays in
  // the log. The page promises a new effective date for a material change.
  const privacy = (await get('/privacy')).body.replace(/\s+/g, ' ');
  assert.ok(privacy.includes('Effective 3 December 2026'),
    'the effective date is the date the handle text changed');
  assert.ok(/applies to the Z app[^<]*handles\.zmessengers\.com[^<]*handle-witness\.zmessengers\.com/.test(privacy),
    'the scope line names the handle log and its witness');
  assert.ok(/log's operator also sees your IP address each time the phone that holds a handle reads the handle's inbox/.test(privacy),
    'the handle log is asked at every read of a holder\'s inbox, not only the witness');
  assert.ok(/a phone that holds a handle contacts both about every 15 minutes while the app is open/.test(privacy),
    'the choices list says a holder contacts the log as well as the witness');
  assert.ok(/every handle in the log, while it holds fewer than 32/.test(privacy),
    'a lookup in a log of fewer than 32 handles hides among all of them, not 32 to 64');
  assert.ok(/the handle log and its witness — is reached through Cloudflare/.test(privacy),
    'Cloudflare is named in front of the handle log and its witness');
  assert.ok(/stays in the public handle log for good, even after you give the handle up/.test(privacy),
    'a handle given up stays in the log');
  assert.ok(!/if you mean it to go/.test(privacy), 'giving a handle up does not make its record go');
});

test('the features page states the group cap and the file-to-group cap', async () => {
  const r = await get('/features');
  const text = r.body.replace(/\s+/g, ' ');
  assert.ok(/at most 128 people/.test(text), 'group size');
  assert.ok(/you included/.test(text), '128 counts you');
  assert.ok(/no broadcast channel/.test(text), 'no broadcast');
  assert.ok(/more than 256 MB/.test(text), 'file cap');
  assert.ok(/about 2\.4 times/.test(text), 'per-copy expansion');
  assert.ok(/24 MiB file/.test(text) && /four recipients/.test(text), 'largest file');
  assert.ok(/1 MiB photo to 91/.test(text), 'photo fan-out');
  assert.ok(/your own devices counted/.test(text), 'own devices count');
  assert.ok(/file to one person is not/.test(text), 'direct files are not capped this way');
  assert.ok(/people who are offline/.test(text), 'the cap is one send, not the whole relay');
});

// ---------------------------------------------------------------------------
// 17.3b — Digital Asset Links, so an invite link opens the app rather than a
// chooser. The fingerprint is not in this repository: it belongs to the Play
// App Signing key, which only the account holder can read out of the Play
// Console, so it arrives as ANDROID_CERT_SHA256. Everything about the shape
// of the answer is testable without knowing the value.

const { androidAssetLinks } = require('../pages.js');
const FAKE_PRINT = new Array(32).fill('AB').join(':');

test('assetlinks: nothing is claimed until a fingerprint is configured',
  async () => {
    delete process.env.ANDROID_CERT_SHA256;
    const r = await get('/.well-known/assetlinks.json');
    assert.strictEqual(r.status, 404,
      'an unverifiable claim about which app owns these links is worse than none');
    assert.strictEqual(androidAssetLinks(undefined), null);
    assert.strictEqual(androidAssetLinks(''), null);
    // Anything that is not a 32-byte colon-separated hex fingerprint is not
    // one, and half a file is worse than no file: Android rejects the lot.
    for (const junk of ['not a fingerprint', 'AA:BB', FAKE_PRINT.slice(0, -1)]) {
      assert.strictEqual(androidAssetLinks(junk), null, junk);
    }
  });

test('assetlinks: with a fingerprint it is the file Android expects',
  async () => {
    process.env.ANDROID_CERT_SHA256 = FAKE_PRINT.toLowerCase();
    try {
      const r = await get('/.well-known/assetlinks.json');
      assert.strictEqual(r.status, 200);
      assert.ok(r.type.includes('application/json'), `served as ${r.type}`);
      const j = JSON.parse(r.body);
      assert.ok(Array.isArray(j) && j.length === 1);
      assert.deepStrictEqual(j[0].relation,
        ['delegate_permission/common.handle_all_urls']);
      assert.strictEqual(j[0].target.namespace, 'android_app');
      assert.strictEqual(j[0].target.package_name, 'com.zmessenger.www');
      // Upper case, as Android publishes it, whatever case it was configured in.
      assert.deepStrictEqual(j[0].target.sha256_cert_fingerprints, [FAKE_PRINT]);

      // A key rotation needs both listed at once, or every install on the old
      // key stops verifying the day the new one ships.
      const other = new Array(32).fill('CD').join(':');
      const two = JSON.parse(androidAssetLinks(`${FAKE_PRINT}, ${other}`));
      assert.deepStrictEqual(two[0].target.sha256_cert_fingerprints,
        [FAKE_PRINT, other]);
    } finally {
      delete process.env.ANDROID_CERT_SHA256;
    }
  });

const { latestJson } = require('../pages.js');

test('/latest.json is not served until a version is configured (24.4)',
  async () => {
    delete process.env.Z_LATEST_VERSION;
    const r = await get('/latest.json');
    assert.strictEqual(r.status, 404,
      'an unset version is no claim, not a claim of 0');
    assert.strictEqual(latestJson(undefined), null);
    assert.strictEqual(latestJson(''), null);
    // A string that is not a plain semver is treated as unset, so a typo
    // cannot ship a junk "latest" to every client.
    for (const junk of ['latest', 'v3.7.0', '3.7', 'three.seven', '3.7.0.1']) {
      assert.strictEqual(latestJson(junk), null, junk);
    }
  });

test('/latest.json with a version is the file the client expects (24.4)',
  async () => {
    process.env.Z_LATEST_VERSION = '3.7.0';
    try {
      const r = await get('/latest.json');
      assert.strictEqual(r.status, 200);
      assert.ok(r.type.includes('application/json'), `served as ${r.type}`);
      const j = JSON.parse(r.body);
      assert.strictEqual(j.version, '3.7.0');
      assert.ok(/\/releases\/latest$/.test(j.url), `url was ${j.url}`);
      // Two keys and nothing else: the body names no user, no routing id,
      // no per-request anything — it is the same file for everyone.
      assert.deepStrictEqual(Object.keys(j).sort(), ['url', 'version']);
    } finally {
      delete process.env.Z_LATEST_VERSION;
    }
  });

test('assetlinks: the app link it authorises is the one the manifest claims',
  () => {
    // Two files, one claim, in different languages and different repositories'
    // worth of tooling. If they drift, the link silently opens a chooser.
    const fs = require('fs');
    const path = require('path');
    const manifest = fs.readFileSync(
      path.join(__dirname, '..', '..', 'app', 'android', 'app', 'src', 'main',
        'AndroidManifest.xml'),
      'utf8'
    );
    assert.ok(manifest.includes('android:host="zmessengers.com"'),
      'the manifest does not claim zmessengers.com');
    // The path itself, not a prefix (2026-10-16): a prefix of /i also claims
    // /index.html and every other page whose path begins with the letter.
    assert.ok(manifest.includes('android:path="/i"'),
      'the manifest does not claim /i');
    assert.ok(!/android:pathPrefix="\/i"/.test(manifest),
      'the manifest claims /i as a prefix, and with it every page beginning with the letter');
    assert.ok(manifest.includes('android:autoVerify="true"'),
      'without autoVerify the assetlinks file is never fetched');
    const pkg = JSON.parse(androidAssetLinks(FAKE_PRINT))[0].target.package_name;
    assert.ok(manifest.includes(`package="${pkg}"`) ||
      fs.readFileSync(
        path.join(__dirname, '..', '..', 'app', 'android', 'app', 'build.gradle.kts'),
        'utf8').includes(pkg),
      `nothing in the Android build declares ${pkg}`);
  });

test('pages are embedded strings — no fs reads in pages.js', async () => {
  const fs = require('fs');
  const src = fs.readFileSync(require.resolve('../pages.js'), 'utf8');
  assert.ok(!src.includes('readFile'), 'pages.js must not read files');
  assert.ok(!src.includes('writeFile'), 'pages.js must not write files');
});

// ---------------------------------------------------------------------------
// 17.4 — the page an invite link lands on when Z is not installed yet.
//
// The invite is the part of the link after the `#`, which no browser sends to
// a server. That is the whole reason this page can exist without weakening
// anything: it is served identically to everyone and cannot know an invite
// exists. Three criteria from the phase plan, one test each.

const PLAY_URL = 'https://play.google.com/store/apps/details?id=com.zmessenger.www';

test('17.4 (1): /i and /i/ both serve the invite page, like every other route',
  async () => {
    for (const path of ['/i', '/i/']) {
      const r = await get(path);
      assert.strictEqual(r.status, 200, `${path} did not serve`);
      assert.ok(r.type.includes('text/html'), `${path} is not HTML`);
      assert.ok(/<h1>[^<]{20,}<\/h1>/.test(r.body), `${path} has no headline`);
      assert.ok(r.body.includes('<nav>'), `${path} has no nav`);
      assert.ok(r.body.includes('<main id="content">'), `${path} has no main landmark`);
      assert.ok(r.body.includes('class="skip" href="#content"'), `${path} has no skip link`);
      assert.ok(r.body.includes('<footer>'), `${path} has no footer`);
      assert.ok(/<meta name="description" content="[^"]{40,}">/.test(r.body),
        `${path} has no usable meta description`);
    }
    // Both forms are the same page, and the canonical points at the bare one
    // so a shared invite link cannot split its own indexing.
    const bare = await get('/i');
    const slashed = await get('/i/');
    assert.strictEqual(slashed.body, bare.body);
    assert.ok(
      bare.body.includes('<link rel="canonical" href="https://www.zmessengers.com/i">'),
      'no canonical URL'
    );
  });

test('17.4 (2): nothing on the site can read an invite fragment, and the relay never reflects one',
  async () => {
    // No page has a script, so no page can read location.hash — asserted over
    // every route rather than just /i, because the guarantee is only worth
    // having if it cannot be lost by someone adding a script elsewhere later.
    for (const [path, html] of ROUTES) {
      assert.ok(!/<script/i.test(html), `${path} has a script tag`);
      assert.ok(!/\son[a-z]+=/i.test(html), `${path} has an inline event handler`);
      assert.ok(!/javascript:/i.test(html), `${path} has a javascript: URL`);
      assert.ok(
        !/location\.hash|document\.location|window\.location/i.test(html),
        `${path} mentions the location object`
      );
    }
    // And nothing about a request comes back in a response, so a fragment
    // forged into the path by hand — the one way it could reach the relay at
    // all — is not echoed into a page, a header or an error.
    for (const forged of ['/i%23SECRETCODE', '/i?c=SECRETCODE', '/SECRETCODE']) {
      const r = await get(forged);
      assert.ok(!r.body.includes('SECRETCODE'), `${forged} was reflected in the body`);
    }
    const missed = await get('/i%23SECRETCODE');
    assert.strictEqual(missed.status, 404);
    assert.strictEqual(
      missed.body,
      'Z relay. Zero-knowledge, RAM-only. Connect via WebSocket.\n',
      'the 404 body must be a constant: anything built from the request could carry an invite'
    );
  });

test('17.4 (3): the invite page links to Play and to how-it-works, and the route text stays unique',
  async () => {
    const r = await get('/i');
    assert.ok(r.body.includes(PLAY_URL), 'no link to the Play listing');
    assert.ok(r.body.includes('href="/how-it-works"'), 'no link to how-it-works');
    assert.ok(/trademarks of Google\s+LLC/.test(r.body),
      'Play trademark attribution missing');

    // Google Ads refuses two sitelinks with the same text, and the nav and
    // footer are generated from PAGES — so a duplicate label or path there is
    // an ad disapproval waiting to happen.
    const labels = PAGES.map(([, label]) => label);
    const paths = PAGES.map(([path]) => path);
    assert.strictEqual(new Set(labels).size, labels.length, 'duplicate route text in PAGES');
    assert.strictEqual(new Set(paths).size, paths.length, 'duplicate route path in PAGES');

    // /i is not one of them: an invite is something you were sent, not a place
    // to browse to, and a sitelink pointing at it would be meaningless.
    assert.ok(!paths.includes('/i'), '/i must not be in the site navigation');
    for (const path of ['/', ...paths]) {
      const page = await get(path);
      assert.ok(!page.body.includes('href="/i"'), `${path} links to /i`);
    }
  });

// ---------------------------------------------------------------------------
// 39.2 — the page a public introduction link lands on (ADR 0032, PROTOCOL
// §21.9): `https://www.zmessengers.com/c#zi1.<code>`.
//
// The code is in the fragment, which no browser sends, so /c is one page for
// every link, as /i is for every invite. No build's Android filter claims /c
// yet (the release that turns links on adds it), so this page is what a tap
// opens until then, and what a build too old to read a link opens after.
//
// Criteria, one test each:
//   1. /c and /c/ serve the same page, with its headline, nav, footer,
//      description and a canonical URL of its own;
//   2. it is served with exactly the headers /i is — the same values, and no
//      header either has that the other lacks: the relay's page headers, no
//      Content-Security-Policy on either, and server.js unchanged;
//   3. nothing on it can read the fragment — no script, no inline handler, no
//      javascript: URL, no location object — and a code forged into the path
//      or the query is never echoed back;
//   4. it says what it is for: a public link to someone on Z, to open in Z or
//      update Z and paste there, that a link verifies nothing, and what a
//      request shows whoever made the link;
//   5. it is unlisted: not in the site's navigation, and no listed page links
//      to it.

function getWithHeaders(path) {
  return new Promise((resolve, reject) => {
    http
      .get(`http://127.0.0.1:${port}${path}`, (res) => {
        let body = '';
        res.on('data', (d) => (body += d));
        res.on('end', () =>
          resolve({ status: res.statusCode, headers: res.headers, body })
        );
      })
      .on('error', reject);
  });
}

test('39.2 (1): /c and /c/ serve the public-link page', async () => {
  for (const path of ['/c', '/c/']) {
    const r = await get(path);
    assert.strictEqual(r.status, 200, `${path} did not serve`);
    assert.ok(r.type.includes('text/html'), `${path} is not HTML`);
    assert.ok(/<h1>[^<]{20,}<\/h1>/.test(r.body), `${path} has no headline`);
    assert.ok(r.body.includes('<nav>'), `${path} has no nav`);
    assert.ok(r.body.includes('<main id="content">'), `${path} has no main landmark`);
    assert.ok(r.body.includes('class="skip" href="#content"'), `${path} has no skip link`);
    assert.ok(r.body.includes('<footer>'), `${path} has no footer`);
    assert.ok(/<meta name="description" content="[^"]{40,}">/.test(r.body),
      `${path} has no usable meta description`);
  }
  const bare = await get('/c');
  const slashed = await get('/c/');
  assert.strictEqual(slashed.body, bare.body);
  assert.ok(
    bare.body.includes('<link rel="canonical" href="https://www.zmessengers.com/c">'),
    'no canonical URL'
  );
  const invite = await get('/i');
  assert.notStrictEqual(bare.body, invite.body,
    'a public link is not an invite, and its page must not say it is one');
});

test('39.2 (2): /c is served with exactly the headers /i is', async () => {
  const strip = (h) => {
    const out = { ...h };
    delete out.date; // the one header that differs by the second
    return out;
  };
  const c = await getWithHeaders('/c');
  const i = await getWithHeaders('/i');
  assert.strictEqual(c.status, 200);
  assert.strictEqual(i.status, 200);
  const ch = strip(c.headers);
  const ih = strip(i.headers);
  // The length is the page's own; every other header is the same value.
  delete ch['content-length'];
  delete ih['content-length'];
  assert.deepStrictEqual(Object.keys(ch).sort(), Object.keys(ih).sort(),
    'the two pages carry different headers');
  assert.deepStrictEqual(ch, ih, 'the two pages carry different header values');
  assert.strictEqual(ch['content-type'], 'text/html; charset=utf-8');
  assert.strictEqual(ch['cache-control'], 'public, max-age=300');
  // The same policy on both. It forbids scripts, so a fragment still cannot
  // be read even if a later edit adds one (17.4 (2) asserts there is none
  // today). style-src allows the inline stylesheet the pages are built with.
  const csp = ch['content-security-policy'];
  assert.ok(csp && csp.includes("script-src 'none'"), csp);
  assert.ok(csp.includes("frame-ancestors 'none'"), csp);
  assert.strictEqual(ch['x-content-type-options'], 'nosniff');
  assert.strictEqual(ch['referrer-policy'], 'no-referrer');
  assert.strictEqual(ch['x-frame-options'], 'DENY');
  assert.ok(ch['permissions-policy'] && ch['permissions-policy'].includes('camera=()'));
  assert.strictEqual(ch['strict-transport-security'], 'max-age=15552000');
  assert.ok(!/includesubdomains/i.test(ch['strict-transport-security']));
});

test('39.2 (3): nothing on /c can read the fragment, and a code is never echoed',
  async () => {
    const html = ROUTES.get('/c');
    assert.ok(html, '/c is not a route');
    assert.ok(!/<script/i.test(html), '/c has a script tag');
    assert.ok(!/\son[a-z]+=/i.test(html), '/c has an inline event handler');
    assert.ok(!/javascript:/i.test(html), '/c has a javascript: URL');
    assert.ok(
      !/location\.hash|document\.location|window\.location/i.test(html),
      '/c mentions the location object'
    );
    const code = 'zi1.SECRETLINKCODE';
    for (const forged of [`/c%23${code}`, `/c?${code}`, `/c?c=${code}`,
      `/c/%23${code}`]) {
      const r = await get(forged);
      assert.ok(!r.body.includes('SECRETLINKCODE'),
        `${forged} was reflected in the body`);
    }
    // A query is not part of the route: the page is the same page.
    const queried = await get(`/c?c=${code}`);
    assert.strictEqual(queried.status, 200);
    assert.strictEqual(queried.body, ROUTES.get('/c'));
    const missed = await get(`/c%23${code}`);
    assert.strictEqual(missed.status, 404);
    assert.strictEqual(
      missed.body,
      'Z relay. Zero-knowledge, RAM-only. Connect via WebSocket.\n',
      'the 404 body must be a constant: anything built from the request could carry a link'
    );
  });

test('39.2 (4): /c says what a public link is, that this version cannot open one, and that it verifies nothing',
  async () => {
    const r = await get('/c');
    const text = r.body.replace(/\s+/g, ' ');
    assert.ok(/public link to someone on Z/.test(text), 'it does not say it is a Z public link');
    assert.ok(/does not open public links/.test(text), 'it presents public links as available');
    assert.ok(!/Open it in Z/.test(text), 'it tells the reader the shipped app can open the link');
    assert.ok(!/update Z/.test(text), 'it tells the reader an update turns public links on');
    assert.ok(/A link verifies nothing/.test(text), 'it does not say a link verifies nothing');
    assert.ok(/see your name and your contact code/.test(text),
      'it does not say what a request would show whoever made the link');
    assert.ok(r.body.includes(PLAY_URL), 'no link to the Play listing');
    assert.ok(r.body.includes('href="/verify"'), 'no link to how verifying works');
    assert.ok(/trademarks of\s+Google LLC/.test(r.body),
      'Play trademark attribution missing');
  });

test('the home page canonical is the www host that returns 200', async () => {
  const r = await get('/');
  assert.ok(
    r.body.includes('<link rel="canonical" href="https://www.zmessengers.com/">'),
    'home canonical must not be the apex, which 301s to www'
  );
  assert.ok(
    r.body.includes('<meta property="og:url" content="https://www.zmessengers.com/">'),
    'og:url missing'
  );
  assert.ok(!r.body.includes('https://zmessengers.com/'), 'an apex canonical survived');
});

test('mailto links are marked so Cloudflare does not rewrite them', async () => {
  // Email Address Obfuscation rewrites a bare mailto into
  // /cdn-cgi/l/email-protection and injects a script. That path 404s without
  // the script, and a script on these pages is what the no-script tests
  // exist to prevent. The email_off marker is Cloudflare's own opt-out.
  for (const path of ['/about', '/privacy']) {
    const r = await get(path);
    assert.ok(r.body.includes('<!--email_off-->'), `${path} email is not opted out`);
    assert.ok(
      r.body.includes('mailto:support@securedcybersolutions.co.uk'),
      `${path} lost the support address`
    );
  }
});

test('/robots.txt and /sitemap.xml list the public pages', async () => {
  const robots = await get('/robots.txt');
  assert.strictEqual(robots.status, 200);
  assert.ok(robots.type.includes('text/plain'), robots.type);
  assert.ok(robots.body.includes('Sitemap: https://www.zmessengers.com/sitemap.xml'));
  assert.ok(robots.body.includes('Disallow: /health'));
  assert.ok(robots.body.includes('Disallow: /metrics'));

  const map = await get('/sitemap.xml');
  assert.strictEqual(map.status, 200);
  assert.ok(map.type.includes('application/xml') || map.type.includes('text/xml'), map.type);
  const locs = [...map.body.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  const expected = ['/', ...PAGES.map(([p]) => p)].map((path) =>
    path === '/' ? 'https://www.zmessengers.com/' : `https://www.zmessengers.com${path}`
  );
  assert.deepStrictEqual(locs, expected);
  assert.ok(!map.body.includes('/health'), 'sitemap must not list /health');
});

test('/i and /c are noindex and are not in the sitemap', async () => {
  const map = await get('/sitemap.xml');
  for (const path of ['/i', '/c']) {
    const loc = `https://www.zmessengers.com${path}`;
    assert.ok(!map.body.includes(`<loc>${loc}</loc>`), `${loc} is still in the sitemap`);
    assert.ok(!map.body.includes(`<loc>${loc}/</loc>`), `${loc}/ is still in the sitemap`);
    for (const form of [path, `${path}/`]) {
      const r = await get(form);
      assert.strictEqual(r.status, 200, form);
      assert.ok(
        r.body.includes('<meta name="robots" content="noindex">'),
        `${form} is not noindex`
      );
    }
  }
  // A listed page stays indexable. noindex is not a site-wide default.
  for (const path of ['/', ...PAGES.map(([p]) => p)]) {
    const r = await get(path);
    assert.ok(!r.body.includes('name="robots"'), `${path} must stay indexable`);
  }
});

test('39.2 (5): /c is unlisted, like /i', async () => {
  const paths = PAGES.map(([path]) => path);
  assert.ok(!paths.includes('/c'), '/c must not be in the site navigation');
  for (const path of ['/', ...paths, '/i']) {
    const page = await get(path);
    assert.ok(!page.body.includes('href="/c"'), `${path} links to /c`);
  }
});
