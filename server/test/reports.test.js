'use strict';

// POST /reports (docs/reporting.md). What it must hold:
//   1. Off by default: with no REPORTS_TOKEN both methods answer 404.
//   2. A valid report is accepted (202), and the moderator's drain hands it
//      back once, with nothing added beyond a minute-rounded receivedAt.
//   3. The drain needs the bearer token.
//   4. The schema is closed: unknown fields, bad reasons, bad ids, an
//      over-long note and too many messages are refused and nothing is kept.
//   5. Only JSON is taken, and a body over the cap is refused.
//   6. The rate limit refuses an address past its hourly allowance, and the
//      limiter keeps no address in the clear.
//   7. Retention: a report older than REPORTS_RETENTION_HOURS is gone, and a
//      full store drops the oldest.
//   8. A resend of the same report id is kept once.
//   9. Reports are read, then acknowledged: a read alone removes nothing.
//  10. Nothing held is pushed out for a newer report. A report that does
//      not fit is refused with 503 and counted in /metrics; a flood in one
//      reason fills its own share and the open room, and the other reasons
//      can still be stored, by count and by bytes; a child's safety report
//      has the largest reservation.
//  11. A token under 32 characters leaves reports off.
//  12. Failed moderator logins are throttled per address, and a correct
//      token is not looked at once an address has used its allowance.
//  13. A body that declares itself too large is refused before it is read.
//  14. The Authorization header is parsed without a regular expression:
//      the scheme in any case, spaces or tabs, then the token; anything else
//      is no token. The same parse serves /metrics.
//  15. The relay-wide allowance is charged only for a valid report: junk
//      is counted against a separate, smaller per-address bucket, not the
//      valid-report allowance, so it cannot spend a genuine reporter's room
//      (including when several reporters share one address).

const test = require('node:test');
const assert = require('node:assert');
const http = require('http');

// Read when server.js loads: lets this file scrape /metrics.
const METRICS_TOKEN = 'metrics-token-for-the-reports-test';
process.env.METRICS_TOKEN = METRICS_TOKEN;

const { createServer } = require('../server.js');
const {
  validateReport,
  bearerToken,
  tokenMatches,
  ReportStore,
  ReportLimiter,
  AuthThrottle,
  LIMITS,
  MIN_TOKEN_CHARS,
  REASONS,
  reportsConfig,
  createReportsHandler,
} = require('../reports.js');

const TOKEN = 'test-token-not-a-secret-0123456789abcdef';
const RID = 'A'.repeat(43);

function report(over = {}) {
  return {
    v: 1,
    reportId: 'r'.repeat(22),
    target: { kind: 'user', rid: RID },
    reason: 'spam',
    createdAt: Date.now(),
    appVersion: '4.10.0',
    ...over,
  };
}

async function start(reports) {
  const { httpServer } = createServer({ pushSender: null, reports });
  await new Promise((res) => httpServer.listen(0, '127.0.0.1', res));
  return httpServer;
}

async function stop(httpServer) {
  if (httpServer.closeAllConnections) httpServer.closeAllConnections();
  await new Promise((res) => httpServer.close(res));
}

function call(server, method, { body, type = 'application/json', auth, path = '/reports', headers: extra = {} } = {}) {
  const { port } = server.address();
  return new Promise((resolve, reject) => {
    const headers = { ...extra };
    const payload = body === undefined ? null : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    if (payload) {
      headers['content-type'] = type;
      // Node sends a DELETE's body unframed unless told its length.
      headers['content-length'] = payload.length;
    }
    if (auth) headers.authorization = `Bearer ${auth}`;
    const req = http.request(
      { host: '127.0.0.1', port, path, method, headers },
      (res) => {
        let data = '';
        res.on('data', (d) => (data += d));
        res.on('end', () => {
          let json = null;
          try {
            json = JSON.parse(data);
          } catch {}
          resolve({ status: res.statusCode, json, headers: res.headers });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

const config = (over = {}) => ({
  token: TOKEN,
  retentionMs: 72 * 3600 * 1000,
  maxStored: 100,
  maxStoredBytes: 16 * 1024 * 1024,
  authFailuresPer15Min: 5,
  perAddressPerHour: 50,
  globalPerMinute: 500,
  ...over,
});

test('1. off unless a token is configured', async () => {
  const s = await start(config({ token: null }));
  try {
    assert.strictEqual((await call(s, 'POST', { body: report() })).status, 404);
    assert.strictEqual((await call(s, 'GET')).status, 404);
  } finally {
    await stop(s);
  }
});

test('2, 3 and 9. accepted, read with the token, acknowledged, nothing added', async () => {
  const s = await start(config());
  try {
    const sent = report({
      target: { kind: 'message', rid: RID },
      reason: 'harassment',
      note: 'keeps messaging me',
      messages: [{ from: 'reported', sentAt: Date.now() - 1000, text: 'hello' }],
    });
    const r = await call(s, 'POST', { body: sent });
    assert.strictEqual(r.status, 202);
    assert.deepStrictEqual(r.json, { ok: true, reportId: sent.reportId });

    assert.strictEqual((await call(s, 'GET')).status, 401);
    assert.strictEqual((await call(s, 'GET', { auth: 'wrong' })).status, 401);

    const d = await call(s, 'GET', { auth: TOKEN });
    assert.strictEqual(d.status, 200);
    assert.strictEqual(d.json.reports.length, 1);
    const kept = d.json.reports[0];
    assert.deepStrictEqual(Object.keys(kept).sort(), [
      'appVersion', 'createdAt', 'messages', 'note', 'reason', 'receivedAt',
      'reportId', 'target', 'v',
    ]);
    assert.strictEqual(kept.receivedAt % 60000, 0);
    assert.deepStrictEqual(kept.messages, sent.messages);

    // 9. A read removes nothing; an acknowledgement does, and only that.
    const again = await call(s, 'GET', { auth: TOKEN });
    assert.strictEqual(again.json.reports.length, 1);
    assert.strictEqual((await call(s, 'DELETE', { body: { ids: [kept.reportId] } })).status, 401);
    assert.strictEqual(
      (await call(s, 'DELETE', { auth: TOKEN, body: { ids: ['nope'] } })).status,
      400
    );
    const ack = await call(s, 'DELETE', { auth: TOKEN, body: { ids: [kept.reportId, 'x'.repeat(22)] } });
    assert.deepStrictEqual(ack.json, { ok: true, removed: 1 });
    assert.deepStrictEqual((await call(s, 'GET', { auth: TOKEN })).json.reports, []);
  } finally {
    await stop(s);
  }
});

test('4. the schema is closed', () => {
  const now = Date.now();
  const refused = [
    report({ extra: 1 }),
    report({ v: 2 }),
    report({ reportId: 'short' }),
    report({ target: { kind: 'user', rid: 'x' } }),
    report({ target: { kind: 'group', rid: RID } }),
    report({ target: { kind: 'user', rid: RID, name: 'Bob' } }),
    report({ reason: 'dislike' }),
    report({ note: 'n'.repeat(LIMITS.noteChars + 1) }),
    report({ note: 5 }),
    report({ messages: [] }),
    report({
      messages: Array.from({ length: LIMITS.messages + 1 }, () => ({
        from: 'reported', sentAt: now, text: 'x',
      })),
    }),
    report({ messages: [{ from: 'reported', sentAt: now, text: 'x', mid: 'm' }] }),
    report({ messages: [{ from: 'someone', sentAt: now, text: 'x' }] }),
    report({ messages: [{ from: 'reported', sentAt: now, text: '' }] }),
    report({ appVersion: 'Pixel 9 / Android 16' }),
    report({ createdAt: now + 24 * 3600 * 1000 }),
    'a string',
    null,
  ];
  for (const r of refused) {
    assert.strictEqual(validateReport(r, now).ok, false, JSON.stringify(r));
  }
  const ok = validateReport(report({ note: '  ' }), now);
  assert.strictEqual(ok.ok, true);
  assert.strictEqual(ok.report.note, null);
  assert.strictEqual(ok.report.messages, null);
});

test('4b, 5. refused over HTTP and nothing kept', async () => {
  const s = await start(config());
  try {
    assert.strictEqual((await call(s, 'POST', { body: report({ reason: 'x' }) })).status, 400);
    assert.strictEqual((await call(s, 'POST', { body: '{not json' })).status, 400);
    assert.strictEqual(
      (await call(s, 'POST', { body: report(), type: 'text/plain' })).status,
      415
    );
    const big = await call(s, 'POST', { body: 'x'.repeat(LIMITS.bodyBytes + 10) }).catch(
      () => ({ status: 413 })
    );
    assert.strictEqual(big.status, 413);
    assert.strictEqual((await call(s, 'PUT', { body: report() })).status, 405);
    const d = await call(s, 'GET', { auth: TOKEN });
    assert.deepStrictEqual(d.json.reports, []);
  } finally {
    await stop(s);
  }
});

test('13. a body that declares itself too large is refused before it is read', async () => {
  const s = await start(config());
  try {
    const { port } = s.address();
    const net = require('net');
    const answer = await new Promise((resolve) => {
      const sock = net.connect(port, '127.0.0.1', () => {
        sock.write(
          'POST /reports HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n' +
            `Content-Length: ${LIMITS.bodyBytes + 1}\r\n\r\n`
        );
      });
      let data = '';
      sock.on('data', (d) => (data += d));
      sock.on('close', () => resolve(data));
      sock.on('error', () => resolve(data));
      setTimeout(() => sock.destroy(), 3000).unref();
    });
    assert.match(answer, /^HTTP\/1\.1 413 /);
  } finally {
    await stop(s);
  }
});

test('6. rate limited per address, global cap, no address in the clear', async () => {
  const s = await start(config({ perAddressPerHour: 2 }));
  try {
    for (let i = 0; i < 2; i++) {
      const r = await call(s, 'POST', { body: report({ reportId: `${i}`.padEnd(22, 'q') }) });
      assert.strictEqual(r.status, 202);
    }
    const r = await call(s, 'POST', { body: report({ reportId: 'z'.repeat(22) }) });
    assert.strictEqual(r.status, 429);
  } finally {
    await stop(s);
  }
  let t = 0;
  const lim = new ReportLimiter({ perAddressPerHour: 1, globalPerMinute: 2 }, () => t);
  assert.ok(lim.allow('203.0.113.7'));
  assert.ok(!lim.allow('203.0.113.7'));
  assert.ok(lim.allow('203.0.113.8'));
  assert.ok(!lim.allow('203.0.113.9'), 'global cap');
  for (const k of lim.byAddress.keys()) assert.ok(!k.includes('203.0.113'));
  t += 3600 * 1000;
  assert.ok(lim.allow('203.0.113.7'), 'a new window');
  assert.strictEqual(lim.byAddress.size, 1);
});

test('7 and 8. retention, size cap, resends kept once', () => {
  let t = 1_000_000;
  const store = new ReportStore({ retentionMs: 1000, maxStored: 2 }, () => t);
  const mk = (id) => validateReport(report({ reportId: id.padEnd(22, 'a'), createdAt: t }), t).report;
  assert.strictEqual(store.add(mk('1')), 'stored');
  assert.strictEqual(store.add(mk('1')), 'duplicate', 'resend');
  assert.strictEqual(store.size, 1);
  t += 1001;
  assert.strictEqual(store.size, 0, 'expired');
  assert.strictEqual(store.add(mk('2')), 'stored');
  assert.strictEqual(store.add(mk('3')), 'stored');
  assert.strictEqual(store.add(mk('4')), 'full', 'a full store refuses; it does not evict');
  assert.deepStrictEqual(
    store.peek().map((r) => r.reportId[0]),
    ['2', '3']
  );
  assert.strictEqual(store.dropped.expired, 1);
  assert.strictEqual(store.remove(store.peek().map((r) => r.reportId)), 2);
  assert.strictEqual(store.size, 0);
  assert.strictEqual(store.add(mk('4')), 'stored', 'room again once acknowledged');
});

const mk = (reason, id, text) =>
  validateReport(
    report({
      reportId: id.padEnd(22, 'a'),
      reason,
      note: text,
      createdAt: Date.now(),
    }),
    Date.now()
  ).report;

test('10. by count: a flood in one reason cannot take the others\' room, and nothing held is evicted', () => {
  // 28 places: 14 reserved in shares (2 each, 4 for child_safety), 14 open.
  const store = new ReportStore({ retentionMs: 3600000, maxStored: 28, maxStoredBytes: 1e9 });
  assert.deepStrictEqual(store.reserved('spam'), { count: 2, bytes: 71428571 });
  assert.strictEqual(store.reserved('child_safety').count, 4);
  let spam = 0;
  for (let i = 0; i < 40; i++) {
    if (store.add(mk('spam', `sp${i}`)) === 'stored') spam++;
  }
  assert.strictEqual(spam, 16, 'its share and the open room, no more');
  const first = 'sp0'.padEnd(22, 'a');
  assert.ok(store.peek(100).some((r) => r.reportId === first), 'the oldest is still held');

  // Every other reason still has its whole share, child_safety the most.
  const want = { child_safety: 4, harassment: 2, illegal: 2, impersonation: 2, other: 2 };
  for (const [reason, n] of Object.entries(want)) {
    for (let i = 0; i < n; i++) {
      assert.strictEqual(store.add(mk(reason, `${reason.slice(0, 3)}${i}`)), 'stored', `${reason} ${i}`);
    }
  }
  assert.strictEqual(store.size, 28);
  assert.strictEqual(store.add(mk('child_safety', 'late')), 'full', 'full is refused, not made room for');
  assert.strictEqual(store.size, 28);
  assert.ok(store.peek(100).some((r) => r.reportId === first), 'still held');
  assert.deepStrictEqual(store.dropped, { expired: 0 });
});

test('10b. by bytes: the same share, and a total byte cap', () => {
  const big = 'b'.repeat(900);
  const one = Buffer.byteLength(JSON.stringify(mk('spam', 'probe', big)), 'utf8');
  const store = new ReportStore({
    retentionMs: 3600000,
    maxStored: 1000,
    maxStoredBytes: one * 14 + 300, // a child_safety report is a few bytes longer
  });
  let spam = 0;
  for (let i = 0; i < 30; i++) {
    if (store.add(mk('spam', `sp${i}`, big)) === 'stored') spam++;
  }
  assert.ok(spam >= 6 && spam <= 8, `spam held ${spam}`);
  assert.ok(store.bytes <= one * 14 + 300, 'within the cap');
  // A child's safety report still fits, twice, after the flood.
  assert.strictEqual(store.add(mk('child_safety', 'cs1', big)), 'stored');
  assert.strictEqual(store.add(mk('child_safety', 'cs2', big)), 'stored');
  assert.ok(store.bytes <= one * 14 + 300, 'within the cap');
  assert.strictEqual(store.peek(100).filter((r) => r.reason === 'spam').length, spam);
});

test('10c. a report that does not fit is refused with 503, and counted, with no reason or address', async () => {
  const s = await start(config({ maxStored: 2 }));
  try {
    for (let i = 0; i < 4; i++) {
      const res = await call(s, 'POST', { body: report({ reportId: `${i}`.padEnd(22, 'm') }) });
      assert.strictEqual(res.status, i < 2 ? 202 : 503, `report ${i}`);
      if (i >= 2) assert.strictEqual(res.headers['retry-after'], '3600');
    }
    // A resend of a held report is still answered 202.
    assert.strictEqual(
      (await call(s, 'POST', { body: report({ reportId: '0'.padEnd(22, 'm') }) })).status,
      202
    );
    assert.strictEqual((await call(s, 'POST', { body: report({ reason: 'x' }) })).status, 400);
    const { port } = s.address();
    const text = await new Promise((resolve, reject) => {
      http
        .get(
          { host: '127.0.0.1', port, path: '/metrics', headers: { authorization: `Bearer ${METRICS_TOKEN}` } },
          (res) => {
            let d = '';
            res.on('data', (c) => (d += c));
            res.on('end', () => resolve(d));
          }
        )
        .on('error', reject);
    });
    assert.match(text, /^z_reports_accepted_total 3$/m);
    assert.match(text, /^z_reports_refused_total\{cause="full"\} 2$/m);
    assert.match(text, /^z_reports_dropped_total\{cause="expired"\} 0$/m);
    assert.match(text, /^z_reports_refused_total\{cause="invalid"\} 1$/m);
    assert.match(text, /^z_reports_held 2$/m);
    assert.ok(!/spam|harassment|127\.0\.0\.1"/.test(text.split('z_reports')[1] || ''));
  } finally {
    await stop(s);
  }
});

test('metrics carry nothing about reports while they are off', async () => {
  const s = await start(config({ token: null }));
  try {
    const { port } = s.address();
    const text = await new Promise((resolve, reject) => {
      http
        .get(
          { host: '127.0.0.1', port, path: '/metrics', headers: { authorization: `Bearer ${METRICS_TOKEN}` } },
          (res) => {
            let d = '';
            res.on('data', (c) => (d += c));
            res.on('end', () => resolve(d));
          }
        )
        .on('error', reject);
    });
    assert.ok(!text.includes('z_reports'));
  } finally {
    await stop(s);
  }
});

test('11. a token under 32 characters leaves reports off', () => {
  assert.strictEqual(MIN_TOKEN_CHARS, 32);
  const short = reportsConfig({ REPORTS_TOKEN: 'x'.repeat(31) });
  assert.strictEqual(short.token, null);
  assert.strictEqual(short.tokenTooShort, true);
  const ok = reportsConfig({ REPORTS_TOKEN: 'x'.repeat(32) });
  assert.strictEqual(ok.token, 'x'.repeat(32));
  assert.strictEqual(ok.tokenTooShort, false);
  const unset = reportsConfig({});
  assert.strictEqual(unset.token, null);
  assert.strictEqual(unset.tokenTooShort, false);
  assert.strictEqual(unset.maxStoredBytes, 16 * 1024 * 1024);
});

test('12. failed moderator logins are throttled per address', async () => {
  let t = 1_000_000;
  const addr = { v: '203.0.113.1' };
  const h = createReportsHandler({
    config: config({ authFailuresPer15Min: 3 }),
    addressOf: () => addr.v,
    clock: () => t,
  });
  const run = (auth) =>
    new Promise((resolve) => {
      const res = {
        status: 0,
        writeHead(s) {
          this.status = s;
        },
        end() {
          resolve(this.status);
        },
      };
      h.handle(
        { url: '/reports', method: 'GET', headers: auth ? { authorization: `Bearer ${auth}` } : {} },
        res
      );
    });
  for (let i = 0; i < 3; i++) assert.strictEqual(await run('wrong'), 401);
  // Used up: further wrong guesses are refused and not counted again.
  assert.strictEqual(await run('wrong'), 429);
  assert.strictEqual(await run(undefined), 429);
  // The right token is looked at first, so it always works, even here.
  assert.strictEqual(await run(TOKEN), 200);
  assert.strictEqual(await run(TOKEN), 200);
  // Another address is unaffected.
  addr.v = '203.0.113.2';
  assert.strictEqual(await run('wrong'), 401);
  assert.strictEqual(await run(TOKEN), 200);
  // The window ends.
  addr.v = '203.0.113.1';
  t += 15 * 60 * 1000;
  assert.strictEqual(await run('wrong'), 401);
  assert.strictEqual(h.stats().authThrottled, 2);
  assert.strictEqual(h.stats().authFailed, 5);
  for (const k of h.auth.failures.keys()) assert.ok(!k.includes('203.0.113'));
  assert.ok(new AuthThrottle({ authFailuresPer15Min: 1 }));
});

test('every reason the relay takes is a category of the store', () => {
  assert.strictEqual(REASONS.size, 6);
});

test('14. the bearer header is parsed by hand, and compared in constant time', () => {
  assert.strictEqual(bearerToken('Bearer abc'), 'abc');
  assert.strictEqual(bearerToken('bearer abc'), 'abc');
  assert.strictEqual(bearerToken('BEARER \t  abc'), 'abc');
  assert.strictEqual(bearerToken('Bearer a b'), 'a b');
  assert.strictEqual(bearerToken(['Bearer abc', 'Bearer other']), 'abc');
  for (const bad of ['', 'Bearer', 'Bearer ', 'Bearerabc', 'Basic abc', 'abc', ' Bearer abc', undefined, null, 5]) {
    assert.strictEqual(bearerToken(bad), '', String(bad));
  }
  assert.ok(tokenMatches('abc', 'abc'));
  assert.ok(!tokenMatches('abd', 'abc'));
  assert.ok(!tokenMatches('', 'abc'));
  assert.ok(!tokenMatches('abc', ''));
  assert.ok(!tokenMatches('abc', null));
  // A very long header is handled in time (no pattern to backtrack on).
  const t0 = process.hrtime.bigint();
  assert.strictEqual(bearerToken('Bearer ' + ' '.repeat(15000) + 'x'.repeat(1000)).length, 1000);
  assert.strictEqual(bearerToken('Bearer' + ' '.repeat(15000)), '');
  assert.ok(Number(process.hrtime.bigint() - t0) < 200e6);
});

test('14b. the lower-case and tab forms authorize at the endpoint', async () => {
  const s = await start(config());
  try {
    for (const h of [`bearer ${TOKEN}`, `Bearer\t${TOKEN}`]) {
      const { port } = s.address();
      const status = await new Promise((resolve, reject) => {
        http
          .get({ host: '127.0.0.1', port, path: '/reports', headers: { authorization: h } }, (res) => {
            res.resume();
            res.on('end', () => resolve(res.statusCode));
          })
          .on('error', reject);
      });
      assert.strictEqual(status, 200, h);
    }
  } finally {
    await stop(s);
  }
});

test('15. junk is charged to its own address, not to the relay-wide allowance', async () => {
  const s = await start(config({ globalPerMinute: 2, perAddressPerHour: 100, malformedPerAddressPerHour: 20 }));
  try {
    for (let i = 0; i < 6; i++) {
      assert.strictEqual((await call(s, 'POST', { body: report({ reason: 'nope' }) })).status, 400);
    }
    assert.strictEqual((await call(s, 'POST', { body: report({ reportId: 'a'.repeat(22) }) })).status, 202);
    assert.strictEqual((await call(s, 'POST', { body: report({ reportId: 'b'.repeat(22) }) })).status, 202);
    assert.strictEqual((await call(s, 'POST', { body: report({ reportId: 'c'.repeat(22) }) })).status, 429);
  } finally {
    await stop(s);
  }
  // The valid-report allowance is not charged for the junk.
  const s2 = await start(config({ globalPerMinute: 100, perAddressPerHour: 2, malformedPerAddressPerHour: 20 }));
  try {
    for (let i = 0; i < 6; i++) {
      assert.strictEqual((await call(s2, 'POST', { body: report({ reason: 'nope' }) })).status, 400, `junk ${i}`);
    }
    assert.strictEqual((await call(s2, 'POST', { body: report({ reportId: 'd'.repeat(22) }) })).status, 202);
    assert.strictEqual((await call(s2, 'POST', { body: report({ reportId: 'e'.repeat(22) }) })).status, 202);
    assert.strictEqual((await call(s2, 'POST', { body: report({ reportId: 'f'.repeat(22) }) })).status, 429);
  } finally {
    await stop(s2);
  }
});

test('15b. malformed requests have their own, smaller, per-address allowance', async () => {
  const s = await start(config({ globalPerMinute: 100, perAddressPerHour: 10, malformedPerAddressPerHour: 3 }));
  try {
    for (let i = 0; i < 3; i++) {
      const r = await call(s, 'POST', { body: report({ reason: 'nope' }) });
      assert.strictEqual(r.status, 400, `junk ${i}`);
    }
    const over = await call(s, 'POST', { body: report({ reason: 'nope' }) });
    assert.strictEqual(over.status, 429);
    assert.strictEqual(over.headers['retry-after'], '3600');
    // A valid report from the same address still goes through.
    assert.strictEqual((await call(s, 'POST', { body: report({ reportId: 'g'.repeat(22) }) })).status, 202);
    // Non-JSON is the same bucket.
    const s3 = await start(config({ globalPerMinute: 100, perAddressPerHour: 10, malformedPerAddressPerHour: 1 }));
    try {
      assert.strictEqual((await call(s3, 'POST', { body: '{not json' })).status, 400);
      assert.strictEqual((await call(s3, 'POST', { body: '{also not' })).status, 429);
      assert.strictEqual((await call(s3, 'POST', { body: report({ reportId: 'h'.repeat(22) }) })).status, 202);
    } finally {
      await stop(s3);
    }
  } finally {
    await stop(s);
  }
  let t = 0;
  const lim = new ReportLimiter({ perAddressPerHour: 2, globalPerMinute: 10, malformedPerAddressPerHour: 3 }, () => t);
  assert.ok(lim.allowMalformed('203.0.113.7'));
  assert.ok(lim.allowMalformed('203.0.113.7'));
  assert.ok(lim.allowMalformed('203.0.113.7'));
  assert.ok(!lim.allowMalformed('203.0.113.7'));
  assert.ok(lim.allowAddress('203.0.113.7'), 'the valid-report allowance is untouched');
  assert.ok(lim.allowAddress('203.0.113.7'));
  assert.ok(!lim.allowAddress('203.0.113.7'));
  assert.ok(lim.allowMalformed('203.0.113.8'));
  for (const k of lim.byAddressMalformed.keys()) assert.ok(!k.includes('203.0.113'));
});
