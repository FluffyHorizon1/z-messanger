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

const test = require('node:test');
const assert = require('node:assert');
const http = require('http');

const { createServer } = require('../server.js');
const {
  validateReport,
  ReportStore,
  ReportLimiter,
  LIMITS,
} = require('../reports.js');

const TOKEN = 'test-token-not-a-secret';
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

function call(server, method, { body, type = 'application/json', auth } = {}) {
  const { port } = server.address();
  return new Promise((resolve, reject) => {
    const headers = {};
    if (body !== undefined) headers['content-type'] = type;
    if (auth) headers.authorization = `Bearer ${auth}`;
    const req = http.request(
      { host: '127.0.0.1', port, path: '/reports', method, headers },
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
    if (body !== undefined) req.write(typeof body === 'string' ? body : JSON.stringify(body));
    req.end();
  });
}

const config = (over = {}) => ({
  token: TOKEN,
  retentionMs: 72 * 3600 * 1000,
  maxStored: 100,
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

test('2 and 3. accepted, drained once with the token, nothing added', async () => {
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

    const again = await call(s, 'GET', { auth: TOKEN });
    assert.deepStrictEqual(again.json.reports, []);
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
  assert.ok(store.add(mk('1')));
  assert.ok(!store.add(mk('1')), 'resend');
  assert.strictEqual(store.size, 1);
  t += 1001;
  assert.strictEqual(store.size, 0, 'expired');
  store.add(mk('2'));
  store.add(mk('3'));
  store.add(mk('4'));
  assert.deepStrictEqual(
    store.drain().map((r) => r.reportId[0]),
    ['3', '4']
  );
});
