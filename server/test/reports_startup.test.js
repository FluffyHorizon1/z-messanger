'use strict';

// How a relay process starts with /reports, from its own log and its own
// sockets (docs/reporting.md, docs/SELF_HOSTING.md):
//   1. A token under 32 characters: /reports stays off, and the log says why.
//   2. A token with no CLIENT_IP_HEADER: the log says the rate limits then
//      share one allowance behind a proxy.
//   3. With CLIENT_IP_HEADER set there is no such warning, and each client
//      address named by the header has its own allowance.
//   4. A request carrying a forwarding header while CLIENT_IP_HEADER is
//      unset is warned about once.
//   5. No token at all: /reports answers 404 and the log says it is unset.

const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');

const GOOD = 'a-long-enough-token-0123456789abcdefXYZ';

function freePort() {
  return new Promise((resolve) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

async function boot(env) {
  const port = await freePort();
  const child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: {
      PATH: process.env.PATH,
      PORT: String(port),
      HOST: '127.0.0.1',
      ...env,
    },
  });
  let log = '';
  child.stdout.on('data', (d) => (log += d));
  child.stderr.on('data', (d) => (log += d));
  for (let i = 0; i < 100 && !/listening on/.test(log); i++) {
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.match(log, /listening on/, 'the relay started');
  return {
    port,
    log: () => log,
    stop: () => new Promise((r) => (child.once('exit', r), child.kill())),
  };
}

function post(port, body, headers = {}) {
  const payload = Buffer.from(JSON.stringify(body));
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: '/reports',
        method: 'POST',
        headers: { 'content-type': 'application/json', 'content-length': payload.length, ...headers },
      },
      (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode));
      }
    );
    req.on('error', reject);
    req.end(payload);
  });
}

const report = (n) => ({
  v: 1,
  reportId: String(n).padEnd(22, 'q'),
  target: { kind: 'user', rid: 'A'.repeat(43) },
  reason: 'spam',
  createdAt: Date.now(),
  appVersion: '4.10.0',
});

test('1. a token under 32 characters leaves /reports off, and says why', async () => {
  const r = await boot({ REPORTS_TOKEN: 'too-short-token' });
  try {
    assert.match(r.log(), /REPORTS_TOKEN is shorter than 32 characters: \/reports stays off/);
    assert.strictEqual(await post(r.port, report(1)), 404);
  } finally {
    await r.stop();
  }
});

test('5. no token: off, and the log says it is unset', async () => {
  const r = await boot({});
  try {
    assert.match(r.log(), /REPORTS_TOKEN unset/);
    assert.strictEqual(await post(r.port, report(1)), 404);
  } finally {
    await r.stop();
  }
});

test('2 and 4. a token without CLIENT_IP_HEADER is warned about, and so is a proxy header', async () => {
  const r = await boot({ REPORTS_TOKEN: GOOD, REPORTS_PER_ADDRESS_PER_HOUR: '1' });
  try {
    assert.match(r.log(), /REPORTS_TOKEN is set but CLIENT_IP_HEADER is not/);
    assert.ok(!/carried a forwarding header/.test(r.log()));
    assert.strictEqual(await post(r.port, report(1), { 'x-forwarded-for': '198.51.100.1' }), 202);
    // Without the header configured, a different claimed address is not believed.
    assert.strictEqual(await post(r.port, report(2), { 'x-forwarded-for': '198.51.100.2' }), 429);
    await new Promise((res) => setTimeout(res, 100));
    assert.match(r.log(), /carried a forwarding header but CLIENT_IP_HEADER is unset/);
    assert.strictEqual((r.log().match(/carried a forwarding header/g) || []).length, 1);
    assert.ok(!r.log().includes('198.51.100'), 'no address in the log');
  } finally {
    await r.stop();
  }
});

test('3. with CLIENT_IP_HEADER there is no warning, and each address has its own allowance', async () => {
  const r = await boot({
    REPORTS_TOKEN: GOOD,
    REPORTS_PER_ADDRESS_PER_HOUR: '1',
    CLIENT_IP_HEADER: 'x-real-client',
  });
  try {
    assert.ok(!/CLIENT_IP_HEADER is not/.test(r.log()));
    assert.strictEqual(await post(r.port, report(1), { 'x-real-client': '198.51.100.1' }), 202);
    assert.strictEqual(await post(r.port, report(2), { 'x-real-client': '198.51.100.1' }), 429);
    assert.strictEqual(await post(r.port, report(3), { 'x-real-client': '198.51.100.2' }), 202);
  } finally {
    await r.stop();
  }
});
