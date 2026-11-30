'use strict';

// The relay sets its own WebSocket framing limits, per socket, rather than
// relying on the ws library's general-purpose defaults (defence in depth on
// top of maxPayload, which counts only payload bytes).
//
// No z-messanger client fragments a message — dart:io's WebSocket writes each
// add() as one frame with FIN set — so the relay allows a small number of
// fragments per message (WS_MAX_FRAGMENTS) and a bounded number of socket
// reads held while a frame is incomplete (WS_MAX_BUFFERED_CHUNKS). Past
// either, ws closes only that socket with 1008.
//
// Like hostile_frames.test.js, the relay runs as a CHILD PROCESS (`node
// server.js`), and frames that a ws client would never write are written on
// a raw TCP socket after a hand-made upgrade.
//
// Criteria, each asserted below:
//   1. the defaults are explicit and far below ws's own (16384 fragments,
//      262144 buffered chunks), and the WebSocketServer is given them;
//   2. a message split into exactly WS_MAX_FRAGMENTS fragments is still
//      accepted and answered;
//   3. one fragment more closes that socket with 1008 — with one-byte and
//      with empty continuation frames — the relay keeps running, and a fresh
//      client is still answered;
//   4. a frame whose bytes arrive in more separate reads than
//      WS_MAX_BUFFERED_CHUNKS closes that socket with 1008 (run with a low
//      limit, so it does not depend on how the kernel batches reads);
//   5. a near-maximum message (about MAX_ENVELOPE_BYTES) is accepted, both
//      as one write and written in many segment-sized pieces;
//   6. a client connected alongside a closed socket keeps its session.
//
// Criteria 2, 3 and 6 share a test (one relay, in sequence).

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const http = require('http');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');
const WebSocket = require('ws');

const { CFG } = require('../server.js');

const SERVER_JS = path.join(__dirname, '..', 'server.js');

function freePort() {
  return new Promise((res, rej) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const p = srv.address().port;
      srv.close(() => res(p));
    });
    srv.on('error', rej);
  });
}
async function waitUntil(pred, { what, timeoutMs = 10000 }) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await pred()) return;
    if (Date.now() > deadline) throw new Error(`timed out waiting for: ${what}`);
    await new Promise((r) => setTimeout(r, 20));
  }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function health(port) {
  return new Promise((resolve) => {
    http
      .get({ host: '127.0.0.1', port, path: '/health' }, (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode));
      })
      .on('error', () => resolve(null));
  });
}
function relayEnv(extra) {
  const env = { ...process.env };
  for (const k of Object.keys(env)) {
    if (
      /^(REDIS_URL|RELAY_AUTHORITIES|RELAY_AUTH_V1|CLIENT_IP_HEADER|METRICS_TOKEN|TLS_CERT|TLS_KEY|INSTANCE_ID|RENDER_EXTERNAL_HOSTNAME|FLY_APP_NAME|MAX_CONNECTIONS|MAX_CONNECTIONS_PER_IP|RATE_PER_SEC|RATE_BURST|MAX_ENVELOPE_BYTES|LOG_LEVEL|WS_MAX_FRAGMENTS|WS_MAX_BUFFERED_CHUNKS)$/i.test(k) ||
      /^FCM_/i.test(k)
    ) {
      delete env[k];
    }
  }
  return { ...env, HOST: '127.0.0.1', LOG_LEVEL: 'silent', ...extra };
}
async function startRelay(extra = {}) {
  const port = await freePort();
  const child = spawn(process.execPath, [SERVER_JS], {
    env: relayEnv({ PORT: String(port), ...extra }),
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (d) => (stderr += d));
  const exited = new Promise((r) => child.once('exit', (code, signal) => r({ code, signal })));
  const relay = {
    port,
    alive: () => child.exitCode === null && child.signalCode === null,
    stop: async () => {
      if (relay.alive()) {
        child.kill('SIGKILL');
        await exited;
      }
    },
  };
  await waitUntil(
    async () => {
      if (!relay.alive()) throw new Error(`relay exited at start-up: ${stderr}`);
      return (await health(port)) === 200;
    },
    { what: 'the child relay answering /health' }
  );
  return relay;
}

/** A client frame: masked, as RFC 6455 requires of a client. */
function frame(opcode, fin, payload = Buffer.alloc(0)) {
  const len = payload.length;
  let hdr;
  if (len < 126) {
    hdr = Buffer.alloc(2);
    hdr[1] = 0x80 | len;
  } else if (len < 65536) {
    hdr = Buffer.alloc(4);
    hdr[1] = 0x80 | 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.alloc(10);
    hdr[1] = 0x80 | 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  hdr[0] = (fin ? 0x80 : 0) | opcode;
  const mask = crypto.randomBytes(4);
  const body = Buffer.from(payload);
  for (let i = 0; i < len; i++) body[i] ^= mask[i & 3];
  return Buffer.concat([hdr, mask, body]);
}

/** A raw TCP WebSocket: hand-made upgrade, parses the server's frames. */
class Raw {
  constructor(port) {
    this.sock = net.connect(port, '127.0.0.1');
    this.sock.setNoDelay(true);
    this.buf = Buffer.alloc(0);
    this.upgraded = false;
    this.texts = [];
    this.closeCode = null;
    this.ended = false;
    this.sock.on('data', (d) => this._data(d));
    this.sock.on('error', () => {});
    this.sock.on('close', () => (this.ended = true));
  }
  async open() {
    await new Promise((r, j) => {
      this.sock.once('connect', r);
      this.sock.once('error', j);
    });
    this.sock.write(
      'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\n\r\n`
    );
    await waitUntil(() => this.upgraded && this.texts.length > 0, { what: 'upgrade and challenge' });
  }
  _data(d) {
    this.buf = Buffer.concat([this.buf, d]);
    if (!this.upgraded) {
      const h = this.buf.indexOf('\r\n\r\n');
      if (h < 0) return;
      assert.match(this.buf.subarray(0, h).toString(), /^HTTP\/1\.1 101/);
      this.upgraded = true;
      this.buf = this.buf.subarray(h + 4);
    }
    for (;;) {
      if (this.buf.length < 2) return;
      const op = this.buf[0] & 0x0f;
      let len = this.buf[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (this.buf.length < 4) return;
        len = this.buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (this.buf.length < 10) return;
        len = Number(this.buf.readBigUInt64BE(2));
        off = 10;
      }
      if (this.buf.length < off + len) return;
      const payload = this.buf.subarray(off, off + len);
      this.buf = this.buf.subarray(off + len);
      if (op === 0x1) this.texts.push(JSON.parse(payload.toString('utf8')));
      else if (op === 0x8 && this.closeCode === null) this.closeCode = len >= 2 ? payload.readUInt16BE(0) : 1005;
    }
  }
  write(b) {
    return new Promise((r) => this.sock.write(b, () => r()));
  }
  async closedWith(code) {
    await waitUntil(() => this.closeCode !== null || this.ended, { what: `a close (${code})` });
    assert.strictEqual(this.closeCode, code, 'the relay closed this socket with the expected code');
  }
  async pong(after) {
    await waitUntil(() => this.texts.slice(after).some((f) => f.t === 'pong'), { what: 'a pong' });
  }
  destroy() {
    this.sock.destroy();
  }
}

/** A ws-library client, to show the relay still answers. */
async function wsClient(port) {
  const ws = new WebSocket(`ws://127.0.0.1:${port}`);
  const frames = [];
  ws.on('message', (d) => frames.push(JSON.parse(d.toString())));
  await new Promise((r, j) => {
    ws.once('open', r);
    ws.once('error', j);
  });
  await waitUntil(() => frames.some((f) => f.t === 'challenge'), { what: 'a challenge' });
  return { ws, frames };
}
async function stillAnswers(port, client) {
  const c = client || (await wsClient(port));
  const before = c.frames.length;
  c.ws.send(JSON.stringify({ t: 'ping' }));
  await waitUntil(() => c.frames.slice(before).some((f) => f.t === 'pong'), { what: 'a pong to a fresh ping' });
  if (!client) c.ws.close();
}

/** `{"t":"ping",...}` padded to `size` bytes, split into `parts` pieces. */
function pingPieces(size, parts) {
  const head = '{"t":"ping","pad":"';
  const tail = '"}';
  const text = Buffer.from(head + 'a'.repeat(Math.max(0, size - head.length - tail.length)) + tail);
  const out = [];
  const step = Math.ceil(text.length / parts);
  for (let i = 0; i < parts; i++) out.push(text.subarray(i * step, Math.min(text.length, (i + 1) * step)));
  return { text, out };
}

test('1. framing limits are explicit and far below ws defaults', () => {
  assert.strictEqual(CFG.wsMaxFragments, 64);
  assert.strictEqual(CFG.wsMaxBufferedChunks, 1024);
  assert.ok(CFG.wsMaxFragments < 16384 && CFG.wsMaxBufferedChunks < 262144);
  const src = require('fs').readFileSync(SERVER_JS, 'utf8');
  const setup = src.slice(src.indexOf('new WebSocketServer({'), src.indexOf('wssRef = wss;'));
  assert.match(setup, /maxFragments:\s*CFG\.wsMaxFragments/);
  assert.match(setup, /maxBufferedChunks:\s*CFG\.wsMaxBufferedChunks/);
});

test('2-3, 6. fragment limit: at the limit answered, past it only that socket closes', async () => {
  const relay = await startRelay();
  const bystander = await wsClient(relay.port);
  try {
    // 2. exactly the limit: answered.
    const ok = new Raw(relay.port);
    await ok.open();
    const { out } = pingPieces(400, CFG.wsMaxFragments);
    const at = ok.texts.length;
    await ok.write(
      Buffer.concat(out.map((p, i) => frame(i === 0 ? 0x1 : 0x0, i === out.length - 1, p)))
    );
    await ok.pong(at);
    assert.strictEqual(ok.closeCode, null);
    ok.destroy();

    // 3. one more, with one-byte and with empty continuation frames.
    for (const piece of [Buffer.from('a'), Buffer.alloc(0)]) {
      const bad = new Raw(relay.port);
      await bad.open();
      const frames = [frame(0x1, false, Buffer.from('{'))];
      for (let i = 0; i < CFG.wsMaxFragments; i++) frames.push(frame(0x0, false, piece));
      await bad.write(Buffer.concat(frames));
      await bad.closedWith(1008);
      bad.destroy();
      assert.ok(relay.alive(), 'the relay process is still running');
      await stillAnswers(relay.port);
    }
    // 6. the client connected alongside keeps its session.
    await stillAnswers(relay.port, bystander);
  } finally {
    bystander.ws.close();
    await relay.stop();
  }
});

test('4. a frame held across more reads than the buffered-chunk limit closes that socket', async () => {
  const LIMIT = 32;
  const relay = await startRelay({ WS_MAX_BUFFERED_CHUNKS: String(LIMIT) });
  try {
    const bad = new Raw(relay.port);
    await bad.open();
    // A frame header announcing more payload than will arrive, then one byte
    // per write, with a pause so each lands as a read of its own.
    const hdr = frame(0x2, true, Buffer.alloc(100_000)).subarray(0, 14);
    await bad.write(hdr);
    for (let i = 0; i < LIMIT * 8 && bad.closeCode === null && !bad.ended; i++) {
      await bad.write(Buffer.from([0x61]));
      await sleep(3);
    }
    await bad.closedWith(1008);
    bad.destroy();
    assert.ok(relay.alive(), 'the relay process is still running');
    await stillAnswers(relay.port);
  } finally {
    await relay.stop();
  }
});

test('5. a near-maximum message is accepted, in one write and in segment-sized writes', async () => {
  const relay = await startRelay();
  try {
    const size = CFG.maxEnvelopeBytes; // within maxPayload (MAX_ENVELOPE_BYTES + 4096)
    const { text } = pingPieces(size, 1);
    // ws client, one frame, one write.
    const c = await wsClient(relay.port);
    const before = c.frames.length;
    c.ws.send(text.toString());
    await waitUntil(() => c.frames.slice(before).some((f) => f.t === 'pong'), { what: 'a pong to a large ping' });
    c.ws.close();

    // The same frame written in 1460-byte pieces (a typical TCP segment).
    const r = new Raw(relay.port);
    await r.open();
    const wire = frame(0x1, true, text);
    const at = r.texts.length;
    for (let o = 0; o < wire.length; o += 1460) {
      await r.write(wire.subarray(o, o + 1460));
      if ((o / 1460) % 64 === 0) await sleep(1);
    }
    await r.pong(at);
    assert.strictEqual(r.closeCode, null, 'not closed');
    r.destroy();
  } finally {
    await relay.stop();
  }
});
