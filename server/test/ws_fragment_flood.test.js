'use strict';

// A flood of tiny fragments costs only the socket that sends it
// (GHSA-96hv-2xvq-fx4p / CVE-2026-48779; the advisory names ws 8.21.0, but
// the fix only fully landed in 8.21.1).
//
// Before ws 8.21.1 a peer could open a fragmented message (FIN clear) and
// follow it with continuation frames of one byte, or none, for as long as it
// liked. Each one is a few bytes on the wire but a Buffer and an array slot
// in the receiver, and maxPayload only counts payload bytes, so modest
// traffic could grow the relay's heap until the process died — and the relay
// keeps every queued envelope in that process's memory. ws 8.21.0 added a
// cap on the fragments of one message, but at 131072 by default and without
// counting empty fragments; ws 8.21.1 (f197ac6514, a2f4e7c046) lowered the
// default `maxFragments` to 16384 and counts every fragment, empty ones
// included, and closes the socket with 1008 once a peer goes past it.
//
// Like hostile_frames.test.js, the relay runs as a CHILD PROCESS (`node
// server.js`), so "the relay survived" is a fact about a process. The flood is
// written on a raw TCP socket after a hand-made upgrade, because the ws client
// library is not the thing under test.
//
// Criteria, each asserted below:
//   1. the resolved ws in package-lock.json, and the one the relay actually
//      loads, is at least 8.23.0 (the floor package.json declares, which has
//      both fragment fixes from 8.21.1 and the pending auto-pong fix);
//   2. a text message opened with FIN clear and followed by more continuation
//      frames (FIN clear, one byte each) than the cap: the relay closes that
//      socket with 1008, keeps running, and a fresh connection completes the
//      handshake (challenge, a v2 `auth`, `ready`);
//   3. the same with empty continuation frames, which add nothing to the
//      message length and so are invisible to maxPayload;
//   4. the same flood sent before and after authenticating gets the same
//      answer, and an authenticated client connected alongside it keeps its
//      session (it still gets `pong`).
//
// The flood is 20,000 fragments (about 140 KB on the wire): past the
// relay's default maxFragments cap of 64 (and past ws's own default of
// 16384) with room to spare, and small enough to run in well under a
// second.

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');
const WebSocket = require('ws');

const { routingIdFromPub } = require('../server.js');

const SERVER_JS = path.join(__dirname, '..', 'server.js');
const LOCKFILE = path.join(__dirname, '..', 'package-lock.json');
const V2 = Buffer.from('z-relay-auth-v2:', 'utf8');

// The lowest ws this relay accepts: the floor of package.json's ^8.23.0. The
// fragment fixes fully landed in 8.21.1 (8.21.0 still defaulted maxFragments
// to 131072 and did not count empty fragments), and 8.23.0 also carries the
// pending auto-pong fix, so anything older fails here.
const WS_FIXED = [8, 23, 0];
// More continuation frames than the relay's default maxFragments (64).
const FLOOD = 20000;

function makeIdentity() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const rawPub = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  return { privateKey, rawPub, rid: routingIdFromPub(rawPub) };
}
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
/** An awaited poll on an observable, failing with what it was waiting for. */
async function waitUntil(pred, { what, timeoutMs = 10000 }) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await pred()) return;
    if (Date.now() > deadline) throw new Error(`timed out waiting for: ${what}`);
    await new Promise((r) => setTimeout(r, 20));
  }
}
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

// The environment a child relay runs in: this one, less anything that would
// point it at a store, a push provider, a TLS key or another relay's names.
function relayEnv(extra) {
  const env = { ...process.env };
  for (const k of Object.keys(env)) {
    if (
      /^(REDIS_URL|RELAY_AUTHORITIES|RELAY_AUTH_V1|CLIENT_IP_HEADER|METRICS_TOKEN|TLS_CERT|TLS_KEY|INSTANCE_ID|RENDER_EXTERNAL_HOSTNAME|FLY_APP_NAME|MAX_CONNECTIONS|MAX_CONNECTIONS_PER_IP|RATE_PER_SEC|RATE_BURST|MAX_ENVELOPE_BYTES|LOG_LEVEL)$/i.test(k) ||
      /^FCM_/i.test(k)
    ) {
      delete env[k];
    }
  }
  return { ...env, HOST: '127.0.0.1', LOG_LEVEL: 'silent', ...extra };
}

/** Starts `node server.js` on a free loopback port and resolves once it
 * answers /health. `alive()` is whether that same process is still running. */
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
    child,
    exited,
    alive: () => child.exitCode === null && child.signalCode === null,
    stderr: () => stderr,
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

/** A WebSocket client that keeps every frame it is sent, in order. */
class Client {
  constructor(port) {
    this.port = port;
    this.frames = [];
    this.waiters = [];
    this.closed = null;
    this.ws = new WebSocket(`ws://127.0.0.1:${port}`);
    this.ws.on('error', () => {});
    this.ws.on('close', (code) => {
      this.closed = code == null ? 1006 : code;
      for (const w of this.waiters.splice(0)) w.resolve(null);
    });
    this.ws.on('message', (d) => {
      let f;
      try {
        f = JSON.parse(d.toString());
      } catch {
        return;
      }
      this.frames.push(f);
      for (const w of this.waiters.slice()) {
        if (w.pred(f)) {
          this.waiters.splice(this.waiters.indexOf(w), 1);
          w.resolve(f);
        }
      }
    });
  }
  /** The first frame from index [from] on that matches, or null once the
   * socket is closed. */
  next(pred, { from = 0, timeoutMs = 10000 } = {}) {
    const hit = this.frames.slice(from).find(pred);
    if (hit) return Promise.resolve(hit);
    if (this.closed != null) return Promise.resolve(null);
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`timeout waiting on ws://127.0.0.1:${this.port}`)), timeoutMs);
      this.waiters.push({ pred, resolve: (f) => (clearTimeout(t), resolve(f)) });
    });
  }
  send(o) {
    this.ws.send(typeof o === 'string' ? o : JSON.stringify(o));
  }
  async auth(identity = makeIdentity()) {
    const ch = await this.next((f) => f.t === 'challenge');
    if (!ch) return null;
    const msg = Buffer.concat([V2, Buffer.from(`127.0.0.1:${this.port}`, 'utf8'), Buffer.from(ch.nonce, 'base64')]);
    const sig = crypto.sign(null, msg, identity.privateKey);
    this.send({ t: 'auth', v: 2, pub: identity.rawPub.toString('base64'), sig: sig.toString('base64') });
    return this.next((f) => f.t === 'ready' || f.t === 'error');
  }
  terminate() {
    try {
      this.ws.terminate();
    } catch {}
  }
}

/** Whether a NEW connection completes the handshake: challenge, v2 auth,
 * `ready`. */
async function handshakes(port) {
  const c = new Client(port);
  try {
    const r = await c.auth();
    return !!r && r.t === 'ready';
  } catch {
    return false;
  } finally {
    c.terminate();
  }
}

/** The relay survived: the same process is running, and a fresh connection
 * completes the handshake. */
async function assertSurvived(relay, what) {
  const ok = await handshakes(relay.port);
  assert.ok(relay.alive(), `the relay process is still running after ${what}${relay.alive() ? '' : `\n--- relay stderr ---\n${relay.stderr()}`}`);
  assert.ok(ok, `a new connection completes the handshake after ${what}`);
}

/** A masked client frame (payloads under 64 KiB). [fin] false leaves the
 * message open. */
function wsFrame(opcode, payload, { fin = true } = {}) {
  const n = payload.length;
  assert.ok(n < 65536, 'wsFrame() here only writes frames under 64 KiB');
  let head;
  if (n < 126) head = Buffer.from([(fin ? 0x80 : 0) | opcode, 0x80 | n]);
  else {
    head = Buffer.from([(fin ? 0x80 : 0) | opcode, 0x80 | 126, 0, 0]);
    head.writeUInt16BE(n, 2);
  }
  const key = crypto.randomBytes(4);
  const body = Buffer.from(payload.map((b, i) => b ^ key[i % 4]));
  return Buffer.concat([head, key, body]);
}

/** A raw TCP WebSocket client: the upgrade by hand, so that the frames after
 * it can be ones the ws library would not write on its own. Resolves once the
 * 101 is read, with what followed it. */
function rawUpgrade(port) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1');
    let buf = Buffer.alloc(0);
    let upgraded = false;
    const conn = { sock, after: Buffer.alloc(0), closed: false };
    sock.on('error', () => {});
    sock.on('close', () => {
      conn.closed = true;
      if (!upgraded) reject(new Error('closed before the upgrade'));
    });
    sock.on('data', (d) => {
      if (upgraded) {
        conn.after = Buffer.concat([conn.after, d]);
        return;
      }
      buf = Buffer.concat([buf, d]);
      const end = buf.indexOf('\r\n\r\n');
      if (end === -1) return;
      upgraded = true;
      const head = buf.subarray(0, end).toString('latin1');
      conn.after = buf.subarray(end + 4);
      if (!/^HTTP\/1\.1 101 /.test(head)) return reject(new Error(`no upgrade: ${head.split('\r\n')[0]}`));
      resolve(conn);
    });
    sock.write(
      `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\n\r\n`
    );
  });
}
/** Whether [after] holds a server close frame with [code]. */
function hasClose(after, code) {
  for (let i = 0; i + 3 < after.length; i++) {
    if (after[i] === 0x88 && after[i + 1] >= 2 && after.readUInt16BE(i + 2) === code) return true;
  }
  return false;
}

/** Signs in on a raw socket: reads the challenge, sends a v2 `auth`, waits
 * for `ready`. */
async function rawAuth(conn, port) {
  await waitUntil(() => conn.after.includes('"challenge"'), { what: 'the challenge on the raw socket' });
  const m = /"nonce":"([^"]+)"/.exec(conn.after.toString('latin1'));
  assert.ok(m, 'the challenge carries a nonce');
  const id = makeIdentity();
  const msg = Buffer.concat([V2, Buffer.from(`127.0.0.1:${port}`, 'utf8'), Buffer.from(m[1], 'base64')]);
  const sig = crypto.sign(null, msg, id.privateKey);
  const auth = JSON.stringify({ t: 'auth', v: 2, pub: id.rawPub.toString('base64'), sig: sig.toString('base64') });
  conn.sock.write(wsFrame(0x1, Buffer.from(auth)));
  await waitUntil(() => conn.after.includes('"ready"'), { what: '`ready` on the raw socket' });
}

/**
 * Opens a text message with FIN clear and follows it with [FLOOD]
 * continuation frames, FIN still clear, each holding [chunk]. Written as one
 * buffer, so the relay reads it as fast as loopback carries it. Resolves once
 * the relay has closed the socket.
 */
async function flood(conn, chunk) {
  const frames = [wsFrame(0x1, Buffer.from('{'), { fin: false })];
  for (let i = 0; i < FLOOD; i++) frames.push(wsFrame(0x0, chunk, { fin: false }));
  conn.sock.write(Buffer.concat(frames));
  await waitUntil(() => conn.closed, { what: `the relay closing the socket that sent ${FLOOD} fragments` });
}

function semver(v) {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(String(v));
  assert.ok(m, `"${v}" is a version`);
  return m.slice(1, 4).map(Number);
}
function atLeast(a, b) {
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return true;
}

// --------------------------------------------------------------------------

test('1 the ws the relay resolves and loads is at least 8.23.0, the package.json floor (GHSA-96hv-2xvq-fx4p fully fixed in 8.21.1)', () => {
  const lock = JSON.parse(fs.readFileSync(LOCKFILE, 'utf8'));
  const entries = Object.entries(lock.packages || {}).filter(([k]) => k === 'node_modules/ws' || k.endsWith('/node_modules/ws'));
  assert.ok(entries.length > 0, 'package-lock.json resolves ws');
  for (const [where, meta] of entries) {
    assert.ok(atLeast(semver(meta.version), WS_FIXED), `${where} in package-lock.json is ${meta.version}, below the package.json floor ${WS_FIXED.join('.')} (GHSA-96hv-2xvq-fx4p is only fully fixed from 8.21.1)`);
  }
  // What `npm install` actually put on disk, in case it drifted from the lock.
  const loaded = require('ws/package.json').version;
  assert.ok(atLeast(semver(loaded), WS_FIXED), `the installed ws is ${loaded}, below the package.json floor ${WS_FIXED.join('.')} (GHSA-96hv-2xvq-fx4p is only fully fixed from 8.21.1)`);
});

let shared = null;
async function relay() {
  // A process still exiting from an uncaught exception can look alive for a
  // moment, so it must also answer.
  if (!shared || !shared.alive() || (await health(shared.port)) !== 200) {
    if (shared) await shared.stop();
    shared = await startRelay();
  }
  return shared;
}
test.after(async () => {
  if (shared) await shared.stop();
});

const CHUNKS = [
  ['one-byte', Buffer.from('a')],
  ['empty', Buffer.alloc(0)],
];
for (const [i, [name, chunk]] of CHUNKS.entries()) {
  test(`${i + 2} ${FLOOD} ${name} continuation fragments with no FIN cost only that socket, before and after auth`, async () => {
    for (const authed of [false, true]) {
      const rl = await relay();
      const what = `${FLOOD} ${name} fragments (${authed ? 'authenticated' : 'unauthenticated'})`;
      // A bystander with a session, connected before the flood.
      const by = new Client(rl.port);
      try {
        const r = await by.auth();
        assert.ok(r && r.t === 'ready', 'the bystander authenticates');

        const conn = await rawUpgrade(rl.port);
        if (authed) await rawAuth(conn, rl.port);
        else await waitUntil(() => conn.after.includes('"challenge"'), { what: 'the challenge on the raw socket' });
        await flood(conn, chunk);
        assert.ok(hasClose(conn.after, 1008), `the relay closes the socket that sent ${what} with 1008 (policy violation: too many fragments)`);

        await assertSurvived(rl, what);
        const from = by.frames.length;
        by.send({ t: 'ping' });
        assert.ok(await by.next((f) => f.t === 'pong', { from }), `a client connected alongside ${what} keeps its session`);
      } finally {
        by.terminate();
      }
    }
  });
}
