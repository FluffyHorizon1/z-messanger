'use strict';

// No frame and no socket event from a peer stops the relay process
// (ZM-relay-4-S-01, ZM-relay-4-S-02).
//
// The relay keeps its queue in memory, so a process that exits loses every
// envelope it holds. These tests run the relay as a CHILD PROCESS — the way it
// runs in production, `node server.js` — so that "the relay survived" is a
// fact about a process and not about a test runner that happens to catch
// what the relay threw. After every hostile input the same child must still
// be running and a fresh connection must complete the handshake (challenge,
// a v2 `auth`, `ready`).
//
// Criteria, each asserted below:
//   0. the probe these tests use waits for every reply the relay writes for
//      the frame it sends, even one written after the pong to the ping read
//      with that frame (shown against a stand-in that writes it that late);
//   1. a text frame holding JSON that is not an object (null, [], 0, 1.5, "x",
//      true, a deeply nested array) is answered `unknown_frame`, before and
//      after authentication — `null` used to stop the process (S-01);
//   2. objects with no usable type ({}, {"t":null}, {"t":{}}, {"t":[]}, `t`
//      naming an Object.prototype member, `__proto__` and `constructor`
//      keys, a deeply nested member), an empty frame, text that is not JSON
//      and binary frames are refused and the process lives;
//   3. a frame of each known type with each field in turn replaced by null and
//      by a value of each wrong type — including an object String() cannot
//      convert and an array nested past the stack — never stops the process
//      and is never answered `internal` (the relay did not throw handling it);
//   4. a frame the WebSocket layer itself rejects (invalid UTF-8, a reserved
//      opcode, an unmasked client frame, RSV1 with no extension, a length over
//      the frame cap) on an accepted socket costs only that socket;
//   5. a socket refused at the global connection cap that then sends each of
//      those frames does not stop the process (S-02);
//   6. the same at the per-IP connection cap (S-02);
//   7. an 'error' on the HTTP server (an accept failure such as EMFILE, which
//      a flood of connections can cause) does not throw out of the emitter;
//   8. a relay that cannot listen still exits non-zero at start-up, rather
//      than running on without a socket.

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const http = require('http');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');
const WebSocket = require('ws');

const { createServer, routingIdFromPub } = require('../server.js');

const SERVER_JS = path.join(__dirname, '..', 'server.js');
const V2 = Buffer.from('z-relay-auth-v2:', 'utf8');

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
  constructor(port, headers = {}) {
    this.port = port;
    this.frames = [];
    this.waiters = [];
    this.closed = null;
    this.ws = new WebSocket(`ws://127.0.0.1:${port}`, { headers });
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
  close() {
    try {
      this.ws.close();
    } catch {}
  }
  terminate() {
    try {
      this.ws.terminate();
    } catch {}
  }
}

/** Whether a NEW connection completes the handshake: challenge, v2 auth,
 * `ready`. */
async function handshakes(port, headers = {}) {
  const c = new Client(port, headers);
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
async function assertSurvived(relay, what, headers = {}) {
  const ok = await handshakes(relay.port, headers);
  assert.ok(relay.alive(), `the relay process is still running after ${what}${relay.alive() ? '' : `\n--- relay stderr ---\n${relay.stderr()}`}`);
  assert.ok(ok, `a new connection completes the handshake after ${what}`);
}

/**
 * How many `ping`s probe() sends after the hostile frame, each one only once
 * the previous one's `pong` is in. See probe().
 */
const BARRIER_PINGS = 3;

/**
 * Sends [data] on a fresh socket — after authenticating when [authed] — and
 * returns the frames the relay sent after it, once every reply the relay will
 * write for it is among them, or once the socket is closed.
 *
 * The relay DISPATCHES a socket's frames in order but does not FINISH them in
 * order: each one's handleFrame() runs without the next waiting for it, and an
 * `internal` reply goes out from a .catch some microtasks after a throw, while
 * a `ping` is answered synchronously. ws emits every frame of one TCP read in
 * one synchronous loop, so when the hostile frame and the ping after it are
 * read together, the `pong` can be written before the hostile frame's reply,
 * and a probe that stopped at that `pong` could miss the reply it is looking
 * for (review finding 1 on this branch: about 2 probes in 100 did).
 *
 * So the pings go one at a time. The first is sent with the hostile frame; each
 * later one only once a further `pong` is in, which proves the relay read the
 * hostile frame, so the relay reads that later ping in a later TCP read, after
 * the hostile frame's microtask chain has run (in RAM mode that chain has no
 * I/O to wait on) and so after its reply is written. Three rather than two
 * because the hostile frame may itself be a `ping` and answer `pong`: the third
 * `pong` found is then still the reply to a ping sent after the hostile frame
 * was known to be read.
 */
async function probe(relay, data, { authed = false, binary = false, pings = BARRIER_PINGS } = {}) {
  const c = new Client(relay.port);
  try {
    if (authed) {
      const r = await c.auth();
      assert.ok(r && r.t === 'ready', 'the probe authenticates');
    } else {
      assert.ok(await c.next((f) => f.t === 'challenge'), 'the probe is challenged');
    }
    const from = c.frames.length;
    c.ws.send(data, { binary });
    let at = from;
    for (let i = 0; i < pings; i++) {
      c.send({ t: 'ping' });
      const pong = await c.next((f) => f.t === 'pong', { from: at });
      if (!pong) break; // the socket closed: nothing more will come
      at = c.frames.indexOf(pong) + 1;
    }
    return c.frames.slice(from);
  } finally {
    c.terminate();
  }
}

/**
 * A stand-in for the relay, for test 0 only: it writes a frame's `internal`
 * reply as late as the relay ever could. A frame with `"late":1` gets its
 * reply held back past the pong to the first ping after it (which the stand-in
 * treats as read in the same TCP read), and written only when a later frame
 * arrives, just before that frame's own reply. `{"t":"ping","late":1}` is
 * also answered `pong` at once, as a hostile ping would be.
 */
async function startLateReplier() {
  const wss = new WebSocket.Server({ host: '127.0.0.1', port: 0 });
  await new Promise((r) => wss.once('listening', r));
  wss.on('connection', (ws) => {
    ws.on('error', () => {});
    let held = null;
    let pingsSince = 0;
    ws.send(JSON.stringify({ t: 'challenge' }));
    ws.on('message', (d) => {
      let f = null;
      try {
        f = JSON.parse(d.toString());
      } catch {}
      if (held && pingsSince >= 1) {
        ws.send(held);
        held = null;
      }
      if (f && f.t === 'ping') {
        ws.send(JSON.stringify({ t: 'pong' }));
        if (held) pingsSince += 1;
      }
      if (f && f.late) {
        held = JSON.stringify({ t: 'error', code: 'internal' });
        pingsSince = 0;
      }
    });
  });
  return { port: wss.address().port, close: () => new Promise((r) => wss.close(() => r())) };
}

test('0 probe() sees a reply the relay writes after the pong to the ping that was read with the frame (review finding 1)', async (t) => {
  const fake = await startLateReplier();
  t.after(() => fake.close());
  const internal = (replies) => replies.some((f) => f.t === 'error' && f.code === 'internal');
  // The stand-in does produce that order: a probe that stopped at the first
  // pong, as probe() once did, does not see the reply.
  assert.ok(!internal(await probe(fake, '{"t":"x","late":1}', { pings: 1 })), 'a single ping does not wait out the late reply');
  assert.ok(internal(await probe(fake, '{"t":"x","late":1}')), 'probe() sees the reply written after the first pong');
  assert.ok(
    internal(await probe(fake, '{"t":"ping","late":1}')),
    'probe() sees it when the frame is itself a ping and answers pong first'
  );
});

// One child relay for the frame tables; a test that finds it dead fails on
// its own and the next one starts another, so one crash does not hide the
// rest of the table.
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

const DEPTH = 100000;
const deepArray = () => '['.repeat(DEPTH) + ']'.repeat(DEPTH);

// --------------------------------------------------------------------------
// 1 and 2: frames that are not a usable object
// --------------------------------------------------------------------------

const NOT_OBJECTS = [
  ['null', 'null'],
  ['[]', '[]'],
  ['0', '0'],
  ['1.5', '1.5'],
  ['"x"', '"x"'],
  ['true', 'true'],
  ['a deeply nested array', deepArray()],
];
for (const [name, text] of NOT_OBJECTS) {
  test(`1 the JSON value ${name} as a frame is answered unknown_frame and the relay lives, before and after auth`, async () => {
    for (const authed of [false, true]) {
      const r = await relay();
      const replies = await probe(r, text, { authed });
      const what = `${name} (${authed ? 'authenticated' : 'unauthenticated'})`;
      await assertSurvived(r, what);
      const err = replies.find((f) => f.t === 'error');
      assert.ok(err, `${what} is answered with an error`);
      assert.strictEqual(err.code, 'unknown_frame', `${what} is answered unknown_frame, as every non-object frame but null always was`);
    }
  });
}

const BAD_OBJECTS = [
  ['{}', '{}', 'unknown_frame'],
  ['{"t":null}', '{"t":null}', 'unknown_frame'],
  ['{"t":{}}', '{"t":{}}', 'unknown_frame'],
  ['{"t":[]}', '{"t":[]}', 'unknown_frame'],
  ['{"t":"__proto__"}', '{"t":"__proto__"}', 'unknown_frame'],
  ['{"t":"constructor"}', '{"t":"constructor"}', 'unknown_frame'],
  ['{"t":"toString"}', '{"t":"toString"}', 'unknown_frame'],
  [
    'an object with __proto__ and constructor keys',
    '{"__proto__":{"t":"auth","polluted":1},"constructor":{"prototype":{"t":"recv","polluted":1}},"toString":1,"valueOf":1}',
    'unknown_frame',
  ],
  ['a ping with a deeply nested member', `{"t":"ping","x":${deepArray()}}`, null],
  ['an empty text frame', '', 'bad_json'],
  ['text that is not JSON', '{"t":', 'bad_json'],
];
for (const [name, text, code] of BAD_OBJECTS) {
  test(`2 ${name} as a frame is refused and the relay lives, before and after auth`, async () => {
    for (const authed of [false, true]) {
      const r = await relay();
      const replies = await probe(r, text, { authed });
      const what = `${name} (${authed ? 'authenticated' : 'unauthenticated'})`;
      await assertSurvived(r, what);
      if (code) {
        const err = replies.find((f) => f.t === 'error');
        assert.ok(err && err.code === code, `${what} is answered ${code} (got ${JSON.stringify(err)})`);
      }
      assert.ok(!replies.some((f) => f.t === 'error' && f.code === 'internal'), `${what} did not make the relay throw`);
    }
  });
}

const BINARY = [
  ['an empty binary frame', Buffer.alloc(0)],
  ['a binary frame of random bytes', crypto.randomBytes(512)],
  ['a binary frame holding null', Buffer.from('null')],
  ['a binary frame of bytes that are not UTF-8', Buffer.from([0xff, 0xfe, 0xfd, 0x00, 0x80])],
];
for (const [name, buf] of BINARY) {
  test(`2 ${name} is refused and the relay lives, before and after auth`, async () => {
    for (const authed of [false, true]) {
      const r = await relay();
      const replies = await probe(r, buf, { authed, binary: true });
      const what = `${name} (${authed ? 'authenticated' : 'unauthenticated'})`;
      await assertSurvived(r, what);
      assert.ok(replies.some((f) => f.t === 'error'), `${what} is answered with an error`);
      assert.ok(!replies.some((f) => f.t === 'error' && f.code === 'internal'), `${what} did not make the relay throw`);
    }
  });
}

// --------------------------------------------------------------------------
// 3: each known frame type, each field in turn replaced
// --------------------------------------------------------------------------

const RID = () => crypto.randomBytes(32).toString('base64url');
const KNOWN = {
  auth: () => ({ t: 'auth', v: 2, pub: crypto.randomBytes(32).toString('base64'), sig: crypto.randomBytes(64).toString('base64') }),
  send: () => ({ t: 'send', to: RID(), id: 'h1', payload: 'zs1.' + 'x'.repeat(64), pow: 'A'.repeat(22) }),
  'push-register': () => ({ t: 'push-register', token: 'tok-' + 'a'.repeat(40), platform: 'android' }),
  'push-unregister': () => ({ t: 'push-unregister', x: 1 }),
  intro: () => ({ t: 'intro', pow: 16 }),
  ikey: () => ({ t: 'ikey', ek: 'A'.repeat(1580), iks: 'A'.repeat(88) }),
  ikey_get: () => ({ t: 'ikey_get', to: RID() }),
  recv: () => ({ t: 'recv', id: 'h1', from: RID() }),
  ping: () => ({ t: 'ping', ts: 1 }),
};
// Spliced into the frame's text, so that a member can be what JSON.stringify
// would never write: an object String() cannot convert (its own `toString`
// and `valueOf` are not functions), and an array nested past the stack.
const WRONG = [
  ['null', 'null'],
  ['0', '0'],
  ['1.5', '1.5'],
  ['true', 'true'],
  ['false', 'false'],
  ['a string', '"x"'],
  ['an empty string', '""'],
  ['an array', '["a","b"]'],
  ['an empty object', '{}'],
  ['an object String() cannot convert', '{"toString":1,"valueOf":1}'],
  ['an array holding one', '[{"toString":1,"valueOf":1}]'],
  ['an object with __proto__ and constructor keys', '{"__proto__":{"polluted":1},"constructor":{"prototype":{"polluted":1}}}'],
  ['a deeply nested array', null], // built per use: it is 200 KB
];
function frameWith(base, field, wrongText) {
  const marker = '"__HOSTILE_VALUE__"';
  const text = JSON.stringify({ ...base, [field]: '__HOSTILE_VALUE__' });
  return text.replace(marker, wrongText == null ? deepArray() : wrongText);
}

for (const [type, make] of Object.entries(KNOWN)) {
  const fields = Object.keys(make()).filter((k) => k !== 't');
  test(`3 a ${type} frame with each field replaced by null and each wrong type never stops the relay or makes it throw, before and after auth`, async () => {
    for (const authed of [false, true]) {
      for (const field of fields) {
        for (const [vname, vtext] of WRONG) {
          const r = await relay();
          const replies = await probe(r, frameWith(make(), field, vtext), { authed });
          const what = `${type}.${field} = ${vname} (${authed ? 'authenticated' : 'unauthenticated'})`;
          assert.ok(r.alive(), `the relay process is still running after ${what}\n--- relay stderr ---\n${r.stderr()}`);
          assert.ok(
            !replies.some((f) => f.t === 'error' && f.code === 'internal'),
            `${what} is refused as a malformed field, not answered internal (got ${JSON.stringify(replies)})`
          );
        }
        await assertSurvived(await relay(), `${type}.${field} with each wrong value (${authed ? 'authenticated' : 'unauthenticated'})`);
      }
    }
  });
}

// The one field whose converted value is kept rather than only checked:
// `push-register` stores `platform`. Main stored
// `String(frame.platform || 'unknown').slice(0, 16)`, and fieldText() must
// keep that for every value String() converts — `[]` and `[""]` among them,
// which are truthy and convert to '' — and store '' for one it cannot
// (review finding 0 on this branch). Run in-process, so that the stored
// record can be read.
const PLATFORMS = [
  'null',
  '0',
  'false',
  '""',
  '"ios"',
  '"a-platform-name-longer-than-sixteen"',
  '{}',
  '["a","b"]',
  '[]',
  '[""]',
  '[[]]',
  '{"toString":1,"valueOf":1}',
];
test('3 a push-register frame stores the platform main stored for every value String() converts, and an empty one for a value it cannot', async (t) => {
  const port = await freePort();
  const srv = createServer({ pushSender: null });
  await new Promise((r) => srv.httpServer.listen(port, '127.0.0.1', r));
  t.after(() => new Promise((r) => srv.httpServer.close(() => r())));
  for (const text of PLATFORMS) {
    let want;
    try {
      want = String(JSON.parse(text) || 'unknown').slice(0, 16);
    } catch {
      want = '';
    }
    const id = makeIdentity();
    const c = new Client(port);
    try {
      const r = await c.auth(id);
      assert.ok(r && r.t === 'ready', 'the client authenticates');
      const from = c.frames.length;
      c.send(`{"t":"push-register","token":"tok-${'a'.repeat(40)}","platform":${text}}`);
      const reply = await c.next((f) => f.t === 'push-ok' || f.t === 'error', { from });
      assert.deepStrictEqual(reply, { t: 'push-ok' }, `platform ${text} is accepted`);
      const rec = srv.coordinator.getPush(id.rid);
      assert.ok(rec, `platform ${text}: the token is stored`);
      assert.strictEqual(rec.platform, want, `platform ${text} is stored as ${JSON.stringify(want)}`);
    } finally {
      c.terminate();
    }
  }
});

// --------------------------------------------------------------------------
// 4-6: frames the WebSocket layer rejects, on accepted and refused sockets
// --------------------------------------------------------------------------

/** A client frame: masked unless told otherwise. [len] overrides the length
 * the header states (no body is then sent past [payload]). */
function wsFrame(opcode, payload, { mask = true, rsv1 = false, len } = {}) {
  const n = len != null ? len : payload.length;
  const head = [0x80 | (rsv1 ? 0x40 : 0) | opcode];
  const m = mask ? 0x80 : 0;
  let ext = Buffer.alloc(0);
  if (n < 126) head.push(m | n);
  else if (n < 65536) {
    head.push(m | 126);
    ext = Buffer.alloc(2);
    ext.writeUInt16BE(n);
  } else {
    head.push(m | 127);
    ext = Buffer.alloc(8);
    ext.writeUInt32BE(Math.floor(n / 2 ** 32), 0);
    ext.writeUInt32BE(n >>> 0, 4);
  }
  if (!mask) return Buffer.concat([Buffer.from(head), ext, payload]);
  const key = crypto.randomBytes(4);
  const body = Buffer.from(payload.map((b, i) => b ^ key[i % 4]));
  return Buffer.concat([Buffer.from(head), ext, key, body]);
}
const PROTOCOL_ERRORS = [
  ['a text frame that is not valid UTF-8', () => wsFrame(0x1, Buffer.from([0xff, 0xfe, 0xfd]))],
  ['a frame with a reserved opcode', () => wsFrame(0x3, Buffer.from('x'))],
  ['an unmasked client frame', () => wsFrame(0x1, Buffer.from('{"t":"ping"}'), { mask: false })],
  ['a frame with RSV1 set and no extension', () => wsFrame(0x1, Buffer.from('{"t":"ping"}'), { rsv1: true })],
  ['a frame whose length is over the frame cap', () => wsFrame(0x2, Buffer.alloc(0), { len: 2 ** 31 })],
];

/** A raw TCP WebSocket client: the upgrade by hand, so that the frames after
 * it can be ones the ws library would never write. Resolves once the 101 is
 * read, with what followed it. */
function rawUpgrade(port, headers = {}) {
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
    const extra = Object.entries(headers)
      .map(([k, v]) => `${k}: ${v}\r\n`)
      .join('');
    sock.write(
      `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\n${extra}\r\n`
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

test('4 a frame the WebSocket layer rejects costs only the socket that sent it', async () => {
  for (const [name, make] of PROTOCOL_ERRORS) {
    const rl = await relay();
    const conn = await rawUpgrade(rl.port);
    await waitUntil(() => conn.after.includes('"challenge"'), { what: 'the challenge on the raw socket' });
    conn.sock.write(make());
    await waitUntil(() => conn.closed, { what: `the relay closing the socket that sent ${name}` });
    await assertSurvived(rl, name);
  }
});

/** Sends each protocol error on a socket the relay has refused with 1013 —
 * after the refusal is on the wire, so the socket is CLOSING and still read. */
async function refusedThenMalformed(rl, headers, holders, freeSlot) {
  for (const [name, make] of PROTOCOL_ERRORS) {
    const conn = await rawUpgrade(rl.port, headers);
    await waitUntil(() => hasClose(conn.after, 1013), { what: 'the 1013 refusal on the raw socket' });
    conn.sock.write(make());
    await waitUntil(() => conn.closed || !rl.alive(), { what: `the refused socket that sent ${name} closing` });
    // Give an uncaught exception, if there was one, its exit before looking.
    await health(rl.port);
    assert.ok(rl.alive(), `the relay process is still running after a refused socket sent ${name}\n--- relay stderr ---\n${rl.stderr()}`);
    await freeSlot(name);
  }
  holders.forEach((c) => c.close());
}

test('5 a socket refused at the global connection cap that then sends a malformed frame does not stop the relay (S-02)', async (t) => {
  const rl = await startRelay({ MAX_CONNECTIONS: '2', MAX_CONNECTIONS_PER_IP: '0' });
  t.after(() => rl.stop());
  let holders = [];
  const fill = async () => {
    holders = [new Client(rl.port), new Client(rl.port)];
    for (const c of holders) assert.ok(await c.next((f) => f.t === 'challenge'), 'a holder is admitted');
  };
  await fill();
  await refusedThenMalformed(rl, {}, holders, async (name) => {
    // The cap is full, so make room for the handshake, then fill it again.
    holders.forEach((c) => c.close());
    await waitUntil(() => holders.every((c) => c.closed != null), { what: 'the holders closed' });
    await waitUntil(() => handshakes(rl.port), { what: `a new connection completing the handshake after ${name}` });
    assert.ok(rl.alive(), `the relay process is still running after ${name}`);
    await fill();
  });
  holders.forEach((c) => c.close());
});

test('6 a socket refused at the per-IP connection cap that then sends a malformed frame does not stop the relay (S-02)', async (t) => {
  const rl = await startRelay({ MAX_CONNECTIONS: '100', MAX_CONNECTIONS_PER_IP: '1', CLIENT_IP_HEADER: 'x-test-ip' });
  t.after(() => rl.stop());
  const capped = { 'x-test-ip': '7.7.7.7' };
  const holder = new Client(rl.port, capped);
  assert.ok(await holder.next((f) => f.t === 'challenge'), 'the holder is admitted');
  await refusedThenMalformed(rl, capped, [holder], async (name) => {
    await assertSurvived(rl, `a refused socket sending ${name}`, { 'x-test-ip': '8.8.8.8' });
  });
});

// --------------------------------------------------------------------------
// 7-8: the servers' own 'error' events
// --------------------------------------------------------------------------

test('7 an error on the HTTP server does not throw out of the emitter', async () => {
  const srv = createServer({ pushSender: null });
  try {
    const err = Object.assign(new Error('accept EMFILE'), { code: 'EMFILE', syscall: 'accept' });
    // ws re-emits the HTTP server's 'error' on the WebSocket server; with no
    // listener there, EventEmitter throws it, which in the relay is an
    // uncaught exception in the accept path.
    assert.doesNotThrow(() => srv.httpServer.emit('error', err), 'an HTTP server error is handled');
    assert.doesNotThrow(() => srv.wss.emit('error', err), 'a WebSocket server error is handled');
  } finally {
    srv.httpServer.close();
  }
});

test('8 a relay that cannot listen exits non-zero at start-up', async () => {
  const busy = net.createServer();
  await new Promise((r) => busy.listen(0, '127.0.0.1', r));
  try {
    const port = busy.address().port;
    const child = spawn(process.execPath, [SERVER_JS], {
      env: relayEnv({ PORT: String(port) }),
      stdio: ['ignore', 'ignore', 'ignore'],
    });
    const killer = setTimeout(() => child.kill('SIGKILL'), 10000);
    const { code, signal } = await new Promise((res) => child.once('exit', (c, s) => res({ code: c, signal: s })));
    clearTimeout(killer);
    assert.strictEqual(signal, null, 'it exited on its own rather than running on without a socket');
    assert.notStrictEqual(code, 0, 'with a failing status');
  } finally {
    busy.close();
  }
});
