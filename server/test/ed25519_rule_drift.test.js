'use strict';
// PROTOCOL §21.4's signature rule exists in three places: the relay's
// verifyEd25519 (server/server.js), the log's handle verifier
// (kt/lib/handles.js verifyStrict) and the log's entry check (kt/lib/log.js
// verify, which delegates to handles). The server image carries only server/,
// so they cannot share a module. This test keeps them from drifting: one
// vector set, crafted and generated, goes through all three, and they must
// give the same answer on every input.

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const { verifyEd25519 } = require('../server.js');
const handles = require('../../kt/lib/handles.js');
const ktLog = require('../../kt/lib/log.js');
const { edCases, le, leBig, L } = require('./support/ed25519_cases.js');

const impls = {
  relay: (pub, msg, sig) => verifyEd25519(pub, msg, sig),
  handles: (pub, msg, sig) => handles.verifyStrict(pub, msg, sig),
  log: (pub, msg, sig) => ktLog.verify(pub, msg, sig),
};

function agree(label, pub, msg, sig) {
  const got = Object.entries(impls).map(([n, f]) => [n, f(pub, msg, sig)]);
  for (const [n, v] of got) assert.strictEqual(typeof v, 'boolean', `${label}: ${n} returned ${typeof v}`);
  const first = got[0][1];
  for (const [n, v] of got) assert.strictEqual(v, first, `${label}: ${n} says ${v}, relay says ${first}`);
  return first;
}

test('the relay and the log keep byte-identical copies of the shared vectors', () => {
  const a = fs.readFileSync(path.join(__dirname, 'support', 'ed25519_cases.js'));
  const b = fs.readFileSync(path.join(__dirname, '..', '..', 'kt', 'test', 'support', 'ed25519_cases.js'));
  assert.ok(a.equals(b), 'server/test/support/ed25519_cases.js and kt/test/support/ed25519_cases.js differ');
});

test('all three copies of the rule agree on the crafted cases', () => {
  const c = edCases();
  assert.strictEqual(agree('honest', c.pub, c.msg, c.good), true);
  for (const [name, v] of Object.entries(c.bad)) {
    assert.strictEqual(agree(name, v.pub, v.msg || c.msg, v.sig), false, name);
  }
});

test('all three copies agree on every key, R and S from the edge sets', () => {
  const c = edCases();
  const points = [['honest', c.pub], ...c.weakPoints];
  const rs = [['honest R', c.goodR], ...c.weakPoints];
  const ss = [['honest S', c.goodS], ...c.edgeScalars];
  let n = 0;
  let accepted = 0;
  for (const [an, a] of points) {
    for (const [rn, r] of rs) {
      for (const [sn, s] of ss) {
        n += 1;
        if (agree(`key ${an} / R ${rn} / ${sn}`, a, c.msg, Buffer.concat([r, s]))) accepted += 1;
      }
    }
  }
  assert.ok(n > 2000);
  // The only combination that verifies is the honest one.
  assert.strictEqual(accepted, 1);
});

test('all three copies agree on bit-flipped and random input', () => {
  const c = edCases();
  // A fixed generator, so a failure repeats.
  let ctr = 0;
  const rnd = (len) => {
    const out = [];
    while (out.length * 32 < len) out.push(crypto.createHash('sha256').update(`ed25519-drift-${ctr++}`).digest());
    return Buffer.concat(out).subarray(0, len);
  };
  for (let i = 0; i < 1500; i++) {
    agree(`random ${i}`, rnd(32), c.msg, rnd(64));
  }
  const base = Buffer.concat([c.pub, c.good]);
  for (let bit = 0; bit < base.length * 8; bit++) {
    const m = Buffer.from(base);
    m[bit >> 3] ^= 1 << (bit & 7);
    agree(`flip bit ${bit}`, m.subarray(0, 32), c.msg, m.subarray(32));
  }
  // The S of the honest signature moved by multiples of L stays equal mod L, and still must not verify above L.
  for (let k = 1n; k <= 16n; k++) {
    const s = leBig(c.goodS) + k * L;
    if (s < 1n << 256n) assert.strictEqual(agree(`S + ${k}L`, c.pub, c.msg, Buffer.concat([c.goodR, le(s)])), false);
  }
});
