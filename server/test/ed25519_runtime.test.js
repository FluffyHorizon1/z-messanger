'use strict';
// The relay's Ed25519 verifier gives PROTOCOL §21.4's answer on every Node.
// See support/ed25519_cases.js for the cases.

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const { verifyEd25519 } = require('../server.js');
const { edCases } = require('./support/ed25519_cases.js');

test('verifyEd25519 takes an honest signature', () => {
  const { pub, msg, good } = edCases();
  assert.strictEqual(verifyEd25519(pub, msg, good), true);
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  assert.strictEqual(verifyEd25519(raw, Buffer.from('x'), crypto.sign(null, Buffer.from('x'), privateKey)), true);
});

test('verifyEd25519 refuses every case the one rule refuses, on any runtime', () => {
  const { msg, bad } = edCases();
  for (const [name, c] of Object.entries(bad)) {
    assert.strictEqual(verifyEd25519(c.pub, c.msg || msg, c.sig), false, name);
  }
});

test('verifyEd25519 refuses the frozen §21.4 vectors the one rule refuses', () => {
  const dir = path.join(__dirname, '..', '..', 'docs', 'vectors', 'handles');
  const v = JSON.parse(fs.readFileSync(path.join(dir, 'handles.json'), 'utf8'));
  const pubOf = Object.fromEntries(v.keys.map((k) => [k.name, Buffer.from(k.pub, 'hex')]));
  let n = 0;
  for (const e of v.entries) {
    if (!e.sig_made) continue;
    n += 1;
    assert.strictEqual(verifyEd25519(pubOf[e.signer], Buffer.from(e.publish_input, 'hex'), Buffer.from(e.sig, 'hex')), false, e.name);
  }
  assert.ok(n >= 2);
});

test('verifyEd25519 is false, not a throw, for what is not a key or a signature', () => {
  const { pub, msg, good } = edCases();
  assert.strictEqual(verifyEd25519(pub.subarray(1), msg, good), false);
  assert.strictEqual(verifyEd25519(pub, msg, good.subarray(1)), false);
  assert.strictEqual(verifyEd25519(null, msg, good), false);
  assert.strictEqual(verifyEd25519(pub, msg, null), false);
});
