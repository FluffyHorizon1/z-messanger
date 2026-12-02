'use strict';
// The log's signature check gives PROTOCOL §21.4's answer on every Node.
// See support/ed25519_cases.js for the cases.

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');

const log = require('../lib/log.js');
const { edCases } = require('./support/ed25519_cases.js');

test('the log takes an honest signature', () => {
  const { pub, msg, good } = edCases();
  assert.strictEqual(log.verify(pub, msg, good), true);
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  assert.strictEqual(log.verify(raw, Buffer.from('x'), log.sign(privateKey, Buffer.from('x'))), true);
});

test('the log refuses every case the one rule refuses, on any runtime', () => {
  const { msg, bad } = edCases();
  for (const [name, c] of Object.entries(bad)) {
    assert.strictEqual(log.verify(c.pub, c.msg || msg, c.sig), false, name);
  }
});

test('the log is false, not a throw, for what is not a key or a signature', () => {
  const { pub, msg, good } = edCases();
  assert.strictEqual(log.verify(pub.subarray(1), msg, good), false);
  assert.strictEqual(log.verify(pub, msg, good.subarray(1)), false);
  assert.strictEqual(log.verify(null, msg, good), false);
  assert.strictEqual(log.verify(pub, msg, null), false);
});
