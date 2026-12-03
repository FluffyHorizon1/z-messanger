'use strict';
// Wrote the three directories beside this file, once. They are FROZEN: the
// test reads the files as they are, and regenerating them would replace the
// evidence with whatever the current code produces. Kept so the provenance is
// reviewable, not to be re-run.
//
// A log as a runtime that took the weak signatures would have written it: the
// publish check takes them, and everything else — the entries, the heads, the
// boundary — is the real log's. The log key is the seed the test names.
//
//   covered/        entries 0..2: an honest account, an account whose key is
//                   the identity point (R identity, S 0), another honest one;
//                   one head over all three.
//   bad_r_covered/  entries 0..1: an honest account whose signature has an R
//                   of order 2, and another honest one; one head over both.
//   past_head/      entries 0..1: an honest account, then the identity-key
//                   account; the head covers entry 0 only.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { sha256 } = require('../../../lib/merkle.js');
const { KtLog, FileStore, labelFor, sealValue, makePublish, privateKeyFromSeed, rawPublicKey } = require('../../../lib/log.js');

const logKey = privateKeyFromSeed(crypto.createHash('sha256').update('legacy entry replay').digest());
const account = (name) => {
  const key = privateKeyFromSeed(crypto.createHash('sha256').update(`acct:${name}`).digest());
  return { key, pub: rawPublicKey(key) };
};
const fpFor = (s) => crypto.createHash('sha256').update(s).digest().subarray(0, 16);
const honest = (acct, v) =>
  makePublish(acct.key, { version: v, fp: fpFor(`${acct.pub.toString('hex')}:${v}`), value: sealValue(acct.pub, Buffer.from(`{"list":${v}}`)) });
const WEAK_KEY = Buffer.concat([Buffer.from([1]), Buffer.alloc(31)]);
const weak = (v) => ({
  acct: WEAK_KEY,
  version: v,
  fp: fpFor(`weak:${v}`),
  value: sealValue(WEAK_KEY, Buffer.from(`{"list":${v}}`)),
  sig: Buffer.concat([WEAK_KEY, Buffer.alloc(32)]),
});
const ORDER2 = Buffer.concat([Buffer.from('ec', 'hex'), Buffer.alloc(30, 0xff), Buffer.from([0x7f])]);

let t = Date.UTC(2026, 8, 1, 12);
const writer = (dir) => {
  fs.mkdirSync(dir, { recursive: true });
  const log = new KtLog({ store: new FileStore(path.join(dir, 'entries.jsonl')), signingKey: logKey, now: () => (t += 1000) });
  log.checkPublish = (req) => ({ label: labelFor(req.acct), valueHash: sha256(req.value) });
  log._checkSignature = function (entry) {
    if (this._signedFrom === null) this._signedFrom = entry.index;
  };
  return log;
};

const here = __dirname;
const a = account('a');
const b = account('b');
{
  const w = writer(path.join(here, 'covered'));
  w.publish(honest(a, 1));
  w.publish(weak(1));
  w.publish(honest(b, 1));
  w.sth();
  w.close();
}
{
  const w = writer(path.join(here, 'bad_r_covered'));
  const req = honest(a, 1);
  req.sig = Buffer.concat([ORDER2, req.sig.subarray(32)]);
  w.publish(req);
  w.publish(honest(b, 1));
  w.sth();
  w.close();
}
{
  const w = writer(path.join(here, 'past_head'));
  w.publish(honest(a, 1));
  w.sth();
  const head = fs.readFileSync(path.join(here, 'past_head', 'entries.jsonl.head.json'));
  w.publish(weak(1));
  w.close();
  fs.writeFileSync(path.join(here, 'past_head', 'entries.jsonl.head.json'), head);
}
