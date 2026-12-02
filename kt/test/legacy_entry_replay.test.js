'use strict';

// A log file that holds an entry the one signature rule (PROTOCOL §21.4)
// refuses: its key, or the R of its signature, is not a strong one. A file
// written before the rule was applied in bytes may hold one.
//
// What the log does with it at the next start is the question, and the design
// answers it. The log is append-only and every signed head commits to a root
// over all of its entries, so an entry can be neither skipped nor dropped: the
// root would stop matching and the log would be refused as a fork.
//
//   1. an entry a signed head already covers stays: the log starts, serves it,
//      and says so once on the operational log; no NEW publish under such a
//      key is accepted;
//   2. an entry past the last head, or in a file with no head, is a line no
//      one has vouched for, and the log refuses to start, naming it and the
//      recovery (cut the file back to the head's size);
//   3. after that recovery the log starts, and keeps its other entries;
//   4. a line whose signature is simply wrong is refused as before, whether
//      or not a head covers it: only a key or R of small order is let through,
//      and only inside a head's cover.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { sha256 } = require('../lib/merkle.js');
const { KtLog, FileStore, labelFor, sealValue, makePublish, privateKeyFromSeed, rawPublicKey, PublishError } = require('../lib/log.js');

const logKey = privateKeyFromSeed(crypto.createHash('sha256').update('legacy entry replay').digest());

function account(name) {
  const key = privateKeyFromSeed(crypto.createHash('sha256').update(`acct:${name}`).digest());
  return { key, pub: rawPublicKey(key) };
}

const fpFor = (s) => crypto.createHash('sha256').update(s).digest().subarray(0, 16);

function honest(acct, v) {
  const value = sealValue(acct.pub, Buffer.from(`{"list":${v}}`, 'utf8'));
  return makePublish(acct.key, { version: v, fp: fpFor(`${acct.pub.toString('hex')}:${v}`), value });
}

// The identity point as a key, and R the identity with S = 0: a signature that
// verifies over any message under that key, where a runtime lets it.
const WEAK_KEY = Buffer.concat([Buffer.from([1]), Buffer.alloc(31)]);
function weak(v) {
  const value = sealValue(WEAK_KEY, Buffer.from(`{"list":${v}}`, 'utf8'));
  return { acct: WEAK_KEY, version: v, fp: fpFor(`weak:${v}`), value, sig: Buffer.concat([WEAK_KEY, Buffer.alloc(32)]) };
}

function tmpdir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kt-legacy-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/**
 * A log as the older runtime would have written it: the publish check takes the
 * weak signature, and everything else — the entries, the heads, the boundary —
 * is the real log's.
 */
function legacyWriter(file) {
  const log = new KtLog({ store: new FileStore(file), signingKey: logKey });
  log.checkPublish = (req) => ({ label: labelFor(req.acct), valueHash: sha256(req.value) });
  log._checkSignature = function (entry) {
    if (this._signedFrom === null) this._signedFrom = entry.index;
  };
  return log;
}

const reopen = (file, opts = {}) => new KtLog({ store: new FileStore(file), signingKey: logKey, ...opts });

function mute(t) {
  const lines = [];
  t.mock.method(console, 'warn', (...a) => lines.push(a.join(' ')));
  return lines;
}

test('1. a legacy entry that a signed head covers stays: the log starts, serves it, and says so', (t) => {
  const file = path.join(tmpdir(t), 'entries.jsonl');
  const a = account('a');
  const b = account('b');
  const w = legacyWriter(file);
  w.publish(honest(a, 1));
  w.publish(weak(1));
  w.publish(honest(b, 1));
  const head = w.sth();
  w.close();

  const lines = mute(t);
  const log = reopen(file);
  assert.equal(log.size, 3);
  // The same history: the root the head committed to is still the root.
  assert.ok(log.tree.rootAt(3).equals(head.logRoot));
  assert.ok(log.latest(labelFor(WEAK_KEY)), 'the entry is served like any other');
  assert.ok(log.latest(labelFor(a.pub)) && log.latest(labelFor(b.pub)));
  const said = lines.filter((l) => /entry 1 is signed under a key the signature rule refuses/.test(l));
  assert.equal(said.length, 1, lines.join('\n'));
  assert.match(said[0], /signed head at size 3 covers it/);

  // It keeps working: honest publishes go on, one under the weak key does not.
  log.publish(honest(a, 2));
  assert.equal(log.size, 4);
  assert.throws(() => log.publish(weak(2)), (e) => e instanceof PublishError && e.status === 403 && e.code === 'bad_signature');
  assert.equal(log.size, 4);
  log.close();

  // And it starts again, with the new entry past the old head now covered by a newer one.
  const again = reopen(file);
  assert.equal(again.size, 4);
  again.close();
});

test('2. an entry no head covers: the log refuses to start, says which entry and how to recover', (t) => {
  const file = path.join(tmpdir(t), 'entries.jsonl');
  const headFile = `${file}.head.json`;
  const a = account('a');
  const log = reopen(file);
  log.publish(honest(a, 1));
  log.close();
  const covered = fs.readFileSync(file, 'utf8');
  const headAt1 = fs.readFileSync(headFile, 'utf8');

  // A second line, past the head the log last signed over one entry.
  const w = legacyWriter(file);
  w.publish(weak(1));
  w.close();
  assert.ok(fs.readFileSync(file, 'utf8').length > covered.length);
  fs.writeFileSync(headFile, headAt1);

  mute(t);
  assert.throws(
    () => reopen(file),
    (e) =>
      /entry 1: signed under a key or R the signature rule refuses, and no signed head covers it/.test(e.message) &&
      /\(the last head covers 1 entries\)/.test(e.message) &&
      /truncate the entries file back to the head's size \(1 lines\)/.test(e.message)
  );

  // The recovery it names: cut the file back to the head's size, and start.
  fs.writeFileSync(file, covered);
  const back = reopen(file);
  assert.equal(back.size, 1);
  assert.ok(back.latest(labelFor(a.pub)));
  back.close();
});

test('3. no head file at all: a legacy entry is not covered by anything, and the log refuses', (t) => {
  const file = path.join(tmpdir(t), 'entries.jsonl');
  const w = legacyWriter(file);
  w.publish(honest(account('a'), 1));
  w.publish(weak(1));
  w.close();
  fs.rmSync(`${file}.head.json`);
  mute(t);
  assert.throws(() => reopen(file), /entry 1: signed under a key or R the signature rule refuses, and no signed head covers it/);
});

test('4. a wrong signature is refused as before, under an honest key and under a weak one', (t) => {
  const a = account('a');
  // Under an honest key, inside a head's cover: the stored signature is another's.
  {
    const file = path.join(tmpdir(t), 'entries.jsonl');
    const log = reopen(file);
    log.publish(honest(a, 1));
    log.publish(honest(account('b'), 1));
    log.close();
    const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
    const j = JSON.parse(lines[0]);
    j.sig = Buffer.alloc(64, 9).toString('base64');
    lines[0] = JSON.stringify(j);
    fs.writeFileSync(file, `${lines.join('\n')}\n`);
    mute(t);
    assert.throws(() => reopen(file), /entry 0: the signature is not the account key's over this publish/);
  }
  // Under a key that is not weak, with an R that is: the key owner alone could make it, and it is let through
  // only in a head's cover — not here, where the head is gone.
  {
    const file = path.join(tmpdir(t), 'entries.jsonl');
    const w = legacyWriter(file);
    const req = honest(a, 1);
    req.sig = Buffer.concat([WEAK_KEY, req.sig.subarray(32)]);
    w.publish(req);
    w.close();
    fs.rmSync(`${file}.head.json`);
    mute(t);
    assert.throws(() => reopen(file), /signed under a key or R the signature rule refuses, and no signed head covers it/);
  }
});
