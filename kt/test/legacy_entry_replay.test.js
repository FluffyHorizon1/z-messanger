'use strict';

// A log file that holds an entry the one signature rule (PROTOCOL §21.4)
// refuses: its key, or the R of its signature, is not a strong one. A file
// written before the rule was applied in bytes may hold one.
//
// The files in test/fixtures/legacy_entries are such files, FROZEN: they were
// written once (generate.js beside them says how) and are read here as they
// are, not rebuilt from the current code.
//
// What the log does with one at the next start, and the design behind it:
// the log is append-only and every signed head commits to a root over all of
// its entries, so an entry can be neither skipped nor dropped — the root would
// stop matching and the log would be refused as a fork.
//
//   1. an entry a signed head already covers stays: the log starts, serves it,
//      and says so once on the operational log, after the head's own signature
//      has been checked;
//   2. an entry past the last head, or in a file with no head, is a line no
//      one has vouched for, and the log refuses to start, naming it and a
//      recovery that cannot wipe the log (never "truncate to zero lines");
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

const { KtLog, FileStore, labelFor, sealValue, makePublish, privateKeyFromSeed, rawPublicKey, PublishError } = require('../lib/log.js');

const FIXTURES = path.join(__dirname, 'fixtures', 'legacy_entries');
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
// The identity point as a key, R the identity, S 0: what the covered fixture's second entry carries.
const WEAK_KEY = Buffer.concat([Buffer.from([1]), Buffer.alloc(31)]);
function weak(v) {
  const value = sealValue(WEAK_KEY, Buffer.from(`{"list":${v}}`, 'utf8'));
  return { acct: WEAK_KEY, version: v, fp: fpFor(`weak:${v}`), value, sig: Buffer.concat([WEAK_KEY, Buffer.alloc(32)]) };
}

/** A copy of a frozen fixture in a scratch directory, so a start that writes a head does not touch the fixture. */
function fixture(t, name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kt-legacy-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const f of fs.readdirSync(path.join(FIXTURES, name))) fs.copyFileSync(path.join(FIXTURES, name, f), path.join(dir, f));
  return path.join(dir, 'entries.jsonl');
}

const open = (file, opts = {}) => new KtLog({ store: new FileStore(file), signingKey: logKey, ...opts });

function mute(t) {
  const lines = [];
  t.mock.method(console, 'warn', (...a) => lines.push(a.join(' ')));
  return lines;
}
const warnedAbout = (lines, i) => lines.filter((l) => new RegExp(`entry ${i} is signed under a key or R the signature rule refuses`).test(l));

test('the frozen fixtures are what they say: the file and the head they were written with', () => {
  for (const [name, lines, size] of [['covered', 3, 3], ['bad_r_covered', 2, 2], ['past_head', 2, 1]]) {
    const dir = path.join(FIXTURES, name);
    assert.equal(fs.readFileSync(path.join(dir, 'entries.jsonl'), 'utf8').trim().split('\n').length, lines, name);
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'entries.jsonl.head.json'), 'utf8')).size, size, name);
  }
});

test('1. an entry under a weak key that a signed head covers stays: the log starts, serves it, and says so', (t) => {
  const file = fixture(t, 'covered');
  const head = JSON.parse(fs.readFileSync(`${file}.head.json`, 'utf8'));
  const lines = mute(t);
  const log = open(file);
  assert.equal(log.size, 3);
  // The same history: the root the head committed to is still the root.
  assert.equal(log.tree.rootAt(3).toString('base64'), head.logRoot);
  assert.ok(log.latest(labelFor(WEAK_KEY)), 'the entry is served like any other');
  assert.ok(log.latest(labelFor(account('a').pub)) && log.latest(labelFor(account('b').pub)));
  const said = warnedAbout(lines, 1);
  assert.equal(said.length, 1, lines.join('\n'));
  assert.match(said[0], /kept because the signed head at size 3 covers it/);
  assert.equal(warnedAbout(lines, 0).length + warnedAbout(lines, 2).length, 0, 'only the refused entry is named');

  // It keeps working: honest publishes go on, one under the weak key does not.
  log.publish(honest(account('a'), 2));
  assert.equal(log.size, 4);
  assert.throws(() => log.publish(weak(2)), (e) => e instanceof PublishError && e.status === 403 && e.code === 'bad_signature');
  assert.equal(log.size, 4);
  log.close();

  // And it starts again, with the new entry past the old head now covered by a newer one.
  const again = open(file);
  assert.equal(again.size, 4);
  again.close();
});

test('2. an honest key whose signature has a weak R, inside a head\'s cover, stays too, and the key publishes on', (t) => {
  const file = fixture(t, 'bad_r_covered');
  const lines = mute(t);
  const log = open(file);
  assert.equal(log.size, 2);
  const a = account('a');
  assert.ok(log.latest(labelFor(a.pub)));
  assert.equal(warnedAbout(lines, 0).length, 1, lines.join('\n'));
  assert.match(lines.join('\n'), /A new publish has to satisfy the rule/);
  // The key itself is fine: a signature that satisfies the rule goes in.
  log.publish(honest(a, 2));
  assert.equal(log.size, 3);
  log.close();
  assert.equal(open(file).size, 3);
});

test('3. the same entry with no head covering it: the log refuses to start, and the file is not touched', (t) => {
  const file = fixture(t, 'bad_r_covered');
  fs.rmSync(`${file}.head.json`);
  const before = fs.readFileSync(file);
  mute(t);
  assert.throws(() => open(file), /entry 0: signed under a key or R the signature rule refuses, and no signed head covers it/);
  assert.ok(fs.readFileSync(file).equals(before));
  assert.ok(!fs.existsSync(`${file}.head.json`), 'a refused start writes no head');
});

test('4. an entry past the last head: refused, with the cut-back recovery, which then works', (t) => {
  const file = fixture(t, 'past_head');
  const all = fs.readFileSync(file, 'utf8');
  mute(t);
  assert.throws(
    () => open(file),
    (e) =>
      /entry 1: signed under a key or R the signature rule refuses, and no signed head covers it/.test(e.message) &&
      /the last head covers 1 entries/.test(e.message) &&
      /back up the data directory, truncate the entries file back to the head's size \(1 lines\)/.test(e.message)
  );
  assert.equal(fs.readFileSync(file, 'utf8'), all, 'a refused start leaves the file as it was');

  // The recovery it names: cut the file back to the head's size, and start.
  fs.writeFileSync(file, `${all.split('\n')[0]}\n`);
  const back = open(file);
  assert.equal(back.size, 1);
  assert.ok(back.latest(labelFor(account('a').pub)));
  assert.ok(!back.latest(labelFor(WEAK_KEY)));
  back.close();
});

test('5. no head file: the recovery never says to truncate to zero lines', (t) => {
  const file = fixture(t, 'covered');
  fs.rmSync(`${file}.head.json`);
  mute(t);
  let err;
  try {
    open(file);
  } catch (e) {
    err = e;
  }
  assert.ok(err, 'the log refuses to start');
  assert.match(err.message, /entry 1: signed under a key or R the signature rule refuses, and no signed head covers it/);
  assert.match(err.message, /there is no head file/);
  assert.match(err.message, /back up the data directory first/);
  assert.match(err.message, /restore the entries file together with its head file \(entries\.jsonl\.head\.json\) from a backup that has both/);
  assert.match(err.message, /re-seed from a copy of the entries you trust/);
  assert.doesNotMatch(err.message, /truncate the entries file back to the head's size/);
  assert.doesNotMatch(err.message, /\(0 lines\)/);
  // The recovery it names: put the head back, and the log starts.
  fs.copyFileSync(path.join(FIXTURES, 'covered', 'entries.jsonl.head.json'), `${file}.head.json`);
  const back = open(file);
  assert.equal(back.size, 3);
  back.close();
});

test('6. the head is checked before the log says an entry is kept because of it', (t) => {
  // A head this log's key did not sign: the start is refused, and nothing is said about covered entries.
  const file = fixture(t, 'covered');
  const lines = mute(t);
  const otherKey = privateKeyFromSeed(crypto.createHash('sha256').update('another log key').digest());
  assert.throws(() => open(file, { signingKey: otherKey }), /the head beside this file is not signed by this log's key/);
  assert.deepEqual(lines, [], 'no "kept because the head covers it" line for a head that is not authenticated');

  // Opened without the key, the head cannot be checked, and the line says so.
  const ro = open(file, { signingKey: null });
  assert.equal(ro.size, 3);
  assert.equal(warnedAbout(lines, 1).length, 1);
  assert.match(lines.join('\n'), /the head \(not authenticated: opened without the key\) at size 3 covers it/);
  assert.doesNotMatch(lines.join('\n'), /the signed head/);
  ro.close();

  // With the right key it is the signed head.
  lines.length = 0;
  open(file).close();
  assert.match(lines.join('\n'), /kept because the signed head at size 3 covers it/);
});

test('7. a wrong signature is refused as before, inside a head\'s cover or not', (t) => {
  // Under an honest key, inside the cover: the stored signature is another's. The signature is not part of
  // the Merkle leaf, so the head still matches; it is the signature alone that is wrong.
  const file = fixture(t, 'covered');
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
  const j = JSON.parse(lines[0]);
  j.sig = Buffer.alloc(64, 9).toString('base64');
  lines[0] = JSON.stringify(j);
  fs.writeFileSync(file, `${lines.join('\n')}\n`);
  mute(t);
  assert.throws(() => open(file), /entry 0: the signature is not the account key's over this publish/);

  // The same for the last, honest entry: a head's cover lets a weak key or R through, never a wrong signature.
  const other = fixture(t, 'covered');
  const ls = fs.readFileSync(other, 'utf8').trim().split('\n');
  const k = JSON.parse(ls[2]);
  k.sig = Buffer.alloc(64, 9).toString('base64');
  ls[2] = JSON.stringify(k);
  fs.writeFileSync(other, `${ls.join('\n')}\n`);
  assert.throws(() => open(other), /entry 2: the signature is not the account key's over this publish/);
});
