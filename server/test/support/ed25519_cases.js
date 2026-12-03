// Signatures PROTOCOL §21.4's one rule refuses: a key or R it does not count as
// strong, S at or above L, and a wrong message. A verifier built on the rule
// must refuse all of them, whatever runtime it runs on.
//
// Points of mixed order (a prime-order part plus a torsion part) are NOT
// refused by the rule: the rule matches the Dart verifier's, and a signature
// that verifies under such a key does so on every runtime. They are not here,
// and are not to be added as refusals.
//
// The relay and the log ship separately, so each package keeps a copy of this
// file; server/test/ed25519_rule_drift.test.js asserts that the two are
// byte-identical and that the three copies of the rule agree on them.

const crypto = require('crypto');

const SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const P8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const P = (1n << 255n) - 19n;
const D = (-121665n * modInv(121666n)) % P;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;

function modPow(b, e, m) {
  let r = 1n;
  b %= m;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}
function modInv(a) {
  return modPow(((a % P) + P) % P, P - 2n, P);
}
const le = (n) => { const b = Buffer.alloc(32); for (let i = 0; i < 32; i++) { b[i] = Number(n & 255n); n >>= 8n; } return b; };
const leBig = (b) => { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]); return n; };
const sha512 = (...p) => { const h = crypto.createHash('sha512'); for (const x of p) h.update(x); return h.digest(); };
const withSign = (b) => { const c = Buffer.from(b); c[31] |= 0x80; return c; };

/** Whether y is the y of a point on the curve (x² = (y² − 1) / (d·y² + 1) has a root). */
function onCurve(y) {
  const y2 = (y * y) % P;
  const x2 = (((y2 - 1n) % P + P) % P) * modInv((D * y2 + 1n) % P) % P;
  return x2 === 0n || modPow(x2, (P - 1n) / 2n, P) === 1n;
}

// y of the eight points whose order divides 8: identity, order 2, the two of
// order 4 (one y), and the four of order 8 (two values of y).
const SMALL_Y = [
  1n,
  P - 1n,
  0n,
  leBig(Buffer.from('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', 'hex')),
  leBig(Buffer.from('c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', 'hex')),
];
// Two small y that are on the curve and not of small order, so that y + p is a
// non-canonical spelling of a point the rule does not otherwise refuse.
const SMALL_ORDINARY_Y = [];
for (let y = 2n; SMALL_ORDINARY_Y.length < 3n && y < 100n; y++) if (onCurve(y)) SMALL_ORDINARY_Y.push(y);

/** Every 32-byte point encoding the rule refuses, as a key and as R. */
function weakPoints() {
  const out = new Map();
  const add = (name, b) => out.set(name, b);
  SMALL_Y.forEach((y, i) => {
    add(`small-order y#${i}`, le(y));
    add(`small-order y#${i}, sign bit set`, withSign(le(y)));
    if (y < 19n) {
      add(`small-order y#${i} spelt y+p`, le(y + P));
      add(`small-order y#${i} spelt y+p, sign bit set`, withSign(le(y + P)));
    }
  });
  SMALL_ORDINARY_Y.forEach((y, i) => {
    add(`ordinary y=${y} spelt y+p (#${i})`, le(y + P));
    add(`ordinary y=${y} spelt y+p, sign bit set (#${i})`, withSign(le(y + P)));
  });
  return out;
}

/** S values around L and the top of the range. */
function edgeScalars() {
  return new Map([
    ['S = 0', le(0n)],
    ['S = 1', le(1n)],
    ['S = L - 1', le(L - 1n)],
    ['S = L', le(L)],
    ['S = L + 1', le(L + 1n)],
    ['S = 2^252', le(1n << 252n)],
    ['S = 2^253', le(1n << 253n)],
    ['S = 8L', le(8n * L)],
    ['S = 2^256 - 1', le((1n << 256n) - 1n)],
  ]);
}

/** Signatures OpenSSL's cofactorless equation can be made to accept, built from a seed. */
function edCases() {
  const seed = Buffer.alloc(32, 7);
  const priv = crypto.createPrivateKey({ key: Buffer.concat([P8, seed]), format: 'der', type: 'pkcs8' });
  const pub = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(-32);
  const msg = Buffer.from('a message nobody signed');
  const good = crypto.sign(null, msg, priv);
  const h = sha512(seed);
  const a = Buffer.from(h.subarray(0, 32));
  a[0] &= 248; a[31] &= 127; a[31] |= 64;
  const aN = leBig(a);
  // R the identity under the honest key: S = k·a, k = H(R ‖ A ‖ m) mod L.
  const identityR = (Rb) => Buffer.concat([Rb, le((leBig(sha512(Rb, pub, msg)) % L) * aN % L)]);
  const zero = Buffer.alloc(32);
  const goodR = good.subarray(0, 32);
  const goodS = good.subarray(32);
  const bad = {
    // R the identity, honest key
    'R identity, honest key': { pub, sig: identityR(le(1n)) },
    // a key of small order: identity, order 2, and the order-4 y = 0, each with R the identity or order 2 and S = 0
    'identity key, R identity, S 0': { pub: le(1n), sig: Buffer.concat([le(1n), zero]) },
    'identity key as y = 1 + p, R identity, S 0': { pub: le(1n + P), sig: Buffer.concat([le(1n), zero]) },
    'order-2 key, R identity, S 0': { pub: le(P - 1n), sig: Buffer.concat([le(1n), zero]) },
    'order-2 key, R order 2, S 0': { pub: le(P - 1n), sig: Buffer.concat([le(P - 1n), zero]) },
    'order-4 key (y 0), R order 2, S 0': { pub: le(0n), sig: Buffer.concat([le(P - 1n), zero]) },
    // S at or above L (the same signature, S + L)
    'S + L': { pub, sig: Buffer.concat([goodR, le(leBig(goodS) + L)]) },
    'wrong message': { pub, sig: good, msg: Buffer.from('another message') },
  };
  // Every weak point as the key (R and S from the honest signature, then R identity / S 0) and as R under the honest key.
  for (const [name, pt] of weakPoints()) {
    bad[`key: ${name}`] = { pub: pt, sig: good };
    bad[`key: ${name}, R identity, S 0`] = { pub: pt, sig: Buffer.concat([le(1n), zero]) };
    bad[`R: ${name}, honest key`] = { pub, sig: Buffer.concat([pt, goodS]) };
    bad[`R: ${name}, honest key, S 0`] = { pub, sig: Buffer.concat([pt, zero]) };
  }
  // S at and around L with the honest R: S = L exactly, and the rest of the range above it.
  for (const [name, s] of edgeScalars()) {
    if (leBig(s) >= L) bad[`honest key and R, ${name}`] = { pub, sig: Buffer.concat([goodR, s]) };
  }
  return { pub, msg, good, goodR, goodS, bad, weakPoints: weakPoints(), edgeScalars: edgeScalars() };
}

module.exports = { edCases, weakPoints, edgeScalars, le, leBig, L, P };
