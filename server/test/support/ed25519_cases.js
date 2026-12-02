// Signatures PROTOCOL §21.4's one rule refuses: a key or R it does not count as
// strong, S at or above L, and a wrong message. A verifier built on the rule
// must refuse all of them, whatever runtime it runs on.

const crypto = require('crypto');

const SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const P8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const le = (n) => { const b = Buffer.alloc(32); for (let i = 0; i < 32; i++) { b[i] = Number(n & 255n); n >>= 8n; } return b; };
const leBig = (b) => { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]); return n; };
const sha512 = (...p) => { const h = crypto.createHash('sha512'); for (const x of p) h.update(x); return h.digest(); };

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
    'S + L': { pub, sig: Buffer.concat([good.subarray(0, 32), le(leBig(good.subarray(32)) + L)]) },
    'wrong message': { pub, sig: good, msg: Buffer.from('another message') },
  };
  return { pub, msg, good, bad };
}

module.exports = { edCases };
