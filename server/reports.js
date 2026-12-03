'use strict';
/**
 * `POST /reports` — user reports of an account or of messages (Online Safety
 * Act / store user-generated-content policy). docs/reporting.md is the
 * description of record; keep the two in step.
 *
 * What this module does and does not do:
 *   - It is OFF unless the operator sets REPORTS_TOKEN, and a token shorter
 *     than 32 characters counts as unset. Off, every method answers 404, as
 *     `/metrics` does with no token: a relay that has not been given
 *     somewhere for reports to go does not take any.
 *   - It validates a report against a closed schema. An unknown member, a
 *     reason outside the list, an over-long note, more than the permitted
 *     messages: refused with 400, and nothing is kept.
 *   - It keeps accepted reports in process RAM only, like everything else the
 *     relay holds: never on disk, never in Redis, never in a log line. Each
 *     report is dropped when the moderator acknowledges it (`GET /reports`
 *     reads, `DELETE /reports` removes what was read, so a lost response
 *     loses nothing), when it reaches REPORTS_RETENTION_HOURS, when the
 *     store is full by count or by bytes (from the category holding the
 *     most, so no one category can push the others out), or when the
 *     process restarts.
 *   - It records NO address. The rate limit needs one for the length of a
 *     window, so it keys its counters by an HMAC of the address under a key
 *     made at start-up and never written anywhere; the counters are dropped
 *     when their window ends. Nothing stored with a report says where it came
 *     from or who sent it.
 *   - It does not authenticate the reporter. A report is the reporter's
 *     claim; attached message text is what the reporter's device says it
 *     decrypted, and nothing here can verify it (no message franking).
 */

const crypto = require('crypto');

const REASONS = new Set([
  'spam',
  'harassment',
  'illegal',
  'child_safety',
  'impersonation',
  'other',
]);
const TARGET_KINDS = new Set(['user', 'message']);
const ROUTING_ID = /^[A-Za-z0-9_-]{43}$/;
const REPORT_ID = /^[A-Za-z0-9_-]{22}$/;
const APP_VERSION = /^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$/;

const MIN_TOKEN_CHARS = 32;

const LIMITS = Object.freeze({
  bodyBytes: 48 * 1024,
  drainBatch: 100,
  ackIds: 100,
  noteChars: 1000,
  messages: 10,
  messageChars: 4000,
});

function intFrom(env, name, dflt) {
  const v = parseInt(env[name] ?? '', 10);
  return Number.isFinite(v) && v > 0 ? v : dflt;
}

function reportsConfig(env = process.env) {
  const raw = env.REPORTS_TOKEN || null;
  const tokenTooShort = !!raw && raw.length < MIN_TOKEN_CHARS;
  return {
    // A token that is too short is not used: reports stay off.
    token: raw && !tokenTooShort ? raw : null,
    tokenTooShort,
    retentionMs: intFrom(env, 'REPORTS_RETENTION_HOURS', 72) * 3600 * 1000,
    maxStored: intFrom(env, 'REPORTS_MAX_STORED', 2000),
    maxStoredBytes: intFrom(env, 'REPORTS_MAX_STORED_BYTES', 16 * 1024 * 1024),
    perAddressPerHour: intFrom(env, 'REPORTS_PER_ADDRESS_PER_HOUR', 10),
    globalPerMinute: intFrom(env, 'REPORTS_GLOBAL_PER_MINUTE', 120),
    malformedPerAddressPerHour: intFrom(env, 'REPORTS_MALFORMED_PER_ADDRESS_PER_HOUR', 5),
    authFailuresPer15Min: intFrom(env, 'REPORTS_AUTH_FAILURES_PER_15_MIN', 5),
  };
}

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const onlyKeys = (o, allowed) => Object.keys(o).every((k) => allowed.includes(k));
const MINUTE = 60 * 1000;

/** A report as it is kept, or the reason it is refused. Pure. */
function validateReport(obj, now = Date.now()) {
  const bad = (error) => ({ ok: false, error });
  if (!isObj(obj)) return bad('not an object');
  if (!onlyKeys(obj, ['v', 'reportId', 'target', 'reason', 'note', 'messages', 'createdAt', 'appVersion'])) {
    return bad('unknown field');
  }
  if (obj.v !== 1) return bad('version');
  if (typeof obj.reportId !== 'string' || !REPORT_ID.test(obj.reportId)) return bad('reportId');
  const t = obj.target;
  if (!isObj(t) || !onlyKeys(t, ['kind', 'rid'])) return bad('target');
  if (!TARGET_KINDS.has(t.kind)) return bad('target.kind');
  if (typeof t.rid !== 'string' || !ROUTING_ID.test(t.rid)) return bad('target.rid');
  if (!REASONS.has(obj.reason)) return bad('reason');
  let note = null;
  if (obj.note !== undefined && obj.note !== null) {
    if (typeof obj.note !== 'string' || [...obj.note].length > LIMITS.noteChars) return bad('note');
    note = obj.note.trim() || null;
  }
  let messages = null;
  if (obj.messages !== undefined && obj.messages !== null) {
    if (!Array.isArray(obj.messages) || obj.messages.length === 0 || obj.messages.length > LIMITS.messages) {
      return bad('messages');
    }
    messages = [];
    for (const m of obj.messages) {
      if (!isObj(m) || !onlyKeys(m, ['from', 'sentAt', 'text'])) return bad('message');
      if (m.from !== 'reported' && m.from !== 'reporter') return bad('message.from');
      if (!Number.isInteger(m.sentAt) || m.sentAt < 0 || m.sentAt > now + 10 * MINUTE) return bad('message.sentAt');
      if (typeof m.text !== 'string' || m.text.length === 0 || [...m.text].length > LIMITS.messageChars) {
        return bad('message.text');
      }
      messages.push({ from: m.from, sentAt: m.sentAt, text: m.text });
    }
  }
  // A message report with no messages attached is allowed: the reporter may
  // choose not to share content, and it is then a report about the account.
  if (!Number.isInteger(obj.createdAt) || obj.createdAt < 0 || obj.createdAt > now + 10 * MINUTE) {
    return bad('createdAt');
  }
  if (typeof obj.appVersion !== 'string' || !APP_VERSION.test(obj.appVersion)) return bad('appVersion');
  return {
    ok: true,
    report: {
      v: 1,
      reportId: obj.reportId,
      target: { kind: t.kind, rid: t.rid },
      reason: obj.reason,
      note,
      messages,
      createdAt: obj.createdAt,
      appVersion: obj.appVersion,
      // When the relay took it, to the minute — enough to apply retention
      // and order a queue, not a timestamp to match against network logs.
      receivedAt: Math.floor(now / MINUTE) * MINUTE,
    },
  };
}

/**
 * How the room is shared. Half of each bound (count and bytes) is reserved,
 * in shares, one per reason, that no other reason can use up; the other half
 * is open to any reason. A child's safety report has twice the
 * reservation of any other reason, so it is the last to find the store full.
 */
const WEIGHTS = Object.freeze({
  spam: 1,
  harassment: 1,
  illegal: 1,
  child_safety: 2,
  impersonation: 1,
  other: 1,
});
const TOTAL_WEIGHT = Object.values(WEIGHTS).reduce((a, b) => a + b, 0);
// The part of each bound that is shared out in reservations; the rest is
// first come, first served. So one reason can fill at most about half the
// store plus its own share.
const RESERVED_FRACTION = 0.5;

/**
 * RAM-only, bounded, expiring. Bounded two ways, by count and by bytes.
 *
 * A held report is never pushed out to make room for another: it stays until
 * it is acknowledged, expires (the retention period) or the process
 * restarts. When a new report does not fit, [add] says 'full' and the relay
 * refuses it with a status the reporter's device can show, so a report is
 * either held, or its sender is told it was not. "Fit" means that after it,
 * the room still reserved for every other reason is free: a flood in one
 * reason fills the unreserved room and its own reservation, and then is
 * refused, while the other reasons can still be stored.
 */
class ReportStore {
  constructor({ retentionMs, maxStored, maxStoredBytes = 16 * 1024 * 1024 }, clock = Date.now) {
    this.retentionMs = retentionMs;
    this.maxStored = maxStored;
    this.maxStoredBytes = maxStoredBytes;
    this.clock = clock;
    this.items = new Map(); // reportId -> { report, keptAt, bytes }
    this.byReason = new Map(); // reason -> Set of reportIds, oldest first
    this.bytesByReason = new Map();
    this.bytes = 0;
    this.dropped = { expired: 0 };
  }

  _remove(id) {
    const e = this.items.get(id);
    if (!e) return;
    this.items.delete(id);
    const r = e.report.reason;
    this.byReason.get(r).delete(id);
    this.bytesByReason.set(r, this.bytesByReason.get(r) - e.bytes);
    this.bytes -= e.bytes;
  }

  _expire() {
    const cutoff = this.clock() - this.retentionMs;
    for (const [id, e] of this.items) {
      if (e.keptAt > cutoff) break; // insertion order is age order
      this._remove(id);
      this.dropped.expired++;
    }
  }

  /** What [reason] is guaranteed of each bound: { count, bytes }. */
  reserved(reason) {
    const w = WEIGHTS[reason] || 1;
    return {
      count: Math.floor((this.maxStored * RESERVED_FRACTION * w) / TOTAL_WEIGHT),
      bytes: Math.floor((this.maxStoredBytes * RESERVED_FRACTION * w) / TOTAL_WEIGHT),
    };
  }

  /** Would a report of [reason] and [bytes] fit, leaving the others' room? */
  _fits(reason, bytes) {
    let othersCount = 0;
    let othersBytes = 0;
    for (const s of REASONS) {
      if (s === reason) continue;
      const r = this.reserved(s);
      othersCount += Math.max(0, r.count - (this.byReason.get(s) || new Set()).size);
      othersBytes += Math.max(0, r.bytes - (this.bytesByReason.get(s) || 0));
    }
    return (
      this.items.size + 1 + othersCount <= this.maxStored &&
      this.bytes + bytes + othersBytes <= this.maxStoredBytes
    );
  }

  /**
   * 'stored'; 'duplicate' when this report id is already held (a resend,
   * kept once); or 'full' when it does not fit and was not kept.
   */
  add(report) {
    this._expire();
    if (this.items.has(report.reportId)) return 'duplicate';
    const bytes = Buffer.byteLength(JSON.stringify(report), 'utf8');
    const r = report.reason;
    if (!this._fits(r, bytes)) return 'full';
    this.items.set(report.reportId, { report, keptAt: this.clock(), bytes });
    if (!this.byReason.has(r)) {
      this.byReason.set(r, new Set());
      this.bytesByReason.set(r, 0);
    }
    this.byReason.get(r).add(report.reportId);
    this.bytesByReason.set(r, this.bytesByReason.get(r) + bytes);
    this.bytes += bytes;
    return 'stored';
  }

  /** Up to [max] of the oldest reports, left in place until [remove]d. */
  peek(max = LIMITS.drainBatch) {
    this._expire();
    const out = [];
    for (const e of this.items.values()) {
      if (out.length >= max) break;
      out.push(e.report);
    }
    return out;
  }

  /** Forget the reports with these ids; the number actually held. */
  remove(ids) {
    let n = 0;
    for (const id of ids) {
      if (this.items.has(id)) {
        this._remove(id);
        n++;
      }
    }
    return n;
  }

  get size() {
    this._expire();
    return this.items.size;
  }
}

/** Fixed-window counters keyed by a keyed hash of the address. */
class ReportLimiter {
  constructor({ perAddressPerHour, globalPerMinute, malformedPerAddressPerHour = 5 }, clock = Date.now) {
    this.perAddress = perAddressPerHour;
    this.globalPerMinute = globalPerMinute;
    this.malformedPerAddress = malformedPerAddressPerHour;
    this.clock = clock;
    this.key = crypto.randomBytes(32); // never leaves this process
    this.hourStart = 0;
    this.byAddress = new Map();
    this.byAddressMalformed = new Map();
    this.minuteStart = 0;
    this.global = 0;
  }

  _roll() {
    const now = this.clock();
    if (now - this.hourStart >= 3600 * 1000) {
      this.hourStart = now;
      this.byAddress.clear(); // the window's hashes go with it
      this.byAddressMalformed.clear();
    }
    if (now - this.minuteStart >= MINUTE) {
      this.minuteStart = now;
      this.global = 0;
    }
  }

  _charge(map, address, cap) {
    this._roll();
    const k = crypto.createHmac('sha256', this.key).update(String(address)).digest('base64url');
    const n = map.get(k) || 0;
    if (n >= cap) return false;
    map.set(k, n + 1);
    return true;
  }

  /** Charge one valid report to [address]'s own allowance. */
  allowAddress(address) {
    return this._charge(this.byAddress, address, this.perAddress);
  }

  /**
   * Charge one malformed request to [address]'s junk allowance, which is
   * smaller and separate: a flood of 400s cannot spend the valid-report
   * allowance, including when several reporters share one address.
   */
  allowMalformed(address) {
    return this._charge(this.byAddressMalformed, address, this.malformedPerAddress);
  }

  /** Charge one request to the relay-wide allowance for the minute. */
  allowGlobal() {
    this._roll();
    if (this.global >= this.globalPerMinute) return false;
    this.global++;
    return true;
  }

  /** Both, the address first, so a refused address does not use the global. */
  allow(address) {
    return this.allowAddress(address) && this.allowGlobal();
  }
}

/**
 * Failed moderator logins per address, in 15-minute windows, keyed like the
 * limiter. A correct token always works. Only wrong guesses are counted;
 * once an address has used up its wrong guesses for the window, further
 * wrong guesses are refused (429) until the window ends. The table is
 * bounded: past [MAX_TRACKED] distinct addresses in a window, new ones are
 * counted together.
 */
class AuthThrottle {
  static MAX_TRACKED = 10000;
  constructor({ authFailuresPer15Min }, clock = Date.now) {
    this.allowance = authFailuresPer15Min;
    this.clock = clock;
    this.key = crypto.randomBytes(32);
    this.windowStart = 0;
    this.failures = new Map();
  }

  _slot(address) {
    const now = this.clock();
    if (now - this.windowStart >= 15 * MINUTE) {
      this.windowStart = now;
      this.failures.clear();
    }
    const k = crypto.createHmac('sha256', this.key).update(String(address)).digest('base64url');
    if (!this.failures.has(k) && this.failures.size >= AuthThrottle.MAX_TRACKED) return '*';
    return k;
  }

  /** True when this address has used up its failures for the window. */
  blocked(address) {
    return (this.failures.get(this._slot(address)) || 0) >= this.allowance;
  }

  fail(address) {
    const k = this._slot(address);
    this.failures.set(k, (this.failures.get(k) || 0) + 1);
  }
}

/**
 * The token in an `Authorization: Bearer <token>` header value, or '' when
 * the header is not that. Parsed by hand, in one pass: the scheme name
 * (any case), then spaces or tabs, then the rest as the token.
 */
function bearerToken(header) {
  const h = Array.isArray(header) ? header[0] : header;
  if (typeof h !== 'string' || h.length < 8) return '';
  if (h.slice(0, 6).toLowerCase() !== 'bearer') return '';
  let i = 6;
  while (i < h.length && (h[i] === ' ' || h[i] === '\t')) i++;
  return i === 6 ? '' : h.slice(i);
}

/**
 * Whether [presented] is [token]. Both are hashed to a fixed width and
 * compared with `timingSafeEqual`, so neither the value nor the length of the
 * token shows in the time taken.
 */
function tokenMatches(presented, token) {
  if (!token) return false;
  const a = crypto.createHash('sha256').update(String(presented)).digest();
  const b = crypto.createHash('sha256').update(token).digest();
  return crypto.timingSafeEqual(a, b);
}

function bearerMatches(req, token) {
  return tokenMatches(bearerToken(req && req.headers && req.headers['authorization']), token);
}

function send(res, status, obj, extra = {}) {
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...extra,
  });
  res.end(JSON.stringify(obj));
}

/** Headers a proxy adds to say who the real client was. */
const FORWARDING_HEADERS = ['x-forwarded-for', 'forwarded', 'cf-connecting-ip', 'x-real-ip', 'fly-client-ip'];

/**
 * A request handler for `/reports`. Returns true when it answered the
 * request (the path was `/reports`), false otherwise.
 * [addressOf] resolves the address the limits count against; [warn] is told
 * once if requests arrive from behind a proxy that [clientIpConfigured] says
 * the relay was not set up for (every reporter then shares one allowance).
 */
function createReportsHandler({
  config = reportsConfig(),
  addressOf,
  clock = Date.now,
  clientIpConfigured = true,
  warn = () => {},
} = {}) {
  const store = new ReportStore(config, clock);
  const limiter = new ReportLimiter(config, clock);
  const auth = new AuthThrottle(config, clock);
  const counters = {
    accepted: 0,
    refusedInvalid: 0,
    refusedRate: 0,
    refusedTooLarge: 0,
    refusedFull: 0,
    authThrottled: 0,
    authFailed: 0,
  };
  let warnedProxy = false;
  const enabled = !!config.token;

  const stats = () => ({
    enabled,
    ...counters,
    dropped: { ...store.dropped },
    held: store.size,
    heldBytes: store.bytes,
  });

  // The operator's token is checked first, so a correct one always works.
  // Only a wrong guess is counted; once an address has used up its wrong
  // guesses for the window, its further wrong guesses are refused (429)
  // without being counted again.
  const moderator = (req, res, address) => {
    if (bearerMatches(req, config.token)) return true;
    if (auth.blocked(address)) {
      counters.authThrottled++;
      send(res, 429, { ok: false, error: 'rate' }, { 'retry-after': '900' });
      return false;
    }
    auth.fail(address);
    counters.authFailed++;
    send(res, 401, { ok: false }, { 'www-authenticate': 'Bearer realm="z-relay reports"' });
    return false;
  };

  const readJson = (req, res, limit, onBody, onBadJson) => {
    const chunks = [];
    let size = 0;
    let over = false;
    req.on('data', (d) => {
      if (over) return;
      size += d.length;
      if (size > limit) {
        over = true;
        counters.refusedTooLarge++;
        send(res, 413, { ok: false, error: 'too large' }, { connection: 'close' });
        req.destroy();
        return;
      }
      chunks.push(d);
    });
    req.on('end', () => {
      if (over) return;
      let obj;
      try {
        obj = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        if (onBadJson) onBadJson('json');
        else {
          counters.refusedInvalid++;
          send(res, 400, { ok: false, error: 'json' });
        }
        return;
      }
      onBody(obj);
    });
    req.on('error', () => {});
  };

  const handle = (req, res) => {
    const path = (req.url || '').split('?')[0];
    if (path !== '/reports') return false;
    if (!enabled) {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('not found\n');
      return true;
    }
    const address = addressOf ? addressOf(req) : 'unknown';
    if (!clientIpConfigured && !warnedProxy && FORWARDING_HEADERS.some((h) => req.headers[h])) {
      warnedProxy = true;
      warn(
        'a /reports request carried a forwarding header but CLIENT_IP_HEADER is unset: ' +
          'every reporter behind that proxy shares one rate-limit allowance'
      );
    }
    if (req.method === 'GET') {
      // The moderator's read: oldest first, left in place until acknowledged.
      if (!moderator(req, res, address)) return true;
      send(res, 200, { ok: true, reports: store.peek() });
      return true;
    }
    if (req.method === 'DELETE') {
      // Acknowledge what was read: {"ids": ["<reportId>", ...]}.
      if (!moderator(req, res, address)) return true;
      readJson(req, res, 16 * 1024, (obj) => {
        const ids = isObj(obj) && Array.isArray(obj.ids) ? obj.ids : null;
        if (
          !ids ||
          ids.length > LIMITS.ackIds ||
          !ids.every((i) => typeof i === 'string' && REPORT_ID.test(i))
        ) {
          counters.refusedInvalid++;
          send(res, 400, { ok: false, error: 'ids' });
          return;
        }
        send(res, 200, { ok: true, removed: store.remove(ids) });
      });
      return true;
    }
    if (req.method !== 'POST') {
      send(res, 405, { ok: false }, { allow: 'POST, GET, DELETE' });
      return true;
    }
    const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/json') {
      counters.refusedInvalid++;
      send(res, 415, { ok: false, error: 'content-type' });
      req.resume();
      return true;
    }
    // A body that says up front it is too big is refused before it is read.
    const declared = parseInt(req.headers['content-length'] || '', 10);
    if (Number.isFinite(declared) && declared > LIMITS.bodyBytes) {
      counters.refusedTooLarge++;
      send(res, 413, { ok: false, error: 'too large' }, { connection: 'close' });
      req.destroy();
      return true;
    }
    const refuseMalformed = (error) => {
      // A separate, smaller per-address allowance: not the valid-report one.
      if (!limiter.allowMalformed(address)) {
        counters.refusedRate++;
        send(res, 429, { ok: false, error: 'rate' }, { 'retry-after': '3600' });
        return;
      }
      counters.refusedInvalid++;
      send(res, 400, { ok: false, error });
    };
    readJson(req, res, LIMITS.bodyBytes, (obj) => {
      const v = validateReport(obj, clock());
      if (!v.ok) {
        refuseMalformed(v.error);
        return;
      }
      // Valid reports only: the per-address allowance, then the relay-wide
      // one. Malformed requests have already been charged to their own bucket.
      if (!limiter.allowAddress(address)) {
        counters.refusedRate++;
        send(res, 429, { ok: false, error: 'rate' }, { 'retry-after': '3600' });
        return;
      }
      if (!limiter.allowGlobal()) {
        counters.refusedRate++;
        send(res, 429, { ok: false, error: 'rate' }, { 'retry-after': '60' });
        return;
      }
      // A resend of a held id is accepted and kept once. A report that does
      // not fit is refused with 503, so its sender knows it was not kept.
      if (store.add(v.report) === 'full') {
        counters.refusedFull++;
        send(res, 503, { ok: false, error: 'full' }, { 'retry-after': '3600' });
        return;
      }
      counters.accepted++;
      send(res, 202, { ok: true, reportId: v.report.reportId });
    }, refuseMalformed);
    return true;
  };
  return { handle, store, limiter, auth, stats };
}

module.exports = {
  REASONS,
  LIMITS,
  MIN_TOKEN_CHARS,
  reportsConfig,
  validateReport,
  bearerToken,
  tokenMatches,
  ReportStore,
  ReportLimiter,
  AuthThrottle,
  createReportsHandler,
};
