'use strict';
/**
 * `POST /reports` — user reports of an account or of messages (Online Safety
 * Act / store user-generated-content policy). docs/reporting.md is the
 * description of record; keep the two in step.
 *
 * What this module does and does not do:
 *   - It is OFF unless the operator sets REPORTS_TOKEN. Off, both routes
 *     answer 404, as `/metrics` does with no token: a relay that has not been
 *     given somewhere for reports to go does not take any.
 *   - It validates a report against a closed schema. An unknown member, a
 *     reason outside the list, an over-long note, more than the permitted
 *     messages: refused with 400, and nothing is kept.
 *   - It keeps accepted reports in process RAM only, like everything else the
 *     relay holds: never on disk, never in Redis, never in a log line. Each
 *     report is dropped when the moderator drains it (`GET /reports`, which
 *     hands back and deletes), when it reaches REPORTS_RETENTION_HOURS, when
 *     the store is full (oldest first), or when the process restarts.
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

const LIMITS = Object.freeze({
  bodyBytes: 48 * 1024,
  noteChars: 1000,
  messages: 10,
  messageChars: 4000,
});

function intFrom(env, name, dflt) {
  const v = parseInt(env[name] ?? '', 10);
  return Number.isFinite(v) && v > 0 ? v : dflt;
}

function reportsConfig(env = process.env) {
  return {
    token: env.REPORTS_TOKEN || null,
    retentionMs: intFrom(env, 'REPORTS_RETENTION_HOURS', 72) * 3600 * 1000,
    maxStored: intFrom(env, 'REPORTS_MAX_STORED', 2000),
    perAddressPerHour: intFrom(env, 'REPORTS_PER_ADDRESS_PER_HOUR', 10),
    globalPerMinute: intFrom(env, 'REPORTS_GLOBAL_PER_MINUTE', 120),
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

/** RAM-only, bounded, expiring. */
class ReportStore {
  constructor({ retentionMs, maxStored }, clock = Date.now) {
    this.retentionMs = retentionMs;
    this.maxStored = maxStored;
    this.clock = clock;
    this.items = new Map(); // reportId -> { report, keptAt }
  }

  _expire() {
    const cutoff = this.clock() - this.retentionMs;
    for (const [id, e] of this.items) {
      if (e.keptAt > cutoff) break; // insertion order is age order
      this.items.delete(id);
    }
  }

  /** false when this report id is already held (a resend). */
  add(report) {
    this._expire();
    if (this.items.has(report.reportId)) return false;
    this.items.set(report.reportId, { report, keptAt: this.clock() });
    while (this.items.size > this.maxStored) {
      this.items.delete(this.items.keys().next().value);
    }
    return true;
  }

  /** Hand back up to [max] reports and forget them. */
  drain(max = 100) {
    this._expire();
    const out = [];
    for (const [id, e] of this.items) {
      if (out.length >= max) break;
      out.push(e.report);
      this.items.delete(id);
    }
    return out;
  }

  get size() {
    this._expire();
    return this.items.size;
  }
}

/** Fixed-window counters keyed by a keyed hash of the address. */
class ReportLimiter {
  constructor({ perAddressPerHour, globalPerMinute }, clock = Date.now) {
    this.perAddress = perAddressPerHour;
    this.globalPerMinute = globalPerMinute;
    this.clock = clock;
    this.key = crypto.randomBytes(32); // never leaves this process
    this.hourStart = 0;
    this.byAddress = new Map();
    this.minuteStart = 0;
    this.global = 0;
  }

  allow(address) {
    const now = this.clock();
    if (now - this.hourStart >= 3600 * 1000) {
      this.hourStart = now;
      this.byAddress.clear(); // the window's hashes go with it
    }
    if (now - this.minuteStart >= MINUTE) {
      this.minuteStart = now;
      this.global = 0;
    }
    if (this.global >= this.globalPerMinute) return false;
    const k = crypto.createHmac('sha256', this.key).update(String(address)).digest('base64url');
    const n = this.byAddress.get(k) || 0;
    if (n >= this.perAddress) return false;
    this.byAddress.set(k, n + 1);
    this.global++;
    return true;
  }
}

function bearerMatches(req, token) {
  if (!token) return false;
  const h = (req && req.headers && req.headers['authorization']) || '';
  const m = /^Bearer\s+(.+)$/i.exec(Array.isArray(h) ? h[0] : h);
  const a = crypto.createHash('sha256').update(m ? m[1] : '').digest();
  const b = crypto.createHash('sha256').update(token).digest();
  return crypto.timingSafeEqual(a, b);
}

function send(res, status, obj, extra = {}) {
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...extra,
  });
  res.end(JSON.stringify(obj));
}

/**
 * A request handler for `/reports`. Returns true when it answered the
 * request (the path was `/reports`), false otherwise.
 * [addressOf] resolves the address the rate limit counts against.
 */
function createReportsHandler({ config = reportsConfig(), addressOf, clock = Date.now } = {}) {
  const store = new ReportStore(config, clock);
  const limiter = new ReportLimiter(config, clock);

  const handle = (req, res) => {
    const path = (req.url || '').split('?')[0];
    if (path !== '/reports') return false;
    if (!config.token) {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('not found\n');
      return true;
    }
    if (req.method === 'GET') {
      // The moderator's drain: hands back and forgets. Bearer token only.
      if (!bearerMatches(req, config.token)) {
        send(res, 401, { ok: false }, { 'www-authenticate': 'Bearer realm="z-relay reports"' });
        return true;
      }
      send(res, 200, { ok: true, reports: store.drain() });
      return true;
    }
    if (req.method !== 'POST') {
      send(res, 405, { ok: false }, { allow: 'POST, GET' });
      return true;
    }
    const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/json') {
      send(res, 415, { ok: false, error: 'content-type' });
      req.resume();
      return true;
    }
    if (!limiter.allow(addressOf ? addressOf(req) : 'unknown')) {
      send(res, 429, { ok: false, error: 'rate' }, { 'retry-after': '3600' });
      req.resume();
      return true;
    }
    const chunks = [];
    let size = 0;
    let over = false;
    req.on('data', (d) => {
      if (over) return;
      size += d.length;
      if (size > LIMITS.bodyBytes) {
        over = true;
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
        send(res, 400, { ok: false, error: 'json' });
        return;
      }
      const v = validateReport(obj, clock());
      if (!v.ok) {
        send(res, 400, { ok: false, error: v.error });
        return;
      }
      store.add(v.report); // a resend of a held id is accepted, kept once
      send(res, 202, { ok: true, reportId: v.report.reportId });
    });
    req.on('error', () => {});
    return true;
  };
  return { handle, store, limiter };
}

module.exports = {
  REASONS,
  LIMITS,
  reportsConfig,
  validateReport,
  ReportStore,
  ReportLimiter,
  createReportsHandler,
};
