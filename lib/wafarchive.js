'use strict';
// WAF event archive: every event the forwarders send, kept on disk for RETAIN_DAYS so the WAF tab can
// search further back than the in-memory ring (which only holds the newest events for groups/readiness).
//
//   <dir>/<agentId>/<YYYY-MM-DD>.jsonl    one event per line, UTC day of arrival, mode 0600
//
// Appends are buffered and flushed every few seconds; a search flushes first so it never misses the
// newest events. Each agent gets at most MAX_PER_DAY events a day — an attack burst can't fill the disk;
// what doesn't fit is counted (the caller adds it to the "summarised during bursts" figure).

const fs = require('fs');
const path = require('path');
const net = require('net');

const RETAIN_DAYS = 14;
const MAX_PER_DAY = 50000;
const SAFE_ID = /^[A-Za-z0-9_.-]{1,80}$/;
const DAY_FILE = /^(\d{4}-\d{2}-\d{2})\.jsonl$/;

const dayOf = iso => String(iso).slice(0, 10);

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------
const KINDS = ['any', 'flagged', 'blocked', 'would', 'matched'];

function bad(msg) { throw Object.assign(new Error(msg), { status: 400 }); }

// "942100", "942" (family prefix), "942100-942199", comma/space separated
function parseRules(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  return s.split(/[\s,]+/).filter(Boolean).map(t => {
    let m;
    if ((m = /^(\d{1,7})-(\d{1,7})$/.exec(t))) return { lo: +m[1], hi: +m[2] };
    if (/^\d{1,7}$/.test(t)) return t.length >= 6 ? { eq: t } : { prefix: t };
    bad(`Rule filter "${t}": use a rule id (942100), a family (942) or a range (942100-942199)`);
  });
}

function ipToBig(ip) {
  const v = net.isIP(ip);
  if (v === 4) return { v, n: ip.split('.').reduce((a, o) => (a << 8n) + BigInt(+o), 0n) };
  if (v === 6) {
    let s = ip.toLowerCase();
    const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
    if (v4) { const b = ipToBig(v4[1]).n; s = s.replace(v4[1], `${(b >> 16n).toString(16)}:${(b & 0xffffn).toString(16)}`); }
    const [h, t] = s.split('::');
    const hp = h ? h.split(':') : [], tp = t !== undefined && t ? t.split(':') : [];
    const parts = t === undefined ? hp : [...hp, ...Array(8 - hp.length - tp.length).fill('0'), ...tp];
    return { v, n: parts.reduce((a, p) => (a << 16n) + BigInt(parseInt(p || '0', 16)), 0n) };
  }
  return null;
}

// "203.0.113.7", "203.0.113.0/24", "2001:db8::/32", or a plain prefix like "203.0.113."
function parseIp(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  if (s.includes('/')) {
    const [a, l] = s.split('/');
    const b = ipToBig(a);
    const bits = b && b.v === 4 ? 32 : 128;
    if (!b || !/^\d{1,3}$/.test(l) || +l > bits) bad(`Client filter "${s}": not a valid CIDR range`);
    const shift = BigInt(bits - +l);
    return { v: b.v, net: b.n >> shift, shift };
  }
  if (net.isIP(s)) return { eq: s.toLowerCase() };
  if (/^[0-9a-f.:]+$/i.test(s)) return { prefix: s.toLowerCase() };
  bad(`Client filter "${s}": use an address, a CIDR range or the start of an address`);
}

// free text: words must all appear (any field), "quoted phrases" stay together, -word excludes
function parseText(raw) {
  const s = String(raw || '').slice(0, 300);
  const terms = [];
  for (const m of s.matchAll(/(-?)"([^"]*)"|(-?)(\S+)/g)) {
    const neg = !!(m[1] || m[3]);
    const word = (m[2] !== undefined ? m[2] : m[4]).toLowerCase();
    if (word) terms.push({ neg, word });
  }
  return terms.length ? terms : null;
}

// query object (from req.query) → compiled filter; throws 400-style errors for bad input
function compileFilter(q = {}) {
  const kind = q.kind ? String(q.kind) : 'any';
  if (!KINDS.includes(kind)) bad(`kind must be one of ${KINDS.join(', ')}`);
  const hours = q.hours === undefined || q.hours === '' ? RETAIN_DAYS * 24 : Number(q.hours);
  if (!Number.isFinite(hours) || hours <= 0) bad('hours must be a positive number');
  return {
    kind,
    site: q.site ? String(q.site).toLowerCase().trim() : null,
    rules: parseRules(q.rule),
    ip: parseIp(q.ip),
    text: parseText(q.q),
    hours: Math.min(hours, RETAIN_DAYS * 24),
  };
}

function ipMatches(f, ip) {
  if (f.eq) return String(ip).toLowerCase() === f.eq;
  if (f.prefix) return String(ip).toLowerCase().startsWith(f.prefix);
  const b = ipToBig(String(ip));
  return !!b && b.v === f.v && (b.n >> f.shift) === f.net;
}

function ruleMatches(spec, id) {
  const n = Number(id);
  return spec.some(r => r.eq ? id === r.eq : r.prefix ? id.startsWith(r.prefix) : n >= r.lo && n <= r.hi);
}

function eventKind(e) {
  if (!e.anomaly) return 'matched';
  return e.status === 403 ? 'blocked' : 'would';
}

function matchEvent(e, f) {
  if (!e || !Array.isArray(e.rules)) return false;
  if (f.kind !== 'any') {
    const k = eventKind(e);
    if (f.kind === 'flagged' ? k === 'matched' : k !== f.kind) return false;
  }
  if (f.site && e.host !== f.site) return false;
  if (f.ip && !ipMatches(f.ip, e.ip)) return false;
  if (f.rules && !e.rules.some(r => ruleMatches(f.rules, String(r.id)))) return false;
  if (f.text) {
    const hay = [e.method, e.path, e.host, e.ip, e.uid, e.status,
      ...e.rules.flatMap(r => [r.id, r.msg, r.data, ...(r.tags || [])])].join('\n').toLowerCase();
    for (const t of f.text) if (hay.includes(t.word) === t.neg) return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Archive
// ---------------------------------------------------------------------------
class WafArchive {
  constructor(dir, { days = RETAIN_DAYS, maxPerDay = MAX_PER_DAY } = {}) {
    this.dir = dir; this.days = days; this.maxPerDay = maxPerDay;
    this.buf = new Map();          // file -> [lines]
    this.counts = new Map();       // file -> events in it (lazily counted)
  }
  exists() { return fs.existsSync(this.dir); }
  fileFor(agentId, iso) { return path.join(this.dir, agentId, `${dayOf(iso)}.jsonl`); }
  count(file) {
    if (!this.counts.has(file)) {
      let n = 0;
      try { const t = fs.readFileSync(file, 'utf8'); for (let i = 0; i < t.length; i++) if (t.charCodeAt(i) === 10) n++; } catch { /* new */ }
      this.counts.set(file, n);
    }
    return this.counts.get(file);
  }
  // → true if stored, false if the day's cap is reached (caller counts it as dropped)
  add(ev) {
    if (!ev || !SAFE_ID.test(String(ev.agentId))) return false;
    const file = this.fileFor(ev.agentId, ev.at);
    const n = this.count(file);
    if (n >= this.maxPerDay) return false;
    this.counts.set(file, n + 1);
    const b = this.buf.get(file) || [];
    b.push(JSON.stringify(ev));
    this.buf.set(file, b);
    return true;
  }
  flush() {
    for (const [file, lines] of this.buf) {
      if (!lines.length) continue;
      fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
      fs.appendFileSync(file, lines.join('\n') + '\n', { mode: 0o600 });
    }
    this.buf.clear();
  }
  // remove day files that have aged out (a day file is kept until its whole day is older than the window)
  prune(now = Date.now()) {
    const keepFrom = dayOf(new Date(now - this.days * 86400e3).toISOString());
    let removed = 0;
    let agents = [];
    try { agents = fs.readdirSync(this.dir); } catch { return 0; }
    for (const a of agents) {
      let files = [];
      try { files = fs.readdirSync(path.join(this.dir, a)); } catch { continue; }
      for (const f of files) {
        const m = DAY_FILE.exec(f);
        if (m && m[1] < keepFrom) { fs.rmSync(path.join(this.dir, a, f), { force: true }); this.counts.delete(path.join(this.dir, a, f)); removed++; }
      }
    }
    return removed;
  }
  days_(agentId) {
    try { return fs.readdirSync(path.join(this.dir, agentId)).map(f => (DAY_FILE.exec(f) || [])[1]).filter(Boolean).sort(); } catch { return []; }
  }
  // newest first. → { events, total, offset, limit, from, oldest, scanned, capped }
  async search(agentId, filter, { limit = 200, offset = 0, now = Date.now() } = {}) {
    if (!SAFE_ID.test(String(agentId))) return { events: [], total: 0, offset, limit, scanned: 0, oldest: null, capped: [] };
    this.flush();
    const from = new Date(now - filter.hours * 3600e3).toISOString();
    const all = this.days_(agentId);
    const oldest = all.length ? all[0] : null;
    const days = all.filter(d => d >= dayOf(from)).reverse();
    const events = [];
    const capped = [];
    let total = 0, scanned = 0;
    for (const d of days) {
      const file = path.join(this.dir, agentId, `${d}.jsonl`);
      let text;
      try { text = await fs.promises.readFile(file, 'utf8'); } catch { continue; }
      const lines = text.split('\n');
      if (lines.length - 1 >= this.maxPerDay) capped.push(d);
      for (let i = lines.length - 1; i >= 0; i--) {
        if (!lines[i]) continue;
        let e;
        try { e = JSON.parse(lines[i]); } catch { continue; }
        scanned++;
        if (e.at < from || !matchEvent(e, filter)) continue;
        if (total >= offset && events.length < limit) events.push(e);
        total++;
      }
      await new Promise(r => setImmediate(r));   // let other requests in between days
    }
    return { events, total, offset, limit, from, oldest, scanned, capped };
  }
}

module.exports = { WafArchive, compileFilter, matchEvent, eventKind, parseIp, parseRules, parseText, RETAIN_DAYS, MAX_PER_DAY, KINDS };
