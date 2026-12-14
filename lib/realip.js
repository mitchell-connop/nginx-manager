'use strict';
/**
 * Client addresses behind a proxy / CDN / tunnel (ngx_http_realip_module).
 *
 * When something sits in front of nginx (Cloudflare, a tunnel, another load balancer) every request
 * arrives from that proxy's address, so access logs, rate limits, allow/deny and the WAF all see one
 * "client". Trusting the proxy's addresses and the header it sets restores the real client address —
 * for requests from those addresses only, so nobody else can forge it.
 *
 * Managed file: conf.d/00-nginx-manager-realip.conf (http level), settings embedded as JSON in a
 * "# nginx-manager realip:" comment like the other managed files.
 */
const net = require('net');

const FILE = '00-nginx-manager-realip.conf';
const TAG = '# nginx-manager realip:';
const HEADERS = ['X-Forwarded-For', 'X-Real-IP', 'CF-Connecting-IP', 'True-Client-IP'];
const CLOUDFLARE_URLS = ['https://www.cloudflare.com/ips-v4', 'https://www.cloudflare.com/ips-v6'];
const MAX_ENTRIES = 500;

function bad(msg) { throw Object.assign(new Error(msg), { status: 400 }); }

// "203.0.113.0/24", "2001:db8::/32" or a bare address → normalised string; throws on anything else
function parseCidr(raw) {
  const s = String(raw || '').trim();
  const [addr, len, extra] = s.split('/');
  if (extra !== undefined) bad(`${s}: not an address or CIDR range`);
  const v = net.isIP(addr);
  if (!v) bad(`${s}: not an address or CIDR range`);
  if (len === undefined) return addr;
  if (!/^\d{1,3}$/.test(len) || +len > (v === 4 ? 32 : 128)) bad(`${s}: bad prefix length`);
  // trusting everyone would let any client forge its address
  if (+len === 0) bad(`${s}: trusting every address would let any client pick its own IP — list your proxy's addresses`);
  return `${addr}/${+len}`;
}

function validate(input = {}) {
  const header = input.header === undefined ? 'X-Forwarded-For' : String(input.header);
  if (!HEADERS.includes(header)) bad(`header must be one of ${HEADERS.join(', ')}`);
  const list = Array.isArray(input.trusted) ? input.trusted : String(input.trusted || '').split(/[\s,]+/);
  const trusted = [...new Set(list.map(x => String(x).trim()).filter(Boolean).map(parseCidr))];
  if (!trusted.length) bad('List at least one trusted proxy address or range');
  if (trusted.length > MAX_ENTRIES) bad(`At most ${MAX_ENTRIES} trusted ranges`);
  const label = String(input.label || '').replace(/[\r\n<>]/g, '').slice(0, 60);
  return { header, trusted, recursive: input.recursive === undefined ? true : !!input.recursive, label };
}

function generate(settings) {
  const s = validate(settings);
  return [
    '# Managed by nginx-manager (Builder → Client addresses). Edits here are replaced.',
    `${TAG} ${JSON.stringify(s)}`,
    `# Requests from these proxies carry the real client address in ${s.header}; everyone else's own address is used as is.`,
    ...s.trusted.map(c => `set_real_ip_from ${c};`),
    `real_ip_header ${s.header};`,
    // walk X-Forwarded-For from the right past every trusted hop
    `real_ip_recursive ${s.recursive ? 'on' : 'off'};`,
    '',
  ].join('\n');
}

function parseOwn(text) {
  const line = String(text || '').split('\n').find(l => l.startsWith(TAG));
  if (!line) return null;
  try { return validate(JSON.parse(line.slice(TAG.length).trim())); } catch { return null; }
}

// real_ip directives set elsewhere (a second real_ip_header at the same level fails nginx -t)
function scan(texts, own) {
  const conflicts = [];
  for (const [name, text] of Object.entries(texts)) {
    if (name === own) continue;
    String(text || '').split('\n').forEach((l, i) => {
      if (/^\s*(set_real_ip_from|real_ip_header|real_ip_recursive)\b/.test(l)) conflicts.push({ file: name, line: i + 1, text: l.trim().slice(0, 120) });
    });
  }
  return { conflicts };
}

// What the server sees: if a few non-LAN addresses carry most requests, something probably proxies.
const PRIVATE = /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|127\.|169\.254\.|::1$|f[cd][0-9a-f]{2}:|fe80:)/i;
function sources(entries) {
  const m = new Map();
  for (const e of entries) if (e && e.client) m.set(e.client, (m.get(e.client) || 0) + 1);
  const total = entries.length;
  const top = [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([ip, n]) => ({ ip, n, lan: PRIVATE.test(ip) }));
  const pub = top.filter(t => !t.lan);
  const proxied = total >= 50 && pub.length > 0 && pub[0].n / total > 0.6 && m.size <= 3;
  return { total, distinct: m.size, top, verdict: !total ? 'unknown' : proxied ? 'proxied' : 'direct' };
}

// Cloudflare publishes its edge ranges as plain text, one CIDR a line
async function fetchCloudflare(fetchImpl = fetch) {
  const out = [];
  for (const url of CLOUDFLARE_URLS) {
    const r = await fetchImpl(url, { signal: AbortSignal.timeout(10000) });
    if (!r.ok) throw Object.assign(new Error(`${url}: HTTP ${r.status}`), { status: 502 });
    const lines = (await r.text()).split(/\s+/).filter(Boolean);
    for (const l of lines) out.push(parseCidr(l));     // refuses anything that isn't a range
  }
  if (out.length < 10) throw Object.assign(new Error('Cloudflare returned an unexpectedly short list'), { status: 502 });
  return out;
}

module.exports = { FILE, TAG, HEADERS, parseCidr, validate, generate, parseOwn, scan, sources, fetchCloudflare };
