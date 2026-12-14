/**
 * nginx-manager — lib/modsec.js
 *
 * ModSecurity v3 (libmodsecurity + ModSecurity-nginx) with the OWASP Core Rule Set, optional and
 * decoupled from the rest of the config:
 *
 *   on the server (helper/nm-modsecurity.sh, run once per server)
 *     the connector module + load_module, libmodsecurity, CRS in CRS_DIR, the audit-log forwarder
 *     (helper/nm-waf.py) and an apt/dnf hook that rebuilds the module when nginx is upgraded.
 *     Installing changes nothing: the module is inert until a site turns it on.
 *
 *   deployed by nginx-manager through the agent (all under <nginx>/, everything except the
 *   conf.d file is pinned — nginx never references them as includes, so the agent won't report them)
 *     conf.d/00-nginx-manager-modsecurity.conf   http{}: modsecurity_rules_file main.rules (loads, doesn't enable)
 *     nginx-manager/modsec/main.rules            engine settings + CRS setup, then
 *                                                  Include exclusions-before.rules
 *                                                  Include <CRS>/rules/*.conf
 *                                                  Include exclusions-after.rules
 *     nginx-manager/modsec/exclusions-{before,after}.rules   global exclusions (user-editable)
 *     nginx-manager/modsec/sites/<site>.rules    per site: mode (SecRuleEngine) + that site's exclusions
 *     nginx-manager/modsec/forwarder.json        where nm-waf.py reports events
 *
 *   per site, in its server {} block
 *     modsecurity on;
 *     modsecurity_rules_file <nginx>/nginx-manager/modsec/sites/<site>.rules;
 *
 * The rule files are .rules (not .conf) so nothing that scans *.conf as nginx config trips over them.
 * Settings live in the files themselves (a JSON comment), like the catch-all, so group sync and
 * history cover them.
 */

'use strict';

const pf = require('./proxyfile');

const CRS_VERSION = '4.31.0';
const CRS_DIR = '/usr/local/share/nginx-manager/modsec/crs';
const AUDIT_LOG = '/var/log/nginx-manager/modsec_audit.log';
const MODULE_NAME = 'ngx_http_modsecurity_module';
const SETTINGS_TAG = '# nginx-manager waf:';
const SITE_TAG = '# nginx-manager waf-site:';
const SITE_MARKER = '# ── Exclusions for this site: add your own below this line (nginx-manager keeps everything after it) ──';
const USER_MARKER = '# ── Your rules below this line (nginx-manager keeps everything after it) ──';
const LOCAL_ID_MIN = 10000, LOCAL_ID_MAX = 99999;   // CRS leaves 1-99,999 for local rules

const DEFAULTS = {
  mode: 'detect',          // detect (DetectionOnly) | block (On) | off — default for sites without their own mode
  paranoia: 1,             // CRS blocking paranoia level 1-4
  inbound: 5,              // inbound anomaly score threshold (5 = one critical hit)
  outbound: 4,
  bodyLimitMb: 12,         // SecRequestBodyLimit — uploads beyond it are inspected partially, never refused
  responseBody: false,     // SecResponseBodyAccess — needed for CRS outbound (data leakage) rules; costs CPU
  auditHeaders: false,     // audit log part B: request headers incl. cookies / Authorization — off keeps tokens off the disk
};
const MODES = { detect: 'DetectionOnly', block: 'On', off: 'Off' };

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------
function paths(nginxDir) {
  const dir = `${nginxDir}/nginx-manager/modsec`;
  return {
    dir,
    http: `${nginxDir}/conf.d/00-nginx-manager-modsecurity.conf`,
    main: `${dir}/main.rules`,
    before: `${dir}/exclusions-before.rules`,
    after: `${dir}/exclusions-after.rules`,
    forwarder: `${dir}/forwarder.json`,
    sitesDir: `${dir}/sites`,
  };
}

// one rules file per site: jellyfin.example.com → jellyfin.example.com.rules, "app.example.com:8443" → app.example.com_8443.rules
function siteSlug(siteKey) {
  const s = String(siteKey || '').trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '_').replace(/^[._]+|_+$/g, '');
  return (s || 'default').slice(0, 100);
}
function siteFile(nginxDir, siteKey) { return `${paths(nginxDir).sitesDir}/${siteSlug(siteKey)}.rules`; }

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------
function validateSettings(s = {}) {
  const out = { ...DEFAULTS };
  const bad = msg => { throw Object.assign(new Error(msg), { status: 400 }); };
  if (s.mode !== undefined) { if (!MODES[s.mode]) bad('mode must be detect, block or off'); out.mode = s.mode; }
  for (const [k, lo, hi] of [['paranoia', 1, 4], ['inbound', 1, 1000], ['outbound', 1, 1000], ['bodyLimitMb', 1, 1024]]) {
    if (s[k] === undefined) continue;
    const v = Number(s[k]);
    if (!Number.isInteger(v) || v < lo || v > hi) bad(`${k} must be a whole number ${lo}-${hi}`);
    out[k] = v;
  }
  if (s.responseBody !== undefined) out.responseBody = !!s.responseBody;
  if (s.auditHeaders !== undefined) out.auditHeaders = !!s.auditHeaders;
  return out;
}

function readTagged(text, tag) {
  const line = String(text || '').split('\n').find(l => l.startsWith(tag));
  if (!line) return null;
  try { return JSON.parse(line.slice(tag.length).trim()); } catch { return null; }
}

function parseSettings(mainText) {
  const j = readTagged(mainText, SETTINGS_TAG);
  if (!j) return null;
  try { return validateSettings(j); } catch { return { ...DEFAULTS }; }
}

// ---------------------------------------------------------------------------
// Generated files
// ---------------------------------------------------------------------------
function httpConf(nginxDir) {
  return [
    '# Managed by nginx-manager: loads the ModSecurity rules (engine settings + OWASP CRS) once for all servers.',
    '# This alone inspects nothing — a site is protected only when its server block has "modsecurity on;".',
    '# Change it on the WAF tab. Needs the ModSecurity module on this server (WAF tab → install script).',
    `modsecurity_rules_file ${paths(nginxDir).main};`,
    '# The audit log keeps no request headers (tokens, cookies) by default; the site name travels in the transaction id.',
    'modsecurity_transaction_id "$request_id-$host";',
    '',
  ].join('\n');
}

function mainRules(nginxDir, settings) {
  const s = validateSettings(settings);
  const p = paths(nginxDir);
  const crsTag = `tag:'OWASP_CRS',ver:'OWASP_CRS/${CRS_VERSION}'`;
  const [maj, min, patch] = CRS_VERSION.split('.').map(Number);
  return [
    '# Managed by nginx-manager — ModSecurity engine settings and OWASP CRS setup. Change them on the WAF tab:',
    '# edits here are overwritten. Your own exclusions go in exclusions-before.rules / exclusions-after.rules',
    '# (all sites) or sites/<site>.rules (one site).',
    `${SETTINGS_TAG} ${JSON.stringify(s)}`,
    '',
    `# Default for sites without their own mode (${s.mode}).`,
    `SecRuleEngine ${MODES[s.mode]}`,
    '',
    '# Request bodies — oversize uploads are inspected partially, never refused',
    'SecRequestBodyAccess On',
    `SecRequestBodyLimit ${s.bodyLimitMb * 1024 * 1024}`,
    'SecRequestBodyNoFilesLimit 131072',
    'SecRequestBodyLimitAction ProcessPartial',
    'SecRequestBodyJsonDepthLimit 512',
    'SecArgumentsLimit 1000',
    'SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\\+|/)|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"',
    'SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"',
    'SecRule REQUEST_HEADERS:Content-Type "^application/[a-z0-9.-]+[+]json" "id:200006,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"',
    'SecRule &ARGS "@ge 1000" "id:200007,phase:2,t:none,log,deny,status:400,msg:\'Failed to fully parse request body due to large argument count\',severity:2"',
    'SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,t:none,log,deny,status:400,msg:\'Failed to parse request body.\',logdata:\'%{reqbody_error_msg}\',severity:2"',
    'SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:200003,phase:2,t:none,log,deny,status:400,msg:\'Multipart request body failed strict validation\'"',
    '',
    '# Response bodies (CRS outbound rules)',
    `SecResponseBodyAccess ${s.responseBody ? 'On' : 'Off'}`,
    'SecResponseBodyMimeType text/plain text/html text/xml application/json',
    'SecResponseBodyLimit 524288',
    'SecResponseBodyLimitAction ProcessPartial',
    '',
    'SecTmpDir /tmp/',
    'SecDataDir /tmp/',
    'SecArgumentSeparator &',
    'SecCookieFormat 0',
    'SecStatusEngine Off',
    'SecDebugLogLevel 0',
    '',
    s.auditHeaders
      ? '# Audit log: flagged requests only, JSON, request line + request HEADERS (cookies, Authorization) + rule messages (no bodies).'
      : '# Audit log: flagged requests only, JSON, request line + rule messages (no headers, cookies or bodies).',
    '# The nginx-manager-waf forwarder sends a summary of each to the WAF tab (never cookies or bodies; secrets in matched data are masked).',
    'SecAuditEngine RelevantOnly',
    'SecAuditLogRelevantStatus "^(?:5|4(?!04))"',
    `SecAuditLogParts ${s.auditHeaders ? 'ABHZ' : 'AHZ'}`,
    'SecAuditLogType Serial',
    'SecAuditLogFormat JSON',
    'SecAuditLogFileMode 0600',
    `SecAuditLog ${AUDIT_LOG}`,
    '',
    `# OWASP CRS ${CRS_VERSION} setup (anomaly scoring)`,
    'SecDefaultAction "phase:1,log,auditlog,pass"',
    'SecDefaultAction "phase:2,log,auditlog,pass"',
    `SecAction "id:900000,phase:1,pass,t:none,nolog,${crsTag},setvar:tx.blocking_paranoia_level=${s.paranoia}"`,
    `SecAction "id:900110,phase:1,pass,t:none,nolog,${crsTag},setvar:tx.inbound_anomaly_score_threshold=${s.inbound},setvar:tx.outbound_anomaly_score_threshold=${s.outbound}"`,
    `SecAction "id:900990,phase:1,pass,t:none,nolog,${crsTag},setvar:tx.crs_setup_version=${maj * 1000 + min * 10 + patch}"`,
    '',
    `Include ${p.before}`,
    `Include ${CRS_DIR}/rules/*.conf`,
    `Include ${p.after}`,
    '',
  ].join('\n');
}

function exclusionsRules(kind, userText = '') {
  const head = kind === 'before'
    ? ['# Global exclusions, loaded BEFORE the CRS rules — runtime exclusions (ctl:ruleRemoveById=…, ctl:ruleRemoveTargetById=…)',
       '# that apply to every site. Use rule ids 10000-99999. Example — skip SQLi checks for one path on all sites:',
       '#   SecRule REQUEST_FILENAME "@beginsWith /api/search" "id:10001,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:q"']
    : ['# Global exclusions, loaded AFTER the CRS rules — configure-time exclusions for every site:',
       '#   SecRuleRemoveById 920350',
       '#   SecRuleUpdateTargetById 942100 "!ARGS:password"'];
  return [...head, USER_MARKER, userPart(userText, USER_MARKER)].join('\n').replace(/\n*$/, '\n');
}

function siteRules(site, mode, userText = '') {
  const m = mode && mode !== 'inherit' ? mode : 'inherit';
  return [
    `# nginx-manager ModSecurity rules for ${site} — loaded after the global rules and CRS, for this site only.`,
    `${SITE_TAG} ${JSON.stringify({ site, mode: m })}`,
    ...(m === 'inherit' ? ['# Mode: the global default (WAF tab)'] : [`SecRuleEngine ${MODES[m]}`]),
    '#',
    '# Exclusions here run after CRS has loaded, so use configure-time directives:',
    '#   SecRuleRemoveById 942100                         (rule off for this site)',
    '#   SecRuleUpdateTargetById 942100 "!ARGS:query"     (rule ignores one parameter)',
    '# or runtime rules for a path (phase-2 rules, i.e. most of CRS):',
    '#   SecRule REQUEST_FILENAME "@beginsWith /api/" "id:10002,phase:1,pass,nolog,ctl:ruleRemoveById=942100"',
    SITE_MARKER,
    userPart(userText, SITE_MARKER),
  ].join('\n').replace(/\n*$/, '\n');
}

// whatever follows the marker line (or, for text without one, the whole text)
function userPart(text, marker) {
  const t = String(text || '');
  const i = t.indexOf(marker);
  return (i === -1 ? t : t.slice(i + marker.length)).replace(/^\n/, '').replace(/\s+$/, '');
}

function parseSiteRules(text) {
  const j = readTagged(text, SITE_TAG) || {};
  return { site: j.site || '', mode: MODES[j.mode] ? j.mode : 'inherit', exclusions: userPart(text, SITE_MARKER) };
}

function forwarderJson(receiver, port) {
  return JSON.stringify({ version: 1, report: { host: receiver, port }, auditLog: AUDIT_LOG }, null, 2) + '\n';
}

// ---------------------------------------------------------------------------
// User-written rules — nginx -t catches syntax errors on apply; this refuses directives that
// would reach outside the WAF (other files, remote rule downloads, script execution, the logs)
// ---------------------------------------------------------------------------
const FORBIDDEN = [
  [/^\s*Include\b/im, 'Include is not allowed here'],
  [/^\s*SecRemoteRules\b/im, 'SecRemoteRules is not allowed'],
  [/^\s*Sec(Audit|Debug)Log\w*/im, 'audit/debug log settings are managed by nginx-manager'],
  [/^\s*Sec(Tmp|Data|Upload)Dir\b/im, 'directory settings are managed by nginx-manager'],
  [/^\s*SecRuleEngine\b/im, 'set the mode on the WAF tab instead of SecRuleEngine'],
  [/@inspectFile\b/i, '@inspectFile runs scripts and is not allowed'],
  [/[",]\s*exec\s*:/i, 'the exec action is not allowed'],
  [/@\w*FromFile\s+\S*:\/\//i, 'rule data from URLs is not allowed'],
];
function validateUserRules(text) {
  const t = String(text || '');
  if (t.length > 200000) throw Object.assign(new Error('too long (200 KB max)'), { status: 400 });
  if (/[\0]/.test(t)) throw Object.assign(new Error('binary data is not allowed'), { status: 400 });
  for (const [re, msg] of FORBIDDEN) if (re.test(t)) throw Object.assign(new Error(msg), { status: 400 });
  // ids must stay clear of CRS (900000+) and the built-ins (200000-200007)
  for (const m of t.matchAll(/\bid\s*:\s*'?(\d+)/g)) {
    const id = Number(m[1]);
    if (id >= 200000) throw Object.assign(new Error(`rule id ${id}: use ids ${LOCAL_ID_MIN}-${LOCAL_ID_MAX} for your own rules`), { status: 400 });
  }
  return t.replace(/\r\n/g, '\n');
}

// next free id for a generated rule, across all the WAF files of a server
function nextRuleId(texts) {
  let max = LOCAL_ID_MIN - 1;
  // comment lines (the examples in the file headers) don't count
  for (const t of texts) for (const m of String(t || '').split('\n').filter(l => !l.trim().startsWith('#')).join('\n').matchAll(/\bid\s*:\s*'?(\d+)/g)) {
    const id = Number(m[1]);
    if (id >= LOCAL_ID_MIN && id <= LOCAL_ID_MAX && id > max) max = id;
  }
  if (max >= LOCAL_ID_MAX) throw Object.assign(new Error('no free rule ids left in 10000-99999'), { status: 409 });
  return max + 1;
}

// ---------------------------------------------------------------------------
// Exclusion builder (WAF tab → event → "Exclude")
//   scope: 'site' (goes into sites/<site>.rules) | 'global' (exclusions-before/after)
//   what:  { ruleId, path?, target? }   target = ARGS:name, REQUEST_COOKIES:name, REQUEST_HEADERS:name, …
// ---------------------------------------------------------------------------
const RE_RULE = /^\d{1,7}$/;
const RE_PATH = /^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,300}$/;
const RE_TARGET = /^(ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS|XML|FILES|REQUEST_BODY|REQUEST_URI|REQUEST_FILENAME)(:[A-Za-z0-9_.\-[\]]{1,100})?$/;

function buildExclusion({ ruleId, path, target, comment }, { scope = 'site', id } = {}) {
  const bad = msg => { throw Object.assign(new Error(msg), { status: 400 }); };
  ruleId = String(ruleId || '').trim();
  if (!RE_RULE.test(ruleId)) bad('rule id: digits only');
  if (path !== undefined && path !== null && path !== '') { path = String(path).trim(); if (!RE_PATH.test(path) || /["\\]/.test(path)) bad('path must start with / (no quotes or spaces)'); }
  else path = '';
  if (target) { target = String(target).trim(); if (!RE_TARGET.test(target)) bad('target like ARGS:name, REQUEST_COOKIES:name or REQUEST_HEADERS:name'); }
  else target = '';
  const note = comment ? `# ${String(comment).replace(/[\r\n]+/g, ' ').slice(0, 160)}\n` : '';
  if (!path) {
    // configure-time: after CRS (site file, or global "after")
    const line = target ? `SecRuleUpdateTargetById ${ruleId} "!${target}"` : `SecRuleRemoveById ${ruleId}`;
    return { file: scope === 'site' ? 'site' : 'after', text: note + line };
  }
  if (!Number.isInteger(id)) bad('internal: no rule id for a runtime exclusion');
  const ctl = target ? `ctl:ruleRemoveTargetById=${ruleId};${target}` : `ctl:ruleRemoveById=${ruleId}`;
  return { file: scope === 'site' ? 'site' : 'before',
    text: note + `SecRule REQUEST_FILENAME "@beginsWith ${path}" "id:${id},phase:1,pass,nolog,${ctl}"` };
}

function appendRule(userText, snippet) {
  const t = String(userText || '').replace(/\s+$/, '');
  return (t ? t + '\n' : '') + snippet + '\n';
}

// ---------------------------------------------------------------------------
// Turning a site on/off: lines in its main server {} block
// ---------------------------------------------------------------------------
const SITE_COMMENT = '# ModSecurity WAF (nginx-manager)';

// { on, rulesFile } for a server block parsed by proxyfile
const siteState = serverNode => pf.wafState(serverNode);

function lineStart(text, i) { return text.lastIndexOf('\n', i - 1) + 1; }
function lineEndIncl(text, i) { const e = text.indexOf('\n', i); return e === -1 ? text.length : e + 1; }

// enable/disable WAF lines in the site's main server block; returns the new file text
function setSiteWaf(text, siteKey, enable, rulesFile) {
  const site = pf.findSites(text).find(s => s.key === siteKey);
  if (!site) throw Object.assign(new Error(`site ${siteKey} not found in file`), { status: 404 });
  const main = site._main;
  const ds = (main.children || []).filter(c => c.type === 'directive' && ['modsecurity', 'modsecurity_rules_file', 'modsecurity_rules'].includes(c.name));
  // remove what's there (and our comment line just above it), then add fresh lines if enabling
  const cuts = [];
  for (const d of ds) {
    let start = lineStart(text, d.start);
    const prevStart = lineStart(text, start - 1);
    if (start > 0 && text.slice(prevStart, start).trim() === SITE_COMMENT) start = prevStart;
    cuts.push({ start, end: lineEndIncl(text, d.end) });
  }
  // adjacent lines → one cut; our block also takes the blank line we put above it when a blank line follows
  cuts.sort((a, b) => a.start - b.start);
  for (let i = cuts.length - 1; i > 0; i--) if (cuts[i].start <= cuts[i - 1].end) { cuts[i - 1].end = Math.max(cuts[i - 1].end, cuts[i].end); cuts.splice(i, 1); }
  for (const c of cuts) {
    if (text.slice(c.start, lineEndIncl(text, c.start)).trim() !== SITE_COMMENT || c.start === 0) continue;
    const blankStart = lineStart(text, c.start - 1);
    if (text.slice(blankStart, c.start).trim() === '' && /^[ \t]*\n/.test(text.slice(c.end))) c.start = blankStart;
  }
  let out = text;
  for (const c of cuts.sort((a, b) => b.start - a.start)) out = out.slice(0, c.start) + out.slice(c.end);
  if (!enable) return out;
  const fresh = pf.findSites(out).find(s => s.key === siteKey)._main;
  const kids = (fresh.children || []).filter(c => c.type === 'directive');
  // after server_name / ssl lines, before locations
  const anchor = ['ssl_certificate_key', 'ssl_certificate', 'server_name', 'listen'].map(n => kids.filter(k => k.name === n).pop()).find(Boolean);
  const at = anchor ? lineEndIncl(out, anchor.end) : lineEndIncl(out, fresh.bodyStart);
  const indentMatch = anchor ? out.slice(lineStart(out, anchor.start), anchor.start).match(/^[ \t]*/) : null;
  const ind = indentMatch ? indentMatch[0] : '    ';
  const block = `\n${ind}${SITE_COMMENT}\n${ind}modsecurity on;\n${ind}modsecurity_rules_file ${rulesFile};\n`;
  return out.slice(0, at) + block + out.slice(at);
}

// ---------------------------------------------------------------------------
// Events from the forwarder (syslog tag nginx_waf) — kept in memory, newest last
// ---------------------------------------------------------------------------
const ANOMALY_RULES = new Set(['949110', '959100', '980170', '980130']);

// ---------------------------------------------------------------------------
// Secrets in matched data. CRS puts the value it matched into "data":
//   "Matched Data: <x> found within ARGS:password: <whole value>"
// For cookies, auth headers and secret-looking parameters both values are masked (the target name stays, so the
// exclusion builder still works). Done in the forwarder and again here (older forwarders, saved events).
// ---------------------------------------------------------------------------
const SECRET_TARGET = /^(?:REQUEST_COOKIES(?:_NAMES)?(?::|$)|REQUEST_HEADERS:(?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token|x-emby-token|x-emby-authorization|x-mediabrowser-token)$|(?:ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|REQUEST_HEADERS|XML|JSON):.*(?:pass|pwd|token|secret|api_?key|apikey|auth|session|sid|otp|totp|code|credential|private))/i;
function redactData(data) {
  const str = String(data == null ? '' : data);
  const m = /^Matched Data: ([\s\S]*?) found within ([A-Za-z_]+(?::[^:\s]*)?): ([\s\S]*)$/.exec(str);
  if (!m) return /(?:authorization|cookie|password|token)\s*[:=]/i.test(str) ? '[masked]' : str;
  return SECRET_TARGET.test(m[2]) ? `Matched Data: [masked] found within ${m[2]}: [masked]` : str;
}
// "<request_id>-<host>" (modsecurity_transaction_id) → host
function hostFromTxId(id) {
  const m = /^[0-9a-f]{32}-(.+)$/.exec(String(id || ''));
  return m ? m[1] : '';
}

function normaliseEvent(agentId, msg, receivedAt = Date.now()) {
  if (!msg || typeof msg !== 'object' || !Array.isArray(msg.rules)) return null;
  const str = (v, n) => String(v == null ? '' : v).slice(0, n);
  const rules = msg.rules.slice(0, 12).filter(r => r && RE_RULE.test(String(r.id))).map(r => ({
    id: String(r.id), msg: str(r.msg, 200), data: str(redactData(r.data), 200), sev: str(r.sev, 12),
    tags: Array.isArray(r.tags) ? r.tags.slice(0, 4).map(x => str(x, 40)) : [],
  }));
  if (!rules.length) return null;
  const host = str(msg.host || hostFromTxId(msg.id), 200).toLowerCase().replace(/:\d+$/, '');
  return {
    agentId, at: new Date(receivedAt).toISOString(), uid: str(msg.id, 64), ip: str(msg.ip, 64), host,
    method: str(msg.method, 16), path: str(msg.path, 300), status: Number(msg.status) || 0,
    anomaly: rules.some(r => ANOMALY_RULES.has(r.id)),
    rules,
  };
}

class WafEvents {
  constructor(max = 1000, file = null) {
    this.max = max; this.list = []; this.dropped = new Map(); this.file = file; this.dirty = false;
    this.since = new Date().toISOString();       // events are complete from here on (start of collection, or the oldest kept)
    if (file) this.load();
  }
  add(ev) {
    if (!ev) return;
    this.list.push(ev); this.dirty = true;
    if (this.list.length > this.max) { this.list.splice(0, this.list.length - this.max); this.since = this.list[0].at; }
  }
  // kept across restarts — a tuning period runs for days
  load() {
    try {
      const j = JSON.parse(require('fs').readFileSync(this.file, 'utf8'));
      this.list = (Array.isArray(j.events) ? j.events : []).filter(e => e && Array.isArray(e.rules)).slice(-this.max)
        .map(e => ({ ...e, rules: e.rules.map(r => ({ ...r, data: redactData(r.data) })) }));
      this.dropped = new Map(Object.entries(j.dropped || {}));
      if (typeof j.since === 'string' && !isNaN(Date.parse(j.since))) this.since = j.since;
    } catch { /* first start */ }
  }
  save() {
    if (!this.file || !this.dirty) return;
    const fs = require('fs');
    const tmp = `${this.file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ since: this.since, events: this.list, dropped: Object.fromEntries(this.dropped) }), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
    this.dirty = false;
  }
  noteDropped(agentId, n) { this.dropped.set(agentId, (this.dropped.get(agentId) || 0) + (Number(n) || 0)); this.dirty = true; }
  recent(agentId, { host, limit = 200 } = {}) {
    const out = [];
    for (let i = this.list.length - 1; i >= 0 && out.length < limit; i--) {
      const e = this.list[i];
      if (agentId && e.agentId !== agentId) continue;
      if (host && e.host !== host) continue;
      out.push(e);
    }
    return out;
  }
  // most-hit rules per host — what to look at first when tuning
  topRules(agentId, limit = 15) {
    const m = new Map();
    for (const e of this.list) {
      if (agentId && e.agentId !== agentId) continue;
      for (const r of e.rules) {
        if (ANOMALY_RULES.has(r.id)) continue;
        const k = `${e.host}|${r.id}`;
        const v = m.get(k) || { host: e.host, id: r.id, msg: r.msg, count: 0, last: e.at, paths: new Set() };
        v.count++; v.last = e.at; if (v.paths.size < 5) v.paths.add(e.path);
        m.set(k, v);
      }
    }
    return [...m.values()].sort((a, b) => b.count - a.count).slice(0, limit).map(v => ({ ...v, paths: [...v.paths] }));
  }
}

// ---------------------------------------------------------------------------
// False-positive groups: events folded by site + rule + what it matched + path, so a rule that
// fires on one parameter of one page 300 times is one line with one "Exclude" button.
// ---------------------------------------------------------------------------
const PRIVATE_IP = /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|127\.|169\.254\.|::1$|f[cd][0-9a-f]{2}:|fe80:)/i;

function ruleTarget(data) {
  const m = /found within ((?:ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS|REQUEST_HEADERS_NAMES|XML|FILES|FILES_NAMES|REQUEST_FILENAME|REQUEST_BASENAME|REQUEST_URI|REQUEST_LINE|REQUEST_BODY)(?::[^:\s]+)?)/.exec(String(data || ''));
  return m ? m[1] : '';
}

// Is this rule (for this target and path) already excluded in the given rules texts? → 'rule' | 'target' | null
function isExcluded(texts, ruleId, target = '', reqPath = '') {
  const id = Number(String(ruleId).replace(/\D/g, ''));
  const inIds = list => list.split(/[\s,]+/).some(t => {
    const r = /^(\d+)-(\d+)$/.exec(t); return r ? id >= +r[1] && id <= +r[2] : Number(t) === id;
  });
  const tgt = String(target).toLowerCase();
  let found = null;
  for (const raw of texts.join('\n').split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    let m;
    if ((m = /^SecRuleRemoveById\s+(.+)$/i.exec(line)) && inIds(m[1].replace(/"/g, ''))) return 'rule';
    if ((m = /^SecRuleUpdateTargetById\s+(\S+)\s+"?!([^"\s]+)"?/i.exec(line)) && inIds(m[1]) && tgt && m[2].toLowerCase() === tgt) found = 'target';
    const ctl = /^SecRule\s+REQUEST_FILENAME\s+"@(beginsWith|streq)\s+([^"]+)"/i.exec(line);
    if (ctl) {
      const applies = ctl[1].toLowerCase() === 'streq' ? reqPath === ctl[2] : reqPath.startsWith(ctl[2]);
      if (!applies) continue;
      for (const c of line.matchAll(/ctl:ruleRemoveById=([\d\-]+)/g)) if (inIds(c[1])) return 'rule';
      for (const c of line.matchAll(/ctl:ruleRemoveTargetById=(\d+);([^,"]+)/g)) if (inIds(c[1]) && tgt && c[2].toLowerCase() === tgt) found = 'target';
    }
  }
  return found;
}

function falsePositiveGroups(events, { since = 0, excludedTexts = () => [], limit = 60 } = {}) {
  const m = new Map();
  for (const e of events) {
    if (Date.parse(e.at) < since) continue;
    const seen = new Set();
    for (const r of e.rules) {
      if (ANOMALY_RULES.has(r.id) || /^9[45]9\d{3}$|^980\d{3}$/.test(r.id)) continue;
      const target = ruleTarget(r.data);
      const k = `${e.host}|${r.id}|${target}|${e.path}`;
      if (seen.has(k)) continue;
      seen.add(k);
      const g = m.get(k) || { host: e.host, ruleId: r.id, msg: r.msg, target, path: e.path, count: 0, wouldBlock: 0, ips: new Set(), lan: 0, first: e.at, last: e.at, sample: r.data, methods: new Set() };
      g.count++; if (e.anomaly) g.wouldBlock++;
      if (g.ips.size < 200) g.ips.add(e.ip);
      if (PRIVATE_IP.test(e.ip)) g.lan++;
      if (e.at < g.first) g.first = e.at;
      if (e.at > g.last) { g.last = e.at; g.sample = r.data; }
      g.methods.add(e.method);
      m.set(k, g);
    }
  }
  return [...m.values()].sort((a, b) => b.count - a.count).slice(0, limit).map(g => {
    const covered = isExcluded(excludedTexts(g.host), g.ruleId, g.target, g.path);
    const ips = g.ips.size;
    // a hint, not a verdict: the same request shape from many of your own devices is almost always the app itself
    const hint = covered ? 'excluded' : g.lan === g.count && g.count >= 3 ? 'likely-fp' : ips >= 5 && g.count >= 10 ? 'likely-fp' : ips === 1 && !g.lan ? 'investigate' : 'review';
    return { ...g, ips, methods: [...g.methods], covered, hint };
  });
}

// ---------------------------------------------------------------------------
// "Ready to block?" — per site in Detect only: requests that would have been blocked since the
// WAF rules last changed (an exclusion, a mode or threshold change), and for how long it has been watched.
// ---------------------------------------------------------------------------
const READY_DAYS = 7;
// collectedSince: from when the manager holds every event (it started collecting later, or older ones rolled off) —
// only that stretch counts as watched.
function readiness(site, events, { lastChange, now = Date.now(), effective, collectedSince } = {}) {
  if (!site.on || effective === 'off') return { state: 'off' };
  if (effective === 'block') return { state: 'blocking' };
  const changed = lastChange ? Date.parse(lastChange) : null;
  const collected = collectedSince ? Date.parse(collectedSince) : null;
  const since = changed && collected ? Math.max(changed, collected) : changed;
  const mine = events.filter(e => site.names.includes(e.host) && (!since || Date.parse(e.at) >= since));
  const would = mine.filter(e => e.anomaly);
  const days = since ? (now - since) / 86400e3 : 0;
  const partial = !!(changed && collected && collected > changed);
  const base = { since: since ? new Date(since).toISOString() : null, changed: lastChange || null, days: Math.floor(days * 10) / 10, hits: mine.length, wouldBlock: would.length,
    lastWouldBlock: would.length ? would[would.length - 1].at : null, partial, needDays: READY_DAYS };
  if (would.length) return { ...base, state: 'review' };
  if (!since || days < READY_DAYS) return { ...base, state: 'watching' };
  return { ...base, state: 'ready' };
}

// ---------------------------------------------------------------------------
// Server-side health, from the forwarder's 60-second heartbeat
//   state: ok | mismatch (module built for another nginx — nginx won't start again) | error (last
//   install/rebuild failed) | stale (nginx runs a replaced binary — restart pending) | silent | unknown
// ---------------------------------------------------------------------------
function normaliseHeartbeat(hb, at = Date.now()) {
  if (!hb || typeof hb !== 'object') return null;
  const str = (v, n) => String(v == null ? '' : v).slice(0, n);
  return { at: new Date(at).toISOString(), nginx: str(hb.nginx, 20), built: str(hb.built, 20), method: str(hb.method, 60), lib: str(hb.lib, 80),
    connector: str(hb.connector, 20), crs: str(hb.crs, 20), error: str(hb.error, 400), stale: hb.stale === true };
}

function assessHeartbeat(h, now = Date.now()) {
  if (!h) return { state: 'unknown', message: 'No report from the nginx-manager-waf forwarder yet (it reports every minute once forwarder.json is deployed).' };
  if (now - Date.parse(h.at) > 5 * 60e3) return { state: 'silent', message: `No report from the forwarder since ${h.at} — is nginx-manager-waf running?` };
  if (h.method === 'build' && h.built && h.nginx && h.built !== h.nginx) {
    return { state: 'mismatch', message: `The ModSecurity module was built for nginx ${h.built} but nginx ${h.nginx} is installed — nginx will NOT start again until it is rebuilt: /usr/local/lib/nginx-manager/nm-modsecurity.sh rebuild` };
  }
  if (h.error) return { state: 'error', message: `Last install/rebuild failed: ${h.error}` };
  if (h.stale) return { state: 'stale', message: 'nginx is still running the binary an upgrade replaced — restart nginx (fail the VIP over first) when convenient.' };
  return { state: 'ok', message: `Module built for nginx ${h.built || h.nginx} (${h.method || 'unknown'}), CRS ${h.crs || '?'}.` };
}

// ---------------------------------------------------------------------------
// Install script shown on the WAF tab: drops both helper scripts in place and runs the installer
// ---------------------------------------------------------------------------
function installScript(installerSource, forwarderSource) {
  for (const [src, eof] of [[installerSource, 'NMMODSEC'], [forwarderSource, 'NMWAF']]) {
    if (src.split('\n').includes(eof)) throw new Error(`helper source contains its heredoc terminator ${eof}`);
  }
  return [
    '#!/bin/bash',
    '# Run as root on each nginx server (Debian/Ubuntu, RHEL/Rocky/Alma/Oracle 8+, Amazon Linux 2023).',
    '# Installs ModSecurity v3 for the nginx that is installed (distribution package where one fits, otherwise',
    '# compiled against it), the OWASP Core Rule Set ' + CRS_VERSION + ', the nginx-manager-waf event forwarder and an',
    '# apt/dnf hook that rebuilds the module whenever nginx is upgraded. Nothing is inspected or blocked until',
    '# you enable the WAF in nginx-manager. Safe to run again (upgrades the pieces it manages).',
    '# Building takes 1-2 minutes (5-10 where libmodsecurity itself has to be compiled).',
    'set -euo pipefail',
    'install -d -m 755 /usr/local/lib/nginx-manager',
    "cat > /usr/local/lib/nginx-manager/nm-waf.py <<'NMWAF'",
    forwarderSource.trimEnd(),
    'NMWAF',
    "cat > /usr/local/lib/nginx-manager/nm-modsecurity.sh <<'NMMODSEC'",
    installerSource.trimEnd(),
    'NMMODSEC',
    'chmod 755 /usr/local/lib/nginx-manager/nm-waf.py /usr/local/lib/nginx-manager/nm-modsecurity.sh',
    'exec /usr/local/lib/nginx-manager/nm-modsecurity.sh install',
  ].join('\n') + '\n';
}

// lines of real rules (not comments/blank) in user text
function ruleCount(text) {
  return String(text || '').split('\n').filter(l => l.trim() && !l.trim().startsWith('#') && !/^\s/.test(l)).length;
}

module.exports = {
  installScript, ruleCount, normaliseHeartbeat, assessHeartbeat,
  CRS_VERSION, CRS_DIR, AUDIT_LOG, MODULE_NAME, DEFAULTS, MODES, SITE_COMMENT,
  paths, siteSlug, siteFile, validateSettings, parseSettings, httpConf, mainRules, exclusionsRules, siteRules,
  parseSiteRules, userPart, USER_MARKER, SITE_MARKER, forwarderJson, validateUserRules, nextRuleId, buildExclusion,
  appendRule, siteState, setSiteWaf, normaliseEvent, WafEvents, ANOMALY_RULES,
  redactData, hostFromTxId, ruleTarget, isExcluded, falsePositiveGroups, readiness, READY_DAYS, PRIVATE_IP,
};
