'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const m = require('../lib/modsec');
const { LogReceiver } = require('../lib/logrx');

const D = '/etc/nginx';
const SITES = `# ==========================================
# Media
# ==========================================
upstream media_pool { server 192.0.2.7:8096; }
server {
    listen 80;
    server_name media.example.com;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl;
    server_name media.example.com;
    ssl_certificate /etc/nginx/ssl/a.pem;
    ssl_certificate_key /etc/nginx/ssl/a.key;

    location / {
        proxy_pass http://media_pool;
    }
}
server {
    listen 443 ssl;
    server_name home.example.com;
    location / { proxy_pass http://192.0.2.43:8123; }
}
`;

test('main rules carry the settings and load CRS between the exclusion files', () => {
  const t = m.mainRules(D, { mode: 'block', paranoia: 2, inbound: 10 });
  assert.deepStrictEqual(m.parseSettings(t), { ...m.DEFAULTS, mode: 'block', paranoia: 2, inbound: 10 });
  assert.match(t, /^SecRuleEngine On$/m);
  assert.match(t, /setvar:tx\.blocking_paranoia_level=2"/);
  assert.match(t, /setvar:tx\.inbound_anomaly_score_threshold=10,/);
  assert.match(t, /setvar:tx\.crs_setup_version=4310"/);
  const inc = [...t.matchAll(/^Include (.+)$/gm)].map(x => x[1]);
  assert.deepStrictEqual(inc, [`${D}/nginx-manager/modsec/exclusions-before.rules`, `${m.CRS_DIR}/rules/*.conf`, `${D}/nginx-manager/modsec/exclusions-after.rules`]);
  assert.match(m.mainRules(D, {}), /^SecRuleEngine DetectionOnly$/m);            // detect-only by default
  assert.match(m.httpConf(D), /^modsecurity_rules_file \/etc\/nginx\/nginx-manager\/modsec\/main\.rules;$/m);
  assert.doesNotMatch(m.httpConf(D), /^modsecurity on/m);                        // loading rules enables nothing
  assert.throws(() => m.validateSettings({ paranoia: 5 }), /paranoia/);
  assert.throws(() => m.validateSettings({ mode: 'yes' }), /mode/);
  // rule files are .rules so *.conf scanners (site discovery, health, CVE) never see them
  for (const f of Object.values(m.paths(D))) if (f.includes('/modsec/')) assert.ok(!f.endsWith('.conf'), f);
});

test('site rules: mode line, exclusions kept across regeneration', () => {
  const t = m.siteRules('media.example.com', 'block', 'SecRuleRemoveById 942100');
  assert.match(t, /^SecRuleEngine On$/m);
  assert.deepStrictEqual(m.parseSiteRules(t), { site: 'media.example.com', mode: 'block', exclusions: 'SecRuleRemoveById 942100' });
  const t2 = m.siteRules('media.example.com', 'inherit', m.parseSiteRules(t).exclusions);
  assert.doesNotMatch(t2, /^SecRuleEngine/m);
  assert.strictEqual(m.parseSiteRules(t2).exclusions, 'SecRuleRemoveById 942100');
  assert.strictEqual(m.siteSlug('App.Example.com:8443'), 'app.example.com_8443');
  assert.strictEqual(m.siteFile(D, '../../etc/passwd'), `${D}/nginx-manager/modsec/sites/etc_passwd.rules`);
  const g = m.exclusionsRules('after', 'SecRuleRemoveById 920350\n');
  assert.strictEqual(m.userPart(g, m.USER_MARKER), 'SecRuleRemoveById 920350');
  assert.strictEqual(m.ruleCount('# c\nSecRuleRemoveById 1\nSecRule A "b" \\\n  "id:10001"\n'), 2);
});

test('switching a site on and off touches only its main server block, and off restores the file', () => {
  const rf = m.siteFile(D, 'media.example.com');
  const on = m.setSiteWaf(SITES, 'media.example.com', true, rf);
  assert.match(on, new RegExp(`ssl_certificate_key /etc/nginx/ssl/a\\.key;\\n\\n    ${m.SITE_COMMENT.replace(/[()]/g, '\\$&')}\\n    modsecurity on;\\n    modsecurity_rules_file ${rf};\\n`));
  assert.strictEqual(on.match(/modsecurity on;/g).length, 1);                    // not the redirect block
  assert.strictEqual(m.setSiteWaf(on, 'media.example.com', true, rf), on);      // idempotent
  const site = require('../lib/proxyfile').findSites(on).find(s => s.key === 'media.example.com');
  assert.deepStrictEqual(m.siteState(site._main), { on: true, rulesFile: rf });
  assert.strictEqual(m.setSiteWaf(on, 'media.example.com', false), SITES);
  const both = m.setSiteWaf(on, 'home.example.com', true, m.siteFile(D, 'home.example.com'));
  assert.strictEqual(both.match(/modsecurity on;/g).length, 2);
  assert.match(both, /server_name home\.example\.com;\n\n    # ModSecurity WAF \(nginx-manager\)\n    modsecurity on;/);
  assert.throws(() => m.setSiteWaf(SITES, 'nope.example.com', true, rf), /not found/);
});

test('user rules: dangerous directives refused, ids kept in the local range', () => {
  assert.strictEqual(m.validateUserRules('SecRuleRemoveById 942100\r\n'), 'SecRuleRemoveById 942100\n');
  for (const bad of ['Include /etc/shadow', 'SecRemoteRules key https://x/y', 'SecAuditLog /tmp/x', 'SecRuleEngine Off',
    'SecRule ARGS "@inspectFile /bin/sh" "id:10001,phase:2,pass"', 'SecRule ARGS "@rx x" "id:10001,phase:2,pass,exec:/bin/sh"',
    'SecRule REMOTE_ADDR "@ipMatchFromFile https://evil/list" "id:10002,phase:1,deny"', 'SecRule ARGS "@rx x" "id:942100,deny"']) {
    assert.throws(() => m.validateUserRules(bad), { status: 400 }, bad);
  }
  assert.strictEqual(m.nextRuleId(['SecRule A "b" "id:10004,pass"', "id:'10010'", 'id:942100', 'id:200002']), 10011);
  assert.strictEqual(m.nextRuleId([]), 10000);
  assert.strictEqual(m.nextRuleId([m.exclusionsRules('before'), m.siteRules('x', 'inherit')]), 10000);   // examples in comments don't count
});

test('exclusion builder: narrowest form for each choice', () => {
  assert.deepStrictEqual(m.buildExclusion({ ruleId: '942100' }), { file: 'site', text: 'SecRuleRemoveById 942100' });
  assert.deepStrictEqual(m.buildExclusion({ ruleId: '942100', target: 'ARGS:q' }, { scope: 'global' }),
    { file: 'after', text: 'SecRuleUpdateTargetById 942100 "!ARGS:q"' });
  assert.deepStrictEqual(m.buildExclusion({ ruleId: '941100', path: '/api/', target: 'ARGS:html', comment: 'fp\nsecond line' }, { scope: 'global', id: 10007 }),
    { file: 'before', text: '# fp second line\nSecRule REQUEST_FILENAME "@beginsWith /api/" "id:10007,phase:1,pass,nolog,ctl:ruleRemoveTargetById=941100;ARGS:html"' });
  assert.throws(() => m.buildExclusion({ ruleId: '1 or 1' }), /rule id/);
  assert.throws(() => m.buildExclusion({ ruleId: '1', path: '/a" "id:1' }, { id: 10000 }), /path/);
  assert.throws(() => m.buildExclusion({ ruleId: '1', target: 'ARGS:x"' }), /target/);
  assert.strictEqual(m.appendRule('A\n\n', 'B'), 'A\nB\n');
});

test('events: normalised from the forwarder, per-host top rules', () => {
  const e = m.normaliseEvent('agent-1', { id: 'u1', ip: '198.51.100.9', host: 'Media.Example.com:443', method: 'GET', path: '/search', status: 200,
    rules: [{ id: '942100', msg: 'SQL Injection Attack Detected via libinjection', data: 'Matched Data: s&sos found within ARGS:q: 1\' or', sev: '2', tags: ['attack-sqli'] },
      { id: '949110', msg: 'Inbound Anomaly Score Exceeded (Total Score: 5)' }, { id: 'x;rm', msg: 'bad id dropped' }] });
  assert.strictEqual(e.host, 'media.example.com');
  assert.strictEqual(e.anomaly, true);
  assert.deepStrictEqual(e.rules.map(r => r.id), ['942100', '949110']);
  assert.strictEqual(m.normaliseEvent('a', { rules: [] }), null);
  const w = new m.WafEvents(3);
  for (let i = 0; i < 5; i++) w.add({ ...e, uid: `u${i}`, path: `/p${i % 2}` });
  assert.strictEqual(w.list.length, 3);
  assert.deepStrictEqual(w.topRules('agent-1').map(r => [r.id, r.count, r.paths.length]), [['942100', 3, 2]]);
  assert.strictEqual(w.recent('agent-1', { host: 'other.example.com' }).length, 0);
});

test('forwarder summary keeps rule ids and drops cookies, bodies and query strings', () => {
  const py = path.join(__dirname, '..', 'helper', 'nm-waf.py');
  const rec = { transaction: { unique_id: 'x1', client_ip: '198.51.100.9', time_stamp: 'now',
    request: { method: 'POST', uri: '/login?user=bob&token=secret', headers: { Host: 'app.example.com', Cookie: 'session=SECRET' } },
    response: { http_code: 403 },
    messages: [{ message: 'SQL Injection', details: { ruleId: '942100', data: 'found within ARGS:user', severity: '2', tags: ['application-multi', 'attack-sqli', 'paranoia-level/1'] } }] } };
  const tmp = fs.mkdtempSync(path.join(require('os').tmpdir(), 'nm-waf-'));
  fs.writeFileSync(path.join(tmp, 'audit.log'), JSON.stringify(rec) + '\n');
  const out = require('child_process').execFileSync('python3', [py, path.join(tmp, 'audit.log')], { env: { ...process.env, NM_WAF_ONCE: '1' } }).toString();
  const ev = JSON.parse(out.trim());
  assert.strictEqual(ev.path, '/login');
  assert.strictEqual(ev.host, 'app.example.com');
  assert.deepStrictEqual(ev.rules[0].tags, ['attack-sqli', 'paranoia-level/1']);
  assert.ok(!out.includes('SECRET') && !out.includes('token'));
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('log receiver routes nginx_waf packets to the waf event', () => {
  const rx = new LogReceiver({ dataDir: null, resolveAgent: () => 'agent-1' });
  const got = [];
  rx.on('waf', (id, msg) => got.push([id, msg.rules[0].id]));
  rx.receive('<132>Dec 14 10:11:37 lb nginx_waf: {"waf":"1.0","rules":[{"id":"942100"}]}', '192.0.2.51');
  assert.deepStrictEqual(got, [['agent-1', '942100']]);
});

test('install script wraps both helpers and runs the installer', () => {
  const root = path.join(__dirname, '..', 'helper');
  const s = m.installScript(fs.readFileSync(path.join(root, 'nm-modsecurity.sh'), 'utf8'), fs.readFileSync(path.join(root, 'nm-waf.py'), 'utf8'));
  assert.match(s, /^cat > \/usr\/local\/lib\/nginx-manager\/nm-waf\.py <<'NMWAF'$/m);
  assert.match(s, /^exec \/usr\/local\/lib\/nginx-manager\/nm-modsecurity\.sh install$/m);
  assert.match(s, new RegExp(`CRS_VER=${m.CRS_VERSION.replace(/\./g, '\\.')}`));    // installer and manager agree on CRS
  assert.throws(() => m.installScript('x\nNMMODSEC\n', ''), /terminator/);
});

test('proxyfile reports each site\'s WAF lines and its own text range', () => {
  const pf = require('../lib/proxyfile');
  const on = m.setSiteWaf(SITES, 'media.example.com', true, m.siteFile(D, 'media.example.com'));
  const [media, home] = ['media.example.com', 'home.example.com'].map(k => pf.findSites(on).find(s => s.key === k));
  assert.deepStrictEqual(media.waf, { on: true, rulesFile: m.siteFile(D, 'media.example.com') });
  assert.deepStrictEqual(home.waf, { on: false, rulesFile: null });
  // the range starts at the site's header comment and covers its upstream, redirect and main blocks
  const text = on.slice(media._range.start, media._range.end);
  assert.match(text, /^# =+\n# Media\n/);
  assert.match(text, /upstream media_pool[\s\S]*return 301[\s\S]*modsecurity on;[\s\S]*\}$/);
  assert.ok(!text.includes('home.example.com'));
  // an edit to one site leaves the other's text identical
  const homeBefore = SITES.slice(...(r => [r.start, r.end])(pf.findSites(SITES).find(s => s.key === 'home.example.com')._range));
  assert.strictEqual(on.slice(home._range.start, home._range.end), homeBefore);
});

test('heartbeat: module mismatch, failed rebuild, stale binary, silence', () => {
  const now = Date.parse('2026-12-14T12:00:00Z');
  const hb = x => m.normaliseHeartbeat({ nginx: '1.31.11', built: '1.31.11', method: 'build', crs: '4.31.0', ...x }, now - 30e3);
  assert.strictEqual(m.assessHeartbeat(hb({}), now).state, 'ok');
  const mis = m.assessHeartbeat(hb({ nginx: '1.31.12' }), now);
  assert.strictEqual(mis.state, 'mismatch');
  assert.match(mis.message, /built for nginx 1\.31\.11 but nginx 1\.31\.12.*rebuild/);
  assert.strictEqual(m.assessHeartbeat(hb({ nginx: '1.24.0', built: '1.26.0', method: 'package:libnginx-mod-http-modsecurity' }), now).state, 'ok');   // packages track nginx themselves
  assert.strictEqual(m.assessHeartbeat(hb({ error: '2026-12-14T11:00:00Z module build failed' }), now).state, 'error');
  assert.strictEqual(m.assessHeartbeat(hb({ stale: true }), now).state, 'stale');
  assert.strictEqual(m.assessHeartbeat(m.normaliseHeartbeat({}, now - 10 * 60e3), now).state, 'silent');
  assert.strictEqual(m.assessHeartbeat(null).state, 'unknown');
});

test('events survive a restart', () => {
  const dir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'nm-wafev-'));
  const file = path.join(dir, 'waf-events.json');
  const ev = m.normaliseEvent('a1', { host: 'x.example.com', path: '/', status: 403, rules: [{ id: '942100', msg: 'SQLi' }] });
  const w = new m.WafEvents(10, file);
  w.save();                                   // nothing new: no file written
  assert.ok(!fs.existsSync(file));
  w.add(ev); w.noteDropped('a1', 3); w.save();
  const w2 = new m.WafEvents(10, file);
  assert.strictEqual(w2.recent('a1').length, 1);
  assert.strictEqual(w2.dropped.get('a1'), 3);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('forwarder heartbeat reads the installer state and last error', () => {
  const dir = fs.mkdtempSync(path.join(require('os').tmpdir(), 'nm-wafhb-'));
  fs.writeFileSync(path.join(dir, 'state'), 'method=build\nnginx_version=1.31.11\nlibmodsecurity=package 3.0.14\nconnector=1.0.4\n');
  fs.writeFileSync(path.join(dir, 'error'), '2026-12-14T11:00:00Z module build failed\n');
  fs.mkdirSync(path.join(dir, 'crs-4.31.0')); fs.symlinkSync('crs-4.31.0', path.join(dir, 'crs'));
  const py = `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("w", sys.argv[1]); w = importlib.util.module_from_spec(spec); spec.loader.exec_module(w)
d = sys.argv[2]; w.STATE, w.ERROR, w.CRS_LINK = d + "/state", d + "/error", d + "/crs"
print(json.dumps(w.heartbeat()))`;
  const out = JSON.parse(require('child_process').execFileSync('python3', ['-c', py, path.join(__dirname, '..', 'helper', 'nm-waf.py'), dir], { env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' } }).toString());
  const h = m.normaliseHeartbeat(out.hb);
  assert.deepStrictEqual([h.built, h.method, h.crs, h.connector], ['1.31.11', 'build', '4.31.0', '1.0.4']);
  assert.match(h.error, /module build failed/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('audit log keeps no request headers unless asked; host travels in the transaction id', () => {
  assert.match(m.mainRules(D, {}), /^SecAuditLogParts AHZ$/m);
  assert.match(m.mainRules(D, { auditHeaders: true }), /^SecAuditLogParts ABHZ$/m);
  assert.match(m.httpConf(D), /^modsecurity_transaction_id "\$request_id-\$host";$/m);
  assert.strictEqual(m.hostFromTxId('0123456789abcdef0123456789abcdef-media.example.com'), 'media.example.com');
  assert.strictEqual(m.hostFromTxId('170000000.123'), '');
  const ev = m.normaliseEvent('a1', { id: '0123456789abcdef0123456789abcdef-Media.Example.com', ip: '192.0.2.5', path: '/', rules: [{ id: '942100', data: 'Matched Data: x found within REQUEST_COOKIES:sid: secretvalue' }] });
  assert.strictEqual(ev.host, 'media.example.com');
  assert.ok(!JSON.stringify(ev).includes('secretvalue'));
});

test('secrets in matched data are masked, ordinary matches kept', () => {
  for (const t of ['REQUEST_COOKIES:sid', 'REQUEST_HEADERS:Authorization', 'REQUEST_HEADERS:X-Emby-Authorization', 'ARGS:password', 'ARGS_POST:api_key', 'ARGS:otp_code', 'JSON:user.token']) {
    assert.strictEqual(m.redactData(`Matched Data: abc found within ${t}: abc123`), `Matched Data: [masked] found within ${t}: [masked]`, t);
  }
  assert.strictEqual(m.redactData('Matched Data: <script> found within ARGS:q: <script>alert(1)'), 'Matched Data: <script> found within ARGS:q: <script>alert(1)');
  assert.strictEqual(m.redactData('Authorization: Bearer x'), '[masked]');
  assert.strictEqual(m.ruleTarget('Matched Data: <script> found within ARGS:q: x'), 'ARGS:q');
});

test('false-positive groups fold events and know what is already excluded', () => {
  const ev = (ip, path, id, target, at = '2026-12-14T10:00:00Z', anomaly = false) => ({ agentId: 'a', at, ip, host: 'media.example.com', method: 'GET', path, anomaly,
    rules: [{ id, msg: 'm', data: `Matched Data: x found within ${target}: x` }, { id: '949110', msg: 'score', data: '' }] });
  const events = [
    ...[...Array(6)].map((_, i) => ev(`10.0.0.${i}`, '/Items', '942100', 'ARGS:searchTerm')),
    ev('203.0.113.9', '/admin', '941100', 'ARGS:x', '2026-12-14T11:00:00Z', true),
    ev('10.0.0.1', '/Users', '920350', 'REQUEST_HEADERS:Host'),
  ];
  const excl = ['SecRule REQUEST_FILENAME "@beginsWith /Users" "id:10000,phase:1,pass,nolog,ctl:ruleRemoveTargetById=920350;REQUEST_HEADERS:Host"'];
  const g = m.falsePositiveGroups(events, { excludedTexts: () => excl });
  assert.strictEqual(g.length, 3);                                   // 949110 never forms a group
  assert.deepStrictEqual([g[0].ruleId, g[0].count, g[0].ips, g[0].lan, g[0].hint, g[0].target], ['942100', 6, 6, 6, 'likely-fp', 'ARGS:searchTerm']);
  const probe = g.find(x => x.ruleId === '941100');
  assert.deepStrictEqual([probe.hint, probe.wouldBlock], ['investigate', 1]);
  assert.strictEqual(g.find(x => x.ruleId === '920350').covered, 'target');
  assert.strictEqual(m.falsePositiveGroups(events, { since: Date.parse('2026-12-14T10:30:00Z') }).length, 1);
});

test('ready to block: watching, review, ready', () => {
  const now = Date.parse('2026-12-14T12:00:00Z');
  const site = { on: true, names: ['media.example.com'] };
  const e = (at, anomaly) => ({ at, host: 'media.example.com', anomaly });
  assert.strictEqual(m.readiness(site, [], { effective: 'block' }).state, 'blocking');
  assert.strictEqual(m.readiness({ on: false, names: [] }, [], { effective: 'off' }).state, 'off');
  assert.strictEqual(m.readiness(site, [], { lastChange: '2026-12-12T12:00:00Z', now, effective: 'detect' }).state, 'watching');
  const rv = m.readiness(site, [e('2026-12-01T00:00:00Z', true), e('2026-12-13T00:00:00Z', true)], { lastChange: '2026-12-05T00:00:00Z', now, effective: 'detect' });
  assert.deepStrictEqual([rv.state, rv.wouldBlock], ['review', 1]);   // the one before the last change doesn't count
  const ok = m.readiness(site, [e('2026-12-01T00:00:00Z', true), e('2026-12-10T00:00:00Z', false)], { lastChange: '2026-12-05T00:00:00Z', now, effective: 'detect' });
  assert.deepStrictEqual([ok.state, ok.hits, ok.wouldBlock], ['ready', 1, 0]);
  assert.strictEqual(m.readiness(site, [], { now, effective: 'detect' }).state, 'watching');
  // the manager only collected for the last 2 days: not enough watched yet, whatever the change date
  const late = m.readiness(site, [], { lastChange: '2026-12-01T00:00:00Z', collectedSince: '2026-12-12T12:00:00Z', now, effective: 'detect' });
  assert.deepStrictEqual([late.state, late.days, late.partial], ['watching', 2, true]);
});

test('forwarder masks exactly like the manager', () => {
  const samples = ['Matched Data: a found within REQUEST_COOKIES:sid: a', 'Matched Data: a found within ARGS:password: a', 'Matched Data: <x> found within ARGS:q: <x>',
    'Matched Data: a found within REQUEST_HEADERS:X-Emby-Token: a', 'Matched Data: a found within REQUEST_HEADERS:User-Agent: sqlmap', 'cookie: x=1', 'plain message', ''];
  const py = `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("w", sys.argv[1]); w = importlib.util.module_from_spec(spec); spec.loader.exec_module(w)
print(json.dumps([w.redact(s) for s in json.loads(sys.argv[2])]))`;
  const out = JSON.parse(require('child_process').execFileSync('python3', ['-c', py, path.join(__dirname, '..', 'helper', 'nm-waf.py'), JSON.stringify(samples)],
    { env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' } }).toString());
  assert.deepStrictEqual(out, samples.map(m.redactData));
});
