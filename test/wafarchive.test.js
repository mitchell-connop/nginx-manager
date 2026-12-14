'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { WafArchive, compileFilter, matchEvent, eventKind } = require('../lib/wafarchive');
const { normaliseEvent } = require('../lib/modsec');

const DAY = 86400e3;
const NOW = Date.parse('2026-12-14T12:00:00Z');
const ev = (over = {}, at = NOW) => normaliseEvent('agent-1', {
  host: 'media.example.com', ip: '203.0.113.7', method: 'GET', path: '/Items', status: 200,
  rules: [{ id: '942100', msg: 'SQL Injection Attack Detected via libinjection', data: 'Matched Data: s&1 found within ARGS:searchTerm: 1 or 1=1' }],
  ...over,
}, at);
const blocked = (over = {}, at) => ev({ status: 403, rules: [{ id: '930120', msg: 'OS File Access Attempt' }, { id: '949110', msg: 'Inbound Anomaly Score Exceeded' }], ...over }, at);
const would = (over = {}, at) => ev({ status: 404, rules: [{ id: '932120', msg: 'Remote Command Execution: Windows PowerShell Command Found', data: 'powershell' }, { id: '949110', msg: 'Inbound Anomaly Score Exceeded' }], ...over }, at);
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'nm-wafarc-'));

test('event kinds: blocked / would block / under threshold', () => {
  assert.strictEqual(eventKind(blocked()), 'blocked');
  assert.strictEqual(eventKind(would()), 'would');
  assert.strictEqual(eventKind(ev()), 'matched');
  const f = k => compileFilter({ kind: k });
  assert.ok(matchEvent(blocked(), f('flagged')) && matchEvent(would(), f('flagged')) && !matchEvent(ev(), f('flagged')));
  assert.ok(matchEvent(would(), f('would')) && !matchEvent(blocked(), f('would')));
  assert.ok(matchEvent(ev(), f('matched')) && !matchEvent(would(), f('matched')));
  assert.ok([blocked(), would(), ev()].every(e => matchEvent(e, f('any'))));
  assert.throws(() => compileFilter({ kind: 'nope' }), /kind must be/);
});

test('rule filter: exact id, family prefix, range, list', () => {
  const m = (rule, e) => matchEvent(e, compileFilter({ rule }));
  assert.ok(m('942100', ev()) && !m('942101', ev()));
  assert.ok(m('942', ev()) && !m('941', ev()));
  assert.ok(m('942000-942199', ev()) && !m('942101-942199', ev()));
  assert.ok(m('941100, 932120', would()));
  assert.ok(m('949110', blocked()), 'anomaly rule can be searched too');
  assert.throws(() => compileFilter({ rule: 'abc' }), /Rule filter/);
});

test('client filter: address, CIDR v4/v6, prefix', () => {
  const m = (ip, e) => matchEvent(e, compileFilter({ ip }));
  assert.ok(m('203.0.113.7', ev()) && !m('203.0.113.8', ev()));
  assert.ok(m('203.0.113.0/24', ev()) && !m('198.51.100.0/24', ev()) && m('0.0.0.0/0', ev()));
  assert.ok(m('203.0.', ev()));
  const v6 = ev({ ip: '2001:db8::1:2' });
  assert.ok(m('2001:db8::/32', v6) && !m('2001:db9::/32', v6) && !m('203.0.113.0/24', v6));
  assert.ok(m('2001:db8::1:2', v6) && m('2001:DB8:', v6));
  assert.throws(() => compileFilter({ ip: '203.0.113.0/33' }), /CIDR/);
  assert.throws(() => compileFilter({ ip: 'evil host' }), /Client filter/);
});

test('text search: all words, phrases, exclusions, any field', () => {
  const m = (q, e) => matchEvent(e, compileFilter({ q }));
  assert.ok(m('items searchterm', ev()));                // path + matched data
  assert.ok(m('libinjection', ev()) && m('MEDIA.example', ev()));
  assert.ok(m('"or 1=1"', ev()) && !m('"or 2=2"', ev()));
  assert.ok(!m('items -searchterm', ev()) && m('items -powershell', ev()));
  assert.ok(m('powershell', would()) && m('403', blocked()));
  assert.ok(matchEvent(ev(), compileFilter({ site: 'MEDIA.example.com' })) && !matchEvent(ev(), compileFilter({ site: 'other.example.com' })));
});

test('archive: append, search newest first across days, window, paging', async () => {
  const dir = tmp();
  const a = new WafArchive(dir);
  a.add(ev({ path: '/old' }, NOW - 20 * DAY));           // outside 14 days (and pruned below)
  a.add(ev({ path: '/a' }, NOW - 3 * DAY));
  a.add(would({ path: '/b' }, NOW - 2 * DAY));
  a.add(blocked({ path: '/c' }, NOW - 1 * DAY));
  a.add(ev({ path: '/d' }, NOW - 3600e3));
  a.add(ev({ path: '/x', ip: '198.51.100.9' }, NOW - 60e3));
  a.flush();
  assert.strictEqual(fs.statSync(path.join(dir, 'agent-1')).mode & 0o777, 0o700);
  const file = fs.readdirSync(path.join(dir, 'agent-1')).find(f => f.endsWith('.jsonl'));
  assert.strictEqual(fs.statSync(path.join(dir, 'agent-1', file)).mode & 0o777, 0o600);

  let r = await a.search('agent-1', compileFilter({}), { now: NOW });
  assert.deepStrictEqual(r.events.map(e => e.path), ['/x', '/d', '/c', '/b', '/a']);
  assert.strictEqual(r.total, 5);
  r = await a.search('agent-1', compileFilter({ hours: 24 }), { now: NOW });
  assert.deepStrictEqual(r.events.map(e => e.path), ['/x', '/d', '/c']);
  r = await a.search('agent-1', compileFilter({ kind: 'flagged' }), { now: NOW });
  assert.deepStrictEqual(r.events.map(e => e.path), ['/c', '/b']);
  r = await a.search('agent-1', compileFilter({}), { now: NOW, limit: 2, offset: 2 });
  assert.deepStrictEqual(r.events.map(e => e.path), ['/c', '/b']);
  assert.strictEqual(r.total, 5);
  r = await a.search('agent-1', compileFilter({ ip: '198.51.100.0/24' }), { now: NOW });
  assert.deepStrictEqual(r.events.map(e => e.path), ['/x']);
  assert.strictEqual((await a.search('other', compileFilter({}), { now: NOW })).total, 0);
  assert.strictEqual((await a.search('../agent-1', compileFilter({}), { now: NOW })).total, 0, 'no path tricks');

  // events added after a search are found by the next one without waiting for the timer
  a.add(ev({ path: '/new' }, NOW));
  r = await a.search('agent-1', compileFilter({ q: '/new' }), { now: NOW });
  assert.strictEqual(r.total, 1);

  assert.strictEqual(a.prune(NOW), 1);                    // the 20-day-old file
  r = await a.search('agent-1', compileFilter({}), { now: NOW });
  assert.strictEqual(r.oldest, new Date(NOW - 3 * DAY).toISOString().slice(0, 10));
  fs.rmSync(dir, { recursive: true, force: true });
});

test('archive: daily cap stops a flood from filling the disk, and survives a restart', async () => {
  const dir = tmp();
  const a = new WafArchive(dir, { maxPerDay: 3 });
  const stored = [1, 2, 3, 4, 5].map(i => a.add(ev({ path: `/${i}` }, NOW + i)));
  assert.deepStrictEqual(stored, [true, true, true, false, false]);
  a.flush();
  const b = new WafArchive(dir, { maxPerDay: 3 });          // restart: the count comes from the file
  assert.strictEqual(b.add(ev({}, NOW + 9)), false);
  assert.strictEqual(b.add(ev({}, NOW + DAY)), true);       // next day starts fresh
  const r = await b.search('agent-1', compileFilter({}), { now: NOW + DAY + 1 });
  assert.strictEqual(r.total, 4);
  assert.deepStrictEqual(r.capped, [new Date(NOW).toISOString().slice(0, 10)]);
  assert.ok(!b.add({ ...ev(), agentId: '../../etc' }), 'unsafe agent id refused');
  fs.rmSync(dir, { recursive: true, force: true });
});
