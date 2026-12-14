'use strict';
const test = require('node:test');
const assert = require('node:assert');
const r = require('../lib/realip');

test('real IP: validation refuses forgeable or malformed trust lists', () => {
  assert.deepStrictEqual(r.validate({ trusted: '192.0.2.10\n198.51.100.0/24, 2001:db8::/32' }).trusted, ['192.0.2.10', '198.51.100.0/24', '2001:db8::/32']);
  assert.throws(() => r.validate({ trusted: ['0.0.0.0/0'] }), /any client/);
  assert.throws(() => r.validate({ trusted: ['::/0'] }), /any client/);
  assert.throws(() => r.validate({ trusted: ['192.0.2.0/33'] }), /prefix/);
  assert.throws(() => r.validate({ trusted: ['example.com'] }), /not an address/);
  assert.throws(() => r.validate({ trusted: [] }), /at least one/);
  assert.throws(() => r.validate({ trusted: ['192.0.2.1'], header: 'X-Evil' }), /header must be/);
});

test('real IP: generated file round-trips and has the directives', () => {
  const text = r.generate({ trusted: ['192.0.2.10', '198.51.100.0/24'], header: 'CF-Connecting-IP', label: 'Cloudflare' });
  assert.match(text, /^set_real_ip_from 192\.0\.2\.10;$/m);
  assert.match(text, /^set_real_ip_from 198\.51\.100\.0\/24;$/m);
  assert.match(text, /^real_ip_header CF-Connecting-IP;$/m);
  assert.match(text, /^real_ip_recursive on;$/m);
  assert.deepStrictEqual(r.parseOwn(text), { header: 'CF-Connecting-IP', trusted: ['192.0.2.10', '198.51.100.0/24'], recursive: true, label: 'Cloudflare' });
  assert.strictEqual(r.parseOwn('server {}'), null);
});

test('real IP: conflicts elsewhere and what the server sees', () => {
  const { conflicts } = r.scan({ '/etc/nginx/nginx.conf': 'http {\n  real_ip_header X-Real-IP;\n}', '/etc/nginx/conf.d/00-nginx-manager-realip.conf': 'real_ip_header X;' }, '/etc/nginx/conf.d/00-nginx-manager-realip.conf');
  assert.deepStrictEqual(conflicts.map(c => [c.file, c.line]), [['/etc/nginx/nginx.conf', 2]]);
  const direct = r.sources([...Array(60)].map((_, i) => ({ client: `203.0.113.${i % 30}` })));
  assert.strictEqual(direct.verdict, 'direct');
  const proxied = r.sources([...Array(100)].map((_, i) => ({ client: i < 90 ? '198.51.100.7' : '10.0.0.5' })));
  assert.strictEqual(proxied.verdict, 'proxied');
  assert.strictEqual(r.sources([]).verdict, 'unknown');
});

test('real IP: Cloudflare list is validated', async () => {
  const ok = async url => ({ ok: true, text: async () => url.endsWith('v4') ? [...Array(12)].map((_, i) => `198.51.${i}.0/24`).join('\n') : '2001:db8::/32\n' });
  assert.strictEqual((await r.fetchCloudflare(ok)).length, 13);
  const evil = async () => ({ ok: true, text: async () => '0.0.0.0/0\n' });
  await assert.rejects(r.fetchCloudflare(evil), /any client/);
});
