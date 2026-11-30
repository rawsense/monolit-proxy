// Порт 80 домена VPN: свой блок с переводом на https, чужие блоки с этим именем убираются.
// Зачем: на second заглушка ручной установки держала 80 для edge.pogran.site и обрывала всё (444), а установщик ей уступал.
// Запуск: node --test --test-timeout=30000 --test-force-exit test/http80.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, realpathSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { claimVpn80, acmeRoots, site80 } from '../server/nginx.mjs';

delete process.env.MP_NGINX_FILES;
const VPN = `# monolit proxy: сайт домена VPN за Xray
server {
    listen unix:/dev/shm/monolit-h1.sock proxy_protocol default_server;
    listen unix:/dev/shm/monolit-h2.sock proxy_protocol http2 default_server;
    server_name edge.example.ru;
    location / { proxy_pass http://127.0.0.1:7380; }
}
`;
const STUB = `# Только ACME для сертификата VPN-входа
server {
    listen 80;
    listen [::]:80;
    server_name edge.example.ru;
    location /.well-known/acme-challenge/ { root /var/www/edge-acme; }
    location / { return 444; }
}
`;
const MIXED = `server {
    listen 80;
    server_name shop.example.ru edge.example.ru;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl;
    server_name shop.example.ru;
    root /var/www/shop;
}
`;
const RENEW = `version = 1.21.0
[renewalparams]
authenticator = webroot
webroot_path = /var/www/edge-acme,
[[webroot_map]]
edge.example.ru = /var/www/edge-acme
`;

function setup() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'mp-80-'))), dir = join(root, 'nginx'), renewal = join(root, 'renewal');
  for (const d of ['conf.d', 'sites-available', 'sites-enabled']) mkdirSync(join(dir, d), { recursive: true });
  mkdirSync(renewal);
  writeFileSync(join(dir, 'conf.d', 'monolit-vpn.conf'), VPN);
  writeFileSync(join(dir, 'conf.d', 'shop.conf'), MIXED);
  writeFileSync(join(renewal, 'edge.example.ru.conf'), RENEW);
  return { dir, renewal, vpn: join(dir, 'conf.d', 'monolit-vpn.conf') };
}
const opts = (s) => ({ roots: ['/var/lib/monolit/acme'], last: ['/var/www/html'], renewal: s.renewal });

test('заглушка другого установщика уходит целиком, домен из общего блока — по имени, свой блок 80 с переводом на https', () => {
  const s = setup(), stub = join(s.dir, 'conf.d', 'edge.conf');
  writeFileSync(stub, STUB);
  const r = claimVpn80(s.dir, s.vpn, opts(s));
  assert.deepEqual(r.names, ['edge.example.ru']);
  assert.deepEqual(r.off, [stub]);
  assert.equal(readFileSync(stub, 'utf8'), STUB);   // файл не правим: install.sh уносит его в бэкапы
  assert.deepEqual(r.edited, [join(s.dir, 'conf.d', 'shop.conf')]);
  const shop = readFileSync(join(s.dir, 'conf.d', 'shop.conf'), 'utf8');
  assert.match(shop, /server_name shop\.example\.ru;\n    return 301/);
  assert.match(shop, /listen 443 ssl;\n    server_name shop\.example\.ru;\n    root \/var\/www\/shop;/);   // сайт магазина не тронут
  const vpn = readFileSync(s.vpn, 'utf8');
  assert.ok(vpn.startsWith(VPN));
  assert.ok(vpn.endsWith(site80(['edge.example.ru'], ['/var/lib/monolit/acme', '/var/www/edge-acme', '/var/www/html'])));
  assert.equal(r.changed, true);
});

test('повторный запуск ничего не меняет, свой блок не дублируется', () => {
  const s = setup();
  claimVpn80(s.dir, s.vpn, opts(s));
  const once = readFileSync(s.vpn, 'utf8');
  const r = claimVpn80(s.dir, s.vpn, opts(s));
  assert.equal(r.changed, false);
  assert.equal(readFileSync(s.vpn, 'utf8'), once);
  assert.equal(once.match(/listen 80;/g).length, 1);
});

test('сайт из sites-enabled выключается ссылкой, файл в sites-available остаётся', (t) => {
  const s = setup(), avail = join(s.dir, 'sites-available', 'edge.example.ru'), link = join(s.dir, 'sites-enabled', 'edge.example.ru');
  writeFileSync(avail, STUB);
  try { symlinkSync(avail, link) } catch { t.skip('ссылки недоступны'); return }
  const r = claimVpn80(s.dir, s.vpn, opts(s));
  assert.deepEqual(r.off, [link]);
});

test('папки продления берутся из настроек certbot, мусор в путях отбрасывается', () => {
  const s = setup();
  writeFileSync(join(s.renewal, 'b.example.ru.conf'), 'webroot_path = /var/www/b,/var/www/c\n[[webroot_map]]\nb.example.ru = /var/www/b\nx.ru = /tmp/x;rm\n');
  assert.deepEqual(acmeRoots(s.renewal, ['edge.example.ru', 'b.example.ru', 'нет.ru']), ['/var/www/edge-acme', '/var/www/b', '/var/www/c']);
});

test('без своего сайта домена VPN (домен — сайт nginx) порт 80 не трогаем', () => {
  const s = setup(); rmSync(s.vpn);
  assert.equal(claimVpn80(s.dir, s.vpn, opts(s)), null);
});
