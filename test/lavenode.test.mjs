// Lave на ноде: служба со своим входом рядом с Xray ноды. Основной сервер даёт ей сборку, настройки и запасы форм,
// людей она ведёт теми же путями, что Xray ноды; в подписке — подключение на адрес ноды.
// Запуск: node --test --test-timeout=30000 --test-force-exit test/lavenode.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

const root = mkdtempSync(join(tmpdir(), 'mp-ln-'));
process.env.MP_GATE_DIR = root;
writeFileSync(join(root, 'monolit-lave-linux-amd64'), 'сборка amd64');   // arm64 в установке нет
const { openDb } = await import('../server/db.mjs');
const { createExits } = await import('../server/exits.mjs');
const { createNodes } = await import('../server/nodes.mjs');
const { createLave } = await import('../server/lave.mjs');

const TPL = { version: '1', tpl: '{"remarks":"${REMARK}","outbounds":[$PROXY_OUTBOUND]}', outbounds: {
  vision: '{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"$DOMAIN","port":443,"users":[{"id":"$xray_uuid_vrv","flow":"xtls-rprx-vision","encryption":"none"}]}]},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":"$DOMAIN","fingerprint":"$fpBro"}}}' } };
// настоящий сертификат (для отпечатка) — тот же, что в lave.test.mjs
const CERT = /const CERT = `([^`]+)`/.exec(readFileSync(new URL('./lave.test.mjs', import.meta.url), 'utf8'))[1].split(/\r?\n/);
const sha = (s) => createHash('sha256').update(s).digest('hex');
const KEY = 'k'.repeat(24);

function setup() {
  const db = openDb(join(mkdtempSync(join(tmpdir(), 'mp-ln-')), 'm.db'));
  for (const [n, h] of [['Аня', 'ключ-а'], ['Боря', 'ключ-б']]) db.prepare("INSERT INTO users (name, token, uuid, hy2, created_at) VALUES (?, ?, ?, ?, 1)").run(n, 'tok' + n.padEnd(13, '0'), n === 'Аня' ? '11111111-1111-4111-8111-111111111111' : '44444444-4444-4444-8444-444444444444', h);
  const users = () => db.prepare('SELECT * FROM users ORDER BY id').all();
  const exits = createExits({ db, log: () => {} });
  const made = [];
  // запас — заглушка: фабрика проверена в lave.test.mjs, здесь важно, кому и когда он достаётся
  const lave = createLave({ db, log: () => {}, agent: async () => ({ code: 0, out: '' }), domain: () => 'vpn.example.ru', outIp: () => '', dir: join(root, 'data' + Math.random()), binSrc: join(root, 'monolit-lave-linux-amd64'),
    makeCert: async () => ({ cert: CERT, key: ['ключ'] }), makeStock: async (key) => { made.push(key); return { v: 1, forms: [{ id: made.length, hdr: [{ k: 'const', u: [made.length, 2], v: [3, 4] }] }], dist: [[0]] } } });
  const xray = { detect: () => ({ vision: { tag: 'v', port: 443, listen: '0.0.0.0', reality: true } }), addClient: async () => {}, removeClient: async () => {} };
  const srv = { name: 'main', domain: 'vpn.example.ru', fp: 'chrome', xhttpPath: '', linkXh: '', ports: { vision: 443 }, reality: { pub: 'P', sid: 's' } };
  const mk = () => createNodes({ db, xray, log: () => {}, dayOf: () => '2026-12-02', users, exits, server: () => srv, awg: { ready: () => false }, lave });
  mk();
  db.prepare("INSERT INTO nodes (name, addr, key_hash, priv, pub, sid, link_uuid, created_at) VALUES ('msk', '203.0.113.50', ?, 'p', 'NPUB', 'nsid', '22222222-2222-4222-8222-222222222222', 1)").run(sha(KEY));
  const nodes = mk();
  exits.migrate?.();
  const kit= db.prepare('SELECT id FROM kits LIMIT 1').get().id;
  const line = (name, out, via, proto) => Number(db.prepare('INSERT INTO kit_lines (kit_id, pos, name, out, via, proto) VALUES (?, 9, ?, ?, ?, ?)').run(kit, name, out, via, proto).lastInsertRowid);
  const node = () => db.prepare('SELECT * FROM nodes WHERE id = 1').get();
  const call = async (sub, method, body, key = KEY) => {
    let out = { code: 0, text: '' };
    await nodes.http({ method, headers: { 'x-node-key': `1.${key}` } }, {}, sub, { send: (res, code, text) => { out = { code, text } }, readRaw: async () => JSON.stringify(body), ipOf: () => '203.0.113.50', changed: () => {} });
    return out;
  };
  const sync = async (body) => (await call('sync', 'POST', body)).text.split('\n')[0].split(' ');
  const stocked = async () => { for (let i = 0; i < 200 && users().some((u) => !u.lave_stock); i++) { nodes.nodeConfig(node()); await new Promise((ok) => setTimeout(ok, 10)) } };
  return { db, nodes, lave, users, line, node, call, sync, stocked, made, kit };
}

test('без подключений Lave ноде про службу не говорят ничего', async () => {
  const s = setup(); s.line('Москва', 0, 1, 'reality');
  const h = await s.sync({ v: 6, arch: 'amd64', sig: '-' });
  assert.deepEqual(h.slice(-2), ['-', '-']);
  assert.equal(s.node().lave, '');
  assert.equal((await s.call('lave.json', 'GET')).code, 404);
});

test('подключение Lave через ноду: порт и сертификат заводятся раз, людям собираются запасы, нода получает подписи', async () => {
  const s = setup(); s.line('Москва Lave', 0, 1, 'lave');
  let h = await s.sync({ v: 6, arch: 'amd64', sig: '-' });
  const k = JSON.parse(s.node().lave);
  assert.ok(k.port >= 40000 && k.port < 60000); assert.deepEqual(k.cert, CERT); assert.match(k.pin, /^[0-9a-f]{64}$/);
  await s.stocked();
  assert.equal(s.made.length, 2, 'запасы собраны обоим людям, хотя Lave на самом сервере выключен');
  h = await s.sync({ v: 6, arch: 'amd64', sig: '-' });
  const [bin, sig] = h.slice(-2);
  assert.equal(bin, sha('сборка amd64').slice(0, 16)); assert.match(sig, /^[0-9a-f]{16}$/);
  assert.equal(JSON.parse(s.node().lave).port, k.port, 'порт прежний');
  // старый агент строку про Lave не получает
  assert.equal((await s.sync({ v: 5, arch: 'amd64', sig: '-' })).length, 6);
  // у ноды другой архитектуры сборки нет: службу не просим
  assert.deepEqual((await s.sync({ v: 6, arch: 'arm64', sig: '-' })).slice(-2), ['-', '-']);
});

test('настройки службы: вход с маской, запасы одним файлом, пути те же, что у Xray ноды; чужому не отдаются', async () => {
  const s = setup(); const l = s.line('Москва Lave', 0, 1, 'lave'); s.line('Москва', 0, 1, 'reality');
  await s.sync({ v: 6, arch: 'amd64', sig: '-' }); await s.stocked();
  assert.equal((await s.call('lave.json', 'GET', null, 'x'.repeat(24))).code, 403);
  const conf = JSON.parse((await s.call('lave.json', 'GET')).text), stocks = JSON.parse((await s.call('lave-stocks.json', 'GET')).text);
  const ib = conf.inbounds[0], k = JSON.parse(s.node().lave);
  assert.equal(conf.inbounds.length, 1); assert.equal(ib.protocol, 'hysteria'); assert.equal(ib.port, k.port);
  assert.deepEqual(ib.streamSettings.finalmask.udp, [{ type: 'lave', settings: { stocks: 'lave-stocks.json' } }]);
  assert.deepEqual(ib.settings.clients.map((c) => c.email), [`mp-1-${l}`, `mp-2-${l}`]);
  assert.notEqual(ib.settings.clients[0].auth, 'ключ-а', 'ключ на ноде свой, не тот, что на основном сервере');
  assert.deepEqual(Object.keys(stocks).sort(), ['1', '2']);
  assert.equal(conf.api.listen, '127.0.0.1:10087', 'свой порт API, не тот, что у Xray ноды');
  const main = s.nodes.nodeConfig(s.node());
  const to = (c) => c.outbounds.find((o) => o.tag === 'to-0');
  assert.deepEqual(to(conf), to(main), 'к основному серверу служба ведёт тем же путём');
  assert.ok(conf.routing.rules.some((r) => r.outboundTag === 'to-0' && r.user.includes(`mp-1-${l}`)));
  assert.ok(!conf.outbounds.some((o) => o.tag === 'agent') && !conf.routing.rules.some((r) => r.inboundTag));
  assert.ok(!main.inbounds.some((i) => i.tag === 'lave'), 'в Xray ноды входа Lave нет: он штатный и маски не знает');
});

test('подписи: новый человек меняет подпись настроек, сборка та же', async () => {
  const s = setup(); s.line('Москва Lave', 0, 1, 'lave');
  await s.sync({ v: 6, arch: 'amd64', sig: '-' }); await s.stocked();
  const a = (await s.sync({ v: 6, arch: 'amd64', sig: '-' })).slice(-2);
  s.db.prepare("INSERT INTO users (name, token, uuid, hy2, created_at) VALUES ('Вера', 'tokv000000000000', '55555555-5555-4555-8555-555555555555', 'ключ-в', 1)").run();
  await s.stocked();
  const b = (await s.sync({ v: 6, arch: 'amd64', sig: '-' })).slice(-2);
  assert.equal(a[0], b[0]); assert.notEqual(a[1], b[1]);
});

test('подписка: пока служба на ноде не запустилась, подключения нет; запустилась — ведёт на адрес ноды с её отпечатком', async () => {
  const s = setup(); const l = s.line('Москва Lave', 0, 1, 'lave');
  await s.sync({ v: 6, arch: 'amd64', sig: '-' }); await s.stocked();
  const u = s.users()[0], srv = { name: 'main', domain: 'vpn.example.ru', ports: {} };
  const tpl = { tpl: TPL.tpl, outbounds: Object.fromEntries(Object.entries(TPL.outbounds).map(([k, v]) => [k, v])) };
  const parsed = tpl;
  const hy = (list) => list.filter((c) => c.outbounds.some((o) => o.protocol === 'hysteria'));
  assert.equal(hy(s.nodes.render(parsed, u, srv, { lave: true })).length, 0);
  const st0 = s.nodes.state().kits[0].lines.find((x) => x.id === l);
  assert.match(st0.problem, /запускается/); assert.equal(st0.starting, true, 'нода с новым агентом поднимает службу: это не поломка');
  await s.sync({ v: 6, arch: 'amd64', sig: '-', lave: 1, xray: '26.11.9' });
  const out = hy(s.nodes.render(parsed, s.users()[0], srv, { lave: true }));
  assert.equal(out.length, 1);
  const ob = out[0].outbounds.find((o) => o.protocol === 'hysteria'), k = JSON.parse(s.node().lave);
  assert.deepEqual(ob.settings, { address: '203.0.113.50', port: k.port, version: 2 });
  assert.equal(ob.streamSettings.tlsSettings.pinnedPeerCertSha256, k.pin);
  const conf = JSON.parse((await s.call('lave.json', 'GET')).text);
  assert.equal(ob.streamSettings.hysteriaSettings.auth, conf.inbounds[0].settings.clients[0].auth, 'ключ в подписке тот же, что у службы');
  assert.ok(ob.streamSettings.finalmask.udp[0].settings.stock.forms.length);
  assert.equal(hy(s.nodes.render(parsed, s.users()[0], srv, {})).length, 0, 'чужому клиенту Lave не отдаём');
  assert.equal(s.nodes.state().nodes[0].lave, true); assert.equal(s.nodes.state().nodes[0].lave_port, k.port);
});

test('подключение Lave у ноды сохраняется как Lave, домен ей для этого не нужен', async () => {
  const s = setup();
  assert.equal(s.nodes.state().lave_ready, true);
  let r = null;
  await s.nodes.api({ method: 'POST' }, {}, `/api/kits/${s.kit}/lines`, { readBody: async () => ({ out: 1, via: 0, proto: 'lave', name: 'Москва Lave' }), sync: async () => {}, state: () => ({}), json: (res, code, body) => { r = { code, body } } });
  const saved = s.db.prepare("SELECT proto FROM kit_lines WHERE name = 'Москва Lave'").get();
  assert.equal(saved?.proto, 'lave', JSON.stringify(r));
});
